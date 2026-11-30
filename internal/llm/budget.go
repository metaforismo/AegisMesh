package llm

import (
	"container/list"
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/metaforismo/aegismesh/internal/observe"
)

// ErrBudget reports that the fallback budget declined a call; callers answer
// with their static fallback instead.
var ErrBudget = errors.New("llm: fallback budget exhausted")

// BudgetConfig bounds provider use by the decoy fallback (ADR-0028).
type BudgetConfig struct {
	MaxConcurrent   int           // global in-flight calls
	PerSourceRate   float64       // tokens per minute per source
	PerSourceBurst  int           // bucket size per source
	CacheEntries    int           // bounded response cache
	CacheTTL        time.Duration // cache entry lifetime
	MaxSources      int           // tracked source buckets (oldest evicted); 0 selects 4096
	now             func() time.Time
	maxCacheKeyByte int
}

type callKey struct{}

type callInfo struct{ source, cacheKey string }

// WithCall annotates a fallback call with the requesting source (a counting
// key only) and its cache key, e.g. "sensor|GET|/normalised/path". Neither
// is sent to the provider.
func WithCall(ctx context.Context, source, cacheKey string) context.Context {
	return context.WithValue(ctx, callKey{}, callInfo{source: source, cacheKey: cacheKey})
}

// Budgeted wraps a provider with a global concurrency cap, a per-source token
// bucket and a bounded TTL cache of already-returned text. Cached text is only
// ever text: callers still pass it through their untrusted-output pipeline.
type Budgeted struct {
	inner Provider
	cfg   BudgetConfig
	sem   chan struct{}

	mu      sync.Mutex
	buckets map[string]*list.Element // source -> *bucket in lru
	lru     *list.List
	cache   map[string]*list.Element // key -> *cacheEntry in clru
	clru    *list.List

	outcome observe.LabeledCounter
}

type bucket struct {
	source string
	tokens float64
	last   time.Time
}

type cacheEntry struct {
	key  string
	resp Response
	at   time.Time
}

// NewBudgeted wraps inner. Zero config values select safe defaults.
func NewBudgeted(inner Provider, cfg BudgetConfig, m observe.Meter) *Budgeted {
	if cfg.MaxConcurrent < 1 {
		cfg.MaxConcurrent = 4
	}
	if cfg.PerSourceRate <= 0 {
		cfg.PerSourceRate = 6
	}
	if cfg.PerSourceBurst < 1 {
		cfg.PerSourceBurst = 3
	}
	if cfg.CacheEntries < 1 {
		cfg.CacheEntries = 256
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 10 * time.Minute
	}
	if cfg.MaxSources < 1 {
		cfg.MaxSources = 4096
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.maxCacheKeyByte < 1 {
		cfg.maxCacheKeyByte = 512
	}
	return &Budgeted{
		inner: inner, cfg: cfg, sem: make(chan struct{}, cfg.MaxConcurrent),
		buckets: map[string]*list.Element{}, lru: list.New(),
		cache: map[string]*list.Element{}, clru: list.New(),
		outcome: m.CounterVec("aegismesh_llm_fallback_total",
			"fallback provider decisions (label: call, cache_hit, skipped_concurrency, skipped_source_budget)", 8),
	}
}

// Name reports the wrapped provider.
func (b *Budgeted) Name() string { return b.inner.Name() }

// Complete serves from cache, or spends one source token and one concurrency
// slot on the wrapped provider. It never blocks waiting for a slot.
func (b *Budgeted) Complete(ctx context.Context, req Request) (Response, error) {
	info, _ := ctx.Value(callKey{}).(callInfo)
	key := info.cacheKey
	if len(key) > b.cfg.maxCacheKeyByte {
		key = key[:b.cfg.maxCacheKeyByte]
	}
	if key != "" {
		if resp, ok := b.cached(key); ok {
			b.outcome.Inc("cache_hit")
			return resp, nil
		}
	}
	if !b.take(info.source) {
		b.outcome.Inc("skipped_source_budget")
		return Response{}, ErrBudget
	}
	select {
	case b.sem <- struct{}{}:
	default:
		b.outcome.Inc("skipped_concurrency")
		return Response{}, ErrBudget
	}
	defer func() { <-b.sem }()
	b.outcome.Inc("call")
	resp, err := b.inner.Complete(ctx, req)
	if err == nil && key != "" {
		b.store(key, resp)
	}
	return resp, err
}

func (b *Budgeted) cached(key string) (Response, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	el, ok := b.cache[key]
	if !ok {
		return Response{}, false
	}
	entry := el.Value.(*cacheEntry)
	if b.cfg.now().Sub(entry.at) > b.cfg.CacheTTL {
		b.clru.Remove(el)
		delete(b.cache, key)
		return Response{}, false
	}
	b.clru.MoveToFront(el)
	return entry.resp, true
}

func (b *Budgeted) store(key string, resp Response) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if el, ok := b.cache[key]; ok {
		el.Value.(*cacheEntry).resp = resp
		el.Value.(*cacheEntry).at = b.cfg.now()
		b.clru.MoveToFront(el)
		return
	}
	b.cache[key] = b.clru.PushFront(&cacheEntry{key: key, resp: resp, at: b.cfg.now()})
	for b.clru.Len() > b.cfg.CacheEntries {
		old := b.clru.Back()
		b.clru.Remove(old)
		delete(b.cache, old.Value.(*cacheEntry).key)
	}
}

// take spends one token from source's bucket (refilled continuously).
func (b *Budgeted) take(source string) bool {
	now := b.cfg.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	el, ok := b.buckets[source]
	if !ok {
		el = b.lru.PushFront(&bucket{source: source, tokens: float64(b.cfg.PerSourceBurst), last: now})
		b.buckets[source] = el
		for b.lru.Len() > b.cfg.MaxSources {
			old := b.lru.Back()
			b.lru.Remove(old)
			delete(b.buckets, old.Value.(*bucket).source)
		}
	}
	b.lru.MoveToFront(el)
	bk := el.Value.(*bucket)
	bk.tokens += now.Sub(bk.last).Minutes() * b.cfg.PerSourceRate
	if burst := float64(b.cfg.PerSourceBurst); bk.tokens > burst {
		bk.tokens = burst
	}
	bk.last = now
	if bk.tokens < 1 {
		return false
	}
	bk.tokens--
	return true
}

// NormalisePath returns a bounded cache-key path: query dropped, lowercased,
// repeated slashes collapsed, at most 256 bytes.
func NormalisePath(target string) string {
	path, _, _ := strings.Cut(target, "?")
	path = strings.ToLower(path)
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	if len(path) > 256 {
		path = path[:256]
	}
	return path
}
