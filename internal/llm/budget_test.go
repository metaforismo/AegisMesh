package llm

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/observe"
)

type countingProvider struct {
	calls   atomic.Int64
	release chan struct{}
}

func (*countingProvider) Name() string { return "fake" }
func (p *countingProvider) Complete(ctx context.Context, _ Request) (Response, error) {
	n := p.calls.Add(1)
	if p.release != nil {
		<-p.release
	}
	return Response{Text: "<p>page " + string(rune('0'+n)) + "</p>", Provider: "fake", Model: "m"}, nil
}

func TestBudgetGlobalConcurrencyNeverBlocks(t *testing.T) {
	inner := &countingProvider{release: make(chan struct{})}
	reg := observe.NewRegistry()
	b := NewBudgeted(inner, BudgetConfig{MaxConcurrent: 2, PerSourceBurst: 100, PerSourceRate: 600}, reg)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = b.Complete(WithCall(context.Background(), "198.51.100.7", ""), Request{})
		}(i)
	}
	for inner.calls.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	_, err := b.Complete(WithCall(context.Background(), "203.0.113.9", ""), Request{})
	if !errors.Is(err, ErrBudget) || time.Since(start) > time.Second {
		t.Fatalf("third concurrent call: err=%v after %v", err, time.Since(start))
	}
	close(inner.release)
	wg.Wait()
	if !strings.Contains(reg.WritePrometheus(), `aegismesh_llm_fallback_total{label="skipped_concurrency"} 1`) {
		t.Fatal(reg.WritePrometheus())
	}
}

func TestBudgetPerSourceBucketRefills(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	inner := &countingProvider{}
	b := NewBudgeted(inner, BudgetConfig{PerSourceRate: 6, PerSourceBurst: 2, now: func() time.Time { return now }}, observe.NewRegistry())
	call := func(src string) error {
		_, err := b.Complete(WithCall(context.Background(), src, ""), Request{})
		return err
	}
	if call("a") != nil || call("a") != nil || !errors.Is(call("a"), ErrBudget) {
		t.Fatal("burst of 2 not enforced")
	}
	if call("b") != nil {
		t.Fatal("another source must have its own bucket")
	}
	now = now.Add(10 * time.Second) // 6/min -> one token per 10 s
	if call("a") != nil || !errors.Is(call("a"), ErrBudget) {
		t.Fatal("refill of one token not honoured")
	}
}

func TestBudgetCacheServesRepeatsWithinTTL(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	inner := &countingProvider{}
	b := NewBudgeted(inner, BudgetConfig{PerSourceBurst: 1, PerSourceRate: 0.1, CacheEntries: 2, CacheTTL: time.Minute,
		now: func() time.Time { return now }}, observe.NewRegistry())
	ctx := WithCall(context.Background(), "198.51.100.7", "http|GET|/admin")
	first, err := b.Complete(ctx, Request{})
	if err != nil {
		t.Fatal(err)
	}
	// The source budget is spent, yet the cached page is still served.
	again, err := b.Complete(ctx, Request{})
	if err != nil || again.Text != first.Text || inner.calls.Load() != 1 {
		t.Fatalf("cache miss: %v %q calls=%d", err, again.Text, inner.calls.Load())
	}
	now = now.Add(2 * time.Minute)
	if _, err := b.Complete(ctx, Request{}); !errors.Is(err, ErrBudget) {
		t.Fatalf("expired entry served or budget ignored: %v", err)
	}
	// Bounded: three keys into two slots evicts the least recent.
	b2 := NewBudgeted(&countingProvider{}, BudgetConfig{PerSourceBurst: 100, PerSourceRate: 600, CacheEntries: 2}, observe.NewRegistry())
	for _, k := range []string{"k1", "k2", "k3"} {
		_, _ = b2.Complete(WithCall(context.Background(), "s", k), Request{})
	}
	if len(b2.cache) != 2 || b2.cache["k1"] != nil {
		t.Fatalf("cache not bounded LRU: %d entries", len(b2.cache))
	}
}

func TestNormalisePath(t *testing.T) {
	if got := NormalisePath("//Admin//Login?x=1"); got != "/admin/login" {
		t.Fatal(got)
	}
	if len(NormalisePath("/"+strings.Repeat("a", 1000))) != 256 {
		t.Fatal("not bounded")
	}
}
