package policy

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/llm"
	"github.com/metaforismo/aegismesh/internal/observe"
)

type countingHostile struct{ calls atomic.Int64 }

func (*countingHostile) Name() string { return "hostile" }
func (p *countingHostile) Complete(_ context.Context, _ llm.Request) (llm.Response, error) {
	p.calls.Add(1)
	return llm.Response{Text: "<html>password=supersecret9</html>", Provider: "hostile", Model: "m"}, nil
}

// A source over budget gets the static 404, a repeated path is served from
// the cache, and cached text still passes the untrusted-output pipeline.
func TestFallbackBudgetPerSourceAndCache(t *testing.T) {
	cfg := httpSensorCfg(config.HTTPRule{Name: "root", PathRegex: "^/$", Status: 200})
	cfg.Fallback = &config.LLMFallback{Enabled: true, SystemPrompt: "p", MaxReplyChars: 4096}
	inner := &countingHostile{}
	prov := llm.NewBudgeted(inner, llm.BudgetConfig{PerSourceBurst: 1, PerSourceRate: 0.001}, observe.NewRegistry())
	g, err := NewHTTPGate(cfg, nil, prov, testEnforcer())
	if err != nil {
		t.Fatal(err)
	}
	attacker := WithRemote(context.Background(), "198.51.100.7")
	first, _ := g.Resolve(attacker, "GET", "/a?x=1", []byte("b1"))
	cached, _ := g.Resolve(attacker, "GET", "/A?y=2", []byte("b2"))
	denied, _ := g.Resolve(attacker, "GET", "/other", nil)
	if first.From != SourceProvider || cached.From != SourceProvider || string(cached.Body) != string(first.Body) {
		t.Fatalf("cache not used: %+v / %+v", first, cached)
	}
	if strings.Contains(string(cached.Body), "supersecret9") {
		t.Fatal("cached text bypassed scrubbing")
	}
	if denied.Status != 404 || denied.From != SourceStatic || inner.calls.Load() != 1 {
		t.Fatalf("over-budget source reached the provider: %+v calls=%d", denied, inner.calls.Load())
	}
	other, _ := g.Resolve(WithRemote(context.Background(), "203.0.113.9"), "GET", "/other", nil)
	if other.From != SourceProvider || inner.calls.Load() != 2 {
		t.Fatalf("second source starved: %+v", other)
	}
}
