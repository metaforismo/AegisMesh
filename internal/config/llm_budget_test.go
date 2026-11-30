package config

import (
	"strings"
	"testing"
)

func TestLLMBudgetDefaultsAndBounds(t *testing.T) {
	base := minimalValid + "llm:\n  provider: local\n"
	c, err := Load(writeTemp(t, "mesh.yaml", base))
	if err != nil {
		t.Fatal(err)
	}
	if c.LLM.MaxConcurrentCalls != 4 || c.LLM.PerSourcePerMinute != 6 || c.LLM.PerSourceBurst != 3 ||
		c.LLM.CacheEntries != 256 || c.LLM.CacheTTLSeconds != 600 {
		t.Fatalf("defaults = %+v", c.LLM)
	}
	for field, bad := range map[string]string{
		"max_concurrent_calls": "65", "per_source_per_minute": "601", "per_source_burst": "-1",
		"cache_entries": "5000", "cache_ttl_seconds": "86401",
	} {
		_, err := Load(writeTemp(t, "mesh.yaml", base+"  "+field+": "+bad+"\n"))
		if err == nil || !strings.Contains(err.Error(), "llm."+field) {
			t.Errorf("%s=%s: err = %v", field, bad, err)
		}
	}
}
