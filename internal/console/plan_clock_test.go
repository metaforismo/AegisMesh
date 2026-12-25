package console

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestPlanSaysWhenItWasTrue: a plan is remembered for a moment and may take a
// moment to make, so it can hold events that have left the window since. It
// has to say as of when it counted, which is not when it was finished.
func TestPlanSaysWhenItWasTrue(t *testing.T) {
	index, err := largeIndex()
	if err != nil {
		t.Fatal(err)
	}
	// Every reading of the clock finds it a second later.
	readings := atomic.Int64{}
	clock := func() time.Time { return largeAt().Add(time.Duration(readings.Add(1)) * time.Second) }
	s := consoleWith(t, index, nil, func(o *Options) { o.Now = clock })
	events := index.SharedAnalysis().Events
	remembered, last := 0, ExportPlan{}
	for range 12 {
		plan := fetch[ExportPlan](t, s, "/api/v1/export/plan?window=1h")
		if plan.AsOf == last.AsOf {
			remembered++
		}
		last = plan
		at, err := time.Parse(time.RFC3339Nano, plan.AsOf)
		if err != nil || plan.AsOf != plan.Events.Period.Until {
			t.Fatalf("as of %s, for a window that ends %s: %v", plan.AsOf, plan.Events.Period.Until, err)
		}
		held := 0
		for _, e := range events {
			if when, _ := time.Parse(time.RFC3339Nano, e.Time); !when.Before(at.Add(-time.Hour)) && !when.After(at) {
				held++
			}
		}
		if plan.Events.Total != held {
			t.Fatalf("%d events as of %s; the history has %d", plan.Events.Total, plan.AsOf, held)
		}
	}
	if remembered == 0 || remembered == 11 {
		t.Fatalf("fixture: %d of 12 plans were remembered", remembered)
	}
}
