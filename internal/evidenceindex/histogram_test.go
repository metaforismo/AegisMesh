package evidenceindex_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/observe"
)

// TestInterArrivalMatchesSessionPace: a source with one visit shows the same
// gaps on its source page as on the visit page. The tool's own correlation
// signals, appended about 1 ms after their trigger, are nobody's pace.
func TestInterArrivalMatchesSessionPace(t *testing.T) {
	index, err := evidenceindex.New(100, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	const source = "192.0.2.44"
	sequencer := &event.Sequencer{}
	add := func(at time.Time, classification, observation string) {
		e, err := event.New(sequencer, "synthetic", event.SensorRef{ID: "web", Kind: "http"}, classification, json.RawMessage(observation), nil)
		if err != nil {
			t.Fatal(err)
		}
		e.Time = at
		index.Add(e)
	}
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for _, gap := range []time.Duration{0, 50 * time.Millisecond, 700 * time.Millisecond, 4 * time.Second, 4 * time.Second, 25 * time.Second, 3 * time.Minute, 12 * time.Minute} {
		at = at.Add(gap)
		add(at, "interaction", `{"method":"GET","path":"/","remote_host":"`+source+`","response":{"status":200}}`)
		add(at.Add(time.Millisecond), event.ClassificationCorrelationSignal, `{"rule_id":"COR-005","summary":"synthetic","source_key":"`+source+`"}`)
	}

	visits := evidenceview.Sessions("local", index.Analysis().Events)
	if len(visits) != 1 {
		t.Fatalf("%d visits", len(visits))
	}
	buckets := index.InterArrival(source)
	want := make([]int, len(buckets))
	for _, e := range evidenceview.SessionDetail(visits[0]).Timeline {
		if e.GapMS == nil {
			continue
		}
		for i, bucket := range buckets {
			if bucket.LessThanMS == nil || *e.GapMS < float64(*bucket.LessThanMS) {
				want[i]++
				break
			}
		}
	}
	total := 0
	for i, bucket := range buckets {
		total += bucket.Count
		if bucket.Count != want[i] {
			t.Errorf("bucket %d: source page %d, visit page %d", i, bucket.Count, want[i])
		}
	}
	if total != visits[0].Cadence.Interactions-1 {
		t.Errorf("%d gaps for %d interactions", total, visits[0].Cadence.Interactions)
	}
}
