package evidenceindex

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/observe"
)

func TestInsertAndSourceEvents(t *testing.T) {
	index, err := New(5, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	at := func(n int) time.Time { return start.Add(time.Duration(n) * time.Minute) }
	insert := func(n int, source string) bool {
		observation := json.RawMessage(fmt.Sprintf(`{"method":"GET","path":"/%d","remote_host":%q}`, n, source))
		e, err := event.New(&event.Sequencer{}, "test", event.SensorRef{ID: "web", Kind: "http"}, event.ClassificationInteraction, observation, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.ID, e.Time = fmt.Sprintf("%032x", n), at(n)
		summary, added := index.Insert(e, "")
		if added && (summary.ID != e.ID || summary.Source != source) {
			t.Fatalf("%+v", summary)
		}
		return added
	}
	for n := range 5 {
		if !insert(n, []string{"192.0.2.1", "192.0.2.2"}[n%2]) { // .1 at 0, 2 and 4
			t.Fatal("a new event was refused")
		}
	}
	if insert(3, "192.0.2.2") {
		t.Fatal("a repeated event was taken twice")
	}
	if _, added := index.Insert(event.Envelope{}, "not a node"); added {
		t.Fatal("bad origin")
	}
	if events, ok := index.SourceEvents("192.0.2.1", at(0), at(2), 2); !ok || events[0].ID != fmt.Sprintf("%032x", 2) || len(events) != 2 {
		t.Fatalf("%v %v", events, ok)
	}
	for name, got := range map[string]bool{
		"more events than asked for":  second(index.SourceEvents("192.0.2.1", at(0), at(4), 2)),
		"fewer events than asked for": second(index.SourceEvents("192.0.2.1", at(0), at(2), 3)),
		"unknown source":              second(index.SourceEvents("192.0.2.9", at(0), at(9), 1)),
		"nothing asked for":           second(index.SourceEvents("192.0.2.1", at(0), at(9), 0)),
		"over the sample limit":       second(index.SourceEvents("192.0.2.1", at(0), at(9), AnalysisLimit+1)),
	} {
		if got {
			t.Error(name)
		}
	}
	insert(5, "192.0.2.2") // evicts the event at 0
	if second(index.SourceEvents("192.0.2.1", at(0), at(4), 3)) {
		t.Fatal("an evicted event was not missed")
	}
}

func second(_ []Summary, ok bool) bool { return ok }
