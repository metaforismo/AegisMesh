package visitormemory

import (
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/demoseed"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

func seedEvents(tb testing.TB, name string, anchor time.Time) []event.Envelope {
	tb.Helper()
	cfg, err := demoseed.Config(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	enabled := true
	cfg.Correlation.Enabled = &enabled
	profile, err := demoseed.Lookup(name)
	if err != nil {
		tb.Fatal(err)
	}
	out := []event.Envelope{}
	if _, err := demoseed.Generate(profile, cfg, anchor, func(e event.Envelope) error { out = append(out, e); return nil }); err != nil {
		tb.Fatal(err)
	}
	return out
}

// TestSeedsMatchFullComputation compares the memory with a computation over
// every stored event of both demo histories: counted live with an orderly
// restart and a crash on the way, and rebuilt from the stored evidence.
func TestSeedsMatchFullComputation(t *testing.T) {
	for _, name := range demoseed.Names() {
		t.Run(name, func(t *testing.T) {
			if (testing.Short() || raceEnabled) && name == demoseed.Large {
				t.Skip("large history: run without the race detector")
			}
			anchor := start.Add(7 * day)
			events := seedEvents(t, name, anchor)
			n := newNode(t)
			n.segment = 4 << 20
			n.stop()
			n.now = events[0].Time
			n.start()
			for i, e := range events {
				n.append(e)
				n.now = e.Time
				switch {
				case i == len(events)/3:
					n.stop()
					n.start()
				case i == 2*len(events)/3:
					if err := n.memory.save(n.now, false); err != nil {
						t.Fatal(err)
					}
				case i == 2*len(events)/3+500:
					if err := n.store.Flush(); err != nil {
						t.Fatal(err)
					}
					n.crash()
					n.start()
				case i%2000 == 0:
					n.memory.Tick(n.now)
				}
			}
			n.now = anchor.Add(day)
			n.memory.Tick(n.now)
			stored := n.stored()
			if len(stored) != len(events) {
				t.Fatalf("stored %d of %d events", len(stored), len(events))
			}
			n.check(stored)
			n.stop()

			if _, err := Remove(n.state()); err != nil {
				t.Fatal(err)
			}
			n.start()
			n.check(stored)
			report(t, n, stored)
		})
	}
}

// report logs what the analysis sample alone would have said.
func report(t *testing.T, n *node, stored []evidenceindex.Summary) {
	want := recompute(stored)
	sample := n.index.Analysis()
	sessions := evidenceview.Sessions("default", sample.Events)
	firsts := map[string]string{}
	for i := range sessions {
		if s := &sessions[i]; firsts[s.Source] == "" || s.FirstSeen < firsts[s.Source] {
			firsts[s.Source] = s.FirstSeen
		}
	}
	late := 0
	for source, first := range firsts {
		if want.sources[source].FirstSeen < first {
			late++
		}
	}
	t.Logf("stored: %d events, %d addresses, %d campaigns; sample: %d events, %d addresses (%d with a first sighting that is too late), %d campaigns; memory: %d addresses, %d campaigns",
		len(stored), len(want.sources), len(want.campaigns), len(sample.Events), len(firsts), late, len(evidenceview.Campaigns("default", sessions).Campaigns),
		len(n.memory.Sources()), len(n.memory.Campaigns().List))
}
