package console

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// memoryLimits say in plain words what limits the visitor memory. A period that
// begins where the first stored event does is complete and needs none.
var memoryLimits = map[string]string{
	visitormemory.LimitStart:     "the visitor memory began counting then",
	visitormemory.LimitGap:       "some events stored before then were not counted by the visitor memory",
	visitormemory.LimitEvictions: "the visitor memory is full and has dropped addresses last seen before then",
	visitormemory.LimitAge:       "the visitor memory forgets addresses after its age limit",
	visitormemory.LimitNetworks:  "the visitor memory left out some new addresses of crowded IPv6 networks",
}

// eventPeriod says how far back the events reach that can be opened. since is
// zero for everything retained.
func eventPeriod(stats evidenceindex.Stats, since, until time.Time) evidenceview.Period {
	return evidenceview.EventPeriod(evidenceview.IndexCoverage(stats, since, until), since, until)
}

// addressPeriod is the same for addresses, which the visitor memory can know
// for longer than their events.
func (s *Server) addressPeriod(since, until time.Time) evidenceview.Period {
	const what = "Addresses last seen"
	events := eventPeriod(s.index.Stats(), since, until)
	if events.Complete {
		return events
	}
	reach, why, ok := s.memory.Reach(until)
	if oldest, err := time.Parse(time.RFC3339Nano, events.CoversSince); !ok || err == nil && oldest.Before(reach) {
		events.Note = strings.Replace(events.Note, "Events", what, 1)
		return events
	}
	if status := s.memory.Status(until); why == visitormemory.LimitStart && status.FromEvidence && status.UnreadableRecords == 0 {
		why = "" // it began with the first event stored here
	}
	return evidenceview.NewPeriod(since, until, reach, why, what, memoryLimits[why])
}

// windowAddress is one address with a visit in a window.
type windowAddress struct {
	source, severity string
	// remembered holds its figures when the index does not reach the whole
	// window; indexed reports that events of it can still be opened.
	remembered *visitormemory.Period
	indexed    bool
}

// windowAddresses lists the addresses with a visit in [from, now), each once, by
// source key, from everything the console knows: the index, and where that does
// not reach the visitor memory. Every count of the addresses of a window and
// every address file comes from here.
func (s *Server) windowAddresses(from, now time.Time) []windowAddress {
	byKey := map[string]*windowAddress{}
	for _, source := range s.index.Sources(from, now) {
		byKey[source.Source] = &windowAddress{source: source.Source, severity: source.MaxSeverity, indexed: true}
	}
	if !eventPeriod(s.index.Stats(), from, now).Complete {
		remembered, _ := s.memory.Between(from, now, now, nil)
		for i := range remembered {
			p := &remembered[i]
			a := byKey[p.Source]
			if a == nil {
				a = &windowAddress{source: p.Source}
				byKey[p.Source] = a
			}
			a.remembered = p
			if evidenceindex.Rank(p.MaxSeverity) > evidenceindex.Rank(a.severity) {
				a.severity = p.MaxSeverity
			}
		}
	}
	out := make([]windowAddress, 0, len(byKey))
	for _, a := range byKey {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b windowAddress) int { return cmp.Compare(a.source, b.source) })
	return out
}

func (s *Server) windowVisitors(from, now time.Time) evidenceview.WindowVisitors {
	addresses := s.windowAddresses(from, now)
	out := evidenceview.WindowVisitors{Total: len(addresses), BySeverity: evidenceview.NewSeverityCounts(), Period: s.addressPeriod(from, now)}
	names := make([]string, len(addresses))
	for i, a := range addresses {
		names[i] = a.source
		evidenceview.CountSeverity(out.BySeverity, a.severity)
		if !a.indexed {
			out.OnlyRemembered++
		}
	}
	out.Local = evidenceview.CountLocal(names)
	return out
}

// beyond lets visit groups count what the events at hand do not reach.
func (s *Server) beyond(analysis *analysisResult, from, now time.Time) evidenceview.Beyond {
	out := evidenceview.Beyond{Seen: func(sources []string) []string { return s.seenBefore(sources, from) }}
	if events := eventPeriod(analysis.snapshot.Index, from, now); !events.Complete {
		s.remember(analysis)
		oldest, _ := time.Parse(time.RFC3339Nano, analysis.snapshot.Index.Oldest)
		out.Whole = func(tests []func(*evidenceview.Session) bool, atHand []map[string]int) []*evidenceview.WindowCount {
			return s.memory.Count(from, now, oldest, tests, atHand)
		}
	}
	return out
}
