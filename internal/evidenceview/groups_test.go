package evidenceview

import (
	"slices"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

func visit(id, source, severity string, minute int, rules ...string) Session {
	at := actorEpoch.Add(time.Duration(minute) * time.Minute).Format(time.RFC3339Nano)
	return Session{ID: id, Source: source, FirstSeen: at, LastSeen: at, EventCount: 1, MaxSeverity: severity, RuleIDs: rules,
		SensorKinds: []string{"http"}, ClassificationCounts: map[string]int{"interaction": 1}, Actor: Actor{Assessment: AssessmentInconclusive}}
}

func TestGroupVisitsByCountsVisitorsAndVisits(t *testing.T) {
	person := visit("person", "v5", "", 7)
	person.Actor.Assessment = AssessmentHuman
	quiet := visit("quiet", "v1", "", 8)
	sessions := []Session{
		visit("a", "v1", "critical", 1, "COR-008", "HT-001"), visit("b", "v1", "critical", 2, "HT-001"),
		visit("c", "v2", "critical", 3, "AGT-001", "HT-001"), visit("d", "v3", "high", 4, "PI-001"), visit("e", "v4", "low", 5, "LLM-001"),
		person, quiet, visit("before", "v9", "critical", -90, "HT-001"), visit("after", "v9", "critical", 90, "HT-001"),
	}
	got := GroupVisitsBy(sessions, actorEpoch, actorEpoch.Add(time.Hour))
	if got.Visits != 7 || got.Visitors != 5 || got.Ungrouped != (Unmatched{Visitors: 2, Visits: 2}) || got.Note == "" {
		t.Fatalf("%+v", got)
	}
	want := []struct {
		code                  string
		visitors, visits, new int
		examples              []string
	}{
		{"planted_credential_reused", 1, 1, 1, []string{"a"}},
		{"planted_credential_returned", 2, 3, 1, []string{"c", "b"}},
		{"planted_instruction_followed", 1, 1, 0, []string{"c"}},
		{"rule:PI-001", 1, 1, 1, []string{"d"}},
		{"reads_as_person", 1, 1, 1, []string{"person"}},
	}
	if len(got.Groups) != len(want) {
		t.Fatalf("%d groups: %+v", len(got.Groups), got.Groups)
	}
	for i, w := range want {
		g, ids := got.Groups[i], []string{}
		for _, e := range g.Examples {
			ids = append(ids, e.ID)
		}
		if g.Code != w.code || g.Visitors != w.visitors || g.Visits != w.visits || g.NewVisitors != w.new || g.Label == "" || !slices.Equal(ids, w.examples) {
			t.Errorf("%d: %+v (examples %v), want %+v", i, g, ids, w)
		}
		match, ok := InGroup(g.Code)
		if !ok {
			t.Fatalf("%s is not a group", g.Code)
		}
		n := 0
		for _, s := range sessions {
			if s.InWindow(actorEpoch, actorEpoch.Add(time.Hour)) && match(&s) {
				n++
			}
		}
		if n != g.Visits {
			t.Errorf("%s: filter keeps %d of %d", g.Code, n, g.Visits)
		}
	}
	for _, code := range []string{"", "rule:", "rule:LLM-001", "rule:HT-001", "rule:COR-005", "unknown"} {
		if _, ok := InGroup(code); ok {
			t.Errorf("%q names a group", code)
		}
	}
	counts := got.CountsOnly()
	if !counts.ExamplesWithheld || len(counts.Groups[0].Examples) != 0 || counts.Groups[0].Visitors != 1 || got.ExamplesWithheld || len(got.Groups[0].Examples) != 1 {
		t.Errorf("counts only: %+v, from %+v", counts, got)
	}
	if empty := GroupVisitsBy(nil, actorEpoch, actorEpoch); empty.Groups == nil || len(empty.Groups) != 0 {
		t.Fatalf("%+v", empty)
	}
}

func TestWindowCoverage(t *testing.T) {
	until := actorEpoch
	since := until.Add(-24 * time.Hour)
	at := func(hours int) string { return until.Add(-time.Duration(hours) * time.Hour).Format(time.RFC3339Nano) }
	stats := func(events int, hours int, history string) evidenceindex.Stats {
		return evidenceindex.Stats{Events: events, Capacity: 100, Oldest: at(hours), History: history}
	}
	for _, tc := range []struct {
		name          string
		stats         evidenceindex.Stats
		sampleHours   int // oldest sampled event; 0 means the sample holds the whole index
		index, sample string
		limits        [2]string
	}{
		{"new deployment", stats(5, 3, "complete"), 0, WindowFull, WindowFull, [2]string{"", ""}},
		{"events limit", stats(100, 3, "truncated"), 0, WindowPartial, WindowPartial, [2]string{LimitIndexEvents, LimitIndexEvents}},
		{"byte budget", stats(60, 30, "truncated"), 0, WindowFull, WindowFull, [2]string{LimitIndexBytes, LimitIndexBytes}},
		{"sample shorter than window", stats(60, 48, "truncated"), 10, WindowFull, WindowPartial, [2]string{LimitIndexBytes, LimitSample}},
		{"sample reaches past window", stats(60, 48, "complete"), 30, WindowFull, WindowFull, [2]string{"", LimitSample}},
		{"unavailable", stats(60, 48, "unavailable"), 0, WindowUnknown, WindowUnknown, [2]string{LimitUnverifiable, LimitUnverifiable}},
		{"unavailable and short sample", stats(60, 48, "unavailable"), 10, WindowUnknown, WindowPartial, [2]string{LimitUnverifiable, LimitSample}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := evidenceindex.Snapshot{Index: tc.stats, Events: []evidenceindex.Summary{{Time: tc.stats.Oldest}}}
			if tc.sampleHours > 0 {
				sample.Truncated, sample.Events = true, []evidenceindex.Summary{{Time: at(1)}, {Time: at(tc.sampleHours)}}
			}
			index, sampled := IndexCoverage(tc.stats, since, until), SampleCoverage(sample, since, until)
			if index.Status != tc.index || sampled.Status != tc.sample || index.LimitedBy != tc.limits[0] || sampled.LimitedBy != tc.limits[1] {
				t.Fatalf("index %+v, sample %+v", index, sampled)
			}
			if sampled.OldestReadable != sample.Events[len(sample.Events)-1].Time {
				t.Fatalf("oldest readable %s", sampled.OldestReadable)
			}
		})
	}
}
