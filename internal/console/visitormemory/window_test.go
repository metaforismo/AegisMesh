package visitormemory

import (
	"slices"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

func bySource(periods []Period) map[string]Period {
	out := map[string]Period{}
	for _, p := range periods {
		out[p.Source] = p
	}
	return out
}

// TestBetweenCountsOnlyThePeriod: an address counts with the visits it made in
// the period, and one that came only before or after it does not count.
func TestBetweenCountsOnlyThePeriod(t *testing.T) {
	m := alone(nil)
	at := start
	for _, e := range []evidenceindex.Summary{
		seen(at, "192.0.2.1", "HT-001"),
		seen(at.Add(3*day), "192.0.2.1", "PRB-001"), seen(at.Add(3*day+time.Minute), "192.0.2.1", "PRB-001"),
		seen(at, "192.0.2.2"),
		seen(at.Add(5*day), "192.0.2.3", "HT-001"),
		// Straddles the start.
		seen(at.Add(2*day-time.Minute), "192.0.2.4"), seen(at.Add(2*day+time.Minute), "192.0.2.4"),
	} {
		m.Record(e, Position{})
	}
	got, undecided := m.Between(at.Add(2*day), at.Add(4*day), at.Add(4*day), nil)
	if len(got) != 2 || len(undecided) != 0 {
		t.Fatalf("%+v, %v", got, undecided)
	}
	one, four := got[0], got[1]
	if one.Source != "192.0.2.1" || one.Events != 2 || one.Visits != 1 || !slices.Equal(one.RuleIDs, []string{"PRB-001"}) || one.FirstSeen != format(at.Add(3*day).UnixNano()) || one.Approximate {
		t.Errorf("%+v", one)
	}
	if four.Source != "192.0.2.4" || four.Events != 2 || four.FirstSeen != format(at.Add(2*day-time.Minute).UnixNano()) {
		t.Errorf("%+v", four)
	}

	replay := func(v *evidenceview.Session) bool { return slices.Contains(v.RuleIDs, "HT-001") }
	if got, undecided = m.Between(at, at.Add(6*day), at.Add(6*day), replay); len(got) != 2 || got[0].Events != 1 || len(undecided) != 0 {
		t.Errorf("%+v, %v", got, undecided)
	}
	// No visit was read here, so a question about readings has no answer.
	agent := func(v *evidenceview.Session) bool { return v.Actor.Assessment == evidenceview.AssessmentAgent }
	if got, undecided = m.Between(at, at.Add(6*day), at.Add(4*day), agent); len(got) != 0 || !slices.Equal(undecided, []string{"192.0.2.1", "192.0.2.2", "192.0.2.4"}) {
		t.Errorf("%+v, %v", got, undecided)
	}
	counts := m.Count(at, at.Add(6*day), at.Add(4*day), []func(*evidenceview.Session) bool{nil, replay, agent}, []map[string]int{{"192.0.2.9": 2}, {}, {"192.0.2.4": 1}})
	if *counts[0] != (evidenceview.WindowCount{Visitors: 5, Visits: 7}) || *counts[1] != (evidenceview.WindowCount{Visitors: 2, Visits: 2}) || *counts[2] != (evidenceview.WindowCount{Visitors: 1, Visits: 1, Undecided: 2}) {
		t.Errorf("%+v %+v %+v", counts[0], counts[1], counts[2])
	}
}

// TestBetweenWithFoldedVisits: visits that are only remembered as a sum count
// for the period, and whether they pass a test is left open.
func TestBetweenWithFoldedVisits(t *testing.T) {
	m := alone(nil)
	for i := range 40 {
		m.Record(seen(start.Add(time.Duration(i)*time.Hour), "192.0.2.1", "PRB-001"), Position{})
	}
	to := start.Add(3 * day)
	got, undecided := m.Between(start, to, to, nil)
	if len(got) != 1 || got[0].Visits != 40 || got[0].Events != 40 || !got[0].Approximate || got[0].FirstSeen != format(start.UnixNano()) || len(undecided) != 0 {
		t.Fatalf("%+v, %v", got, undecided)
	}
	replay := func(v *evidenceview.Session) bool { return slices.Contains(v.RuleIDs, "HT-001") }
	if got, undecided = m.Between(start, to, to, replay); len(got) != 0 || len(undecided) != 1 {
		t.Errorf("%+v, %v", got, undecided)
	}
	// Once the sum lies before the period the listed visits answer alone.
	if got, undecided = m.Between(start.Add(36*time.Hour), to, to, replay); len(got) != 0 || len(undecided) != 0 {
		t.Errorf("%+v, %v", got, undecided)
	}
}

// TestReachNamesTheLatestLoss: what was dropped or left out bounds the period
// that is complete, and a memory that is off answers nothing.
func TestReachNamesTheLatestLoss(t *testing.T) {
	bounds := defaultLimits
	bounds.sources = 2
	m := alone(&bounds)
	for i := range 4 {
		m.Record(seen(start.Add(time.Duration(i)*time.Hour), address(i)), Position{})
	}
	since, why, ok := m.Reach(start.Add(5 * time.Hour))
	if !ok || why != LimitEvictions || since.Before(start.Add(time.Hour)) {
		t.Fatal(since, why, ok)
	}
	var off *Memory
	if _, _, ok := off.Reach(start); ok {
		t.Fatal("a memory that is off reaches somewhere")
	}
	if got, undecided := off.Between(start, start, start, nil); len(got)+len(undecided) != 0 || off.Count(start, start, start, nil, nil) != nil || len(off.Whose("cmp_000000000000")) != 0 {
		t.Fatal("a memory that is off answers")
	}
}

// TestWhoseAddsUpToTheCampaign: the addresses behind a remembered campaign.
func TestWhoseAddsUpToTheCampaign(t *testing.T) {
	m := alone(nil)
	events := []evidenceindex.Summary{}
	for _, e := range seedEvents(t, "small", start.Add(7*day)) {
		summary, _, _ := evidenceindex.Project(e)
		events = append(events, summary)
	}
	for _, e := range events {
		m.Record(e, Position{})
	}
	m.AssessFrom(evidenceview.Sessions("default", reversed(events)))
	campaigns := m.Campaigns().List
	if len(campaigns) == 0 {
		t.Fatal("fixture: no campaign")
	}
	for _, c := range campaigns {
		visits, counted := 0, 0
		whose := m.Whose(c.ID)
		for _, p := range whose {
			visits, counted = visits+p.Visits, counted+p.Events
		}
		if len(whose) != c.Sources || visits != c.Visits || counted != c.Events {
			t.Errorf("%s: %d addresses, %d visits, %d events of %+v", c.ID, len(whose), visits, counted, c)
		}
	}
}

func reversed(events []evidenceindex.Summary) []evidenceindex.Summary {
	out := slices.Clone(events)
	slices.Reverse(out)
	return out
}
