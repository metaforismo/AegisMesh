package visitormemory

import (
	"slices"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// LimitNetworks: new addresses of a crowded IPv6 /64 were left out.
const LimitNetworks = "ipv6_network_limit"

// Period is what an address did in part of what is remembered. Visits are
// whole: one that began before the period counts with all its events.
type Period struct {
	Source      string
	FirstSeen   string
	LastSeen    string
	Events      int
	Visits      int
	MaxSeverity string
	RuleIDs     []string
	// Approximate: some of its visits are only remembered as a sum, which may
	// include visits from before the period.
	Approximate bool
}

type match = func(*evidenceview.Session) bool

type periodSum struct {
	first, last    int64
	events, visits int
	severity       int
	rules          uint64
}

func (p *periodSum) add(first, last int64, events, visits, rank int, rules uint64) {
	if p.visits == 0 || first < p.first {
		p.first = first
	}
	p.last = max(p.last, last)
	p.events, p.visits, p.severity, p.rules = p.events+events, p.visits+visits, max(p.severity, rank), p.rules|rules
}

func (s *source) period(p periodSum, approximate bool) Period {
	return Period{
		Source: s.Key, FirstSeen: format(p.first), LastSeen: format(p.last), Events: p.events, Visits: p.visits,
		MaxSeverity: severity[p.severity], RuleIDs: knownRules(names(s.Rules, p.rules)), Approximate: approximate,
	}
}

// facts is what tests are asked about: the rules, the severity and the reading
// of a visit. The rest of a session is not remembered.
func (s *source) facts(v *visit) *evidenceview.Session {
	out := &evidenceview.Session{MaxSeverity: severity[v.Severity], RuleIDs: names(s.Rules, v.Rules)}
	if v.assessed() {
		out.Actor.Assessment = readings[v.Reading]
	}
	return out
}

// tell applies a test to a visit. known is false when the reading of the visit
// is not remembered and would decide it.
func tell(test match, visit *evidenceview.Session) (matches, known bool) {
	matches = test(visit)
	if visit.Actor.Assessment != "" {
		return matches, true
	}
	defer func() { visit.Actor.Assessment = "" }()
	for _, reading := range readings {
		if visit.Actor.Assessment = reading; reading != "" && test(visit) != matches {
			return false, false
		}
	}
	return matches, true
}

// Between lists the addresses with a visit in [from, to), by address. With a
// test only visits that pass count. The second result lists the addresses for
// which that cannot be told: their visits are no longer listed one by one, or
// were never read. Visits that begin at open or later are the caller's to
// judge, who still has their events.
func (m *Memory) Between(from, to, open time.Time, test func(*evidenceview.Session) bool) ([]Period, []string) {
	out, undecided := []Period{}, []string{}
	if m.none() {
		return out, undecided
	}
	since, until, opened := from.UnixNano(), to.UnixNano(), open.UnixNano()
	for _, s := range m.all() {
		if s.Last < since || s.First >= until {
			continue
		}
		sum, unsure := periodSum{}, false
		for i := range s.Visits {
			v := &s.Visits[i]
			if v.End < since || v.Start >= until {
				continue
			}
			if test != nil {
				matches, known := tell(test, s.facts(v))
				unsure = unsure || !known && v.Start < opened
				if !matches {
					continue
				}
			}
			sum.add(v.Start, v.End, v.Events, 1, v.Severity, v.Rules)
		}
		folded := s.Older != nil && s.Older.End >= since
		if folded && test == nil {
			listed := 0
			for i := range s.Visits {
				listed += s.Visits[i].Events
			}
			sum.add(max(s.First, min(since, s.Older.End)), s.Older.End, max(0, s.Events-listed), s.Older.Visits, s.Severity, 1<<len(s.Rules)-1)
		}
		switch {
		case sum.visits > 0:
			out = append(out, s.period(sum, folded))
		case unsure || folded && test != nil:
			undecided = append(undecided, s.Key)
		}
	}
	slices.SortFunc(out, func(a, b Period) int { return strings.Compare(a.Source, b.Source) })
	slices.Sort(undecided)
	return out, undecided
}

// Count counts, for each test (nil accepts everything), the addresses and
// visits of [from, to) that pass it. atHand has the visits per address the
// caller counted itself from events; an address not remembered counts with
// those. It returns nil without a memory.
func (m *Memory) Count(from, to, open time.Time, tests []func(*evidenceview.Session) bool, atHand []map[string]int) []*evidenceview.WindowCount {
	if m.none() {
		return nil
	}
	out := make([]*evidenceview.WindowCount, len(tests))
	for i := range out {
		out[i] = &evidenceview.WindowCount{}
	}
	since, until, opened := from.UnixNano(), to.UnixNano(), open.UnixNano()
	remembered := map[string]bool{}
	visits, unsure := make([]int, len(tests)), make([]bool, len(tests))
	for _, s := range m.all() {
		if s.Last < since || s.First >= until {
			continue
		}
		remembered[s.Key] = true
		clear(visits)
		clear(unsure)
		for i := range s.Visits {
			v := &s.Visits[i]
			if v.End < since || v.Start >= until {
				continue
			}
			visit := s.facts(v)
			for t, test := range tests {
				if test == nil {
					visits[t]++
					continue
				}
				matches, known := tell(test, visit)
				if matches {
					visits[t]++
				}
				unsure[t] = unsure[t] || !known && v.Start < opened
			}
		}
		for t, test := range tests {
			if s.Older != nil && s.Older.End >= since {
				if test == nil {
					visits[t] += s.Older.Visits
				} else {
					unsure[t] = true
				}
			}
			n := max(visits[t], atHand[t][s.Key])
			if n > 0 {
				out[t].Visitors++
				out[t].Visits += n
			} else if unsure[t] {
				out[t].Undecided++
			}
		}
	}
	for t, sources := range atHand {
		for source, n := range sources {
			if !remembered[source] {
				out[t].Visitors++
				out[t].Visits += n
			}
		}
	}
	return out
}

// Whose lists every address remembered to have made the steps of a campaign.
func (m *Memory) Whose(campaign string) []Period {
	out := []Period{}
	id, ok := strings.CutPrefix(campaign, campaignPrefix)
	if !ok || m.none() {
		return out
	}
	for _, s := range m.all() {
		sum := periodSum{}
		if s.Older != nil {
			for _, f := range s.Older.Folds {
				if f.Campaign == id {
					sum.add(f.Start, f.End, f.Events, f.Visits, f.Severity, f.Rules)
				}
			}
		}
		for i := range s.Visits {
			if v := &s.Visits[i]; v.assessed() && v.Campaign == id {
				sum.add(v.Start, v.End, v.Events, 1, v.Severity, v.Rules)
			}
		}
		if sum.visits > 0 {
			out = append(out, s.period(sum, false))
		}
	}
	slices.SortFunc(out, func(a, b Period) int { return strings.Compare(a.Source, b.Source) })
	return out
}

// Reach returns since when Between misses no address, and what keeps it from
// reaching further back. ok is false without a memory.
func (m *Memory) Reach(now time.Time) (since time.Time, limitedBy string, ok bool) {
	if m.none() {
		return time.Time{}, "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	at, why := m.reach(now)
	for _, refused := range m.refused {
		if refused > at {
			at, why = refused, LimitNetworks
		}
	}
	return time.Unix(0, at).UTC(), why, true
}
