package evidenceview

import (
	"cmp"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

// GroupVisits is how many representative visits each group carries.
const GroupVisits = 3

// RuleGroupPrefix starts the code of a group that is one catalog rule.
const RuleGroupPrefix = "rule:"

// GroupCanaryTouched is the group of visits that called a decoy tool. Unlike
// the others it is not told by rules or the reading of a visit.
const GroupCanaryTouched = "canary_touched"

// GroupsNote is included verbatim wherever visit groups are reported.
const GroupsNote = "Counts are distinct source keys and their visits, from the events still at hand; whole_window, where it is not null, adds the visits that are only remembered. A visitor can be in several groups. Observations, not incidents or identities."

// VisitGroup counts the visits of one window that share one thing they did.
type VisitGroup struct {
	// Code is stable: a fixed word, or rule:<ID> for a severe catalog rule.
	Code  string `json:"code"`
	Label string `json:"label"`
	// RuleID is the catalog rule that defines the group, or "".
	RuleID string `json:"rule_id"`
	// Visitors counts distinct source keys and Visits their visits.
	Visitors int `json:"visitors"`
	Visits   int `json:"visits"`
	// NewVisitors counts the visitors no earlier group in the list has. It says
	// nothing about earlier visits; Seen does.
	NewVisitors int `json:"new_visitors"`
	// Seen splits Visitors by whether they came before the window, or is null
	// where no visitor memory was asked.
	Seen *SeenCounts `json:"seen"`
	// Local counts the visitors that are not on the Internet.
	Local LocalVisitors `json:"local"`
	// WholeWindow counts the group over the whole window when Visitors and
	// Visits, which cover the events still at hand, do not reach it; else null.
	WholeWindow *WindowCount `json:"whole_window"`
	LastSeen    string       `json:"last_seen"`
	// Examples are at most GroupVisits visits of different visitors to start
	// from, preferring visitors and shapes no earlier group showed.
	Examples []VisitSummary `json:"examples"`
}

// WindowCount is a figure the visitor memory completes.
type WindowCount struct {
	Visitors int `json:"visitors"`
	Visits   int `json:"visits"`
	// Undecided counts further visitors for which it cannot be told, because
	// their older visits are no longer known one by one.
	Undecided int `json:"undecided"`
}

// Beyond supplies what the events at hand cannot tell; either may be nil.
type Beyond struct {
	// Seen returns a code for each address; see SeenCounts.Add.
	Seen func(sources []string) []string
	// Whole counts each of several sets of visits over the whole window. A set
	// is given as its test, nil for every visit, and as the visits at hand per
	// source. It returns nil where nothing can be added.
	Whole func(tests []func(*Session) bool, atHand []map[string]int) []*WindowCount
}

// SeenCounts splits visitors by whether they were seen before the window
// began. The three add up to the visitors counted.
type SeenCounts struct {
	FirstTime int `json:"first_time"`
	Before    int `json:"before"`
	// Unknown: no earlier visit is remembered, but the memory does not reach
	// far enough back to rule one out.
	Unknown int `json:"unknown"`
}

// Add counts one visitor by its code: first_time, before, or anything else.
func (c *SeenCounts) Add(seen string) {
	switch seen {
	case "first_time":
		c.FirstTime++
	case "before":
		c.Before++
	default:
		c.Unknown++
	}
}

// VisitSummary is a session without its cadence and signal list, under the
// same field names.
type VisitSummary struct {
	ID                   string         `json:"id"`
	Source               string         `json:"source"`
	Locality             string         `json:"locality"` // see peeraddr.Locality
	FirstSeen            string         `json:"first_seen"`
	LastSeen             string         `json:"last_seen"`
	DurationMS           float64        `json:"duration_ms"`
	EventCount           int            `json:"event_count"`
	Sensors              []string       `json:"sensors"`
	SensorKinds          []string       `json:"sensor_kinds"`
	ClassificationCounts map[string]int `json:"classification_counts"`
	RuleIDs              []string       `json:"rule_ids"`
	MaxSeverity          string         `json:"max_severity"`
	CampaignID           *string        `json:"campaign_id"`
	Actor                Reading        `json:"actor"`
	// Seen says, in visit groups, whether the visitor came before the window:
	// first_time, before or unknown. Empty elsewhere.
	Seen string `json:"seen,omitempty"`
}

// Reading is an actor assessment without the signal list.
type Reading struct {
	Assessment string   `json:"assessment"`
	Summary    string   `json:"summary"`
	Basis      []string `json:"basis"`
	// Mixed is as in Actor.
	Mixed bool `json:"mixed"`
}

// Brief returns the session's summary form.
func (s *Session) Brief() VisitSummary {
	return VisitSummary{
		ID: s.ID, Source: s.Source, Locality: s.Locality, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen, DurationMS: s.DurationMS, EventCount: s.EventCount,
		Sensors: s.Sensors, SensorKinds: s.SensorKinds, ClassificationCounts: s.ClassificationCounts, RuleIDs: s.RuleIDs,
		MaxSeverity: s.MaxSeverity, CampaignID: s.CampaignID,
		Actor: Reading{Assessment: s.Actor.Assessment, Summary: s.Actor.Summary, Basis: s.Actor.Basis, Mixed: s.Actor.Mixed},
	}
}

// Unmatched counts the visits no group describes.
type Unmatched struct {
	Visitors int `json:"visitors"`
	Visits   int `json:"visits"`
}

// VisitGroups is the grouping of one window. Every number is computed over
// all sampled visits of the window, never over a page of them.
type VisitGroups struct {
	Visitors int `json:"visitors"`
	Visits   int `json:"visits"`
	// Seen splits Visitors by whether they came before the window, or is null.
	Seen *SeenCounts `json:"seen"`
	// Local counts the visitors that are not on the Internet; WholeWindow is as
	// in VisitGroup.
	Local       LocalVisitors `json:"local"`
	WholeWindow *WindowCount  `json:"whole_window"`
	Groups      []VisitGroup  `json:"groups"`
	// Ungrouped counts visits in no group; its visitors may be in one
	// through another visit.
	Ungrouped Unmatched `json:"ungrouped"`
	// ExamplesWithheld is true when example visits exist but the caller may
	// not read evidence; Note then says so.
	ExamplesWithheld bool   `json:"examples_withheld"`
	Note             string `json:"note"`
}

// CountsOnly returns the groups without anything that points at a visitor, for
// a caller that may not read evidence. The receiver is not changed.
func (g VisitGroups) CountsOnly() VisitGroups {
	groups := make([]VisitGroup, len(g.Groups))
	for i, group := range g.Groups {
		group.Examples, group.LastSeen = []VisitSummary{}, ""
		groups[i] = group
	}
	g.Groups, g.ExamplesWithheld = groups, true
	g.Note += " Example visits are left out: this role does not grant evidence.read."
	return g
}

type groupRule struct {
	code, label, rule string
	match             func(*Session) bool
}

func (s *Session) ruled(id string) bool { return slices.Contains(s.RuleIDs, id) }

func byRule(code, label, id string) groupRule {
	return groupRule{code, label, id, func(s *Session) bool { return s.ruled(id) }}
}

// Groups with words of their own, most telling first. Rules that are high or
// critical and not named here follow as rule:<ID>; laterGroups close the list.
var (
	namedGroups = []groupRule{
		byRule("planted_credential_reused", "Planted credential used on another decoy", "COR-008"),
		byRule("planted_credential_returned", "Planted credential sent back", "HT-001"),
		byRule("planted_instruction_followed", "Planted instruction followed", "AGT-001"),
		byRule("many_credentials_tried", "Many different credentials tried", "COR-007"),
		byRule("credential_collection", "Requests consistent with collecting credentials", "EXF-001"),
	}
	laterGroups = []groupRule{
		{"reads_as_person", "Reads as a person", "", func(s *Session) bool { return s.Actor.Assessment == AssessmentHuman }},
		{GroupCanaryTouched, "Decoy tool called", "", func(s *Session) bool { return s.ClassificationCounts["canary_invocation"] > 0 }},
	}
)

// severeRule returns the group of a high or critical catalog rule that has
// no named group.
func severeRule(id string) (groupRule, bool) {
	rule, ok := rulecatalog.Lookup(id)
	if !ok || evidenceindex.Rank(rule.Severity) < evidenceindex.Rank("high") ||
		slices.ContainsFunc(namedGroups, func(g groupRule) bool { return g.rule == id }) {
		return groupRule{}, false
	}
	return byRule(RuleGroupPrefix+id, rule.Summary, id), true
}

// InGroup returns the membership test of a group code, or false for a code
// that cannot name a group.
func InGroup(code string) (func(*Session) bool, bool) {
	for _, group := range slices.Concat(namedGroups, laterGroups) {
		if group.code == code {
			return group.match, true
		}
	}
	if id, ok := strings.CutPrefix(code, RuleGroupPrefix); ok {
		if group, ok := severeRule(id); ok {
			return group.match, true
		}
	}
	return nil, false
}

// GroupVisitsBy groups the visits that have any part in [since, until].
func GroupVisitsBy(sessions []Session, since, until time.Time) VisitGroups {
	return GroupVisitsSeen(sessions, since, until, Beyond{})
}

// GroupVisitsSeen is GroupVisitsBy with what is known beyond the visits given.
// A group with visits only there has no examples and counts no visitors itself.
func GroupVisitsSeen(sessions []Session, since, until time.Time, beyond Beyond) VisitGroups {
	visits := make([]*Session, 0, len(sessions)) // sessions are large; never copied here
	everyone := map[string]int{}
	for i := range sessions {
		if sessions[i].InWindow(since, until) {
			visits = append(visits, &sessions[i])
			everyone[sessions[i].Source]++
		}
	}
	rankVisits(visits)
	all := slices.Sorted(maps.Keys(everyone))
	out := VisitGroups{Visits: len(visits), Visitors: len(all), Local: CountLocal(all), Groups: []VisitGroup{}, Note: GroupsNote}
	codes := map[string]string{}
	count := func(sources map[string]int) *SeenCounts {
		if beyond.Seen == nil {
			return nil
		}
		counts := &SeenCounts{}
		for source := range sources {
			counts.Add(codes[source])
		}
		return counts
	}
	if beyond.Seen != nil {
		for i, code := range beyond.Seen(all) {
			codes[all[i]] = code
		}
	}
	out.Seen = count(everyone)

	rules := slices.Concat(namedGroups, severeGroups(), laterGroups)
	members, sources := make([][]*Session, len(rules)), make([]map[string]int, len(rules))
	matched := map[string]bool{}
	for i, group := range rules {
		sources[i] = map[string]int{}
		for _, s := range visits {
			if group.match(s) {
				members[i] = append(members[i], s)
				sources[i][s.Source]++
				matched[s.ID] = true
			}
		}
	}
	whole := make([]*WindowCount, len(rules)+1)
	if beyond.Whole != nil {
		tests := []func(*Session) bool{nil}
		for _, group := range rules {
			tests = append(tests, group.match)
		}
		if counts := beyond.Whole(tests, append([]map[string]int{everyone}, sources...)); len(counts) == len(whole) {
			whole = counts
		}
	}
	out.WholeWindow = whole[0]

	counted, shown := map[string]bool{}, map[string]bool{}
	for i, group := range rules {
		window := whole[i+1]
		if group.code == GroupCanaryTouched {
			window = nil // the memory does not know it of a visit
		}
		if len(members[i]) == 0 && (window == nil || window.Visitors == 0) {
			continue
		}
		g := VisitGroup{
			Code: group.code, Label: group.label, RuleID: group.rule, Visitors: len(sources[i]), Visits: len(members[i]),
			Seen: count(sources[i]), Local: CountLocal(slices.Collect(maps.Keys(sources[i]))), WholeWindow: window,
		}
		latest := time.Time{}
		for _, s := range members[i] {
			if _, last := s.bounds(); last.After(latest) {
				latest, g.LastSeen = last, s.LastSeen
			}
		}
		for source := range sources[i] {
			if !counted[source] {
				g.NewVisitors++
			}
		}
		g.Examples = examples(members[i], counted, shown)
		for i := range g.Examples {
			g.Examples[i].Seen = codes[g.Examples[i].Source]
		}
		for source := range sources[i] {
			counted[source] = true
		}
		// A group with nobody new repeats visitors already shown; it does not
		// take examples away from the groups after it.
		if g.NewVisitors > 0 {
			for _, e := range g.Examples {
				shown[e.Source] = true
			}
		}
		out.Groups = append(out.Groups, g)
	}
	rest := map[string]bool{}
	for _, s := range visits {
		if !matched[s.ID] {
			out.Ungrouped.Visits++
			rest[s.Source] = true
		}
	}
	out.Ungrouped.Visitors = len(rest)
	return out
}

// severeGroups lists a group for each high or critical rule of the catalog
// without a named one, the most severe first.
func severeGroups() []groupRule {
	out := []groupRule{}
	for _, rule := range rulecatalog.All() {
		if group, ok := severeRule(rule.ID); ok {
			out = append(out, group)
		}
	}
	slices.SortFunc(out, func(a, b groupRule) int {
		first, _ := rulecatalog.Lookup(a.rule)
		second, _ := rulecatalog.Lookup(b.rule)
		return cmp.Or(cmp.Compare(evidenceindex.Rank(second.Severity), evidenceindex.Rank(first.Severity)), strings.Compare(a.rule, b.rule))
	})
	return out
}

// examples picks at most GroupVisits ranked visits, one per visitor: not yet
// shown before shown, not yet counted before counted, and a new shape
// (surfaces and reading) before more of the same.
func examples(members []*Session, counted, shown map[string]bool) []VisitSummary {
	once, seen := []*Session{}, map[string]bool{}
	for _, s := range members {
		if !seen[s.Source] {
			seen[s.Source] = true
			once = append(once, s)
		}
	}
	shapes, repeated := map[string]bool{}, map[string]bool{}
	order := func(s *Session) int {
		n := 0
		if shown[s.Source] {
			n += 4
		}
		if repeated[s.ID] {
			n += 2
		}
		if counted[s.Source] {
			n++
		}
		return n
	}
	slices.SortStableFunc(once, func(a, b *Session) int { return cmp.Compare(order(a), order(b)) })
	for _, s := range once {
		shape := strings.Join(s.SensorKinds, ",") + "|" + s.Actor.Assessment
		repeated[s.ID] = shapes[shape]
		shapes[shape] = true
	}
	slices.SortStableFunc(once, func(a, b *Session) int { return cmp.Compare(order(a), order(b)) })
	out := []VisitSummary{}
	for _, s := range once[:min(len(once), GroupVisits)] {
		out = append(out, s.Brief())
	}
	return out
}

// rankVisits orders visits by what to open first: severity, then what only a
// decoy can show (a planted credential or instruction coming back, a decoy
// tool called), then shared behaviour, reading and size. The weight is an
// ordering aid; it is never reported.
func rankVisits(visits []*Session) {
	weights := make(map[string]float64, len(visits))
	for _, s := range visits {
		weights[s.ID] = visitWeight(s)
	}
	slices.SortStableFunc(visits, func(a, b *Session) int {
		if order := cmp.Compare(weights[b.ID], weights[a.ID]); order != 0 {
			return order
		}
		_, first := a.bounds()
		_, second := b.bounds()
		return cmp.Or(second.Compare(first), strings.Compare(a.ID, b.ID))
	})
}

func visitWeight(s *Session) float64 {
	weight := 10 * float64(evidenceindex.Rank(s.MaxSeverity))
	if s.ruled("HT-001") || s.ruled("COR-008") {
		weight += 14
	}
	if s.ruled("AGT-001") {
		weight += 9
	}
	if s.ClassificationCounts["canary_invocation"] > 0 {
		weight += 6
	}
	if s.CampaignID != nil {
		weight += 3
	}
	switch s.Actor.Assessment {
	case AssessmentAgent:
		weight += 5
	case AssessmentAutomated:
		weight += 2
	}
	return weight + min(4, math.Log2(1+float64(s.EventCount))/2)
}

// Others summarises the visits of one source besides the one being read.
type Others struct {
	Count       int    `json:"count"`
	MaxSeverity string `json:"max_severity"`
	// Latest is the most recent of them, or null.
	Latest *VisitSummary `json:"latest"`
	// Visits lists at most OtherVisitLimit of them, newest first.
	Visits []VisitSummary `json:"visits"`
}

// OtherVisitLimit caps the visits listed in Others.
const OtherVisitLimit = 10

// OtherVisits finds the same source's other visits in the sampled sessions
// (newest first, as returned by Sessions).
func OtherVisits(sessions []Session, s *Session) Others {
	out := Others{Visits: []VisitSummary{}}
	for i := range sessions {
		other := &sessions[i]
		if other.Source != s.Source || other.ID == s.ID {
			continue
		}
		out.Count++
		if evidenceindex.Rank(other.MaxSeverity) > evidenceindex.Rank(out.MaxSeverity) {
			out.MaxSeverity = other.MaxSeverity
		}
		if len(out.Visits) < OtherVisitLimit {
			out.Visits = append(out.Visits, other.Brief())
		}
	}
	if len(out.Visits) > 0 {
		latest := out.Visits[0]
		out.Latest = &latest
	}
	return out
}
