package visitormemory

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// States of a memory.
const (
	// StateOn: counting, and kept across restarts.
	StateOn = "on"
	// StateUnsaved: counting, but it ends with the process; Reason says why.
	StateUnsaved = "unsaved"
	// StateOff: there is no memory.
	StateOff = "off"
)

// What keeps the memory from reaching further back than CompleteSince.
const (
	LimitStart     = "counting_start"
	LimitGap       = "gap"
	LimitEvictions = "evictions"
	LimitAge       = "age_limit"
)

// Whether an address was there before a moment.
const (
	// SeenFirst: it was not, and the memory reaches far enough back to say so.
	SeenFirst = "first_time"
	// SeenBefore: it was.
	SeenBefore = "before"
	// SeenUnknown: no earlier visit is remembered, but there may have been one.
	SeenUnknown = "unknown"
)

// Status says what the memory covers. Every figure taken from it is about the
// events counted since CountingSince.
type Status struct {
	State  string `json:"state"`
	Reason string `json:"reason"`
	// CountingSince is the time of the first event counted, or when counting
	// began if nothing was stored then.
	CountingSince string `json:"counting_since"`
	// CompleteSince: every address with a stored event after this time is
	// remembered. "First time" is only said about times after it.
	CompleteSince string `json:"complete_since"`
	LimitedBy     string `json:"limited_by"`
	// BuiltAt and FromEvidence say when the memory was started, and whether it
	// was filled from the evidence stored at that time.
	BuiltAt      string `json:"built_at"`
	FromEvidence bool   `json:"built_from_evidence"`
	SavedAt      string `json:"saved_at"`
	MaxAgeDays   int    `json:"max_age_days"`
	Sources      int    `json:"sources"`
	MatchedRule  int    `json:"sources_matched_rule"`
	SourceLimit  int    `json:"source_limit"`
	VisitLimit   int    `json:"visits_per_source"`
	// EvictedSources counts addresses dropped for a limit, RefusedEvents the
	// events of new addresses in an IPv6 /64 that already had its share, and
	// UnattributedEvents those without an address.
	EvictedSources     int `json:"evicted_sources"`
	RefusedEvents      int `json:"refused_events"`
	UnattributedEvents int `json:"unattributed_events"`
	UnreadableRecords  int `json:"unreadable_records"`
	// Gap is the latest period in which stored events may not have been
	// counted, or null.
	Gap *Gap `json:"gap"`
	// AnalysisVersion is the version of the rules that make readings now.
	AnalysisVersion int `json:"analysis_version"`
}

// Gap is a period; From is "" when its beginning is not known.
type Gap struct {
	From string `json:"from"`
	To   string `json:"to"`
}

func parse(value string) int64 {
	return evidenceview.Time(evidenceindex.Summary{Time: value}).UnixNano()
}

// format writes times like the evidence index does.
func format(at int64) string {
	if at == 0 {
		return ""
	}
	return time.Unix(0, at).UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
}

// reach returns since when every address is remembered, and why not longer.
func (m *Memory) reach(now time.Time) (int64, string) {
	at, why := m.facts.Since, LimitStart
	for _, limit := range []struct {
		at  int64
		why string
	}{{m.facts.GapTo, LimitGap}, {m.facts.EvictedThrough, LimitEvictions}, {now.Add(-m.opts.MaxAge).UnixNano(), LimitAge}} {
		if limit.at > at {
			at, why = limit.at, limit.why
		}
	}
	return at, why
}

// Status describes the memory. A nil memory is off for no stated reason.
func (m *Memory) Status(now time.Time) Status {
	if m == nil {
		return Status{State: StateOff}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.unsaved == ReasonDisabled {
		return Status{State: StateOff, Reason: cmp.Or(m.problem, ReasonDisabled)}
	}
	complete, why := m.reach(now)
	out := Status{
		State: StateOn, Reason: m.problem,
		CountingSince: format(m.facts.Since), CompleteSince: format(complete), LimitedBy: why,
		BuiltAt: format(m.facts.Built), FromEvidence: m.facts.FromEvidence, MaxAgeDays: int(m.opts.MaxAge / (24 * time.Hour)),
		Sources: len(m.sources), MatchedRule: m.matched, SourceLimit: m.limits.sources, VisitLimit: MaxVisits,
		EvictedSources: m.facts.Evicted, RefusedEvents: m.facts.Refused, UnattributedEvents: m.facts.Unattributed,
		UnreadableRecords: m.facts.Unreadable, AnalysisVersion: evidenceview.AnalysisVersion,
	}
	if m.unsaved != "" {
		out.State, out.Reason = StateUnsaved, cmp.Or(m.problem, m.unsaved)
	}
	if !m.savedAt.IsZero() && m.unsaved == "" {
		out.SavedAt = format(m.savedAt.UnixNano())
	}
	if m.facts.GapTo != 0 {
		out.Gap = &Gap{From: format(m.facts.GapFrom), To: format(m.facts.GapTo)}
	}
	return out
}

func (m *Memory) none() bool { return m == nil || m.unsaved == ReasonDisabled }

// Version advances with every change, for callers that keep derived results.
func (m *Memory) Version() uint64 {
	if m.none() {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.version
}

// Reading is the assessment kept with a visit.
type Reading struct {
	Assessment string `json:"assessment"`
	// Version is the analysis version that made it; Current reports whether that
	// is the one in use. An old reading is kept as it was made.
	Version int  `json:"version"`
	Current bool `json:"current"`
}

// Visit is one remembered visit.
type Visit struct {
	FirstSeen   string   `json:"first_seen"`
	LastSeen    string   `json:"last_seen"`
	EventCount  int      `json:"event_count"`
	MaxSeverity string   `json:"max_severity"`
	Sensors     []string `json:"sensors"`
	SensorKinds []string `json:"sensor_kinds"`
	RuleIDs     []string `json:"rule_ids"`
	// Reading is null while the visit may still be going on, and when its
	// events were not all at hand to read it.
	Reading *Reading `json:"reading"`
	// CampaignID is set when other addresses made the same first steps.
	CampaignID *string `json:"campaign_id"`
	// SessionID is the visit's id in the analysis sample, or null when it is
	// not there. The memory does not know it; the console fills it in.
	SessionID *string `json:"session_id"`

	digest string
}

// Source is what is remembered of one address. All figures cover everything
// counted, not a window, and include what the sample shows.
type Source struct {
	Source            string `json:"source"`
	FirstSeen         string `json:"first_seen"`
	LastSeen          string `json:"last_seen"`
	Events            int    `json:"events"`
	Signals           int    `json:"signals"`
	CanaryInvocations int    `json:"canary_invocations"`
	Visits            int    `json:"visits"`
	// VisitsApproximate: a late event fell among visits that are no longer
	// listed one by one, so their number may be off.
	VisitsApproximate bool     `json:"visits_approximate"`
	MaxSeverity       string   `json:"max_severity"`
	Sensors           []string `json:"sensors"`
	SensorsTruncated  bool     `json:"sensors_truncated"`
	Kinds             []string `json:"kinds"`
	RuleIDs           []string `json:"rule_ids"`
}

func names[T uint8 | uint32 | uint64](values []string, mask T) []string {
	out := []string{}
	for i, value := range values {
		if mask&(1<<i) != 0 {
			out = append(out, value)
		}
	}
	slices.Sort(out)
	return out
}

func (s *source) visits() int {
	if s.Older != nil {
		return len(s.Visits) + s.Older.Visits
	}
	return len(s.Visits)
}

func (s *source) view() Source {
	sensors := append([]string{}, s.Sensors...)
	slices.Sort(sensors)
	return Source{
		Source: s.Key, FirstSeen: format(s.First), LastSeen: format(s.Last), Events: s.Events, Signals: s.Signals, CanaryInvocations: s.Canaries,
		Visits: s.visits(), VisitsApproximate: s.Approximate, MaxSeverity: severity[s.Severity],
		Sensors: sensors, SensorsTruncated: s.MoreSensors, Kinds: names(kinds, s.Kinds), RuleIDs: knownRules(s.Rules),
	}
}

func (s *source) visitView(v *visit) Visit {
	out := Visit{
		FirstSeen: format(v.Start), LastSeen: format(v.End), EventCount: v.Events, MaxSeverity: severity[v.Severity],
		Sensors: names(s.Sensors, v.Sensors), SensorKinds: names(kinds, v.Kinds), RuleIDs: knownRules(names(s.Rules, v.Rules)),
	}
	if v.assessed() {
		out.Reading = &Reading{Assessment: readings[v.Reading], Version: v.Version, Current: v.Version == evidenceview.AnalysisVersion}
		if v.Campaign != "" {
			out.digest = campaignPrefix + v.Campaign
		}
	}
	return out
}

// all returns every address as it is now. The result is shared: sources are
// copied before the next change to them.
func (m *Memory) all() []*source {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.epoch++
	out := make([]*source, 0, len(m.sources))
	for _, s := range m.sources {
		out = append(out, s)
	}
	return out
}

// Sources lists every remembered address, in no particular order.
func (m *Memory) Sources() []Source {
	if m.none() {
		return nil
	}
	all := m.all()
	out := make([]Source, 0, len(all))
	for _, s := range all {
		out = append(out, s.view())
	}
	return out
}

// About returns what is remembered of each address, or nil where nothing is.
func (m *Memory) About(keys []string) []*Source {
	out := make([]*Source, len(keys))
	if m.none() {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i, key := range keys {
		if s := m.sources[key]; s != nil {
			view := s.view()
			out[i] = &view
		}
	}
	return out
}

// Source returns what is remembered of one address and its listed visits,
// newest first.
func (m *Memory) Source(key string) (Source, []Visit, bool) {
	if m.none() {
		return Source{}, nil, false
	}
	known := m.Campaigns()
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.sources[key]
	if s == nil {
		return Source{}, nil, false
	}
	visits := make([]Visit, 0, len(s.Visits))
	for i := len(s.Visits) - 1; i >= 0; i-- {
		v := s.visitView(&s.Visits[i])
		if _, ok := known.byID[v.digest]; ok {
			v.CampaignID = &v.digest
		}
		visits = append(visits, v)
	}
	return s.view(), visits, true
}

func (m *Memory) seen(s *source, first, before, complete int64) string {
	switch {
	case first < before:
		return SeenBefore
	case complete < before && (!s.network.IsValid() || m.refused[s.network] < before):
		return SeenFirst
	}
	return SeenUnknown
}

// Seen says for each address whether it was seen before a time.
func (m *Memory) Seen(keys []string, before, now time.Time) []string {
	out := make([]string, len(keys))
	if m.none() {
		for i := range out {
			out[i] = SeenUnknown
		}
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	complete, _ := m.reach(now)
	for i, key := range keys {
		out[i] = SeenUnknown
		if s := m.sources[key]; s != nil {
			out[i] = m.seen(s, s.First, before.UnixNano(), complete)
		}
	}
	return out
}

// Place is where a visit stands among the visits of its address.
type Place struct {
	// Seen says whether the address was seen before this visit.
	Seen string `json:"seen"`
	// FirstSeen is the address's first sighting, or "" when nothing is
	// remembered of it.
	FirstSeen string `json:"first_seen"`
	// Visits counts all its visits, Earlier those before this one, or null when
	// that cannot be told.
	Visits  int  `json:"visits"`
	Earlier *int `json:"earlier_visits"`
	// PreviousVisit is when the visit before this one ended, or "".
	PreviousVisit string `json:"previous_visit"`
	// StartedAt is when this visit began, which can be before the first event
	// the sample still has of it, or "" when the visit is not listed any more.
	StartedAt string `json:"started_at"`
}

// PlaceOf finds the visit of an address that was going on at a time.
func (m *Memory) PlaceOf(key string, at, now time.Time) Place {
	out := Place{Seen: SeenUnknown}
	if m.none() {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.sources[key]
	if s == nil {
		return out
	}
	out.FirstSeen, out.Visits = format(s.First), s.visits()
	when := at.UnixNano()
	complete, _ := m.reach(now)
	for i := range s.Visits {
		v := &s.Visits[i]
		if when < v.Start || when > v.End {
			continue
		}
		out.StartedAt = format(v.Start)
		out.Seen = m.seen(s, s.First, v.Start, complete)
		earlier := i
		if s.Older != nil {
			earlier += s.Older.Visits
		}
		out.Earlier = &earlier
		if i > 0 {
			out.PreviousVisit = format(s.Visits[i-1].End)
		} else if s.Older != nil {
			out.PreviousVisit = format(s.Older.End)
		}
		return out
	}
	if s.Older != nil && when > s.Older.FirstEnd {
		out.Seen = SeenBefore
	}
	return out
}

// Campaign adds up the remembered visits that made the same first steps from
// at least evidenceview.MinCampaignSources addresses.
type Campaign struct {
	ID        string `json:"id"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	// SharedSince is when a second address first made these steps: from then on
	// it was a campaign.
	SharedSince     string         `json:"shared_since"`
	Visits          int            `json:"visits"`
	Sources         int            `json:"source_count"`
	Events          int            `json:"event_count"`
	MaxSeverity     string         `json:"max_severity"`
	SensorKinds     []string       `json:"sensor_kinds"`
	RuleIDs         []string       `json:"rule_ids"`
	Stages          []string       `json:"stages"`
	Steps           int            `json:"fingerprint_steps"`
	AutomationCount map[string]int `json:"automation_counts"`
}

// Campaigns is every remembered campaign, newest last sighting first.
type Campaigns struct {
	List []Campaign
	byID map[string]int
}

// Get returns one campaign.
func (c *Campaigns) Get(id string) (Campaign, bool) {
	i, ok := c.byID[id]
	if !ok {
		return Campaign{}, false
	}
	return c.List[i], true
}

type group struct {
	first, last, shared int64
	firstSource         string
	visits, events      int
	sources, severity   int
	kinds, stages       uint8
	rules               map[string]bool
	steps               int
	readings            []int
}

func (g *group) add(s *source, start, end int64, visits, events, rank int, kinds, stages uint8, rules uint64) {
	g.last, g.visits, g.events = max(g.last, end), g.visits+visits, g.events+events
	g.severity, g.kinds, g.stages = max(g.severity, rank), g.kinds|kinds, g.stages|stages
	for i, id := range s.Rules {
		if rules&(1<<i) != 0 {
			g.rules[id] = true
		}
	}
	// The two earliest addresses tell since when the steps are shared.
	switch {
	case g.firstSource == "" || g.firstSource == s.Key:
		if g.firstSource == "" || start < g.first {
			g.first = start
		}
		g.firstSource = s.Key
	case start < g.first:
		if g.shared == 0 || g.first < g.shared {
			g.shared = g.first
		}
		g.first, g.firstSource = start, s.Key
	case g.shared == 0 || start < g.shared:
		g.shared = start
	}
}

// Campaigns groups the remembered visits; the result is shared until the next
// change and must not be modified.
func (m *Memory) Campaigns() *Campaigns {
	if m.none() {
		return &Campaigns{}
	}
	m.campaignsMu.Lock()
	defer m.campaignsMu.Unlock()
	version := m.Version()
	if m.campaigns != nil && m.campaignsVersion == version {
		return m.campaigns
	}
	groups := map[string]*group{}
	for _, s := range m.all() {
		mine := map[string]bool{}
		at := func(id string, steps int) *group {
			g := groups[id]
			if g == nil {
				g = &group{rules: map[string]bool{}, steps: steps, readings: make([]int, len(readings))}
				groups[id] = g
			}
			if !mine[id] {
				mine[id] = true
				g.sources++
			}
			return g
		}
		if s.Older != nil {
			for _, f := range s.Older.Folds {
				at(f.Campaign, f.Steps).add(s, f.Start, f.End, f.Visits, f.Events, f.Severity, f.Kinds, f.Stages, f.Rules)
			}
		}
		for i := range s.Visits {
			if v := &s.Visits[i]; v.assessed() && v.Campaign != "" {
				g := at(v.Campaign, v.Steps)
				g.add(s, v.Start, v.End, 1, v.Events, v.Severity, v.Kinds, v.Stages, v.Rules)
				g.readings[v.Reading]++
			}
		}
	}
	out := &Campaigns{List: []Campaign{}, byID: map[string]int{}}
	for id, g := range groups {
		if g.sources < evidenceview.MinCampaignSources {
			continue
		}
		rules := make([]string, 0, len(g.rules))
		for rule := range g.rules {
			rules = append(rules, rule)
		}
		counts := map[string]int{}
		for i, name := range readings {
			counts[name] = g.readings[i]
		}
		out.List = append(out.List, Campaign{
			ID: campaignPrefix + id, FirstSeen: format(g.first), LastSeen: format(g.last), SharedSince: format(g.shared),
			Visits: g.visits, Sources: g.sources, Events: g.events, MaxSeverity: severity[g.severity], SensorKinds: names(kinds, g.kinds),
			RuleIDs: knownRules(rules), Stages: inOrder(stages, g.stages), Steps: g.steps, AutomationCount: counts,
		})
	}
	slices.SortFunc(out.List, func(a, b Campaign) int {
		return cmp.Or(strings.Compare(b.LastSeen, a.LastSeen), strings.Compare(a.ID, b.ID))
	})
	for i := range out.List {
		out.byID[out.List[i].ID] = i
	}
	m.campaigns, m.campaignsVersion = out, version
	return out
}

func inOrder(values []string, mask uint8) []string {
	out := []string{}
	for i, value := range values {
		if mask&(1<<i) != 0 {
			out = append(out, value)
		}
	}
	return out
}

// Member is one remembered visit of a campaign.
type Member struct {
	Source string `json:"source"`
	Visit
}

// Members lists the visits of a campaign that are kept one by one, newest
// first, and at most limit of them.
func (m *Memory) Members(id string, limit int) []Member {
	out := []Member{}
	if m.none() {
		return out
	}
	for _, s := range m.all() {
		for i := range s.Visits {
			if v := &s.Visits[i]; v.assessed() && v.Campaign != "" && campaignPrefix+v.Campaign == id {
				view := s.visitView(v)
				view.CampaignID = &view.digest
				out = append(out, Member{s.Key, view})
			}
		}
	}
	slices.SortFunc(out, func(a, b Member) int {
		return cmp.Or(strings.Compare(b.LastSeen, a.LastSeen), strings.Compare(a.Source, b.Source))
	})
	return out[:min(len(out), limit)]
}
