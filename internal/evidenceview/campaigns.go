package evidenceview

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// Campaign grouping bounds and rule. See docs/ai-threat-detection.md#campaigns
// and ADR-0024; change both together.
const (
	// MinCampaignSteps is the shortest collapsed step sequence a session needs to join a campaign.
	MinCampaignSteps = 3
	// CampaignPrefixSteps is how many leading collapsed steps form the fingerprint.
	// Sessions with at most this many steps must match exactly.
	CampaignPrefixSteps = 8
	// MinCampaignSources is the number of distinct source keys a campaign needs.
	MinCampaignSources = 2
	// CampaignSessionLimit caps sessions scanned, newest last-seen first.
	CampaignSessionLimit = 4096
	// CampaignListLimit caps campaigns returned by a list.
	CampaignListLimit = 100
	// CampaignSourceLimit caps the sources listed per campaign.
	CampaignSourceLimit = 20
	// CampaignSessionRefLimit caps session IDs and detail sessions per campaign.
	CampaignSessionRefLimit = 50
	// CampaignStepLimit caps the steps a comparison lists, most common first.
	CampaignStepLimit = 64
)

// Basis codes explain why sessions were grouped.
const (
	BasisSameSequence = "same_step_sequence"
	BasisSamePrefix   = "same_step_prefix"
	BasisSameClient   = "same_client_family"
)

// CampaignCaveats are fixed statements included in every campaign detail.
var CampaignCaveats = []string{
	"Shared behaviour does not prove a shared operator; common tools and public scanners produce identical sequences.",
	"Steps are normalised from retained, redacted summaries; identifiers, numbers and long tokens are collapsed, so different requests can share a shape.",
	"Grouping covers only the newest retained analysis sample of this tenant; evicted or older sessions are not compared.",
	"A source key is an observed peer address; NAT, proxies and shared egress can merge or split real clients.",
}

// Campaign groups sessions from different sources whose collapsed step
// sequences share a fingerprint. It is an observation, never attribution.
type Campaign struct {
	ID                  string         `json:"id"`
	Label               string         `json:"label"`
	Basis               []string       `json:"basis"`
	FingerprintSteps    int            `json:"fingerprint_steps"`
	SourceCount         int            `json:"source_count"`
	Sources             []string       `json:"sources"`
	SourcesTruncated    bool           `json:"sources_truncated"`
	SessionCount        int            `json:"session_count"`
	SessionIDs          []string       `json:"session_ids"`
	SessionIDsTruncated bool           `json:"session_ids_truncated"`
	EventCount          int            `json:"event_count"`
	FirstSeen           string         `json:"first_seen"`
	LastSeen            string         `json:"last_seen"`
	SensorKinds         []string       `json:"sensor_kinds"`
	RuleIDs             []string       `json:"rule_ids"`
	MaxSeverity         string         `json:"max_severity"`
	Stages              []string       `json:"stages"`
	ClientFamilies      []string       `json:"client_families"`
	AutomationCounts    map[string]int `json:"automation_counts"`
	// Shared counts how many visits and addresses have each listed value: the
	// lists above are unions, and one visit is enough to put a value in them.
	Shared  Shared `json:"shared"`
	members []Session
}

// ItemCount says how many visits, and how many addresses, have one value.
type ItemCount struct {
	Value    string `json:"value"`
	Sessions int    `json:"sessions"`
	Sources  int    `json:"sources"`
}

// Shared holds the counts behind the lists of a campaign, each most common
// first. A visit counts once per value; compare with session_count and
// source_count.
type Shared struct {
	RuleIDs        []ItemCount `json:"rule_ids"`
	Stages         []ItemCount `json:"stages"`
	SensorKinds    []ItemCount `json:"sensor_kinds"`
	ClientFamilies []ItemCount `json:"client_families"`
}

// NoShared is Shared where nothing was counted: empty lists, never null.
func NoShared() Shared {
	return Shared{[]ItemCount{}, []ItemCount{}, []ItemCount{}, []ItemCount{}}
}

// CampaignStep is one thing the visits did, wherever in the visit it came. The
// same request made again later in a visit is a step of its own (Occurrence 2,
// 3 and so on).
type CampaignStep struct {
	Index      int    `json:"index"`
	SensorKind string `json:"sensor_kind"`
	Shape      string `json:"shape"`
	Occurrence int    `json:"occurrence"`
	// Stage is the most common stage of the step; Rules counts what the
	// catalog rules saw in it, so one step can differ between visits.
	Stage    string      `json:"stage"`
	Sessions int         `json:"sessions"`
	Rules    []ItemCount `json:"rules"`
	// SessionsUnknown counts the visits that do not show the step but went on
	// after MaxShapeSteps steps: they may have done it later.
	SessionsUnknown int `json:"sessions_unknown"`
}

// StepMark places one listed step on a member session's timeline.
type StepMark struct {
	Index    int     `json:"index"`
	OffsetMS float64 `json:"offset_ms"`
	Stage    string  `json:"stage"`
}

// CampaignSession is a session summary plus the listed steps it performed.
type CampaignSession struct {
	Session
	StepMarks []StepMark `json:"step_marks"`
	// StepsComplete is false when the visit went on after MaxShapeSteps steps.
	// A step without a mark is then unknown, not absent.
	StepsComplete bool `json:"steps_complete"`
	// OtherSteps counts what the visit did that Steps does not list.
	OtherSteps int `json:"other_steps"`
}

// CampaignDetail adds the steps of the visits and member session summaries.
type CampaignDetail struct {
	Campaign
	Steps []CampaignStep `json:"steps"`
	// StepsTruncated: a visit has more steps than MaxShapeSteps, or StepsOmitted
	// of the rarest steps are over CampaignStepLimit.
	StepsTruncated    bool              `json:"steps_truncated"`
	StepsOmitted      int               `json:"steps_omitted"`
	Sessions          []CampaignSession `json:"sessions"`
	SessionsTruncated bool              `json:"sessions_truncated"`
	Caveats           []string          `json:"caveats"`
}

// CampaignSet is the full deterministic grouping of one tenant's sessions.
type CampaignSet struct {
	Campaigns       []Campaign
	ScannedSessions int
	// SessionsTruncated reports that more sessions existed than CampaignSessionLimit.
	SessionsTruncated bool
}

// Campaigns groups sessions (as returned by Sessions, newest first). The
// tenant is part of every campaign ID, so equal behaviour in two tenants never
// yields the same identifier, and sessions are never combined across calls.
func Campaigns(tenant string, sessions []Session) CampaignSet {
	set := CampaignSet{Campaigns: []Campaign{}, ScannedSessions: min(len(sessions), CampaignSessionLimit), SessionsTruncated: len(sessions) > CampaignSessionLimit}
	groups := map[string][]Session{}
	order := []string{}
	for _, session := range sessions[:set.ScannedSessions] {
		if len(session.steps) < MinCampaignSteps {
			continue
		}
		key := fingerprint(session.steps)
		if _, seen := groups[key]; !seen {
			order = append(order, key)
		}
		groups[key] = append(groups[key], session)
	}
	for _, key := range order {
		members := groups[key]
		sources := map[string]bool{}
		for _, member := range members {
			sources[member.Source] = true
		}
		if len(sources) < MinCampaignSources {
			continue
		}
		set.Campaigns = append(set.Campaigns, buildCampaign(tenant, key, members, keys(sources)))
	}
	sort.Slice(set.Campaigns, func(i, j int) bool {
		a, b := set.Campaigns[i], set.Campaigns[j]
		if a.LastSeen != b.LastSeen {
			return a.LastSeen > b.LastSeen
		}
		return a.ID < b.ID
	})
	return set
}

// fingerprint is the canonical JSON of the first CampaignPrefixSteps kind/shape pairs.
func fingerprint(steps []step) string {
	pairs := make([][2]string, 0, CampaignPrefixSteps)
	for _, s := range steps[:min(len(steps), CampaignPrefixSteps)] {
		pairs = append(pairs, [2]string{s.kind, s.shape})
	}
	body, _ := json.Marshal(pairs)
	return string(body)
}

// CampaignID derives the stable public identifier for a tenant and fingerprint.
func CampaignID(tenant, key string) string {
	body, _ := json.Marshal([]string{tenant, key})
	digest := sha256.Sum256(body)
	return "cmp_" + hex.EncodeToString(digest[:6])
}

func buildCampaign(tenant, key string, members []Session, sources []string) Campaign {
	c := Campaign{
		ID:               CampaignID(tenant, key),
		FingerprintSteps: min(len(members[0].steps), CampaignPrefixSteps),
		SourceCount:      len(sources),
		Sources:          sources[:min(len(sources), CampaignSourceLimit)],
		SourcesTruncated: len(sources) > CampaignSourceLimit,
		SessionCount:     len(members),
		SessionIDs:       []string{},
		AutomationCounts: map[string]int{AssessmentAgent: 0, AssessmentAutomated: 0, AssessmentHuman: 0, AssessmentInconclusive: 0},
		members:          members,
	}
	kinds, rules, stages, clients := tally{}, tally{}, tally{}, tally{}
	sameSequence, sameClient := true, true
	for i, member := range members {
		if i < CampaignSessionRefLimit {
			c.SessionIDs = append(c.SessionIDs, member.ID)
		}
		c.EventCount += member.EventCount
		if c.FirstSeen == "" || member.FirstSeen < c.FirstSeen {
			c.FirstSeen = member.FirstSeen
		}
		if member.LastSeen > c.LastSeen {
			c.LastSeen = member.LastSeen
		}
		kinds.add(member.Source, member.SensorKinds)
		rules.add(member.Source, member.RuleIDs)
		stages.add(member.Source, member.stages)
		clients.add(member.Source, member.ClientFamilies)
		if evidenceindex.Rank(member.MaxSeverity) > evidenceindex.Rank(c.MaxSeverity) {
			c.MaxSeverity = member.MaxSeverity
		}
		c.AutomationCounts[member.Actor.Assessment]++
		if !sameSteps(member.steps, members[0].steps) {
			sameSequence = false
		}
		if member.client == "" || member.client != members[0].client {
			sameClient = false
		}
	}
	c.SessionIDsTruncated = len(members) > CampaignSessionRefLimit
	c.Shared = Shared{RuleIDs: rules.counts(), Stages: stages.counts(), SensorKinds: kinds.counts(), ClientFamilies: clients.counts()}
	c.SensorKinds, c.RuleIDs, c.ClientFamilies = kinds.values(), rules.values(), clients.values()
	present := map[string]bool{}
	for stage := range stages {
		present[stage] = true
	}
	c.Stages = orderedStages(present)
	c.Basis = []string{BasisSamePrefix}
	if sameSequence {
		c.Basis = []string{BasisSameSequence}
	}
	if sameClient && members[0].client != evidenceindex.ClientOther {
		c.Basis = append(c.Basis, BasisSameClient)
	}
	c.Label = campaignLabel(members[0].steps[:c.FingerprintSteps])
	return c
}

func sameSteps(a, b []step) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].kind != b[i].kind || a[i].shape != b[i].shape {
			return false
		}
	}
	return true
}

var stageOrder = []string{"discovery", "ai_service_abuse", "credential_access", "decoy_credential_replay"}

func orderedStages(present map[string]bool) []string {
	out := []string{}
	for _, stage := range stageOrder {
		if present[stage] {
			out = append(out, stage)
		}
	}
	return out
}

// campaignLabel names the first steps; it is attacker-influenced shape text.
func campaignLabel(steps []step) string {
	parts := []string{}
	for _, s := range steps[:min(len(steps), 3)] {
		parts = append(parts, s.shape)
	}
	label := strings.Join(parts, " → ")
	if len(steps) > 3 {
		label += " → …"
	}
	return evidenceindex.Bound(label, 200)
}

// tally counts, per value, the visits that have it and their addresses.
type tally map[string]*struct {
	sessions int
	sources  map[string]bool
}

// add counts one visit. values must not repeat.
func (t tally) add(source string, values []string) {
	for _, value := range values {
		item := t[value]
		if item == nil {
			item = &struct {
				sessions int
				sources  map[string]bool
			}{sources: map[string]bool{}}
			t[value] = item
		}
		item.sessions++
		item.sources[source] = true
	}
}

func (t tally) values() []string {
	out := make([]string, 0, len(t))
	for value := range t {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func (t tally) counts() []ItemCount {
	out := make([]ItemCount, 0, len(t))
	for value, item := range t {
		out = append(out, ItemCount{Value: value, Sessions: item.sessions, Sources: len(item.sources)})
	}
	slices.SortFunc(out, func(a, b ItemCount) int {
		return cmp.Or(cmp.Compare(b.Sessions, a.Sessions), strings.Compare(a.Value, b.Value))
	})
	return out
}

// stepKey names a step by what was done, not by its place: the nth time a
// visit made one request shape on one kind of sensor.
type stepKey struct {
	kind, shape string
	nth         int
}

type stepTally struct {
	key       stepKey
	sessions  int
	truncated int // of sessions, those with more steps than are kept
	places    int // sum of the indexes it had
	place     float64
	stages    tally
	rules     tally
}

func stepKeys(steps []step) []stepKey {
	seen := map[stepKey]int{}
	out := make([]stepKey, len(steps))
	for i, s := range steps {
		key := stepKey{kind: s.kind, shape: s.shape}
		seen[key]++
		out[i] = stepKey{s.kind, s.shape, seen[key]}
	}
	return out
}

// Detail lists what the visits did and which visit did what. Steps are matched
// by what was done and not by position: a visit that skipped or added a step
// still did the ones after it. The list is in the average order of the visits
// that did them, so a visit's marks need not be in time order.
func (c Campaign) Detail() CampaignDetail {
	d := CampaignDetail{Campaign: c, Steps: []CampaignStep{}, Sessions: []CampaignSession{}, Caveats: append([]string{}, CampaignCaveats...)}
	found := map[stepKey]*stepTally{}
	truncated := 0
	for _, member := range c.members {
		if member.stepsTruncated {
			truncated++
		}
		for i, key := range stepKeys(member.steps) {
			t := found[key]
			if t == nil {
				t = &stepTally{key: key, stages: tally{}, rules: tally{}}
				found[key] = t
			}
			t.sessions++
			if member.stepsTruncated {
				t.truncated++
			}
			t.places += i
			t.stages.add(member.Source, []string{member.steps[i].reached})
			t.rules.add(member.Source, member.steps[i].rules)
		}
	}
	all := make([]*stepTally, 0, len(found))
	for _, t := range found {
		t.place = float64(t.places) / float64(t.sessions)
		all = append(all, t)
	}
	order := func(a, b *stepTally) int {
		return cmp.Or(cmp.Compare(a.place, b.place), strings.Compare(a.key.kind, b.key.kind), strings.Compare(a.key.shape, b.key.shape), cmp.Compare(a.key.nth, b.key.nth))
	}
	// Every visit with an nth occurrence has the one before it, so the earlier
	// one is at least as common and the cut never keeps a repeat without it.
	slices.SortFunc(all, func(a, b *stepTally) int { return cmp.Or(cmp.Compare(b.sessions, a.sessions), order(a, b)) })
	d.StepsOmitted = max(0, len(all)-CampaignStepLimit)
	all = all[:len(all)-d.StepsOmitted]
	// Averages over different visits could put a repeat before its first time.
	for _, t := range all {
		for nth := 1; nth < t.key.nth; nth++ {
			t.place = max(t.place, found[stepKey{t.key.kind, t.key.shape, nth}].place)
		}
	}
	slices.SortFunc(all, order)
	index := make(map[stepKey]int, len(all))
	for i, t := range all {
		index[t.key] = i
		d.Steps = append(d.Steps, CampaignStep{
			Index: i, SensorKind: t.key.kind, Shape: t.key.shape, Occurrence: t.key.nth, Stage: t.stages.counts()[0].Value,
			Sessions: t.sessions, Rules: t.rules.counts(), SessionsUnknown: truncated - t.truncated,
		})
	}
	d.StepsTruncated = truncated > 0 || d.StepsOmitted > 0
	for _, member := range c.members[:min(len(c.members), CampaignSessionRefLimit)] {
		item := CampaignSession{Session: member, StepMarks: []StepMark{}, StepsComplete: !member.stepsTruncated}
		for i, key := range stepKeys(member.steps) {
			at, listed := index[key]
			if !listed {
				item.OtherSteps++
				continue
			}
			s := member.steps[i]
			item.StepMarks = append(item.StepMarks, StepMark{Index: at, OffsetMS: float64(s.at.Sub(member.steps[0].at)) / float64(time.Millisecond), Stage: s.reached})
		}
		slices.SortFunc(item.StepMarks, func(a, b StepMark) int { return cmp.Compare(a.Index, b.Index) })
		d.Sessions = append(d.Sessions, item)
	}
	d.SessionsTruncated = len(c.members) > CampaignSessionRefLimit
	return d
}

// assignCampaigns sets CampaignID on every member of a qualifying campaign, and
// ContainedCampaigns on the visits that made its steps without being one.
func assignCampaigns(tenant string, sessions []Session) {
	index := map[string]int{}
	for i := range sessions {
		index[sessions[i].ID] = i
	}
	campaigns := Campaigns(tenant, sessions).Campaigns
	for _, campaign := range campaigns {
		id := campaign.ID
		for _, member := range campaign.members {
			value := id
			sessions[index[member.ID]].CampaignID = &value
		}
	}
	assignContained(sessions, campaigns)
}

// Events returns every sampled event of every member session, so an export of
// a campaign covers all its sources, not only the listed ones.
func (c Campaign) Events() []evidenceindex.Summary {
	out := make([]evidenceindex.Summary, 0, c.EventCount)
	for _, member := range c.members {
		out = append(out, member.Events...)
	}
	return out
}

// EventSample returns at most max member events, newest per session first:
// round r takes the r-th newest event of every member session in member
// order (newest session first), so every session is represented before any
// session contributes a second event. keep (nil keeps all) filters events.
func (c Campaign) EventSample(max int, keep func(evidenceindex.Summary) bool) []evidenceindex.Summary {
	return sampleSessions(c.members, max, keep)
}

// EventSample returns at most max of the session's events, newest first.
func (s Session) EventSample(max int, keep func(evidenceindex.Summary) bool) []evidenceindex.Summary {
	return sampleSessions([]Session{s}, max, keep)
}

func sampleSessions(sessions []Session, max int, keep func(evidenceindex.Summary) bool) []evidenceindex.Summary {
	out := []evidenceindex.Summary{}
	for round := 0; len(out) < max; round++ {
		progressed := false
		for _, session := range sessions {
			index := len(session.Events) - 1 - round
			if index < 0 {
				continue
			}
			progressed = true
			if e := session.Events[index]; keep == nil || keep(e) {
				out = append(out, e)
				if len(out) == max {
					return out
				}
			}
		}
		if !progressed {
			break
		}
	}
	return out
}
