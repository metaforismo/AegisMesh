package console

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
	"github.com/metaforismo/aegismesh/internal/posture"
)

// Where the figures of a response come from.
const (
	figuresIndex  = "index"
	figuresSample = "sample"
	figuresMemory = "memory"
)

// maxRememberedVisits caps the remembered visits listed for a campaign.
const maxRememberedVisits = 50

func validSeen(value string) bool {
	return value == "" || value == visitormemory.SeenFirst || value == visitormemory.SeenBefore || value == visitormemory.SeenUnknown
}

// seenBefore says for each address whether it was seen before a time.
func (s *Server) seenBefore(sources []string, before time.Time) []string {
	return s.memory.Seen(sources, before, time.Now())
}

func (s *Server) countSeen(sources []string, before time.Time) evidenceview.SeenCounts {
	counts := evidenceview.SeenCounts{}
	for _, seen := range s.seenBefore(sources, before) {
		counts.Add(seen)
	}
	return counts
}

// remember hands complete visits of the sample to the visitor memory, so that
// its campaigns include the visits that are going on now.
func (s *Server) remember(analysis *analysisResult) {
	analysis.rememberOnce.Do(func() { s.memory.AssessFrom(analysis.Sessions()) })
}

// memoryFacts reduces the memory's status to what the posture review needs.
func memoryFacts(status visitormemory.Status) *posture.Memory {
	facts := &posture.Memory{
		Counting: status.State != visitormemory.StateOff, Saved: status.State == visitormemory.StateOn, Problem: status.Reason,
		Full: status.LimitedBy == visitormemory.LimitEvictions, Sources: status.Sources, CompleteSince: wholeSecond(status.CompleteSince),
	}
	if status.Reason == visitormemory.ReasonDisabled || status.Reason == visitormemory.ReasonEncryption {
		facts.Problem = "" // as configured
	}
	return facts
}

// wholeSecond shortens a time for a sentence, rounding up: the memory is not
// said to reach back further than it does.
func wholeSecond(value string) string {
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return value
	}
	if whole := at.Truncate(time.Second); whole.Before(at) {
		at = whole.Add(time.Second)
	}
	return at.UTC().Format(time.RFC3339)
}

// memoryText is the one-line state shown with the settings and the system page.
func memoryText(status visitormemory.Status) string {
	switch {
	case status.State == visitormemory.StateOff && status.Reason == visitormemory.ReasonNotDeleted:
		return "off, but its files could not be deleted; check the service log"
	case status.State == visitormemory.StateOff:
		return "off"
	}
	text := fmt.Sprintf("%d of %d addresses, complete since %s", status.Sources, status.SourceLimit, wholeSecond(status.CompleteSince))
	switch status.Reason {
	case "":
	case visitormemory.ReasonEncryption:
		text += "; not saved, because evidence is encrypted at rest"
	default:
		text += "; not saved: " + strings.ReplaceAll(status.Reason, "_", " ")
	}
	return text
}

// SourceItem is one address of a source list.
type SourceItem struct {
	evidenceindex.SourceSummary
	// Seen says whether the address was seen before the window: first_time,
	// before or unknown.
	Seen string `json:"seen"`
	// IndexedEvents is how many of its events can still be opened.
	IndexedEvents int `json:"indexed_events"`
	// Memory is everything remembered of the address, or null.
	Memory *visitormemory.Source `json:"memory"`
}

// asSummary puts remembered figures into the shape of the source list.
func asSummary(m visitormemory.Source) evidenceindex.SourceSummary {
	return evidenceindex.SourceSummary{
		Source: m.Source, Locality: peeraddr.Locality(m.Source), Events: m.Events, FirstSeen: m.FirstSeen, LastSeen: m.LastSeen, Sensors: m.Sensors, Kinds: m.Kinds,
		CanaryInvocations: m.CanaryInvocations, Signals: m.Signals, MaxSeverity: m.MaxSeverity,
	}
}

func (i SourceItem) visits() int {
	if i.Memory == nil {
		return 0
	}
	return i.Memory.Visits
}

// rememberedSources lists the remembered addresses last seen in [from, now).
func (s *Server) rememberedSources(from time.Time) []SourceItem {
	out := []SourceItem{}
	for _, m := range s.memory.Sources() {
		if last, err := time.Parse(time.RFC3339Nano, m.LastSeen); err == nil && !last.Before(from) {
			out = append(out, SourceItem{SourceSummary: asSummary(m), Memory: &m})
		}
	}
	return out
}

// annotate fills in what the visitor memory and the index know of each address.
func (s *Server) annotate(items []SourceItem, before time.Time) {
	names := make([]string, len(items))
	for i := range items {
		names[i] = items[i].Source
	}
	seen, indexed := s.seenBefore(names, before), s.index.SourceCounts(names)
	for i := range items {
		items[i].Seen, items[i].IndexedEvents = seen[i], indexed[i]
	}
}

// SourceMemory is what is remembered of the address on a source page.
type SourceMemory struct {
	visitormemory.Source
	// VisitList holds the newest visits one by one, newest first.
	VisitList []visitormemory.Visit `json:"visit_list"`
}

// sourceMemory returns what is remembered of an address, or nil, with the ids
// of the visits that can be opened from the sample.
func (s *Server) sourceMemory(source string) *SourceMemory {
	analysis := s.analysis()
	s.remember(analysis)
	about, visits, ok := s.memory.Source(source)
	if !ok {
		return nil
	}
	sessions := analysis.Sessions()
	for i := range sessions {
		if sessions[i].Source != source {
			continue
		}
		for j := range visits {
			if covers(visits[j], &sessions[i]) {
				visits[j].SessionID = &sessions[i].ID
			}
		}
	}
	return &SourceMemory{Source: about, VisitList: visits}
}

// covers reports that a visit of the sample is this remembered one, or the part
// of it that the sample still has.
func covers(visit visitormemory.Visit, session *evidenceview.Session) bool {
	return visit.FirstSeen <= session.FirstSeen && session.LastSeen <= visit.LastSeen
}

// rememberedVisits lists the newest remembered visits of a campaign, with the
// ids of those that can be opened from the sample.
func (s *Server) rememberedVisits(campaign string) []visitormemory.Member {
	members := s.memory.Members(campaign, maxRememberedVisits)
	sessions := s.analysis().Sessions()
	bySource := map[string][]*evidenceview.Session{}
	for i := range sessions {
		bySource[sessions[i].Source] = append(bySource[sessions[i].Source], &sessions[i])
	}
	for i := range members {
		for _, session := range bySource[members[i].Source] {
			if covers(members[i].Visit, session) {
				members[i].SessionID = &session.ID
			}
		}
	}
	return members
}

// placeOf says where a visit of the sample stands among the remembered ones.
func (s *Server) placeOf(session *evidenceview.Session, now time.Time) visitormemory.Place {
	at, _ := time.Parse(time.RFC3339Nano, session.LastSeen)
	return s.memory.PlaceOf(session.Source, at, now)
}

// CampaignItem is a campaign of the sample with what is remembered of it.
type CampaignItem struct {
	evidenceview.Campaign
	// Memory adds up every remembered visit of the campaign, those of the
	// sample included, or is null.
	Memory *visitormemory.Campaign `json:"memory"`
	// BeforeSample reports that it was a campaign before the sample begins.
	BeforeSample bool `json:"before_sample"`
}

func campaignItem(campaign evidenceview.Campaign, known *visitormemory.Campaigns, sample evidenceindex.Snapshot) CampaignItem {
	item := CampaignItem{Campaign: campaign}
	if remembered, ok := known.Get(campaign.ID); ok {
		item.Memory, item.BeforeSample = &remembered, beforeSample(remembered, sample)
	}
	return item
}

// beforeSample reports that two addresses shared the steps before the sample's
// oldest event, or that the sample is empty. Both times are in the index's
// fixed-width UTC format.
func beforeSample(campaign visitormemory.Campaign, sample evidenceindex.Snapshot) bool {
	return len(sample.Events) == 0 || campaign.SharedSince < sample.Events[len(sample.Events)-1].Time
}

// rememberedCampaign shows a campaign the sample does not: at most one address
// with its steps is left there. The steps were never stored, only their digest.
func (s *Server) rememberedCampaign(remembered visitormemory.Campaign) evidenceview.CampaignDetail {
	sources := []string{}
	for _, member := range s.memory.Members(remembered.ID, visitormemory.MaxSources*visitormemory.MaxVisits) {
		if !slices.Contains(sources, member.Source) {
			sources = append(sources, member.Source)
		}
	}
	slices.Sort(sources)
	sources = sources[:min(len(sources), evidenceview.CampaignSourceLimit)]
	return evidenceview.CampaignDetail{
		Campaign: evidenceview.Campaign{
			ID: remembered.ID, Basis: []string{evidenceview.BasisSamePrefix}, FingerprintSteps: remembered.Steps,
			SourceCount: remembered.Sources, Sources: sources, SourcesTruncated: len(sources) < remembered.Sources,
			SessionCount: remembered.Visits, SessionIDs: []string{}, SessionIDsTruncated: true, EventCount: remembered.Events,
			FirstSeen: remembered.FirstSeen, LastSeen: remembered.LastSeen, SensorKinds: remembered.SensorKinds, RuleIDs: remembered.RuleIDs,
			MaxSeverity: remembered.MaxSeverity, Stages: remembered.Stages, ClientFamilies: []string{}, AutomationCounts: remembered.AutomationCount,
			Shared: evidenceview.NoShared(),
		},
		Steps: []evidenceview.CampaignStep{}, StepsTruncated: true, Sessions: []evidenceview.CampaignSession{}, SessionsTruncated: true,
		Caveats: []string{evidenceview.CampaignCaveats[0], evidenceview.CampaignCaveats[3],
			"The analysis sample does not show this campaign, because at most one address with these steps is left in it. The figures come from the visitor memory, which keeps a digest of the steps and not the steps themselves."},
	}
}

// sourceOrders are the accepted sort values; every order ends with the source
// key, so paging is total.
var sourceOrders = map[string]func(a, b SourceItem) int{
	"events": func(a, b SourceItem) int { return cmp.Compare(b.Events, a.Events) },
	"severity": func(a, b SourceItem) int {
		return cmp.Or(cmp.Compare(evidenceindex.Rank(b.MaxSeverity), evidenceindex.Rank(a.MaxSeverity)), strings.Compare(b.LastSeen, a.LastSeen))
	},
	"last_seen":      func(a, b SourceItem) int { return strings.Compare(b.LastSeen, a.LastSeen) },
	"canary_touches": func(a, b SourceItem) int { return cmp.Compare(b.CanaryInvocations, a.CanaryInvocations) },
	"first_seen":     func(a, b SourceItem) int { return strings.Compare(b.FirstSeen, a.FirstSeen) },
	"visits":         func(a, b SourceItem) int { return cmp.Compare(b.visits(), a.visits()) },
}

// rememberedWindows are the periods of the remembered list; zero is all of it.
var rememberedWindows = map[string]time.Duration{
	"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "90d": 90 * 24 * time.Hour, "all": 0,
}
