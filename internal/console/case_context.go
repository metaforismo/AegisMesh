package console

import (
	"cmp"
	"slices"
	"sync"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

// CaseVisit is the visit a case is about, as it stands now. The case does not
// store it: the note a case opens with has the reading of that moment.
type CaseVisit struct {
	// ID opens the visit, or is null when only the memory still knows it.
	ID          *string `json:"id"`
	Source      string  `json:"source"`
	FirstSeen   string  `json:"first_seen"`
	LastSeen    string  `json:"last_seen"`
	EventCount  int     `json:"event_count"`
	MaxSeverity string  `json:"max_severity"`
	// Reading is null when the visit was never read. From the memory it has
	// neither summary nor basis.
	Reading     *evidenceview.Reading `json:"reading"`
	FiguresFrom string                `json:"figures_from"`
	// Visitor is where the visit stands among those of its address.
	Visitor visitormemory.Place `json:"visitor"`
}

// CaseStep is one thing to do next. It is fixed text; RuleID names the rule it
// belongs to, or is null.
type CaseStep struct {
	RuleID *string `json:"rule_id"`
	Text   string  `json:"text"`
}

const (
	stepOwnLogs = "Search your own firewall, VPN, sign-in and cloud logs for the addresses in this case, from the day before the first event until now. " +
		"AegisMesh only sees its decoys, so it cannot tell whether a real system was reached."
	stepWriteDown = "Write down in a note what you found, then close the case or keep watching."
	caseRuleSteps = 3
)

// caseSteps says what to check: the reader's own logs, then what the most severe
// rules of the case suggest.
func caseSteps(ruleIDs []string) []CaseStep {
	rules := []rulecatalog.Entry{}
	for _, id := range ruleIDs {
		if entry, ok := rulecatalog.Lookup(id); ok {
			rules = append(rules, entry)
		}
	}
	slices.SortStableFunc(rules, func(a, b rulecatalog.Entry) int {
		return cmp.Or(cmp.Compare(evidenceindex.Rank(b.Severity), evidenceindex.Rank(a.Severity)), cmp.Compare(a.ID, b.ID))
	})
	out := []CaseStep{{Text: stepOwnLogs}}
	for i := range rules[:min(len(rules), caseRuleSteps)] {
		out = append(out, CaseStep{RuleID: &rules[i].ID, Text: rules[i].Guidance})
	}
	return append(out, CaseStep{Text: stepWriteDown})
}

// caseVisit finds the visit a case is about: the one it was opened from, else
// the latest visit of the only address its events come from. It is nil for
// anything wider, and for a caller who may not read visits.
func (s *Server) caseVisit(investigation investigations.Investigation, evidence investigations.Evidence, credentials caller) *CaseVisit {
	if !s.grants(credentials.session.Principal).has(permission.EvidenceRead) {
		return nil
	}
	now := time.Now()
	sessions := s.analysis().Sessions()
	live := func(session *evidenceview.Session) *CaseVisit {
		brief := session.Brief()
		return &CaseVisit{ID: &session.ID, Source: session.Source, FirstSeen: session.FirstSeen, LastSeen: session.LastSeen, EventCount: session.EventCount,
			MaxSeverity: session.MaxSeverity, Reading: &brief.Actor, FiguresFrom: figuresIndex, Visitor: s.placeOf(session, now)}
	}
	if origin := investigation.Origin; origin != nil {
		if origin.Kind != investigations.OriginSession {
			return nil
		}
		for i := range sessions {
			if sessions[i].ID == origin.ID {
				return live(&sessions[i])
			}
		}
	}
	events := evidence.Summaries // newest first
	if len(events) == 0 || events[0].Source == "" || slices.ContainsFunc(events, func(e evidenceindex.Summary) bool { return e.Source != events[0].Source }) {
		return nil
	}
	source, last := events[0].Source, events[0].Time
	for i := range sessions {
		if v := &sessions[i]; v.Source == source && v.FirstSeen <= last && last <= v.LastSeen {
			return live(v)
		}
	}
	_, visits, ok := s.memory.Source(source)
	if !ok {
		return nil
	}
	for _, v := range visits {
		if v.FirstSeen > last || last > v.LastSeen {
			continue
		}
		at, _ := time.Parse(time.RFC3339Nano, v.LastSeen)
		out := &CaseVisit{Source: source, FirstSeen: v.FirstSeen, LastSeen: v.LastSeen, EventCount: v.EventCount, MaxSeverity: v.MaxSeverity,
			FiguresFrom: figuresMemory, Visitor: s.memory.PlaceOf(source, at, now)}
		if v.Reading != nil {
			out.Reading = &evidenceview.Reading{Assessment: v.Reading.Assessment, Basis: []string{}}
		}
		return out
	}
	return nil
}

// caseSources remembers which addresses the events of each case came from. A
// case is read again only after it changed, because the copies of evidence are
// verified on every read.
type caseSources struct {
	mu    sync.Mutex
	cases map[string]caseAddresses
}

type caseAddresses struct {
	updated string
	events  map[string]int // by source
}

// sourceCases lists the investigations, neither closed nor archived, that hold
// events of the given addresses. Addresses without one are left out. It returns
// nil, sent as null, to callers whose role does not grant investigations.read.
func (s *Server) sourceCases(sources []string, credentials caller) *map[string][]VisitCase {
	if !s.grants(credentials.session.Principal).has(permission.InvestigationsRead) {
		return nil
	}
	wanted := map[string]bool{}
	for _, source := range sources {
		wanted[source] = true
	}
	out := map[string][]VisitCase{}
	s.caseSources.mu.Lock()
	defer s.caseSources.mu.Unlock()
	current := map[string]caseAddresses{}
	for _, item := range s.cases.List("") {
		if item.Status == "closed" {
			continue
		}
		known, ok := s.caseSources.cases[item.ID]
		if !ok || known.updated != item.UpdatedAt {
			_, evidence, err := s.cases.Detail(item.ID, false)
			if err != nil {
				continue // deleted a moment ago
			}
			known = caseAddresses{updated: item.UpdatedAt, events: map[string]int{}}
			for _, e := range evidence.Summaries {
				if e.Source != "" {
					known.events[e.Source]++
				}
			}
		}
		current[item.ID] = known
		for source, events := range known.events {
			if wanted[source] {
				out[source] = append(out[source], VisitCase{ID: item.ID, Title: item.Title, Status: item.Status, Events: events})
			}
		}
	}
	s.caseSources.cases = current
	return &out
}
