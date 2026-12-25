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
	ID         *string `json:"id"`
	Source     string  `json:"source"`
	FirstSeen  string  `json:"first_seen"`
	LastSeen   string  `json:"last_seen"`
	EventCount int     `json:"event_count"`
	// VisitorEvents and ToolSignals split EventCount, or are null for a visit
	// that is only remembered.
	VisitorEvents *int   `json:"visitor_events"`
	ToolSignals   *int   `json:"tool_signals"`
	MaxSeverity   string `json:"max_severity"`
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
	now := s.now()
	sessions := s.analysis().Sessions()
	live := func(session *evidenceview.Session) *CaseVisit {
		brief, signals := session.Brief(), evidenceview.Signals(session.Events)
		done := session.EventCount - signals
		return &CaseVisit{ID: &session.ID, Source: session.Source, FirstSeen: session.FirstSeen, LastSeen: session.LastSeen, EventCount: session.EventCount,
			VisitorEvents: &done, ToolSignals: &signals,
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

// caseFacts remembers what the events of each case say. A case is read again
// only after it changed, because the copies of evidence are verified on every
// read.
type caseFacts struct {
	mu    sync.Mutex
	cases map[string]factsOfCase
}

type factsOfCase struct {
	updated                    string
	bySource                   map[string]int
	visitorEvents, toolSignals int
	severity                   string
}

// factsOf reads one case unless it is known as it is now. The caller holds the
// lock. It is false for a case that was deleted a moment ago.
func (s *Server) factsOf(id, updated string) (factsOfCase, bool) {
	known, ok := s.caseFacts.cases[id]
	if ok && known.updated == updated {
		return known, true
	}
	_, evidence, err := s.cases.Detail(id, false)
	if err != nil {
		delete(s.caseFacts.cases, id)
		return factsOfCase{}, false
	}
	summary := summarizeCase(evidence)
	known = factsOfCase{updated: updated, bySource: map[string]int{}, visitorEvents: summary.VisitorEvents, toolSignals: summary.ToolSignals, severity: summary.MaxSeverity}
	for _, e := range evidence.Summaries {
		if e.Source != "" {
			known.bySource[e.Source]++
		}
	}
	// Deleted cases stay until there are more entries than there can be cases.
	if s.caseFacts.cases == nil || len(s.caseFacts.cases) >= investigations.MaxInvestigations+investigations.MaxArchived {
		s.caseFacts.cases = map[string]factsOfCase{}
	}
	s.caseFacts.cases[id] = known
	return known, true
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
	s.caseFacts.mu.Lock()
	defer s.caseFacts.mu.Unlock()
	for _, item := range s.cases.List("") {
		if item.Status == "closed" {
			continue
		}
		known, ok := s.factsOf(item.ID, item.UpdatedAt)
		if !ok {
			continue
		}
		for source, events := range known.bySource {
			if wanted[source] {
				out[source] = append(out[source], VisitCase{ID: item.ID, Title: item.Title, Status: item.Status, Events: events})
			}
		}
	}
	return &out
}
