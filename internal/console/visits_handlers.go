package console

import (
	"net/http"
	"net/url"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

// visitGroups groups the window's visits by what they did, over the whole
// analysis sample.
func (s *Server) visitGroups(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, "window")
	if !ok {
		return
	}
	window := values.Get("window")
	duration, _, err := evidenceindex.Window(window)
	if err != nil {
		invalid(w)
		return
	}
	if window == "" {
		window = "24h"
	}
	analysis := s.analysis()
	now := time.Now().UTC()
	from := now.Add(-duration)
	groups := evidenceview.GroupVisitsSeen(analysis.Sessions(), from, now, s.beyond(analysis, from, now))
	examples := []string{}
	for _, group := range groups.Groups {
		for _, visit := range group.Examples {
			examples = append(examples, visit.Source)
		}
	}
	boundedJSON(w, struct {
		Window string `json:"window"`
		AsOf   string `json:"as_of"`
		evidenceview.VisitGroups
		// WindowVisitors is the same answer as visitors in the overview.
		WindowVisitors evidenceview.WindowVisitors `json:"window_visitors"`
		WindowCoverage evidenceview.WindowCoverage `json:"window_coverage"`
		Bounds         evidenceindex.Snapshot      `json:"bounds"`
		VisitorMemory  visitormemory.Status        `json:"visitor_memory"`
		// Cases are the open cases of the example visitors by address, or null
		// without investigations.read.
		Cases *map[string][]VisitCase `json:"cases"`
	}{
		window, now.Format(time.RFC3339Nano),
		groups, s.windowVisitors(from, now),
		evidenceview.SampleCoverage(analysis.snapshot, from, now), analysis.snapshot, s.memory.Status(time.Now()), s.sourceCases(examples, credentials),
	})
}

// visitFilter reads the severity (minimum), reading, rule and group filters of
// the session list. The second result identifies the filters inside a cursor;
// it is empty without any, so unfiltered cursors keep their form.
func visitFilter(values url.Values) (func(*evidenceview.Session) bool, string, error) {
	tests := []func(*evidenceview.Session) bool{}
	filters := url.Values{}
	if severity := values.Get("severity"); severity != "" {
		least := evidenceindex.Rank(severity)
		if least == 0 {
			return nil, "", evidenceindex.ErrQuery
		}
		tests = append(tests, func(v *evidenceview.Session) bool { return evidenceindex.Rank(v.MaxSeverity) >= least })
		filters.Set("severity", severity)
	}
	if reading := values.Get("reading"); reading != "" {
		switch reading {
		case evidenceview.AssessmentAgent, evidenceview.AssessmentAutomated, evidenceview.AssessmentHuman, evidenceview.AssessmentInconclusive:
		default:
			return nil, "", evidenceindex.ErrQuery
		}
		tests = append(tests, func(v *evidenceview.Session) bool { return v.Actor.Assessment == reading })
		filters.Set("reading", reading)
	}
	if rule := values.Get("rule"); rule != "" {
		if _, ok := rulecatalog.Lookup(rule); !ok {
			return nil, "", evidenceindex.ErrQuery
		}
		tests = append(tests, func(v *evidenceview.Session) bool {
			for _, id := range v.RuleIDs {
				if id == rule {
					return true
				}
			}
			return false
		})
		filters.Set("rule", rule)
	}
	if group := values.Get("group"); group != "" {
		match, ok := evidenceview.InGroup(group)
		if !ok {
			return nil, "", evidenceindex.ErrQuery
		}
		tests = append(tests, match)
		filters.Set("group", group)
	}
	key := filters.Encode()
	if key != "" {
		key = "|" + key
	}
	return func(v *evidenceview.Session) bool {
		for _, test := range tests {
			if !test(v) {
				return false
			}
		}
		return true
	}, key, nil
}

// VisitCase names an open investigation that already holds events of a visit.
type VisitCase struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"`
	// Events counts the visit's events attached to it.
	Events int `json:"events"`
}

// visitCases lists the investigations, neither closed nor archived, that hold any of the
// visit's local events, most recently updated first. It returns nil, sent as
// null, to callers whose role does not grant investigations.read.
func (s *Server) visitCases(session *evidenceview.Session, credentials caller) *[]VisitCase {
	if !s.grants(credentials.session.Principal).has(permission.InvestigationsRead) {
		return nil
	}
	local := map[string]bool{}
	for _, e := range session.Events {
		if localEvent(e) {
			local[e.ID] = true
		}
	}
	out := []VisitCase{}
	for _, item := range s.cases.List("") {
		if item.Status == "closed" {
			continue
		}
		events := 0
		for _, id := range item.EventIDs {
			if local[id] {
				events++
			}
		}
		if events > 0 {
			out = append(out, VisitCase{ID: item.ID, Title: item.Title, Status: item.Status, Events: events})
		}
	}
	return &out
}
