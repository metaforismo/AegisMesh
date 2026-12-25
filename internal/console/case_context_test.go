package console

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

// caseVisitor is an agent-like visitor of the last day that came before.
func caseVisitor(t *testing.T, s *Server) SessionItem {
	t.Helper()
	page := fetch[struct{ Sessions []SessionItem }](t, s, "/api/v1/sessions?window=24h&reading="+evidenceview.AssessmentAgent+"&limit=200")
	for _, item := range page.Sessions {
		if item.MaxSeverity == "critical" {
			return item
		}
	}
	t.Fatal("the seed has no such visit")
	return SessionItem{}
}

// TestACaseKeepsTheReadingOfItsVisit: opening a case lost what the visit had
// been read as, and that the visitor had come before.
func TestACaseKeepsTheReadingOfItsVisit(t *testing.T) {
	s := largeServer(t)
	visit := caseVisitor(t, s)
	open := func(path, body string) investigationDetail {
		t.Helper()
		var out investigationDetail
		if err := json.Unmarshal(call(t, s, "analyst", "POST", path, body, 201).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	same := func(name string, got *CaseVisit) {
		t.Helper()
		if got == nil {
			t.Fatalf("%s: no visit", name)
		}
		if got.ID == nil || *got.ID != visit.ID || got.Source != visit.Source || got.EventCount != visit.EventCount || got.MaxSeverity != visit.MaxSeverity ||
			got.Reading == nil || got.Reading.Assessment != visit.Actor.Assessment || got.Reading.Summary != visit.Actor.Summary || got.Visitor.Seen != visit.Visitor.Seen ||
			got.Visitor.Visits != visit.Visitor.Visits || got.FiguresFrom != figuresIndex {
			t.Errorf("%s: %+v", name, got)
		}
	}
	created := open("/api/v1/sessions/"+visit.ID+"/investigation", `{}`)
	same("created", created.Visit)
	same("read", fetch[investigationDetail](t, s, "/api/v1/investigations/"+created.ID).Visit)

	// Made by hand from events of one visitor: the visit is found all the same.
	ids, _ := json.Marshal(created.EventIDs[:2])
	same("by hand", open("/api/v1/investigations", `{"title":"by hand","event_ids":`+string(ids)+`}`).Visit)
	if got := open("/api/v1/investigations", `{"title":"empty"}`); got.Visit != nil {
		t.Errorf("a case without events is about %+v", got.Visit)
	}
	campaign := fetch[CampaignList](t, s, "/api/v1/campaigns").Items[0]
	if got := open("/api/v1/campaigns/"+campaign.ID+"/investigation", `{}`); got.Visit != nil || got.Summary.Sources < 2 {
		t.Errorf("a campaign is not one visit: %+v", got.Visit)
	}

	// What to do next begins with the reader's own logs.
	steps := created.NextSteps
	if len(steps) < 3 || len(steps) > 5 || !strings.Contains(steps[0].Text, "your own firewall") || steps[0].RuleID != nil {
		t.Fatalf("%+v", steps)
	}
	for _, step := range steps[1 : len(steps)-1] {
		if step.RuleID == nil || step.Text == "" {
			t.Errorf("%+v", step)
		}
	}
	if first, ok := rulecatalog.Lookup(*steps[1].RuleID); !ok || first.Severity != created.Summary.MaxSeverity {
		t.Errorf("the most severe rule is not first: %+v", steps)
	}
}

// TestListsSayThatACaseExists: a visitor under investigation looked like any
// other in every list.
func TestListsSayThatACaseExists(t *testing.T) {
	s := largeServer(t)
	visit := caseVisitor(t, s)
	type marked struct {
		Cases map[string][]VisitCase `json:"cases"`
	}
	lists := []string{
		"/api/v1/sessions?window=24h&source=" + url.QueryEscape(visit.Source),
		"/api/v1/sources?window=24h&limit=200&sort=severity",
		"/api/v1/sources?scope=remembered&limit=200&sort=severity",
		"/api/v1/sources/" + url.PathEscape(visit.Source),
		"/api/v1/visit-groups?window=24h",
	}
	for _, path := range lists {
		if got := fetch[marked](t, s, path); got.Cases == nil || len(got.Cases) != 0 {
			t.Errorf("%s before any case: %+v", path, got.Cases)
		}
	}
	var opened investigationDetail
	if err := json.Unmarshal(call(t, s, "analyst", "POST", "/api/v1/sessions/"+visit.ID+"/investigation", `{"title":"Synthetic case"}`, 201).Body.Bytes(), &opened); err != nil {
		t.Fatal(err)
	}
	has := func(path string, want int) {
		t.Helper()
		w := call(t, s, "analyst", "GET", path, "", 200)
		var got marked
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		shown := strings.Contains(w.Body.String(), `"source":"`+visit.Source+`"`)
		cases := got.Cases[visit.Source]
		if !shown {
			if !strings.Contains(path, "remembered") && !strings.Contains(path, "groups") {
				t.Errorf("%s does not list the visitor", path)
			}
			if len(cases) != 0 {
				t.Errorf("%s: a case of a visitor it does not list", path)
			}
			return
		}
		if len(cases) != want || want == 1 && (cases[0].ID != opened.ID || cases[0].Events != len(opened.EventIDs)) || len(got.Cases) > want {
			t.Errorf("%s: %+v", path, got.Cases)
		}
	}
	for _, path := range lists {
		has(path, 1)
	}

	// The mark needs the permission that shows the case, and nothing less.
	for role, key := range singleRoles(t, s, permission.EvidenceRead) {
		for _, path := range lists {
			w := callKey(t, s, key, path)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"cases":null`) || strings.Contains(w.Body.String(), "Synthetic case") {
				t.Errorf("only %s, %s: %d", role, path, w.Code)
			}
		}
	}
	// And the case without the permission to read visits does not carry one.
	key := singleRoles(t, s, permission.InvestigationsRead)[permission.InvestigationsRead]
	w := callKey(t, s, key, "/api/v1/investigations/"+opened.ID)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"visit":null`) || !strings.Contains(w.Body.String(), "your own firewall") {
		t.Errorf("only investigations.read: %d %.200s", w.Code, w.Body)
	}

	call(t, s, "analyst", "PATCH", "/api/v1/investigations/"+opened.ID, `{"status":"closed"}`, 200)
	for _, path := range lists {
		has(path, 0)
	}
}

// TestACaseOutlivesTheSample: once the events of a visit left the index, the
// memory still says what it was.
func TestACaseOutlivesTheSample(t *testing.T) {
	s, seed := rememberingServer(t)
	view := s.views["default"]
	admin := caller{session: auth.Session{Principal: auth.Principal{ID: "cfg:admin", Name: "admin", Role: "admin"}}}
	for _, e := range seed.all { // oldest first
		if e.Severity != "critical" || e.Source == "" || !localEvent(e) {
			continue
		}
		got := view.caseVisit(investigations.Investigation{}, investigations.Evidence{Summaries: []evidenceindex.Summary{e}}, admin)
		if got == nil {
			t.Fatal("the visit is lost")
		}
		if got.ID != nil || got.FiguresFrom != figuresMemory || got.Source != e.Source || got.FirstSeen > e.Time || got.LastSeen < e.Time || got.EventCount == 0 || got.Visitor.Visits == 0 {
			t.Errorf("%+v", got)
		}
		if got.Reading == nil || got.Reading.Assessment == "" || got.Reading.Basis == nil {
			t.Errorf("reading %+v", got.Reading)
		}
		t.Logf("%s: %+v, reading %+v", e.Time, *got, *got.Reading)
		return
	}
}
