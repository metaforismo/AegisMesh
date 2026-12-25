package console

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/digest"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/observe"
)

type answers struct {
	overview OverviewResponse
	groups   struct {
		evidenceview.VisitGroups
		WindowVisitors evidenceview.WindowVisitors `json:"window_visitors"`
		WindowCoverage evidenceview.WindowCoverage `json:"window_coverage"`
	}
	sources struct {
		Total      int                          `json:"total"`
		BySeverity map[string]int               `json:"by_severity"`
		Local      evidenceview.LocalVisitors   `json:"local"`
		Visitors   *evidenceview.WindowVisitors `json:"visitors"`
		Coverage   evidenceview.WindowCoverage  `json:"window_coverage"`
	}
	sessions sessionPage
	plan     ExportPlan
	digest   *digest.Report
}

func ask(t *testing.T, s *Server, window string) answers {
	t.Helper()
	out := answers{}
	out.overview = fetch[OverviewResponse](t, s, "/api/v1/overview?window="+window)
	for path, into := range map[string]any{"visit-groups?": &out.groups, "sources?limit=1&": &out.sources, "sessions?limit=1&": &out.sessions, "export/plan?": &out.plan} {
		if err := json.Unmarshal(call(t, s, "analyst", "GET", "/api/v1/"+path+"window="+window, "", 200).Body.Bytes(), into); err != nil {
			t.Fatal(err)
		}
	}
	if window != "1h" { // the digest has two windows
		report := fetch[digest.Report](t, s, "/api/v1/digest?window="+window)
		out.digest = &report
	}
	return out
}

// disagreements asks who came, how many visits and events there were, how bad
// and since when, and returns every pair of answers that differ.
func (a answers) disagreements() []string {
	out := []string{}
	same := func(question string, first any, others map[string]any) {
		for _, where := range slices.Sorted(maps.Keys(others)) {
			if !reflect.DeepEqual(first, others[where]) {
				out = append(out, fmt.Sprintf("%s: overview says %+v, %s says %+v", question, first, where, others[where]))
			}
		}
	}
	who := func(v evidenceview.WindowVisitors) evidenceview.WindowVisitors {
		v.Period.Since, v.Period.Until = "", "" // the clock moved between two requests
		if v.Period.Complete {
			v.Period.CoversSince = ""
		}
		return v
	}
	v := who(a.overview.Visitors)
	visitors := map[string]any{"visit-groups": who(a.groups.WindowVisitors), "sources": who(*a.sources.Visitors)}
	events := map[string]any{"export/plan": a.plan.Events.Total}
	atHand := map[string]any{"visit-groups": a.groups.Visitors, "sources": a.sources.Total}
	since := map[string]any{"visit-groups": a.groups.WindowCoverage.OldestReadable, "sources": a.sources.Coverage.OldestReadable, "sessions": a.sessions.WindowCoverage.OldestReadable}
	local := map[string]any{"visit-groups": a.groups.Local}
	if a.digest != nil {
		visitors["digest"] = who(a.digest.Visitors)
		events["digest"] = a.digest.Totals.Events
		atHand["digest"], atHand["digest visit_groups"] = a.digest.Totals.Sources, a.digest.VisitGroups.Visitors
		since["digest"] = a.digest.WindowCoverage.OldestReadable
		local["digest"] = a.digest.VisitGroups.Local
		groups := a.digest.VisitGroups
		if len(groups.Groups) != len(a.groups.Groups) {
			out = append(out, fmt.Sprintf("groups: %d and %d", len(groups.Groups), len(a.groups.Groups)))
		} else {
			for i, g := range a.groups.Groups {
				if h := groups.Groups[i]; g.Code != h.Code || g.Visitors != h.Visitors || g.Visits != h.Visits || !reflect.DeepEqual(g.WholeWindow, h.WholeWindow) {
					out = append(out, fmt.Sprintf("group: %+v and %+v", g, h))
				}
			}
		}
	}
	same("who came", v, visitors)
	same("events at hand", a.overview.Totals.Events, events)
	same("visitors at hand", a.overview.Totals.Sources, atHand)
	same("events reach back to", a.overview.WindowCoverage.OldestReadable, since)
	same("local visitors at hand", a.sources.Local, local)
	same("addresses", v.Total, map[string]any{"export/plan": a.plan.Addresses.SourceKeys})
	same("addresses that are not global", v.Local.ThisMachine+v.Local.Other, map[string]any{"export/plan": a.plan.Addresses.NotGlobal})
	same("addresses complete", v.Period.Complete, map[string]any{"export/plan": a.plan.Addresses.Period.Complete})
	same("visits at hand", a.sessions.TotalMatched, map[string]any{"visit-groups": a.groups.Visits})
	if a.groups.WholeWindow != nil {
		same("everyone", v.Total, map[string]any{"visit-groups whole_window": a.groups.WholeWindow.Visitors})
	}
	return out
}

// TestOneQuestionOneAnswer asks every endpoint the same questions for the
// same period. An operator read 11,555 events in one place and 7,118 in another,
// 122 critical addresses and 78, and trusted neither.
func TestOneQuestionOneAnswer(t *testing.T) {
	remembering, seed := rememberingServer(t)
	for name, s := range map[string]*Server{"with memory": remembering, "without": largeServer(t)} {
		for window, length := range map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour} {
			t.Run(name+"/"+window, func(t *testing.T) {
				a := ask(t, s, window)
				// An event leaves the window every few seconds, perhaps between two
				// of the requests; that is not a disagreement.
				for range 4 {
					if len(a.disagreements()) == 0 {
						break
					}
					a = ask(t, s, window)
				}
				for _, problem := range a.disagreements() {
					t.Error(problem)
				}
				v := a.overview.Visitors
				if window != "7d" || name == "with memory" {
					if !v.Period.Complete {
						t.Errorf("%+v", v.Period)
					}
				} else if v.Period.Complete || v.Period.Note == "" || v.Period.CoversSince == "" {
					t.Errorf("incomplete without saying so: %+v", v.Period)
				}
				truth := evidenceindex.Sources(seed.all, time.Now().Add(-length), time.Now())
				critical := 0
				for _, source := range truth {
					if source.MaxSeverity == "critical" {
						critical++
					}
				}
				if name == "with memory" && (v.Total < len(truth) || v.Total > len(truth)+3 || v.BySeverity["critical"] < critical || v.BySeverity["critical"] > critical+3) {
					t.Errorf("%d addresses, %d critical; the stored history has %d and %d", v.Total, v.BySeverity["critical"], len(truth), critical)
				}
				t.Logf("visitors %d (%d critical, %d only remembered, %d local), complete %t; at hand: %d events (%d critical) of %d visitors in %d visits since %s",
					v.Total, v.BySeverity["critical"], v.OnlyRemembered, v.Local.ThisMachine, v.Period.Complete,
					a.overview.Totals.Events, a.overview.BySeverity["critical"], a.overview.Totals.Sources, a.groups.Visits, a.overview.WindowCoverage.OldestReadable)

				// Each group says what a file of the same group holds.
				for _, g := range a.groups.Groups {
					if g.Local.ThisMachine > a.groups.Local.ThisMachine || g.Visitors > a.groups.Visitors {
						t.Errorf("%+v", g)
					}
					plan := fetch[ExportPlan](t, s, "/api/v1/export/plan?window="+window+"&group="+url.QueryEscape(g.Code))
					want := g.Visitors
					if g.WholeWindow != nil {
						want = g.WholeWindow.Visitors
						if want < g.Visitors {
							t.Errorf("%s: %d in the whole window, %d at hand", g.Code, want, g.Visitors)
						}
					} else if window == "7d" && plan.Addresses.Period.Complete {
						t.Errorf("%s: a complete file for figures that are not", g.Code)
					}
					if off := plan.Addresses.SourceKeys - want; off > 1 || off < -1 {
						t.Errorf("%s: %d visitors, %d addresses in a file", g.Code, want, plan.Addresses.SourceKeys)
					}
				}
			})
		}
	}
}

// smallServer has one HTTP event from each of the given addresses.
func smallServer(t *testing.T, sources ...string) *Server {
	t.Helper()
	index, err := evidenceindex.New(1000, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	sequence := &event.Sequencer{}
	for _, source := range sources {
		body, _ := json.Marshal(map[string]string{"remote_host": source, "method": "GET", "path": "/"})
		e, err := event.New(sequence, "synthetic", event.SensorRef{ID: "web", Kind: "http"}, event.ClassificationInteraction, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		index.Add(e)
	}
	return consoleWith(t, index, nil, nil)
}

// TestLocalContactsAreNamed: contacts from this machine were counted among the
// visitors without a word, while the address files left them out.
func TestLocalContactsAreNamed(t *testing.T) {
	s := smallServer(t, "127.0.0.1", "[::1]", "10.0.0.7", "192.0.2.10", "synthetic-host")
	a := ask(t, s, "24h")
	for _, problem := range a.disagreements() {
		t.Error(problem)
	}
	for name, local := range map[string]evidenceview.LocalVisitors{
		"overview": a.overview.Visitors.Local, "groups": a.groups.Local, "sources": a.sources.Local, "digest": a.digest.Visitors.Local,
	} {
		if local.ThisMachine != 2 || local.Other != 1 || !strings.Contains(local.Note, "2 from this machine itself and 1 from private") {
			t.Errorf("%s: %+v", name, local)
		}
	}
	if p := a.plan.Addresses; p.Included != 1 || p.NotGlobalReasons["loopback"] != 2 || p.NotGlobalReasons["private"] != 1 || p.NotAnAddress != 1 {
		t.Errorf("%+v", p)
	}
	want := map[string]string{"127.0.0.1": "this_machine", "[::1]": "this_machine", "10.0.0.7": "private", "192.0.2.10": "internet", "synthetic-host": "unknown"}
	list, _ := allSources(t, s, "window=24h")
	visits := allSessions(t, s, "window=24h")
	if len(list) != len(want) || len(visits) != len(want) || len(a.overview.TopSources) != len(want) {
		t.Fatal(len(list), len(visits)) // nothing is hidden
	}
	for _, source := range list {
		if source.Locality != want[source.Source] {
			t.Errorf("%+v", source.SourceSummary)
		}
	}
	for _, visit := range visits {
		if visit.Locality != want[visit.Source] {
			t.Errorf("%+v", visit)
		}
	}
}
