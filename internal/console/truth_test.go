package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/demoseed"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/observe"
)

// largeAt is when both large histories end, and what time it is for a server
// that shows them. The histories are made once for the whole package, which
// takes minutes under the race detector: by the wall clock they would grow old,
// and events would leave a window between two requests of one test.
var largeAt = sync.OnceValue(time.Now)

// largeIndex holds the large seeded history, whose campaigns, critical
// sources and byte budget are what the operator's report is about. It is
// built once; tests must not add to it.
var largeIndex = sync.OnceValues(func() (*evidenceindex.Index, error) {
	dir, err := os.MkdirTemp("", "aegismesh-truth-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	cfg, err := demoseed.Config(dir)
	if err != nil {
		return nil, err
	}
	enabled := true
	cfg.Correlation.Enabled = &enabled
	profile, err := demoseed.Lookup(demoseed.Large)
	if err != nil {
		return nil, err
	}
	index, err := evidenceindex.New(50000, observe.NewRegistry())
	if err != nil {
		return nil, err
	}
	// The byte budget keeps about 13,300 of these events; adding only the
	// newest 16,384 or more leaves the same index for a fraction of the work.
	const keep = 16384
	newest := make([]event.Envelope, 0, 2*keep)
	if _, err = demoseed.Generate(profile, cfg, largeAt(), func(e event.Envelope) error {
		if len(newest) == cap(newest) {
			newest = newest[:copy(newest, newest[keep:])]
		}
		newest = append(newest, e)
		return nil
	}); err != nil {
		return nil, err
	}
	for _, e := range newest {
		index.Add(e)
	}
	return index, nil
})

func largeServer(t *testing.T) *Server {
	t.Helper()
	index, err := largeIndex()
	if err != nil {
		t.Fatal(err)
	}
	operators := []config.Operator{}
	for _, role := range []string{"viewer", "analyst", "admin"} {
		operators = append(operators, config.Operator{Name: role, Role: role, TokenSHA256: auth.Digest("synthetic-" + role)})
	}
	s, err := New(Options{
		Config:   config.Console{Enabled: true, Listen: "127.0.0.1:0", SessionTTLSeconds: 3600, IndexMaxEvents: 50000, Operators: operators},
		StateDir: filepath.Join(t.TempDir(), "console"), Index: index, Runtime: absentRuntime{}, Meter: observe.NewRegistry(), Now: largeAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func bearer(s *Server, token, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+s.Addr()+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func callKey(t *testing.T, s *Server, key, path string) *httptest.ResponseRecorder {
	t.Helper()
	return bearer(s, key, "GET", path, "")
}

func call(t *testing.T, s *Server, role, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := bearer(s, "synthetic-"+role, method, path, body)
	if w.Code != want {
		t.Fatalf("%s %s: %d, want %d: %.300s", method, path, w.Code, want, w.Body)
	}
	return w
}

func fetch[T any](t *testing.T, s *Server, path string) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(call(t, s, "analyst", "GET", path, "", 200).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

type sessionPage struct {
	Sessions       []evidenceview.VisitSummary `json:"sessions"`
	TotalMatched   int                         `json:"total_matched"`
	NextCursor     string                      `json:"next_cursor"`
	WindowCoverage evidenceview.WindowCoverage `json:"window_coverage"`
}

func allSessions(t *testing.T, s *Server, query string) []evidenceview.VisitSummary {
	t.Helper()
	out, cursor := []evidenceview.VisitSummary{}, ""
	for {
		page := fetch[sessionPage](t, s, "/api/v1/sessions?limit=200&"+query+cursor)
		out = append(out, page.Sessions...)
		if page.NextCursor == "" {
			if len(out) != page.TotalMatched {
				t.Fatalf("%s: paged %d of %d", query, len(out), page.TotalMatched)
			}
			return out
		}
		cursor = "&cursor=" + url.QueryEscape(page.NextCursor)
	}
}

// TestVisitGroupsAgreeEverywhere: the groups endpoint, the digest and a full
// walk of the session list give the same visitors and visits, on the window
// whose sampled half once made 76 visitors look like 33.
func TestVisitGroupsAgreeEverywhere(t *testing.T) {
	s := largeServer(t)
	for _, window := range []string{"24h", "7d"} {
		t.Run(window, func(t *testing.T) {
			groups := fetch[struct {
				evidenceview.VisitGroups
				WindowCoverage evidenceview.WindowCoverage `json:"window_coverage"`
			}](t, s, "/api/v1/visit-groups?window="+window)
			digest := fetch[struct {
				VisitGroups evidenceview.VisitGroups `json:"visit_groups"`
			}](t, s, "/api/v1/digest?window="+window)
			if len(groups.Groups) < 5 || groups.Visits <= 200 {
				t.Fatalf("not the large history: %d groups, %d visits", len(groups.Groups), groups.Visits)
			}
			if len(digest.VisitGroups.Groups) != len(groups.Groups) || digest.VisitGroups.Visits != groups.Visits {
				t.Fatalf("digest %d/%d, groups %d/%d", len(digest.VisitGroups.Groups), digest.VisitGroups.Visits, len(groups.Groups), groups.Visits)
			}
			for i, g := range groups.Groups {
				t.Logf("%-32s %4d visitors (%d new) %4d visits", g.Code, g.Visitors, g.NewVisitors, g.Visits)
				if d := digest.VisitGroups.Groups[i]; d.Code != g.Code || d.Visitors != g.Visitors || d.Visits != g.Visits {
					t.Errorf("digest has %s %d/%d, groups %s %d/%d", d.Code, d.Visitors, d.Visits, g.Code, g.Visitors, g.Visits)
				}
				sources := map[string]bool{}
				members := allSessions(t, s, "window="+window+"&group="+url.QueryEscape(g.Code))
				for _, v := range members {
					sources[v.Source] = true
				}
				if len(members) != g.Visits || len(sources) != g.Visitors {
					t.Errorf("%s: list has %d visitors %d visits, group says %d and %d", g.Code, len(sources), len(members), g.Visitors, g.Visits)
				}
				if len(g.Examples) != min(g.Visitors, evidenceview.GroupVisits) {
					t.Errorf("%s: %d examples", g.Code, len(g.Examples))
				}
				seen := map[string]bool{}
				for _, v := range g.Examples {
					if seen[v.Source] || !slices.ContainsFunc(members, func(m evidenceview.VisitSummary) bool { return m.ID == v.ID }) {
						t.Errorf("%s: example %s repeats a visitor or is no member", g.Code, v.ID)
					}
					seen[v.Source] = true
				}
			}
			if window == "7d" && (groups.WindowCoverage.Status != evidenceview.WindowPartial || groups.WindowCoverage.LimitedBy != evidenceview.LimitIndexBytes) {
				t.Errorf("a week of history does not fit the index: %+v", groups.WindowCoverage)
			}
		})
	}
}

func TestSessionFilters(t *testing.T) {
	s := largeServer(t)
	every := allSessions(t, s, "window=24h")
	for query, keep := range map[string]func(evidenceview.VisitSummary) bool{
		"severity=critical":         func(v evidenceview.VisitSummary) bool { return v.MaxSeverity == "critical" },
		"severity=high":             func(v evidenceview.VisitSummary) bool { return v.MaxSeverity == "critical" || v.MaxSeverity == "high" },
		"reading=likely_human":      func(v evidenceview.VisitSummary) bool { return v.Actor.Assessment == "likely_human" },
		"rule=COR-007":              func(v evidenceview.VisitSummary) bool { return slices.Contains(v.RuleIDs, "COR-007") },
		"rule=HT-001&severity=high": func(v evidenceview.VisitSummary) bool { return slices.Contains(v.RuleIDs, "HT-001") },
	} {
		want := 0
		for _, v := range every {
			if keep(v) {
				want++
			}
		}
		got := allSessions(t, s, "window=24h&"+query)
		for _, v := range got {
			if !keep(v) {
				t.Errorf("%s kept %s", query, v.ID)
			}
		}
		if len(got) != want || want == 0 || want == len(every) {
			t.Errorf("%s: %d of %d, want %d", query, len(got), len(every), want)
		}
	}
	for _, query := range []string{"severity=urgent", "reading=human", "rule=NOPE-1", "group=everything", "group=rule:LLM-001", "group=rule:HT-001"} {
		call(t, s, "viewer", "GET", "/api/v1/sessions?"+query, "", 400)
	}
	// A cursor belongs to its filters.
	page := fetch[sessionPage](t, s, "/api/v1/sessions?window=24h&limit=1&severity=high")
	call(t, s, "viewer", "GET", "/api/v1/sessions?window=24h&limit=1&severity=critical&cursor="+url.QueryEscape(page.NextCursor), "", 400)
}

type sourcePage struct {
	Sources    []evidenceindex.SourceSummary `json:"sources"`
	Total      int                           `json:"total"`
	BySeverity map[string]int                `json:"by_severity"`
	NextCursor string                        `json:"next_cursor"`
}

// TestSourcesReachEveryCriticalOne: the busiest 200 hid most critical sources.
func TestSourcesReachEveryCriticalOne(t *testing.T) {
	s := largeServer(t)
	values := map[string]func(evidenceindex.SourceSummary) string{
		"events":         func(v evidenceindex.SourceSummary) string { return fmt.Sprintf("%09d", v.Events) },
		"severity":       func(v evidenceindex.SourceSummary) string { return strconv.Itoa(evidenceindex.Rank(v.MaxSeverity)) },
		"last_seen":      func(v evidenceindex.SourceSummary) string { return v.LastSeen },
		"canary_touches": func(v evidenceindex.SourceSummary) string { return fmt.Sprintf("%09d", v.CanaryInvocations) },
	}
	for order, value := range values {
		t.Run(order, func(t *testing.T) {
			seen, cursor, previous, critical := map[string]bool{}, "", "~", 0
			for {
				page := fetch[sourcePage](t, s, "/api/v1/sources?window=24h&limit=37&sort="+order+cursor)
				for _, v := range page.Sources {
					if seen[v.Source] || value(v) > previous {
						t.Fatalf("%s repeated or out of order", v.Source)
					}
					seen[v.Source], previous = true, value(v)
					if v.MaxSeverity == "critical" {
						critical++
					}
				}
				if page.NextCursor == "" {
					if len(seen) != page.Total || critical != page.BySeverity["critical"] || critical <= 39 {
						t.Fatalf("paged %d of %d sources, %d of %d critical", len(seen), page.Total, critical, page.BySeverity["critical"])
					}
					return
				}
				cursor = "&cursor=" + url.QueryEscape(page.NextCursor)
			}
		})
	}
	first := fetch[sourcePage](t, s, "/api/v1/sources?window=24h&limit=5&sort=severity")
	for _, query := range []string{"sort=risk", "sort=events&cursor=" + url.QueryEscape(first.NextCursor), "window=7d&sort=severity&cursor=" + url.QueryEscape(first.NextCursor), "cursor=x"} {
		call(t, s, "viewer", "GET", "/api/v1/sources?limit=5&"+query, "", 400)
	}
	// Without parameters the order is what it always was.
	plain := fetch[sourcePage](t, s, "/api/v1/sources?limit=200")
	if !slices.IsSortedFunc(plain.Sources, func(a, b evidenceindex.SourceSummary) int { return b.Events - a.Events }) {
		t.Fatal("default order changed")
	}
}

// TestCampaignExportCoversEverySource: the campaign lists 20 sources; the
// download has all of them, with today's permission, audit and bounds.
func TestCampaignExportCoversEverySource(t *testing.T) {
	s := largeServer(t)
	var largest evidenceview.Campaign
	for _, campaign := range s.views["default"].analysis().Campaigns().Campaigns {
		if campaign.SourceCount > largest.SourceCount {
			largest = campaign
		}
	}
	if largest.SourceCount <= evidenceview.CampaignSourceLimit {
		t.Fatalf("largest campaign has %d sources", largest.SourceCount)
	}
	for _, format := range []string{"txt", "csv", "stix"} {
		w := call(t, s, "analyst", "GET", "/api/v1/export/indicators?campaign="+largest.ID+"&format="+format, "", 200)
		if got := w.Header().Get("X-AegisMesh-Indicators"); got != strconv.Itoa(largest.SourceCount) {
			t.Errorf("%s: %s indicators for %d sources", format, got, largest.SourceCount)
		}
	}
	call(t, s, "analyst", "GET", "/api/v1/export/events?campaign="+largest.ID+"&format=cef", "", 200)
	body := call(t, s, "admin", "GET", "/api/v1/audit?limit=10", "", 200).Body.String()
	if strings.Count(body, largest.ID) != 4 {
		t.Errorf("campaign downloads not audited by campaign: %s", body)
	}
	call(t, s, "viewer", "GET", "/api/v1/export/indicators?campaign="+largest.ID+"&format=txt", "", 403)
	call(t, s, "analyst", "GET", "/api/v1/export/indicators?campaign=cmp_000000000000&format=txt", "", 404)
	call(t, s, "analyst", "GET", "/api/v1/export/indicators?campaign=cmp_x&format=txt", "", 400)
	call(t, s, "analyst", "GET", "/api/v1/export/indicators?window=24h&campaign="+largest.ID+"&format=txt", "", 400)

	// The window's addresses need no investigation either.
	window := fetch[sourcePage](t, s, "/api/v1/sources?window=24h")
	for _, format := range []string{"txt", "csv", "stix"} {
		w := call(t, s, "analyst", "GET", "/api/v1/export/indicators?window=24h&format="+format, "", 200)
		if got := w.Header().Get("X-AegisMesh-Indicators"); got != strconv.Itoa(window.Total) {
			t.Errorf("%s: %s indicators for %d sources", format, got, window.Total)
		}
	}
}

// TestOverviewSaysWhatItCovers: a week was announced over under two days of
// readable history, with the tool's own signals counted as events.
func TestOverviewSaysWhatItCovers(t *testing.T) {
	s := largeServer(t)
	for window, status := range map[string]string{"24h": evidenceview.WindowFull, "7d": evidenceview.WindowPartial} {
		overview := fetch[OverviewResponse](t, s, "/api/v1/overview?window="+window)
		if overview.VisitorEvents != overview.Totals.Interaction+overview.Totals.CanaryInvocation || overview.ToolSignals == 0 ||
			overview.VisitorEvents+overview.ToolSignals != overview.Totals.Events {
			t.Errorf("%s: %d + %d of %+v", window, overview.VisitorEvents, overview.ToolSignals, overview.Totals)
		}
		c := overview.WindowCoverage
		if c.Status != status || c.LimitedBy != evidenceview.LimitIndexBytes || c.OldestReadable != overview.Index.Oldest {
			t.Errorf("%s: %+v", window, c)
		}
	}
}

func TestSessionNamesOtherVisitsAndCases(t *testing.T) {
	s := largeServer(t)
	sessions := s.views["default"].analysis().Sessions()
	bySource := map[string][]evidenceview.Session{}
	for _, v := range sessions {
		bySource[v.Source] = append(bySource[v.Source], v)
	}
	var visits []evidenceview.Session
	for _, group := range bySource {
		if len(group) > len(visits) {
			visits = group
		}
	}
	if len(visits) < 2 {
		t.Fatal("no returning source in the seeded history")
	}
	type detail struct {
		OtherVisits evidenceview.Others `json:"other_visits"`
		Cases       *[]VisitCase        `json:"cases"`
	}
	path := "/api/v1/sessions/" + visits[1].ID
	got := fetch[detail](t, s, path)
	if got.OtherVisits.Count != len(visits)-1 || got.OtherVisits.Latest == nil || got.OtherVisits.Latest.ID != visits[0].ID || got.OtherVisits.MaxSeverity == "" ||
		got.Cases == nil || len(*got.Cases) != 0 {
		t.Fatalf("%+v", got)
	}
	var created struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	}
	if err := json.Unmarshal(call(t, s, "analyst", "POST", path+"/investigation", `{}`, 201).Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	got = fetch[detail](t, s, path)
	if got.Cases == nil || len(*got.Cases) != 1 || (*got.Cases)[0].ID != created.ID || (*got.Cases)[0].Title != created.Title || (*got.Cases)[0].Events == 0 {
		t.Fatalf("the open case is not named: %+v", got.Cases)
	}
	if other := fetch[detail](t, s, "/api/v1/sessions/"+visits[0].ID); len(*other.Cases) != 0 {
		t.Fatalf("a case of another visit is named: %+v", *other.Cases)
	}
	if hidden := s.views["default"].visitCases(&visits[1], caller{session: auth.Session{Principal: auth.Principal{Role: "role_without_investigations"}}}); hidden != nil {
		t.Fatalf("cases named to a role that cannot read them: %+v", *hidden)
	}
	call(t, s, "analyst", "PATCH", "/api/v1/investigations/"+created.ID, `{"status":"closed"}`, 200)
	if got = fetch[detail](t, s, path); len(*got.Cases) != 0 {
		t.Fatalf("a closed case is named: %+v", *got.Cases)
	}
	call(t, s, "analyst", "PATCH", "/api/v1/investigations/"+created.ID, `{"status":"open"}`, 200)
	call(t, s, "analyst", "POST", "/api/v1/investigations/"+created.ID+"/archive", `{}`, 200)
	if got = fetch[detail](t, s, path); len(*got.Cases) != 0 {
		t.Fatalf("an archived case is named: %+v", *got.Cases)
	}
}
