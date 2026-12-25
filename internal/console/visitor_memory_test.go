package console

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/demoseed"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/observe"
)

type rememberedSeed struct {
	index  *evidenceindex.Index
	memory *visitormemory.Memory
	// all is the projection of every event of the history, counted once.
	all []evidenceindex.Summary
}

// largeMemory is the large history read the way a start reads it: through the
// index, which keeps the newest part, into a memory that is not saved. Tests
// must not add to it.
var largeMemory = sync.OnceValues(func() (rememberedSeed, error) {
	var out rememberedSeed
	dir, err := os.MkdirTemp("", "aegismesh-memory-")
	if err != nil {
		return out, err
	}
	defer os.RemoveAll(dir)
	cfg, err := demoseed.Config(dir)
	if err != nil {
		return out, err
	}
	enabled := true
	cfg.Correlation.Enabled = &enabled
	profile, err := demoseed.Lookup(demoseed.Large)
	if err != nil {
		return out, err
	}
	if out.index, err = evidenceindex.New(50000, observe.NewRegistry()); err != nil {
		return out, err
	}
	out.memory = visitormemory.Open("", visitormemory.Options{
		Tenant: "default", MaxAge: 30 * 24 * time.Hour, Events: out.index.SourceEvents, Unsaved: visitormemory.ReasonEncryption,
	})
	if _, err = demoseed.Generate(profile, cfg, time.Now(), func(e event.Envelope) error {
		if summary, added := out.index.Insert(e, ""); added {
			out.memory.Replay(summary, visitormemory.Position{})
			out.all = append(out.all, summary)
		}
		return nil
	}); err != nil {
		return out, err
	}
	out.memory.Ready(time.Now())
	return out, nil
})

func consoleWith(t *testing.T, index *evidenceindex.Index, memories map[string]*visitormemory.Memory, configure func(*Options)) *Server {
	t.Helper()
	operators := []config.Operator{}
	for _, role := range []string{"viewer", "analyst", "admin"} {
		operators = append(operators, config.Operator{Name: role, Role: role, TokenSHA256: auth.Digest("synthetic-" + role)})
	}
	opts := Options{
		Config:   config.Console{Enabled: true, Listen: "127.0.0.1:0", SessionTTLSeconds: 3600, IndexMaxEvents: 50000, Operators: operators},
		StateDir: filepath.Join(t.TempDir(), "console"), Index: index, Memories: memories, Runtime: absentRuntime{}, Meter: observe.NewRegistry(),
	}
	if configure != nil {
		configure(&opts)
	}
	s, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s
}

func rememberingServer(t *testing.T) (*Server, rememberedSeed) {
	t.Helper()
	seed, err := largeMemory()
	if err != nil {
		t.Fatal(err)
	}
	return consoleWith(t, seed.index, map[string]*visitormemory.Memory{"default": seed.memory}, nil), seed
}

type rememberedPage struct {
	Sources       []SourceItem            `json:"sources"`
	Total         int                     `json:"total"`
	BySeen        evidenceview.SeenCounts `json:"by_seen"`
	Scope         string                  `json:"scope"`
	FiguresFrom   string                  `json:"figures_from"`
	NextCursor    string                  `json:"next_cursor"`
	Coverage      json.RawMessage         `json:"window_coverage"`
	VisitorMemory visitormemory.Status    `json:"visitor_memory"`
}

func allSources(t *testing.T, s *Server, query string) ([]SourceItem, rememberedPage) {
	t.Helper()
	out, cursor := []SourceItem{}, ""
	for {
		page := fetch[rememberedPage](t, s, "/api/v1/sources?limit=200&"+query+cursor)
		out = append(out, page.Sources...)
		if page.NextCursor == "" {
			if len(out) != page.Total {
				t.Fatalf("%s: paged %d of %d", query, len(out), page.Total)
			}
			return out, page
		}
		cursor = "&cursor=" + url.QueryEscape(page.NextCursor)
	}
}

// The remembered list has every address of the stored history with its true
// first sighting; the indexed list keeps its own figures and says what it lacks.
func TestSourcesBeyondTheSample(t *testing.T) {
	s, seed := rememberingServer(t)
	truth := map[string]evidenceindex.SourceSummary{}
	for _, source := range evidenceindex.Sources(seed.all, time.Time{}, time.Now().Add(time.Hour)) {
		truth[source.Source] = source
	}
	remembered, page := allSources(t, s, "scope=remembered")
	if len(remembered) != len(truth) || page.FiguresFrom != "memory" || string(page.Coverage) != "null" || page.VisitorMemory.Sources != len(truth) {
		t.Fatalf("%d of %d addresses, %+v", len(remembered), len(truth), page.VisitorMemory)
	}
	gone := ""
	for _, item := range remembered {
		if want := truth[item.Source]; text(item.SourceSummary) != text(want) {
			t.Fatalf("%+v, stored %+v", item.SourceSummary, want)
		}
		if item.IndexedEvents == 0 {
			gone = item.Source
		}
	}
	if gone == "" {
		t.Fatal("fixture: every address is indexed")
	}

	indexed, page := allSources(t, s, "window=24h")
	if page.FiguresFrom != "index" || page.BySeen.FirstTime+page.BySeen.Before+page.BySeen.Unknown != len(indexed) || page.BySeen.FirstTime == 0 || page.BySeen.Before == 0 {
		t.Fatalf("%+v of %d", page.BySeen, len(indexed))
	}
	since := time.Now().Add(-24 * time.Hour)
	for _, item := range indexed {
		first, _ := time.Parse(time.RFC3339Nano, truth[item.Source].FirstSeen)
		// Leave out the few minutes the test itself takes.
		if first.Sub(since).Abs() < time.Hour {
			continue
		}
		if want := map[bool]string{true: "before", false: "first_time"}[first.Before(since)]; item.Seen != want || item.Memory == nil || item.Memory.FirstSeen != truth[item.Source].FirstSeen {
			t.Fatalf("%s first came %s and is called %q: %+v", item.Source, first, item.Seen, item.Memory)
		}
	}
	first, _ := allSources(t, s, "window=24h&seen=first_time")
	if len(first) != page.BySeen.FirstTime || slices.ContainsFunc(first, func(i SourceItem) bool { return i.Seen != "first_time" }) {
		t.Fatalf("%d of %d", len(first), page.BySeen.FirstTime)
	}

	// An address with nothing left to open still has a page.
	type detail struct {
		Source        evidenceindex.SourceSummary `json:"source"`
		FiguresFrom   string                      `json:"figures_from"`
		IndexedEvents int                         `json:"indexed_events"`
		Events        []json.RawMessage           `json:"events"`
		Memory        *SourceMemory               `json:"memory"`
		LatestVisit   visitormemory.Place         `json:"latest_visit"`
	}
	got := fetch[detail](t, s, "/api/v1/sources/"+url.PathEscape(gone))
	if got.FiguresFrom != "memory" || got.IndexedEvents != 0 || got.Events == nil || len(got.Events) != 0 || got.Memory == nil ||
		len(got.Memory.VisitList) != got.Memory.Visits || text(got.Source) != text(truth[gone]) || got.LatestVisit.Visits != got.Memory.Visits {
		t.Fatalf("%+v", got)
	}
	for _, order := range []string{"events", "severity", "last_seen", "canary_touches", "first_seen", "visits"} {
		if list, _ := allSources(t, s, "scope=remembered&window=7d&sort="+order); len(list) == 0 {
			t.Error(order)
		}
	}
	for _, query := range []string{"scope=all", "seen=new", "sort=visits", "sort=first_seen", "window=30d", "scope=remembered&window=2h"} {
		call(t, s, "viewer", "GET", "/api/v1/sources?"+query, "", 400)
	}
	next := fetch[rememberedPage](t, s, "/api/v1/sources?limit=5&scope=remembered").NextCursor
	call(t, s, "viewer", "GET", "/api/v1/sources?limit=5&sort=last_seen&cursor="+url.QueryEscape(next), "", 400)
	call(t, s, "viewer", "GET", "/api/v1/sources/192.0.2.255", "", 404)
}

func text(value any) string {
	body, _ := json.Marshal(value)
	return string(body)
}

// A visit says where it stands among all visits of its address, and its own
// figures stay those of the sample.
func TestSessionsKnowEarlierVisits(t *testing.T) {
	s, seed := rememberingServer(t)
	visits := map[string][]evidenceview.Session{} // newest first
	full := evidenceview.Sessions("default", seed.all)
	for _, v := range full {
		visits[v.Source] = append(visits[v.Source], v)
	}
	type item struct {
		ID, Source string
		LastSeen   string              `json:"last_seen"`
		Visitor    visitormemory.Place `json:"visitor"`
	}
	type page struct {
		Sessions     []item `json:"sessions"`
		TotalMatched int    `json:"total_matched"`
	}
	list := fetch[page](t, s, "/api/v1/sessions?window=24h&limit=200")
	returning := item{}
	for _, v := range list.Sessions {
		all := visits[v.Source]
		position := slices.IndexFunc(all, func(w evidenceview.Session) bool { return w.LastSeen == v.LastSeen })
		earlier := len(all) - 1 - position
		if position < 0 || v.Visitor.Earlier == nil || *v.Visitor.Earlier != earlier || v.Visitor.Visits != len(all) || v.Visitor.FirstSeen != all[len(all)-1].FirstSeen ||
			v.Visitor.StartedAt != all[position].FirstSeen || v.Visitor.Seen != map[bool]string{true: "before", false: "first_time"}[earlier > 0] {
			t.Fatalf("%s: %+v, %d earlier of %d", v.Source, v.Visitor, earlier, len(all))
		}
		if earlier > 0 && v.Visitor.PreviousVisit != all[position+1].LastSeen {
			t.Fatalf("%+v", v.Visitor)
		}
		if len(all) > len(visits[returning.Source]) {
			returning = v
		}
	}
	first, before := fetch[page](t, s, "/api/v1/sessions?window=24h&seen=first_time"), fetch[page](t, s, "/api/v1/sessions?window=24h&seen=before")
	if first.TotalMatched+before.TotalMatched != list.TotalMatched || first.TotalMatched == 0 || before.TotalMatched == 0 {
		t.Fatalf("%d + %d of %d", first.TotalMatched, before.TotalMatched, list.TotalMatched)
	}
	call(t, s, "viewer", "GET", "/api/v1/sessions?seen=new", "", 400)

	detail := fetch[struct {
		ID          string              `json:"id"`
		OtherVisits evidenceview.Others `json:"other_visits"`
		Memory      *SourceMemory       `json:"memory"`
	}](t, s, "/api/v1/sessions/"+returning.ID)
	want := visits[returning.Source]
	if detail.Memory == nil || len(detail.Memory.VisitList) != len(want) || detail.OtherVisits.Count >= len(want) {
		t.Fatalf("%d in the sample, %+v", detail.OtherVisits.Count, detail.Memory)
	}
	linked := 0
	for i, v := range detail.Memory.VisitList {
		if v.FirstSeen != want[i].FirstSeen || v.EventCount != want[i].EventCount || v.Reading != nil && v.Reading.Assessment != want[i].Actor.Assessment {
			t.Fatalf("%+v, stored %s %d %s", v, want[i].FirstSeen, want[i].EventCount, want[i].Actor.Assessment)
		}
		if v.SessionID != nil {
			linked++
		}
	}
	if linked != detail.OtherVisits.Count+1 {
		t.Fatalf("%d visits can be opened, the sample has %d", linked, detail.OtherVisits.Count+1)
	}
}

func TestCampaignsBeforeTheSample(t *testing.T) {
	s, seed := rememberingServer(t)
	truth := map[string]evidenceview.Campaign{}
	for _, c := range evidenceview.Campaigns("default", evidenceview.Sessions("default", seed.all)).Campaigns {
		truth[c.ID] = c
	}
	list := fetch[struct {
		Items           []CampaignItem           `json:"items"`
		Total           int                      `json:"total_campaigns"`
		Remembered      []visitormemory.Campaign `json:"remembered"`
		TotalRemembered int                      `json:"total_remembered"`
	}](t, s, "/api/v1/campaigns")
	if len(list.Items) != list.Total || len(list.Items)+len(list.Remembered) != len(truth) || len(list.Remembered) == 0 || list.TotalRemembered != len(list.Remembered) {
		t.Fatalf("%d in the sample and %d only remembered, %d stored", len(list.Items), len(list.Remembered), len(truth))
	}
	known := 0
	for _, item := range list.Items {
		want := truth[item.ID]
		if item.Memory == nil || item.Memory.Visits != want.SessionCount || item.Memory.Sources != want.SourceCount || item.Memory.FirstSeen != want.FirstSeen || item.SessionCount > want.SessionCount {
			t.Fatalf("%+v, stored %+v", item.Memory, want)
		}
		if item.BeforeSample {
			known++
		}
	}
	if known == 0 {
		t.Fatal("no campaign is older than the sample")
	}
	oldest := s.views["default"].analysis().snapshot.Events
	joined := 0
	for _, earlier := range list.Remembered {
		want := truth[earlier.ID]
		body := call(t, s, "viewer", "GET", "/api/v1/campaigns/"+earlier.ID, "", 200).Body.String()
		var detail campaignResponse
		if err := json.Unmarshal([]byte(body), &detail); err != nil {
			t.Fatal(err)
		}
		if detail.FiguresFrom != "memory" || detail.SessionCount != want.SessionCount || detail.SourceCount != want.SourceCount || detail.EventCount != want.EventCount ||
			detail.Label != "" || detail.BeforeSample != (earlier.SharedSince < oldest[len(oldest)-1].Time) || len(detail.RememberedVisits) != min(want.SessionCount, maxRememberedVisits) || !slices.Equal(detail.Sources, want.Sources) {
			t.Fatalf("%s\nstored %+v", body, want)
		}
		// The sample may still have one of its addresses; that visit opens.
		for _, visit := range detail.RememberedVisits {
			if visit.SessionID != nil {
				joined++
				call(t, s, "viewer", "GET", "/api/v1/sessions/"+*visit.SessionID, "", 200)
			}
		}
	}
	if joined == 0 {
		t.Fatal("fixture: no campaign that the sample has half of")
	}
	call(t, s, "viewer", "GET", "/api/v1/campaigns/cmp_000000000000", "", 404)
}

func TestWindowsSayWhoIsNew(t *testing.T) {
	s, seed := rememberingServer(t)
	overview := fetch[OverviewResponse](t, s, "/api/v1/overview?window=24h")
	seen := overview.SourcesSeen
	if seen.FirstTime+seen.Before+seen.Unknown != overview.Totals.Sources || seen.FirstTime == 0 || seen.Before == 0 || seen.Unknown != 0 {
		t.Fatalf("%+v of %d", seen, overview.Totals.Sources)
	}
	// Who came before a window is told only when the history begins before it.
	// The seed ages while the tests run, so the windows begin at fixed distances
	// from its first event and not from now.
	came, start := map[string]time.Time{}, time.Now()
	for _, e := range seed.all {
		at, err := time.Parse(time.RFC3339Nano, e.Time)
		if err != nil {
			t.Fatal(err)
		}
		if known, ok := came[e.Source]; e.Source != "" && (!ok || at.Before(known)) {
			came[e.Source] = at
		}
		if at.Before(start) {
			start = at
		}
	}
	names := slices.Collect(maps.Keys(came))
	if got := s.views["default"].countSeen(names, start.Add(-time.Minute)); got != (evidenceview.SeenCounts{Unknown: len(names)}) {
		t.Errorf("before the history began: %+v of %d", got, len(names))
	}
	from := start.Add(24 * time.Hour)
	truth := evidenceview.SeenCounts{}
	for _, at := range came {
		if at.Before(from) {
			truth.Before++
		} else {
			truth.FirstTime++
		}
	}
	if got := s.views["default"].countSeen(names, from); got != truth || truth.Before == 0 || truth.FirstTime == 0 {
		t.Errorf("a day into the history: %+v, want %+v", got, truth)
	}
	groups := fetch[evidenceview.VisitGroups](t, s, "/api/v1/visit-groups?window=24h")
	digest := fetch[struct {
		VisitGroups   evidenceview.VisitGroups `json:"visit_groups"`
		VisitorMemory visitormemory.Status     `json:"visitor_memory"`
	}](t, s, "/api/v1/digest?window=24h")
	if digest.VisitorMemory.Sources == 0 || groups.Seen == nil || digest.VisitGroups.Seen == nil || *groups.Seen != *digest.VisitGroups.Seen {
		t.Fatalf("%+v %+v", groups.Seen, digest.VisitGroups.Seen)
	}
	first := map[string]string{}
	for _, source := range evidenceindex.Sources(seed.all, time.Time{}, time.Now().Add(time.Hour)) {
		first[source.Source] = source.FirstSeen
	}
	since := time.Now().Add(-24 * time.Hour)
	for _, group := range groups.Groups {
		if group.Seen.FirstTime+group.Seen.Before+group.Seen.Unknown != group.Visitors {
			t.Errorf("%s: %+v of %d", group.Code, group.Seen, group.Visitors)
		}
		for _, example := range group.Examples {
			if at, _ := time.Parse(time.RFC3339Nano, first[example.Source]); at.Before(since.Add(-time.Hour)) && example.Seen != "before" {
				t.Errorf("%s came first at %s and is %q", example.Source, at, example.Seen)
			}
		}
	}
}

// TestVisitorMemorySinglePermissions calls every changed surface as roles that
// hold exactly one permission: an address, and the memory of one, is for
// evidence.read only, counts for whoever may read the figures beside them.
func TestVisitorMemorySinglePermissions(t *testing.T) {
	s, seed := rememberingServer(t)
	gone, earlier := "", ""
	remembered, _ := allSources(t, s, "scope=remembered")
	for _, item := range remembered {
		if item.IndexedEvents == 0 {
			gone = item.Source
		}
	}
	sampled := map[string]bool{}
	for _, c := range s.views["default"].analysis().Campaigns().Campaigns {
		sampled[c.ID] = true
	}
	for _, c := range seed.memory.Campaigns().List {
		if !sampled[c.ID] {
			earlier = c.ID
		}
	}
	roles := []string{
		permission.EvidenceRead, permission.AnalysisRead, permission.EvidenceExport, permission.InvestigationsRead,
		permission.ReportsDownload, permission.SettingsRead, permission.SystemRead,
	}
	keys := singleRoles(t, s, roles...)
	for path, needs := range map[string]string{
		"/api/v1/sources?scope=remembered&limit=200": permission.EvidenceRead,
		"/api/v1/sources?window=24h&seen=first_time": permission.EvidenceRead,
		"/api/v1/sources/" + gone:                    permission.EvidenceRead,
		"/api/v1/sessions?window=24h&seen=before":    permission.EvidenceRead,
		"/api/v1/campaigns":                          permission.EvidenceRead,
		"/api/v1/campaigns/" + earlier:               permission.EvidenceRead,
		"/api/v1/overview?window=24h":                permission.EvidenceRead,
		"/api/v1/visit-groups?window=24h":            permission.EvidenceRead,
		"/api/v1/digest?window=24h":                  permission.AnalysisRead,
		"/api/v1/posture":                            permission.AnalysisRead,
		"/api/v1/admin/settings":                     permission.SettingsRead,
		"/api/v1/system":                             permission.SystemRead,
	} {
		for _, role := range roles {
			want := 403
			if role == needs {
				want = 200
			}
			w := callKey(t, s, keys[role], path)
			if w.Code != want {
				t.Errorf("%s with only %s: %d, want %d", path, role, w.Code, want)
			}
			if role == permission.EvidenceRead {
				continue
			}
			body := w.Body.String()
			if secret := leaked(s, body); secret != "" {
				t.Errorf("%s gives %s to a role with only %s", path, secret, role)
			}
			for _, item := range remembered {
				if strings.Contains(body, `"`+item.Source+`"`) {
					t.Errorf("%s gives a remembered address to a role with only %s", path, role)
					break
				}
			}
			if strings.Contains(body, "cmp_") {
				t.Errorf("%s names a campaign to a role with only %s", path, role)
			}
		}
	}
	// Notifications need no permission of their own; what they say of a source
	// goes with the item.
	for _, role := range roles {
		w := callKey(t, s, keys[role], "/api/v1/notifications?limit=200")
		if has := strings.Contains(w.Body.String(), `"seen"`); w.Code != 200 || has && role != permission.EvidenceRead {
			t.Errorf("only %s: %d, seen %v", role, w.Code, has)
		}
	}
	// A campaign that left the sample still has its addresses to export.
	for _, role := range roles {
		want := 403
		if role == permission.EvidenceExport {
			want = 200
		}
		for _, path := range []string{"/api/v1/export/indicators?format=txt&campaign=", "/api/v1/export/events?format=ecs&campaign=", "/api/v1/export/plan?campaign="} {
			if w := callKey(t, s, keys[role], path+earlier); w.Code != want {
				t.Errorf("%s of a remembered campaign with only %s: %d", path, role, w.Code)
			}
		}
	}
}

func arrival(t *testing.T, n int, at time.Time, source, rule string) event.Envelope {
	t.Helper()
	detection := ""
	if rule != "" {
		detection = fmt.Sprintf(`,"detection":{"action":"observe","findings":[{"rule_id":%q,"confidence":"high"}]}`, rule)
	}
	e, err := event.New(&event.Sequencer{}, "test", event.SensorRef{ID: "web", Kind: "http"}, event.ClassificationInteraction,
		json.RawMessage(fmt.Sprintf(`{"method":"GET","path":"/","remote_host":%q,"response":{"status":200}%s}`, source, detection)), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.ID, e.Time = fmt.Sprintf("%032x", n), at.UTC()
	return e
}

// Each tenant has its own memory, and nothing of one shows in the other.
func TestVisitorMemoryIsPerTenant(t *testing.T) {
	now := time.Now()
	indexes, memories := map[string]*evidenceindex.Index{}, map[string]*visitormemory.Memory{}
	for i, name := range []string{"alpha", "bravo"} {
		index, err := evidenceindex.New(1000, observe.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		memory := visitormemory.Open("", visitormemory.Options{Tenant: name, MaxAge: 30 * 24 * time.Hour, Events: index.SourceEvents, Unsaved: visitormemory.ReasonEncryption})
		memory.Ready(now.Add(-48 * time.Hour))
		// Both see one address; only alpha saw it before.
		for n, at := range []time.Time{now.Add(-30 * time.Hour), now.Add(-time.Hour)} {
			if i == 1 && n == 0 {
				continue
			}
			summary, _ := index.Insert(arrival(t, 10*i+n, at, "192.0.2.1", ""), "")
			memory.Record(summary, visitormemory.Position{})
		}
		summary, _ := index.Insert(arrival(t, 10*i+5, now.Add(-time.Minute), fmt.Sprintf("198.51.100.%d", i), ""), "")
		memory.Record(summary, visitormemory.Position{})
		indexes[name], memories[name] = index, memory
	}
	s := consoleWith(t, indexes["alpha"], memories, func(opts *Options) {
		opts.Config.Tenants, opts.Config.LocalTenant = []string{"alpha", "bravo"}, "alpha"
		opts.Config.Operators = []config.Operator{
			{Name: "alice", Role: "admin", TokenSHA256: auth.Digest("synthetic-a"), Tenants: []string{"alpha"}},
			{Name: "bruno", Role: "admin", TokenSHA256: auth.Digest("synthetic-b"), Tenants: []string{"bravo"}},
		}
		opts.TenantIndexes = indexes
	})
	for token, want := range map[string]struct{ seen, own, other string }{
		"synthetic-a": {"before", "198.51.100.0", "198.51.100.1"}, "synthetic-b": {"first_time", "198.51.100.1", "198.51.100.0"},
	} {
		body := callKey(t, s, token, "/api/v1/sources?scope=remembered").Body.String()
		if !strings.Contains(body, want.own) || strings.Contains(body, want.other) {
			t.Errorf("%s: %s", token, body)
		}
		if w := callKey(t, s, token, "/api/v1/sources/"+want.other); w.Code != 404 {
			t.Errorf("%s reads the other tenant's address: %d", token, w.Code)
		}
		var page rememberedPage
		if err := json.Unmarshal(callKey(t, s, token, "/api/v1/sources?window=24h").Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Sources {
			if item.Source == "192.0.2.1" && item.Seen != want.seen {
				t.Errorf("%s: %+v", token, item)
			}
		}
	}
}

// Without a memory the console works as it did, claims nothing and says why.
func TestConsoleWithoutVisitorMemory(t *testing.T) {
	index, err := evidenceindex.New(1000, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	index.Add(arrival(t, 1, time.Now().Add(-time.Minute), "192.0.2.1", ""))
	off := visitormemory.Open(t.TempDir(), visitormemory.Options{Tenant: "default", Unsaved: visitormemory.ReasonDisabled})
	for reason, memories := range map[string]map[string]*visitormemory.Memory{"": nil, "disabled": {"default": off}} {
		s := consoleWith(t, index, memories, nil)
		page := fetch[rememberedPage](t, s, "/api/v1/sources?window=24h")
		if len(page.Sources) != 1 || page.Sources[0].Seen != "unknown" || page.Sources[0].Memory != nil || page.VisitorMemory.State != "off" || page.VisitorMemory.Reason != reason {
			t.Errorf("%+v", page)
		}
		if page = fetch[rememberedPage](t, s, "/api/v1/sources?scope=remembered"); page.Sources == nil || page.Total != 0 {
			t.Errorf("%+v", page)
		}
		if seen := fetch[OverviewResponse](t, s, "/api/v1/overview").SourcesSeen; seen != (evidenceview.SeenCounts{Unknown: 1}) {
			t.Errorf("%+v", seen)
		}
		for _, path := range []string{"/api/v1/sources/192.0.2.1", "/api/v1/campaigns", "/api/v1/sessions", "/api/v1/visit-groups", "/api/v1/digest", "/api/v1/posture"} {
			call(t, s, "analyst", "GET", path, "", 200)
		}
	}
}

// The inbox says whether a source was here before only as far as that is
// known, and does not announce a campaign that is older than the sample.
func TestNotificationsUseTheMemory(t *testing.T) {
	now := time.Now()
	index, err := evidenceindex.New(1000, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	memory := visitormemory.Open("", visitormemory.Options{Tenant: "default", MaxAge: 30 * 24 * time.Hour, Events: index.SourceEvents, Unsaved: visitormemory.ReasonEncryption})
	memory.Ready(now.Add(-72 * time.Hour))
	add := func(n int, at time.Time, source, rule string) {
		e := arrival(t, n, at, source, rule)
		summary, _ := index.Insert(e, "")
		memory.Record(summary, visitormemory.Position{})
	}
	add(1, now.Add(-48*time.Hour), "192.0.2.1", "")
	add(2, now.Add(-time.Minute), "192.0.2.1", "HT-001")
	add(3, now.Add(-time.Minute), "192.0.2.2", "HT-001")
	index.Add(arrival(t, 4, now.Add(-time.Minute), "192.0.2.3", "HT-001")) // not counted
	s := consoleWith(t, index, map[string]*visitormemory.Memory{"default": memory}, nil)
	s.views["default"].derivePass(true)
	type inbox struct {
		Items []struct {
			Source  string `json:"source"`
			Seen    string `json:"seen"`
			Summary string `json:"summary"`
		} `json:"items"`
	}
	want := map[string]struct{ seen, words string }{
		"192.0.2.1": {"before", "This source was seen before, first on " + now.Add(-48*time.Hour).UTC().Format("2 January 2006")},
		"192.0.2.2": {"first_time", "This is the first visit from this source since " + now.Add(-72*time.Hour).UTC().Format("2 January 2006")},
		"192.0.2.3": {"unknown", ""},
	}
	found := 0
	for _, item := range fetch[inbox](t, s, "/api/v1/notifications?kind=honeytoken_replay").Items {
		found++
		expected := want[item.Source]
		if item.Seen != expected.seen || !strings.Contains(item.Summary, expected.words) || expected.words == "" && strings.Contains(item.Summary, "seen before") {
			t.Errorf("%+v", item)
		}
	}
	if found != 3 {
		t.Fatalf("%d items", found)
	}
}

// With nothing in the sample, as after the evidence was deleted, every
// remembered campaign is an old one.
func TestAnEmptySampleAnnouncesNothing(t *testing.T) {
	seed, err := largeMemory()
	if err != nil {
		t.Fatal(err)
	}
	index, err := evidenceindex.New(1000, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	s := consoleWith(t, index, map[string]*visitormemory.Memory{"default": seed.memory}, nil)
	s.views["default"].derivePass(true)
	if body := call(t, s, "viewer", "GET", "/api/v1/notifications?kind=new_campaign", "", 200).Body.String(); strings.Contains(body, "cmp_") {
		t.Fatal("old campaigns announced as new")
	}
	list := fetch[struct {
		Remembered []visitormemory.Campaign `json:"remembered"`
	}](t, s, "/api/v1/campaigns")
	if len(list.Remembered) == 0 {
		t.Fatal("fixture: no campaigns")
	}
	if detail := fetch[campaignResponse](t, s, "/api/v1/campaigns/"+list.Remembered[0].ID); !detail.BeforeSample {
		t.Fatal("a remembered campaign is said to begin in an empty sample")
	}
}

func TestShortTimesDoNotReachFurtherBack(t *testing.T) {
	for value, want := range map[string]string{
		"2026-12-18T04:21:18.859555000Z": "2026-12-18T04:21:19Z", "2026-12-18T04:21:18.000000000Z": "2026-12-18T04:21:18Z", "": "",
	} {
		if got := wholeSecond(value); got != want {
			t.Errorf("%q: %q", value, got)
		}
	}
}

func TestOldCampaignsAreNotAnnouncedAsNew(t *testing.T) {
	s, seed := rememberingServer(t)
	s.views["default"].derivePass(true)
	body := call(t, s, "viewer", "GET", "/api/v1/notifications?kind=new_campaign&limit=200", "", 200).Body.String()
	view := s.views["default"]
	// A campaign whose second address came just now and whose first one left the
	// sample is new, though the sample alone cannot tell. The inbox lists only
	// so many items a minute, so not every one of them is there by name.
	slow := 0
	for _, campaign := range onlyRemembered(seed.memory.Campaigns(), view.analysis().Campaigns()) {
		if !strings.Contains(body, campaign.ID) {
			continue
		}
		slow++
		if beforeSample(campaign, view.analysis().snapshot) {
			t.Errorf("%s has been one since %s", campaign.ID, campaign.SharedSince)
		}
	}
	if slow == 0 {
		t.Fatal("no slow campaign announced")
	}
	announced, old := 0, 0
	for _, campaign := range view.analysis().Campaigns().Campaigns {
		known, _ := seed.memory.Campaigns().Get(campaign.ID)
		before := beforeSample(known, view.analysis().snapshot)
		if before {
			old++
		}
		if strings.Contains(body, campaign.ID) {
			announced++
			if before {
				t.Errorf("%s has been one since %s", campaign.ID, known.SharedSince)
			}
		}
	}
	if old == 0 {
		t.Fatal("fixture: no campaign older than the sample")
	}
	t.Logf("%d announced from the sample, %d older than it, %d that only the memory shows", announced, old, slow)
}
