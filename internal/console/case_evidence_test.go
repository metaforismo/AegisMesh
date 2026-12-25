package console_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/console"
	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/observe"
)

type attachedJSON struct {
	EventID       string `json:"event_id"`
	State         string `json:"state"`
	Indexed       bool   `json:"indexed"`
	Reason        string `json:"reason"`
	PayloadSHA256 string `json:"payload_sha256"`
	Bytes         int    `json:"bytes"`
}

type caseEvidenceJSON struct {
	ID       string   `json:"id"`
	EventIDs []string `json:"event_ids"`
	Events   []struct {
		ID   string `json:"id"`
		Time string `json:"time"`
	} `json:"events"`
	Evidence   []attachedJSON `json:"evidence"`
	Activity   []activityJSON `json:"activity"`
	ArchivedAt *string        `json:"archived_at"`
	ArchivedBy *string        `json:"archived_by"`
	Summary    struct {
		IndexedEvents int `json:"indexed_events"`
		MissingEvents int `json:"missing_events"`
		Kept          int `json:"kept_events"`
		IndexedOnly   int `json:"indexed_only_events"`
		Gone          int `json:"gone_events"`
		Altered       int `json:"altered_events"`
	} `json:"summary"`
}

func states(evidence []attachedJSON) string {
	out := []string{}
	for _, item := range evidence {
		state := item.State
		if item.Reason != "" {
			state += ":" + item.Reason
		}
		out = append(out, state)
	}
	return strings.Join(out, ",")
}

// storedEvent indexes one synthetic event of roughly size observation bytes.
func storedEvent(t *testing.T, index *evidenceindex.Index, path string, size int) event.Envelope {
	t.Helper()
	observation, err := json.Marshal(map[string]any{
		"method": "GET", "path": path, "remote_host": "192.0.2.44", "body": strings.Repeat("x", size),
	})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := event.New(&event.Sequencer{}, "synthetic", event.SensorRef{ID: "web", Kind: "http"}, "interaction", observation, nil)
	if err != nil {
		t.Fatal(err)
	}
	index.Add(envelope)
	return envelope
}

// evict fills the harness's 1000-event index with newer traffic.
func evict(t *testing.T, index *evidenceindex.Index) {
	t.Helper()
	for i := range 1001 {
		storedEvent(t, index, fmt.Sprintf("/noise/%d", i), 0)
	}
}

func openCase(t *testing.T, h *consoleHarness, ids ...string) caseEvidenceJSON {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"title": "Evidence", "event_ids": ids})
	response := h.request(t, apiRequest{method: "POST", path: "/api/v1/investigations", token: "synthetic-analyst", body: string(body)})
	requireStatus(t, response, 201)
	return decode[caseEvidenceJSON](t, response)
}

func readCase(t *testing.T, h *consoleHarness, id string) caseEvidenceJSON {
	t.Helper()
	response := h.request(t, apiRequest{method: "GET", path: "/api/v1/investigations/" + id, token: "synthetic-viewer"})
	requireStatus(t, response, 200)
	return decode[caseEvidenceJSON](t, response)
}

func errorCode(t *testing.T, response apiResponse) string {
	t.Helper()
	return decode[struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}](t, response).Error.Code
}

func TestCaseEvidencePerCaseLimit(t *testing.T) {
	var index *evidenceindex.Index
	h := newConsoleHarness(t, func(opts *console.Options) { index = opts.Index })
	ids := []string{}
	for i := range 11 {
		ids = append(ids, storedEvent(t, index, fmt.Sprintf("/large/%d", i), 800<<10).ID)
	}
	small := storedEvent(t, index, "/small", 0)
	got := openCase(t, h, append(ids, small.ID)...)
	// Ten copies of 800 KiB fit in 8 MiB; the eleventh does not, a small one still does.
	want := strings.Repeat("kept,", 10) + "indexed:case_limit,kept"
	if states(got.Evidence) != want || len(got.Events) != 12 || got.Summary.Kept != 11 || got.Summary.IndexedOnly != 1 ||
		got.Summary.IndexedEvents != 12 || got.Summary.MissingEvents != 0 {
		t.Fatalf("states = %s summary = %+v", states(got.Evidence), got.Summary)
	}
	evict(t, index)
	got = readCase(t, h, got.ID)
	if states(got.Evidence) != strings.Repeat("kept,", 10)+"gone:case_limit,kept" || len(got.Events) != 11 ||
		got.Summary.Gone != 1 || got.Summary.MissingEvents != 1 || got.Summary.IndexedEvents != 0 {
		t.Fatalf("after eviction: %s %+v", states(got.Evidence), got.Summary)
	}
	// The hash of an event that is gone stays known, so a copy found elsewhere can be checked.
	if len(got.Evidence[10].PayloadSHA256) != 64 || got.Evidence[10].Bytes != 0 {
		t.Fatalf("gone event = %+v", got.Evidence[10])
	}
	// The listing says the same without opening evidence files.
	list := decode[struct {
		Investigations []struct {
			Kept    int `json:"kept_events"`
			Indexed int `json:"indexed_only_events"`
			Gone    int `json:"gone_events"`
			Count   int `json:"event_count"`
		} `json:"investigations"`
	}](t, h.request(t, apiRequest{method: "GET", path: "/api/v1/investigations", token: "synthetic-viewer"}))
	if row := list.Investigations[0]; row.Kept != 11 || row.Indexed != 0 || row.Gone != 1 || row.Count != 12 {
		t.Fatalf("listing = %+v", row)
	}
	report := h.request(t, apiRequest{method: "GET", path: "/api/v1/investigations/" + got.ID + "/report", token: "synthetic-analyst"})
	requireStatus(t, report, 200)
	if !strings.Contains(string(report.body), "kept with the investigation and matching their recorded hash: 11; only in the console index, which does not last: 0; gone: 1; altered: 0.") ||
		!strings.Contains(string(report.body), ids[10]+" | gone | case_limit | SHA-256 observation payload when attached: "+got.Evidence[10].PayloadSHA256) {
		t.Fatalf("report does not name the missing event: %.3000s", report.body)
	}
}

func TestCaseEvidenceTotalLimitAndRetry(t *testing.T) {
	var index *evidenceindex.Index
	var first event.Envelope
	h := newConsoleHarness(t, func(opts *console.Options) {
		index = opts.Index
		opts.Config.CaseEvidenceMaxBytes = config.MinCaseEvidenceBytes
		opts.EvidenceStored = func(string, time.Time) (event.Envelope, bool) { return first, true }
	})
	first = storedEvent(t, index, "/first", 700<<10)
	second := storedEvent(t, index, "/second", 700<<10)
	one := openCase(t, h, first.ID)
	two := openCase(t, h, second.ID)
	if states(one.Evidence) != "kept" || states(two.Evidence) != "indexed:total_limit" {
		t.Fatalf("one %s, two %s", states(one.Evidence), states(two.Evidence))
	}
	// Detaching releases the copy; attaching again then stores the one that did not fit.
	requireStatus(t, h.request(t, apiRequest{method: "DELETE", path: "/api/v1/investigations/" + one.ID + "/events/" + first.ID,
		token: "synthetic-analyst"}), 200)
	again := h.request(t, apiRequest{method: "PUT", path: "/api/v1/investigations/" + two.ID + "/events/" + second.ID, token: "synthetic-analyst"})
	requireStatus(t, again, 200)
	retried := decode[caseEvidenceJSON](t, again)
	if states(retried.Evidence) != "kept" || len(retried.EventIDs) != 1 ||
		retried.Activity[len(retried.Activity)-1].Detail != "stored a copy of event "+second.ID {
		t.Fatalf("retry = %s", again.body)
	}
}

func TestCaseEvidenceTurnedOff(t *testing.T) {
	var index *evidenceindex.Index
	h := newConsoleHarness(t, func(opts *console.Options) {
		index = opts.Index
		opts.Config.CaseEvidenceMaxBytes = -1
	})
	if got := openCase(t, h, storedEvent(t, index, "/off", 0).ID); states(got.Evidence) != "indexed:disabled" {
		t.Fatalf("states = %s", states(got.Evidence))
	}
}

// evidenceFiles returns the stored copy files of the default tenant.
func evidenceFiles(t *testing.T, stateDir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(stateDir, "tenants", "default", "investigations", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestCaseEvidenceDetectsAlteredCopies(t *testing.T) {
	var index *evidenceindex.Index
	var stateDir string
	h := newConsoleHarness(t, func(opts *console.Options) { index, stateDir = opts.Index, opts.StateDir })
	altered, intact := storedEvent(t, index, "/altered", 0), storedEvent(t, index, "/intact", 0)
	opened := openCase(t, h, altered.ID, intact.ID)
	files := evidenceFiles(t, stateDir)
	if len(files) != 1 {
		t.Fatalf("evidence files = %v", files)
	}
	body, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	// Rewrite the observation and its payload hash together: only the hash in
	// the case record can reveal that.
	forged := altered
	forged.Observation = json.RawMessage(`{"method":"GET","path":"/forged","remote_host":"192.0.2.44"}`)
	forged.Integrity.PayloadSHA256 = event.SHA256Hex(forged.Observation)
	was, _ := json.Marshal(altered)
	now, _ := json.Marshal(forged)
	if err := os.WriteFile(files[0], []byte(strings.Replace(string(body), string(was), string(now), 1)), 0600); err != nil {
		t.Fatal(err)
	}
	// While the index still has the event, it is shown from there and the damage is reported.
	got := readCase(t, h, opened.ID)
	if states(got.Evidence) != "altered:hash_mismatch,kept" || !got.Evidence[0].Indexed || len(got.Events) != 2 || got.Summary.MissingEvents != 0 {
		t.Fatalf("indexed: %s %+v", states(got.Evidence), got.Summary)
	}
	evict(t, index)
	got = readCase(t, h, opened.ID)
	if states(got.Evidence) != "altered:hash_mismatch,kept" || len(got.Events) != 1 || got.Events[0].ID != intact.ID ||
		got.Summary.Altered != 1 || got.Summary.MissingEvents != 1 {
		t.Fatalf("evicted: %s %+v", states(got.Evidence), got.Summary)
	}
	response := h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + altered.ID, token: "synthetic-viewer"})
	requireStatus(t, response, 409)
	if errorCode(t, response) != "evidence_altered" || strings.Contains(string(response.body), "/forged") {
		t.Fatalf("altered event = %s", response.body)
	}
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + intact.ID, token: "synthetic-viewer"}), 200)
	records := h.request(t, apiRequest{method: "GET", path: "/api/v1/audit?action=event.read", token: "synthetic-admin"})
	if !strings.Contains(string(records.body), `"target":"local:`+altered.ID+`","outcome":"error"`) {
		t.Fatalf("audit = %s", records.body)
	}
	export := h.request(t, apiRequest{method: "GET", path: "/api/v1/export/events?format=ecs&investigation=" + opened.ID, token: "synthetic-analyst"})
	requireStatus(t, export, 200)
	if strings.Contains(string(export.body), altered.ID) || strings.Contains(string(export.body), "/forged") ||
		!strings.Contains(string(export.body), intact.ID) || export.header.Get("X-AegisMesh-Case-Unavailable-Events") != "1" {
		t.Fatalf("export = %v %s", export.header, export.body)
	}
	if err := os.Remove(files[0]); err != nil {
		t.Fatal(err)
	}
	if got = readCase(t, h, opened.ID); states(got.Evidence) != "altered:copy_missing,altered:copy_missing" {
		t.Fatalf("missing file: %s", states(got.Evidence))
	}
}

func TestCaseEvidenceNeedsEvidencePermissionAndStaysInItsTenant(t *testing.T) {
	var index *evidenceindex.Index
	h := newConsoleHarness(t, func(opts *console.Options) {
		index = opts.Index
		opts.Config.Tenants = []string{"default", "bravo"}
		opts.Config.LocalTenant = "default"
		bravo, err := evidenceindex.New(1000, observe.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		opts.TenantIndexes = map[string]*evidenceindex.Index{"default": opts.Index, "bravo": bravo}
		opts.Config.Operators = append(opts.Config.Operators, config.Operator{
			Name: "bravo", Role: "admin", TokenSHA256: auth.Digest("bravo-admin"), Tenants: []string{"bravo"},
		})
	})
	kept := storedEvent(t, index, "/tenant-a", 0)
	opened := openCase(t, h, kept.ID)
	evict(t, index)
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + kept.ID, token: "synthetic-viewer"}), 200)
	// A kept event can still be attached to another case of the same tenant.
	if second := openCase(t, h, kept.ID); states(second.Evidence) != "kept" {
		t.Fatalf("second case = %s", states(second.Evidence))
	}
	for _, request := range []apiRequest{
		{method: "GET", path: "/api/v1/events/" + kept.ID},
		{method: "GET", path: "/api/v1/events/" + kept.ID + "?node=local"},
		{method: "GET", path: "/api/v1/investigations/" + opened.ID},
		{method: "GET", path: "/api/v1/investigations/" + opened.ID + "/report"},
		{method: "GET", path: "/api/v1/export/events?format=ecs&investigation=" + opened.ID},
		{method: "POST", path: "/api/v1/investigations/" + opened.ID + "/archive"},
		{method: "POST", path: "/api/v1/investigations", body: `{"title":"Steal","event_ids":["` + kept.ID + `"]}`},
	} {
		request.token = "bravo-admin"
		response := h.request(t, request)
		if response.status != 404 || strings.Contains(string(response.body), "/tenant-a") {
			t.Fatalf("%s %s crossed the tenant boundary: %d %s", request.method, request.path, response.status, response.body)
		}
	}
	// A forwarded node id never resolves to a local copy.
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + kept.ID + "?node=" + strings.Repeat("d", 32),
		token: "synthetic-viewer"}), 404)

	role := decode[roleJSON](t, h.request(t, apiRequest{method: "POST", path: "/api/v1/admin/roles", token: "synthetic-admin",
		body: `{"name":"Case clerk","permissions":["investigations.read"]}`}))
	account := h.request(t, apiRequest{method: "POST", path: "/api/v1/admin/accounts", token: "synthetic-admin",
		body: `{"name":"Clerk","kind":"service","role":"` + role.ID + `","tenants":["default"]}`})
	requireStatus(t, account, 201)
	id := decode[struct {
		ID string `json:"id"`
	}](t, account).ID
	key := decode[struct {
		Token string `json:"token"`
	}](t, h.request(t, apiRequest{method: "POST", path: "/api/v1/admin/accounts/" + id + "/keys", token: "synthetic-admin", body: `{"label":"clerk"}`}))
	if key.Token == "" {
		t.Fatal("no key")
	}
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + kept.ID, token: key.Token}), 403)
}

func TestCaseLifecycle(t *testing.T) {
	var index *evidenceindex.Index
	var stateDir string
	h := newConsoleHarness(t, func(opts *console.Options) { index, stateDir = opts.Index, opts.StateDir })
	first, second := storedEvent(t, index, "/case", 0), storedEvent(t, index, "/case-2", 0)
	opened := openCase(t, h, first.ID)
	path := "/api/v1/investigations/" + opened.ID
	requireStatus(t, h.request(t, apiRequest{method: "POST", path: path + "/notes", token: "synthetic-analyst", body: `{"text":"Confidential operator words"}`}), 201)

	call := func(method, suffix, token, body string, want int, code string) apiResponse {
		t.Helper()
		response := h.request(t, apiRequest{method: method, path: path + suffix, token: token, body: body})
		requireStatus(t, response, want)
		if code != "" && errorCode(t, response) != code {
			t.Fatalf("%s %s: %s", method, suffix, response.body)
		}
		return response
	}
	call("DELETE", "", "synthetic-admin", "", 409, "not_archived")
	call("POST", "/archive", "synthetic-viewer", "", 403, "forbidden")
	archived := decode[caseEvidenceJSON](t, call("POST", "/archive", "synthetic-analyst", "", 200, ""))
	if archived.ArchivedAt == nil || archived.ArchivedBy == nil || *archived.ArchivedBy != "analyst" || states(archived.Evidence) != "kept" {
		t.Fatalf("archived = %+v", archived)
	}
	call("POST", "/archive", "synthetic-analyst", `{}`, 200, "")

	// Read-only, out of the default list and counts, and silent.
	for _, change := range []apiRequest{
		{method: "PATCH", body: `{"title":"x"}`}, {method: "PATCH", body: `{"assignee":"cfg:viewer"}`},
		{method: "POST", path: "/notes", body: `{"text":"x"}`},
		{method: "PUT", path: "/events/" + second.ID}, {method: "DELETE", path: "/events/" + first.ID},
	} {
		call(change.method, change.path, "synthetic-analyst", change.body, 409, "archived")
	}
	if items := inbox(t, h, "synthetic-viewer", "?kind=assignment").Items; len(items) != 0 {
		t.Fatalf("archived case sent %+v", items)
	}
	listed := func(query string) int {
		return len(decode[struct {
			Investigations []struct {
				ID string `json:"id"`
			} `json:"investigations"`
		}](t, h.request(t, apiRequest{method: "GET", path: "/api/v1/investigations" + query, token: "synthetic-viewer"})).Investigations)
	}
	if listed("") != 0 || listed("?archived=true") != 1 || listed("?archived=false") != 0 {
		t.Fatal("archived case in the wrong list")
	}
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/investigations?archived=maybe", token: "synthetic-viewer"}), 400)
	overview := decode[struct {
		Open int `json:"open_investigations"`
	}](t, h.request(t, apiRequest{method: "GET", path: "/api/v1/overview", token: "synthetic-viewer"}))
	if overview.Open != 0 {
		t.Fatal("archived case counted as open")
	}
	detail := decode[struct {
		Investigations []struct {
			ID       string `json:"id"`
			Archived bool   `json:"archived"`
			Kept     bool   `json:"kept"`
		} `json:"investigations"`
	}](t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + first.ID, token: "synthetic-viewer"}))
	if len(detail.Investigations) != 1 || !detail.Investigations[0].Archived || !detail.Investigations[0].Kept {
		t.Fatalf("event links = %+v", detail)
	}

	restored := decode[caseEvidenceJSON](t, call("POST", "/restore", "synthetic-analyst", "", 200, ""))
	if restored.ArchivedAt != nil || activityKinds(restored.Activity) != "created,note,archive,restore" || listed("") != 1 {
		t.Fatalf("restored = %+v", restored)
	}
	call("POST", "/archive", "synthetic-analyst", "", 200, "")
	call("DELETE", "", "synthetic-analyst", "", 403, "forbidden")
	deleted := decode[struct {
		Deleted  bool `json:"deleted"`
		Released struct {
			Events int   `json:"events"`
			Kept   int   `json:"kept_events"`
			Bytes  int64 `json:"kept_bytes"`
			Notes  int   `json:"notes"`
		} `json:"released"`
	}](t, call("DELETE", "", "synthetic-admin", "", 200, ""))
	if !deleted.Deleted || deleted.Released.Events != 1 || deleted.Released.Kept != 1 || deleted.Released.Notes != 1 || deleted.Released.Bytes == 0 {
		t.Fatalf("deleted = %+v", deleted)
	}
	call("GET", "", "synthetic-viewer", "", 404, "not_found")
	call("DELETE", "", "synthetic-admin", "", 404, "not_found")
	left, err := filepath.Glob(filepath.Join(stateDir, "tenants", "default", "investigations", "*"))
	if err != nil || len(left) != 0 {
		t.Fatalf("files left after deletion: %v %v", left, err)
	}
	evict(t, index)
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + first.ID, token: "synthetic-viewer"}), 404)

	records := string(h.request(t, apiRequest{method: "GET", path: "/api/v1/audit?action=investigation.delete", token: "synthetic-admin"}).body)
	want := fmt.Sprintf(`"target":%q,"outcome":"ok","remote":"127.0.0.1","detail":"events=1 signals=0 kept_events=1 kept_bytes=%d notes=1 created=`, opened.ID, deleted.Released.Bytes)
	if !strings.Contains(records, want) || strings.Contains(records, "Confidential") || strings.Contains(records, "/case") {
		t.Fatalf("audit = %s", records)
	}
	for _, action := range []string{"investigation.archive", "investigation.restore"} {
		body := h.request(t, apiRequest{method: "GET", path: "/api/v1/audit?action=" + action, token: "synthetic-admin"}).body
		if !strings.Contains(string(body), opened.ID) {
			t.Fatalf("%s not audited: %s", action, body)
		}
	}
}

func TestDeletionNeedsItsAuditRecord(t *testing.T) {
	h := newConsoleHarness(t, nil)
	opened := openCase(t, h, h.eventID)
	requireStatus(t, h.request(t, apiRequest{method: "POST", path: "/api/v1/investigations/" + opened.ID + "/archive", token: "synthetic-analyst"}), 200)
	h.server.CloseAuditForTest()
	requireStatus(t, h.request(t, apiRequest{method: "DELETE", path: "/api/v1/investigations/" + opened.ID, token: "synthetic-admin"}), 503)
	if got := readCase(t, h, opened.ID); states(got.Evidence) != "kept" {
		t.Fatalf("unaudited deletion removed %+v", got)
	}
}
