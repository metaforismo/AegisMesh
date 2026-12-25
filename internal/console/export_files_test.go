package console

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/indicatorexport"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
)

func exportHeader(t *testing.T, w *httptest.ResponseRecorder, name string) int {
	t.Helper()
	n, err := strconv.Atoi(w.Header().Get(name))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// blockable lists the addresses of a set of events that belong in an address
// file, computed without the code under test.
func blockable(events []evidenceindex.Summary, since time.Time) []string {
	set := map[string]bool{}
	for _, e := range events {
		if addr, ok := peeraddr.Parse(e.Source); ok && peeraddr.NonGlobal(addr) == "" && !evidenceview.Time(e).Before(since) {
			set[addr.String()] = true
		}
	}
	out := []string{}
	for key := range set {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

func fileAddresses(body []byte) []string {
	out := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		if !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	slices.Sort(out)
	return out
}

// TestAddressFileHoldsTheWholeWindow: a 7-day file had 362 of the 531 addresses
// of the week and did not say so. With the visitor memory it has them all.
func TestAddressFileHoldsTheWholeWindow(t *testing.T) {
	s, seed := rememberingServer(t)
	for window, length := range map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour} {
		path := "/api/v1/export/indicators?window=" + window + "&format="
		start := time.Now().Add(-length)
		w := call(t, s, "analyst", "GET", path+"txt", "", 200)
		got, want := fileAddresses(w.Body.Bytes()), blockable(seed.all, start)
		// The last visit of an address can end while the test runs, so one near the
		// edge may differ.
		if missing := difference(want, got); len(missing) > 0 {
			t.Errorf("%s: %d of %d addresses, missing %v", window, len(got), len(want), missing)
		}
		if extra := difference(got, blockable(seed.all, start.Add(-evidenceview.IdleGap))); len(extra) > 0 {
			t.Errorf("%s: not of this window: %v", window, extra)
		}
		if w.Header().Get("X-AegisMesh-Complete") != "true" || !strings.Contains(w.Body.String(), "# Scope: the last "+window+". Complete.") {
			t.Errorf("%s: %v\n%.400s", window, w.Header(), w.Body)
		}
		t.Logf("%s: %d of %d addresses, %d from the memory", window, len(got), len(want), exportHeader(t, w, "X-AegisMesh-Indicators-From-Memory"))

		rows, err := csv.NewReader(call(t, s, "analyst", "GET", path+"csv", "", 200).Body).ReadAll()
		if err != nil || len(rows)-1 != len(got) {
			t.Errorf("%s csv: %d rows, %v", window, len(rows)-1, err)
		}
		if body := call(t, s, "analyst", "GET", path+"stix", "", 200).Body.Bytes(); bytes.Count(body, []byte(`"type":"indicator"`)) != len(got) || !json.Valid(body) {
			t.Errorf("%s stix: %d indicators", window, bytes.Count(body, []byte(`"type":"indicator"`)))
		}
	}
}

func difference(a, b []string) []string {
	return slices.DeleteFunc(slices.Clone(a), func(v string) bool { return slices.Contains(b, v) })
}

// TestAddressFileSaysWhatItLacks: without a memory the week cannot be complete;
// the response and the file say so, with the date from which nothing is missing.
func TestAddressFileSaysWhatItLacks(t *testing.T) {
	s := largeServer(t)
	at, _ := time.Parse(time.RFC3339Nano, s.views["default"].index.Stats().Oldest)
	oldest := evidenceview.Stamp(at)
	for _, format := range indicatorexport.Formats() {
		w := call(t, s, "analyst", "GET", "/api/v1/export/indicators?window=7d&format="+format, "", 200)
		if w.Header().Get("X-AegisMesh-Complete") != "false" || w.Header().Get("X-AegisMesh-Covers-Since") != oldest || w.Header().Get("X-AegisMesh-Limited-By") != evidenceview.LimitIndexBytes {
			t.Errorf("%s: %v", format, w.Header())
		}
		if body := w.Body.String(); !strings.Contains(body, wholeSecond(oldest)) && !strings.Contains(body, oldest) || format != "csv" && !strings.Contains(body, "NOT COMPLETE.") {
			t.Errorf("%s does not say what it lacks:\n%.600s", format, body)
		}
	}
	for format, mark := range map[string]string{"cef": "export_incomplete", "syslog-rfc5424": "export_incomplete", "otlp-json": "aegismesh.export.incomplete", "ecs": "aegismesh.export"} {
		w := call(t, s, "analyst", "GET", "/api/v1/export/events?window=7d&format="+format, "", 200)
		if w.Header().Get("X-AegisMesh-Complete") != "false" || !strings.Contains(w.Body.String(), mark) {
			t.Errorf("%s: %v", format, w.Header())
		}
		if w := call(t, s, "analyst", "GET", "/api/v1/export/events?window=24h&format="+format, "", 200); w.Header().Get("X-AegisMesh-Complete") != "true" || strings.Contains(w.Body.String(), mark) {
			t.Errorf("%s: a complete day says it is not: %v", format, w.Header())
		}
	}
}

// TestPlanTellsWhatTheFileWillBe: every scope and format, before and after the
// click. A normal day fits in all of them.
func TestPlanTellsWhatTheFileWillBe(t *testing.T) {
	s, _ := rememberingServer(t)
	view := s.views["default"]
	visit := view.analysis().Sessions()[0]
	campaign := view.analysis().Campaigns().Campaigns[0].ID
	opened := struct {
		ID string `json:"id"`
	}{}
	if err := json.Unmarshal(call(t, s, "analyst", "POST", "/api/v1/sessions/"+visit.ID+"/investigation", `{}`, 201).Body.Bytes(), &opened); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{
		"window=1h", "window=24h", "window=7d", "window=24h&group=planted_credential_returned", "window=7d&severity=critical", "window=7d&group=planted_instruction_followed", "window=7d&rule=AGT-001",
		"window=24h&reading=" + evidenceview.AssessmentAgent, "campaign=" + campaign, "session=" + visit.ID, "source=" + url.QueryEscape(visit.Source), "investigation=" + opened.ID,
	} {
		t.Run(scope, func(t *testing.T) {
			// The window moves between two requests, by an event at most.
			start := time.Now()
			plan := fetch[ExportPlan](t, s, "/api/v1/export/plan?"+scope)
			took := time.Since(start)
			for i, file := range slices.Concat(plan.Events.Files, plan.Addresses.Files) {
				if !file.Fits || file.Bytes <= 0 {
					t.Errorf("%+v", file)
					continue
				}
				kind, period := "events", plan.Events.Period
				if i >= len(plan.Events.Files) {
					kind, period = "indicators", plan.Addresses.Period
				}
				w := call(t, s, "analyst", "GET", "/api/v1/export/"+kind+"?"+scope+"&format="+file.Format, "", 200)
				size := int64(w.Body.Len())
				if strconv.FormatInt(size, 10) != w.Header().Get("Content-Length") {
					t.Errorf("%s: %d bytes announced as %s", file.Format, size, w.Header().Get("Content-Length"))
				}
				if off := size - file.Bytes; off != 0 && (!strings.HasPrefix(scope, "window") || off > 1<<16 || off < -1<<16) {
					t.Errorf("%s: %d bytes, planned %d", file.Format, size, file.Bytes)
				}
				if w.Header().Get("X-AegisMesh-Complete") != strconv.FormatBool(period.Complete) || w.Header().Get("X-AegisMesh-Scope") != plan.Scope {
					t.Errorf("%s: %v, planned %+v", file.Format, w.Header(), period)
				}
			}
			a := plan.Addresses
			if a.SourceKeys != a.Included+a.NotGlobal+a.NotAnAddress+a.Merged || a.Included == 0 {
				t.Errorf("%+v", a)
			}
			if plan.Events.Total != plan.Events.VisitorEvents+plan.Events.ToolSignals || plan.Events.Total == 0 {
				t.Errorf("%+v", plan.Events)
			}
			t.Logf("%s: %d events (complete %t), %d of %d addresses (complete %t, %d undecided), %v; %v", plan.Scope, plan.Events.Total, plan.Events.Period.Complete, a.Included, a.SourceKeys, a.Period.Complete, a.Undecided, plan.Events.Files, took)
		})
	}
	for _, query := range []string{"", "window=24h&format=cef", "window=30d", "window=24h&severity=bad", "campaign=" + campaign + "&severity=high", "window=24h&source=192.0.2.1", "window=24h&seen=before"} {
		call(t, s, "analyst", "GET", "/api/v1/export/plan?"+query, "", 400)
	}
}

// TestFilteredExportMatchesTheList: a file of a filtered set has exactly the
// visits the list shows for the same filters.
func TestFilteredExportMatchesTheList(t *testing.T) {
	s, seed := rememberingServer(t)
	for _, filter := range []string{"group=planted_credential_returned", "severity=high", "reading=" + evidenceview.AssessmentAgent, "rule=AGT-001", "group=canary_touched", "group=planted_credential_returned&reading=" + evidenceview.AssessmentAgent} {
		for _, window := range []string{"24h", "7d"} {
			path := "window=" + window + "&" + filter
			listed := map[string]bool{}
			for _, visit := range allSessions(t, s, path) {
				if addr, ok := peeraddr.Parse(visit.Source); ok && peeraddr.NonGlobal(addr) == "" {
					listed[addr.String()] = true
				}
			}
			w := call(t, s, "analyst", "GET", "/api/v1/export/indicators?format=txt&"+path, "", 200)
			got := fileAddresses(w.Body.Bytes())
			for source := range listed {
				if !slices.Contains(got, source) {
					t.Errorf("%s: %s is listed and not in the file", path, source)
				}
			}
			fromMemory := exportHeader(t, w, "X-AegisMesh-Indicators-From-Memory")
			if len(got) > len(listed)+fromMemory || window == "24h" && len(got) != len(listed) {
				t.Errorf("%s: %d addresses for %d listed and %d remembered", path, len(got), len(listed), fromMemory)
			}
			undecided := exportHeader(t, w, "X-AegisMesh-Undecided-Addresses")
			if undecided > 0 && w.Header().Get("X-AegisMesh-Complete") != "false" {
				t.Errorf("%s: complete with %d undecided", path, undecided)
			}
			t.Logf("%s: %d listed, %d in the file, %d undecided, complete %s", path, len(listed), len(got), undecided, w.Header().Get("X-AegisMesh-Complete"))
		}
	}
	// Against the whole history: every address with a critical event this week.
	critical := map[string]bool{}
	since := time.Now().Add(-7 * 24 * time.Hour)
	for _, e := range seed.all {
		if e.Severity == "critical" && !evidenceview.Time(e).Before(since) {
			critical[e.Source] = true
		}
	}
	got := fileAddresses(call(t, s, "analyst", "GET", "/api/v1/export/indicators?format=txt&window=7d&severity=critical", "", 200).Body.Bytes())
	for source := range critical {
		if addr, ok := peeraddr.Parse(source); ok && peeraddr.NonGlobal(addr) == "" && !slices.Contains(got, source) {
			t.Errorf("%s had a critical event and is not in the file", source)
		}
	}
	if body := call(t, s, "admin", "GET", "/api/v1/audit?limit=5", "", 200).Body.String(); !strings.Contains(body, "severity=critical") {
		t.Errorf("the audit trail does not say which part left: %s", body)
	}
}

// TestExportPlanSinglePermissions: a plan counts evidence, so it needs what the
// download needs, and discloses no address or event itself.
func TestExportPlanSinglePermissions(t *testing.T) {
	s, _ := rememberingServer(t)
	roles := []string{}
	for _, p := range permission.Catalogue() {
		// Some cannot be held without another one, by rule.
		if !slices.Contains([]string{permission.RolesManage, permission.SettingsManage, permission.AccountsManage, permission.FleetManage, permission.SessionsManage, permission.InvestigationsDelete}, p.ID) {
			roles = append(roles, p.ID)
		}
	}
	keys := singleRoles(t, s, roles...)
	for _, role := range roles {
		for _, path := range []string{"/api/v1/export/plan?window=7d", "/api/v1/export/indicators?window=7d&severity=critical&format=txt", "/api/v1/export/events?window=24h&group=planted_credential_returned&format=cef"} {
			want := 403
			if role == permission.EvidenceExport {
				want = 200
			}
			w := callKey(t, s, keys[role], path)
			if w.Code != want {
				t.Errorf("%s with only %s: %d", path, role, w.Code)
			}
			if secret := leaked(s, w.Body.String()); secret != "" && (w.Code != 200 || strings.Contains(path, "/plan")) {
				t.Errorf("%s gives %s", path, secret)
			}
		}
	}
}

// TestExportsAtOnce: exports are few at a time, whoever asks, and a refused one
// says so.
func TestExportsAtOnce(t *testing.T) {
	s := largeServer(t)
	for range maxExports {
		s.exports <- struct{}{}
	}
	for _, path := range []string{"/api/v1/export/plan?window=1h", "/api/v1/export/events?window=1h&format=cef", "/api/v1/export/indicators?window=1h&format=txt"} {
		if w := call(t, s, "analyst", "GET", path, "", 503); w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "try again") {
			t.Errorf("%s: %s", path, w.Body)
		}
	}
	<-s.exports
	call(t, s, "analyst", "GET", "/api/v1/export/plan?window=1h", "", 200)
	<-s.exports
	if len(s.exports) != 0 {
		t.Fatal("a slot was not returned")
	}
}

type endlessFile struct{ part []byte }

func (endlessFile) Size() int64 { return 1 << 40 }
func (f endlessFile) WriteTo(w io.Writer) (int64, error) {
	for total := int64(0); ; {
		n, err := w.Write(f.part)
		if total += int64(n); err != nil {
			return total, err
		}
	}
}

// TestSlowDownloadEnds: a client that keeps the connection and reads nothing
// does not keep an export slot.
func TestSlowDownloadEnds(t *testing.T) {
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(done)
		out := &pacedWriter{w: w, control: http.NewResponseController(w), end: time.Now().Add(200 * time.Millisecond), part: make([]byte, 0, exportChunk)}
		_, _ = endlessFile{bytes.Repeat([]byte("x"), 1000)}.WriteTo(out)
	}))
	defer server.Close()
	response, err := http.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the download is still held open")
	}
}

func TestPacedWriterKeepsEveryByte(t *testing.T) {
	want := bytes.Buffer{}
	w := httptest.NewRecorder()
	out := &pacedWriter{w: w, control: http.NewResponseController(w), end: time.Now().Add(time.Minute), part: make([]byte, 0, 16)}
	for i := range 100 {
		part := []byte(fmt.Sprintf("%0*d", i%40+1, i))
		want.Write(part)
		if n, err := out.Write(part); n != len(part) || err != nil {
			t.Fatal(n, err)
		}
	}
	if err := out.flush(); err != nil || !bytes.Equal(w.Body.Bytes(), want.Bytes()) {
		t.Fatal(err, w.Body.Len(), want.Len())
	}
}
