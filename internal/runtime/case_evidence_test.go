package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/storage"
)

type caseJSON struct {
	ID       string   `json:"id"`
	EventIDs []string `json:"event_ids"`
	Events   []struct {
		ID      string `json:"id"`
		Summary string `json:"summary"`
	} `json:"events"`
	Evidence []struct {
		EventID       string  `json:"event_id"`
		State         string  `json:"state"`
		Indexed       bool    `json:"indexed"`
		Reason        string  `json:"reason"`
		PayloadSHA256 string  `json:"payload_sha256"`
		KeptAt        *string `json:"kept_at"`
		SearchedAt    *string `json:"searched_at"`
	} `json:"evidence"`
}

func getCaseJSON(t *testing.T, base, id string) caseJSON {
	t.Helper()
	response := callAPI(t, base, "GET", "/api/v1/investigations/"+id, "synthetic-viewer", "", nil, "")
	if response.status != 200 {
		t.Fatalf("case: %d %s", response.status, response.body)
	}
	var out caseJSON
	if err := json.Unmarshal(response.body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func createCaseJSON(t *testing.T, base string, ids ...string) caseJSON {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"title": "Lasting evidence", "event_ids": ids})
	response := callAPI(t, base, "POST", "/api/v1/investigations", "synthetic-analyst", string(body), nil, "")
	if response.status != 201 {
		t.Fatalf("create: %d %s", response.status, response.body)
	}
	var out caseJSON
	if err := json.Unmarshal(response.body, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// decoyEvent sends one real request to the HTTP decoy and returns its event.
func decoyEvent(t *testing.T, system *System, base, path string) event.Envelope {
	t.Helper()
	endpoints, err := system.Endpoints()
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.Get("http://" + endpoints[0].Addr + path)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, envelope := range system.index.Envelopes(50) {
			if bytes.Contains(envelope.Observation, []byte(path)) {
				return envelope
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("decoy request was not recorded")
	return event.Envelope{}
}

// flood stores and indexes ordinary synthetic traffic after the case was opened.
func flood(t *testing.T, system *System, count int) {
	t.Helper()
	sink := &indexedSink{primary: system.store, index: system.index}
	for i := range count {
		envelope, err := event.New(system.seq, "it-test", event.SensorRef{ID: "http-decoy", Kind: "http"}, "interaction",
			json.RawMessage(fmt.Sprintf(`{"method":"GET","path":"/noise/%d","remote_host":"192.0.2.9","response":{"status":404}}`, i)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := sink.Append(context.Background(), envelope); err != nil {
			t.Fatal(err)
		}
	}
}

func onDisk(t *testing.T, dir, id string) bool {
	t.Helper()
	reader, err := storage.NewReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	if err := reader.ForEach(func(e event.Envelope) error {
		found = found || e.ID == id
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	return found
}

// The evidence-loss path end to end: a decoy interaction attached to a case is
// evicted from the index, deleted by retention, and the process restarts.
func TestCaseEvidenceSurvivesEvictionRetentionAndRestart(t *testing.T) {
	cfg := consoleConfig(t)
	cfg.Console.IndexMaxEvents = 1000
	cfg.Storage.MaxFileBytes = 8192
	cfg.Storage.Retention.MaxEvents = 500
	system, base := consoleSystem(t, cfg)
	original := decoyEvent(t, system, base, "/lasting-evidence")
	opened := createCaseJSON(t, base, original.ID)
	if len(opened.Evidence) != 1 || opened.Evidence[0].State != "kept" || !opened.Evidence[0].Indexed {
		t.Fatalf("attached evidence is not kept: %+v", opened.Evidence)
	}

	flood(t, system, 1100)
	if _, _, _, _, ok := system.index.GetNode(original.ID, "local"); ok {
		t.Fatal("fixture: event still indexed")
	}
	if _, err := system.store.ApplyRetention(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := system.store.Flush(); err != nil {
		t.Fatal(err)
	}
	if onDisk(t, cfg.Runtime.DataDir, original.ID) {
		t.Fatal("fixture: retention kept the segment")
	}

	check := func(stage, base string) {
		t.Helper()
		got := getCaseJSON(t, base, opened.ID)
		if len(got.Events) != 1 || got.Events[0].ID != original.ID || !strings.Contains(got.Events[0].Summary, "/lasting-evidence") ||
			len(got.Evidence) != 1 || got.Evidence[0].State != "kept" || got.Evidence[0].Indexed ||
			got.Evidence[0].PayloadSHA256 != original.Integrity.PayloadSHA256 {
			t.Fatalf("%s: case lost its evidence: %+v", stage, got)
		}
		response := callAPI(t, base, "GET", "/api/v1/events/"+original.ID, "synthetic-viewer", "", nil, "")
		var detail struct {
			Envelope  event.Envelope `json:"envelope"`
			Integrity struct {
				Verified bool `json:"verified"`
			} `json:"integrity"`
			Source string `json:"evidence_source"`
		}
		if err := json.Unmarshal(response.body, &detail); err != nil || response.status != 200 {
			t.Fatalf("%s: kept event: %d %s", stage, response.status, response.body)
		}
		if !detail.Integrity.Verified || detail.Source != "investigation" || detail.Envelope.VerifyIntegrity() != nil ||
			detail.Envelope.Integrity != original.Integrity || !bytes.Equal(detail.Envelope.Observation, original.Observation) {
			t.Fatalf("%s: kept event differs from the original: %s", stage, response.body)
		}
		export := callAPI(t, base, "GET", "/api/v1/export/events?format=ecs&investigation="+opened.ID, "synthetic-analyst", "", nil, "")
		if export.status != 200 || !bytes.Contains(export.body, []byte(original.ID)) {
			t.Fatalf("%s: export without kept evidence: %d %s", stage, export.status, export.body)
		}
		indicators := callAPI(t, base, "GET", "/api/v1/export/indicators?format=csv&investigation="+opened.ID, "synthetic-analyst", "", nil, "")
		// The kept event is covered, and its loopback visitor is counted but
		// never offered for blocking.
		if indicators.status != 200 || indicators.header.Get("X-AegisMesh-Excluded-Reasons") != "loopback 1" || bytes.Contains(indicators.body, []byte("127.0.0.1")) {
			t.Fatalf("%s: indicators without kept evidence: %d %s", stage, indicators.status, indicators.body)
		}
		report := callAPI(t, base, "GET", "/api/v1/investigations/"+opened.ID+"/report", "synthetic-analyst", "", nil, "")
		if report.status != 200 || !bytes.Contains(report.body, []byte("/lasting-evidence")) {
			t.Fatalf("%s: report without kept evidence: %d %s", stage, report.status, report.body)
		}
	}
	check("after eviction and retention", base)
	reads := callAPI(t, base, "GET", "/api/v1/audit?action=event.read", "synthetic-admin", "", nil, "")
	if bytes.Count(reads.body, []byte(`"target":"local:`+original.ID+`","outcome":"ok"`)) != 1 {
		t.Fatalf("reading a kept event left no audit record: %s", reads.body)
	}

	system.Stop(context.Background())
	_, base = consoleSystem(t, cfg)
	check("after restart", base)
}

// With encryption at rest the case must not become a plaintext copy.
func TestCaseEvidenceNeverWritesPlaintextOfEncryptedEvidence(t *testing.T) {
	cfg := consoleConfig(t)
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Storage.Encryption = &config.StorageEncryption{Enabled: true, Recipient: identity.Recipient().String()}
	system, base := consoleSystem(t, cfg)
	original := decoyEvent(t, system, base, "/encrypted-at-rest")
	opened := createCaseJSON(t, base, original.ID)
	if len(opened.Evidence) != 1 || opened.Evidence[0].State != "indexed" || opened.Evidence[0].Reason != "encryption" {
		t.Fatalf("evidence = %+v", opened.Evidence)
	}
	system.Stop(context.Background())
	if err := filepath.WalkDir(cfg.Runtime.DataDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Neither the observation nor a hash that would confirm a guess of it.
		if bytes.Contains(body, []byte("/encrypted-at-rest")) || bytes.Contains(body, []byte(original.Integrity.PayloadSHA256)) {
			t.Errorf("plaintext evidence in %s", path)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, base = consoleSystem(t, cfg)
	got := getCaseJSON(t, base, opened.ID)
	if len(got.Events) != 0 || len(got.Evidence) != 1 || got.Evidence[0].State != "gone" || got.Evidence[0].Reason != "encryption" ||
		got.Evidence[0].SearchedAt != nil {
		t.Fatalf("after restart: %+v", got)
	}
}

// Events attached before copies existed are recovered from stored segments
// when they are still there, and reported per event when they are not.
func TestCaseEvidenceAdoptsStoredEventsAtStartup(t *testing.T) {
	cfg := consoleConfig(t)
	cfg.Console.IndexMaxEvents = 1000
	store, err := storage.New(storage.Options{Dir: cfg.Runtime.DataDir, MaxFileBytes: cfg.Storage.MaxFileBytes, MaxEventBytes: cfg.Storage.MaxEventBytes})
	if err != nil {
		t.Fatal(err)
	}
	var stored event.Envelope
	seq := &event.Sequencer{}
	for i := range 1200 {
		envelope, err := event.New(seq, "it-test", event.SensorRef{ID: "http-decoy", Kind: "http"}, "interaction",
			json.RawMessage(fmt.Sprintf(`{"method":"GET","path":"/old/%d","remote_host":"192.0.2.9"}`, i)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			stored = envelope
		}
		if err := store.Append(context.Background(), envelope); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	lost := strings.Repeat("ab", 16)
	state := filepath.Join(cfg.ConsoleStateDir(), "tenants", "default")
	for _, dir := range []string{cfg.ConsoleStateDir(), filepath.Join(cfg.ConsoleStateDir(), "tenants"), state} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	before := fmt.Sprintf(`{"schema":"aegismesh.investigations/v2","items":{"inv_before":{"id":"inv_before","title":"Before","status":"open",`+
		`"priority":"medium","created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z","created_by":"alice",`+
		`"event_ids":[%q,%q],"origin":null,"assignee":null,"assignee_name":null}}}`, stored.ID, lost)
	if err := os.WriteFile(filepath.Join(state, "investigations.json"), []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	system, base := consoleSystem(t, cfg)
	if _, _, _, _, ok := system.index.GetNode(stored.ID, "local"); ok {
		t.Fatal("fixture: event fits the index")
	}
	got := getCaseJSON(t, base, "inv_before")
	if len(got.Evidence) != 2 || got.Evidence[0].State != "kept" || got.Evidence[0].PayloadSHA256 != stored.Integrity.PayloadSHA256 ||
		got.Evidence[1].State != "gone" || got.Evidence[1].Reason != "attached_before" || got.Evidence[1].SearchedAt == nil {
		t.Fatalf("evidence = %+v", got.Evidence)
	}
	if len(got.EventIDs) != 2 || len(got.Events) != 1 {
		t.Fatalf("case = %+v", got)
	}
}

// Copies must not be what pushes the evidence disk below its watermark.
func TestCaseEvidenceRespectsDiskWatermark(t *testing.T) {
	cfg := consoleConfig(t)
	cfg.Storage.MinFreeBytes = 1 << 30
	system, err := Build(cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	system.freeBytes = func(string) (uint64, error) { return 1<<30 + 10, nil }
	t.Cleanup(func() { system.Stop(context.Background()) })
	if err := system.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	addr, _ := system.ConsoleAddr()
	base := "http://" + addr
	original := decoyEvent(t, system, base, "/no-room")
	opened := createCaseJSON(t, base, original.ID)
	if len(opened.Evidence) != 1 || opened.Evidence[0].State != "indexed" || opened.Evidence[0].Reason != "disk_low" {
		t.Fatalf("evidence = %+v", opened.Evidence)
	}
}

// What counts as surviving a detach is what can be read back from disk. The
// index does not count: it is memory, and forgets at eviction or restart.
func TestDetachCountsOnlyDurableCopies(t *testing.T) {
	setup := func(t *testing.T, path string, flooded int) (*System, *config.Config, string, event.Envelope) {
		cfg := consoleConfig(t)
		cfg.Console.IndexMaxEvents = 1000
		cfg.Storage.MaxFileBytes = 8192
		system, base := consoleSystem(t, cfg)
		original := decoyEvent(t, system, base, path)
		flood(t, system, flooded)
		return system, cfg, base, original
	}
	detach := func(t *testing.T, base, id, eventID, token string, want int) {
		t.Helper()
		response := callAPI(t, base, "DELETE", "/api/v1/investigations/"+id+"/events/"+eventID, token, "", nil, "")
		if response.status != want || want == 403 && !bytes.Contains(response.body, []byte(`"code":"last_copy"`)) {
			t.Fatalf("detach by %s: %d %s", token, response.status, response.body)
		}
		if want == 403 && getCaseJSON(t, base, id).Evidence[0].State != "kept" {
			t.Fatal("refused detach dropped the copy")
		}
	}
	indexed := func(system *System, id string) bool {
		_, _, _, _, ok := system.index.GetNode(id, "local")
		return ok
	}

	t.Run("just recorded, segment still buffered", func(t *testing.T) {
		_, _, base, original := setup(t, "/fresh", 0)
		opened := createCaseJSON(t, base, original.ID)
		detach(t, base, opened.ID, original.ID, "synthetic-analyst", 200)
	})
	t.Run("stored but no longer indexed", func(t *testing.T) {
		system, _, base, original := setup(t, "/still-stored", 0)
		first, second := createCaseJSON(t, base, original.ID), createCaseJSON(t, base, original.ID)
		flood(t, system, 1100)
		if indexed(system, original.ID) {
			t.Fatal("fixture: event still indexed")
		}
		// Drop one copy first, so only the segment is left besides the other.
		detach(t, base, second.ID, original.ID, "synthetic-analyst", 200)
		detach(t, base, first.ID, original.ID, "synthetic-analyst", 200)
		audit := callAPI(t, base, "GET", "/api/v1/audit?action=investigation.detach", "synthetic-admin", "", nil, "")
		if bytes.Count(audit.body, []byte("dropped_copy=true last_copy=false")) != 2 {
			t.Fatalf("audit = %s", audit.body)
		}
	})
	t.Run("indexed after retention deleted the segment", func(t *testing.T) {
		system, cfg, base, original := setup(t, "/only-in-memory", 100)
		opened := createCaseJSON(t, base, original.ID)
		if _, err := system.store.RetainBytes(0); err != nil {
			t.Fatal(err)
		}
		if !indexed(system, original.ID) || onDisk(t, cfg.Runtime.DataDir, original.ID) {
			t.Fatal("fixture: event must be indexed and not stored")
		}
		detach(t, base, opened.ID, original.ID, "synthetic-analyst", 403)
		detach(t, base, opened.ID, original.ID, "synthetic-admin", 200)
	})
	t.Run("indexed but the segment is unreadable", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root reads files of any mode")
		}
		system, _, base, original := setup(t, "/unreadable", 100)
		opened := createCaseJSON(t, base, original.ID)
		if err := system.store.Flush(); err != nil {
			t.Fatal(err)
		}
		segments, err := system.store.Segments()
		if err != nil {
			t.Fatal(err)
		}
		locked := ""
		for _, segment := range segments {
			if body, _ := os.ReadFile(segment.Path); bytes.Contains(body, []byte("/unreadable")) {
				locked = segment.Path
			}
		}
		if locked == "" {
			t.Fatal("fixture: no segment holds the event")
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
		if !indexed(system, original.ID) {
			t.Fatal("fixture: event not indexed")
		}
		detach(t, base, opened.ID, original.ID, "synthetic-analyst", 403)
		if err := os.Chmod(locked, 0o600); err != nil {
			t.Fatal(err)
		}
		detach(t, base, opened.ID, original.ID, "synthetic-analyst", 200)
	})
}

// What a deletion would destroy is found out in the stored evidence itself.
func TestCaseDeletionLooksForOtherCopies(t *testing.T) {
	cfg := consoleConfig(t)
	system, base := consoleSystem(t, cfg)
	first, second := decoyEvent(t, system, base, "/one"), decoyEvent(t, system, base, "/two")
	opened := createCaseJSON(t, base, first.ID, second.ID)
	check := func(stage string, elsewhere, only, unconfirmed int, words string) {
		t.Helper()
		response := callAPI(t, base, "GET", "/api/v1/investigations/"+opened.ID+"/deletion", "synthetic-admin", "", nil, "")
		var got struct {
			Kept        int    `json:"kept_events"`
			Elsewhere   int    `json:"also_elsewhere"`
			Only        int    `json:"only_here"`
			Unconfirmed int    `json:"unconfirmed"`
			Note        string `json:"note"`
		}
		if err := json.Unmarshal(response.body, &got); err != nil || response.status != 200 {
			t.Fatalf("%s: %d %s", stage, response.status, response.body)
		}
		if got.Kept != 2 || got.Elsewhere != elsewhere || got.Only != only || got.Unconfirmed != unconfirmed || !strings.Contains(got.Note, words) {
			t.Errorf("%s: %+v", stage, got)
		}
	}
	// The newest events may still be in the write buffer.
	check("stored", 2, 0, 0, "last until retention removes them")

	segments, err := system.store.Segments()
	if err != nil || len(segments) == 0 {
		t.Fatal(err, len(segments))
	}
	locked := filepath.Join(filepath.Dir(segments[0].Path), "events-20200101T000000.000000000Z.jsonl.age")
	if err := os.WriteFile(locked, []byte("not readable here"), 0o600); err != nil {
		t.Fatal(err)
	}
	if after, err := system.store.Segments(); err != nil || len(after) != len(segments)+1 {
		t.Fatalf("fixture: %v, %d segments", err, len(after))
	}
	check("stored, with an encrypted segment", 2, 0, 0, "identical copy")
	for _, segment := range segments {
		if err := os.Remove(segment.Path); err != nil {
			t.Fatal(err)
		}
	}
	check("only an encrypted segment left", 0, 0, 2, "Treat this one as the only copy")
	if err := os.Remove(locked); err != nil {
		t.Fatal(err)
	}
	check("nothing left", 0, 2, 0, "the only copy left of 2 events")
}
