package investigations

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const legacySnapshot = `{"inv_legacy":{"id":"inv_legacy","title":"Before round 8","status":"open","priority":"medium",` +
	`"created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z","created_by":"alice",` +
	`"event_ids":["00000000000000000000000000000001"],"notes":[{"id":"note_x","time":"2026-11-01T10:00:00Z","author":"alice","text":"kept"}]}}`

func writeLegacy(t *testing.T, body string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, markerFile), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestEarlierSnapshotsMigrateToOneFilePerCase(t *testing.T) {
	for name, testCase := range map[string]struct {
		body, id string
		activity int
	}{
		"unversioned": {legacySnapshot, "inv_legacy", 0},
		"v2":          {v2Item, "inv_a", 1},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeLegacy(t, testCase.body)
			// The offline reader neither migrates nor needs migration.
			count, err := ReadOpenCount(dir)
			if err != nil || count == nil || *count != 1 {
				t.Fatalf("open count before = %v, %v", count, err)
			}
			if body, _ := os.ReadFile(filepath.Join(dir, markerFile)); string(body) != testCase.body {
				t.Fatal("reading a count rewrote the snapshot")
			}
			store, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, err := store.Get(testCase.id)
			if err != nil || got.Origin != nil || got.Assignee != nil || got.Archived() || len(got.Activity) != testCase.activity {
				t.Fatalf("migrated = %+v, %v", got, err)
			}
			if name == "unversioned" && (len(got.Notes) != 1 || got.Notes[0].Text != "kept" || len(got.EventIDs) != 1) {
				t.Fatalf("migration lost content: %+v", got)
			}
			// Attached before copies existed: reported as such, never guessed.
			_, evidence, err := store.Detail(testCase.id, false)
			if err != nil || len(evidence.Items) != len(got.EventIDs) {
				t.Fatalf("evidence = %+v, %v", evidence, err)
			}
			for _, item := range evidence.Items {
				if item.State != StateGone || item.Reason != ReasonBefore || item.PayloadSHA256 != "" {
					t.Fatalf("item = %+v", item)
				}
			}
			// Earlier binaries refuse this marker (unknown schema) instead of
			// starting with an empty list.
			body, _ := os.ReadFile(filepath.Join(dir, markerFile))
			if string(body) != `{"schema":"aegismesh.investigations/v3"}` {
				t.Fatalf("marker = %s", body)
			}
			status := "closed"
			if _, _, err := store.PatchBy(testCase.id, Patch{Status: &status}, Actor{ID: "cfg:alice", Name: "alice"}); err != nil {
				t.Fatal(err)
			}
			store.Close()
			if count, err = ReadOpenCount(dir); err != nil || *count != 0 {
				t.Fatalf("open count after = %v, %v", count, err)
			}
			reopened, err := New(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			got, _ = reopened.Get(testCase.id)
			last := got.Activity[len(got.Activity)-1]
			if len(got.Activity) != testCase.activity+1 || last.Kind != ActivityStatus || last.Detail != "open → closed" || last.ActorID != "cfg:alice" {
				t.Fatalf("activity = %+v", got.Activity)
			}
		})
	}
}

func TestMigrationSurvivesInterruption(t *testing.T) {
	migrated := func(t *testing.T) (string, string) {
		dir := writeLegacy(t, legacySnapshot)
		store, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		store.Close()
		return dir, filepath.Join(dir, casesDir)
	}
	reopen := func(t *testing.T, dir string) {
		t.Helper()
		store, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if got, err := store.Get("inv_legacy"); err != nil || got.Notes[0].Text != "kept" {
			t.Fatalf("after interruption: %+v, %v", got, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, migrationDir)); !os.IsNotExist(err) {
			t.Fatal("staging directory left behind")
		}
	}
	t.Run("while staging", func(t *testing.T) {
		dir := writeLegacy(t, legacySnapshot)
		staging := filepath.Join(dir, migrationDir)
		if err := os.Mkdir(staging, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staging, recordFile("inv_legacy")), []byte(`{"trunc`), 0600); err != nil {
			t.Fatal(err)
		}
		reopen(t, dir)
	})
	t.Run("before the marker", func(t *testing.T) {
		dir, _ := migrated(t)
		if err := os.WriteFile(filepath.Join(dir, markerFile), []byte(legacySnapshot), 0600); err != nil {
			t.Fatal(err)
		}
		reopen(t, dir)
	})
	t.Run("old snapshot restored beside newer cases", func(t *testing.T) {
		dir, _ := migrated(t)
		store, err := New(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.AddNote("inv_legacy", "newer", "alice"); err != nil {
			t.Fatal(err)
		}
		store.Close()
		if err := os.WriteFile(filepath.Join(dir, markerFile), []byte(legacySnapshot), 0600); err != nil {
			t.Fatal(err)
		}
		if store, err := New(dir); err == nil {
			store.Close()
			t.Fatal("newer cases silently replaced or ignored")
		} else if !strings.Contains(err.Error(), "already holds different cases") {
			t.Fatalf("unactionable error: %v", err)
		}
	})
	t.Run("marker missing", func(t *testing.T) {
		dir, _ := migrated(t)
		if err := os.Remove(filepath.Join(dir, markerFile)); err != nil {
			t.Fatal(err)
		}
		if store, err := New(dir); err == nil {
			store.Close()
			t.Fatal("cases without a marker accepted")
		} else if !strings.Contains(err.Error(), "investigations.json is missing") {
			t.Fatalf("unactionable error: %v", err)
		}
	})
}

func TestNewerSchemasAreRefusedClearly(t *testing.T) {
	dir := writeLegacy(t, `{"schema":"aegismesh.investigations/v4","items":{}}`)
	if _, err := New(dir); !errors.Is(err, ErrNewer) || !strings.Contains(err.Error(), "run that version, or restore a backup") {
		t.Fatalf("newer layout: %v", err)
	}
	if _, err := ReadOpenCount(dir); !errors.Is(err, ErrNewer) {
		t.Fatalf("newer layout in the offline reader: %v", err)
	}
	store, dir := openStore(t)
	created, err := store.Create(Create{Title: "x"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	file := filepath.Join(dir, casesDir, recordFile(created.ID))
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, bytes.Replace(body, []byte("investigation/v3"), []byte("investigation/v4"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(dir); !errors.Is(err, ErrNewer) || !strings.Contains(err.Error(), recordFile(created.ID)) {
		t.Fatalf("newer case: %v", err)
	}
}

func TestSnapshotDecodingIsStrict(t *testing.T) {
	if _, _, err := decodeMarker([]byte(`{"schema":"aegismesh.investigations/v2","items":{}}`)); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"unknown top field":   `{"schema":"aegismesh.investigations/v2","items":{},"x":1}`,
		"unknown schema":      `{"schema":"aegismesh.other/v2","items":{}}`,
		"v3 with items":       `{"schema":"aegismesh.investigations/v3","items":{}}`,
		"null items":          `{"schema":"aegismesh.investigations/v2","items":null}`,
		"bad origin":          strings.Replace(v2Item, `"origin":null`, `"origin":{"kind":"file","id":"/etc/passwd"}`, 1),
		"bad assignee":        strings.Replace(v2Item, `"assignee":null`, `"assignee":"../x"`, 1),
		"assignee no name":    strings.Replace(v2Item, `"assignee":null`, `"assignee":"cfg:alice"`, 1),
		"bad activity kind":   strings.Replace(v2Item, `"kind":"created"`, `"kind":"exec"`, 1),
		"control in activity": strings.Replace(v2Item, `"detail":"created"`, `"detail":"a\u0007b"`, 1),
		"unknown item field":  strings.Replace(v2Item, `"origin":null`, `"origin":null,"shell":"rm"`, 1),
	} {
		if _, _, err := decodeMarker([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, _, err := decodeMarker([]byte(v2Item)); err != nil {
		t.Fatalf("fixture invalid: %v", err)
	}
	if _, err := decodeCase([]byte(v3Case)); err != nil {
		t.Fatalf("case fixture invalid: %v", err)
	}
	hash := strings.Repeat("0", 64)
	for name, body := range map[string]string{
		"unknown field":         strings.Replace(v3Case, `"evidence":[`, `"x":1,"evidence":[`, 1),
		"no evidence list":      strings.Replace(v3Case, `,"evidence":[`, `,"evidence":null,"y":[`, 1),
		"archived without name": strings.Replace(v3Case, `"archived_at":null`, `"archived_at":"2026-11-01T10:00:00Z"`, 1),
		"record of another id":  strings.Replace(v3Case, `{"event_id":"0`, `{"event_id":"f`, 1),
		"unknown reason":        strings.Replace(v3Case, `"encryption"`, `"because"`, 1),
		"copy without hash":     strings.Replace(v3Case, `"reason":"encryption"`, `"kept_at":"2026-11-01T10:00:00Z"`, 1),
		"copy without size": strings.Replace(v3Case, `"reason":"encryption"`,
			`"payload_sha256":"`+hash+`","record_sha256":"`+hash+`","kept_at":"2026-11-01T10:00:00Z"`, 1),
		"bad severity": strings.Replace(v3Case, `"reason":"encryption"`, `"reason":"encryption","severity":"<b>"`, 1),
	} {
		if body == v3Case {
			t.Fatalf("%s: fixture did not change", name)
		}
		if _, err := decodeCase([]byte(body)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s accepted", name)
		}
	}
}

const v3Case = `{"schema":"aegismesh.investigation/v3","case":{"id":"inv_a","title":"T","status":"open","priority":"low",` +
	`"created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z","created_by":"alice",` +
	`"event_ids":["00000000000000000000000000000001"],"origin":null,"assignee":null,"assignee_name":null,` +
	`"archived_at":null,"archived_by":null},"evidence":[{"event_id":"00000000000000000000000000000001","reason":"encryption"}]}`

const v2Item = `{"schema":"aegismesh.investigations/v2","items":{"inv_a":{"id":"inv_a","title":"T","status":"open","priority":"low",` +
	`"created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-01T10:00:00Z","created_by":"alice","event_ids":[],` +
	`"origin":null,"assignee":null,"assignee_name":null,` +
	`"activity":[{"at":"2026-11-01T10:00:00Z","actor_id":"cfg:alice","actor_name":"alice","kind":"created","detail":"created"}]}}}`

func TestActivityIsBoundedAndSeeded(t *testing.T) {
	store, _ := openStore(t)
	actor := Actor{ID: "cfg:alice", Name: "alice\u0007"}
	seeded, err := store.CreateBy(Create{Title: "From campaign", EventIDs: eventIDs(2)}, Actor{ID: "cfg:alice", Name: "alice"},
		&Seed{Origin: Origin{Kind: OriginCampaign, ID: "cmp_0123456789ab"}, Note: "fixed template", AttachDetail: "attached 2 events from campaign cmp_0123456789ab"})
	if err != nil || seeded.Origin == nil || len(seeded.Notes) != 1 || len(seeded.Activity) != 3 {
		t.Fatalf("seeded = %+v, %v", seeded, err)
	}
	for i := range MaxActivity + 5 {
		priority := []string{"low", "high"}[i%2]
		if _, _, err := store.PatchBy(seeded.ID, Patch{Priority: &priority}, actor); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := store.Get(seeded.ID)
	if len(got.Activity) != MaxActivity || !got.ActivityTruncated || got.Activity[len(got.Activity)-1].ActorName != "alice" {
		t.Fatalf("activity len %d truncated %v last %+v", len(got.Activity), got.ActivityTruncated, got.Activity[len(got.Activity)-1])
	}
	// Idempotent changes record nothing.
	same := got.Priority
	after, _, _ := store.PatchBy(seeded.ID, Patch{Priority: &same}, actor)
	if len(after.Activity) != MaxActivity || after.Activity[len(after.Activity)-1].At != got.Activity[len(got.Activity)-1].At {
		t.Fatal("no-op patch recorded activity")
	}
	// Assignment validation is grammar-level here; the console checks principals.
	if _, _, err := store.PatchBy(seeded.ID, Patch{Assign: &Actor{ID: "bad id", Name: "x"}}, actor); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad assignee id accepted")
	}
	body, _ := json.Marshal(after)
	if !strings.Contains(string(body), `"origin":{"kind":"campaign","id":"cmp_0123456789ab"}`) {
		t.Fatalf("origin json = %s", body)
	}
}

func FuzzDecodeSnapshot(f *testing.F) {
	f.Add([]byte(legacySnapshot))
	f.Add([]byte(v2Item))
	f.Add([]byte(v3Case))
	f.Add([]byte(`{"schema":"aegismesh.investigations/v3"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		items, _, err := decodeMarker(body)
		if err == nil {
			for id, item := range items {
				if id != item.ID || validate(item) != nil || item.Activity == nil {
					t.Fatal("invalid record accepted")
				}
			}
		}
		if current, err := decodeCase(body); err == nil {
			if validate(current.item) != nil || !validRefs(current.refs, current.item.EventIDs) {
				t.Fatal("invalid case accepted")
			}
		}
	})
}
