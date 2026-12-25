package console_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/console"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

func detach(h *consoleHarness, t *testing.T, caseID, eventID, token string) apiResponse {
	t.Helper()
	return h.request(t, apiRequest{method: "DELETE", path: "/api/v1/investigations/" + caseID + "/events/" + eventID, token: token})
}

func detachAudit(t *testing.T, h *consoleHarness) string {
	t.Helper()
	response := h.request(t, apiRequest{method: "GET", path: "/api/v1/audit?action=investigation.detach", token: "synthetic-admin"})
	requireStatus(t, response, 200)
	return string(response.body)
}

func TestWriterCannotDropTheLastCopy(t *testing.T) {
	var index *evidenceindex.Index
	h := newConsoleHarness(t, func(opts *console.Options) { index = opts.Index })
	envelope := storedEvent(t, index, "/last-copy", 0)
	opened := openCase(t, h, envelope.ID)
	evict(t, index)

	refused := detach(h, t, opened.ID, envelope.ID, "synthetic-analyst")
	requireStatus(t, refused, 403)
	if errorCode(t, refused) != "last_copy" || !strings.Contains(string(refused.body), "investigations.delete") {
		t.Fatalf("refusal = %s", refused.body)
	}
	got := readCase(t, h, opened.ID)
	if states(got.Evidence) != "kept" || len(got.EventIDs) != 1 || activityKinds(got.Activity) != "created" {
		t.Fatalf("refused detach changed the case: %+v", got)
	}
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + envelope.ID, token: "synthetic-viewer"}), 200)
	if records := detachAudit(t, h); !strings.Contains(records, `"target":"`+opened.ID+`","outcome":"denied","remote":"127.0.0.1","detail":"event=`+envelope.ID+` dropped_copy=false last_copy=true"`) {
		t.Fatalf("refusal not audited: %s", records)
	}

	requireStatus(t, detach(h, t, opened.ID, envelope.ID, "synthetic-admin"), 200)
	records := detachAudit(t, h)
	want := `"target":"` + opened.ID + `","outcome":"ok","remote":"127.0.0.1","detail":"event=` + envelope.ID + ` dropped_copy=true last_copy=true"`
	if strings.Count(records, want) != 1 || strings.Contains(records, "/last-copy") {
		t.Fatalf("audit = %s", records)
	}
	requireStatus(t, h.request(t, apiRequest{method: "GET", path: "/api/v1/events/" + envelope.ID, token: "synthetic-viewer"}), 404)
}

func TestWriterDetachesWhileEvidenceSurvives(t *testing.T) {
	var index *evidenceindex.Index
	stored := map[string]event.Envelope{}
	h := newConsoleHarness(t, func(opts *console.Options) {
		index = opts.Index
		opts.EvidenceStored = func(id string, _ time.Time) (event.Envelope, bool) {
			envelope, ok := stored[id]
			return envelope, ok
		}
	})
	inMemory, onDisk, elsewhere, changed := storedEvent(t, index, "/in-memory", 0), storedEvent(t, index, "/on-disk", 0),
		storedEvent(t, index, "/elsewhere", 0), storedEvent(t, index, "/changed", 0)
	opened := openCase(t, h, inMemory.ID, onDisk.ID, elsewhere.ID, changed.ID)
	other := openCase(t, h, elsewhere.ID)
	// Being indexed is not surviving: the index forgets.
	requireStatus(t, detach(h, t, opened.ID, inMemory.ID, "synthetic-analyst"), 403)
	evict(t, index)
	stored[onDisk.ID] = onDisk
	// A stored event that no longer matches is not the same evidence.
	forged := changed
	forged.Sensor.ID = "other"
	stored[changed.ID] = forged

	requireStatus(t, detach(h, t, opened.ID, onDisk.ID, "synthetic-analyst"), 200)
	requireStatus(t, detach(h, t, opened.ID, changed.ID, "synthetic-analyst"), 403)
	requireStatus(t, detach(h, t, opened.ID, elsewhere.ID, "synthetic-analyst"), 200)
	// Now the other case holds the last copy.
	requireStatus(t, detach(h, t, other.ID, elsewhere.ID, "synthetic-analyst"), 403)
	if records := detachAudit(t, h); strings.Count(records, `dropped_copy=true last_copy=false"`) != 2 {
		t.Fatalf("audit = %s", records)
	}
}

func TestDetachNeedsItsAuditRecordFirst(t *testing.T) {
	var index *evidenceindex.Index
	var stateDir string
	h := newConsoleHarness(t, func(opts *console.Options) { index, stateDir = opts.Index, opts.StateDir })
	envelope := storedEvent(t, index, "/audited", 0)
	opened := openCase(t, h, envelope.ID)
	evict(t, index)

	// The record precedes the removal: when the removal then fails, the chain
	// already says what was attempted, and an error record follows.
	records, err := filepath.Glob(filepath.Join(stateDir, "tenants", "default", "investigations", "*.json"))
	if err != nil || len(records) != 1 {
		t.Fatalf("records = %v %v", records, err)
	}
	if err := os.WriteFile(records[0]+".tmp", nil, 0600); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, detach(h, t, opened.ID, envelope.ID, "synthetic-admin"), 503)
	chain := detachAudit(t, h)
	detail := fmt.Sprintf(`"detail":"event=%s dropped_copy=true last_copy=true"`, envelope.ID)
	if ok, failed := strings.Index(chain, `"outcome":"ok","remote":"127.0.0.1",`+detail), strings.Index(chain, `"outcome":"error","remote":"127.0.0.1",`+detail); ok < 0 || failed < 0 || failed > ok {
		t.Fatalf("records newest first = %s", chain)
	}
	if err := os.Remove(records[0] + ".tmp"); err != nil {
		t.Fatal(err)
	}

	h.server.CloseAuditForTest()
	requireStatus(t, detach(h, t, opened.ID, envelope.ID, "synthetic-admin"), 503)
	if got := readCase(t, h, opened.ID); states(got.Evidence) != "kept" || len(got.EventIDs) != 1 {
		t.Fatalf("unaudited detach dropped the copy: %+v", got)
	}
}
