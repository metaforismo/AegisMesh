package investigations

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/observe"
)

func keepingStore(t *testing.T, dir string, index *evidenceindex.Index) *Store {
	t.Helper()
	store, err := Open(dir, Options{Index: index, Keep: KeepPolicy{MaxBytes: 64 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func newIndex(t *testing.T) *evidenceindex.Index {
	t.Helper()
	index, err := evidenceindex.New(1000, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func observed(t *testing.T, path string) event.Envelope {
	t.Helper()
	envelope, err := event.New(&event.Sequencer{}, "synthetic", event.SensorRef{ID: "web", Kind: "http"}, "interaction",
		json.RawMessage(fmt.Sprintf(`{"method":"GET","path":%q,"remote_host":"192.0.2.1"}`, path)), nil)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func evidenceStates(t *testing.T, store *Store, id string) string {
	t.Helper()
	_, evidence, err := store.Detail(id, false)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, item := range evidence.Items {
		out = append(out, strings.TrimSuffix(item.State+":"+item.Reason, ":"))
	}
	return strings.Join(out, ",")
}

// Readers never hold writers' locks, so a copy replaced under them must not be
// mistaken for an altered one.
func TestReadersNeverSeeFalseAlteration(t *testing.T) {
	index := newIndex(t)
	stable, moving := observed(t, "/stable"), observed(t, "/moving")
	store := keepingStore(t, filepath.Join(t.TempDir(), "private"), index)
	index.Add(stable)
	index.Add(moving)
	created, err := store.Create(Create{Title: "x", EventIDs: []string{stable.ID, moving.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				_, evidence, err := store.Detail(created.ID, true)
				if err != nil || evidence.Counts.Altered != 0 || evidence.Counts.Kept != len(evidence.Items) {
					t.Errorf("read during a change: %+v %v", evidence.Items, err)
					return
				}
			}
		})
	}
	for i := range 40 {
		var err error
		if i%2 == 1 {
			_, err = store.Attach(created.ID, moving.ID, true)
		} else {
			_, err = store.Detach(created.ID, moving.ID, Actor{}, func(bool) error { return nil })
		}
		if err != nil {
			t.Error(err)
			break
		}
	}
	close(done)
	readers.Wait()
}

func TestInterruptedDeletionIsUndoneOrFinished(t *testing.T) {
	setup := func(t *testing.T) (string, Investigation, *evidenceindex.Index) {
		index := newIndex(t)
		envelope := observed(t, "/x")
		index.Add(envelope)
		dir := filepath.Join(t.TempDir(), "private")
		store := keepingStore(t, dir, index)
		created, err := store.Create(Create{Title: "x", EventIDs: []string{envelope.ID}}, "alice")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Archive(created.ID, Actor{Name: "alice"}); err != nil {
			t.Fatal(err)
		}
		store.Close()
		if err := os.Rename(filepath.Join(dir, casesDir, evidenceFile(created.ID)), filepath.Join(dir, casesDir, deletedFile(created.ID))); err != nil {
			t.Fatal(err)
		}
		return dir, created, newIndex(t)
	}
	t.Run("record still there", func(t *testing.T) {
		dir, created, index := setup(t)
		store := keepingStore(t, dir, index)
		if got := evidenceStates(t, store, created.ID); got != "kept" {
			t.Fatalf("states = %s", got)
		}
	})
	t.Run("record removed", func(t *testing.T) {
		dir, created, index := setup(t)
		if err := os.Remove(filepath.Join(dir, casesDir, recordFile(created.ID))); err != nil {
			t.Fatal(err)
		}
		keepingStore(t, dir, index)
		if entries, _ := os.ReadDir(filepath.Join(dir, casesDir)); len(entries) != 0 {
			t.Fatalf("copies outlived a decided deletion: %v", entries)
		}
	})
}

// Moving a damaged record aside is what the start-up error tells operators to
// do; it must not take the evidence with it.
func TestCopiesWithoutRecordAreReportedNotRemoved(t *testing.T) {
	index := newIndex(t)
	envelope := observed(t, "/x")
	index.Add(envelope)
	dir := filepath.Join(t.TempDir(), "private")
	store := keepingStore(t, dir, index)
	created, err := store.Create(Create{Title: "x", EventIDs: []string{envelope.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	record, aside := filepath.Join(dir, casesDir, recordFile(created.ID)), filepath.Join(dir, "aside.json")
	if err := os.Rename(record, aside); err != nil {
		t.Fatal(err)
	}
	store = keepingStore(t, dir, newIndex(t))
	if notices := store.Notices(); len(notices) != 1 || !strings.Contains(notices[0], evidenceFile(created.ID)) {
		t.Fatalf("notices = %q", notices)
	}
	store.Close()
	if err := os.Rename(aside, record); err != nil {
		t.Fatal(err)
	}
	store = keepingStore(t, dir, newIndex(t))
	if got := evidenceStates(t, store, created.ID); got != "kept" || len(store.Notices()) != 0 {
		t.Fatalf("restored record: %s %q", got, store.Notices())
	}
}

func TestFailedRecordWriteLeavesNoClaim(t *testing.T) {
	index := newIndex(t)
	first, second := observed(t, "/1"), observed(t, "/2")
	index.Add(first)
	index.Add(second)
	dir := filepath.Join(t.TempDir(), "private")
	store := keepingStore(t, dir, index)
	created, err := store.Create(Create{Title: "x", EventIDs: []string{first.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	copies := filepath.Join(dir, casesDir, evidenceFile(created.ID))
	before, err := os.ReadFile(copies)
	if err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(dir, casesDir, recordFile(created.ID)+".tmp")
	if err := os.WriteFile(blocker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attach(created.ID, second.ID, true); err == nil {
		t.Fatal("attach succeeded without a record")
	}
	if after, _ := os.ReadFile(copies); !bytes.Equal(before, after) || evidenceStates(t, store, created.ID) != "kept" {
		t.Fatal("failed attach changed the stored copies")
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Attach(created.ID, second.ID, true); err != nil || evidenceStates(t, store, created.ID) != "kept,kept" {
		t.Fatalf("attach after recovery: %v", err)
	}
}

// A later attach must not erase the trace of an altered copy.
func TestAttachPreservesAlteredBytes(t *testing.T) {
	index := newIndex(t)
	first, second := observed(t, "/first"), observed(t, "/second")
	index.Add(first)
	dir := filepath.Join(t.TempDir(), "private")
	store := keepingStore(t, dir, index)
	created, err := store.Create(Create{Title: "x", EventIDs: []string{first.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	copies := filepath.Join(dir, casesDir, evidenceFile(created.ID))
	body, _ := os.ReadFile(copies)
	if err := os.WriteFile(copies, bytes.Replace(body, []byte("/first"), []byte("/f0rst"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	index.Add(second)
	if _, err := store.Attach(created.ID, second.ID, true); err != nil {
		t.Fatal(err)
	}
	if body, _ = os.ReadFile(copies); !bytes.Contains(body, []byte("/f0rst")) || evidenceStates(t, store, created.ID) != "altered:hash_mismatch,kept" {
		t.Fatalf("states = %s", evidenceStates(t, store, created.ID))
	}
}

func TestAdoptSearchesStoredEvidenceOnce(t *testing.T) {
	found, lost, broken := observed(t, "/found"), observed(t, "/lost"), observed(t, "/broken")
	dir := filepath.Join(t.TempDir(), "private")
	store := keepingStore(t, dir, newIndex(t))
	created, err := store.Create(Create{Title: "x", EventIDs: []string{found.ID, lost.ID, broken.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got := evidenceStates(t, store, created.ID); got != "gone:not_indexed,gone:not_indexed,gone:not_indexed" {
		t.Fatalf("before = %s", got)
	}
	scans := 0
	scan := func(complete bool, events ...event.Envelope) Scan {
		return func(visit func(event.Envelope)) (bool, error) {
			scans++
			for _, envelope := range events {
				visit(envelope)
			}
			return complete, nil
		}
	}
	// An incomplete search proves nothing about what it did not find.
	if err := store.Adopt(scan(false)); err != nil {
		t.Fatal(err)
	}
	if _, evidence, _ := store.Detail(created.ID, false); evidence.Items[1].SearchedAt != nil {
		t.Fatal("incomplete search recorded as complete")
	}
	// An event that fails its own hash is not adopted.
	broken.Observation = json.RawMessage(`{"path":"/other"}`)
	if err := store.Adopt(scan(true, found, found, broken, observed(t, "/unrelated"))); err != nil {
		t.Fatal(err)
	}
	_, evidence, _ := store.Detail(created.ID, false)
	if got := evidenceStates(t, store, created.ID); got != "kept,gone:not_indexed,gone:unverifiable" ||
		evidence.Items[1].SearchedAt == nil || evidence.Items[2].SearchedAt != nil {
		t.Fatalf("after = %s %+v", got, evidence.Items)
	}
	if after, _ := store.Get(created.ID); after.UpdatedAt != created.UpdatedAt {
		t.Fatal("adoption counted as an operator change")
	}
	store.Close()
	// Only the unverifiable one is worth another look.
	store = keepingStore(t, dir, newIndex(t))
	if _, err := store.Attach(created.ID, broken.ID, false); err != nil {
		t.Fatal(err)
	}
	scans = 0
	if err := store.Adopt(scan(true)); err != nil || scans != 0 {
		t.Fatalf("searched again %d times, %v", scans, err)
	}
}

func TestArchivingMakesRoomForNewCases(t *testing.T) {
	dir := writeLegacy(t, func() string {
		items := map[string]Investigation{}
		for i := range MaxInvestigations {
			id := fmt.Sprintf("inv_%d", i)
			items[id] = Investigation{ID: id, Title: "Synthetic", Status: "open", Priority: "medium"}
		}
		body, err := json.Marshal(items)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}())
	store := keepingStore(t, dir, newIndex(t))
	if _, err := store.Create(Create{Title: "One too many"}, "alice"); !errors.Is(err, ErrActiveLimit) || !errors.Is(err, ErrLimit) {
		t.Fatalf("limit: %v", err)
	}
	if _, err := store.Archive("inv_7", Actor{Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(Create{Title: "Now it fits"}, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Restore("inv_7", Actor{Name: "alice"}); !errors.Is(err, ErrActiveLimit) {
		t.Fatalf("restore over the limit: %v", err)
	}
	if store.OpenCount() != MaxInvestigations || len(store.Select(Selection{Archived: true})) != 1 {
		t.Fatal("counts after archiving")
	}
}

func TestDeleteRunsItsPreconditionFirst(t *testing.T) {
	store, _ := openStore(t)
	created, err := store.Create(Create{Title: "x"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	refuse := errors.New("no audit")
	called := 0
	before := func(Released) error { called++; return refuse }
	if _, err := store.Delete(created.ID, before); !errors.Is(err, ErrNotArchived) || called != 0 {
		t.Fatalf("active case: %v, called %d", err, called)
	}
	if _, err := store.Archive(created.ID, Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Delete(created.ID, before); !errors.Is(err, refuse) || called != 1 {
		t.Fatalf("refused: %v, called %d", err, called)
	}
	if _, err := store.Get(created.ID); err != nil {
		t.Fatal("refused deletion removed the case")
	}
}

// Two cases hold the only copies. Whatever the interleaving, exactly one
// detach may believe the other case still has the event.
func TestConcurrentDetachesCannotBothPass(t *testing.T) {
	for range 25 {
		index := newIndex(t)
		envelope := observed(t, "/shared")
		index.Add(envelope)
		dir := filepath.Join(t.TempDir(), "private")
		store := keepingStore(t, dir, index)
		ids := []string{}
		for range 2 {
			created, err := store.Create(Create{Title: "x", EventIDs: []string{envelope.ID}}, "alice")
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, created.ID)
		}
		store.Close()
		store = keepingStore(t, dir, newIndex(t))
		results := make([]error, 2)
		var callers sync.WaitGroup
		start := make(chan struct{})
		for i, id := range ids {
			callers.Go(func() {
				<-start
				_, results[i] = store.Attach(id, envelope.ID, false)
			})
		}
		close(start)
		callers.Wait()
		if (results[0] == nil) == (results[1] == nil) || !errors.Is(errors.Join(results...), ErrLastCopy) {
			t.Fatalf("results = %v", results)
		}
		if _, _, ok := store.KeptEvent(envelope.ID); !ok {
			t.Fatal("both copies are gone")
		}
	}
}

// Copies that cannot be confirmed elsewhere count as the last one.
func TestLastCopyWhenInDoubt(t *testing.T) {
	index := newIndex(t)
	envelope := observed(t, "/doubt")
	index.Add(envelope)
	dir := filepath.Join(t.TempDir(), "private")
	store := keepingStore(t, dir, index)
	first, _ := store.Create(Create{Title: "1", EventIDs: []string{envelope.ID}}, "alice")
	second, err := store.Create(Create{Title: "2", EventIDs: []string{envelope.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	store = keepingStore(t, dir, newIndex(t))
	copies := filepath.Join(dir, casesDir, evidenceFile(second.ID))
	body, _ := os.ReadFile(copies)
	if err := os.WriteFile(copies, bytes.Replace(body, []byte("/doubt"), []byte("/d0ubt"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	// The other case only claims a copy; it does not have a usable one.
	if _, err := store.Attach(first.ID, envelope.ID, false); !errors.Is(err, ErrLastCopy) {
		t.Fatalf("altered copy elsewhere counted: %v", err)
	}
	if err := os.WriteFile(copies, body, 0600); err != nil {
		t.Fatal(err)
	}
	// A record put back from an older backup does not claim the copy any more;
	// a repeated detach must not remove it unnoticed.
	record := filepath.Join(dir, casesDir, recordFile(first.ID))
	older := first
	older.EventIDs = []string{}
	encoded, err := encodeCase(older, nil)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	if err := os.WriteFile(record, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, casesDir, recordFile(second.ID))); err != nil {
		t.Fatal(err)
	}
	store = keepingStore(t, dir, newIndex(t))
	if _, err := store.Attach(first.ID, envelope.ID, false); !errors.Is(err, ErrLastCopy) {
		t.Fatalf("unclaimed last copy: %v", err)
	}
	if left, _ := os.ReadFile(filepath.Join(dir, casesDir, evidenceFile(first.ID))); !bytes.Contains(left, []byte("/doubt")) {
		t.Fatal("unclaimed copy removed")
	}
}

// The recorded hash of a damaged copy is the last trace of the event.
func TestDetachingADamagedCopy(t *testing.T) {
	index := newIndex(t)
	envelope := observed(t, "/damaged")
	index.Add(envelope)
	dir := filepath.Join(t.TempDir(), "private")
	store := keepingStore(t, dir, index)
	created, err := store.Create(Create{Title: "1", EventIDs: []string{envelope.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	copies := filepath.Join(dir, casesDir, evidenceFile(created.ID))
	for _, name := range []string{"unreadable line", "missing file"} {
		damage := os.WriteFile(copies, []byte("{\n"), 0600)
		if name == "missing file" {
			damage = os.Remove(copies)
		}
		if damage != nil {
			t.Fatal(damage)
		}
		store = keepingStore(t, dir, newIndex(t))
		if _, err := store.Attach(created.ID, envelope.ID, false); !errors.Is(err, ErrLastCopy) {
			t.Fatalf("%s: %v", name, err)
		}
		store.Close()
		if name == "missing file" {
			// The index still has the original, but only until it forgets it.
			store = keepingStore(t, dir, index)
			if _, err := store.Attach(created.ID, envelope.ID, false); !errors.Is(err, ErrLastCopy) {
				t.Fatalf("indexed original: %v", err)
			}
			return
		}
	}
}

// Nothing but a detach or a deletion may drop a copy.
func TestCopiesSurviveLimitsArchivingAndPolicyChanges(t *testing.T) {
	index := newIndex(t)
	envelope, later := observed(t, "/keep"), observed(t, "/later")
	index.Add(envelope)
	index.Add(later)
	dir := filepath.Join(t.TempDir(), "private")
	store := keepingStore(t, dir, index)
	created, err := store.Create(Create{Title: "x", EventIDs: []string{envelope.ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	for name, policy := range map[string]KeepPolicy{
		"lower limit": {MaxBytes: 1}, "turned off": {Refusal: ReasonDisabled, MaxBytes: -1}, "encrypted": {Refusal: ReasonEncryption, MaxBytes: 1 << 20},
		"disk low": {MaxBytes: 1 << 20, Room: func(int64) bool { return false }},
	} {
		store, err := Open(dir, Options{Index: index, Keep: policy})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Adopt(nil); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Attach(created.ID, later.ID, true); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Attach(created.ID, envelope.ID, true); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Archive(created.ID, Actor{}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Restore(created.ID, Actor{}); err != nil {
			t.Fatal(err)
		}
		if got := evidenceStates(t, store, created.ID); !strings.HasPrefix(got, "kept,indexed:") {
			t.Fatalf("%s: %s", name, got)
		}
		store.Close()
	}
}
