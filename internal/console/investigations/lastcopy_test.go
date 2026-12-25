package investigations

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
)

// TestCopiesSaysWhatADeletionDestroys: one case with an event of every kind. An
// event that the index alone still has counts for nothing.
func TestCopiesSaysWhatADeletionDestroys(t *testing.T) {
	index := newIndex(t)
	names := []string{"stored", "other-case", "alone", "damaged-here", "damaged-there", "changed-in-store"}
	envelopes, ids := map[string]event.Envelope{}, []string{}
	for _, name := range names {
		envelopes[name] = observed(t, "/"+name)
		ids = append(ids, envelopes[name].ID)
		index.Add(envelopes[name])
	}
	changed := observed(t, "/something-else")
	changed.ID = envelopes["changed-in-store"].ID
	searched := 0
	stored := func(id string, at time.Time) (event.Envelope, bool) {
		searched++
		switch id {
		case envelopes["stored"].ID:
			return envelopes["stored"], at.Equal(envelopes["stored"].Time)
		case changed.ID:
			return changed, true
		}
		return event.Envelope{}, false
	}
	dir := filepath.Join(t.TempDir(), "private")
	store, err := Open(dir, Options{Index: index, Keep: KeepPolicy{MaxBytes: 64 << 20}, Stored: stored})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	first, err := store.Create(Create{Title: "first", EventIDs: ids}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.Create(Create{Title: "second", EventIDs: []string{envelopes["other-case"].ID, envelopes["damaged-there"].ID}}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	damage := func(id, path string) {
		t.Helper()
		name := filepath.Join(dir, casesDir, evidenceFile(id))
		body, err := os.ReadFile(name)
		if err != nil || !bytes.Contains(body, []byte(path)) {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, bytes.Replace(body, []byte(path), []byte("/DAMAGED"), 1), 0600); err != nil {
			t.Fatal(err)
		}
	}
	damage(first.ID, "/damaged-here")
	damage(second.ID, "/damaged-there")

	got, err := store.Copies(context.Background(), first.ID)
	if err != nil {
		t.Fatal(err)
	}
	only := []string{envelopes["alone"].ID, envelopes["damaged-there"].ID, envelopes["changed-in-store"].ID}
	if got.Kept != len(names) || got.Elsewhere != 2 || !slices.Equal(got.OnlyHere, only) || !slices.Equal(got.Unconfirmed, []string{envelopes["damaged-here"].ID}) {
		t.Errorf("%+v", got)
	}

	// Out of time: nothing is searched any more, and nothing is called safe.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	searched = 0
	if got, err = store.Copies(ctx, first.ID); err != nil || got.Elsewhere != 0 || len(got.OnlyHere) != 0 || len(got.Unconfirmed) != len(names) || searched != 0 {
		t.Errorf("%+v, %v, %d searches", got, err, searched)
	}
	if _, err = store.Copies(context.Background(), "inv_missing"); err != ErrNotFound {
		t.Error(err)
	}

	// Without a way to search the stored evidence only the other case vouches.
	store.stored = nil
	if got, err = store.Copies(context.Background(), first.ID); err != nil || got.Elsewhere != 1 || len(got.OnlyHere) != 0 || len(got.Unconfirmed) != len(names)-1 {
		t.Errorf("%+v, %v", got, err)
	}
	// What it says is what a detach goes by.
	store.stored = stored
	for name, last := range map[string]bool{"stored": false, "other-case": false, "alone": true, "damaged-there": true, "damaged-here": true, "changed-in-store": true} {
		drops, isLast, err := store.dropping(first.ID, first.refOfTest(store, envelopes[name].ID))
		if err != nil || !drops || isLast != last {
			t.Errorf("%s: drops %t, last %t, %v", name, drops, isLast, err)
		}
	}
}

func (i Investigation) refOfTest(s *Store, eventID string) Ref {
	current, _ := s.get(i.ID)
	ref, _ := current.ref(eventID)
	return ref
}
