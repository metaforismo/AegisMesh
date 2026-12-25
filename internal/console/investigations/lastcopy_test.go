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
	complete := true
	stored := func(id string, at time.Time) (event.Envelope, bool) {
		switch id {
		case envelopes["stored"].ID:
			return envelopes["stored"], at.Equal(envelopes["stored"].Time)
		case changed.ID:
			return changed, true
		}
		return event.Envelope{}, false
	}
	find := func(ctx context.Context, wanted map[string]time.Time) (map[string]event.Envelope, bool) {
		out := map[string]event.Envelope{}
		for id, at := range wanted {
			if found, ok := stored(id, at); ok && ctx.Err() == nil {
				out[id] = found
			}
		}
		return out, complete && ctx.Err() == nil
	}
	dir := filepath.Join(t.TempDir(), "private")
	store, err := Open(dir, Options{Index: index, Keep: KeepPolicy{MaxBytes: 64 << 20}, Stored: stored, Find: find})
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
	if got, err = store.Copies(ctx, first.ID); err != nil || got.Elsewhere != 0 || len(got.OnlyHere) != 0 || len(got.Unconfirmed) != len(names) {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err = store.Copies(context.Background(), "inv_missing"); err != ErrNotFound {
		t.Error(err)
	}

	// A search that could not read everything proves presence, not absence: only
	// the event stored in another form is known to have no identical copy.
	complete = false
	if got, err = store.Copies(context.Background(), first.ID); err != nil || got.Elsewhere != 2 ||
		!slices.Equal(got.OnlyHere, []string{changed.ID}) || len(got.Unconfirmed) != 3 {
		t.Errorf("%+v, %v", got, err)
	}

	// Without a way to search the stored evidence only the other case vouches.
	store.find = nil
	if got, err = store.Copies(context.Background(), first.ID); err != nil || got.Elsewhere != 1 || len(got.OnlyHere) != 0 || len(got.Unconfirmed) != len(names)-1 {
		t.Errorf("%+v, %v", got, err)
	}
	// What it says is what a detach goes by.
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
