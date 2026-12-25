package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
)

func TestFindPlainConfirmsOnlyWhatItReads(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	store, err := New(Options{Dir: dir, MaxFileBytes: 4096, now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	envelopes := []event.Envelope{}
	for i := range 60 {
		envelope, err := event.New(&event.Sequencer{}, "test", event.SensorRef{ID: "web", Kind: "http"}, "interaction",
			json.RawMessage(fmt.Sprintf(`{"path":"/%d"}`, i)), nil)
		if err != nil {
			t.Fatal(err)
		}
		// Appended a second after it happened, so rotation can fall in between.
		envelope.Time = now
		now = now.Add(time.Second)
		if err := store.Append(context.Background(), envelope); err != nil {
			t.Fatal(err)
		}
		envelopes = append(envelopes, envelope)
	}
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	reader := store.Reader()
	for i, envelope := range envelopes {
		if got, ok := reader.FindPlain(envelope.ID, envelope.Time); !ok || string(got.Observation) != string(envelope.Observation) {
			t.Fatalf("event %d not found", i)
		}
	}
	if _, ok := reader.FindPlain(strings.Repeat("0", 32), envelopes[3].Time); ok {
		t.Fatal("unknown event confirmed")
	}
	segments, err := store.Segments()
	if err != nil || len(segments) < 3 {
		t.Fatalf("fixture: %d segments, %v", len(segments), err)
	}
	// Damaged content is not a confirmation.
	body, err := os.ReadFile(segments[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(segments[0].Path, []byte(strings.Replace(string(body), `"path":"/0"`, `"path":"/x"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.FindPlain(envelopes[0].ID, envelopes[0].Time); ok {
		t.Fatal("altered event confirmed")
	}
	if _, err := store.RetainBytes(0); err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.FindPlain(envelopes[1].ID, envelopes[1].Time); ok {
		t.Fatal("deleted event confirmed")
	}
}

// TestFindAllPlainSaysWhetherItSawEverything: a missing event may be called
// absent only when nothing was left unread.
func TestFindAllPlainSaysWhetherItSawEverything(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)
	store, err := New(Options{Dir: dir, MaxFileBytes: 4096, now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	wanted, ids := map[string]time.Time{}, []string{}
	absent := strings.Repeat("0", 32)
	for i := range 60 {
		// The visitor names the event it wants to be taken for.
		envelope, err := event.New(&event.Sequencer{}, "test", event.SensorRef{ID: "web", Kind: "http"}, "interaction",
			json.RawMessage(fmt.Sprintf(`{"path":"/%d","id":%q}`, i, absent)), nil)
		if err != nil {
			t.Fatal(err)
		}
		envelope.Time = now
		now = now.Add(time.Second)
		if err := store.Append(context.Background(), envelope); err != nil {
			t.Fatal(err)
		}
		if i%3 == 0 {
			wanted[envelope.ID] = envelope.Time
		}
		ids = append(ids, envelope.ID)
	}
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	reader := store.Reader()
	look := func(ctx context.Context, found int, complete bool) {
		t.Helper()
		got, all := reader.FindAllPlain(ctx, wanted)
		if len(got) != found || all != complete {
			t.Errorf("found %d, complete %t; want %d, %t", len(got), all, found, complete)
		}
		for id, envelope := range got {
			if envelope.ID != id || envelope.VerifyIntegrity() != nil {
				t.Errorf("%s: %+v", id, envelope)
			}
		}
	}
	all := context.Background()
	look(all, 20, true)
	// An event written long after its own time is found too.
	wanted[ids[1]] = now.Add(24 * time.Hour)
	look(all, 21, true)
	wanted[absent] = now
	look(all, 21, true)
	ended, cancel := context.WithCancel(all)
	cancel()
	look(ended, 0, false)

	segments, err := store.Segments()
	if err != nil || len(segments) < 3 {
		t.Fatalf("fixture: %d segments, %v", len(segments), err)
	}
	// A record changed on disk is no copy, but it was read.
	body, err := os.ReadFile(segments[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(segments[0].Path, []byte(strings.Replace(string(body), `"path":"/0"`, `"path":"/x"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	look(all, 20, true)
	// A segment that cannot be read leaves the question open.
	if err := os.WriteFile(segments[0].Path, []byte(encryptedSegmentMagic), 0o600); err != nil {
		t.Fatal(err)
	}
	got, complete := reader.FindAllPlain(all, wanted)
	if complete || len(got) == 0 || len(got) >= 20 {
		t.Errorf("found %d, complete %t", len(got), complete)
	}
	// Once retention removed it, the events are gone, and that is certain.
	if err := os.Remove(segments[0].Path); err != nil {
		t.Fatal(err)
	}
	look(all, len(got), true)
}
