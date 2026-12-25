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
