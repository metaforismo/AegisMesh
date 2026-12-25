package storage

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/metaforismo/aegismesh/internal/event"
)

// The position after an append is the one the reader reports for that event,
// across rotation, a restart and a line cut by a crash.
func TestPositionsMatchTheReader(t *testing.T) {
	dir := t.TempDir()
	open := func() *Store {
		s, err := New(Options{Dir: dir, MaxFileBytes: 4096})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := map[string]Position{}
	seq := &event.Sequencer{}
	add := func(s *Store, n int) {
		for range n {
			e, err := event.New(seq, "test", event.SensorRef{ID: "web", Kind: "http"}, event.ClassificationInteraction, []byte(`{"method":"GET"}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Append(context.Background(), e); err != nil {
				t.Fatal(err)
			}
			want[e.ID] = s.Position()
		}
	}
	s := open()
	if s.Position() != (Position{}) {
		t.Fatal("an empty store has a position")
	}
	add(s, 40)
	last := s.Position().Segment
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Join(dir, last), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"schema":"cut`); err != nil {
		t.Fatal(err)
	}
	file.Close()
	s = open()
	add(s, 40)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	segments, damaged := map[string]bool{}, 0
	if err := s.Reader().ForEachPlain(func(e event.Envelope, at Position, ok bool) {
		segments[at.Segment] = true
		if !ok {
			damaged++
			return
		}
		if want[e.ID] != at {
			t.Errorf("appended at %+v, read at %+v", want[e.ID], at)
		}
		delete(want, e.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if len(want) != 0 || damaged != 1 || len(segments) < 4 {
		t.Fatalf("%d not read, %d damaged, %d segments", len(want), damaged, len(segments))
	}
}
