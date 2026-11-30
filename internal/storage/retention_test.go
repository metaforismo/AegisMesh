package storage

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/event"
)

// fill writes n events of ~2 KiB into a store with 4 KiB segments, so each
// segment holds one or two events.
func fill(t *testing.T, s *Store, n int) {
	t.Helper()
	seq := &event.Sequencer{}
	big := `{"pad":"` + strings.Repeat("x", 1800) + `"}`
	for i := 0; i < n; i++ {
		if err := s.Append(context.Background(), mkEnv(t, seq, big)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
}

func TestRetentionSkipsUnreadableSegmentAndContinues(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
	dir := t.TempDir()
	s := newStore(t, Options{Dir: dir, MaxFileBytes: 4096, MaxEvents: 3})
	fill(t, s, 8)
	segs, _ := s.Segments()
	if len(segs) < 5 {
		t.Fatalf("want several segments, got %d", len(segs))
	}
	bad := segs[1].Path
	if err := os.Chmod(bad, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(bad, 0o600) //nolint:errcheck // cleanup
	report, err := s.ApplyRetentionReport(context.Background())
	if err != nil {
		t.Fatalf("an unreadable segment aborted the pass: %v", err)
	}
	if len(report.Skipped) != 1 || report.Skipped[0].Name != segs[1].Name {
		t.Fatalf("skipped = %+v", report.Skipped)
	}
	if len(report.Removed) == 0 {
		t.Fatal("pass removed nothing past the bad segment")
	}
	if _, err := os.Lstat(bad); err != nil {
		t.Fatal("a skipped segment must not be deleted")
	}
}

// Closed segments are counted once: a second pass reuses the cached count
// even when the file is no longer readable (it did not change).
func TestRetentionCachesClosedSegmentCounts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file modes")
	}
	dir := t.TempDir()
	s := newStore(t, Options{Dir: dir, MaxFileBytes: 4096, MaxEvents: 1000})
	fill(t, s, 6)
	if r, err := s.ApplyRetentionReport(context.Background()); err != nil || len(r.Skipped) != 0 {
		t.Fatalf("first pass: %+v %v", r, err)
	}
	segs, _ := s.Segments()
	_ = os.Chmod(segs[0].Path, 0o000)
	defer os.Chmod(segs[0].Path, 0o600) //nolint:errcheck // cleanup
	r, err := s.ApplyRetentionReport(context.Background())
	if err != nil || len(r.Skipped) != 0 {
		t.Fatalf("cached count not reused: %+v %v", r, err)
	}
}

func TestRetentionByteCapRemovesOldestClosed(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, Options{Dir: dir, MaxFileBytes: 4096, MaxEvents: 1000, MaxBytes: 9000})
	fill(t, s, 10)
	before, _ := s.Segments()
	r, err := s.ApplyRetentionReport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	after, _ := s.Segments()
	var total int64
	for _, sg := range after {
		total += sg.SizeBytes
	}
	if total > 9000 || r.TotalBytes != total || len(after) >= len(before) {
		t.Fatalf("byte cap: total=%d report=%d segments %d->%d", total, r.TotalBytes, len(before), len(after))
	}
	if after[0].Name == before[0].Name {
		t.Fatal("oldest segment survived the byte cap")
	}
}

// With SyncHighValue a canary is on disk (flushed and fsynced) right after
// Append, without waiting for the periodic Flush.
func TestSyncHighValueWritesThrough(t *testing.T) {
	dir := t.TempDir()
	s := newStore(t, Options{Dir: dir, SyncHighValue: true})
	e, err := event.New(&event.Sequencer{}, "inst", event.SensorRef{ID: "m", Kind: "mcp", Listen: "127.0.0.1:1"},
		event.ClassificationCanaryHit, []byte(`{"tool":"canary_tool"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	segs, _ := s.Segments()
	if len(segs) != 1 || segs[0].SizeBytes == 0 {
		t.Fatalf("canary still buffered: %+v", segs)
	}
}
