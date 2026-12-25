package storage

import (
	"context"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/testutil/agetest"
	"github.com/metaforismo/aegismesh/internal/testutil/benchfixture"
)

func BenchmarkStorageAppend(b *testing.B) {
	for _, mode := range []string{"Plain", "Encrypted", "EncryptedCheckpoint", "PostQuantum", "PostQuantumCheckpoint"} {
		b.Run(mode, func(b *testing.B) {
			opts := Options{Dir: b.TempDir(), MaxFileBytes: 16 << 20}
			if mode != "Plain" {
				key := agetest.Classic(b)
				if strings.HasPrefix(mode, "PostQuantum") {
					key = agetest.PostQuantum(b)
				}
				opts.Encryption = &EncryptionOptions{Recipient: key.Recipient}
			}
			s, err := New(opts)
			if err != nil {
				b.Fatal(err)
			}
			defer func() {
				if err := s.Close(); err != nil {
					b.Fatal(err)
				}
			}()
			e := benchfixture.Envelope(49999)
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := s.Append(ctx, e); err != nil {
					b.Fatal(err)
				}
				if strings.HasSuffix(mode, "Checkpoint") {
					if err := s.Flush(); err != nil {
						b.Fatal(err)
					}
				}
			}
			b.StopTimer()
		})
	}
}

// BenchmarkStorageSealAndRotate measures sealing a one-event segment and opening
// its successor, including the event but not the background fsync.
func BenchmarkStorageSealAndRotate(b *testing.B) {
	for _, key := range agetest.Both(b) {
		b.Run(key.Kind, func(b *testing.B) {
			s, err := New(Options{Dir: b.TempDir(), Encryption: &EncryptionOptions{Recipient: key.Recipient}})
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			e := benchfixture.Envelope(49999)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := s.Append(context.Background(), e); err != nil {
					b.Fatal(err)
				}
				s.mu.Lock()
				err := s.rotateLocked()
				s.mu.Unlock()
				if err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				s.syncWG.Wait()
				b.StartTimer()
			}
		})
	}
}

// BenchmarkAppendSyncHighValue measures the optional bounded fsync: every
// envelope is a canary, so at most one fsync per 100 ms.
func BenchmarkAppendSyncHighValue(b *testing.B) {
	for _, sync := range []bool{false, true} {
		b.Run(map[bool]string{false: "buffered", true: "sync-high-value"}[sync], func(b *testing.B) {
			s, err := New(Options{Dir: b.TempDir(), SyncHighValue: sync})
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			e, _ := event.New(&event.Sequencer{}, "bench", event.SensorRef{ID: "m", Kind: "mcp", Listen: "127.0.0.1:1"},
				event.ClassificationCanaryHit, []byte(`{"tool":"canary_tool"}`), nil)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := s.Append(context.Background(), e); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkStorageRead decrypts a sealed 200-event segment, both verification passes included.
func BenchmarkStorageRead(b *testing.B) {
	for _, key := range agetest.Both(b) {
		b.Run(key.Kind, func(b *testing.B) {
			dir := b.TempDir()
			s, err := New(Options{Dir: dir, Encryption: &EncryptionOptions{Recipient: key.Recipient}})
			if err != nil {
				b.Fatal(err)
			}
			for i := range 200 {
				if err := s.Append(context.Background(), benchfixture.Envelope(i)); err != nil {
					b.Fatal(err)
				}
			}
			if err := s.Close(); err != nil {
				b.Fatal(err)
			}
			segments, err := listSegments(dir)
			if err != nil || len(segments) != 1 {
				b.Fatal(segments, err)
			}
			r, err := NewReaderWithOptions(dir, ReaderOptions{IdentityFiles: []string{key.File(b)}, RequireSealed: true})
			if err != nil {
				b.Fatal(err)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				seen := 0
				if err := r.ForEach(func(event.Envelope) error { seen++; return nil }, nil); err != nil || seen != 200 {
					b.Fatal(seen, err)
				}
			}
			b.ReportMetric(float64(segments[0].SizeBytes), "segment-bytes")
		})
	}
}
