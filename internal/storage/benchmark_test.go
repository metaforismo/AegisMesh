package storage

import (
	"context"
	"testing"

	"filippo.io/age"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/testutil/benchfixture"
)

func BenchmarkStorageAppend(b *testing.B) {
	for _, mode := range []string{"Plain", "Encrypted", "EncryptedCheckpoint"} {
		b.Run(mode, func(b *testing.B) {
			opts := Options{Dir: b.TempDir(), MaxFileBytes: 16 << 20}
			if mode != "Plain" {
				id, err := age.GenerateX25519Identity()
				if err != nil {
					b.Fatal(err)
				}
				opts.Encryption = &EncryptionOptions{Recipient: id.Recipient().String()}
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
				if mode == "EncryptedCheckpoint" {
					if err := s.Flush(); err != nil {
						b.Fatal(err)
					}
				}
			}
			b.StopTimer()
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
