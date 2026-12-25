package storage

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/agekey"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/testutil/agetest"
)

func writeSegment(t *testing.T, dir string, encryption *EncryptionOptions, observation string) event.Envelope {
	t.Helper()
	store, err := New(Options{Dir: dir, Encryption: encryption})
	if err != nil {
		t.Fatal(err)
	}
	envelope := mkEnv(t, &event.Sequencer{}, observation)
	if err := store.Append(context.Background(), envelope); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	return envelope
}

// A node that moves from plaintext to X25519 to post-quantum keeps every
// segment as written; one reader with both identities returns all of them.
func TestRecipientChangeKeepsEveryGenerationReadable(t *testing.T) {
	classic, hybrid := agetest.Classic(t), agetest.PostQuantum(t)
	dir := t.TempDir()
	want := []string{writeSegment(t, dir, nil, `{"generation":"plaintext"}`).ID}
	for _, key := range []agetest.Key{classic, hybrid} {
		want = append(want, writeSegment(t, dir, &EncryptionOptions{Recipient: key.Recipient}, `{"generation":"`+key.Kind+`"}`).ID)
	}
	before := map[string][]byte{}
	for _, segment := range mustSegments(t, dir) {
		raw, err := os.ReadFile(segment.Path)
		if err != nil {
			t.Fatal(err)
		}
		if segment.Encrypted && bytes.Contains(raw, []byte("generation")) {
			t.Fatalf("%s holds plaintext", segment.Name)
		}
		before[segment.Path] = raw
	}

	classicFile, hybridFile := classic.File(t), hybrid.File(t)
	for _, files := range [][]string{{classicFile, hybridFile}, {hybridFile, classicFile}} {
		reader, err := NewReaderWithOptions(dir, ReaderOptions{IdentityFiles: files, RequireSealed: true})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		if err := reader.ForEach(func(e event.Envelope) error { got[e.ID] = true; return e.VerifyIntegrity() }, nil); err != nil {
			t.Fatal(err)
		}
		for _, id := range want {
			if !got[id] {
				t.Fatalf("read %d of %d events", len(got), len(want))
			}
		}
	}

	stranger := agetest.PostQuantum(t)
	for name, file := range map[string]string{"old only": classicFile, "new only": hybridFile, "stranger": stranger.File(t)} {
		reader, err := NewReaderWithOptions(dir, ReaderOptions{IdentityFiles: []string{file}})
		if err != nil {
			t.Fatal(err)
		}
		err = reader.ForEach(func(event.Envelope) error { return nil }, nil)
		if err == nil || !strings.Contains(err.Error(), "did not match any supplied identity") {
			t.Fatalf("%s: %v", name, err)
		}
		for _, key := range []agetest.Key{classic, hybrid, stranger} {
			if strings.Contains(err.Error(), key.Private) || strings.Contains(err.Error(), key.Recipient) {
				t.Fatalf("%s: error holds key material", name)
			}
		}
	}

	// Keyless scans (doctor, retention) need no identity for either kind.
	for path, raw := range before {
		if n, err := CountSegment(path); err != nil || n != 1 {
			t.Fatalf("keyless count: %d %v", n, err)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, after) {
			t.Fatalf("segment was rewritten: %v", err)
		}
	}
	if open, err := UnsealedSegments(dir); err != nil || len(open) != 0 {
		t.Fatalf("doctor scan: %v %v", open, err)
	}
	if _, err := New(Options{Dir: dir}); err == nil {
		t.Fatal("plaintext downgrade accepted")
	}
}

// Sizes quoted in docs/evidence-encryption.md.
func TestPostQuantumRecordSizes(t *testing.T) {
	for _, tc := range []struct {
		key            agetest.Key
		event, control int
	}{
		{agetest.Classic(t), 204, 250},
		{agetest.PostQuantum(t), 1663, 1709},
	} {
		f := checkpointFixtureFor(t, tc.key)
		if overhead := len(f.a) - len(`{"n":1}`); overhead != tc.event || len(f.cp) != tc.control || len(f.seal) != tc.control {
			t.Errorf("%s: event overhead=%d checkpoint=%d seal=%d; update the documented sizes", tc.key.Kind, overhead, len(f.cp), len(f.seal))
		}
		if len(f.seal) > f.encryptor.reserve {
			t.Errorf("%s: seal does not fit its reserve", tc.key.Kind)
		}
	}
}

func TestLargestEventIsExact(t *testing.T) {
	encoded := func(n int64) []byte { return []byte(`"` + strings.Repeat("a", int(n-2)) + `"`) }
	encryptions := map[string]*EncryptionOptions{"plaintext": nil}
	for _, key := range agetest.Both(t) {
		encryptions[key.Kind] = &EncryptionOptions{Recipient: key.Recipient}
	}
	for name, encryption := range encryptions {
		// 8192 is one chunk; 200000 spans several, each with its own tag.
		for _, size := range []int64{8192, 200_000} {
			opts := Options{Dir: t.TempDir(), MaxFileBytes: size, Encryption: encryption}
			limit := LargestEvent(opts)
			store, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.AppendEncoded(encoded(limit)); err != nil {
				t.Errorf("%s/%d: event of %d bytes: %v", name, size, limit, err)
			}
			if err := store.AppendEncoded(encoded(limit + 1)); err == nil {
				t.Errorf("%s/%d: event of %d bytes fits", name, size, limit+1)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			for _, segment := range mustSegments(t, opts.Dir) {
				if segment.SizeBytes > size {
					t.Errorf("%s/%d: segment is %d bytes", name, size, segment.SizeBytes)
				}
			}
		}
	}
}

func TestPostQuantumFlushesRotateWithinTheCap(t *testing.T) {
	key := agetest.PostQuantum(t)
	opts := Options{Dir: t.TempDir(), MaxFileBytes: agekey.MinPostQuantumFileBytes, Encryption: &EncryptionOptions{Recipient: key.Recipient}}
	store, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	for range 12 {
		if err := store.Append(context.Background(), mkEnv(t, &event.Sequencer{}, `{}`)); err != nil {
			t.Fatal(err)
		}
		if err := store.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	segments := mustSegments(t, opts.Dir)
	if len(segments) < 2 {
		t.Fatal("no rotation")
	}
	for _, segment := range segments {
		if segment.SizeBytes > opts.MaxFileBytes {
			t.Fatalf("segment is %d bytes", segment.SizeBytes)
		}
	}
	reader, err := NewReaderWithOptions(opts.Dir, ReaderOptions{IdentityFiles: []string{key.File(t)}, RequireSealed: true})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	if err := reader.ForEach(func(event.Envelope) error { seen++; return nil }, nil); err != nil || seen != 12 {
		t.Fatalf("seen=%d err=%v", seen, err)
	}

	opts.Dir, opts.MaxFileBytes = t.TempDir(), agekey.MinPostQuantumFileBytes-1
	if _, err := New(opts); err == nil {
		t.Fatal("segment size below the post-quantum minimum accepted")
	}
}
