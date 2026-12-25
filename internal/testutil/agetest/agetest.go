// Package agetest generates throwaway age keys of both native kinds for tests.
// Nothing here is persisted outside a test's own temporary directory.
package agetest

import (
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
)

// Key is one generated key pair in its text encodings.
type Key struct {
	Kind      string
	Identity  age.Identity
	Private   string
	Recipient string
}

// Classic generates an X25519 key, the only kind AegisMesh accepted before age 1.4.0.
func Classic(tb testing.TB) Key {
	tb.Helper()
	// Deprecated upstream for new files; kept here to test existing evidence.
	id, err := age.GenerateX25519Identity()
	if err != nil {
		tb.Fatal(err)
	}
	return Key{Kind: "x25519", Identity: id, Private: id.String(), Recipient: id.Recipient().String()}
}

// PostQuantum generates the key kind age-keygen has produced by default since 1.4.0.
func PostQuantum(tb testing.TB) Key {
	tb.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		tb.Fatal(err)
	}
	return Key{Kind: "post-quantum", Identity: id, Private: id.String(), Recipient: id.Recipient().String()}
}

// Both generates one key of each kind.
func Both(tb testing.TB) []Key {
	tb.Helper()
	return []Key{Classic(tb), PostQuantum(tb)}
}

// File writes the private key as age-keygen does, comments included, and returns its path.
func (k Key) File(tb testing.TB) string {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "identity.txt")
	body := "# created: 2026-12-25T00:00:00Z\n# public key: " + k.Recipient + "\n" + k.Private + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		tb.Fatal(err)
	}
	return path
}
