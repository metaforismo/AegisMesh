package agekey

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/testutil/agetest"
)

func TestBothNativeKeyKindsAreAccepted(t *testing.T) {
	for _, key := range agetest.Both(t) {
		t.Run(key.Kind, func(t *testing.T) {
			if _, err := ParseRecipient(key.Recipient); err != nil {
				t.Fatalf("recipient: %v", err)
			}
			if _, _, err := LoadIdentityFile(key.File(t)); err != nil {
				t.Fatalf("identity as age-keygen writes it: %v", err)
			}
		})
	}
}

// Every refusal must name the accepted forms and must never repeat its input.
func TestRefusedKeysNeverEchoTheirInput(t *testing.T) {
	flip := func(s string) string {
		last := byte('q')
		if s[len(s)-1] == last || s[len(s)-1] == 'Q' {
			last = 'p'
		}
		return s[:len(s)-1] + string(last)
	}
	for _, key := range agetest.Both(t) {
		other := agetest.PostQuantum(t)
		recipients := map[string]string{
			"truncated":       key.Recipient[:len(key.Recipient)-1],
			"half":            key.Recipient[:len(key.Recipient)/2],
			"prefix only":     "age1pq1",
			"bad checksum":    flip(key.Recipient),
			"uppercase":       strings.ToUpper(key.Recipient),
			"trailing byte":   key.Recipient + "q",
			"padded":          key.Recipient + " ",
			"two, comma":      key.Recipient + "," + other.Recipient,
			"two, newline":    key.Recipient + "\n" + other.Recipient,
			"two, space":      key.Recipient + " " + other.Recipient,
			"private key":     key.Private,
			"oversize":        "age1pq1" + strings.Repeat("q", MaxRecipientBytes),
			"plugin":          "age1yubikey1qwt50d05nh5vutpdzmlg5wn80xq5negm4uj9ghv0snvdd3yysf5yw3rhl3t",
			"tagged plugin":   "age1tagpq1" + key.Recipient[len(key.Recipient)-60:],
			"plugin identity": "AGE-PLUGIN-PQ-1" + key.Private[len(key.Private)-50:],
			"ssh ed25519":     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA",
			"ssh rsa":         "ssh-rsa AAAAB3NzaC1yc2E",
			"passphrase":      "correct horse battery staple",
		}
		for name, value := range recipients {
			t.Run(key.Kind+" recipient/"+name, func(t *testing.T) {
				_, err := ParseRecipient(value)
				if err == nil {
					t.Fatal("accepted")
				}
				if !strings.Contains(err.Error(), "age1pq1...") || !strings.Contains(err.Error(), "X25519") {
					t.Fatalf("does not name the accepted forms: %v", err)
				}
				assertNoEcho(t, err, key.Recipient, key.Private, other.Recipient, value)
			})
		}
		identities := map[string]string{
			"truncated":       key.Private[:len(key.Private)-1],
			"half":            key.Private[:len(key.Private)/2],
			"bad checksum":    flip(key.Private),
			"lowercase":       strings.ToLower(key.Private),
			"public key":      key.Recipient,
			"two identities":  key.Private + "\n" + other.Private,
			"plugin identity": "AGE-PLUGIN-YUBIKEY-1" + key.Private[len(key.Private)-50:],
			"ssh identity":    "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
			"comment only":    "# " + key.Private,
		}
		for name, value := range identities {
			t.Run(key.Kind+" identity/"+name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "identity.txt")
				if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				_, _, err := LoadIdentityFile(path)
				if err == nil {
					t.Fatal("accepted")
				}
				assertNoEcho(t, err, key.Recipient, key.Private, other.Private, value)
			})
		}
	}
}

func assertNoEcho(t *testing.T, err error, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		for i := 0; i+16 <= len(secret); i += 8 {
			if strings.Contains(err.Error(), secret[i:i+16]) {
				t.Fatalf("error repeats key material: %v", err)
			}
		}
	}
}
