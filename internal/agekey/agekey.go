// Package agekey owns the narrow boundary for native age keys used by AegisMesh:
// post-quantum (ML-KEM-768 with X25519) and X25519, and nothing else.
package agekey

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"filippo.io/age"
	"github.com/metaforismo/aegismesh/internal/event"
)

const (
	// MaxRecipientBytes holds one post-quantum public key (1959 characters).
	MaxRecipientBytes = 2048
	// MinPostQuantumFileBytes leaves room for useful events beside the larger headers.
	MinPostQuantumFileBytes = 8192
	MaxIdentityFiles        = 8
	MaxIdentityFileBytes    = 4 << 10
	MaxEncryptedEventBytes  = event.MaxStoredEnvelopeBytes
	MaxEncryptedFrameBytes  = MaxEncryptedEventBytes + (128 << 10)

	// The prefixes are matched exactly, so plugin and tagged forms such as
	// age1yubikey1... and age1tagpq1... never reach the post-quantum parser.
	postQuantumRecipientPrefix = "age1pq1"
	postQuantumIdentityPrefix  = "AGE-SECRET-KEY-PQ-1"

	recipientForms = "one native age public key: age1pq1... (post-quantum) or age1... (X25519)"
	identityForms  = "one native age private key, post-quantum or X25519"
)

// ParseRecipient accepts exactly one native age public key, post-quantum or
// X25519. Errors name the accepted forms and never repeat the value, which may
// be a private key pasted by mistake.
func ParseRecipient(value string) (age.Recipient, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return nil, errors.New("recipient must not be empty or padded; it must be " + recipientForms)
	}
	if len(value) > MaxRecipientBytes || strings.ContainsAny(value, ",\r\n") {
		return nil, errors.New("recipient must be " + recipientForms)
	}
	var recipient age.Recipient
	var err error
	if strings.HasPrefix(value, postQuantumRecipientPrefix) {
		recipient, err = age.ParseHybridRecipient(value)
	} else {
		// Deprecated upstream for new files; existing configurations depend on it.
		recipient, err = age.ParseX25519Recipient(value)
	}
	if err != nil {
		return nil, errors.New("recipient is not valid; it must be " + recipientForms)
	}
	return recipient, nil
}

// IsPostQuantum reports whether a parsed recipient is age's native
// post-quantum type, as opposed to a classic X25519 key.
func IsPostQuantum(recipient age.Recipient) bool {
	_, ok := recipient.(*age.HybridRecipient)
	return ok
}

// IsPostQuantumKey is IsPostQuantum for a configured value; false if it is invalid.
func IsPostQuantumKey(value string) bool {
	recipient, err := ParseRecipient(value)
	return err == nil && IsPostQuantum(recipient)
}

func validateIdentityFileInfo(info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return errors.New("identity file must be a regular file")
	}
	if info.Size() > MaxIdentityFileBytes {
		return fmt.Errorf("identity file exceeds %d bytes", MaxIdentityFileBytes)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("identity file permissions must not grant group or other access")
	}
	return nil
}

// LoadIdentityFile reads exactly one native age private key, post-quantum or X25519, from path.
// Blank lines and comments are ignored so age-keygen output can be used directly.
func LoadIdentityFile(path string) (age.Identity, os.FileInfo, error) {
	if path == "" || strings.TrimSpace(path) != path || strings.Contains(strings.ToUpper(path), "AGE-SECRET-KEY-") {
		return nil, nil, errors.New("identity file path must not be empty or padded")
	}
	before, err := os.Stat(path) // follows secret-manager symlinks intentionally
	if err != nil {
		return nil, nil, errors.New("cannot inspect identity file; check the file reference and permissions")
	}
	if err := validateIdentityFileInfo(before); err != nil {
		return nil, nil, err
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // explicit operator path; non-blocking rejects FIFOs safely
	if err != nil {
		return nil, nil, errors.New("cannot open identity file; check the file reference and permissions")
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("inspect opened identity file: %w", err)
	}
	if err := validateIdentityFileInfo(info); err != nil {
		return nil, nil, err
	}
	if !os.SameFile(before, info) {
		return nil, nil, errors.New("identity file changed while opening")
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxIdentityFileBytes+1))
	if err != nil {
		return nil, nil, errors.New("cannot read identity file")
	}
	if len(raw) > MaxIdentityFileBytes {
		return nil, nil, fmt.Errorf("identity file exceeds %d bytes", MaxIdentityFileBytes)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	scanner.Buffer(make([]byte, 256), MaxIdentityFileBytes+1)
	var encoded string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if encoded != "" {
			return nil, nil, errors.New("identity file must contain exactly " + identityForms)
		}
		encoded = line
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("read identity file: %w", err)
	}
	if encoded == "" {
		return nil, nil, errors.New("identity file contains no key; it must contain " + identityForms)
	}
	var identity age.Identity
	if strings.HasPrefix(encoded, postQuantumIdentityPrefix) {
		identity, err = age.ParseHybridIdentity(encoded)
	} else {
		identity, err = age.ParseX25519Identity(encoded)
	}
	if err != nil {
		return nil, nil, errors.New("identity file is not valid; it must contain " + identityForms)
	}
	return identity, info, nil
}
