package sshsensor

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// HostKeyFile is the fixed file name of the persistent decoy host key under
// runtime.data_dir. It is never derived from configuration values beyond the
// data directory itself, nor from anything a peer sends.
const HostKeyFile = "ssh_host_ed25519_key"

const maxHostKeyBytes = 4096

// LoadOrCreateHostKey returns the decoy's persistent Ed25519 host key from
// dataDir, creating it (0600, exclusive create) on first start so the key a
// returning client sees is stable across restarts. An existing file must be a
// regular, owner-only file; anything else is refused rather than repaired.
func LoadOrCreateHostKey(dataDir string) (ssh.Signer, error) {
	path := filepath.Join(dataDir, HostKeyFile)
	if signer, err := readHostKey(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return signer, err
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("sshsensor: generate host key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return nil, fmt.Errorf("sshsensor: encode host key: %w", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("sshsensor: create data dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // fixed name under the operator's data dir
	if errors.Is(err, os.ErrExist) {
		return readHostKey(path) // another sensor created it first
	}
	if err != nil {
		return nil, fmt.Errorf("sshsensor: create host key: %w", err)
	}
	if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("sshsensor: write host key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("sshsensor: sync host key: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("sshsensor: close host key: %w", err)
	}
	return ssh.NewSignerFromKey(private)
}

func readHostKey(path string) (ssh.Signer, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("sshsensor: host key %s is not a regular file", HostKeyFile)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("sshsensor: host key %s must not be group or world accessible (mode %o)", HostKeyFile, info.Mode().Perm())
	}
	f, err := os.Open(path) //nolint:gosec // fixed name under the operator's data dir
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxHostKeyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("sshsensor: read host key: %w", err)
	}
	if len(raw) > maxHostKeyBytes {
		return nil, fmt.Errorf("sshsensor: host key %s exceeds %d bytes", HostKeyFile, maxHostKeyBytes)
	}
	key, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("sshsensor: parse host key %s: %w", HostKeyFile, err)
	}
	private, ok := key.(*ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("sshsensor: host key %s is not Ed25519", HostKeyFile)
	}
	return ssh.NewSignerFromKey(*private)
}

// SetHostKey replaces the per-start ephemeral key before Start. The runtime
// calls it with the persistent key unless ssh.ephemeral_host_key is set.
func (s *Sensor) SetHostKey(signer ssh.Signer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return fmt.Errorf("sshsensor %s: host key must be set before Start", s.id)
	}
	if signer == nil {
		return fmt.Errorf("sshsensor %s: nil host key", s.id)
	}
	s.signer = signer
	return nil
}
