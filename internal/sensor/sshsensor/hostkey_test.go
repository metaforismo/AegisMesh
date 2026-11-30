package sshsensor

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestHostKeyPersistsAcrossLoads(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateHostKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, HostKeyFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", info, err)
	}
	second, err := LoadOrCreateHostKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.PublicKey().Marshal(), second.PublicKey().Marshal()) {
		t.Fatal("host key changed between loads")
	}
}

func TestHostKeyRefusesUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, HostKeyFile)
	if _, err := LoadOrCreateHostKey(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateHostKey(dir); err == nil {
		t.Fatal("group/world readable key accepted")
	}
	other := t.TempDir()
	if err := os.Symlink(path, filepath.Join(other, HostKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateHostKey(other); err == nil {
		t.Fatal("symlinked key accepted")
	}
	junk := t.TempDir()
	if err := os.WriteFile(filepath.Join(junk, HostKeyFile), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateHostKey(junk); err == nil {
		t.Fatal("garbage key accepted")
	}
}

func TestSetHostKeyOnlyBeforeStart(t *testing.T) {
	cfg := testConfig("ssh-hostkey")
	signer, err := LoadOrCreateHostKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(sensorConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostKey(signer); err != nil {
		t.Fatal(err)
	}
	started, _, _ := startTestSensor(t, cfg)
	if err := started.SetHostKey(signer); err == nil {
		t.Fatal("host key replaced after Start")
	}
}
