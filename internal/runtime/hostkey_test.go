package runtime

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/metaforismo/aegismesh/internal/config"
)

func sshHostKey(t *testing.T, cfg *config.Config) []byte {
	t.Helper()
	sys, err := Build(cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer sys.Stop(context.Background())
	eps, _ := sys.Endpoints()
	var addr string
	for _, ep := range eps {
		if ep.Kind == config.SensorKindSSH {
			addr = ep.Addr
		}
	}
	var key []byte
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "synthetic-user", Auth: []ssh.AuthMethod{ssh.Password("synthetic-password")}, Timeout: 3 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { key = k.Marshal(); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	return key
}

// A returning client must see the same host key after a restart; the
// ephemeral opt-out restores per-start keys.
func TestSSHHostKeyStableAcrossRestart(t *testing.T) {
	cfg := testConfig(t)
	first := sshHostKey(t, cfg)
	second := sshHostKey(t, cfg)
	if !bytes.Equal(first, second) {
		t.Fatal("host key changed across restart")
	}
	for i := range cfg.Sensors {
		if cfg.Sensors[i].SSH != nil {
			cfg.Sensors[i].SSH.EphemeralHostKey = true
		}
	}
	if bytes.Equal(first, sshHostKey(t, cfg)) {
		t.Fatal("ephemeral_host_key still used the persistent key")
	}
}
