//go:build stress

package sshsensor

import (
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/sensor"
	"github.com/metaforismo/aegismesh/internal/testutil/stresskit"
)

// S2: one source holds handshake slots open (slowloris); a client from a
// second source must still complete a synthetic login.
func TestStressS2SSHSlowloris(t *testing.T) {
	cfg := testConfig("ssh-stress")
	cfg.HandshakeTimeout = 10 * time.Second
	cfg.SessionTimeout = 5 * time.Second
	s, err := New(sensorConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	var sl *stresskit.SourceListener
	s.listen = stresskit.Listen(&sl)
	reg := observe.NewRegistry()
	bus := event.NewBus(4096, newCollectingSink(), quietLogger())
	defer bus.Close()
	deps := sensor.Deps{Config: config.Sensor{ID: cfg.ID, Kind: config.SensorKindSSH, Listen: cfg.Listen},
		Bus: bus, Meter: reg, Log: quietLogger(), Seq: &event.Sequencer{}, Instance: "stress"}
	if err := s.Start(context.Background(), deps); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Close(ctx)
		cancel()
	}()
	var held []net.Conn
	for i := 0; i < 200; i++ {
		c, err := sl.Dial("198.51.100.7")
		if err != nil {
			break
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond)
	during := stresskit.Sample()
	var lat stresskit.Latencies
	okLogins := 0
	for i := 0; i < 5; i++ {
		start := time.Now()
		c, err := sl.Dial("203.0.113.9")
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		cc, chans, reqs, err := ssh.NewClientConn(c, "decoy", &ssh.ClientConfig{
			User: "synthetic-user", Auth: []ssh.AuthMethod{ssh.Password("synthetic-password")},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second, //nolint:gosec // decoy test key
		})
		if err == nil {
			okLogins++
			lat.Add(time.Since(start))
			_ = ssh.NewClient(cc, chans, reqs).Close()
		}
		_ = c.Close()
	}
	stresskit.Record(t, "S2-ssh-slowloris-one-source", map[string]any{
		"attacker_conns": len(held), "legit_logins_ok": okLogins, "legit_attempts": 5,
		"legit_latency": lat.Summary(), "during": during, "metrics": stresskit.MetricLines(reg.WritePrometheus(), "sensor_"),
	})
}
