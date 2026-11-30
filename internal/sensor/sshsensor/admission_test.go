package sshsensor

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/sensor"
	"github.com/metaforismo/aegismesh/internal/testutil/stresskit"
)

func startWithListen(t *testing.T, cfg settings, listen func(string, string) (net.Listener, error)) (*Sensor, *observe.Registry) {
	t.Helper()
	s, err := New(sensorConfig(cfg))
	if err != nil {
		t.Fatal(err)
	}
	s.listen = listen
	reg := observe.NewRegistry()
	bus := event.NewBus(64, newCollectingSink(), quietLogger())
	deps := sensor.Deps{Config: config.Sensor{ID: cfg.ID, Kind: config.SensorKindSSH, Listen: cfg.Listen},
		Bus: bus, Meter: reg, Log: quietLogger(), Seq: &event.Sequencer{}, Instance: "ssh-test"}
	if err := s.Start(context.Background(), deps); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.Close(ctx)
		cancel()
		bus.Close()
	})
	return s, reg
}

func closedPromptly(t *testing.T, c net.Conn) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue // the banner of an admitted session
		}
		var ne net.Error
		return !(errors.As(err, &ne) && ne.Timeout())
	}
}

// One source cannot take more than its per-source share; another source is
// still admitted and can authenticate.
func TestSSHPerSourceCapAdmitsOtherSources(t *testing.T) {
	cfg := testConfig("ssh-per-source")
	cfg.HandshakeTimeout = 30 * time.Second
	cfg.MaxConns, cfg.MaxConnsPerSrc = 8, 2
	var sl *stresskit.SourceListener
	_, reg := startWithListen(t, cfg, stresskit.Listen(&sl))
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := sl.Dial("198.51.100.7")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(100 * time.Millisecond)
	extra, err := sl.Dial("198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	if !closedPromptly(t, extra) {
		t.Fatal("third connection from one source stayed open")
	}
	other, err := sl.Dial("203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_ = other.SetDeadline(time.Now().Add(3 * time.Second))
	cc, chans, reqs, err := ssh.NewClientConn(other, "decoy", &ssh.ClientConfig{
		User: "synthetic-user", Auth: []ssh.AuthMethod{ssh.Password("synthetic-password")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // test-only decoy key
	})
	if err != nil {
		t.Fatalf("second source was not served: %v", err)
	}
	_ = ssh.NewClient(cc, chans, reqs).Close()
	if !strings.Contains(reg.WritePrometheus(), `aegismesh_sensor_conn_rejected_total{label="ssh.per_source"} 1`) {
		t.Fatalf("per-source rejection not counted:\n%s", reg.WritePrometheus())
	}
}

// flakyListener fails Accept with EMFILE a few times before delegating.
type flakyListener struct {
	net.Listener
	failures atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// A transient accept error must not end the accept loop (stress S1).
func TestSSHAcceptLoopSurvivesEMFILE(t *testing.T) {
	cfg := testConfig("ssh-emfile")
	s, reg := startWithListen(t, cfg, func(network, addr string) (net.Listener, error) {
		ln, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		fl := &flakyListener{Listener: ln}
		fl.failures.Store(4)
		return fl, nil
	})
	client := passwordClient(t, s.Addr(), "synthetic-password")
	_ = client.Close()
	select {
	case err := <-s.Done():
		t.Fatalf("sensor reported terminal failure: %v", err)
	default:
	}
	if !strings.Contains(reg.WritePrometheus(), `aegismesh_sensor_accept_errors_total{label="ssh"} 4`) {
		t.Fatalf("accept retries not counted:\n%s", reg.WritePrometheus())
	}
}
