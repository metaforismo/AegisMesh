package tcpsensor

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/policy"
	"github.com/metaforismo/aegismesh/internal/testutil/stresskit"
)

func startTCPWithListen(t *testing.T, cfg config.Sensor, listen func(string, string) (net.Listener, error)) (*Sensor, *observe.Registry) {
	t.Helper()
	gate, err := policy.NewTCPGate(cfg, policy.NewEnforcer(config.Detection{}, observe.NewRegistry()))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, gate)
	if err != nil {
		t.Fatal(err)
	}
	s.listen = listen
	deps, bus := newDeps(cfg, newCollectingSink())
	reg := observe.NewRegistry()
	deps.Meter = reg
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

func banner(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	return err == nil && line != ""
}

func TestTCPPerSourceCapAdmitsOtherSources(t *testing.T) {
	cfg := tcpCfg()
	cfg.MaxConnections, cfg.MaxConnectionsPerSource = 8, 2
	var sl *stresskit.SourceListener
	_, reg := startTCPWithListen(t, cfg, stresskit.Listen(&sl))
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := sl.Dial("198.51.100.7")
		if err != nil || !banner(c) {
			t.Fatalf("admitted connection %d not served: %v", i, err)
		}
		held = append(held, c)
	}
	extra, err := sl.Dial("198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	if banner(extra) {
		t.Fatal("third connection from one source was served")
	}
	other, err := sl.Dial("203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if !banner(other) {
		t.Fatal("second source was not served while the first held its share")
	}
	if !strings.Contains(reg.WritePrometheus(), `aegismesh_sensor_conn_rejected_total{label="tcp.per_source"} 1`) {
		t.Fatalf("per-source rejection not counted:\n%s", reg.WritePrometheus())
	}
}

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

func TestTCPAcceptLoopSurvivesEMFILE(t *testing.T) {
	s, reg := startTCPWithListen(t, tcpCfg(), func(network, addr string) (net.Listener, error) {
		ln, err := net.Listen(network, addr)
		if err != nil {
			return nil, err
		}
		fl := &flakyListener{Listener: ln}
		fl.failures.Store(3)
		return fl, nil
	})
	c, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !banner(c) {
		t.Fatal("not served after transient accept errors")
	}
	select {
	case err := <-s.Done():
		t.Fatalf("sensor reported terminal failure: %v", err)
	default:
	}
	if !strings.Contains(reg.WritePrometheus(), `aegismesh_sensor_accept_errors_total{label="tcp"} 3`) {
		t.Fatalf("accept retries not counted:\n%s", reg.WritePrometheus())
	}
}
