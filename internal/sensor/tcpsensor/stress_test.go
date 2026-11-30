//go:build stress

package tcpsensor

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/policy"
	"github.com/metaforismo/aegismesh/internal/sensor"
	"github.com/metaforismo/aegismesh/internal/testutil/stresskit"
)

// S2 (TCP): one source opens far more idle sessions than the global cap; a
// second source must still receive the banner promptly.
func TestStressS2TCPSlowloris(t *testing.T) {
	cfg := tcpCfg()
	cfg.Session.IdleTimeoutSeconds = 20
	enf := policy.NewEnforcer(config.Detection{}, observe.NewRegistry())
	gate, err := policy.NewTCPGate(cfg, enf)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, gate)
	if err != nil {
		t.Fatal(err)
	}
	var sl *stresskit.SourceListener
	s.listen = stresskit.Listen(&sl)
	reg := observe.NewRegistry()
	bus := event.NewBus(4096, newCollectingSink(), quietLogger())
	defer bus.Close()
	deps := sensor.Deps{Config: cfg, Bus: bus, Meter: reg, Log: quietLogger(), Seq: &event.Sequencer{}, Instance: "stress"}
	if err := s.Start(context.Background(), deps); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = s.Close(ctx)
		cancel()
	}()
	var held []net.Conn
	for i := 0; i < 400; i++ {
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
	ok := 0
	for i := 0; i < 5; i++ {
		start := time.Now()
		c, err := sl.Dial("203.0.113.9")
		if err != nil {
			continue
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if line, err := bufio.NewReader(c).ReadString('\n'); err == nil && line != "" {
			ok++
			lat.Add(time.Since(start))
		}
		_ = c.Close()
	}
	stresskit.Record(t, "S2-tcp-slowloris-one-source", map[string]any{
		"attacker_conns": len(held), "legit_banners_ok": ok, "legit_attempts": 5,
		"legit_latency": lat.Summary(), "during": during, "metrics": stresskit.MetricLines(reg.WritePrometheus(), "sensor_"),
	})
}
