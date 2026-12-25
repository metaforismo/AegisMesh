package event

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/observe"
)

type gateSink struct {
	release chan struct{}
	mu      sync.Mutex
	got     []Envelope
}

func (s *gateSink) Append(_ context.Context, e Envelope) error {
	<-s.release
	s.mu.Lock()
	s.got = append(s.got, e)
	s.mu.Unlock()
	return nil
}

func mk(t *testing.T, class string, obs string) Envelope {
	t.Helper()
	e, err := New(&Sequencer{}, "test", SensorRef{ID: "s", Kind: "http", Listen: "127.0.0.1:0"}, class, json.RawMessage(obs), nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestHighValueClassification(t *testing.T) {
	attacker, _ := json.Marshal(map[string]string{"path": `x","severity":"high","rule_id":"HT-001`})
	cases := []struct {
		name  string
		class string
		obs   string
		want  bool
	}{
		{"canary", ClassificationCanaryHit, `{}`, true},
		{"honeytoken", ClassificationInteraction, `{"detection":{"findings":[{"rule_id":"HT-001","severity":"medium"}]}}`, true},
		{"high finding", ClassificationInteraction, `{"detection":{"findings":[{"rule_id":"PI-001","severity":"high"}]}}`, true},
		{"low finding", ClassificationInteraction, `{"detection":{"findings":[{"rule_id":"PRB-001","severity":"low"}]}}`, false},
		{"noise", ClassificationInteraction, `{"path":"/wp-login.php"}`, false},
		{"escaped attacker text cannot forge", ClassificationInteraction, string(attacker), false},
	}
	for _, tc := range cases {
		if got := HighValue(mk(t, tc.class, tc.obs)); got != tc.want {
			t.Errorf("%s: HighValue = %v", tc.name, got)
		}
	}
}

// Stress S3b in miniature: with the consumer stalled, ordinary noise fills its
// lane and is dropped (counted as low) while canaries still enter the reserve
// and are written first once the sink resumes.
func TestBusReservesCapacityForHighValue(t *testing.T) {
	sink := &gateSink{release: make(chan struct{})}
	reg := observe.NewRegistry()
	b := NewBusWithOptions(BusOptions{Capacity: 8, PriorityCapacity: 4, Sink: sink,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Meter: reg})
	noise := mk(t, ClassificationInteraction, `{"path":"/scan"}`)
	// The consumer must already hold one noise envelope: if it woke later it
	// would take a canary first and free a reserved slot.
	b.Submit(noise)
	for deadline := time.Now().Add(10 * time.Second); len(b.low) > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("consumer never picked up the first envelope")
		}
	}
	for i := 0; i < 49; i++ {
		b.Submit(noise)
	}
	for i := 0; i < 4; i++ {
		if !b.Submit(mk(t, ClassificationCanaryHit, `{"tool":"canary_tool"}`)) {
			t.Fatalf("canary %d dropped while only noise filled the ordinary lane", i)
		}
	}
	if b.Submit(mk(t, ClassificationCanaryHit, `{}`)) {
		t.Fatal("fifth canary should overflow both full lanes")
	}
	d := b.DroppedByClass()
	if d.HighValue != 1 || d.Low != 41 || b.Dropped() != d.Low+d.HighValue {
		t.Fatalf("drops = %+v total %d", d, b.Dropped())
	}
	if !strings.Contains(reg.WritePrometheus(), `aegismesh_bus_dropped_total{label="high_value"} 1`) {
		t.Fatal(reg.WritePrometheus())
	}
	close(sink.release)
	b.Close()
	canaries := 0
	firstNoiseAfterCanary := false
	for i, e := range sink.got {
		if e.Classification == ClassificationCanaryHit {
			canaries++
			if i > 4 { // only the envelope already held by the consumer may precede
				firstNoiseAfterCanary = true
			}
		}
	}
	if canaries != 4 || firstNoiseAfterCanary {
		t.Fatalf("canaries written %d, drained after noise %v", canaries, firstNoiseAfterCanary)
	}
}

func TestBusShedLowKeepsHighValue(t *testing.T) {
	sink := &gateSink{release: make(chan struct{})}
	close(sink.release)
	b := NewBus(16, sink, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.SetShedLow(true)
	if b.Submit(mk(t, ClassificationInteraction, `{}`)) {
		t.Fatal("ordinary envelope accepted while shedding")
	}
	if !b.Submit(mk(t, ClassificationCanaryHit, `{}`)) {
		t.Fatal("canary refused while shedding")
	}
	b.SetShedLow(false)
	if !b.Submit(mk(t, ClassificationInteraction, `{}`)) {
		t.Fatal("ordinary envelope refused after shedding ended")
	}
	b.Close()
	if d := b.DroppedByClass(); d.Shed != 1 || len(sink.got) != 2 {
		t.Fatalf("drops %+v written %d", d, len(sink.got))
	}
}
