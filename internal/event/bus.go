package event

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/metaforismo/aegismesh/internal/observe"
)

// Sink consumes envelopes durably. Implemented by the storage package.
type Sink interface {
	Append(ctx context.Context, e Envelope) error
}

// Drop classes reported by Bus metrics and status (ADR-0028).
const (
	ClassLow       = "low"        // ordinary interactions (scanner noise)
	ClassHighValue = "high_value" // canary calls, planted-token matches, high/critical findings
	ClassShed      = "low_shed"   // low-priority events refused while intake is shed (disk watermark)
)

// BusOptions configures a Bus. Zero values select defaults.
type BusOptions struct {
	// Capacity bounds the ordinary lane.
	Capacity int
	// PriorityCapacity bounds the reserved high-value lane; 0 selects
	// Capacity/4 (at least 1).
	PriorityCapacity int
	Sink             Sink
	Log              *slog.Logger
	Meter            observe.Meter // optional
}

// Bus is a bounded, drop-on-full queue between sensors (hot path) and the
// evidence store (cold path). Sensors never block on storage.
//
// It has two lanes. High-value envelopes (see HighValue) go to a reserved
// lane that ordinary traffic cannot fill, and spill into the ordinary lane
// only when their own lane is full. The single consumer always drains the
// high-value lane first. Consequences: scanner noise cannot evict canary or
// planted-token evidence, and the store's append order can place a
// high-value envelope ahead of ordinary envelopes submitted slightly earlier.
// Within one lane order is FIFO. Readers that need time order sort by the
// envelope timestamp, as the index already does.
type Bus struct {
	high      chan Envelope
	low       chan Envelope
	wg        sync.WaitGroup
	cancel    context.CancelFunc
	closeOnce sync.Once

	droppedLow  atomic.Uint64
	droppedHigh atomic.Uint64
	droppedShed atomic.Uint64
	shedLow     atomic.Bool

	dropC observe.LabeledCounter
	log   *slog.Logger

	lifecycle sync.RWMutex
	closed    bool
}

// NewBus starts a bus with the given ordinary capacity and default reserve.
func NewBus(capacity int, sink Sink, log *slog.Logger) *Bus {
	return NewBusWithOptions(BusOptions{Capacity: capacity, Sink: sink, Log: log})
}

// NewBusWithOptions starts a bus.
func NewBusWithOptions(o BusOptions) *Bus {
	if o.Capacity < 1 {
		o.Capacity = 1
	}
	if o.PriorityCapacity < 1 {
		o.PriorityCapacity = o.Capacity / 4
		if o.PriorityCapacity < 1 {
			o.PriorityCapacity = 1
		}
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	b := &Bus{
		high:   make(chan Envelope, o.PriorityCapacity),
		low:    make(chan Envelope, o.Capacity),
		cancel: cancel,
		log:    o.Log,
	}
	if o.Meter != nil {
		b.dropC = o.Meter.CounterVec("aegismesh_bus_dropped_total",
			"envelopes dropped at the bounded event bus (label: low, high_value, low_shed)", 4)
	}
	b.wg.Add(1)
	go b.consume(ctx, o.Sink)
	return b
}

func (b *Bus) consume(ctx context.Context, sink Sink) {
	defer b.wg.Done()
	write := func(env Envelope) {
		if err := sink.Append(ctx, env); err != nil && ctx.Err() == nil {
			b.log.Error("evidence write failed", "event_id", env.ID, "err", err)
		}
	}
	high, low := b.high, b.low
	for high != nil || low != nil {
		// High-value first, without blocking.
		if high != nil {
			select {
			case env, ok := <-high:
				if !ok {
					high = nil
				} else {
					write(env)
				}
				continue
			default:
			}
		}
		select {
		case env, ok := <-high:
			if !ok {
				high = nil
				continue
			}
			write(env)
		case env, ok := <-low:
			if !ok {
				low = nil
				continue
			}
			write(env)
		}
	}
}

// HighValue reports whether an envelope must survive ordinary overload:
// canary invocations, planted honeytoken / agent-marker matches, synthetic
// secret reads, and any finding at high or critical severity. The check reads
// the sensor-encoded observation; attacker text inside it is JSON-escaped, so
// it cannot forge these unescaped key/value sequences.
func HighValue(e Envelope) bool {
	if e.Classification == ClassificationCanaryHit {
		return true
	}
	obs := e.Observation
	if !bytes.Contains(obs, []byte(`"rule_id"`)) {
		return false
	}
	for _, marker := range highValueMarkers {
		if bytes.Contains(obs, marker) {
			return true
		}
	}
	return false
}

var highValueMarkers = [][]byte{
	[]byte(`"rule_id":"HT-001"`),
	[]byte(`"rule_id":"AGT-001"`),
	[]byte(`"rule_id":"MCP-001"`),
	[]byte(`"severity":"high"`),
	[]byte(`"severity":"critical"`),
}

// SetShedLow makes Submit refuse ordinary envelopes (counted as low_shed)
// while high-value envelopes still enter. Used by the disk watermark.
func (b *Bus) SetShedLow(shed bool) { b.shedLow.Store(shed) }

// Submit enqueues without blocking. It returns false when the envelope was
// dropped (lane full, intake shed, or bus closed).
func (b *Bus) Submit(e Envelope) bool {
	high := HighValue(e)
	b.lifecycle.RLock()
	if b.closed {
		b.lifecycle.RUnlock()
		return false
	}
	if !high && b.shedLow.Load() {
		b.lifecycle.RUnlock()
		b.drop(ClassShed, &b.droppedShed)
		return false
	}
	if high {
		select {
		case b.high <- e:
			b.lifecycle.RUnlock()
			return true
		default:
		}
	}
	select {
	case b.low <- e:
		b.lifecycle.RUnlock()
		return true
	default:
	}
	b.lifecycle.RUnlock()
	if high {
		b.drop(ClassHighValue, &b.droppedHigh)
	} else {
		b.drop(ClassLow, &b.droppedLow)
	}
	return false
}

func (b *Bus) drop(class string, n *atomic.Uint64) {
	total := n.Add(1)
	if b.dropC != nil {
		b.dropC.Inc(class)
	}
	if total == 1 || total%1000 == 0 {
		b.log.Warn("event bus dropping events", "class", class, "dropped_class_total", total)
	}
}

// Dropped reports how many envelopes were dropped since start (all classes).
func (b *Bus) Dropped() uint64 {
	return b.droppedLow.Load() + b.droppedHigh.Load() + b.droppedShed.Load()
}

// DropCounts reports drops by class since start.
type DropCounts struct {
	Low       uint64 `json:"low"`
	HighValue uint64 `json:"high_value"`
	Shed      uint64 `json:"low_shed"`
}

// DroppedByClass reports drops per class.
func (b *Bus) DroppedByClass() DropCounts {
	return DropCounts{Low: b.droppedLow.Load(), HighValue: b.droppedHigh.Load(), Shed: b.droppedShed.Load()}
}

// Close stops intake, lets the worker finish writing everything already
// queued (bounded by lane contents, high-value first), and releases
// resources. Idempotent.
func (b *Bus) Close() {
	b.closeOnce.Do(func() {
		b.lifecycle.Lock()
		b.closed = true
		close(b.high)
		close(b.low)
		b.lifecycle.Unlock()
		b.wg.Wait()
		b.cancel()
	})
}
