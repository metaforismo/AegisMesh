package sensor

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/metaforismo/aegismesh/internal/observe"
)

// Rejection reasons, rendered as "<kind>.<reason>" metric labels.
const (
	RejectGlobal    = "global"
	RejectPerSource = "per_source"
)

// SourceKey groups a peer for per-source accounting: the IPv4 address, or the
// /64 prefix for IPv6 (one host trivially owns a whole /64). It is a counting
// key only, never an authorization or enforcement input.
func SourceKey(addr net.Addr) string {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || tcp.IP == nil {
		return PeerHost(addrString(addr))
	}
	if v4 := tcp.IP.To4(); v4 != nil {
		return v4.String()
	}
	return tcp.IP.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func addrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

// ConnLimiter bounds concurrent connections globally and per source so one
// peer cannot occupy every slot. The source map holds at most max entries
// (each entry owns at least one live slot).
type ConnLimiter struct {
	kind      string
	max       int
	perSource int
	rejected  observe.LabeledCounter

	mu       sync.Mutex
	total    int
	bySource map[string]int
}

// NewConnLimiter builds a limiter; perSource is clamped to 1..max.
func NewConnLimiter(kind string, max, perSource int, m observe.Meter) *ConnLimiter {
	if max < 1 {
		max = 1
	}
	if perSource < 1 || perSource > max {
		perSource = max
	}
	return &ConnLimiter{
		kind: kind, max: max, perSource: perSource,
		rejected: m.CounterVec("aegismesh_sensor_conn_rejected_total",
			"decoy connections closed at admission (label: kind.global or kind.per_source)", 16),
		bySource: make(map[string]int),
	}
}

// Acquire admits one connection from source, returning a release func that is
// safe to call more than once, or ok=false (counted) when a cap is reached.
func (l *ConnLimiter) Acquire(source string) (release func(), ok bool) {
	l.mu.Lock()
	switch {
	case l.total >= l.max:
		l.mu.Unlock()
		l.rejected.Inc(l.kind + "." + RejectGlobal)
		return nil, false
	case l.bySource[source] >= l.perSource:
		l.mu.Unlock()
		l.rejected.Inc(l.kind + "." + RejectPerSource)
		return nil, false
	}
	l.total++
	l.bySource[source]++
	l.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.total--
			if n := l.bySource[source] - 1; n > 0 {
				l.bySource[source] = n
			} else {
				delete(l.bySource, source)
			}
			l.mu.Unlock()
		})
	}, true
}

// Active reports admitted connections (for tests and status).
func (l *ConnLimiter) Active() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total
}

// LimitListener applies a ConnLimiter at Accept: rejected connections are
// closed before any protocol byte is read or written, and admitted ones
// release their slot on Close. Used by the net/http based sensors.
func LimitListener(ln net.Listener, l *ConnLimiter) net.Listener {
	return &limitListener{Listener: ln, limiter: l}
}

type limitListener struct {
	net.Listener
	limiter *ConnLimiter
}

func (ll *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := ll.Listener.Accept()
		if err != nil {
			return nil, err
		}
		release, ok := ll.limiter.Acquire(SourceKey(c.RemoteAddr()))
		if !ok {
			_ = c.Close()
			continue
		}
		return &limitedConn{Conn: c, release: release}, nil
	}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// AcceptBackoff paces retries after transient Accept errors (EMFILE, ENFILE,
// ECONNABORTED, ...) the way net/http does: 5 ms doubling to 1 s. Only a
// closed listener or a cancelled context ends an accept loop.
type AcceptBackoff struct {
	delay  time.Duration
	errors observe.LabeledCounter
	kind   string
}

// NewAcceptBackoff counts retries in aegismesh_sensor_accept_errors_total.
func NewAcceptBackoff(kind string, m observe.Meter) *AcceptBackoff {
	return &AcceptBackoff{kind: kind, errors: m.CounterVec("aegismesh_sensor_accept_errors_total",
		"transient accept errors retried with backoff (label: sensor kind)", 8)}
}

// Retry reports whether the loop should continue after err, sleeping first.
// It returns false for a closed listener or a done context.
func (b *AcceptBackoff) Retry(ctx context.Context, err error) bool {
	if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
		return false
	}
	b.errors.Inc(b.kind)
	if b.delay == 0 {
		b.delay = 5 * time.Millisecond
	} else if b.delay *= 2; b.delay > time.Second {
		b.delay = time.Second
	}
	t := time.NewTimer(b.delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Reset clears the delay after a successful Accept.
func (b *AcceptBackoff) Reset() { b.delay = 0 }
