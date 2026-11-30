package sensor

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/testutil/stresskit"
)

func TestConnLimiterGlobalAndPerSource(t *testing.T) {
	reg := observe.NewRegistry()
	l := NewConnLimiter("http", 3, 2, reg)
	a1, ok1 := l.Acquire("198.51.100.7")
	_, ok2 := l.Acquire("198.51.100.7")
	_, ok3 := l.Acquire("198.51.100.7")
	b1, ok4 := l.Acquire("203.0.113.9")
	_, ok5 := l.Acquire("203.0.113.10")
	if !ok1 || !ok2 || ok3 || !ok4 || ok5 {
		t.Fatalf("admission = %v %v %v %v %v", ok1, ok2, ok3, ok4, ok5)
	}
	a1()
	a1() // idempotent
	b1()
	if l.Active() != 1 {
		t.Fatalf("active = %d", l.Active())
	}
	out := reg.WritePrometheus()
	for _, want := range []string{`{label="http.per_source"} 1`, `{label="http.global"} 1`} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s in\n%s", want, out)
		}
	}
}

func TestSourceKeyGroupsIPv6Slash64(t *testing.T) {
	a := SourceKey(&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2::1"), Port: 1})
	b := SourceKey(&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2:ffff::9"), Port: 2})
	c := SourceKey(&net.TCPAddr{IP: net.ParseIP("2001:db8:1:3::1"), Port: 3})
	if a != b || a == c || SourceKey(&net.TCPAddr{IP: net.ParseIP("198.51.100.7")}) != "198.51.100.7" {
		t.Fatalf("keys %q %q %q", a, b, c)
	}
}

func TestLimitListenerClosesExcessBeforeAnyByte(t *testing.T) {
	var sl *stresskit.SourceListener
	ln, err := stresskit.Listen(&sl)("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	limited := LimitListener(ln, NewConnLimiter("mcp", 4, 1, observe.NewRegistry()))
	defer limited.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := limited.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	first, _ := sl.Dial("198.51.100.7")
	defer first.Close()
	got := <-accepted
	second, _ := sl.Dial("198.51.100.7")
	defer second.Close()
	_ = second.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("excess connection received data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("excess connection was not closed")
	}
	_ = got.Close() // releases the slot
	third, _ := sl.Dial("198.51.100.7")
	defer third.Close()
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("slot was not released on Close")
	}
}

func TestAcceptBackoff(t *testing.T) {
	b := NewAcceptBackoff("ssh", observe.NewRegistry())
	emfile := &net.OpError{Op: "accept", Err: syscall.EMFILE}
	start := time.Now()
	for i := 0; i < 3; i++ {
		if !b.Retry(context.Background(), emfile) {
			t.Fatal("transient error ended the loop")
		}
	}
	if b.delay != 20*time.Millisecond || time.Since(start) < 35*time.Millisecond {
		t.Fatalf("delay = %v after %v", b.delay, time.Since(start))
	}
	b.Reset()
	if b.delay != 0 || b.Retry(context.Background(), net.ErrClosed) {
		t.Fatal("closed listener must end the loop")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b.Retry(ctx, errors.New("x")) {
		t.Fatal("cancelled context must end the loop")
	}
}
