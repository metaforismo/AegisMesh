package stresskit

import (
	"net"
	"sync"
	"time"
)

// SourceListener wraps a loopback listener so tests can attribute accepted
// connections to synthetic documentation-range sources (RFC 5737) without
// binding anything but 127.0.0.1. Dial with Dial(src); the wrapper maps the
// client's ephemeral port back to src when the server accepts.
type SourceListener struct {
	net.Listener
	mu    sync.Mutex
	ports map[int]string
}

// Listen returns a function shaped like net.Listen that installs a
// SourceListener into *dst. Sensors with a listen seam accept it directly.
func Listen(dst **SourceListener) func(network, address string) (net.Listener, error) {
	return func(network, address string) (net.Listener, error) {
		ln, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		sl := &SourceListener{Listener: ln, ports: map[int]string{}}
		*dst = sl
		return sl, nil
	}
}

// Dial connects to the wrapped listener as synthetic source ip.
func (l *SourceListener) Dial(ip string) (net.Conn, error) {
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		return nil, err
	}
	port := c.LocalAddr().(*net.TCPAddr).Port
	l.mu.Lock()
	l.ports[port] = ip
	l.mu.Unlock()
	return c, nil
}

// Accept rewrites RemoteAddr for registered client ports.
func (l *SourceListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	port := c.RemoteAddr().(*net.TCPAddr).Port
	for i := 0; i < 50; i++ { // Dial registers just after connect returns
		l.mu.Lock()
		ip, ok := l.ports[port]
		l.mu.Unlock()
		if ok {
			return &sourceConn{Conn: c, remote: &net.TCPAddr{IP: net.ParseIP(ip), Port: port}}, nil
		}
		time.Sleep(time.Millisecond)
	}
	return c, nil
}

type sourceConn struct {
	net.Conn
	remote net.Addr
}

func (c *sourceConn) RemoteAddr() net.Addr { return c.remote }
