package console

import (
	"compress/flate"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Downloads are made first, under a workshop place and a request slot, and sent
// afterwards under neither: a client that reads slowly keeps nobody else
// waiting. In between a file is kept in memory, compressed. It is never on disk,
// where evidence encrypted at rest would lie in the clear, and it is gone with
// the request on every way out of it, a panic and a shutdown included.
const (
	// downloadsMaking files are made at once.
	downloadsMaking = 2
	// Files being sent: in all, for one tenant, for one principal.
	downloadsTotal     = 16
	downloadsTenant    = 6
	downloadsPrincipal = 3
	// Kept bytes, as compressed. A tenant can always have one file of the
	// largest size, even of text that does not compress.
	downloadBytes       = 144 << 20
	downloadBytesTenant = 72 << 20
	downloadChunk       = 64 << 10
)

// pace is how slowly a client may read. The whole file has grace plus the time
// it takes at rate, and no part of it may take longer than stall.
type pace struct {
	grace, stall time.Duration
	rate         int64 // bytes per second
}

var downloadPace = pace{grace: 30 * time.Second, stall: 15 * time.Second, rate: 64 << 10}

func newDownloads() *shares {
	out := newShares("downloads", downloadsTotal, downloadsTenant, downloadsPrincipal, 30)
	out.bytes, out.tenantBytes = downloadBytes, downloadBytesTenant
	return out
}

// spool holds a finished file, compressed.
type spool struct {
	parts [][]byte
	kept  int64
	size  int64
}

func (s *spool) Write(b []byte) (int, error) {
	written := len(b)
	for len(b) > 0 {
		if n := len(s.parts); n == 0 || len(s.parts[n-1]) == cap(s.parts[n-1]) {
			s.parts = append(s.parts, make([]byte, 0, downloadChunk))
			s.kept += downloadChunk
		}
		last := &s.parts[len(s.parts)-1]
		n := copy((*last)[len(*last):cap(*last)], b)
		*last, b = (*last)[:len(*last)+n], b[n:]
	}
	return written, nil
}

// newSpool runs write to its end, so that an error is known before the first
// byte is sent.
func newSpool(write func(io.Writer) (int64, error)) (*spool, error) {
	out := &spool{}
	packed, err := flate.NewWriter(out, flate.BestSpeed)
	if err != nil {
		return nil, err
	}
	counted := &countingWriter{w: packed}
	if _, err := write(counted); err != nil {
		return nil, err
	}
	out.size = counted.n
	return out, packed.Close()
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
}

func (s *spool) reader() io.Reader {
	parts := make([]io.Reader, len(s.parts))
	for i, part := range s.parts {
		parts[i] = &partReader{part}
	}
	return flate.NewReader(io.MultiReader(parts...))
}

type partReader struct{ left []byte }

func (p *partReader) Read(b []byte) (int, error) {
	if len(p.left) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.left)
	p.left = p.left[n:]
	return n, nil
}

// download is one file on its way to a client. Its owner defers close.
type download struct {
	s     *Server
	w     http.ResponseWriter
	r     *http.Request
	by    caller
	seat  *place
	leave func() // the workshop
	file  *spool
}

// startDownload takes a seat and a workshop place, or answers why there is none.
func (s *Server) startDownload(w http.ResponseWriter, r *http.Request, credentials caller) (*download, bool) {
	principal := credentials.session.Principal.ID
	seat, refused := s.downloads.take(s.tenantID, principal)
	if refused != nil {
		refused.send(w)
		return nil, false
	}
	leave, refused := s.making.enter(r.Context(), s.tenantID, principal)
	if refused != nil {
		seat.leave()
		refused.send(w)
		return nil, false
	}
	return &download{s: s, w: w, r: r, by: credentials, seat: seat, leave: leave}, true
}

func (d *download) close() {
	d.leave()
	d.seat.leave()
	d.file = nil
}

// make writes the whole file into memory and leaves the workshop. An error means
// that nothing has been sent; it can be a *refusal.
func (d *download) make(write func(io.Writer) (int64, error)) error {
	defer d.leave()
	file, err := newSpool(write)
	if err != nil {
		return err
	}
	if refused := d.seat.keep(file.kept); refused != nil {
		return refused
	}
	d.file = file
	return nil
}

// send writes the file no faster than the client reads and no slower than the
// pace allows, without the request slot. It ends early when the client goes or
// the console stops.
func (d *download) send(contentType, name string) {
	d.w.Header().Set("Content-Type", contentType)
	d.w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	d.w.Header().Set("Content-Length", strconv.FormatInt(d.file.size, 10))
	d.by.release()
	w := straight(d.w)
	out := &pacedWriter{w: w, control: http.NewResponseController(w), start: time.Now(), pace: d.s.pace}
	sent, watched := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-d.s.done:
			out.stop()
		case <-d.r.Context().Done():
			out.stop()
		case <-sent:
		}
	}()
	defer func() {
		close(sent)
		<-watched // it must not touch the connection after this request
	}()
	w.WriteHeader(200)
	_, _ = io.CopyBuffer(struct{ io.Writer }{out}, struct{ io.Reader }{d.file.reader()}, make([]byte, downloadChunk))
}

var errStopped = errors.New("console: download stopped")

type pacedWriter struct {
	w       io.Writer
	control *http.ResponseController
	start   time.Time
	pace    pace
	written int64

	mu      sync.Mutex
	stopped bool
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	now := time.Now()
	latest := p.start.Add(p.pace.grace + time.Duration(float64(p.written+int64(len(b)))/float64(p.pace.rate)*float64(time.Second)))
	if stall := now.Add(p.pace.stall); stall.Before(latest) {
		latest = stall
	}
	if err := p.deadline(latest); err != nil {
		return 0, err
	}
	n, err := p.w.Write(b)
	p.written += int64(n)
	return n, err
}

func (p *pacedWriter) deadline(at time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return errStopped
	}
	// Writers without deadlines, as in tests, have nothing that can stall.
	if err := p.control.SetWriteDeadline(at); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

// stop interrupts a write in progress and refuses the next.
func (p *pacedWriter) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	_ = p.control.SetWriteDeadline(time.Unix(1, 0))
}
