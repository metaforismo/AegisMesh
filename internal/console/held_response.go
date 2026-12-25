package console

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

// A request slot stands for work: reading evidence and computing an answer. It
// is not held while a client sends its body or reads the answer, both of which
// take as long as the client likes. So the body is read before the slot is
// taken, and the answer is written after it is given back.
//
// What a request holds from before its body until its answer is sent is a place
// among the open requests. There are many of those, and they cost only the
// memory of one body or one answer. Every tenant has its own, and so have
// requests without a sign-in: with a common number, two tenants could again use
// up what the others need.
const (
	openTenant    = 64
	openPrincipal = 32
	openPublic    = 32
	// answerBytesTenant bounds the finished answers of one tenant that wait
	// for their readers.
	answerBytesTenant = 8 << 20
	// maxBody bounds the JSON body of a request.
	maxBody = 64 << 10
	// answerTime is how long a client may take to read an answer.
	answerTime = 15 * time.Second
)

func newOpenRequests(tenants []string) *shares {
	many := max(1, len(tenants))
	out := newShares("requests", openTenant*many+openPublic, openTenant, openPrincipal, 1)
	out.public = openPublic
	out.tenantBytes, out.bytes = answerBytesTenant, answerBytesTenant*int64(many)
	return out
}

// heldResponse collects an answer. Headers go to the real response at once and
// are sent with the first byte.
type heldResponse struct {
	w      http.ResponseWriter
	status int
	body   bytes.Buffer
	direct bool
}

func (h *heldResponse) Header() http.Header { return h.w.Header() }

func (h *heldResponse) WriteHeader(status int) {
	if h.status == 0 {
		h.status = status
	}
}

func (h *heldResponse) Write(b []byte) (int, error) {
	h.WriteHeader(200)
	return h.body.Write(b)
}

// straight returns the real response for an answer that paces itself, has
// places of its own and has already given its request slot back.
func straight(w http.ResponseWriter) http.ResponseWriter {
	if h, ok := w.(*heldResponse); ok {
		h.direct = true
		return h.w
	}
	return w
}

// flush sends the answer. A read is refused when the answers its tenant has
// waiting are too large. The answer to a change never is: the change has been
// made, and the answer can hold a key that is shown once.
func (h *heldResponse) flush(r *http.Request, open *place) {
	if h.direct {
		return
	}
	if h.status == 0 {
		h.status = 200
	}
	if r.Method == "GET" && open.tenant != "" {
		if refused := open.keep(int64(h.body.Len())); refused != nil {
			h.w.Header().Del("ETag")
			refused.send(h.w)
			return
		}
	}
	if h.body.Len() > 0 {
		h.w.Header().Set("Content-Length", strconv.Itoa(h.body.Len()))
	}
	// The server counts from the arrival of the request. An answer that took
	// long to compute would be lost, however fast its client reads.
	_ = http.NewResponseController(h.w).SetWriteDeadline(time.Now().Add(answerTime))
	h.w.WriteHeader(h.status)
	_, _ = h.w.Write(h.body.Bytes())
}

// receiveBody reads the body before a slot is taken. What went wrong, a body
// over the limit included, is reported where the body is used.
func receiveBody(r *http.Request) {
	var body bytes.Buffer
	_, err := io.Copy(&body, io.LimitReader(r.Body, maxBody+1))
	rest := io.Reader(&body)
	if err != nil {
		rest = io.MultiReader(&body, failedReader{errors.Join(errors.New("console: request body"), err)})
	}
	r.Body = io.NopCloser(rest)
}

type failedReader struct{ err error }

func (f failedReader) Read([]byte) (int, error) { return 0, f.err }
