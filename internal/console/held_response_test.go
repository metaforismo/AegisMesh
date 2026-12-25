package console

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// stuckClient is a client that has not read a byte until it is let go.
type stuckClient struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	once    sync.Once
	letGo   chan struct{}
}

func (c *stuckClient) Write(b []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	<-c.letGo
	return c.ResponseRecorder.Write(b)
}

func requestAs(s *Server, token, method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, "http://"+s.Addr()+path, body)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

// TestSlowReadersHoldNoRequestSlot: two tenants whose clients did not read their
// answers could hold all eight request slots, for as long as they came back.
func TestSlowReadersHoldNoRequestSlot(t *testing.T) {
	s := severalTenants(t, "alpha", "bravo", "charlie")
	letGo := make(chan struct{})
	done := sync.WaitGroup{}
	const path = "/api/v1/sessions?window=7d&limit=100"
	answer := bearer(s, "synthetic-charlie-viewer", "GET", path, "").Body.String()
	sent, refused := 0, 0
	for _, tenant := range []string{"alpha", "bravo"} {
		for i := range 40 {
			client := &stuckClient{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}), letGo: letGo}
			done.Add(1)
			go func() {
				defer done.Done()
				s.ServeHTTP(client, requestAs(s, "synthetic-"+tenant+"-"+[]string{"viewer", "analyst"}[i%2], "GET", path, nil))
			}()
			<-client.writing
			if client.ResponseRecorder.Code == 200 {
				sent++
			} else {
				refused++
			}
		}
	}
	if !s.slots.empty() {
		t.Errorf("requests waiting for their readers hold slots: %+v", s.slots.byTenant)
	}
	if w := bearer(s, "synthetic-charlie-viewer", "GET", path, ""); w.Code != 200 || len(w.Body.String()) < len(answer)/2 {
		t.Errorf("a third tenant: %d %.200s", w.Code, w.Body)
	}
	s.open.mu.Lock()
	for tenant, kept := range s.open.tenantKeeps {
		if kept > answerBytesTenant {
			t.Errorf("%s keeps %d bytes", tenant, kept)
		}
	}
	s.open.mu.Unlock()
	t.Logf("answers of %d KiB: %d waiting, %d refused", len(answer)>>10, sent, refused)
	if refused == 0 {
		t.Error("nothing bounds the answers a tenant leaves unread")
	}
	close(letGo)
	done.Wait()
	settled(t, s)
}

type slowBody struct {
	reading chan struct{}
	letGo   chan struct{}
	once    sync.Once
}

func (b *slowBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.reading) })
	<-b.letGo
	return 0, errors.New("gone")
}

// TestSlowBodiesHoldNoRequestSlot: the same for clients that send slowly, which
// needed no sign-in at all.
func TestSlowBodiesHoldNoRequestSlot(t *testing.T) {
	s := largeServer(t)
	letGo := make(chan struct{})
	done := sync.WaitGroup{}
	for i := range 20 {
		body := &slowBody{reading: make(chan struct{}), letGo: letGo}
		path, token := "/api/v1/session", ""
		if i%2 == 0 {
			path, token = "/api/v1/investigations", "synthetic-analyst"
		}
		r := requestAs(s, token, "POST", path, body)
		if token == "" {
			r.Header.Del("Authorization")
		}
		r.Header.Set("Content-Type", "application/json")
		done.Add(1)
		go func() {
			defer done.Done()
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 400 && w.Code != 503 { // twenty at once find only eight slots
				t.Errorf("%s with a broken body: %d %s", path, w.Code, w.Body)
			}
		}()
		<-body.reading
	}
	call(t, s, "viewer", "GET", "/api/v1/overview", "", 200)
	if !s.slots.empty() {
		t.Error("a body on its way holds a slot")
	}
	close(letGo)
	done.Wait()
	settled(t, s)
	if w := bearer(s, "synthetic-analyst", "POST", "/api/v1/investigations", `{"title":"`+strings.Repeat("x", maxBody)+`"}`); w.Code != 400 || !strings.Contains(w.Body.String(), "64 KiB") {
		t.Errorf("an oversized body: %d %s", w.Code, w.Body)
	}
}

// TestAnswersToChangesAreNeverDropped: a new key is shown once, so its answer
// is sent however large the answers are that the tenant has waiting.
func TestAnswersToChangesAreNeverDropped(t *testing.T) {
	s := largeServer(t)
	account, _ := keyFor(t, s, "viewer", 30)
	seat, refused := s.open.take("default", "somebody")
	if refused != nil || seat.keep(answerBytesTenant) != nil {
		t.Fatal(refused)
	}
	if w := call(t, s, "viewer", "GET", "/api/v1/overview", "", 429); w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), "this tenant") {
		t.Errorf("%v %s", w.Header(), w.Body)
	}
	if w := call(t, s, "admin", "POST", "/api/v1/admin/accounts/"+account+"/keys", `{"label":"shown once"}`, 201); !strings.Contains(w.Body.String(), `"token":"amk_`) {
		t.Error("the answer with the key was lost")
	}
	seat.leave()
	call(t, s, "viewer", "GET", "/api/v1/overview", "", 200)
}

// TestOpenRequestsAreBounded: bodies and answers that wait for a client hold no
// slot, so something else has to bound how many there are.
func TestOpenRequestsAreBounded(t *testing.T) {
	s := severalTenants(t, "alpha", "bravo")
	letGo := make(chan struct{})
	done := sync.WaitGroup{}
	hold := func(path, token string, n int) {
		for range n {
			body := &slowBody{reading: make(chan struct{}), letGo: letGo}
			r := requestAs(s, token, "POST", path, body)
			if token == "" {
				r.Header.Del("Authorization")
			}
			r.Header.Set("Content-Type", "application/json")
			done.Add(1)
			go func() {
				defer done.Done()
				s.ServeHTTP(httptest.NewRecorder(), r)
			}()
			<-body.reading
		}
	}
	hold("/api/v1/session", "", openPublic)
	hold("/api/v1/investigations", "synthetic-alpha-analyst", openPrincipal)
	w := httptest.NewRecorder()
	anonymous := requestAs(s, "", "GET", "/api/v1/meta", nil)
	anonymous.Header.Del("Authorization")
	s.ServeHTTP(w, anonymous)
	if w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Errorf("one more without a sign-in: %d %s", w.Code, w.Body)
	}
	if w := bearer(s, "synthetic-alpha-analyst", "GET", "/api/v1/overview", ""); w.Code != 429 || !strings.Contains(w.Body.String(), "you already have") {
		t.Errorf("one more of the same person: %d %s", w.Code, w.Body)
	}
	for _, other := range []string{"synthetic-alpha-viewer", "synthetic-bravo-viewer"} {
		if w := bearer(s, other, "GET", "/api/v1/overview", ""); w.Code != 200 {
			t.Errorf("%s: %d %s", other, w.Code, w.Body)
		}
	}
	close(letGo)
	done.Wait()
	settled(t, s)
}

type timedRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (r *timedRecorder) SetWriteDeadline(at time.Time) error { r.deadline = at; return nil }

// TestAnswersHaveTheirOwnTime: the time to read an answer begins when it is
// written, not when the request came.
func TestAnswersHaveTheirOwnTime(t *testing.T) {
	s := largeServer(t)
	w := &timedRecorder{ResponseRecorder: httptest.NewRecorder()}
	place, _ := s.open.take("default", "p")
	defer place.leave()
	computed := time.Now()
	held := &heldResponse{w: w}
	send(held, 200, "x")
	held.flush(requestAs(s, "", "GET", "/", nil), place)
	if w.deadline.Before(computed.Add(answerTime)) || w.Code != 200 {
		t.Errorf("%v, %v left", w.Code, w.deadline.Sub(computed))
	}
}
