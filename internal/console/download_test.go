package console

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/observe"
)

// severalTenants serves the large history to each tenant over real connections.
func twoTenants(t *testing.T) *Server { return severalTenants(t, "alpha", "bravo") }

func severalTenants(t *testing.T, tenants ...string) *Server {
	t.Helper()
	index, err := largeIndex()
	if err != nil {
		t.Fatal(err)
	}
	operators := []config.Operator{}
	for _, tenant := range tenants {
		for _, role := range []string{"viewer", "analyst", "admin"} {
			name := tenant + "-" + role
			operators = append(operators, config.Operator{Name: name, Role: role, TokenSHA256: auth.Digest("synthetic-" + name), Tenants: []string{tenant}})
		}
	}
	indexes := map[string]*evidenceindex.Index{}
	for _, tenant := range tenants[1:] {
		indexes[tenant] = index
	}
	s, err := New(Options{
		Config:   config.Console{Enabled: true, Listen: "127.0.0.1:0", SessionTTLSeconds: 3600, IndexMaxEvents: 50000, Operators: operators, Tenants: tenants, LocalTenant: tenants[0]},
		StateDir: filepath.Join(t.TempDir(), "console"), Index: index, TenantIndexes: indexes, Runtime: absentRuntime{}, Meter: observe.NewRegistry(), Now: largeAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	s.Start()
	return s
}

// patient lets clients that read nothing stay for as long as a test needs them.
// With the real limits the first of them left before the last had come wherever
// files are made slowly, as under the race detector.
func patient(s *Server) {
	for _, view := range s.views {
		view.pace = pace{grace: time.Hour, stall: time.Hour, rate: 1 << 10}
	}
}

// bigFile is 14 MB, far more than any socket takes in when nobody reads.
const bigFile = "/api/v1/export/events?window=24h&format=ecs"

// slowly asks for a path and reads the headers and nothing else.
func slowly(t *testing.T, s *Server, token, path string) (net.Conn, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.(*net.TCPConn).SetReadBuffer(4096)
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", path, s.Addr(), token); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReaderSize(conn, 4096), nil)
	if err != nil {
		t.Fatal(err)
	}
	return conn, response
}

func get(t *testing.T, s *Server, token, path string) (*http.Response, []byte) {
	t.Helper()
	r, _ := http.NewRequest("GET", "http://"+s.Addr()+path, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response, body
}

// eventually waits until left returns nothing. It has no limit of its own: how
// long things take is not what is tested, and only the time of the whole test
// run ends a wait for something that never happens.
func eventually(t *testing.T, left func() string) {
	t.Helper()
	end, limited := t.Deadline()
	for ; ; time.Sleep(5 * time.Millisecond) {
		what := left()
		if what == "" {
			return
		}
		if limited && time.Until(end) < 10*time.Second {
			t.Fatal("left behind: " + what)
		}
	}
}

// settled waits until nothing of any request is left in the server.
func settled(t *testing.T, s *Server) {
	t.Helper()
	eventually(t, func() string {
		idle := s.downloads.empty() && s.slots.empty() && s.open.empty()
		for _, w := range []*workshop{s.making, s.planning} {
			idle = idle && w.queue.empty() && len(w.room) == 0
			w.mu.Lock()
			for _, bench := range w.benches {
				idle = idle && len(bench) == 0
			}
			w.mu.Unlock()
		}
		if idle {
			return ""
		}
		return fmt.Sprintf("downloads %v, requests %v, open %v, making %d", !s.downloads.empty(), !s.slots.empty(), !s.open.empty(), len(s.making.room))
	})
}

// TestSlowReadersKeepNobodyWaiting: clients of one tenant that read nothing used
// to hold every place for minutes. They now hold their own seats only: the
// other tenant exports, plans and browses, and so does their own.
func TestSlowReadersKeepNobodyWaiting(t *testing.T) {
	s := twoTenants(t)
	patient(s)
	waiting := []net.Conn{}
	for range downloadsPrincipal {
		for _, role := range []string{"analyst", "admin"} {
			conn, response := slowly(t, s, "synthetic-alpha-"+role, bigFile)
			if response.StatusCode != 200 {
				t.Fatal(response.StatusCode)
			}
			waiting = append(waiting, conn)
		}
	}
	if !s.slots.empty() || len(s.making.room) != 0 {
		t.Fatal("a file being sent holds a request slot or a workshop place")
	}
	for _, path := range []string{"/api/v1/export/plan?window=24h", "/api/v1/overview"} {
		if response, body := get(t, s, "synthetic-alpha-analyst", path); response.StatusCode != 200 {
			t.Errorf("the same person, %s: %d %.200s", path, response.StatusCode, body)
		}
	}
	// Their own limits, in words about themselves.
	for token, want := range map[string]string{"synthetic-alpha-analyst": "you already have 3 downloads", "synthetic-alpha-admin": "you already have 3 downloads"} {
		response, body := get(t, s, token, bigFile)
		if response.StatusCode != 429 || response.Header.Get("Retry-After") == "" || !strings.Contains(string(body), want) {
			t.Errorf("%s: %d %s", token, response.StatusCode, body)
		}
	}
	start := time.Now()
	for _, path := range []string{bigFile, "/api/v1/export/indicators?window=24h&format=stix", "/api/v1/export/plan?window=1h", "/api/v1/overview"} {
		response, body := get(t, s, "synthetic-bravo-analyst", path)
		if response.StatusCode != 200 || len(body) == 0 || response.ContentLength >= 0 && response.ContentLength != int64(len(body)) {
			t.Errorf("the other tenant, %s: %d, %d bytes of %d", path, response.StatusCode, len(body), response.ContentLength)
		}
	}
	t.Logf("%d stalled downloads keep %d KiB; the other tenant took %v", len(waiting), keptBytes(s.downloads)>>10, time.Since(start))
	for _, conn := range waiting {
		_ = conn.Close() // a client that goes away midway
	}
	settled(t, s)
}

// keptBytes reads under the lock: a handler gives its seat back after its client
// has read the last byte.
func keptBytes(s *shares) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.usedBytes
}

// TestSeatsAreShared: how seats divide between principals and tenants, and what
// each refusal says.
func TestSeatsAreShared(t *testing.T) {
	d := newDownloads()
	taken := []*place{}
	take := func(tenant, principal string) *refusal {
		p, refused := d.take(tenant, principal)
		if refused == nil {
			taken = append(taken, p)
		}
		return refused
	}
	for i := range downloadsTenant {
		if refused := take("alpha", "p"+strconv.Itoa(i/downloadsPrincipal)); refused != nil {
			t.Fatal(i, refused)
		}
	}
	if r := take("bravo", "p0"); r == nil || r.status != 429 || !strings.Contains(r.message, "you already have") {
		t.Errorf("a principal in another tenant: %+v", r)
	}
	if r := take("alpha", "new"); r == nil || r.status != 429 || !strings.Contains(r.message, "this tenant already has 6") {
		t.Errorf("%+v", r)
	}
	for i := len(taken); i < downloadsTotal; i++ {
		if r := take("t"+strconv.Itoa(i), "q"+strconv.Itoa(i)); r != nil {
			t.Fatal(i, r)
		}
	}
	// The whole console is full: nothing about whose doing it is.
	if r := take("last", "last"); r == nil || r.status != 503 || strings.Contains(r.message, "tenant") || strings.ContainsAny(r.message, "0123456789") || r.retry == 0 {
		t.Errorf("%+v", r)
	}
	if r := taken[0].keep(downloadBytesTenant); r != nil {
		t.Error(r)
	}
	if r := taken[1].keep(1); r == nil || r.status != 429 || !strings.Contains(r.message, "for this tenant") {
		t.Errorf("%+v", r)
	}
	if r := taken[len(taken)-1].keep(downloadBytesTenant); r != nil {
		t.Error(r)
	}
	if r := taken[len(taken)-2].keep(1); r == nil || r.status != 503 {
		t.Errorf("%+v", r)
	}
	for _, p := range taken {
		p.leave()
		p.leave()
	}
	if !d.empty() {
		t.Errorf("%+v", d)
	}
}

// TestOnePrincipalWithSeveralKeys: keys and sessions are not more people.
func TestOnePrincipalWithSeveralKeys(t *testing.T) {
	s := largeServer(t)
	patient(s)
	s.Start()
	account, first := keyFor(t, s, "analyst", 30)
	tokens := []string{first}
	for range downloadsPrincipal {
		var made struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(call(t, s, "admin", "POST", "/api/v1/admin/accounts/"+account+"/keys", `{"label":"another","expires_in_days":1}`, 201).Body.Bytes(), &made); err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, made.Token)
	}
	for i, token := range tokens {
		want := 200
		if i >= downloadsPrincipal {
			want = 429
		}
		if _, response := slowly(t, s, token, bigFile); response.StatusCode != want {
			t.Errorf("key %d: %d, want %d", i, response.StatusCode, want)
		}
	}
}

// TestSlowDownloadEnds: either limit ends a download whose client reads nothing,
// and leaves nothing. The other limit is out of reach each time.
func TestSlowDownloadEnds(t *testing.T) {
	for name, p := range map[string]pace{
		"stall": {grace: time.Hour, stall: 100 * time.Millisecond, rate: 1 << 10},
		"total": {grace: 100 * time.Millisecond, stall: time.Hour, rate: 1 << 40},
	} {
		s := largeServer(t)
		s.views["default"].pace = p
		answered := make(chan struct{})
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(answered)
			s.ServeHTTP(w, r)
		}))
		conn, err := net.Dial("tcp", front.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.(*net.TCPConn).SetReadBuffer(4096)
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer synthetic-analyst\r\n\r\n", bigFile, s.Addr()); err != nil {
			t.Fatal(err)
		}
		<-answered // without a limit it never would be
		if !s.downloads.empty() || !s.slots.empty() || !s.open.empty() {
			t.Errorf("%s: something is left", name)
		}
		// It was cut short, and the client can tell.
		if response, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
			if n, err := io.Copy(io.Discard, response.Body); err == nil || n >= response.ContentLength {
				t.Errorf("%s: %d of %d bytes, %v", name, n, response.ContentLength, err)
			}
		}
		_ = conn.Close()
		front.Close()
	}

	// A steady trickle passes every stall limit; the size still ends it.
	start := time.Now()
	p := &pacedWriter{w: io.Discard, control: http.NewResponseController(&deadlines{}), start: start, pace: pace{grace: time.Second, stall: time.Hour, rate: 1000}}
	if _, err := p.Write(make([]byte, 500)); err != nil {
		t.Fatal(err)
	}
	if limit := lastDeadline.Sub(start); limit != 1500*time.Millisecond {
		t.Errorf("500 bytes at 1000 a second may take %v", limit)
	}
	p.start = start.Add(time.Hour) // nothing but a stall can end it now
	p.pace.stall = time.Minute
	before := time.Now()
	if _, err := p.Write(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if lastDeadline.Before(before.Add(time.Minute)) || lastDeadline.After(time.Now().Add(time.Minute)) {
		t.Errorf("a stall may take %v", lastDeadline.Sub(before))
	}
}

var lastDeadline time.Time

type deadlines struct{ http.ResponseWriter }

func (*deadlines) SetWriteDeadline(at time.Time) error { lastDeadline = at; return nil }

// TestShutdownDuringADownload: closing the console ends a download that waits
// for its client at once, and leaves nothing.
func TestShutdownDuringADownload(t *testing.T) {
	s := largeServer(t)
	patient(s) // nothing but the shutdown ends it
	s.Start()
	before := runtime.NumGoroutine()
	conn, response := slowly(t, s, "synthetic-analyst", bigFile)
	if response.StatusCode != 200 {
		t.Fatal(response.StatusCode)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	settled(t, s)
	_ = conn.Close()
	eventually(t, func() string {
		if n := runtime.NumGoroutine(); n > before {
			return fmt.Sprintf("%d goroutines, %d before", n, before)
		}
		return ""
	})
}

// TestDownloadLeavesOnAPanic: every place is given back when making a file or
// anything after it panics.
func TestDownloadLeavesOnAPanic(t *testing.T) {
	s := largeServer(t)
	for _, where := range []string{"before", "making", "after"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			d, ok := s.views["default"].startDownload(nil, (&http.Request{}).WithContext(context.Background()), caller{session: auth.Session{Principal: auth.Principal{ID: "p"}}})
			if !ok {
				t.Fatal("no place")
			}
			defer d.close()
			if where == "before" {
				panic(where)
			}
			_ = d.make(func(w io.Writer) (int64, error) {
				if where == "making" {
					panic(where)
				}
				n, err := w.Write([]byte("x"))
				return int64(n), err
			})
			panic(where)
		}()
		settled(t, s)
	}
}

// TestPlansDoNotCompete: plans have their own workshop, and one that was just
// computed is not computed again.
func TestPlansDoNotCompete(t *testing.T) {
	s := largeServer(t)
	view := s.views["default"]
	for range plansMaking {
		view.planning.room <- struct{}{}
	}
	usual := view.planning.wait
	view.planning.wait = time.Millisecond // the room stays full: it has to give up
	if w := call(t, s, "analyst", "GET", "/api/v1/export/plan?window=1h", "", 503); w.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	call(t, s, "analyst", "GET", "/api/v1/export/events?window=1h&format=cef", "", 200)
	for range plansMaking {
		<-view.planning.room
	}
	view.planning.wait = usual
	at := time.Now()
	view.plans.now = func() time.Time { return at }
	first := call(t, s, "analyst", "GET", "/api/v1/export/plan?window=1h", "", 200).Body.String()
	view.planning.room <- struct{}{}
	view.planning.room <- struct{}{}
	if again := call(t, s, "analyst", "GET", "/api/v1/export/plan?window=1h", "", 200).Body.String(); again != first {
		t.Error("the plan was computed again")
	}
	view.planning.wait = time.Millisecond
	at = at.Add(planAge + 1)
	call(t, s, "analyst", "GET", "/api/v1/export/plan?window=1h", "", 503) // too old, and no room for a new one
	<-view.planning.room
	<-view.planning.room
	settled(t, s)
}

// TestStreamsAreShared: live streams last for hours, so one principal, or one
// tenant among several, must not have them all.
func TestStreamsAreShared(t *testing.T) {
	s := twoTenants(t)
	for _, path := range []string{"/api/v1/events/stream", "/api/v1/notifications/stream"} {
		refused := 0
		for _, role := range []string{"viewer", "analyst", "admin"} {
			for range 8 {
				if _, response := slowly(t, s, "synthetic-alpha-"+role, path); response.StatusCode == 429 {
					refused++
				}
			}
		}
		if refused != 12 {
			t.Errorf("%s: %d of 24 refused", path, refused)
		}
		if _, response := slowly(t, s, "synthetic-bravo-viewer", path); response.StatusCode != 200 {
			t.Errorf("%s: the other tenant got %d", path, response.StatusCode)
		}
	}
}

func TestSpoolKeepsEveryByte(t *testing.T) {
	want := bytes.Buffer{}
	file, err := newSpool(func(w io.Writer) (int64, error) {
		for i := range 60000 {
			part := fmt.Appendf(nil, "%0*d", i%40+1, i*7919)
			want.Write(part)
			if _, err := w.Write(part); err != nil {
				return 0, err
			}
		}
		return 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(file.reader())
	if err != nil || !bytes.Equal(got, want.Bytes()) || file.size != int64(want.Len()) || file.kept < int64(want.Len())/20 || len(file.parts) < 2 {
		t.Fatal(err, len(got), want.Len(), file.size, file.kept)
	}
	if slices.ContainsFunc(file.parts, func(p []byte) bool { return len(p) == 0 }) {
		t.Error("an empty part")
	}
}
