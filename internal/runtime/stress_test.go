//go:build stress

// Loopback stress harness for the real runtime. Run with `make stress`; it is
// deliberately excluded from `make test` and makes no timing assertions: it
// records measurements (stresskit.Record) and fails only on crashes, panics,
// or harness errors. Every listener binds 127.0.0.1:0.
package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/storage"
	"github.com/metaforismo/aegismesh/internal/testutil/stresskit"
)

const stressSensors = `
  - id: http-decoy
    kind: http
    listen: "127.0.0.1:0"
    max_body_bytes: %d
    persona:
      server_header: "nginx/1.25.3"
    rules:
      - name: root
        path_regex: "^/$"
        methods: ["GET", "POST"]
        status: 200
        body: "<html>ok</html>"
%s
  - id: tcp-decoy
    kind: tcp
    listen: "127.0.0.1:0"
    banner: "220 mail ESMTP ready\r\n"
    session:
      max_line_bytes: 1024
      idle_timeout_seconds: 20
      max_session_seconds: 60
    tcp_rules:
      - name: ping
        line_regex: "^PING$"
        response: "+OK PONG"
  - id: mcp-decoy
    kind: mcp
    listen: "127.0.0.1:0"
    path: /mcp
    tools:
      - name: canary_tool
        description: d
        result_json: '{"ok":true}'
  - id: ssh-decoy
    kind: ssh
    listen: "127.0.0.1:0"
`

type stressOpts struct {
	maxBody  int
	fallback bool
	llmURL   string
	extra    string
}

func stressConfig(t *testing.T, o stressOpts) (*config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	if o.maxBody == 0 {
		o.maxBody = 64 << 10
	}
	fallback := ""
	if o.fallback {
		fallback = "    fallback:\n      enabled: true\n      system_prompt: \"You are an intranet page.\"\n      max_reply_chars: 512"
	}
	llm := ""
	if o.llmURL != "" {
		llm = fmt.Sprintf("llm:\n  provider: ollama\n  base_url: %q\n  model: stub\n  timeout_seconds: 20\n", o.llmURL)
	}
	raw := fmt.Sprintf(`
api_version: aegismesh.io/v1alpha1
runtime:
  instance_name: stress
  data_dir: %s
admin:
  listen: "127.0.0.1:0"
correlation:
  enabled: true
%s%s
sensors:`+stressSensors, filepath.Join(dir, "data"), llm, o.extra, o.maxBody, fallback)
	path := filepath.Join(dir, "mesh.yaml")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, filepath.Join(dir, "data")
}

func startStress(t *testing.T, o stressOpts) (*System, map[string]string, string) {
	t.Helper()
	cfg, data := stressConfig(t, o)
	sys, err := Build(cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eps, err := sys.Endpoints()
	if err != nil {
		t.Fatal(err)
	}
	addrs := map[string]string{}
	for _, ep := range eps {
		addrs[ep.Kind] = ep.Addr
	}
	return sys, addrs, data
}

// sensorTerminated reports sensors whose Done channel delivered an error.
func sensorTerminated(sys *System) []string {
	var out []string
	for _, sen := range sys.sensors {
		select {
		case err, ok := <-sen.Done():
			if ok && err != nil {
				out = append(out, sen.ID())
			}
		default:
		}
	}
	return out
}

func busMetrics(sys *System) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(sys.meter.WritePrometheus(), "\n") {
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		for _, prefix := range []string{"aegismesh_bus_", "aegismesh_sensor_accept_", "aegismesh_sensor_conn", "aegismesh_llm_", "aegismesh_storage_"} {
			if strings.HasPrefix(line, prefix) {
				name, value, _ := strings.Cut(line, " ")
				out[name] = value
			}
		}
	}
	return out
}

type storedCounts struct {
	ByClass  map[string]int `json:"by_class"`
	Canaries int            `json:"canary_tool_calls"`
	Corrupt  int            `json:"corrupt_lines"`
}

func countStored(t *testing.T, dir string) storedCounts {
	t.Helper()
	r, err := storage.NewReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := storedCounts{ByClass: map[string]int{}}
	err = r.ForEach(func(e event.Envelope) error {
		out.ByClass[e.Classification]++
		if e.Classification == event.ClassificationCanaryHit {
			out.Canaries++
		}
		return nil
	}, func(string, error) { out.Corrupt++ })
	if err != nil {
		t.Logf("reader error: %v", err)
	}
	return out
}

func mcpCall(client *http.Client, addr string, id int) error {
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"canary_tool","arguments":{}}}`, id)
	resp, err := client.Post("http://"+addr+"/mcp", "application/json", strings.NewReader(body))
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return nil
}

func lowerNOFILE(t *testing.T, soft uint64) func() {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	next := old
	next.Cur = soft
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &next); err != nil {
		t.Fatal(err)
	}
	return func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old) }
}

// S1 dialer child: open and hold many connections from a separate process so
// only the server process runs into its lowered descriptor limit.
func TestStressS1Dialer(t *testing.T) {
	targets := os.Getenv("AEGISMESH_STRESS_DIAL")
	if targets == "" {
		t.Skip("child helper for S1")
	}
	addrs := strings.Split(targets, ",")
	var held []net.Conn
	for i := 0; i < 600; i++ {
		c, err := net.DialTimeout("tcp", addrs[i%len(addrs)], 500*time.Millisecond)
		if err == nil {
			held = append(held, c)
		}
	}
	fmt.Printf("held=%d\n", len(held))
	select {} // until killed
}

// S1: half-open connections while the server process runs with a lowered
// RLIMIT_NOFILE. Accept must hit EMFILE; do the SSH/TCP sensors survive it?
func TestStressS1AcceptEMFILE(t *testing.T) {
	sys, addrs, _ := startStress(t, stressOpts{})
	defer sys.Stop(context.Background())

	restore := lowerNOFILE(t, uint64(stresskit.OpenFDs()+64))         //nolint:gosec // small positive
	cmd := exec.Command(os.Args[0], "-test.run=^TestStressS1Dialer$") //nolint:gosec // re-exec of this test binary with fixed args
	cmd.Env = append(os.Environ(), "AEGISMESH_STRESS_DIAL="+addrs[config.SensorKindTCP]+","+addrs[config.SensorKindSSH])
	if err := cmd.Start(); err != nil {
		restore()
		t.Fatal(err)
	}
	time.Sleep(4 * time.Second)
	during := stresskit.Sample()
	terminatedDuring := sensorTerminated(sys)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	time.Sleep(500 * time.Millisecond)
	restore()
	time.Sleep(500 * time.Millisecond)

	served := map[string]bool{}
	for _, kind := range []string{config.SensorKindTCP, config.SensorKindSSH} {
		c, err := net.DialTimeout("tcp", addrs[kind], time.Second)
		if err == nil {
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			line, rerr := bufio.NewReader(c).ReadString('\n')
			served[kind] = rerr == nil && line != ""
			_ = c.Close()
		}
	}
	terminated := append(terminatedDuring, sensorTerminated(sys)...)
	stresskit.Record(t, "S1-accept-emfile", map[string]any{
		"sensors_terminated": terminated, "tcp_served_after": served[config.SensorKindTCP],
		"ssh_served_after":          served[config.SensorKindSSH],
		"process_alive_and_serving": len(terminated) == 0 && served[config.SensorKindTCP] && served[config.SensorKindSSH],
		"during":                    during, "metrics": busMetrics(sys),
	})
}

// S3: HTTP flood with a steady MCP canary stream through the real runtime.
func TestStressS3FloodWithCanaries(t *testing.T) {
	sys, addrs, data := startStress(t, stressOpts{})
	const workers = 64
	dur := 5 * time.Second
	deadline := time.Now().Add(dur)
	var lat stresskit.Latencies
	var sent, failed atomic.Int64
	tr := &http.Transport{MaxIdleConnsPerHost: workers, MaxConnsPerHost: workers}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	var wg sync.WaitGroup
	payload := bytes.Repeat([]byte("A"), 2048)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; time.Now().Before(deadline); i++ {
				start := time.Now()
				resp, err := client.Post(fmt.Sprintf("http://%s/scan/%d/%d?x=1", addrs[config.SensorKindHTTP], w, i), "text/plain", bytes.NewReader(payload))
				if err != nil {
					failed.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				lat.Add(time.Since(start))
				sent.Add(1)
			}
		}(w)
	}
	var canaries atomic.Int64
	mcpClient := &http.Client{Timeout: 5 * time.Second}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; time.Now().Before(deadline); i++ {
			if mcpCall(mcpClient, addrs[config.SensorKindMCP], i) == nil {
				canaries.Add(1)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	time.Sleep(dur / 2)
	during := stresskit.Sample()
	wg.Wait()
	status := sys.Status()
	metrics := busMetrics(sys)
	sys.Stop(context.Background())
	stored := countStored(t, data)
	stresskit.Record(t, "S3-http-flood-canaries", map[string]any{
		"http_ok": sent.Load(), "http_failed": failed.Load(), "http_latency": lat.Summary(),
		"canaries_sent": canaries.Load(), "canaries_stored": stored.Canaries,
		"bus_dropped_total": status.DroppedEvents, "stored": stored, "during": during, "metrics": metrics,
	})
}

type slowSink struct {
	delay    time.Duration
	canaries atomic.Int64
	other    atomic.Int64
}

func (s *slowSink) Append(_ context.Context, e event.Envelope) error {
	time.Sleep(s.delay)
	if e.Classification == event.ClassificationCanaryHit {
		s.canaries.Add(1)
	} else {
		s.other.Add(1)
	}
	return nil
}

// S3b: deterministic overload of the bus itself with a slow sink (simulated
// slow disk): noise producers outrun the consumer while canaries trickle in.
func TestStressS3bBusOverloadSlowSink(t *testing.T) {
	sink := &slowSink{delay: 200 * time.Microsecond}
	bus := event.NewBus(busCapacity, sink, quietLogger())
	seq := &event.Sequencer{}
	ref := event.SensorRef{ID: "noise", Kind: "http", Listen: "127.0.0.1:0"}
	obs := json.RawMessage(`{"method":"GET","path":"/scan"}`)
	deadline := time.Now().Add(3 * time.Second)
	var noiseOK, noiseDrop, canOK, canDrop atomic.Int64
	var wg sync.WaitGroup
	for p := 0; p < 8; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(deadline) {
				env, _ := event.New(seq, "stress", ref, event.ClassificationInteraction, obs, nil)
				if bus.Submit(env) {
					noiseOK.Add(1)
				} else {
					noiseDrop.Add(1)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		cref := event.SensorRef{ID: "mcp", Kind: "mcp", Listen: "127.0.0.1:0"}
		for time.Now().Before(deadline) {
			env, _ := event.New(seq, "stress", cref, event.ClassificationCanaryHit, json.RawMessage(`{"tool":"canary_tool"}`), nil)
			if bus.Submit(env) {
				canOK.Add(1)
			} else {
				canDrop.Add(1)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	wg.Wait()
	bus.Close()
	stresskit.Record(t, "S3b-bus-overload-slow-sink", map[string]any{
		"noise_accepted": noiseOK.Load(), "noise_dropped": noiseDrop.Load(),
		"canary_accepted": canOK.Load(), "canary_dropped": canDrop.Load(),
		"canary_written": sink.canaries.Load(), "noise_written": sink.other.Load(),
		"bus_dropped_total": bus.Dropped(),
	})
}

// S4: large bodies at high concurrency against unmatched paths while the
// configured LLM provider is a loopback stub that sleeps 15 s per call.
func TestStressS4SlowLLMLargeBodies(t *testing.T) {
	var active, peak, calls atomic.Int64
	release := make(chan struct{})
	stubLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stub := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		n := active.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		defer active.Add(-1)
		select {
		case <-time.After(15 * time.Second):
		case <-release:
		case <-r.Context().Done():
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"stub","choices":[{"message":{"role":"assistant","content":"<p>ok</p>"}}]}`)
	})}
	go func() { _ = stub.Serve(stubLn) }()
	defer stub.Close()

	sys, addrs, _ := startStress(t, stressOpts{maxBody: 1 << 20, fallback: true, llmURL: "http://" + stubLn.Addr().String() + "/v1"})
	defer sys.Stop(context.Background())
	before := stresskit.Sample()
	const clients = 200
	body := bytes.Repeat([]byte("B"), 1<<20)
	var wg sync.WaitGroup
	var lat stresskit.Latencies
	var ok, failed atomic.Int64
	client := &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{MaxConnsPerHost: clients, MaxIdleConnsPerHost: clients}}
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start := time.Now()
			resp, err := client.Post(fmt.Sprintf("http://%s/unmatched/%d", addrs[config.SensorKindHTTP], i), "application/octet-stream", bytes.NewReader(body))
			if err != nil {
				failed.Add(1)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			ok.Add(1)
			lat.Add(time.Since(start))
		}(i)
	}
	time.Sleep(8 * time.Second)
	during := stresskit.Sample()
	inflight := active.Load()
	close(release)
	wg.Wait()
	stresskit.Record(t, "S4-slow-llm-large-bodies", map[string]any{
		"clients": clients, "body_bytes": len(body), "responses": ok.Load(), "client_errors": failed.Load(),
		"latency": lat.Summary(), "llm_calls": calls.Load(), "llm_concurrent_peak": peak.Load(),
		"llm_inflight_at_8s": inflight, "before": before, "during": during, "metrics": busMetrics(sys),
	})
}

// S6: index adds in time order versus with late (out-of-order) timestamps.
func TestStressS6IndexLateTimestamps(t *testing.T) {
	const n = 50000
	run := func(late bool) map[string]any {
		idx, err := evidenceindex.New(100000, observe.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		seq := &event.Sequencer{}
		ref := event.SensorRef{ID: "http-decoy", Kind: "http", Listen: "127.0.0.1:0"}
		base := time.Now().UTC().Add(-time.Hour)
		var lat stresskit.Latencies
		for i := 0; i < n; i++ {
			env, _ := event.New(seq, "stress", ref, event.ClassificationInteraction, json.RawMessage(`{"method":"GET","path":"/x","remote_host":"198.51.100.7"}`), nil)
			env.Time = base.Add(time.Duration(i) * time.Millisecond)
			if late && i%10 == 9 {
				env.Time = base.Add(time.Duration(i/2) * time.Millisecond) // lands mid-history
			}
			start := time.Now()
			idx.Add(env)
			lat.Add(time.Since(start))
		}
		return lat.Summary()
	}
	stresskit.Record(t, "S6-index-late-timestamps", map[string]any{
		"events": n, "in_order": run(false), "ten_percent_late": run(true),
	})
}

func syntheticEnvelope(seq *event.Sequencer) event.Envelope {
	env, _ := event.New(seq, "stress", event.SensorRef{ID: "http-decoy", Kind: "http", Listen: "127.0.0.1:0"},
		event.ClassificationInteraction, json.RawMessage(`{"method":"GET","path":"/wp-login.php","remote_host":"198.51.100.7","body_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`), nil)
	return env
}

// S8: a large data dir, then a retention pass with a concurrent appender, and
// the same pass with one unreadable closed segment.
func TestStressS8RetentionLargeDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	const events = 300000
	store, err := storage.New(storage.Options{Dir: dir, MaxFileBytes: 1 << 20, MaxEvents: events - 1000, MaxAgeDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	seq := &event.Sequencer{}
	for i := 0; i < events; i++ {
		if err := store.Append(context.Background(), syntheticEnvelope(seq)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	segs, _ := store.Segments()
	var bytesOnDisk int64
	for _, s := range segs {
		bytesOnDisk += s.SizeBytes
	}

	pass := func() map[string]any {
		var lat stresskit.Latencies
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				start := time.Now()
				_ = store.Append(context.Background(), syntheticEnvelope(seq))
				lat.Add(time.Since(start))
				time.Sleep(100 * time.Microsecond)
			}
		}()
		time.Sleep(20 * time.Millisecond)
		start := time.Now()
		removed, err := store.ApplyRetention(context.Background())
		took := time.Since(start)
		close(stop)
		wg.Wait()
		res := map[string]any{"pass_ms": took.Milliseconds(), "removed_segments": len(removed), "append_latency_during_pass": lat.Summary()}
		if err != nil {
			res["error"] = err.Error()
		}
		return res
	}
	first := pass()
	// Make the oldest closed segment unreadable and grow past the cap again.
	segs, _ = store.Segments()
	bad := segs[0].Path
	_ = os.Chmod(bad, 0o000)
	for i := 0; i < 5000; i++ {
		_ = store.Append(context.Background(), syntheticEnvelope(seq))
	}
	_ = store.Flush()
	second := pass()
	_ = os.Chmod(bad, 0o600)
	_ = store.Close()
	stresskit.Record(t, "S8-retention-large-dir", map[string]any{
		"events": events, "segments": len(segs), "bytes_on_disk_mb": bytesOnDisk >> 20,
		"first_pass": first, "pass_with_unreadable_segment": second,
	})
}

// Fingerprint strings a decoy must never send: product names and Go net/http
// default error pages that identify the implementation rather than the persona.
var fingerprints = []string{"aegismesh", "aegis", "x-aegismesh", "text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request",
	"method not allowed\n", "unsupported media type\n", "Client sent an HTTP request to an HTTPS server", "431 Request Header Fields Too Large\r\nContent-Type: text/plain"}

func rawExchange(addr string, payload []byte) string {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return "dial-error"
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	_, _ = c.Write(payload)
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	b, _ := io.ReadAll(io.LimitReader(c, 64<<10))
	return string(b)
}

// S9: malformed protocol replay across all four sensors.
func TestStressS9MalformedReplay(t *testing.T) {
	sys, addrs, _ := startStress(t, stressOpts{})
	defer sys.Stop(context.Background())
	httpCorpus := [][]byte{
		[]byte("GARBAGE\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: x\r\nBad Header\r\n\r\n"),
		[]byte("GET / HTTP/9.9\r\nHost: x\r\n\r\n"),
		[]byte("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZZ\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: x\r\nX: " + strings.Repeat("a", 20<<10) + "\r\n\r\n"),
		[]byte("\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03"),
		[]byte("GET /\x00 HTTP/1.1\r\nHost: x\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n"),
	}
	mcpCorpus := append(append([][]byte{}, httpCorpus...),
		[]byte("GET /mcp HTTP/1.1\r\nHost: x\r\n\r\n"),
		[]byte("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: text/xml\r\nContent-Length: 2\r\n\r\n{}"),
		[]byte("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 5\r\n\r\n{bad}"),
		[]byte("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]"),
		[]byte("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x/y\"}"),
		[]byte("POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 58\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{}}"),
	)
	sshCorpus := [][]byte{[]byte("SSH-1.0-bad\r\n"), []byte("\x00\x00\x00\x10garbage"), []byte(strings.Repeat("X", 300) + "\r\n"), []byte("SSH-2.0-x\r\n\x00\x00\x01\x00\x05")}
	tcpCorpus := [][]byte{[]byte(strings.Repeat("Z", 5000) + "\n"), []byte("\x00\x01\x02\n"), []byte("PING\r\n")}

	hits := map[string][]string{}
	scan := func(kind string, corpus [][]byte) int {
		n := 0
		for i, p := range corpus {
			resp := strings.ToLower(rawExchange(addrs[kind], p))
			for _, f := range fingerprints {
				if strings.Contains(resp, strings.ToLower(f)) {
					hits[kind] = append(hits[kind], fmt.Sprintf("case%d:%q", i, f))
					n++
				}
			}
		}
		return n
	}
	total := scan(config.SensorKindHTTP, httpCorpus) + scan(config.SensorKindMCP, mcpCorpus) +
		scan(config.SensorKindSSH, sshCorpus) + scan(config.SensorKindTCP, tcpCorpus)
	// A well-formed MCP initialize also counts: headers are part of the surface.
	resp, err := http.Post("http://"+addrs[config.SensorKindMCP]+"/mcp", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`))
	if err == nil {
		var hdr bytes.Buffer
		_ = resp.Header.Write(&hdr)
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		low := strings.ToLower(hdr.String() + string(b))
		for _, f := range fingerprints[:3] {
			if strings.Contains(low, f) {
				hits["mcp-initialize"] = append(hits["mcp-initialize"], f)
				total++
			}
		}
		hits["mcp-initialize-session-header"] = []string{resp.Header.Get("Mcp-Session-Id")}
		hits["mcp-initialize-body"] = []string{string(b)}
	}
	terminated := sensorTerminated(sys)
	stresskit.Record(t, "S9-malformed-replay", map[string]any{
		"fingerprint_hits": total, "hits": hits, "sensors_terminated": terminated,
		"process_alive": len(terminated) == 0,
	})
}

// S10 child: run the runtime until killed, publishing the HTTP address.
func TestStressS10Child(t *testing.T) {
	out := os.Getenv("AEGISMESH_STRESS_CHILD_DIR")
	if out == "" {
		t.Skip("child helper for S10")
	}
	raw := fmt.Sprintf(`
api_version: aegismesh.io/v1alpha1
runtime:
  instance_name: stress-child
  data_dir: %s
admin:
  enabled: false
sensors:
  - id: http-decoy
    kind: http
    listen: "127.0.0.1:0"
    persona:
      server_header: "nginx/1.25.3"
    rules:
      - name: root
        path_regex: "^/$"
        status: 200
        body: "ok"
`, filepath.Join(out, "data"))
	cfgPath := filepath.Join(out, "mesh.yaml")
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	sys, err := Build(cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	eps, _ := sys.Endpoints()
	if err := os.WriteFile(filepath.Join(out, "addr"), []byte(eps[0].Addr), 0o600); err != nil {
		t.Fatal(err)
	}
	select {} // until SIGKILL
}

// S10: kill -9 during load, then reopen the store.
func TestStressS10KillDuringLoad(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestStressS10Child$", "-test.v") //nolint:gosec // re-exec of this test binary with fixed args
	cmd.Env = append(os.Environ(), "AEGISMESH_STRESS_CHILD_DIR="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var addr string
	for i := 0; i < 200; i++ {
		b, err := os.ReadFile(filepath.Join(dir, "addr"))
		if err == nil && len(b) > 0 {
			addr = string(b)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if addr == "" {
		_ = cmd.Process.Kill()
		t.Fatal("child did not publish address")
	}
	var acked atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 16}}
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				resp, err := client.Get("http://" + addr + "/")
				if err != nil {
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				acked.Add(1)
			}
		}()
	}
	time.Sleep(2 * time.Second)
	_ = cmd.Process.Signal(syscall.SIGKILL)
	_ = cmd.Wait()
	close(stop)
	wg.Wait()
	data := filepath.Join(dir, "data")
	stored := countStored(t, data)
	start := time.Now()
	store, err := storage.New(storage.Options{Dir: data})
	reopen := time.Since(start)
	reopenErr := ""
	if err != nil {
		reopenErr = err.Error()
	} else {
		_ = store.Close()
	}
	persisted := 0
	for _, n := range stored.ByClass {
		persisted += n
	}
	stresskit.Record(t, "S10-kill9-during-load", map[string]any{
		"acked_http": acked.Load(), "persisted": persisted, "lost": acked.Load() - int64(persisted),
		"corrupt_lines": stored.Corrupt, "reopen_ms": reopen.Milliseconds(), "reopen_error": reopenErr,
	})
}
