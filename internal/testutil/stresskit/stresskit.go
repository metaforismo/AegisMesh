// Package stresskit holds the measurement helpers shared by the loopback
// stress harness (tests behind the `stress` build tag, run by `make stress`).
// It only reads process-local counters: goroutines, heap, peak RSS, and open
// file descriptors. It never opens network listeners itself and is not
// imported by production code.
package stresskit

import (
	"encoding/json"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Snapshot is one sample of process resource usage.
type Snapshot struct {
	Goroutines  int    `json:"goroutines"`
	HeapInuseMB uint64 `json:"heap_inuse_mb"`
	PeakRSSMB   uint64 `json:"peak_rss_mb"`
	OpenFDs     int    `json:"open_fds"`
}

// Sample reads the current process counters. Peak RSS is the process-wide
// high-water mark (getrusage), so it is monotonic across scenarios in one run.
func Sample() Snapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return Snapshot{
		Goroutines:  runtime.NumGoroutine(),
		HeapInuseMB: ms.HeapInuse >> 20,
		PeakRSSMB:   peakRSSBytes() >> 20,
		OpenFDs:     OpenFDs(),
	}
}

func peakRSSBytes() uint64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	maxrss := uint64(ru.Maxrss) //nolint:gosec // kernel counter, non-negative
	if runtime.GOOS == "linux" {
		return maxrss << 10 // kilobytes on Linux, bytes on Darwin
	}
	return maxrss
}

// OpenFDs counts this process's open descriptors (-1 when unavailable).
func OpenFDs() int {
	for _, dir := range []string{"/dev/fd", "/proc/self/fd"} {
		entries, err := os.ReadDir(dir)
		if err == nil {
			return len(entries) - 1 // the directory handle itself
		}
	}
	return -1
}

// Latencies records durations from many goroutines.
type Latencies struct {
	mu sync.Mutex
	d  []time.Duration
}

// Add records one sample.
func (l *Latencies) Add(d time.Duration) {
	l.mu.Lock()
	l.d = append(l.d, d)
	l.mu.Unlock()
}

// Summary returns count and p50/p95/p99/max in milliseconds.
func (l *Latencies) Summary() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]any{"n": len(l.d)}
	if len(l.d) == 0 {
		return out
	}
	s := append([]time.Duration(nil), l.d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	q := func(p float64) float64 {
		i := int(p * float64(len(s)-1))
		return float64(s[i].Microseconds()) / 1000
	}
	out["p50_ms"] = q(0.50)
	out["p95_ms"] = q(0.95)
	out["p99_ms"] = q(0.99)
	out["max_ms"] = float64(s[len(s)-1].Microseconds()) / 1000
	return out
}

var outMu sync.Mutex

// Record logs one scenario result and, when AEGISMESH_STRESS_OUT names a
// file, appends it as one JSON line tagged with AEGISMESH_STRESS_PHASE.
func Record(t testing.TB, scenario string, result map[string]any) {
	t.Helper()
	result["scenario"] = scenario
	result["phase"] = os.Getenv("AEGISMESH_STRESS_PHASE")
	result["goos"] = runtime.GOOS
	result["goarch"] = runtime.GOARCH
	result["cpus"] = runtime.NumCPU()
	line, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal stress result: %v", err)
	}
	t.Logf("STRESS %s", line)
	path := os.Getenv("AEGISMESH_STRESS_OUT")
	if path == "" {
		return
	}
	outMu.Lock()
	defer outMu.Unlock()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // operator-chosen local result file
	if err != nil {
		t.Fatalf("open stress output: %v", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatalf("write stress output: %v", err)
	}
}

// MetricLines keeps non-comment Prometheus lines whose name contains substr.
func MetricLines(text, substr string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") && strings.Contains(line, substr) {
			out = append(out, line)
		}
	}
	return out
}
