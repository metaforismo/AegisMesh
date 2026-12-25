package visitormemory

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// full returns a memory at its limits: as many addresses as fit, each with as
// many visits as are listed and digests of older ones.
func full(tb testing.TB, dir string, visits int) (*Memory, time.Time) {
	tb.Helper()
	m := Open(dir, Options{Tenant: "default", MaxAge: 90 * day})
	m.Ready(start)
	m.Begin(start)
	at := start
	for v := range visits {
		at = start.Add(time.Duration(v) * time.Hour)
		for i := range MaxSources {
			rules := []string{}
			if i%5 != 0 {
				rules = []string{"PRB-001", "HT-001"}
			}
			m.Record(seen(at.Add(time.Duration(i)*time.Millisecond), address(i), rules...), Position{})
		}
		m.mu.Lock()
		for key := range m.pending {
			s := m.mutable(m.sources[key])
			for i := range s.Visits {
				v := &s.Visits[i]
				v.Assessed, v.Version, v.Steps, v.Campaign = v.Events, 1, 8, fmt.Sprintf("%012x", (i*7+len(key))%500)
			}
		}
		clear(m.pending)
		m.mu.Unlock()
	}
	return m, at.Add(time.Hour)
}

func heap() uint64 {
	var stats runtime.MemStats
	for range 3 {
		runtime.GC()
	}
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

// TestCostAtTheLimits reports size and time with every limit reached. It checks
// only that the limits hold; the times are for docs/performance.
func TestCostAtTheLimits(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("reports costs")
	}
	for _, visits := range []int{1, 3, MaxVisits} {
		before := heap()
		dir := t.TempDir()
		m, now := full(t, dir, visits)
		inMemory := heap() - before
		started := time.Now()
		if err := m.save(now, false); err != nil {
			t.Fatal(err)
		}
		saved := time.Since(started)
		onDisk := int64(0)
		entries, _ := os.ReadDir(filepath.Join(dir, dirName))
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				t.Fatal(err)
			}
			onDisk += info.Size()
		}
		estimate := m.bytes[0] + m.bytes[1]
		m.Record(seen(now, address(1)), Position{})
		started = time.Now()
		if err := m.save(now, false); err != nil {
			t.Fatal(err)
		}
		one := time.Since(started)
		started = time.Now()
		groups := len(m.Campaigns().List)
		grouped := time.Since(started)
		started = time.Now()
		again := Open(dir, Options{Tenant: "default", MaxAge: 90 * day})
		loaded := time.Since(started)
		if again.Status(now).Sources != len(m.sources) || estimate > MaxBytes || onDisk > MaxBytes+1<<20 {
			t.Fatalf("%+v, %d bytes estimated, %d on disk", again.Status(now), estimate, onDisk)
		}
		t.Logf("%2d visits each: %d addresses, %.1f MiB heap, %.1f MiB on disk (estimate %.1f); save all %s, save one change %s, load %s, group %d campaigns %s",
			visits, len(m.sources), float64(inMemory)/(1<<20), float64(onDisk)/(1<<20), float64(estimate)/(1<<20),
			saved.Round(time.Millisecond), one.Round(100*time.Microsecond), loaded.Round(time.Millisecond), groups, grouped.Round(100*time.Microsecond))
		runtime.KeepAlive(m)
	}
}

func BenchmarkRecord(b *testing.B) {
	for name, sources := range map[string]int{"returning": 1000, "flood": 1 << 20} {
		b.Run(name, func(b *testing.B) {
			m := alone(nil)
			events := make([]evidenceindex.Summary, 1<<16)
			for i := range events {
				events[i] = seen(start.Add(time.Duration(i)*time.Millisecond), address(i%sources), "PRB-001")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				m.Record(events[i%len(events)], Position{Segment: "events-20261101T080000.000000000Z.jsonl", Record: uint64(i + 1)})
			}
		})
	}
}
