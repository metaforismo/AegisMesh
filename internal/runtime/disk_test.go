package runtime

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/storage"
)

// Stress S7 in miniature: below the free-disk watermark readiness fails, the
// bus sheds ordinary events, high-value canary calls are still stored, and
// everything recovers once space returns (with hysteresis).
func TestDiskWatermarkShedsLowAndRecovers(t *testing.T) {
	cfg := testConfig(t)
	cfg.Storage.MinFreeBytes = 1 << 30
	sys, err := Build(cfg, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	var free atomic.Uint64
	free.Store(10 << 30)
	sys.freeBytes = func(string) (uint64, error) { return free.Load(), nil }
	if err := sys.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer sys.Stop(context.Background())
	admin, _ := sys.AdminAddr()
	ready := func() int {
		resp, err := http.Get("http://" + admin + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if ready() != 200 {
		t.Fatal("not ready with ample space")
	}
	free.Store(100 << 20)
	if !sys.checkDisk() || !sys.Status().DiskLow || ready() != 503 {
		t.Fatal("watermark did not flip readiness")
	}
	seq := &event.Sequencer{}
	ref := event.SensorRef{ID: "http-decoy", Kind: "http", Listen: "127.0.0.1:0"}
	low, _ := event.New(seq, "it", ref, event.ClassificationInteraction, []byte(`{"path":"/x"}`), nil)
	canary, _ := event.New(seq, "it", ref, event.ClassificationCanaryHit, []byte(`{"tool":"canary_tool"}`), nil)
	if sys.bus.Submit(low) || !sys.bus.Submit(canary) {
		t.Fatal("shed policy wrong while disk is low")
	}
	free.Store(1<<30 + 50<<20) // above min but inside the 10% hysteresis band
	sys.checkDisk()
	if !sys.Status().DiskLow {
		t.Fatal("recovered inside the hysteresis band")
	}
	free.Store(2 << 30)
	sys.checkDisk()
	if sys.Status().DiskLow || ready() != 200 || sys.Status().DroppedShed != 1 {
		t.Fatalf("no recovery: %+v", sys.Status())
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = sys.store.Flush()
		r, _ := storage.NewReader(cfg.Runtime.DataDir)
		found := false
		_ = r.ForEach(func(e event.Envelope) error {
			if e.ID == canary.ID {
				found = true
			}
			return nil
		}, nil)
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("canary submitted below the watermark was not stored")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(sys.meter.WritePrometheus(), `aegismesh_bus_dropped_total{label="low_shed"} 1`) {
		t.Fatal("shed drop not counted")
	}
}
