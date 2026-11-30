package runtime

import (
	"context"
	"time"

	"github.com/metaforismo/aegismesh/internal/observe"
)

type diskMetrics struct {
	free    observe.Gauge
	low     observe.Gauge
	skipped observe.Counter
	removed observe.Counter
}

func newDiskMetrics(m observe.Meter) diskMetrics {
	return diskMetrics{
		free:    m.Gauge("aegismesh_storage_free_bytes", "free bytes on the evidence filesystem at the last check"),
		low:     m.Gauge("aegismesh_storage_disk_low", "1 while free space is below storage.min_free_bytes"),
		skipped: m.Counter("aegismesh_storage_retention_skipped_segments_total", "closed segments a retention pass could not read and skipped"),
		removed: m.Counter("aegismesh_storage_retention_removed_segments_total", "segments deleted by retention"),
	}
}

// checkDisk applies the free-space watermark with 10% hysteresis. Below it,
// readiness fails and the bus sheds ordinary events while high-value events
// are still written. It reports whether the watermark was just crossed.
func (s *System) checkDisk() bool {
	min := s.cfg.Storage.MinFreeBytes
	if min <= 0 || s.freeBytes == nil {
		return false
	}
	free, err := s.freeBytes(s.cfg.Runtime.DataDir)
	if err != nil {
		return false // unknown is not low; flush errors already mark the store
	}
	s.diskM.free.Set(float64(free))
	wasLow := s.diskLow.Load()
	low := free < uint64(min)
	if wasLow {
		low = free < uint64(min)+uint64(min)/10
	}
	if low == wasLow {
		return false
	}
	s.diskLow.Store(low)
	s.bus.SetShedLow(low)
	if low {
		s.diskM.low.Set(1)
		s.log.Warn("free disk below watermark; shedding ordinary events, readiness failing",
			"free_bytes", free, "min_free_bytes", min)
		return true
	}
	s.diskM.low.Set(0)
	s.log.Info("free disk recovered above watermark; accepting all events", "free_bytes", free)
	return false
}

func (s *System) runRetention() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	report, err := s.store.ApplyRetentionReport(ctx)
	for _, sk := range report.Skipped {
		s.diskM.skipped.Inc()
		s.log.Warn("retention skipped unreadable segment", "segment", sk.Name, "err", sk.Err)
	}
	if n := len(report.Removed); n > 0 {
		s.diskM.removed.Add(float64(n))
		s.log.Info("retention removed segments", "count", n)
	}
	if err != nil {
		s.log.Warn("retention pass failed", "err", err)
	}
}
