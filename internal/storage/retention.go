package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// segmentCount caches the record count of a closed segment. Closed segments
// are append-complete, so name+size+mtime identify the content counted.
type segmentCount struct {
	size  int64
	mod   time.Time
	count int
}

// RetentionReport describes one retention pass.
type RetentionReport struct {
	Removed []string
	// Skipped lists closed segments that could not be counted (unreadable,
	// corrupt framing). They are neither counted nor deleted; the pass
	// continues past them.
	Skipped []SkippedSegment
	// TotalBytes is the on-disk size after the pass (all segments).
	TotalBytes int64
}

// SkippedSegment names a segment the pass could not read, with the reason.
type SkippedSegment struct {
	Name string
	Err  error
}

// ApplyRetention enforces age, count and byte caps by deleting whole oldest
// closed segments. The active segment is never removed.
func (s *Store) ApplyRetention(ctx context.Context) ([]string, error) {
	r, err := s.ApplyRetentionReport(ctx)
	return r.Removed, err
}

// ApplyRetentionReport is ApplyRetention with skip and size detail.
//
// The store lock is held only to snapshot the active segment name and its
// in-memory count; listing, counting and deleting closed segments happen
// outside it, so appends never wait for a pass (stress S8: before this, an
// append waited for the whole count of every closed segment). Concurrent
// rotation only creates newer segments, which the snapshot does not include.
func (s *Store) ApplyRetentionReport(ctx context.Context) (RetentionReport, error) {
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()

	s.mu.Lock()
	active := s.path
	activeEvents := int(s.segmentEvents)
	s.mu.Unlock()

	var report RetentionReport
	segs, err := listSegments(s.opts.Dir)
	if err != nil || len(segs) == 0 {
		return report, err
	}
	remove := func(name string) bool {
		if name == active {
			return false
		}
		if rmErr := os.Remove(filepath.Join(s.opts.Dir, name)); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
			report.Removed = append(report.Removed, name)
			delete(s.counts, name)
			return true
		}
		return false
	}

	if s.opts.MaxAgeDays > 0 {
		cutoff := s.now().UTC().AddDate(0, 0, -s.opts.MaxAgeDays)
		kept := segs[:0]
		for _, sg := range segs {
			if ctx.Err() != nil {
				return report, ctx.Err()
			}
			start, ok := parseSegmentStart(sg.Name)
			old := sg.ModTime.Before(cutoff)
			if ok {
				old = start.Before(cutoff)
			}
			if sg.Name != active && old && remove(sg.Name) {
				continue
			}
			kept = append(kept, sg)
		}
		segs = kept
	}

	if s.opts.MaxEvents > 0 && len(segs) > 1 {
		if s.counts == nil {
			s.counts = map[string]segmentCount{}
		}
		total := 0
		counts := make([]int, len(segs))
		usable := make([]bool, len(segs))
		for i, sg := range segs {
			if ctx.Err() != nil {
				return report, ctx.Err()
			}
			if sg.Name == active {
				counts[i], usable[i] = activeEvents, true
				total += activeEvents
				continue
			}
			n, ok := s.cachedCount(sg)
			if !ok {
				var cerr error
				n, cerr = CountSegment(sg.Path)
				var open *OpenSegmentError
				if cerr != nil && !errors.As(cerr, &open) {
					report.Skipped = append(report.Skipped, SkippedSegment{Name: sg.Name, Err: cerr})
					continue
				}
				if cerr == nil { // an open segment's checkpoint count may still grow
					s.counts[sg.Name] = segmentCount{size: sg.SizeBytes, mod: sg.ModTime, count: n}
				}
			}
			counts[i], usable[i] = n, true
			total += n
		}
		kept := segs[:0:0]
		for i, sg := range segs {
			if total > s.opts.MaxEvents && usable[i] && sg.Name != active && remove(sg.Name) {
				total -= counts[i]
				continue
			}
			kept = append(kept, sg)
		}
		segs = kept
	}

	for _, sg := range segs {
		report.TotalBytes += sg.SizeBytes
	}
	if s.opts.MaxBytes > 0 {
		for _, sg := range segs {
			if report.TotalBytes <= s.opts.MaxBytes {
				break
			}
			if sg.Name != active && remove(sg.Name) {
				report.TotalBytes -= sg.SizeBytes
			}
		}
	}
	// Forget cache entries for segments that vanished outside this pass.
	if len(s.counts) > 2*len(segs)+16 {
		live := map[string]bool{}
		for _, sg := range segs {
			live[sg.Name] = true
		}
		for name := range s.counts {
			if !live[name] {
				delete(s.counts, name)
			}
		}
	}
	return report, nil
}

func (s *Store) cachedCount(sg Segment) (int, bool) {
	c, ok := s.counts[sg.Name]
	if !ok || c.size != sg.SizeBytes || !c.mod.Equal(sg.ModTime) {
		return 0, false
	}
	return c.count, true
}
