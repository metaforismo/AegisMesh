package evidenceview

import (
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// Window coverage states.
const (
	// WindowFull: every event stored since the window began can be read.
	WindowFull = "full"
	// WindowPartial: older events of the window are out of reach.
	WindowPartial = "partial"
	// WindowUnknown: the index cannot say what it is missing (encrypted or
	// unverifiable evidence, or a fleet hub).
	WindowUnknown = "unknown"
)

// What keeps older events out of reach.
const (
	LimitIndexEvents  = "index_event_limit"
	LimitIndexBytes   = "index_byte_budget"
	LimitSample       = "analysis_sample"
	LimitUnverifiable = "history_unavailable"
)

// WindowCoverage states how much of a requested window a set of figures
// really covers. It speaks of evidence still stored: what on-disk retention
// already deleted is not known here.
type WindowCoverage struct {
	Since string `json:"since"`
	Until string `json:"until"`
	// OldestReadable is the time of the oldest event these figures could
	// read, or "" when there is none.
	OldestReadable string `json:"oldest_readable"`
	Status         string `json:"status"`
	// LimitedBy names what keeps older events out of reach, inside or before
	// the window, or "" when nothing does.
	LimitedBy string `json:"limited_by"`
}

// IndexCoverage describes figures computed over the whole index.
func IndexCoverage(stats evidenceindex.Stats, since, until time.Time) WindowCoverage {
	c := WindowCoverage{Since: stampUTC(since), Until: stampUTC(until), OldestReadable: stats.Oldest, Status: WindowFull}
	switch {
	case stats.History == "complete":
		return c
	case stats.History != "truncated":
		c.Status, c.LimitedBy = WindowUnknown, LimitUnverifiable
		return c
	case stats.Events >= stats.Capacity:
		c.LimitedBy = LimitIndexEvents
	default:
		// The index only evicts for its event limit or its byte budget.
		c.LimitedBy = LimitIndexBytes
	}
	if !reaches(stats.Oldest, since) {
		c.Status = WindowPartial
	}
	return c
}

// SampleCoverage describes figures computed over the newest-first analysis
// sample: visits, readings, campaigns, visit groups and the digest.
func SampleCoverage(sample evidenceindex.Snapshot, since, until time.Time) WindowCoverage {
	c := IndexCoverage(sample.Index, since, until)
	if !sample.Truncated || len(sample.Events) == 0 {
		return c
	}
	c.OldestReadable, c.LimitedBy = sample.Events[len(sample.Events)-1].Time, LimitSample
	switch {
	case !reaches(c.OldestReadable, since):
		c.Status = WindowPartial
	case c.Status == WindowPartial:
		c.Status = WindowFull
	}
	return c
}

func reaches(oldest string, since time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, oldest)
	return err == nil && !at.After(since)
}

func stampUTC(at time.Time) string { return at.UTC().Format(time.RFC3339Nano) }

// InWindow reports whether a visit has any part in [since, until].
func (s *Session) InWindow(since, until time.Time) bool {
	first, last := s.bounds()
	return !last.Before(since) && !first.After(until)
}

func (s *Session) bounds() (first, last time.Time) {
	if n := len(s.Events); n > 0 {
		return Time(s.Events[0]), Time(s.Events[n-1])
	}
	first, _ = time.Parse(time.RFC3339Nano, s.FirstSeen)
	last, _ = time.Parse(time.RFC3339Nano, s.LastSeen)
	return first, last
}
