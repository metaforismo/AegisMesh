package evidenceview

import (
	"math"
	"sort"
	"time"
)

// Cadence describes the gaps between a visit's own interactions. The tool's
// correlation signals are not interactions: they are appended about a
// millisecond after the event that triggered them and would fake a fast pace.
type Cadence struct {
	// Interactions counts the visitor's own events; the figures below cover
	// the Interactions-1 gaps between them.
	Interactions    int     `json:"interactions"`
	MinGapMS        float64 `json:"min_gap_ms"`
	MedianGapMS     float64 `json:"median_gap_ms"`
	P90GapMS        float64 `json:"p90_gap_ms"`
	EventsPerMinute float64 `json:"events_per_minute"`
	// Regularity is the share of gaps within RegularTolerance of the median.
	Regularity float64 `json:"regularity"`
}

// gapStats is the one definition of a visit's pace. The cadence figures, the
// actor signals and the automation evidence are all read from it.
type gapStats struct {
	sorted     []time.Duration
	span       time.Duration
	median     time.Duration // upper median
	outliers   int           // gaps further than RegularTolerance from the median
	regularity float64
	fastShare  float64
}

func (g gapStats) count() int { return len(g.sorted) }

// gaps measures chronological interactions (see interactions, which leaves
// the tool's own signals out).
func gaps(items []interaction) gapStats {
	if len(items) < 2 {
		return gapStats{}
	}
	g := gapStats{sorted: make([]time.Duration, 0, len(items)-1), span: items[len(items)-1].at.Sub(items[0].at)}
	for i := 1; i < len(items); i++ {
		g.sorted = append(g.sorted, max(0, items[i].at.Sub(items[i-1].at)))
	}
	sort.Slice(g.sorted, func(i, j int) bool { return g.sorted[i] < g.sorted[j] })
	g.median = g.sorted[len(g.sorted)/2]
	fast := 0
	for _, gap := range g.sorted {
		if math.Abs(float64(gap-g.median)) > RegularTolerance*float64(g.median) {
			g.outliers++
		}
		if gap < time.Second {
			fast++
		}
	}
	g.regularity = float64(g.count()-g.outliers) / float64(g.count())
	g.fastShare = float64(fast) / float64(g.count())
	return g
}

func cadence(items []interaction) Cadence {
	c, g := Cadence{Interactions: len(items)}, gaps(items)
	if g.count() == 0 {
		return c
	}
	millis := func(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
	c.MinGapMS, c.MedianGapMS = millis(g.sorted[0]), millis(g.median)
	c.P90GapMS = millis(g.sorted[int(math.Ceil(.9*float64(g.count())))-1])
	c.Regularity = g.regularity
	if g.span > 0 {
		c.EventsPerMinute = float64(g.count()) / g.span.Minutes()
	}
	return c
}
