package console

import (
	"net/http"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// OverviewResponse is the GET /api/v1/overview body: the index overview plus
// what its figures cover and which of them the tool wrote itself.
type OverviewResponse struct {
	evidenceindex.Overview
	// VisitorEvents counts what visitors did in the window; ToolSignals counts
	// the tool's own correlation signals. Together they are totals.events.
	VisitorEvents         int `json:"visitor_events"`
	ToolSignals           int `json:"tool_signals"`
	PreviousVisitorEvents int `json:"previous_visitor_events"`
	// Visitors counts who came in the window, as every other answer about the
	// same window does. Unlike totals it can reach further back than the events
	// at hand; its period says how far.
	Visitors evidenceview.WindowVisitors `json:"visitors"`
	// WindowCoverage states how much of the window the index can still read,
	// PreviousWindowCoverage the same for the window it is compared with.
	WindowCoverage         evidenceview.WindowCoverage `json:"window_coverage"`
	PreviousWindowCoverage evidenceview.WindowCoverage `json:"previous_window_coverage"`
	// SourcesSeen splits totals.sources by whether an address was seen before
	// the window; the three add up to it.
	SourcesSeen   evidenceview.SeenCounts `json:"sources_seen"`
	VisitorMemory visitormemory.Status    `json:"visitor_memory"`
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, _ caller) {
	values, ok := query(w, r, "window")
	if !ok {
		return
	}

	now := time.Now().UTC()
	overview, err := s.index.Overview(values.Get("window"), now)
	if err != nil {
		invalid(w)
		return
	}

	if s.fleetHub != nil && s.fleetHub.EvidenceEnabled() {
		byNode := s.index.ByNode(overview.Window, now)
		overview.ByNode = &byNode
	}
	overview.OpenInvestigations = s.cases.OpenCount()

	duration, _, _ := evidenceindex.Window(overview.Window)
	from := now.Add(-duration)
	send(w, 200, OverviewResponse{
		Overview:               overview,
		VisitorEvents:          overview.Totals.Events - overview.Totals.CorrelationSignal,
		ToolSignals:            overview.Totals.CorrelationSignal,
		PreviousVisitorEvents:  overview.PreviousTotals.Events - overview.PreviousTotals.CorrelationSignal,
		Visitors:               s.windowVisitors(from, now),
		WindowCoverage:         evidenceview.IndexCoverage(overview.Index, from, now),
		PreviousWindowCoverage: evidenceview.IndexCoverage(overview.Index, from.Add(-duration), from),
		SourcesSeen:            s.countSeen(overview.WindowSources, from),
		VisitorMemory:          s.memory.Status(now),
	})
}

func (s *Server) recommendations(w http.ResponseWriter, r *http.Request, _ caller) {
	values, ok := query(w, r, "limit")
	if !ok {
		return
	}

	count, err := limit(values, 20, 1000)
	if err != nil {
		invalid(w)
		return
	}

	report, err := s.recommendationReport(count)
	if err != nil {
		fail(w, 503, "unavailable", "indexed evidence cannot produce a verified recommendation report")
		return
	}

	send(w, 200, report)
}
