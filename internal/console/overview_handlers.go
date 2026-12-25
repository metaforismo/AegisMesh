package console

import (
	"net/http"
	"time"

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
	// WindowCoverage states how much of the window the index can still read,
	// PreviousWindowCoverage the same for the window it is compared with.
	WindowCoverage         evidenceview.WindowCoverage `json:"window_coverage"`
	PreviousWindowCoverage evidenceview.WindowCoverage `json:"previous_window_coverage"`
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
	for _, investigation := range s.cases.List("") {
		if investigation.Status != "closed" {
			overview.OpenInvestigations++
		}
	}

	duration, _, _ := evidenceindex.Window(overview.Window)
	from := now.Add(-duration)
	send(w, 200, OverviewResponse{
		Overview:               overview,
		VisitorEvents:          overview.Totals.Events - overview.Totals.CorrelationSignal,
		ToolSignals:            overview.Totals.CorrelationSignal,
		PreviousVisitorEvents:  overview.PreviousTotals.Events - overview.PreviousTotals.CorrelationSignal,
		WindowCoverage:         evidenceview.IndexCoverage(overview.Index, from, now),
		PreviousWindowCoverage: evidenceview.IndexCoverage(overview.Index, from.Add(-duration), from),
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
