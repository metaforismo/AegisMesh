package console

import (
	"net/http"
	"strconv"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/indicatorexport"
)

func (s *Server) exportIndicators(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, "session", "source", "investigation", "campaign", "window", "format")
	if !ok {
		return
	}
	format := values.Get("format")
	if format != "stix" && format != "csv" && format != "txt" {
		invalid(w)
		return
	}
	if !validExportScope(values) {
		invalid(w)
		return
	}

	selected, ok := s.exportScope(w, r)
	if !ok {
		return
	}
	body, result, err := indicatorexport.Render(selected.events, format, s.instanceID+":"+s.tenantID)
	if err != nil {
		fail(w, 503, "unavailable", "indicator download exceeds limits; choose csv or txt, which are far smaller than stix, or narrow the scope")
		return
	}
	target := exportTarget(values)
	if s.record(r, credentials.session.Principal, "export.indicators", target, "ok") != nil {
		fail(w, 503, "unavailable", "audit trail is unavailable")
		return
	}
	selected.setHeaders(w)
	w.Header().Set("X-AegisMesh-Skipped-Non-IP-Sources", strconv.Itoa(result.SkippedSource))
	w.Header().Set("X-AegisMesh-Skipped-Non-IP-Events", strconv.Itoa(result.SkippedEvents))
	w.Header().Set("X-AegisMesh-Indicators", strconv.Itoa(len(result.Indicators)))
	w.Header().Set("X-AegisMesh-Excluded-Addresses", strconv.Itoa(result.ExcludedSource))
	w.Header().Set("X-AegisMesh-Excluded-Events", strconv.Itoa(result.ExcludedEvents))
	w.Header().Set("X-AegisMesh-Excluded-Reasons", result.Excluded())
	contentType := map[string]string{"stix": "application/stix+json", "csv": "text/csv; charset=utf-8", "txt": "text/plain; charset=utf-8"}[format]
	ext := format
	if format == "stix" {
		ext = "json"
	}
	attachment(w, body, contentType, "aegismesh-indicators."+ext)
}

func setBoundsHeaders(w http.ResponseWriter, snapshot evidenceindex.Snapshot) {
	w.Header().Set("X-AegisMesh-Index-History", snapshot.Index.History)
	w.Header().Set("X-AegisMesh-Index-Events", strconv.Itoa(snapshot.Index.Events))
	w.Header().Set("X-AegisMesh-Scanned-Events", strconv.Itoa(snapshot.Scanned))
	w.Header().Set("X-AegisMesh-Scan-Limit", strconv.Itoa(snapshot.Limit))
	w.Header().Set("X-AegisMesh-Scan-Truncated", strconv.FormatBool(snapshot.Truncated))
}

func attachment(w http.ResponseWriter, body []byte, contentType, name string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

// selection is the evidence one export covers.
type selection struct {
	snapshot evidenceindex.Snapshot
	events   []evidenceindex.Summary
	// evidence is set for an investigation: its events come from kept copies
	// and the whole index, not from the bounded analysis sample.
	evidence *investigations.Evidence
}

// setHeaders discloses the sample bounds and, for an investigation, how many
// attached events the download could not include.
func (e selection) setHeaders(w http.ResponseWriter) {
	setBoundsHeaders(w, e.snapshot)
	if e.evidence != nil {
		w.Header().Set("X-AegisMesh-Case-Events", strconv.Itoa(len(e.evidence.Items)))
		w.Header().Set("X-AegisMesh-Case-Kept-Events", strconv.Itoa(e.evidence.Counts.Kept))
		w.Header().Set("X-AegisMesh-Case-Unavailable-Events", strconv.Itoa(e.evidence.Unavailable()))
	}
}

func (s *Server) exportScope(w http.ResponseWriter, r *http.Request) (selection, bool) {
	values := r.URL.Query()
	analysis := s.analysis()
	out := selection{snapshot: analysis.snapshot, events: []evidenceindex.Summary{}}
	switch {
	case values.Get("session") != "":
		if !evidenceindex.ValidID(values.Get("session")) {
			invalid(w)
			return selection{}, false
		}
		found := false
		for _, session := range analysis.Sessions() {
			if session.ID == values.Get("session") {
				out.events, found = session.Events, true
				break
			}
		}
		if !found {
			fail(w, 404, "not_found", "session is no longer indexed")
			return selection{}, false
		}
	case values.Get("investigation") != "":
		_, evidence, err := s.cases.Detail(values.Get("investigation"), true)
		if err != nil {
			s.caseError(w, err)
			return selection{}, false
		}
		out.events, out.evidence = evidence.Summaries, &evidence
	case values.Get("campaign") != "":
		if !campaignIDPattern.MatchString(values.Get("campaign")) {
			invalid(w)
			return selection{}, false
		}
		found := false
		for _, campaign := range analysis.Campaigns().Campaigns {
			if campaign.ID == values.Get("campaign") {
				out.events, found = campaign.Events(), true
				break
			}
		}
		if !found {
			fail(w, 404, "not_found", "campaign is not present in the retained analysis sample")
			return selection{}, false
		}
	case values.Get("source") != "":
		for _, e := range out.snapshot.Events {
			if e.Source == values.Get("source") {
				out.events = append(out.events, e)
			}
		}
	default:
		duration, _, err := evidenceindex.Window(values.Get("window"))
		if err != nil {
			invalid(w)
			return selection{}, false
		}
		now := time.Now().UTC()
		for _, e := range out.snapshot.Events {
			if !evidenceview.Time(e).Before(now.Add(-duration)) && !evidenceview.Time(e).After(now) {
				out.events = append(out.events, e)
			}
		}
	}

	return out, true
}

// caseEnvelopes returns the envelopes of an investigation's available events
// in summary order, within the same byte bound as an index export.
func caseEnvelopes(evidence investigations.Evidence) ([]event.OriginEnvelope, error) {
	out := make([]event.OriginEnvelope, 0, len(evidence.Summaries))
	size := 0
	for _, summary := range evidence.Summaries {
		envelope, ok := evidence.Envelopes[summary.ID]
		if !ok {
			return nil, evidenceindex.ErrQuery
		}
		if size += len(envelope.Observation) + 1024; size > evidenceindex.MaxExportBytes {
			return nil, evidenceindex.ErrQuery
		}
		out = append(out, event.OriginEnvelope{Envelope: envelope})
	}
	return out, nil
}
