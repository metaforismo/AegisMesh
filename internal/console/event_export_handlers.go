package console

import (
	"net/http"

	"github.com/metaforismo/aegismesh/internal/eventexport"
)

// exportEvents writes the events of one scope as a SIEM file; see
// exportIndicators.
func (s *Server) exportEvents(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, exportParameters...)
	if !ok {
		return
	}
	format := values.Get("format")
	if !eventexport.ValidFormat(format) || !validExportScope(values) {
		invalid(w)
		return
	}
	release, ok := s.exportSlot(w)
	if !ok {
		return
	}
	defer release()
	selected, ok := s.exportScope(w, r)
	if !ok {
		return
	}
	records, err := s.records(selected)
	if err != nil {
		fail(w, 503, "unavailable", "the events changed while they were collected; try again")
		return
	}
	export, err := eventexport.Prepare(records, format, selected.notice())
	if err != nil {
		tooLarge(w, err, "events", eventexport.MaxBytes)
		return
	}
	if s.recordDetail(r, credentials.session.Principal, "export.events", exportTarget(values), "ok", selected.detail(format, len(records), selected.eventPeriod)) != nil {
		fail(w, 503, "unavailable", "audit trail is unavailable")
		return
	}
	selected.setHeaders(w, selected.eventPeriod)
	contentType, extension := "text/plain; charset=utf-8", "log"
	if format == "ecs" {
		contentType = "application/x-ndjson"
		extension = "ndjson"
	}
	if format == "otlp-json" {
		contentType = "application/json"
		extension = "json"
	}
	sendFile(w, export, contentType, "aegismesh-events-"+format+"."+extension)
}
