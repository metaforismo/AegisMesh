package console

import (
	"net/http"
	"net/url"
	"unicode/utf8"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/eventexport"
)

func (s *Server) exportEvents(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, "session", "source", "investigation", "campaign", "window", "format")
	if !ok {
		return
	}
	format := values.Get("format")
	if !eventexport.ValidFormat(format) || !validExportScope(values) {
		invalid(w)
		return
	}
	selected, ok := s.exportScope(w, r)
	if !ok {
		return
	}
	var records []event.OriginEnvelope
	var err error
	if selected.evidence != nil {
		records, err = caseEnvelopes(*selected.evidence)
	} else {
		records, err = s.index.ExportEvidence(selected.events)
	}
	if err != nil {
		fail(w, 503, "unavailable", "selected evidence changed or exceeds export limits; retry with narrower scope")
		return
	}
	body, err := eventexport.Render(records, format)
	if err != nil {
		fail(w, 503, "unavailable", "event export exceeds limits or evidence is invalid; narrow scope")
		return
	}
	target := exportTarget(values)
	if s.record(r, credentials.session.Principal, "export.events", target, "ok") != nil {
		fail(w, 503, "unavailable", "audit trail is unavailable")
		return
	}
	selected.setHeaders(w)
	contentType, extension := "text/plain; charset=utf-8", "log"
	if format == "ecs" {
		contentType = "application/x-ndjson"
		extension = "ndjson"
	}
	if format == "otlp-json" {
		contentType = "application/json"
		extension = "json"
	}
	attachment(w, body, contentType, "aegismesh-events-"+format+"."+extension)
}

// exportTarget names the exported object in the audit trail. A source export
// has none, as before; a window is a fixed word.
func exportTarget(values url.Values) string {
	for _, key := range []string{"session", "investigation", "campaign", "window"} {
		if value := values.Get(key); value != "" {
			return value
		}
	}
	return ""
}

func validExportScope(values map[string][]string) bool {
	count := 0
	for _, key := range []string{"session", "source", "investigation", "campaign", "window"} {
		if v, ok := values[key]; ok {
			if len(v) != 1 || v[0] == "" {
				return false
			}
			count++
		}
	}
	source := ""
	if len(values["source"]) > 0 {
		source = values["source"][0]
	}
	return count == 1 && len(source) <= 255 && utf8.ValidString(source)
}
