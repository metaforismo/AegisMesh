package console

import (
	"net/http"
	"strconv"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/indicatorexport"
)

// exportIndicators writes the addresses of one scope as a file. It is finished
// before the first byte is sent, so a refusal is an answer and never half a
// file.
func (s *Server) exportIndicators(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, exportParameters...)
	if !ok {
		return
	}
	format := values.Get("format")
	if format != "stix" && format != "csv" && format != "txt" || !validExportScope(values) {
		invalid(w)
		return
	}
	file, ok := s.startDownload(w, r, credentials)
	if !ok {
		return
	}
	defer file.close()
	selected, ok := s.exportScope(w, r)
	if !ok {
		return
	}
	export, err := indicatorexport.Open(selected.addresses(), format, s.instanceID+":"+s.tenantID)
	if err == nil {
		err = file.make(export.WriteTo)
	}
	if err != nil {
		exportFailed(w, err, "addresses", indicatorexport.MaxBytes)
		return
	}
	if s.recordDetail(r, credentials.session.Principal, "export.indicators", exportTarget(values), "ok", selected.detail(format, len(export.Indicators), selected.addressPeriod)) != nil {
		fail(w, 503, "unavailable", "audit trail is unavailable")
		return
	}
	selected.setHeaders(w, selected.addressPeriod)
	w.Header().Set("X-AegisMesh-Skipped-Non-IP-Sources", strconv.Itoa(export.SkippedSource))
	w.Header().Set("X-AegisMesh-Skipped-Non-IP-Events", strconv.Itoa(export.SkippedEvents))
	w.Header().Set("X-AegisMesh-Source-Keys", strconv.Itoa(export.Sources))
	w.Header().Set("X-AegisMesh-Indicators", strconv.Itoa(len(export.Indicators)))
	w.Header().Set("X-AegisMesh-Indicators-From-Memory", strconv.Itoa(export.FromMemory))
	w.Header().Set("X-AegisMesh-Merged-Sources", strconv.Itoa(export.MergedSources))
	w.Header().Set("X-AegisMesh-Excluded-Addresses", strconv.Itoa(export.ExcludedSource))
	w.Header().Set("X-AegisMesh-Excluded-Events", strconv.Itoa(export.ExcludedEvents))
	w.Header().Set("X-AegisMesh-Excluded-Reasons", export.Excluded())
	contentType := map[string]string{"stix": "application/stix+json", "csv": "text/csv; charset=utf-8", "txt": "text/plain; charset=utf-8"}[format]
	ext := format
	if format == "stix" {
		ext = "json"
	}
	file.send(contentType, "aegismesh-indicators."+ext)
}

func setBoundsHeaders(w http.ResponseWriter, snapshot evidenceindex.Snapshot) {
	w.Header().Set("X-AegisMesh-Index-History", snapshot.Index.History)
	w.Header().Set("X-AegisMesh-Index-Events", strconv.Itoa(snapshot.Index.Events))
	w.Header().Set("X-AegisMesh-Scanned-Events", strconv.Itoa(snapshot.Scanned))
	w.Header().Set("X-AegisMesh-Scan-Limit", strconv.Itoa(snapshot.Limit))
	w.Header().Set("X-AegisMesh-Scan-Truncated", strconv.FormatBool(snapshot.Truncated))
}
