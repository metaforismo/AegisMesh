package console

import (
	"net/http"
	"slices"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/eventexport"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/indicatorexport"
)

// PlannedFile is what one format of an export would be. The numbers are those
// of the finished file, not estimates; the evidence can change before it is
// asked for.
type PlannedFile struct {
	Format string `json:"format"`
	Fits   bool   `json:"fits"`
	Bytes  int64  `json:"bytes"`
	// Reason is a code when Fits is false: too_large, or unavailable for
	// evidence that cannot be exported.
	Reason string `json:"reason"`
}

// PlannedEvents describes the event files of a scope.
type PlannedEvents struct {
	Total int `json:"total"`
	// VisitorEvents counts what visitors did, ToolSignals the correlation
	// signals AegisMesh wrote itself; both are in the files.
	VisitorEvents int                 `json:"visitor_events"`
	ToolSignals   int                 `json:"tool_signals"`
	Period        evidenceview.Period `json:"period"`
	Files         []PlannedFile       `json:"files"`
}

// PlannedAddresses describes the address files. SourceKeys is what the scope
// has, and is always Included + NotGlobal + NotAnAddress + Merged.
type PlannedAddresses struct {
	SourceKeys int `json:"source_keys"`
	Included   int `json:"included"`
	// NotGlobal are left out because blocking them would hit this machine, a
	// private network or nothing; NotGlobalReasons counts them per reason.
	NotGlobal        int            `json:"not_global"`
	NotGlobalReasons map[string]int `json:"not_global_reasons"`
	NotAnAddress     int            `json:"not_an_address"`
	// Merged source keys are another notation of an address already counted.
	Merged     int `json:"merged"`
	FromMemory int `json:"from_memory"`
	// Undecided addresses are left out because it cannot be told whether their
	// older visits match the filters; they are not in SourceKeys.
	Undecided int                 `json:"undecided"`
	Period    evidenceview.Period `json:"period"`
	Files     []PlannedFile       `json:"files"`
}

// ExportPlan is the GET /api/v1/export/plan body.
type ExportPlan struct {
	Scope     string           `json:"scope"`
	AsOf      string           `json:"as_of"`
	Events    PlannedEvents    `json:"events"`
	Addresses PlannedAddresses `json:"addresses"`
	Limits    ExportLimits     `json:"limits"`
}

// ExportLimits are the fixed bounds of every export.
type ExportLimits struct {
	EventsPerFile int   `json:"events_per_file"`
	BytesPerFile  int64 `json:"bytes_per_file"`
	AtOnce        int   `json:"at_once"`
}

// exportPlan answers, before a download is asked for, what it would hold, what
// it would leave out, and how large it would be. It takes the parameters of
// the export routes without a format, and discloses no address or event.
func (s *Server) exportPlan(w http.ResponseWriter, r *http.Request, _ caller) {
	values, ok := query(w, r, slices.Concat(exportScopes, exportFilters)...)
	if !ok {
		return
	}
	if !validExportScope(values) {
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
	plan := ExportPlan{
		Scope: selected.title, AsOf: evidenceview.Stamp(time.Now()),
		Events:    PlannedEvents{Total: len(selected.events), Period: selected.eventPeriod, Files: []PlannedFile{}},
		Addresses: PlannedAddresses{NotGlobalReasons: map[string]int{}, Undecided: selected.undecided, Period: selected.addressPeriod, Files: []PlannedFile{}},
		Limits:    ExportLimits{EventsPerFile: eventexport.MaxEvents, BytesPerFile: eventexport.MaxBytes, AtOnce: maxExports},
	}
	for _, e := range selected.events {
		if e.Classification == event.ClassificationCorrelationSignal {
			plan.Events.ToolSignals++
		} else {
			plan.Events.VisitorEvents++
		}
	}
	records, err := s.records(selected)
	for _, format := range eventexport.Formats() {
		file := PlannedFile{Format: format, Reason: "unavailable"}
		if err == nil {
			export, err := eventexport.Prepare(records, format, selected.notice())
			file = planned(format, export, err)
		}
		plan.Events.Files = append(plan.Events.Files, file)
	}
	input := selected.addresses()
	for _, format := range indicatorexport.Formats() {
		export, err := indicatorexport.Prepare(input, format, s.instanceID+":"+s.tenantID)
		plan.Addresses.Files = append(plan.Addresses.Files, planned(format, export, err))
		if err != nil {
			continue
		}
		a := &plan.Addresses
		a.SourceKeys, a.Included, a.NotGlobal, a.NotAnAddress = export.Sources, len(export.Indicators), export.ExcludedSource, export.SkippedSource
		a.Merged, a.FromMemory = export.MergedSources, export.FromMemory
		for reason, n := range export.ExcludedReasons {
			a.NotGlobalReasons[reason] = n
		}
	}
	send(w, 200, plan)
}

func planned(format string, file sizedFile, err error) PlannedFile {
	switch {
	case err == nil:
		return PlannedFile{Format: format, Fits: true, Bytes: file.Size()}
	case isTooLarge(err):
		return PlannedFile{Format: format, Reason: "too_large"}
	}
	return PlannedFile{Format: format, Reason: "unavailable"}
}
