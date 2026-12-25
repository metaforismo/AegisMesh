package console

import (
	"net/http"
	"sync"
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
	// Name is what the file is called: fixed words, never an address or a title.
	Name string `json:"name"`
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
	Merged int `json:"merged"`
	// FromMemory counts the addresses whose figures are remembered ones.
	// OnlyRemembered of them have no event left to open, and PartlyRemembered
	// have only some.
	FromMemory       int `json:"from_memory"`
	OnlyRemembered   int `json:"only_remembered"`
	PartlyRemembered int `json:"partly_remembered"`
	// Undecided addresses are left out because it cannot be told whether their
	// older visits match the filters; they are not in SourceKeys.
	Undecided int                 `json:"undecided"`
	Period    evidenceview.Period `json:"period"`
	Files     []PlannedFile       `json:"files"`
}

// ExportPlan is the GET /api/v1/export/plan body.
type ExportPlan struct {
	Scope string `json:"scope"`
	// Include says how filters were read: visits holds only the visits that
	// match, visitors all that their visitors did in the window. Empty when
	// there are no filters.
	Include string `json:"include"`
	// AsOf is when the evidence was counted, not when the plan was finished: a
	// remembered plan can hold events that have left the window since.
	AsOf      string           `json:"as_of"`
	Events    PlannedEvents    `json:"events"`
	Addresses PlannedAddresses `json:"addresses"`
	Limits    ExportLimits     `json:"limits"`
}

// ExportLimits are the fixed bounds of every export.
type ExportLimits struct {
	EventsPerFile int   `json:"events_per_file"`
	BytesPerFile  int64 `json:"bytes_per_file"`
	// AtOnce is how many downloads one person can have in progress.
	AtOnce int `json:"at_once"`
}

// exportPlan answers, before a download is asked for, what it would hold, what
// it would leave out, and how large it would be. It takes the parameters of
// the export routes without a format, and discloses no address or event.
func (s *Server) exportPlan(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, planParameters...)
	if !ok {
		return
	}
	if !validExportScope(values) {
		invalid(w)
		return
	}
	key := values.Encode()
	if plan := s.plans.get(key); plan != nil {
		send(w, 200, plan)
		return
	}
	leave, refused := s.planning.enter(r.Context(), s.tenantID, credentials.session.Principal.ID)
	if refused != nil {
		refused.send(w)
		return
	}
	defer leave()
	if plan := s.plans.get(key); plan != nil { // somebody else just asked the same
		send(w, 200, plan)
		return
	}
	selected, ok := s.exportScope(w, r)
	if !ok {
		return
	}
	plan := ExportPlan{
		Scope: selected.title, Include: selected.include, AsOf: evidenceview.Stamp(selected.asOf),
		Events:    PlannedEvents{Total: len(selected.events), Period: selected.eventPeriod, Files: []PlannedFile{}},
		Addresses: PlannedAddresses{NotGlobalReasons: map[string]int{}, Undecided: selected.undecided, Period: selected.addressPeriod, Files: []PlannedFile{}},
		Limits:    ExportLimits{EventsPerFile: eventexport.MaxEvents, BytesPerFile: eventexport.MaxBytes, AtOnce: downloadsPrincipal},
	}
	for _, e := range selected.events {
		if e.Classification == event.ClassificationCorrelationSignal {
			plan.Events.ToolSignals++
		} else {
			plan.Events.VisitorEvents++
		}
	}
	records, err := s.records(selected)
	var evidence *eventexport.Evidence
	var invalid error
	if err == nil {
		evidence, invalid = eventexport.Check(records)
	}
	for _, format := range eventexport.Formats() {
		file := PlannedFile{Format: format, Reason: "unavailable"}
		if err == nil {
			export, err := (*eventexport.Export)(nil), invalid
			if err == nil {
				export, err = evidence.Prepare(format, selected.notice())
			}
			file = planned(format, export, err)
		}
		file.Name, _ = selected.eventFile(format)
		plan.Events.Files = append(plan.Events.Files, file)
	}
	input := selected.addresses()
	for _, format := range indicatorexport.Formats() {
		export, err := indicatorexport.Prepare(input, format, s.instanceID+":"+s.tenantID)
		file := planned(format, export, err)
		file.Name, _ = selected.addressFile(format)
		plan.Addresses.Files = append(plan.Addresses.Files, file)
		if err != nil {
			continue
		}
		a := &plan.Addresses
		a.SourceKeys, a.Included, a.NotGlobal, a.NotAnAddress = export.Sources, len(export.Indicators), export.ExcludedSource, export.SkippedSource
		a.Merged, a.FromMemory, a.OnlyRemembered, a.PartlyRemembered = export.MergedSources, export.FromMemory, export.OnlyRemembered, export.PartlyRemembered
		for reason, n := range export.ExcludedReasons {
			a.NotGlobalReasons[reason] = n
		}
	}
	s.plans.put(key, &plan)
	send(w, 200, &plan)
}

func planned(format string, file interface{ Size() int64 }, err error) PlannedFile {
	switch {
	case err == nil:
		return PlannedFile{Format: format, Fits: true, Bytes: file.Size()}
	case isTooLarge(err):
		return PlannedFile{Format: format, Reason: "too_large"}
	}
	return PlannedFile{Format: format, Reason: "unavailable"}
}

// A plan is asked for by opening a menu, so plans have a workshop of their own,
// never keep a download waiting, and are remembered for a moment. A plan holds
// counts only, and is computed for one tenant; whoever may ask for it may see it.
const (
	plansMaking = 2
	planAge     = 5 * time.Second
	plansKept   = 32
)

type planMemo struct {
	mu    sync.Mutex
	plans map[string]*ExportPlan
	made  map[string]time.Time
	now   func() time.Time
}

func (m *planMemo) get(key string) *ExportPlan {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.now().Sub(m.made[key]) > planAge {
		return nil
	}
	return m.plans[key]
}

func (m *planMemo) put(key string, plan *ExportPlan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plans == nil || len(m.plans) >= plansKept {
		m.plans, m.made = map[string]*ExportPlan{}, map[string]time.Time{}
	}
	m.plans[key], m.made[key] = plan, m.now()
}
