package console

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/eventexport"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/indicatorexport"
)

const (
	// maxExports bounds the downloads and export plans in progress. Each holds a
	// request slot and references to the events it writes.
	maxExports = 2
	// exportStall is how long a client may take to accept the next part of a
	// file, exportTime how long the whole file may take.
	exportStall = 15 * time.Second
	exportTime  = 5 * time.Minute
	exportChunk = 64 << 10
)

var (
	exportScopes  = []string{"session", "source", "investigation", "campaign", "window"}
	exportFilters = []string{"severity", "reading", "rule", "group"}
	// exportParameters are the query parameters of every export route.
	exportParameters = slices.Concat(exportScopes, exportFilters, []string{"format"})
)

// exportSlot admits one export, or answers that too many are running.
func (s *Server) exportSlot(w http.ResponseWriter) (func(), bool) {
	select {
	case s.exports <- struct{}{}:
		return func() { <-s.exports }, true
	default:
		w.Header().Set("Retry-After", "5")
		fail(w, 503, "unavailable", fmt.Sprintf("%d downloads are already being made; try again when one has finished", maxExports))
		return nil, false
	}
}

func isTooLarge(err error) bool {
	return errors.Is(err, eventexport.ErrTooLarge) || errors.Is(err, indicatorexport.ErrLimit)
}

func tooLarge(w http.ResponseWriter, err error, what string, limit int) {
	if isTooLarge(err) {
		fail(w, 413, "export_too_large", fmt.Sprintf("these %s would make a file over %d MiB, so nothing was sent; choose a shorter period or a smaller format", what, limit>>20))
		return
	}
	fail(w, 503, "unavailable", "an event did not pass its integrity check, so nothing was sent; see the verification of stored evidence")
}

type sizedFile interface {
	Size() int64
	WriteTo(io.Writer) (int64, error)
}

// sendFile writes a prepared file in parts. A client that stops reading loses
// the connection and does not keep the export slot.
func sendFile(w http.ResponseWriter, file sizedFile, contentType, name string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(file.Size(), 10))
	out := &pacedWriter{w: w, control: http.NewResponseController(w), end: time.Now().Add(exportTime), part: make([]byte, 0, exportChunk)}
	w.WriteHeader(200)
	if _, err := file.WriteTo(out); err == nil {
		_ = out.flush()
	}
}

type pacedWriter struct {
	w       io.Writer
	control *http.ResponseController
	end     time.Time
	part    []byte
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	written := len(b)
	for len(b) > 0 {
		n := copy(p.part[len(p.part):cap(p.part)], b)
		p.part, b = p.part[:len(p.part)+n], b[n:]
		if len(p.part) == cap(p.part) {
			if err := p.flush(); err != nil {
				return 0, err
			}
		}
	}
	return written, nil
}

func (p *pacedWriter) flush() error {
	deadline := time.Now().Add(exportStall)
	if deadline.After(p.end) {
		deadline = p.end
	}
	// Writers without deadlines, as in tests, have nothing that can stall.
	if err := p.control.SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	_, err := p.w.Write(p.part)
	p.part = p.part[:0]
	return err
}

// selection is the evidence one export covers.
type selection struct {
	snapshot evidenceindex.Snapshot
	events   []evidenceindex.Summary
	// remembered are addresses of the scope whose events are not all at hand;
	// undecided counts those that a filter could not be applied to.
	remembered []visitormemory.Period
	undecided  int
	// title names the scope in fixed words, filters the filters in canonical
	// form.
	title, filters             string
	eventPeriod, addressPeriod evidenceview.Period
	// evidence is set for an investigation: its events come from kept copies
	// and the whole index, not from the bounded analysis sample.
	evidence *investigations.Evidence
}

func (e selection) addresses() indicatorexport.Input {
	in := indicatorexport.Input{Events: e.events, Scope: indicatorexport.Scope{
		Title: e.title, Since: e.addressPeriod.CoversSince, Complete: e.addressPeriod.Complete, Missing: e.addressPeriod.Note,
	}}
	for _, p := range e.remembered {
		in.Remembered = append(in.Remembered, indicatorexport.Remembered{Source: p.Source, FirstSeen: p.FirstSeen, LastSeen: p.LastSeen, Events: p.Events, RuleIDs: p.RuleIDs})
	}
	return in
}

// notice is what an event file says when it lacks part of its scope, or nil.
func (e selection) notice() *eventexport.Notice {
	p := e.eventPeriod
	if p.Complete {
		return nil
	}
	at, _ := time.Parse(time.RFC3339Nano, p.CoversSince)
	if at.IsZero() && len(e.events) > 0 {
		at = evidenceview.Time(e.events[0])
		for _, event := range e.events {
			if t := evidenceview.Time(event); t.Before(at) {
				at = t
			}
		}
	}
	if at.IsZero() {
		at = time.Unix(0, 0)
	}
	return &eventexport.Notice{Time: at, Reason: p.LimitedBy, Text: fmt.Sprintf("Asked for: %s. %s", e.title, p.Note)}
}

// detail is the audit trail's account of what left the console.
func (e selection) detail(format string, items int, period evidenceview.Period) string {
	out := fmt.Sprintf("format=%s items=%d complete=%t", format, items, period.Complete)
	if e.filters != "" {
		out += " " + e.filters
	}
	return out
}

// setHeaders discloses the bounds behind a file, the period it covers and, for
// an investigation, how many attached events it could not include.
func (e selection) setHeaders(w http.ResponseWriter, period evidenceview.Period) {
	setBoundsHeaders(w, e.snapshot)
	w.Header().Set("X-AegisMesh-Scope", e.title)
	w.Header().Set("X-AegisMesh-Complete", strconv.FormatBool(period.Complete))
	w.Header().Set("X-AegisMesh-Covers-Since", period.CoversSince)
	w.Header().Set("X-AegisMesh-Limited-By", period.LimitedBy)
	w.Header().Set("X-AegisMesh-Undecided-Addresses", strconv.Itoa(e.undecided))
	if e.evidence != nil {
		w.Header().Set("X-AegisMesh-Case-Events", strconv.Itoa(len(e.evidence.Items)))
		w.Header().Set("X-AegisMesh-Case-Kept-Events", strconv.Itoa(e.evidence.Counts.Kept))
		w.Header().Set("X-AegisMesh-Case-Unavailable-Events", strconv.Itoa(e.evidence.Unavailable()))
	}
}

// Codes of evidenceview.Period.LimitedBy that only exports have.
const (
	limitVisitEvents = "visit_start_not_at_hand"
	limitCaseEvents  = "case_events_unavailable"
	limitUndecided   = "older_visits_not_comparable"
)

// records resolves the selected events to stored envelopes.
func (s *Server) records(e selection) ([]event.OriginEnvelope, error) {
	if e.evidence == nil {
		return s.index.ExportEvidence(e.events)
	}
	out := make([]event.OriginEnvelope, 0, len(e.events))
	for _, summary := range e.events {
		envelope, ok := e.evidence.Envelopes[summary.ID]
		if !ok {
			return nil, evidenceindex.ErrQuery
		}
		out = append(out, event.OriginEnvelope{Envelope: envelope})
	}
	return out, nil
}

func (s *Server) exportScope(w http.ResponseWriter, r *http.Request) (selection, bool) {
	values := r.URL.Query()
	analysis := s.analysis()
	now := time.Now().UTC()
	out := selection{snapshot: analysis.snapshot, events: []evidenceindex.Summary{}}
	stats := analysis.snapshot.Index
	// Without a window a scope is everything retained of one thing.
	out.eventPeriod, out.addressPeriod = eventPeriod(stats, time.Time{}, now), s.addressPeriod(time.Time{}, now)
	refuse := func(status int, code, message string) (selection, bool) {
		fail(w, status, code, message)
		return selection{}, false
	}
	switch {
	case values.Get("session") != "":
		id := values.Get("session")
		if !evidenceindex.ValidID(id) {
			return refuse(400, "invalid_argument", "session is not a visit id")
		}
		sessions := analysis.Sessions()
		at := slices.IndexFunc(sessions, func(v evidenceview.Session) bool { return v.ID == id })
		if at < 0 {
			return refuse(404, "not_found", "session is no longer indexed")
		}
		visit := &sessions[at]
		out.events, out.title = visit.Events, "one visit"
		out.eventPeriod = visitPeriod(visit, stats)
		out.addressPeriod = out.eventPeriod
	case values.Get("investigation") != "":
		_, evidence, err := s.cases.Detail(values.Get("investigation"), true)
		if err != nil {
			s.caseError(w, err)
			return selection{}, false
		}
		out.events, out.evidence, out.title = evidence.Summaries, &evidence, "the events attached to one case"
		out.eventPeriod = evidenceview.Period{Until: evidenceview.Stamp(now), Complete: true}
		if missing := evidence.Unavailable(); missing > 0 {
			out.eventPeriod = evidenceview.Period{Until: evidenceview.Stamp(now), LimitedBy: limitCaseEvents,
				Note: fmt.Sprintf("%d of %d attached events are missing: they have no kept copy and can no longer be opened.", missing, len(evidence.Items))}
		}
		out.addressPeriod = out.eventPeriod
	case values.Get("campaign") != "":
		id := values.Get("campaign")
		if !campaignIDPattern.MatchString(id) {
			return refuse(400, "invalid_argument", "campaign is not a campaign id")
		}
		out.title = "the visits of one campaign"
		campaigns := analysis.Campaigns().Campaigns
		s.remember(analysis)
		_, known := s.memory.Campaigns().Get(id)
		if at := slices.IndexFunc(campaigns, func(c evidenceview.Campaign) bool { return c.ID == id }); at >= 0 {
			out.events = campaigns[at].Events()
		} else if !known {
			return refuse(404, "not_found", "campaign is neither in the retained analysis sample nor remembered")
		}
		if known && !out.eventPeriod.Complete {
			out.remembered = s.memory.Whose(id)
		}
	case values.Get("source") != "":
		source := values.Get("source")
		out.title = "one address"
		for _, e := range out.snapshot.Events {
			if e.Source == source {
				out.events = append(out.events, e)
			}
		}
		if about := s.memory.About([]string{source})[0]; about != nil {
			oldest, _ := time.Parse(time.RFC3339Nano, stats.Oldest)
			if first, _ := time.Parse(time.RFC3339Nano, about.FirstSeen); !out.eventPeriod.Complete && first.After(oldest) && about.Events == len(out.events) {
				// Every event counted of it is at hand, so nothing is missing for as
				// long as the memory reaches.
				out.eventPeriod = out.addressPeriod
			} else if !out.eventPeriod.Complete {
				out.remembered = []visitormemory.Period{{Source: source, FirstSeen: about.FirstSeen, LastSeen: about.LastSeen, Events: about.Events, RuleIDs: about.RuleIDs}}
			}
		}
	default:
		window := values.Get("window")
		duration, _, err := evidenceindex.Window(window)
		if err != nil {
			return refuse(400, "invalid_argument", "window must be 1h, 24h or 7d")
		}
		keep, filters, err := visitFilter(values)
		if err != nil {
			return refuse(400, "invalid_argument", "severity, reading, rule or group is not a known value")
		}
		s.windowScope(&out, analysis, window, now.Add(-duration), now, keep, filters != "", values.Get("group"))
		out.filters = strings.TrimPrefix(filters, "|")
		if words := filterWords(values); words != "" {
			out.title = "visits of the last " + window + " with " + words
		}
	}
	return out, true
}

// windowScope selects everything of a window or, with filters, the visits of
// the window that the visit list shows for the same filters.
func (s *Server) windowScope(out *selection, analysis *analysisResult, window string, from, now time.Time, keep func(*evidenceview.Session) bool, filtered bool, group string) {
	in := func(e evidenceindex.Summary) bool {
		at := evidenceview.Time(e)
		return !at.Before(from) && !at.After(now)
	}
	out.title = "the last " + window
	out.eventPeriod, out.addressPeriod = eventPeriod(analysis.snapshot.Index, from, now), s.addressPeriod(from, now)
	complete := out.eventPeriod.Complete
	if !filtered {
		for _, e := range out.snapshot.Events {
			if in(e) {
				out.events = append(out.events, e)
			}
		}
		if !complete {
			for _, a := range s.windowAddresses(from, now) {
				if a.remembered != nil {
					out.remembered = append(out.remembered, *a.remembered)
				}
			}
		}
		return
	}
	sessions := analysis.Sessions()
	for i := range sessions {
		if !sessions[i].InWindow(from, now) || !keep(&sessions[i]) {
			continue
		}
		for _, e := range sessions[i].Events {
			if in(e) {
				out.events = append(out.events, e)
			}
		}
	}
	if complete {
		return
	}
	oldest, _ := time.Parse(time.RFC3339Nano, analysis.snapshot.Index.Oldest)
	s.remember(analysis)
	if group == evidenceview.GroupCanaryTouched {
		// Decoy tool calls are not part of what is remembered of a visit.
		out.addressPeriod = out.eventPeriod
		return
	}
	remembered, undecided := s.memory.Between(from, now, oldest, keep)
	atHand := map[string]bool{}
	for _, e := range out.events {
		atHand[e.Source] = true
	}
	out.remembered = remembered
	out.undecided = len(slices.DeleteFunc(undecided, func(source string) bool { return atHand[source] }))
	if out.undecided > 0 && out.addressPeriod.Complete {
		out.addressPeriod.Complete, out.addressPeriod.LimitedBy = false, limitUndecided
		out.addressPeriod.Note = fmt.Sprintf("%d addresses are left out because their older visits are no longer known one by one: whether they match cannot be told.", out.undecided)
	}
}

// filterWords describes validated filters in words; every value is from a fixed
// vocabulary.
func filterWords(values url.Values) string {
	parts := []string{}
	if v := values.Get("severity"); v != "" {
		parts = append(parts, "severity "+v+" or above")
	}
	for _, key := range []string{"reading", "rule", "group"} {
		if v := values.Get(key); v != "" {
			parts = append(parts, key+" "+v)
		}
	}
	return strings.Join(parts, ", ")
}

// visitPeriod says whether the first events of a visit are still at hand: the
// index may have dropped some just before the oldest event it has.
func visitPeriod(visit *evidenceview.Session, stats evidenceindex.Stats) evidenceview.Period {
	first := evidenceview.Time(visit.Events[0])
	oldest, _ := time.Parse(time.RFC3339Nano, stats.Oldest)
	if stats.History == "complete" || first.Sub(oldest) > evidenceview.IdleGap {
		return evidenceview.Period{Since: visit.FirstSeen, Until: visit.LastSeen, CoversSince: visit.FirstSeen, Complete: true}
	}
	return evidenceview.Period{Since: visit.FirstSeen, Until: visit.LastSeen, CoversSince: visit.FirstSeen, LimitedBy: limitVisitEvents,
		Note: "The visit may have begun earlier: " + "its first events can no longer be opened in the console" + "."}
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

// validExportScope accepts exactly one scope, and filters only for a window.
func validExportScope(values map[string][]string) bool {
	count := 0
	for _, key := range exportScopes {
		if v, ok := values[key]; ok {
			if len(v) != 1 || v[0] == "" {
				return false
			}
			count++
		}
	}
	if _, window := values["window"]; !window {
		for _, key := range exportFilters {
			if _, ok := values[key]; ok {
				return false
			}
		}
	}
	source := ""
	if len(values["source"]) > 0 {
		source = values["source"][0]
	}
	return count == 1 && len(source) <= 255 && utf8.ValidString(source)
}
