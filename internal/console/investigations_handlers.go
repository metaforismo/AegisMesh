package console

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/metaforismo/aegismesh/internal/console/accounts"
	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/console/notifications"
	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// caseSummary is computed from the attached events that can still be read, kept
// or indexed; it is never persisted.
type caseSummary struct {
	// VisitorEvents and ToolSignals split the events that can be read into what
	// visitors did and what AegisMesh concluded from it.
	VisitorEvents int `json:"visitor_events"`
	ToolSignals   int `json:"tool_signals"`

	Sources     int      `json:"sources"`
	Sensors     []string `json:"sensors"`
	FirstSeen   *string  `json:"first_seen"`
	LastSeen    *string  `json:"last_seen"`
	MaxSeverity string   `json:"max_severity"`
	RuleIDs     []string `json:"rule_ids"`
	// IndexedEvents counts attached events the index holds, kept or not;
	// MissingEvents counts attached events that cannot be read at all.
	IndexedEvents int `json:"indexed_events"`
	MissingEvents int `json:"missing_events"`
	// The four states of evidence[] below; they add up to the attached events.
	KeptEvents        int `json:"kept_events"`
	IndexedOnlyEvents int `json:"indexed_only_events"`
	GoneEvents        int `json:"gone_events"`
	AlteredEvents     int `json:"altered_events"`
}

type investigationDetail struct {
	investigations.Investigation
	Notes    []investigations.Note     `json:"notes"`
	Events   []evidenceindex.Summary   `json:"events"`
	Activity []investigations.Activity `json:"activity"`
	Summary  caseSummary               `json:"summary"`
	// Evidence says for each attached event whether it is kept, only in the
	// index, gone or altered.
	Evidence []investigations.Attached `json:"evidence"`
	// Visit is the visit the case is about, or null: see caseVisit.
	Visit *CaseVisit `json:"visit"`
	// NextSteps says what to check, in order.
	NextSteps []CaseStep `json:"next_steps"`
}

type investigationItem struct {
	investigations.Investigation
	EventCount int `json:"event_count"`
	// VisitorEvents and ToolSignals split EventCount; what they leave could not
	// be read when the case was last looked at.
	VisitorEvents int    `json:"visitor_events"`
	ToolSignals   int    `json:"tool_signals"`
	MaxSeverity   string `json:"max_severity"`
	// From the case record; a listing does not open and verify the copies.
	KeptEvents        int `json:"kept_events"`
	IndexedOnlyEvents int `json:"indexed_only_events"`
	GoneEvents        int `json:"gone_events"`
}

func summarizeCase(evidence investigations.Evidence) caseSummary {
	events, counts := evidence.Summaries, evidence.Counts
	out := caseSummary{Sensors: []string{}, RuleIDs: []string{},
		IndexedEvents: counts.InIndex, MissingEvents: evidence.Unavailable(),
		KeptEvents: counts.Kept, IndexedOnlyEvents: counts.Indexed, GoneEvents: counts.Gone, AlteredEvents: counts.Altered}
	out.ToolSignals = evidenceview.Signals(events)
	out.VisitorEvents = len(events) - out.ToolSignals
	sources, sensors, rules := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range events {
		if e.Source != "" {
			sources[e.Source] = true
		}
		sensors[e.Sensor.ID] = true
		for _, id := range e.RuleIDs {
			rules[id] = true
		}
		if evidenceindex.Rank(e.Severity) > evidenceindex.Rank(out.MaxSeverity) {
			out.MaxSeverity = e.Severity
		}
	}
	out.Sources = len(sources)
	for id := range sensors {
		out.Sensors = append(out.Sensors, id)
	}
	for id := range rules {
		out.RuleIDs = append(out.RuleIDs, id)
	}
	sort.Strings(out.Sensors)
	sort.Strings(out.RuleIDs)
	if len(events) > 0 {
		// Events are newest first.
		first, last := events[len(events)-1].Time, events[0].Time
		out.FirstSeen, out.LastSeen = &first, &last
	}
	return out
}

func (s *Server) caseDetail(investigation investigations.Investigation, evidence investigations.Evidence, credentials caller) investigationDetail {
	activity := investigation.Activity
	if activity == nil {
		activity = []investigations.Activity{}
	}
	summary := summarizeCase(evidence)
	return investigationDetail{
		Investigation: investigation,
		Notes:         append([]investigations.Note{}, investigation.Notes...),
		Events:        evidence.Summaries,
		Activity:      append([]investigations.Activity{}, activity...),
		Summary:       summary,
		Evidence:      evidence.Items,
		Visit:         s.caseVisit(investigation, evidence, credentials),
		NextSteps:     caseSteps(summary.RuleIDs),
	}
}

func (s *Server) listCases(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, "status", "assignee", "archived")
	if !ok {
		return
	}

	status := values.Get("status")
	if status != "" && status != "open" && status != "monitoring" && status != "closed" {
		invalid(w)
		return
	}
	archived := false
	switch values.Get("archived") {
	case "", "false":
	case "true":
		archived = true
	default:
		invalid(w)
		return
	}
	var assignee *string
	switch value := values.Get("assignee"); {
	case !values.Has("assignee"):
	case value == "me":
		assignee = &credentials.session.Principal.ID
	case value == "none":
		empty := ""
		assignee = &empty
	case accounts.ValidPrincipalID(value):
		assignee = &value
	default:
		invalid(w)
		return
	}

	items := []investigationItem{}
	s.caseFacts.mu.Lock()
	defer s.caseFacts.mu.Unlock()
	for _, listed := range s.cases.Select(investigations.Selection{Status: status, Assignee: assignee, Archived: archived}) {
		summaries, _ := s.index.LocalSummaries(listed.EventIDs)
		item := investigationItem{Investigation: listed.Investigation, EventCount: len(listed.EventIDs),
			MaxSeverity: listed.KeptSeverity, KeptEvents: len(listed.Kept)}
		kept := map[string]bool{}
		for _, id := range listed.Kept {
			kept[id] = true
		}
		for _, e := range summaries {
			if !kept[e.ID] {
				item.IndexedOnlyEvents++
			}
			if evidenceindex.Rank(e.Severity) > evidenceindex.Rank(item.MaxSeverity) {
				item.MaxSeverity = e.Severity
			}
		}
		if facts, ok := s.factsOf(listed.ID, listed.UpdatedAt); ok {
			item.VisitorEvents, item.ToolSignals = facts.visitorEvents, facts.toolSignals
			if evidenceindex.Rank(facts.severity) > evidenceindex.Rank(item.MaxSeverity) {
				item.MaxSeverity = facts.severity
			}
		}
		item.GoneEvents = item.EventCount - item.KeptEvents - item.IndexedOnlyEvents
		items = append(items, item)
	}
	send(w, 200, map[string]any{"investigations": items})
}

func (s *Server) getCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	investigation, evidence, err := s.cases.Detail(r.PathValue("id"), false)
	if err != nil {
		s.caseError(w, err)
		return
	}

	send(w, 200, s.caseDetail(investigation, evidence, credentials))
}

func (s *Server) caseError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, investigations.ErrInvalid):
		fail(w, 400, "invalid_argument", "invalid investigation fields")
	case errors.Is(err, investigations.ErrNotFound):
		fail(w, 404, "not_found", "investigation not found")
	case errors.Is(err, investigations.ErrArchived):
		fail(w, 409, "archived", "the investigation is archived and read-only; restore it to change it")
	case errors.Is(err, investigations.ErrLastCopy):
		fail(w, 403, "last_copy", "no other lasting copy of this event could be confirmed in the stored evidence or in another investigation; "+
			"detaching would destroy it and needs investigations.delete")
	case errors.Is(err, investigations.ErrNotArchived):
		fail(w, 409, "not_archived", "archive the investigation before deleting it")
	case errors.Is(err, investigations.ErrActiveLimit):
		fail(w, 409, "conflict", fmt.Sprintf("%d active investigations maximum; archive one to make room", investigations.MaxInvestigations))
	case errors.Is(err, investigations.ErrArchivedLimit):
		fail(w, 409, "conflict", fmt.Sprintf("%d archived investigations maximum; delete one to make room", investigations.MaxArchived))
	case errors.Is(err, investigations.ErrCopyLeft):
		fail(w, 503, "unavailable", "the change was saved, but a stored evidence copy could not be removed from disk; "+
			"a detach can be repeated, a deletion finishes at the next start")
	case errors.Is(err, investigations.ErrLimit):
		fail(w, 409, "conflict", "investigation quota reached")
	default:
		fail(w, 503, "unavailable", "investigation state could not be persisted")
	}
}

func (s *Server) caseResult(
	w http.ResponseWriter,
	r *http.Request,
	credentials caller,
	investigation investigations.Investigation,
	err error,
	action string,
	status int,
) {
	s.caseResultDetail(w, r, credentials, investigation, err, action, "", status)
}

func (s *Server) caseResultDetail(
	w http.ResponseWriter, r *http.Request, credentials caller, investigation investigations.Investigation,
	err error, action, detail string, status int,
) {
	if err != nil {
		if s.recordDetail(r, credentials.session.Principal, action, "", "error", detail) != nil {
			fail(w, 503, "unavailable", "audit trail is unavailable")
			return
		}
		s.caseError(w, err)
		return
	}

	if s.recordDetail(r, credentials.session.Principal, action, investigation.ID, "ok", detail) != nil {
		fail(w, 503, "unavailable", "state saved but audit append failed; inspect state before retrying")
		return
	}

	s.sendCase(w, credentials, investigation.ID, status)
}

func (s *Server) sendCase(w http.ResponseWriter, credentials caller, id string, status int) {
	current, evidence, err := s.cases.Detail(id, false)
	if err != nil {
		s.caseError(w, err)
		return
	}
	send(w, status, s.caseDetail(current, evidence, credentials))
}

func actorOf(credentials caller) investigations.Actor {
	principal := credentials.session.Principal
	return investigations.Actor{ID: principal.ID, Name: principal.Name}
}

func (s *Server) createCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	var body investigations.Create
	if !strictBody(w, r, &body) {
		return
	}

	investigation, err := s.cases.CreateBy(body, actorOf(credentials), nil)
	s.caseResult(w, r, credentials, investigation, err, "investigation.create", 201)
}

// principalInfo is the assignment projection of one principal of any source.
type principalInfo struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	role    string   `json:"-"`
	Tenants []string `json:"-"`
	active  bool
}

// principals lists config operators, managed accounts and OIDC identities.
func (s *Server) principals() []principalInfo {
	out := []principalInfo{}
	for _, operator := range s.auth.Operators() {
		out = append(out, principalInfo{ID: operator.ID, Name: operator.Name, Kind: "person", role: operator.Role,
			Tenants: operator.Tenants, active: s.cfg.TokenEnabled()})
	}
	for _, account := range s.accounts.List() {
		out = append(out, principalInfo{ID: account.ID, Name: account.Name, Kind: account.Kind, role: account.Role,
			Tenants: account.Tenants, active: account.Status == accounts.StatusActive})
	}
	for _, identity := range s.accounts.Identities() {
		out = append(out, principalInfo{ID: identity.ID, Name: identity.Name, Kind: "person", role: identity.Role,
			Tenants: identity.Tenants, active: true})
	}
	return out
}

// assignable returns the active principals of this tenant whose role grants
// investigations.read, sorted by name.
func (s *Server) assignable() []principalInfo {
	out := []principalInfo{}
	for _, info := range s.principals() {
		if info.active && slices.Contains(info.Tenants, s.tenantID) &&
			s.grants(auth.Principal{Role: info.role}).has(permission.InvestigationsRead) {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Server) assignees(w http.ResponseWriter, r *http.Request, _ caller) {
	if _, ok := query(w, r); !ok {
		return
	}
	send(w, 200, map[string]any{"assignees": s.assignable()})
}

func (s *Server) patchCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	var body struct {
		Title    *string         `json:"title"`
		Status   *string         `json:"status"`
		Priority *string         `json:"priority"`
		Assignee json.RawMessage `json:"assignee"`
	}
	if !strictBody(w, r, &body) {
		return
	}
	patch := investigations.Patch{Title: body.Title, Status: body.Status, Priority: body.Priority}
	if body.Assignee != nil {
		var id *string
		if json.Unmarshal(body.Assignee, &id) != nil {
			invalid(w)
			return
		}
		patch.Assign = &investigations.Actor{}
		if id != nil {
			found := false
			for _, info := range s.assignable() {
				if info.ID == *id {
					patch.Assign, found = &investigations.Actor{ID: info.ID, Name: info.Name}, true
				}
			}
			if !found {
				if s.record(r, credentials.session.Principal, "investigation.assign", r.PathValue("id"), "denied") != nil {
					fail(w, 503, "unavailable", "audit trail is unavailable")
					return
				}
				fail(w, 400, "invalid_argument",
					"assignee must be an active principal of this tenant whose role grants investigations.read")
				return
			}
		}
	}

	investigation, changed, err := s.cases.PatchBy(r.PathValue("id"), patch, actorOf(credentials))
	if patch.Assign == nil {
		s.caseResultDetail(w, r, credentials, investigation, err, "investigation.update", changeDetail(changed, investigation, err), 200)
		return
	}
	// A patch that also changes other fields is audited as both actions.
	if patch.Title != nil || patch.Status != nil || patch.Priority != nil {
		outcome, target := "ok", investigation.ID
		if err != nil {
			outcome, target = "error", ""
		}
		if s.recordDetail(r, credentials.session.Principal, "investigation.update", target, outcome, changeDetail(changed, investigation, err)) != nil {
			fail(w, 503, "unavailable", "audit trail is unavailable")
			return
		}
	}
	assigned, detail := patch.Assign.ID, "assignee=none"
	if assigned != "" {
		detail = "assignee=" + assigned
	}
	// The new assignee (never the actor assigning to themselves) gets an
	// assignment notification in this tenant only.
	if err == nil && assigned != "" && assigned != changed.Assignee && assigned != credentials.session.Principal.ID {
		s.notify([]string{s.tenantID}, notifications.Assignment(assigned, investigation.ID, s.now().UTC()))
	}
	s.caseResultDetail(w, r, credentials, investigation, err, "investigation.assign", detail, 200)
}

// changeDetail says in the audit trail what a patch changed. Status and priority
// are from fixed vocabularies; a title is operator text, so only the fact is kept.
func changeDetail(changed investigations.Changed, now investigations.Investigation, err error) string {
	if err != nil {
		return "" // what was asked for need not be a known word
	}
	if len(changed.Fields) == 0 {
		return "fields=none"
	}
	out := "fields=" + strings.Join(changed.Fields, ",")
	if changed.Status != now.Status {
		out += " status=" + now.Status + " status_was=" + changed.Status
	}
	if changed.Priority != now.Priority {
		out += " priority=" + now.Priority + " priority_was=" + changed.Priority
	}
	return out
}

// noBody accepts an absent body or an empty JSON object.
func noBody(w http.ResponseWriter, r *http.Request) bool {
	if r.ContentLength == 0 {
		return true
	}
	return strictBody(w, r, &struct{}{})
}

func (s *Server) archiveCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	if !noBody(w, r) {
		return
	}
	change, action := s.cases.Archive, "investigation.archive"
	if strings.HasSuffix(r.URL.Path, "/restore") {
		change, action = s.cases.Restore, "investigation.restore"
	}
	investigation, err := change(r.PathValue("id"), actorOf(credentials))
	s.caseResult(w, r, credentials, investigation, err, action, 200)
}

var errAudit = errors.New("audit trail is unavailable")

// deleteCase permanently removes an archived investigation. The audit record
// (id and counts, never text) is appended first: without it nothing is deleted,
// and a removal that then fails adds a second record with outcome error.
func (s *Server) deleteCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	id := r.PathValue("id")
	detail := ""
	// An archived case is read-only, so this is what will be deleted.
	investigation, evidence, err := s.cases.Detail(id, false)
	if err != nil {
		evidence = investigations.Evidence{} // Delete says what is wrong
	}
	released, err := s.cases.Delete(id, func(released investigations.Released) error {
		detail = deletedCase(released, investigation, summarizeCase(evidence))
		if s.recordDetail(r, credentials.session.Principal, "investigation.delete", id, "ok", detail) != nil {
			return errAudit
		}
		return nil
	})
	if errors.Is(err, errAudit) {
		fail(w, 503, "unavailable", "audit trail is unavailable; nothing was deleted")
		return
	}
	if err != nil {
		target := id
		if errors.Is(err, investigations.ErrNotFound) {
			target = "" // an unknown id is request text, not a case
		}
		if s.recordDetail(r, credentials.session.Principal, "investigation.delete", target, "error", detail) != nil {
			fail(w, 503, "unavailable", "audit trail is unavailable")
			return
		}
		s.caseError(w, err)
		return
	}
	send(w, 200, map[string]any{"id": id, "deleted": true, "released": released})
}

func (s *Server) noteCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	var body struct {
		Text string `json:"text"`
	}

	if !strictBody(w, r, &body) {
		return
	}

	investigation, err := s.cases.NoteBy(r.PathValue("id"), body.Text, actorOf(credentials))
	s.caseResult(w, r, credentials, investigation, err, "investigation.note", 201)
}

func (s *Server) attachCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	investigation, err := s.cases.AttachBy(r.PathValue("id"), r.PathValue("event_id"), true, actorOf(credentials))
	s.caseResult(w, r, credentials, investigation, err, "investigation.attach", 200)
}

// detachCase needs investigations.write while a durable copy survives elsewhere.
// Dropping the last copy destroys evidence, like deleting a case, and needs the
// same permission. That is decided while the store holds its write lock, and a
// drop is audited before it happens.
func (s *Server) detachCase(w http.ResponseWriter, r *http.Request, credentials caller) {
	const action = "investigation.detach"
	id, eventID, principal := r.PathValue("id"), r.PathValue("event_id"), credentials.session.Principal
	detail := ""
	investigation, err := s.cases.Detach(id, eventID, actorOf(credentials), func(last bool) error {
		if last && !s.grants(principal).has(permission.InvestigationsDelete) {
			detail = fmt.Sprintf("event=%s dropped_copy=false last_copy=true", eventID)
			return investigations.ErrLastCopy
		}
		detail = fmt.Sprintf("event=%s dropped_copy=true last_copy=%t", eventID, last)
		if s.recordDetail(r, principal, action, id, "ok", detail) != nil {
			return errAudit
		}
		return nil
	})
	switch {
	case errors.Is(err, errAudit):
		fail(w, 503, "unavailable", "audit trail is unavailable; nothing was detached")
	case errors.Is(err, investigations.ErrLastCopy):
		if s.recordDetail(r, principal, action, id, "denied", detail) != nil {
			fail(w, 503, "unavailable", "audit trail is unavailable")
			return
		}
		s.caseError(w, err)
	case err != nil && detail != "":
		// The drop was audited as decided but did not complete.
		if s.recordDetail(r, principal, action, id, "error", detail) != nil {
			fail(w, 503, "unavailable", "audit trail is unavailable")
			return
		}
		s.caseError(w, err)
	case err == nil && detail != "":
		s.sendCase(w, credentials, investigation.ID, 200) // already audited
	default:
		s.caseResult(w, r, credentials, investigation, err, action, 200)
	}
}
