package console

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// deletionCheckTime bounds the search for other copies. What was not reached by
// then is reported as unconfirmed.
const deletionCheckTime = 5 * time.Second

// CaseDeletion is the GET /api/v1/investigations/{id}/deletion body: what
// deleting the case would destroy, found out when it is asked for.
type CaseDeletion struct {
	ID string `json:"id"`
	// AsOf is when the search ended. Retention or another deletion can remove a
	// copy after that.
	AsOf     string `json:"as_of"`
	Archived bool   `json:"archived"`
	Notes    int    `json:"notes"`
	Events   int    `json:"events"`
	// VisitorEvents and ToolSignals split the events that can still be read.
	VisitorEvents int `json:"visitor_events"`
	ToolSignals   int `json:"tool_signals"`
	// KeptEvents = AlsoElsewhere + OnlyHere + Unconfirmed.
	KeptEvents    int `json:"kept_events"`
	AlsoElsewhere int `json:"also_elsewhere"`
	OnlyHere      int `json:"only_here"`
	Unconfirmed   int `json:"unconfirmed"`
	// OnlyHereIDs and UnconfirmedIDs name the events.
	OnlyHereIDs    []string `json:"only_here_ids"`
	UnconfirmedIDs []string `json:"unconfirmed_ids"`
	// Note says the same in a sentence.
	Note string `json:"note"`
}

func (s *Server) caseDeletion(w http.ResponseWriter, r *http.Request, credentials caller) {
	if _, ok := query(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	investigation, evidence, err := s.cases.Detail(id, false)
	if err != nil {
		s.caseError(w, err)
		return
	}
	leave, refused := s.checking.enter(r.Context(), s.tenantID, credentials.session.Principal.ID)
	if refused != nil {
		refused.send(w)
		return
	}
	defer leave()
	ctx, cancel := context.WithTimeout(r.Context(), deletionCheckTime)
	defer cancel()
	copies, err := s.cases.Copies(ctx, id)
	if err != nil {
		s.caseError(w, err)
		return
	}
	summary := summarizeCase(evidence)
	send(w, 200, CaseDeletion{
		VisitorEvents: summary.VisitorEvents, ToolSignals: summary.ToolSignals,
		ID: id, AsOf: evidenceview.Stamp(s.now()), Archived: investigation.Archived(), Notes: len(investigation.Notes), Events: len(investigation.EventIDs),
		KeptEvents: copies.Kept, AlsoElsewhere: copies.Elsewhere, OnlyHere: len(copies.OnlyHere), Unconfirmed: len(copies.Unconfirmed),
		OnlyHereIDs: copies.OnlyHere, UnconfirmedIDs: copies.Unconfirmed, Note: deletionNote(copies),
	})
}

func deletionNote(c investigations.Copies) string {
	events := func(n int) string {
		if n == 1 {
			return "1 event"
		}
		return fmt.Sprintf("%d events", n)
	}
	if c.Kept == 0 {
		return "This case keeps no copy of any event, so deleting it destroys no evidence."
	}
	out := []string{}
	if n := len(c.OnlyHere); n > 0 {
		out = append(out, fmt.Sprintf("This case has the only copy left of %s. Deleting the case destroys it for good.", events(n)))
	}
	if n := len(c.Unconfirmed); n > 0 {
		out = append(out, fmt.Sprintf("For %s it could not be confirmed that another copy exists. Treat this one as the only copy.", events(n)))
	}
	if n := c.Elsewhere; n > 0 {
		out = append(out, fmt.Sprintf("An identical copy of %s was found in the stored evidence or in another case. Copies in the stored evidence last until retention removes them.", events(n)))
	}
	return strings.Join(out, " ")
}

// deletedCase describes a deleted case in the audit trail, which outlives it:
// where it came from, when it was opened, how it stood and what period and
// severity its events had. Only words the console wrote itself are kept. The
// title and the notes are operator text that may hold anything, and an address
// is personal data that nobody could remove from the trail again, so neither
// is. The visit or campaign id leads to the addresses while they are known.
func deletedCase(released investigations.Released, investigation investigations.Investigation, summary caseSummary) string {
	parts := []string{fmt.Sprintf("events=%d signals=%d kept_events=%d kept_bytes=%d notes=%d", released.Events, summary.ToolSignals, released.KeptEvents, released.KeptBytes, released.Notes)}
	if investigation.Origin != nil {
		parts = append(parts, fmt.Sprintf("origin=%s:%s", investigation.Origin.Kind, investigation.Origin.ID))
	}
	parts = append(parts, "created="+minute(&investigation.CreatedAt), "status="+investigation.Status, "priority="+investigation.Priority)
	if summary.FirstSeen != nil && summary.LastSeen != nil {
		parts = append(parts, "severity="+severityText(summary.MaxSeverity), "first_event="+minute(summary.FirstSeen), "last_event="+minute(summary.LastSeen))
	}
	out := parts[0]
	for _, part := range parts[1:] {
		if len(out)+1+len(part) > maxAuditDetail {
			break
		}
		out += " " + part
	}
	return out
}

// maxAuditDetail is what one audit record accepts.
const maxAuditDetail = 256

func minute(value *string) string {
	at, err := time.Parse(time.RFC3339Nano, *value)
	if err != nil {
		return "unknown"
	}
	return at.UTC().Format("2006-01-02T15:04Z")
}
