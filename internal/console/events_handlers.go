package console

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

func (s *Server) events(w http.ResponseWriter, r *http.Request, _ caller) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		invalid(w)
		return
	}

	filter, err := evidenceindex.ParseFilter(values)
	if err != nil {
		invalid(w)
		return
	}

	filter.CursorScope = "events"
	page, err := s.index.Query(filter)
	if err != nil {
		invalid(w)
		return
	}

	send(w, 200, page)
}

type foundEvent struct {
	summary  evidenceindex.Summary
	envelope event.Envelope
	findings []evidenceindex.Finding
	related  []evidenceindex.Summary
	source   string
}

// findEvent reads an event from the index or, for a local event that left it,
// from a copy kept with an investigation of this tenant. Like the index lookup,
// an unscoped id prefers the local event over a forwarded one with the same id.
func (s *Server) findEvent(id, node string) (foundEvent, string) {
	fromIndex := func(node string) (foundEvent, bool) {
		out := foundEvent{source: "index"}
		var ok bool
		out.summary, out.envelope, out.findings, out.related, ok = s.index.GetNode(id, node)
		return out, ok
	}
	if node != "" && node != "local" {
		if out, ok := fromIndex(node); ok {
			return out, investigations.StateIndexed
		}
		return foundEvent{}, investigations.StateGone
	}
	if out, ok := fromIndex("local"); ok {
		return out, investigations.StateIndexed
	}
	envelope, held, ok := s.cases.KeptEvent(id)
	if ok {
		out := foundEvent{envelope: envelope, source: "investigation"}
		var relatedIDs []string
		out.summary, out.findings, relatedIDs = evidenceindex.Project(envelope)
		out.related, _ = s.index.LocalSummaries(relatedIDs)
		return out, investigations.StateKept
	}
	if held {
		return foundEvent{}, investigations.StateAltered
	}
	if out, ok := fromIndex(node); ok {
		return out, investigations.StateIndexed
	}
	return foundEvent{}, investigations.StateGone
}

func (s *Server) eventDetail(w http.ResponseWriter, r *http.Request, credentials caller) {
	id := r.PathValue("id")
	if !evidenceindex.ValidID(id) {
		invalid(w)
		return
	}

	values, valid := query(w, r, "node")
	if !valid {
		return
	}
	node := values.Get("node")
	if node != "" && node != "local" && !evidenceindex.ValidID(node) {
		invalid(w)
		return
	}
	found, state := s.findEvent(id, node)
	switch state {
	case investigations.StateGone:
		fail(w, 404, "not_found", "event is neither indexed nor kept with an investigation")
		return
	case investigations.StateAltered:
		// Failed reads of tampered copies are worth a trace of their own.
		if s.record(r, credentials.session.Principal, "event.read", "local:"+id, "error") != nil {
			fail(w, 503, "unavailable", "audit trail is unavailable")
			return
		}
		fail(w, 409, "evidence_altered", "the copy kept with an investigation is missing or no longer matches the hash recorded with it")
		return
	}
	summary, envelope, findings, related := found.summary, found.envelope, found.findings, found.related

	verified := envelope.VerifyIntegrity() == nil
	errText := ""
	if !verified {
		errText = "observation payload hash mismatch"
	}

	cases := []investigations.Link{}
	// Legacy annotations store bare IDs; remote collisions must not inherit local links.
	if summary.Node == nil {
		cases = s.cases.Linked(id)
	}

	integrity := map[string]any{"verified": verified, "algorithm": "sha256", "error": errText}
	if summary.Node != nil {
		integrity["scope"] = "hub_payload_hash_consistency"
		integrity["description"] = "Verified on the hub against the envelope payload hash; consistency, not provenance."
	}
	detail := map[string]any{
		"summary":        summary,
		"envelope":       envelope,
		"findings":       findings,
		"related":        related,
		"integrity":      integrity,
		"investigations": cases,
		// Where the envelope above was read from: index or investigation.
		"evidence_source": found.source,
	}
	detail["session_id"] = s.analysis().sessionOf(evidenceview.EventKey(summary))
	if summary.Node != nil {
		detail["node"] = summary.Node
	}
	if s.record(r, credentials.session.Principal, "event.read", evidenceview.EventKey(summary), "ok") != nil {
		fail(w, 503, "unavailable", "audit trail is unavailable")
		return
	}
	send(w, 200, detail)
}

// streamHeartbeat is the SSE heartbeat and credential re-check interval.
var streamHeartbeat = 15 * time.Second

// streamAuthorized re-checks a long-lived stream's credential. Cookie sessions
// must still exist (revocation, idle and absolute expiry included). Managed
// bearer keys must still be usable and still belong to this tenant;
// config-file tokens cannot change while the process runs. In every case the
// principal's role must still grant evidence.read, so removing that
// permission from a custom role ends its open streams.
func (s *Server) streamAuthorized(credentials caller) bool {
	principal, ok := s.streamPrincipal(credentials)
	return ok && s.grants(principal).has(permission.EvidenceRead)
}

// streamPrincipal re-resolves a long-lived stream's principal: the cookie
// session must still exist, and a managed bearer key must still be usable
// and still belong to this tenant. Config-file tokens cannot change while the
// process runs. Callers check permissions on the returned principal.
func (s *Server) streamPrincipal(credentials caller) (auth.Principal, bool) {
	principal := credentials.session.Principal
	if credentials.cookie {
		session, ok := s.auth.Peek(credentials.id)
		return session.Principal, ok
	}
	if principal.Source != auth.SourceManaged {
		return principal, true
	}
	current, _, ok := s.accounts.Verify(principal.ID, principal.KeyID)
	return current, ok && slices.Contains(current.Tenants, s.tenantID)
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, valid := query(w, r, "node")
	if !valid {
		return
	}
	filter, err := evidenceindex.ParseFilter(values)
	if err != nil {
		invalid(w)
		return
	}

	select {
	case s.streams <- struct{}{}:
		defer func() {
			<-s.streams
		}()
	default:
		fail(w, 503, "unavailable", "16 concurrent streams maximum")
		return
	}

	observations, cancel, ok := s.index.SubscribeEncoded()
	if !ok {
		fail(w, 503, "unavailable", "stream capacity reached")
		return
	}

	defer cancel()

	s.clients.Add(1)
	defer s.clients.Add(-1)

	controller := http.NewResponseController(w)
	if controller.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
		fail(w, 503, "unavailable", "stream deadlines unavailable")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	if controller.Flush() != nil {
		return
	}

	heartbeat := time.NewTicker(streamHeartbeat)
	defer heartbeat.Stop()

	var expired <-chan time.Time
	var timer *time.Timer
	switch {
	case credentials.cookie:
		timer = time.NewTimer(time.Until(credentials.session.ExpiresAt))
	case !credentials.expires.IsZero():
		// Managed bearer keys end the stream at the key's own expiry.
		timer = time.NewTimer(time.Until(credentials.expires))
	}
	if timer != nil {
		defer timer.Stop()
		expired = timer.C
	}

	write := func(kind string, value any) bool {
		body, observation := json.Marshal(value)
		if observation != nil {
			return false
		}
		if controller.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
			return false
		}
		if _, observation = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, body); observation != nil {
			return false
		}
		return controller.Flush() == nil
	}

	for {
		select {
		case <-s.done:
			return
		case <-r.Context().Done():
			return
		case <-expired:
			return
		case observation, ok := <-observations:
			if !ok {
				return
			}
			if !s.streamAuthorized(credentials) {
				return
			}
			if !observation.Matches(filter) {
				continue
			}
			if controller.SetWriteDeadline(time.Now().Add(5*time.Second)) != nil {
				return
			}
			if _, err := observation.WriteTo(w); err != nil {
				return
			}
			if controller.Flush() != nil {
				return
			}
		case tick := <-heartbeat.C:
			if !s.streamAuthorized(credentials) {
				return
			}
			if !write("heartbeat", map[string]string{"time": tick.UTC().Format(time.RFC3339Nano)}) {
				return
			}
		}
	}
}
