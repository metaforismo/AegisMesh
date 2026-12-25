package console

import (
	"bytes"
	"net/http"

	"github.com/metaforismo/aegismesh/internal/console/settings"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidencereport"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/recommend"
)

func (s *Server) sessionReport(w http.ResponseWriter, r *http.Request, credentials caller) {
	if _, ok := query(w, r); !ok {
		return
	}
	session, snapshot, ok := s.findAttackerSession(w, r.PathValue("id"))
	if !ok {
		return
	}
	s.writeReport(w, r, credentials, evidencereport.Input{
		Tenant: s.tenantID, Scope: "Session " + session.ID,
		Bounds: snapshot, Events: session.Events,
	}, s.index.LocalEvidence, "session.report", session.ID)
}

func (s *Server) investigationReport(w http.ResponseWriter, r *http.Request, credentials caller) {
	if _, ok := query(w, r); !ok {
		return
	}
	investigation, evidence, err := s.cases.Detail(r.PathValue("id"), true)
	if err != nil {
		s.caseError(w, err)
		return
	}
	kept := func(ids []string) ([]event.Envelope, int, error) {
		out, missing := []event.Envelope{}, 0
		for _, id := range ids {
			if envelope, ok := evidence.Envelopes[id]; ok {
				out = append(out, envelope)
			} else {
				missing++
			}
		}
		return out, missing, nil
	}
	s.writeReport(w, r, credentials, evidencereport.Input{
		Tenant: s.tenantID, Scope: "Investigation " + investigation.ID,
		Bounds: s.index.SharedAnalysis(), Events: evidence.Summaries,
		Investigation: &investigation, Evidence: evidence,
	}, kept, "investigation.report", investigation.ID)
}

func (s *Server) writeReport(w http.ResponseWriter, r *http.Request, credentials caller, input evidencereport.Input,
	envelopesOf func(ids []string) ([]event.Envelope, int, error), action, id string) {
	file, ok := s.startDownload(w, r, credentials)
	if !ok {
		return
	}
	defer file.close()
	input.Organization = s.live.value(settings.OrganizationName)
	ids := []string{}
	for _, e := range evidenceview.Chronological(input.Events) {
		if e.Node != nil || len(ids) >= recommend.MaxEvidence {
			input.RecommendationExcluded++
			continue
		}
		ids = append(ids, e.ID)
	}
	envelopes, missing, err := envelopesOf(ids)
	if err != nil {
		fail(w, 503, "unavailable", "recommendation input exceeds limits")
		return
	}
	input.RecommendationMissing = missing
	// One oversized observation must not cost the whole report.
	usable := envelopes[:0]
	for _, envelope := range envelopes {
		if len(envelope.Observation) > recommend.MaxObservationBytes {
			input.RecommendationExcluded++
			continue
		}
		usable = append(usable, envelope)
	}
	envelopes = usable
	input.Recommendations, err = recommend.Generate(envelopes, recommend.Options{Limit: 20})
	if err != nil {
		fail(w, 503, "unavailable", "indexed evidence cannot produce verified recommendations")
		return
	}
	body, err := evidencereport.Render(input)
	if err != nil {
		fail(w, 503, "unavailable", "report exceeds 2 MiB; narrow scope")
		return
	}
	if err := file.make(bytes.NewReader(body).WriteTo); err != nil {
		exportFailed(w, err, "events", evidencereport.MaxBytes)
		return
	}
	if s.record(r, credentials.session.Principal, action, id, "ok") != nil {
		fail(w, 503, "unavailable", "audit trail is unavailable")
		return
	}
	setBoundsHeaders(w, input.Bounds)
	file.send("text/markdown; charset=utf-8", "aegismesh-observation-report.md")
}
