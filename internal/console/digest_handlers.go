package console

import (
	"errors"
	"net/http"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/console/settings"
	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/digest"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/recommend"
)

func (s *Server) digest(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, "window")
	if !ok {
		return
	}
	window := values.Get("window")
	if window == "" {
		window = "24h"
	}
	duration, err := digest.Window(window)
	if err != nil {
		invalid(w)
		return
	}
	now := time.Now().UTC()
	analysis := s.analysis()
	snapshot := analysis.snapshot
	ids := []string{}
	excluded := 0
	for _, e := range snapshot.Events {
		timestamp := evidenceview.Time(e)
		if timestamp.Before(now.Add(-duration)) || !timestamp.Before(now) {
			continue
		}
		if e.Node != nil || len(ids) >= recommend.MaxEvidence {
			excluded++
			continue
		}
		ids = append(ids, e.ID)
	}
	proposals, missing, err := s.digestRecommendations(snapshot, ids)
	if errors.Is(err, errDigestInputs) {
		fail(w, 503, "unavailable", "digest recommendation inputs exceed limits")
		return
	}
	if err != nil {
		fail(w, 503, "unavailable", "digest cannot produce verified recommendations")
		return
	}
	open := s.cases.OpenCount()
	visitors := s.windowVisitors(now.Add(-duration), now)
	report, err := digest.Build(digest.Input{
		Tenant:                 s.tenantID,
		Organization:           s.live.value(settings.OrganizationName),
		Window:                 window,
		AsOf:                   now,
		Bounds:                 snapshot,
		OpenInvestigations:     &open,
		Recommendations:        proposals,
		RecommendationExcluded: excluded,
		RecommendationMissing:  missing,
		Sessions:               analysis.Sessions(),
		Beyond:                 s.beyond(analysis, now.Add(-duration), now),
		Visitors:               &visitors,
	})
	if err != nil {
		invalid(w)
		return
	}
	// analysis.read grants counts. Example visits name sources and sessions,
	// so they follow evidence.read, resolved for this caller on this request;
	// nothing derived here is cached.
	if !s.grants(credentials.session.Principal).has(permission.EvidenceRead) {
		report.VisitGroups = report.VisitGroups.CountsOnly()
	}
	boundedJSON(w, struct {
		digest.Report
		VisitorMemory visitormemory.Status `json:"visitor_memory"`
	}{report, s.memory.Status(now)})
}
