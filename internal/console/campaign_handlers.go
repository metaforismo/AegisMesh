package console

import (
	"net/http"
	"regexp"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

var campaignIDPattern = regexp.MustCompile(`^cmp_[0-9a-f]{12}$`)

// campaignSampleLimit caps event_ids_sample in campaign detail (newest per session first).
const campaignSampleLimit = 50

// CampaignList is the GET /api/v1/campaigns response.
type CampaignList struct {
	Items           []evidenceview.Campaign `json:"items"`
	ScannedSessions int                     `json:"scanned_sessions"`
	Truncated       bool                    `json:"truncated"`
	SessionLimit    int                     `json:"session_limit"`
	CampaignLimit   int                     `json:"campaign_limit"`
	TotalCampaigns  int                     `json:"total_campaigns"`
	GeneratedAt     string                  `json:"generated_at"`
	Bounds          evidenceindex.Snapshot  `json:"bounds"`
}

// ListCampaigns applies the list cap to one deterministic grouping.
func ListCampaigns(set evidenceview.CampaignSet, bounds evidenceindex.Snapshot, now time.Time) CampaignList {
	items := set.Campaigns[:min(len(set.Campaigns), evidenceview.CampaignListLimit)]
	return CampaignList{
		Items:           append([]evidenceview.Campaign{}, items...),
		ScannedSessions: set.ScannedSessions,
		Truncated:       set.SessionsTruncated || len(set.Campaigns) > evidenceview.CampaignListLimit,
		SessionLimit:    evidenceview.CampaignSessionLimit,
		CampaignLimit:   evidenceview.CampaignListLimit,
		TotalCampaigns:  len(set.Campaigns),
		GeneratedAt:     now.UTC().Format(time.RFC3339Nano),
		Bounds:          bounds,
	}
}

func (s *Server) campaignSet() (evidenceview.CampaignSet, evidenceindex.Snapshot) {
	analysis := s.analysis()
	s.remember(analysis)
	return analysis.Campaigns(), analysis.snapshot
}

func (s *Server) campaigns(w http.ResponseWriter, r *http.Request, _ caller) {
	if _, ok := query(w, r); !ok {
		return
	}
	set, snapshot := s.campaignSet()
	list := ListCampaigns(set, snapshot, time.Now())
	known := s.memory.Campaigns()
	items := make([]CampaignItem, 0, len(list.Items))
	for _, campaign := range list.Items {
		items = append(items, campaignItem(campaign, known, snapshot))
	}
	remembered := onlyRemembered(known, set)
	boundedJSON(w, struct {
		CampaignList
		Items []CampaignItem `json:"items"`
		// Remembered lists the campaigns that only the visitor memory shows,
		// newest last sighting first: the sample has at most one of their
		// addresses. Its figures are the memory's.
		Remembered      []visitormemory.Campaign `json:"remembered"`
		TotalRemembered int                      `json:"total_remembered"`
		VisitorMemory   visitormemory.Status     `json:"visitor_memory"`
	}{list, items, remembered[:min(len(remembered), evidenceview.CampaignListLimit)], len(remembered), s.memory.Status(time.Now())})
}

// onlyRemembered lists the campaigns of the visitor memory that the sample's
// grouping does not have.
func onlyRemembered(known *visitormemory.Campaigns, set evidenceview.CampaignSet) []visitormemory.Campaign {
	sampled := map[string]bool{}
	for _, campaign := range set.Campaigns {
		sampled[campaign.ID] = true
	}
	out := []visitormemory.Campaign{}
	for _, campaign := range known.List {
		if !sampled[campaign.ID] {
			out = append(out, campaign)
		}
	}
	return out
}

// campaignResponse is the GET /api/v1/campaigns/{id} body.
type campaignResponse struct {
	evidenceview.CampaignDetail
	EventIDsSample []string `json:"event_ids_sample"`
	// FiguresFrom is sample, or memory when only the memory shows the campaign.
	FiguresFrom  string                  `json:"figures_from"`
	Memory       *visitormemory.Campaign `json:"memory"`
	BeforeSample bool                    `json:"before_sample"`
	// RememberedVisits lists at most 50 remembered visits, newest first.
	RememberedVisits []visitormemory.Member `json:"remembered_visits"`
	GeneratedAt      string                 `json:"generated_at"`
	Bounds           evidenceindex.Snapshot `json:"bounds"`
	VisitorMemory    visitormemory.Status   `json:"visitor_memory"`
}

func (s *Server) sendCampaign(w http.ResponseWriter, response campaignResponse) {
	now := time.Now()
	response.RememberedVisits = s.rememberedVisits(response.ID)
	response.GeneratedAt, response.VisitorMemory = now.UTC().Format(time.RFC3339Nano), s.memory.Status(now)
	boundedJSON(w, response)
}

func (s *Server) campaign(w http.ResponseWriter, r *http.Request, _ caller) {
	if _, ok := query(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if !campaignIDPattern.MatchString(id) {
		invalid(w)
		return
	}
	set, snapshot := s.campaignSet()
	for _, campaign := range set.Campaigns {
		if campaign.ID == id {
			sample := []string{}
			for _, e := range campaign.EventSample(campaignSampleLimit, nil) {
				sample = append(sample, e.ID)
			}
			item := campaignItem(campaign, s.memory.Campaigns(), snapshot)
			s.sendCampaign(w, campaignResponse{
				CampaignDetail: campaign.Detail(), EventIDsSample: sample, FiguresFrom: figuresSample, Bounds: snapshot,
				Memory: item.Memory, BeforeSample: item.BeforeSample,
			})
			return
		}
	}
	if remembered, ok := s.memory.Campaigns().Get(id); ok {
		detail := s.rememberedCampaign(remembered)
		s.sendCampaign(w, campaignResponse{
			CampaignDetail: detail, EventIDsSample: []string{}, FiguresFrom: figuresMemory, Bounds: snapshot,
			Memory: &remembered, BeforeSample: beforeSample(remembered, snapshot),
		})
		return
	}
	fail(w, 404, "not_found", "campaign is neither in the retained analysis sample nor remembered")
}
