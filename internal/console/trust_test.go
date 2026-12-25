package console

import (
	"slices"
	"testing"

	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// The large seed is the history a second operator judged. These tests hold the
// answers they could not trust.

// TestCampaignComparisonAgreesWithItsVisits: the comparison said "not
// performed" for 8 of the 39 visits that followed the planted instruction,
// because they had skipped the step before it.
func TestCampaignComparisonAgreesWithItsVisits(t *testing.T) {
	s := largeServer(t)
	checked := 0
	for _, item := range fetch[CampaignList](t, s, "/api/v1/campaigns").Items {
		d := fetch[evidenceview.CampaignDetail](t, s, "/api/v1/campaigns/"+item.ID)
		followed := 0 // visits a step with AGT-001 counts
		steps := map[int]bool{}
		for _, step := range d.Steps {
			for _, rule := range step.Rules {
				if rule.Value == "AGT-001" {
					followed += rule.Sessions
					steps[step.Index] = true
				}
			}
			if step.Sessions+step.SessionsUnknown > d.SessionCount {
				t.Errorf("%s: %d and %d of %d visits", step.Shape, step.Sessions, step.SessionsUnknown, d.SessionCount)
			}
		}
		at := slices.IndexFunc(d.Shared.RuleIDs, func(c evidenceview.ItemCount) bool { return c.Value == "AGT-001" })
		if at < 0 {
			if followed != 0 {
				t.Errorf("%s: %d steps follow an instruction no visit followed", d.ID, followed)
			}
			continue
		}
		if shared := d.Shared.RuleIDs[at]; shared.Sessions != followed || shared.Sessions != d.AutomationCounts[evidenceview.AssessmentAgent] || shared.Sources > d.SourceCount {
			t.Errorf("%s: steps say %d, visits %+v, readings %v", d.ID, followed, shared, d.AutomationCounts)
		}
		t.Logf("%s: %d of %d visits followed the planted instruction", d.ID, followed, d.SessionCount)
		for _, visit := range d.Sessions {
			did := slices.Contains(visit.RuleIDs, "AGT-001")
			if did != (len(visit.PlantedInstructionIDs) == 1) {
				t.Errorf("%s: %v, planted %v", visit.Source, visit.RuleIDs, visit.PlantedInstructionIDs)
			}
			if did != slices.ContainsFunc(visit.StepMarks, func(m evidenceview.StepMark) bool { return steps[m.Index] }) {
				t.Errorf("%s: followed %t, marks %+v", visit.Source, did, visit.StepMarks)
			}
			if did {
				checked++
			}
		}
	}
	if checked == 0 {
		t.Fatal("fixture: no visit followed a planted instruction")
	}
}
