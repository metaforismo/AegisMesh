package evidenceview

import (
	"hash/maphash"
	"slices"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// MaxContainedCampaigns caps the campaigns listed for one visit, first come
// first.
const MaxContainedCampaigns = 8

// ContainedCampaign says that a visit made, somewhere and in the same order
// with nothing in between, the steps that define a campaign it is no member of:
// members begin with them. It is an observation about steps, never about who
// made them.
type ContainedCampaign struct {
	ID string `json:"id"`
	// Steps is how many steps define the campaign.
	Steps int `json:"steps"`
	// SourceCount is how many addresses the campaign has.
	SourceCount int `json:"source_count"`
	// FirstSeen is when the visit made the first of the steps.
	FirstSeen string `json:"first_seen"`
}

// mark is one collapsed step of a visit, however long the visit is. Shapes are
// attacker text, so their hash has a seed nobody outside the process knows.
type mark struct {
	step  uint64
	event int32 // index in Session.Events
}

var markSeed = maphash.MakeSeed()

func markOf(kind, shape string) uint64 {
	return maphash.Comparable(markSeed, [2]string{kind, shape})
}

type opening [MinCampaignSteps]uint64

// assignContained lists the campaigns whose defining steps occur in a visit
// that is not one of their members.
func assignContained(sessions []Session, campaigns []Campaign) {
	type defined struct {
		campaign *Campaign
		steps    []uint64
	}
	byOpening := map[opening][]defined{}
	for i := range campaigns {
		c := &campaigns[i]
		steps := make([]uint64, 0, c.FingerprintSteps)
		for _, s := range c.members[0].steps[:c.FingerprintSteps] {
			steps = append(steps, markOf(s.kind, s.shape))
		}
		key := opening(steps[:MinCampaignSteps])
		byOpening[key] = append(byOpening[key], defined{c, steps})
	}
	for i := range sessions {
		s := &sessions[i]
		s.ContainedCampaigns = []ContainedCampaign{}
		if len(byOpening) == 0 {
			continue
		}
		for at := 0; at+MinCampaignSteps <= len(s.marks) && len(s.ContainedCampaigns) < MaxContainedCampaigns; at++ {
			key := opening{s.marks[at].step, s.marks[at+1].step, s.marks[at+2].step}
			for _, d := range byOpening[key] {
				if len(s.ContainedCampaigns) == MaxContainedCampaigns || at+len(d.steps) > len(s.marks) || s.CampaignID != nil && *s.CampaignID == d.campaign.ID ||
					slices.ContainsFunc(s.ContainedCampaigns, func(c ContainedCampaign) bool { return c.ID == d.campaign.ID }) {
					continue
				}
				same := true
				for j, step := range d.steps {
					if s.marks[at+j].step != step {
						same = false
						break
					}
				}
				if same {
					s.ContainedCampaigns = append(s.ContainedCampaigns, ContainedCampaign{ID: d.campaign.ID, Steps: len(d.steps),
						SourceCount: d.campaign.SourceCount, FirstSeen: s.Events[s.marks[at].event].Time})
				}
			}
		}
	}
}

// marksOf lists the collapsed steps of a visit without the cap of collapse.
func marksOf(events []evidenceindex.Summary, items []interaction) []mark {
	out := []mark{}
	next := 0
	for i := range events {
		if events[i].Classification == event.ClassificationCorrelationSignal {
			continue
		}
		item := &items[next]
		next++
		if next > 1 && items[next-2].kind == item.kind && items[next-2].shape == item.shape {
			continue
		}
		out = append(out, mark{markOf(item.kind, item.shape), int32(i)})
	}
	return out
}
