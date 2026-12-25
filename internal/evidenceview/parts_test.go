package evidenceview

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// spaced moves the events of a walk so that gap lies between two of them.
func spaced(events []evidenceindex.Summary, start, gap time.Duration) []evidenceindex.Summary {
	for i := range events {
		events[i].Time = actorEpoch.Add(start + time.Duration(i)*gap).Format(time.RFC3339Nano)
	}
	return events
}

func paths(prefix string, n int) []string {
	out := []string{}
	for i := range n {
		out = append(out, fmt.Sprintf("GET /%s%c", prefix, 'a'+i))
	}
	return out
}

// TestAVisitOfTwoClientsSaysSo: a scan and, minutes later, another tool from the
// same address were one visit with one pace and one reading.
func TestAVisitOfTwoClientsSaysSo(t *testing.T) {
	scan := spaced(walk("192.0.2.42", 0, evidenceindex.ClientScanner, paths("s", 10)...), 0, 200*time.Millisecond)
	quiet := 6*time.Minute + 30*time.Second
	agent := spaced(walk("192.0.2.42", 0, evidenceindex.ClientLangChain, paths("l", 9)...), 1800*time.Millisecond+quiet, 3*time.Second)
	// A protocol without a client name belongs to the part it falls into.
	agent[4].ClientFamily, agent[4].Sensor = "", event.SensorRef{ID: "ssh", Kind: "ssh"}
	sessions := Sessions("t", joined(scan, agent))
	if len(sessions) != 1 {
		t.Fatalf("%d visits: a change of client must not split one", len(sessions))
	}
	d := SessionDetail(sessions[0])
	if d.ClientChanges != 1 || len(d.Parts) != 2 || d.PartsTruncated || !d.Actor.Mixed || !strings.Contains(d.Actor.Summary, "named 2 kinds of client") {
		t.Fatalf("%+v %+v", d.Parts, d.Actor)
	}
	first, second := d.Parts[0], d.Parts[1]
	if first.Client != evidenceindex.ClientScanner || first.GapBeforeMS != nil || first.Cadence.Interactions != 10 || first.Cadence.MedianGapMS != 200 ||
		first.Reading == nil || first.Reading.Assessment != AssessmentAutomated || !reflect.DeepEqual(first.Reading.Basis, []string{"regular_cadence", "sub_second_bursts"}) {
		t.Errorf("%+v %+v", first, first.Reading)
	}
	if second.Client != evidenceindex.ClientLangChain || second.GapBeforeMS == nil || *second.GapBeforeMS != float64(quiet.Milliseconds()) || second.Cadence.Interactions != 9 ||
		second.Cadence.MedianGapMS != 3000 || second.Reading == nil || second.FirstSeen != agent[0].Time || second.LastSeen != agent[8].Time ||
		!reflect.DeepEqual(second.Reading.Basis, []string{"regular_cadence", "sdk_client_family"}) {
		t.Errorf("%+v %+v", second, second.Reading)
	}
	brief := sessions[0].Brief()
	if !brief.Actor.Mixed || brief.Actor.Summary != d.Actor.Summary {
		t.Errorf("%+v", brief.Actor)
	}
}

func TestPartsNeedEvidence(t *testing.T) {
	// One client, named only now and then: nothing changed.
	one := walk("192.0.2.1", 0, evidenceindex.ClientCLI, paths("a", 9)...)
	one[3].ClientFamily = ""
	// Too short a second part to be read, whatever its pace.
	short := joined(walk("192.0.2.2", 0, evidenceindex.ClientCLI, paths("a", 9)...), walk("192.0.2.2", time.Minute, evidenceindex.ClientBrowser, paths("b", 3)...))
	// Two clients taking turns are many changes, not many parts to list.
	turns := walk("192.0.2.3", 0, evidenceindex.ClientCLI, paths("a", 24)...)
	for i := range turns {
		if i%2 == 1 {
			turns[i].ClientFamily = evidenceindex.ClientBrowser
		}
	}
	got := map[string]Detail{}
	for _, s := range Sessions("t", joined(one, short, turns)) {
		got[s.Source] = SessionDetail(s)
	}
	if d := got["192.0.2.1"]; d.ClientChanges != 0 || len(d.Parts) != 0 || d.Parts == nil || d.Actor.Mixed || strings.Contains(d.Actor.Summary, "kinds of client") {
		t.Errorf("%+v", d.Parts)
	}
	if d := got["192.0.2.2"]; d.ClientChanges != 1 || len(d.Parts) != 2 || d.Parts[0].Reading == nil || d.Parts[1].Reading != nil || !d.Actor.Mixed {
		t.Errorf("%+v", d.Parts)
	}
	if d := got["192.0.2.3"]; d.ClientChanges != 23 || len(d.Parts) != MaxVisitParts || !d.PartsTruncated {
		t.Errorf("%d changes, %d parts", d.ClientChanges, len(d.Parts))
	}
}

// TestVisitContainsTheStepsOfACampaign: a visit that did something else first
// is no member of the campaign whose steps it then made, and nothing said so.
func TestVisitContainsTheStepsOfACampaign(t *testing.T) {
	steps := paths("k", CampaignPrefixSteps+3)
	short := []string{"GET /x", "GET /y", "GET /z"}
	events := joined(
		walk("192.0.2.10", 0, "", steps...),
		walk("192.0.2.11", time.Minute, "", steps...),
		walk("192.0.2.20", 0, "", short...),
		walk("192.0.2.21", time.Minute, "", short...),
		// Far past the steps that are kept for comparison.
		walk("192.0.2.42", 0, "", append(paths("other", MaxShapeSteps+6), steps...)...),
		// Starts with a short campaign, but went on: not a member of it.
		walk("192.0.2.43", 0, "", append(append([]string{}, short...), "GET /more")...),
		// One step missing.
		walk("192.0.2.44", 0, "", append([]string{"GET /first"}, append(append([]string{}, steps[:3]...), steps[4:]...)...)...),
	)
	sessions := Sessions("t", events)
	by := map[string]Session{}
	for _, s := range sessions {
		by[s.Source] = s
	}
	id, shortID := *by["192.0.2.10"].CampaignID, *by["192.0.2.20"].CampaignID
	for _, member := range []string{"192.0.2.10", "192.0.2.20"} {
		if got := by[member].ContainedCampaigns; got == nil || len(got) != 0 {
			t.Errorf("a member also contains %+v", got)
		}
	}
	visit := by["192.0.2.42"]
	at := visit.Events[MaxShapeSteps+6].Time
	if want := []ContainedCampaign{{ID: id, Steps: CampaignPrefixSteps, SourceCount: 2, FirstSeen: at}}; visit.CampaignID != nil || !reflect.DeepEqual(visit.ContainedCampaigns, want) {
		t.Errorf("%+v", visit.ContainedCampaigns)
	}
	longer := by["192.0.2.43"]
	if want := []ContainedCampaign{{ID: shortID, Steps: 3, SourceCount: 2, FirstSeen: longer.FirstSeen}}; longer.CampaignID != nil || !reflect.DeepEqual(longer.ContainedCampaigns, want) {
		t.Errorf("%+v", longer.ContainedCampaigns)
	}
	if got := by["192.0.2.44"].ContainedCampaigns; len(got) != 0 {
		t.Errorf("a step is missing: %+v", got)
	}
	// It does not make the campaign larger.
	for _, c := range Campaigns("t", sessions).Campaigns {
		if c.SourceCount != 2 {
			t.Errorf("%+v", c)
		}
	}
}

func TestContainedCampaignsAreBounded(t *testing.T) {
	events := []evidenceindex.Summary{}
	all := []string{"GET /start"}
	for i := range MaxContainedCampaigns + 3 {
		steps := paths(string(rune('a'+i))+"-", 3)
		all = append(all, steps...)
		for j := range 2 {
			events = append(events, walk(fmt.Sprintf("198.51.100.%d", 2*i+j), 0, "", steps...)...)
		}
	}
	for _, s := range Sessions("t", joined(events, walk("192.0.2.1", 0, "", all...))) {
		if s.Source == "192.0.2.1" && len(s.ContainedCampaigns) != MaxContainedCampaigns {
			t.Errorf("%d", len(s.ContainedCampaigns))
		}
	}
}
