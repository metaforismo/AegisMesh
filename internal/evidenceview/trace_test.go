package evidenceview_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/demoseed"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// TestAnalysisVersionPinsResults: readings and step digests outlive the events
// they were made from, so a change in either needs a new AnalysisVersion. If
// this fails, raise the version and pin the new digest under it.
func TestAnalysisVersionPinsResults(t *testing.T) {
	pinned := map[int]string{1: "f31ba6aa42d5bfd473446757060b72e42b5fc831842f7e07ef9e446fac0bd1b1"}
	cfg, err := demoseed.Config(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	cfg.Correlation.Enabled = &enabled
	profile, err := demoseed.Lookup(demoseed.Small)
	if err != nil {
		t.Fatal(err)
	}
	events := []evidenceindex.Summary{}
	if _, err := demoseed.Generate(profile, cfg, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), func(e event.Envelope) error {
		summary, _, _ := evidenceindex.Project(e)
		events = append(events, summary)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	lines, shared := []string{}, 0
	sessions := evidenceview.Sessions("default", events)
	for i := range sessions {
		s := &sessions[i]
		trace := s.Trace("default")
		lines = append(lines, fmt.Sprintln(s.Source, s.FirstSeen, s.EventCount, trace))
		if s.CampaignID != nil {
			shared++
			if *s.CampaignID != trace.CampaignID {
				t.Errorf("%s: campaign %s, trace %+v", s.ID, *s.CampaignID, trace)
			}
		}
	}
	if shared == 0 {
		t.Fatal("fixture: no campaigns")
	}
	slices.Sort(lines)
	digest := sha256.New()
	for _, line := range lines {
		digest.Write([]byte(line))
	}
	if got := hex.EncodeToString(digest.Sum(nil)); got != pinned[evidenceview.AnalysisVersion] {
		t.Errorf("version %d now gives %s", evidenceview.AnalysisVersion, got)
	}
}
