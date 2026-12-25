package demoseed

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// scenarioMixed marks a visit holding steps of two seeded visitors that drew
// the same address; the generator allows that on purpose.
const scenarioMixed = "two visitors, one address"

type labelled struct {
	scenario string
	visit    evidenceview.Session
}

// seededVisits returns the visits the console derives from a seeded history
// (newest analysis sample), each with the kind of visitor that produced it.
func seededVisits(t *testing.T, name string) []labelled {
	t.Helper()
	profile, err := Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Config(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	cfg.Correlation.Enabled = &enabled
	anchor := time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC)
	steps := planSteps(profile, cfg, anchor)
	// Only the newest events reach the analysis sample; projecting those alone
	// keeps the large seed affordable under the race detector.
	newest := make([]event.Envelope, 0, 2*evidenceindex.AnalysisLimit)
	scenarios, next := map[string]string{}, 0
	if _, err := Generate(profile, cfg, anchor, func(e event.Envelope) error {
		if e.Classification != event.ClassificationCorrelationSignal {
			scenarios[e.ID] = steps[next].scenario
			next++
		}
		if len(newest) == cap(newest) {
			newest = newest[:copy(newest, newest[evidenceindex.AnalysisLimit:])]
		}
		newest = append(newest, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	sample := []evidenceindex.Summary{}
	for _, e := range newest[max(0, len(newest)-evidenceindex.AnalysisLimit):] {
		summary, _, _ := evidenceindex.Project(e)
		sample = append(sample, summary)
	}
	out := []labelled{}
	for _, visit := range evidenceview.Sessions("local", sample) {
		scenario := ""
		for _, e := range visit.Events {
			switch found := scenarios[e.ID]; {
			case found == "" || found == scenario:
			case scenario == "":
				scenario = found
			default:
				scenario = scenarioMixed
			}
		}
		out = append(out, labelled{scenario, visit})
	}
	return out
}

// readingTable counts readings per seeded kind of visitor.
func readingTable(visits []labelled) (map[string]map[string]int, string) {
	table := map[string]map[string]int{}
	for _, v := range visits {
		if table[v.scenario] == nil {
			table[v.scenario] = map[string]int{}
		}
		table[v.scenario][v.visit.Actor.Assessment]++
	}
	names := []string{}
	for name := range table {
		names = append(names, name)
	}
	sort.Strings(names)
	columns := []string{evidenceview.AssessmentAgent, evidenceview.AssessmentAutomated, evidenceview.AssessmentHuman, evidenceview.AssessmentInconclusive}
	var out strings.Builder
	fmt.Fprintf(&out, "%-28s %18s %18s %14s %14s\n", "seeded visitor", columns[0], columns[1], columns[2], columns[3])
	for _, name := range names {
		row := table[name]
		fmt.Fprintf(&out, "%-28s %18d %18d %14d %14d\n", name, row[columns[0]], row[columns[1]], row[columns[2]], row[columns[3]])
	}
	return table, out.String()
}

// TestSeededReadings checks actor readings against what each seeded visitor
// really was: no scripted visitor reads as a person, no person reads as a
// script or an agent, and no reading contradicts a correlation rule that
// fired for the same visit. Run with -v for the table.
func TestSeededReadings(t *testing.T) {
	for _, name := range []string{Small, Large} {
		t.Run(name, func(t *testing.T) {
			visits := seededVisits(t, name)
			table, text := readingTable(visits)
			t.Logf("%d visits\n%s", len(visits), text)
			never := map[string][]string{
				"scanner":             {evidenceview.AssessmentHuman, evidenceview.AssessmentAgent},
				"credential stuffing": {evidenceview.AssessmentHuman, evidenceview.AssessmentAgent},
				"campaign":            {evidenceview.AssessmentHuman},
				"agent":               {evidenceview.AssessmentHuman},
				"replay":              {evidenceview.AssessmentHuman},
				"person":              {evidenceview.AssessmentAgent, evidenceview.AssessmentAutomated},
			}
			for scenario, readings := range never {
				if table[scenario] == nil {
					t.Fatalf("no %s visit in the sample", scenario)
				}
				for _, reading := range readings {
					if n := table[scenario][reading]; n > 0 {
						t.Errorf("%d %s visit(s) read as %s", n, scenario, reading)
					}
				}
			}
			if table["person"][evidenceview.AssessmentHuman] == 0 || table["agent"][evidenceview.AssessmentAgent] == 0 {
				t.Error("no seeded person or agent is recognised any more")
			}
			for _, v := range visits {
				ruled := slices.Contains(v.visit.RuleIDs, "COR-005") || slices.Contains(v.visit.RuleIDs, "COR-007")
				if ruled && v.visit.Actor.Assessment == evidenceview.AssessmentHuman {
					t.Errorf("%s reads as a person although %v fired", v.visit.Source, v.visit.RuleIDs)
				}
				gaps := float64(v.visit.Cadence.Interactions - 1)
				for _, signal := range v.visit.Actor.Signals {
					if signal.Code == "regular_cadence" && signal.Present && (1-v.visit.Cadence.Regularity)*gaps > evidenceview.RegularMaxOutliers+1e-9 {
						t.Errorf("%s: steady pace claimed with %.0f%% steady gaps", v.visit.Source, 100*v.visit.Cadence.Regularity)
					}
				}
			}
		})
	}
}
