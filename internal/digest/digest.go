// Package digest derives deterministic, bounded summaries of retained observations.
package digest

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidencereport"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

// Input supplies a stable observation snapshot and independently computed local counts.
type Input struct {
	Tenant string
	// Organization is the optional console.organization_name setting.
	Organization           string
	Window                 string
	AsOf                   time.Time
	Bounds                 evidenceindex.Snapshot
	OpenInvestigations     *int
	Recommendations        int
	RecommendationExcluded int
	RecommendationMissing  int
	// Sessions optionally supplies evidenceview.Sessions(Tenant, Bounds.Events)
	// already derived from the same snapshot; nil derives them here.
	Sessions []evidenceview.Session
	// Beyond optionally supplies what the snapshot cannot tell.
	Beyond evidenceview.Beyond
	// Visitors optionally supplies the visitors of the window from more than the
	// snapshot; nil counts them there.
	Visitors *evidenceview.WindowVisitors
}

// Report is a comparison of adjacent half-open windows, not incident attribution.
type Report struct {
	// OrganizationName is the console's organization setting, omitted when unset.
	OrganizationName string               `json:"organization_name,omitempty"`
	Window           string               `json:"window"`
	AsOf             string               `json:"as_of"`
	Totals           evidenceindex.Totals `json:"totals"`
	PreviousTotals   evidenceindex.Totals `json:"previous_totals"`
	NewSources       int                  `json:"new_sources"`
	ReturningSources int                  `json:"returning_sources"`
	// AutomationSessions counts the visits whose reading is likely_automated,
	// the same visits GET /api/v1/sessions?reading=likely_automated lists.
	AutomationSessions int `json:"sessions_consistent_with_automation"`
	// Readings counts the visits of the window for each reading, zeros included.
	Readings              map[string]int                 `json:"readings"`
	TopRules              []evidenceindex.RuleCount      `json:"top_rules"`
	NewTechniques         []rulecatalog.FrameworkMapping `json:"new_techniques"`
	HoneytokenHits        int                            `json:"honeytoken_hits"`
	AgentCanaryHits       int                            `json:"agent_canary_hits"`
	OpenInvestigations    *int                           `json:"open_investigations"`
	DryRunRecommendations int                            `json:"dry_run_recommendations"`
	// VisitorEvents counts what visitors did: totals.events without the
	// tool's own correlation signals.
	VisitorEvents         int `json:"visitor_events"`
	PreviousVisitorEvents int `json:"previous_visitor_events"`
	// Visitors counts who came in the window, as every other answer about the
	// same window does. Unlike totals it can reach further back than the events
	// at hand; its period says how far.
	Visitors evidenceview.WindowVisitors `json:"visitors"`
	// VisitGroups is the same grouping as GET /api/v1/visit-groups.
	VisitGroups evidenceview.VisitGroups `json:"visit_groups"`
	// WindowCoverage and PreviousWindowCoverage state how much of each window
	// the sample behind every figure here reaches.
	WindowCoverage         evidenceview.WindowCoverage `json:"window_coverage"`
	PreviousWindowCoverage evidenceview.WindowCoverage `json:"previous_window_coverage"`
	Bounds                 evidenceindex.Snapshot      `json:"bounds"`
	Limits                 Limits                      `json:"limits"`
}

// Limits carries completeness and interpretation boundaries alongside the counts.
type Limits struct {
	Interpretation          string `json:"interpretation"`
	History                 string `json:"history"`
	ScanTruncated           bool   `json:"scan_truncated"`
	SourceComparison        string `json:"source_comparison"`
	InvestigationsAvailable bool   `json:"investigations_available"`
	RecommendationExcluded  int    `json:"recommendation_excluded"`
	RecommendationMissing   int    `json:"recommendation_missing"`
	RecommendationCap       int    `json:"recommendation_cap"`
}

// Window accepts precisely the periodic digest windows.
func Window(value string) (time.Duration, error) {
	switch value {
	case "24h":
		return 24 * time.Hour, nil
	case "7d":
		return 7 * 24 * time.Hour, nil
	}
	return 0, fmt.Errorf("digest window must be 24h or 7d")
}

// Build counts newest-sample evidence in [as_of-window,as_of), compared to its predecessor.
func Build(in Input) (Report, error) {
	if len(in.Bounds.Events) > evidenceindex.AnalysisLimit {
		return Report{}, evidenceindex.ErrQuery
	}
	duration, err := Window(in.Window)
	if err != nil {
		return Report{}, err
	}
	out := Report{
		OrganizationName:      in.Organization,
		Window:                in.Window,
		AsOf:                  in.AsOf.UTC().Format(time.RFC3339Nano),
		TopRules:              []evidenceindex.RuleCount{},
		NewTechniques:         []rulecatalog.FrameworkMapping{},
		OpenInvestigations:    in.OpenInvestigations,
		DryRunRecommendations: in.Recommendations,
		Bounds:                in.Bounds,
		Limits: Limits{
			Interpretation:          "Retained observations, not incidents, client attribution or technique execution; no scheduler or delivery.",
			History:                 in.Bounds.Index.History,
			ScanTruncated:           in.Bounds.Truncated,
			SourceComparison:        "new_sources and returning_sources compare with the preceding sampled window only. visit_groups.seen, when it is not null, says who was never seen before, as far as the visitor memory reaches.",
			InvestigationsAvailable: in.OpenInvestigations != nil,
			RecommendationExcluded:  in.RecommendationExcluded,
			RecommendationMissing:   in.RecommendationMissing,
			RecommendationCap:       20,
		},
	}
	current, previous := []evidenceindex.Summary{}, []evidenceindex.Summary{}
	from := in.AsOf.Add(-duration)
	for _, e := range in.Bounds.Events {
		t := evidenceview.Time(e)
		if !t.Before(from) && t.Before(in.AsOf) {
			current = append(current, e)
		} else if !t.Before(from.Add(-duration)) && t.Before(from) {
			previous = append(previous, e)
		}
	}
	out.Totals = totals(current)
	out.PreviousTotals = totals(previous)
	out.VisitorEvents = out.Totals.Events - out.Totals.CorrelationSignal
	out.PreviousVisitorEvents = out.PreviousTotals.Events - out.PreviousTotals.CorrelationSignal
	out.WindowCoverage = evidenceview.SampleCoverage(in.Bounds, from, in.AsOf)
	out.PreviousWindowCoverage = evidenceview.SampleCoverage(in.Bounds, from.Add(-duration), from)
	oldSources := map[string]bool{}
	for _, e := range previous {
		if e.Source != "" {
			oldSources[e.Source] = true
		}
	}
	for _, s := range evidenceindex.Sources(current, from, in.AsOf) {
		if oldSources[s.Source] {
			out.ReturningSources++
		} else {
			out.NewSources++
		}
	}
	sessions := in.Sessions
	if sessions == nil {
		sessions = evidenceview.Sessions(in.Tenant, in.Bounds.Events)
	}
	// The digest window is half-open; a visit starting at as_of is not in it.
	out.VisitGroups = evidenceview.GroupVisitsSeen(sessions, from, in.AsOf.Add(-time.Nanosecond), in.Beyond)
	if in.Visitors != nil {
		out.Visitors = *in.Visitors
	} else {
		out.Visitors = evidenceview.SampleVisitors(current, out.WindowCoverage, from, in.AsOf)
	}
	out.Readings = map[string]int{}
	for _, reading := range evidenceview.Readings() {
		out.Readings[reading] = 0
	}
	for i := range sessions {
		if sessions[i].InWindow(from, in.AsOf.Add(-time.Nanosecond)) {
			out.Readings[sessions[i].Actor.Assessment]++
		}
	}
	out.AutomationSessions = out.Readings[evidenceview.AssessmentAutomated]
	rules := map[string]int{}
	for _, e := range current {
		for _, id := range e.RuleIDs {
			rules[id]++
			if id == "HT-001" {
				out.HoneytokenHits++
			}
			if id == "AGT-001" {
				out.AgentCanaryHits++
			}
		}
	}
	for id, count := range rules {
		if rule, ok := rulecatalog.Lookup(id); ok {
			out.TopRules = append(out.TopRules, evidenceindex.RuleCount{
				RuleID:   id,
				Title:    rule.Summary,
				Events:   count,
				Severity: rule.Severity,
			})
		}
	}
	sort.Slice(out.TopRules, func(i, j int) bool {
		if out.TopRules[i].Events != out.TopRules[j].Events {
			return out.TopRules[i].Events > out.TopRules[j].Events
		}
		return out.TopRules[i].RuleID < out.TopRules[j].RuleID
	})
	if len(out.TopRules) > 10 {
		out.TopRules = out.TopRules[:10]
	}
	oldTech := techniques(previous)
	for key, mapping := range techniques(current) {
		if _, ok := oldTech[key]; !ok {
			out.NewTechniques = append(out.NewTechniques, mapping)
		}
	}
	sort.Slice(out.NewTechniques, func(i, j int) bool {
		a, b := out.NewTechniques[i], out.NewTechniques[j]
		if a.Framework != b.Framework {
			return a.Framework < b.Framework
		}
		return a.ID < b.ID
	})
	return out, nil
}

// visitLines is the grouping without its example visits.
func visitLines(groups evidenceview.VisitGroups) map[string]any {
	type line struct {
		Code     string `json:"code"`
		Label    string `json:"label"`
		Visitors int    `json:"visitors"`
		Visits   int    `json:"visits"`

		Seen        *evidenceview.SeenCounts  `json:"seen"`
		ThisMachine int                       `json:"this_machine"`
		WholeWindow *evidenceview.WindowCount `json:"whole_window"`
	}
	lines := []line{}
	for _, g := range groups.Groups {
		lines = append(lines, line{g.Code, g.Label, g.Visitors, g.Visits, g.Seen, g.Local.ThisMachine, g.WholeWindow})
	}
	return map[string]any{"visitors": groups.Visitors, "seen_before_the_window": groups.Seen, "visits": groups.Visits, "local": groups.Local, "whole_window": groups.WholeWindow, "groups": lines, "ungrouped": groups.Ungrouped, "note": groups.Note}
}

func totals(events []evidenceindex.Summary) evidenceindex.Totals {
	out := evidenceindex.Totals{}
	sources, sensors := map[string]bool{}, map[string]bool{}
	for _, e := range events {
		out.Events++
		switch e.Classification {
		case "interaction":
			out.Interaction++
		case "canary_invocation":
			out.CanaryInvocation++
		case "correlation_signal":
			out.CorrelationSignal++
		}
		if e.Source != "" {
			sources[e.Source] = true
		}
		sensors[e.Sensor.ID] = true
	}
	out.Sources = len(sources)
	out.SensorsActive = len(sensors)
	return out
}
func techniques(events []evidenceindex.Summary) map[string]rulecatalog.FrameworkMapping {
	out := map[string]rulecatalog.FrameworkMapping{}
	for _, e := range events {
		for _, id := range e.RuleIDs {
			if r, ok := rulecatalog.Lookup(id); ok {
				for _, m := range r.Frameworks {
					out[m.Framework+":"+m.ID] = m
				}
			}
		}
	}
	return out
}

// Render emits JSON or inert Markdown through the shared neutraliser.
func Render(report Report, format string) ([]byte, error) {
	if format == "json" {
		body, err := json.MarshalIndent(report, "", "  ")
		return append(body, '\n'), err
	}
	if format != "md" {
		return nil, fmt.Errorf("digest format must be md or json")
	}
	var out strings.Builder
	out.WriteString("# AegisMesh periodic observation digest\n\n")
	if report.OrganizationName != "" {
		out.WriteString(evidencereport.MarkdownText("Organization: " + report.OrganizationName))
	}
	sections := []struct {
		name  string
		value any
	}{
		{"Window", map[string]string{"window": report.Window, "as_of": report.AsOf}},
		{"Totals and preceding window", map[string]any{"totals": report.Totals, "previous_totals": report.PreviousTotals, "visitor_events": report.VisitorEvents, "previous_visitor_events": report.PreviousVisitorEvents, "new_sources": report.NewSources, "returning_sources": report.ReturningSources}},
		{"Who came", report.Visitors},
		{"What visitors did", visitLines(report.VisitGroups)},
		{"How the visits read", report.Readings},
		{"Top rules", report.TopRules},
		{"Newly observed technique relations", report.NewTechniques},
		{"Planted markers", map[string]int{"honeytoken_hits": report.HoneytokenHits, "agent_canary_hits": report.AgentCanaryHits}},
		{"Operator work", map[string]any{"open_investigations": report.OpenInvestigations, "dry_run_recommendations": report.DryRunRecommendations}},
		{"What the numbers cover", map[string]any{"window": report.WindowCoverage, "previous_window": report.PreviousWindowCoverage}},
		{"Limits", report.Limits},
		{"Snapshot bounds", report.Bounds},
	}
	for _, section := range sections {
		out.WriteString("## " + section.name + "\n\n")
		body, _ := json.Marshal(section.value)
		out.WriteString(evidencereport.MarkdownText(string(body)))
	}
	return []byte(out.String()), nil
}
