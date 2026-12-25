package console

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// sourceOrders are the accepted sort values; every order ends with the source
// key, so paging is total.
var sourceOrders = map[string]func(a, b evidenceindex.SourceSummary) int{
	"events": func(a, b evidenceindex.SourceSummary) int { return cmp.Compare(b.Events, a.Events) },
	"severity": func(a, b evidenceindex.SourceSummary) int {
		return cmp.Or(cmp.Compare(evidenceindex.Rank(b.MaxSeverity), evidenceindex.Rank(a.MaxSeverity)), strings.Compare(b.LastSeen, a.LastSeen))
	},
	"last_seen": func(a, b evidenceindex.SourceSummary) int { return strings.Compare(b.LastSeen, a.LastSeen) },
	"canary_touches": func(a, b evidenceindex.SourceSummary) int {
		return cmp.Compare(b.CanaryInvocations, a.CanaryInvocations)
	},
}

// sourceCursor continues a list after the last source shown. It carries that
// source's sort fields and a hash of its key (keys can be 255 bytes long), not
// an offset: eviction between two pages can repeat a source, never hide one.
type sourceCursor struct {
	Scope    string `json:"s"`
	Window   string `json:"w"`
	Order    string `json:"o"`
	AsOf     string `json:"t"`
	Source   string `json:"k"`
	Events   int    `json:"e"`
	Severity string `json:"v"`
	LastSeen string `json:"l"`
	Canaries int    `json:"c"`
}

func sourceHash(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:12])
}

func (s *Server) sources(w http.ResponseWriter, r *http.Request, _ caller) {
	values, ok := query(w, r, "window", "sort", "limit", "cursor")
	if !ok {
		return
	}

	window, order := values.Get("window"), values.Get("sort")
	if window == "" {
		window = "24h"
	}
	if order == "" {
		order = "events"
	}
	duration, _, err := evidenceindex.Window(window)
	count, limitErr := limit(values, 50, 200)
	compare, known := sourceOrders[order]
	if err != nil || limitErr != nil || !known {
		invalid(w)
		return
	}
	now := time.Now().UTC()
	var after *sourceCursor
	if value := values.Get("cursor"); value != "" {
		cursor := sourceCursor{}
		raw, valid := s.unsign(value)
		if !valid || json.Unmarshal([]byte(raw), &cursor) != nil || cursor.Scope != "sources" || cursor.Window != window || cursor.Order != order {
			invalid(w)
			return
		}
		if now, err = time.Parse(time.RFC3339Nano, cursor.AsOf); err != nil {
			invalid(w)
			return
		}
		after = &cursor
	}

	total := func(a, b evidenceindex.SourceSummary) int {
		return cmp.Or(compare(a, b), strings.Compare(a.Source, b.Source))
	}
	sources := s.index.Sources(now.Add(-duration), now)
	slices.SortFunc(sources, total)
	bySeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "none": 0}
	for _, source := range sources {
		if evidenceindex.Rank(source.MaxSeverity) == 0 {
			bySeverity["none"]++
		} else {
			bySeverity[source.MaxSeverity]++
		}
	}
	found := len(sources)
	if after != nil {
		last := evidenceindex.SourceSummary{Events: after.Events, MaxSeverity: after.Severity, LastSeen: after.LastSeen, CanaryInvocations: after.Canaries}
		start := 0
		for start < len(sources) && compare(sources[start], last) < 0 {
			start++
		}
		for i := start; i < len(sources) && compare(sources[i], last) == 0; i++ {
			if sourceHash(sources[i].Source) == after.Source {
				start = i + 1
				break
			}
		}
		sources = sources[start:]
	}
	next := ""
	if len(sources) > count {
		sources = sources[:count]
		last := sources[count-1]
		body, _ := json.Marshal(sourceCursor{
			Scope: "sources", Window: window, Order: order, AsOf: now.Format(time.RFC3339Nano),
			Source: sourceHash(last.Source), Events: last.Events, Severity: last.MaxSeverity, LastSeen: last.LastSeen, Canaries: last.CanaryInvocations,
		})
		next = s.sign(string(body))
	}

	send(w, 200, map[string]any{
		"sources": sources, "total": found, "by_severity": bySeverity, "sort": order, "window": window,
		"as_of": now.Format(time.RFC3339Nano), "next_cursor": next,
		"window_coverage": evidenceview.IndexCoverage(s.index.Stats(), now.Add(-duration), now),
	})
}

func (s *Server) source(w http.ResponseWriter, r *http.Request, _ caller) {
	source := r.PathValue("source")
	if len(source) == 0 || len(source) > 255 {
		invalid(w)
		return
	}

	values, ok := query(w, r, "limit", "cursor")
	if !ok {
		return
	}

	values.Set("source", source)
	filter, err := evidenceindex.ParseFilter(values)
	if err != nil {
		invalid(w)
		return
	}

	filter.CursorScope = "source"
	page, err := s.index.Query(filter)
	if err != nil {
		invalid(w)
		return
	}

	summary := s.index.Source(source, time.Time{}, time.Now().Add(time.Second))

	if summary == nil {
		fail(w, 404, "not_found", "source is no longer indexed")
		return
	}

	send(w, 200, map[string]any{
		"source":        summary,
		"inter_arrival": s.index.InterArrival(source),
		"events":        page.Events,
		"next_cursor":   page.NextCursor,
	})
}
