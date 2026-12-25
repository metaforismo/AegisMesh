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

	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
)

// sourceCursor continues a list after the last source shown. It carries that
// source's sort fields and a hash of its key (keys can be 255 bytes long), not
// an offset: eviction between two pages can repeat a source, never hide one.
type sourceCursor struct {
	Scope    string `json:"s"`
	Window   string `json:"w"`
	Order    string `json:"o"`
	Filters  string `json:"f"`
	AsOf     string `json:"t"`
	Source   string `json:"k"`
	Events   int    `json:"e"`
	Severity string `json:"v"`
	LastSeen string `json:"l"`
	Canaries int    `json:"c"`
	// Of the remembered list only.
	FirstSeen string `json:"b,omitempty"`
	Visits    int    `json:"n,omitempty"`
}

func sourceHash(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:12])
}

// sources lists addresses from the index (scope=indexed, the default) or from
// the visitor memory (scope=remembered), which reaches further back. The two are
// never mixed in one list: figures_from names where its figures come from.
func (s *Server) sources(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, "window", "scope", "seen", "sort", "limit", "cursor")
	if !ok {
		return
	}

	window, order, scope, wanted := values.Get("window"), values.Get("sort"), values.Get("scope"), values.Get("seen")
	remembered := scope == "remembered"
	if scope == "" {
		scope = "indexed"
	}
	if window == "" {
		window = "24h"
		if remembered {
			window = "all"
		}
	}
	if order == "" {
		order = "events"
		if remembered {
			order = "last_seen"
		}
	}
	duration, _, err := evidenceindex.Window(window)
	if remembered {
		var known bool
		if duration, known = rememberedWindows[window]; known {
			err = nil
		}
	}
	count, limitErr := limit(values, 50, 200)
	compare, known := sourceOrders[order]
	if !remembered && (order == "first_seen" || order == "visits") || !validSeen(wanted) || scope != "indexed" && !remembered {
		known = false
	}
	if err != nil || limitErr != nil || !known {
		invalid(w)
		return
	}
	now := s.now().UTC()
	filters := scope + "|" + wanted
	var after *sourceCursor
	if value := values.Get("cursor"); value != "" {
		cursor := sourceCursor{}
		raw, valid := s.unsign(value)
		if !valid || json.Unmarshal([]byte(raw), &cursor) != nil || cursor.Scope != "sources" || cursor.Window != window || cursor.Order != order || cursor.Filters != filters {
			invalid(w)
			return
		}
		if now, err = time.Parse(time.RFC3339Nano, cursor.AsOf); err != nil {
			invalid(w)
			return
		}
		after = &cursor
	}

	from := now.Add(-duration)
	if duration == 0 {
		from = time.Time{}
	}
	total := func(a, b SourceItem) int {
		return cmp.Or(compare(a, b), strings.Compare(a.Source, b.Source))
	}
	var sources []SourceItem
	if remembered {
		sources = s.rememberedSources(from)
	} else {
		indexed := s.index.Sources(from, now)
		sources = make([]SourceItem, len(indexed))
		for i := range indexed {
			sources[i].SourceSummary = indexed[i]
		}
	}
	// "All" has no beginning to be new since; the last day is the usual question.
	reference := from
	if from.IsZero() {
		reference = now.Add(-24 * time.Hour)
	}
	s.annotate(sources, reference)
	bySeen := evidenceview.SeenCounts{}
	for _, source := range sources {
		bySeen.Add(source.Seen)
	}
	if wanted != "" {
		sources = slices.DeleteFunc(sources, func(i SourceItem) bool { return i.Seen != wanted })
	}
	slices.SortFunc(sources, total)
	bySeverity, keys := evidenceview.NewSeverityCounts(), make([]string, len(sources))
	for i, source := range sources {
		evidenceview.CountSeverity(bySeverity, source.MaxSeverity)
		keys[i] = source.Source
	}
	local := evidenceview.CountLocal(keys)
	found := len(sources)
	if after != nil {
		last := SourceItem{
			SourceSummary: evidenceindex.SourceSummary{Events: after.Events, MaxSeverity: after.Severity, FirstSeen: after.FirstSeen, LastSeen: after.LastSeen, CanaryInvocations: after.Canaries},
			Memory:        &visitormemory.Source{Visits: after.Visits},
		}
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
			Scope: "sources", Window: window, Order: order, Filters: filters, AsOf: now.Format(time.RFC3339Nano),
			Source: sourceHash(last.Source), Events: last.Events, Severity: last.MaxSeverity, FirstSeen: last.FirstSeen, LastSeen: last.LastSeen,
			Canaries: last.CanaryInvocations, Visits: last.visits(),
		})
		next = s.sign(string(body))
	}
	listed := make([]string, len(sources))
	for i := range sources {
		listed[i] = sources[i].Source
	}
	figures, coverage, visitors := figuresMemory, (*evidenceview.WindowCoverage)(nil), (*evidenceview.WindowVisitors)(nil)
	if !remembered {
		indexed := evidenceview.IndexCoverage(s.index.Stats(), from, now)
		everyone := s.windowVisitors(from, now)
		figures, coverage, visitors = figuresIndex, &indexed, &everyone
		for i, about := range s.memory.About(listed) {
			sources[i].Memory = about
		}
	}

	send(w, 200, map[string]any{
		"sources": sources, "total": found, "by_severity": bySeverity, "local": local, "by_seen": bySeen, "seen_reference": reference.Format(time.RFC3339Nano),
		"scope": scope, "figures_from": figures, "sort": order, "window": window,
		"as_of": now.Format(time.RFC3339Nano), "next_cursor": next,
		// Null for the remembered list: visitor_memory says what that covers.
		"window_coverage": coverage,
		// Everyone who came in the window, also those with no event left to open.
		// Null for the remembered list, which has them all.
		"visitors": visitors,
		// Open cases by address, or null without investigations.read.
		"cases":          s.sourceCases(listed, credentials),
		"visitor_memory": s.memory.Status(s.now()),
	})
}

// neverSeen answers for an address nothing is known of. Where the visitor memory
// is complete it can say since when the address did not come; without one the
// events may simply be gone.
func (s *Server) neverSeen(w http.ResponseWriter, source string) {
	body := struct {
		Error map[string]string `json:"error"`
		// NotSeenSince: no stored event of this address is later than this. Null
		// when that cannot be said.
		NotSeenSince *string `json:"not_seen_since"`
	}{Error: map[string]string{"code": "not_found", "message": "source is neither indexed nor remembered; it may have come before what is kept"}}
	since, _, ok := s.memory.Reach(s.now())
	// The memory knows an address by one spelling, so another one proves nothing.
	if addr, valid := peeraddr.Parse(source); ok && valid && addr.String() == source {
		at := evidenceview.Stamp(since)
		body.NotSeenSince = &at
		body.Error["message"] = "this address was not seen since " + since.Format("2006-01-02 15:04") + " UTC; every address that came after that is remembered"
	}
	send(w, 404, body)
}

func (s *Server) source(w http.ResponseWriter, r *http.Request, credentials caller) {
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

	summary, figures := s.index.Source(source, time.Time{}, s.now().Add(time.Second)), figuresIndex
	memory := s.sourceMemory(source)
	if summary == nil {
		if memory == nil {
			s.neverSeen(w, source)
			return
		}
		remembered := asSummary(memory.Source)
		summary, figures = &remembered, figuresMemory
	}
	place := visitormemory.Place{Seen: visitormemory.SeenUnknown}
	if memory != nil {
		last, _ := time.Parse(time.RFC3339Nano, memory.LastSeen)
		place = s.memory.PlaceOf(source, last, s.now())
	}

	send(w, 200, map[string]any{
		"source":         summary,
		"figures_from":   figures,
		"indexed_events": s.index.SourceCounts([]string{source})[0],
		"inter_arrival":  s.index.InterArrival(source),
		"events":         page.Events,
		"next_cursor":    page.NextCursor,
		// Whether the address was seen before its latest visit.
		"latest_visit":   place,
		"memory":         memory,
		"cases":          s.sourceCases([]string{source}, credentials),
		"visitor_memory": s.memory.Status(s.now()),
	})
}
