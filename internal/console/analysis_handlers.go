package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

type sessionCursor struct {
	Scope  string `json:"s"`
	Digest string `json:"d"`
	Offset int    `json:"o"`
	AsOf   string `json:"t"`
}

func analysisDigest(snapshot evidenceindex.Snapshot, source, window string) string {
	body, _ := json.Marshal(struct {
		Events []evidenceindex.Summary
		Source string
		Window string
	}{snapshot.Events, source, window})
	digest := sha256.Sum256(body)
	return hex.EncodeToString(digest[:16])
}

func (s *Server) attackerSessions(w http.ResponseWriter, r *http.Request, credentials caller) {
	values, ok := query(w, r, "window", "source", "severity", "reading", "rule", "group", "seen", "limit", "cursor")
	if !ok {
		return
	}
	duration, _, err := evidenceindex.Window(values.Get("window"))
	count, limitErr := limit(values, 50, 200)
	source := values.Get("source")
	keep, filters, filterErr := visitFilter(values)
	wanted := values.Get("seen")
	if err != nil || limitErr != nil || filterErr != nil || !validSeen(wanted) || len(source) > 255 || !utf8.ValidString(source) {
		invalid(w)
		return
	}

	window := values.Get("window")
	if window == "" {
		window = "24h"
	}
	analysis := s.analysis()
	snapshot := analysis.snapshot
	if wanted != "" {
		filters += "|seen=" + wanted
	}
	digest := analysis.digest(source, strconv.FormatInt(int64(duration), 10)+filters)
	cursor := sessionCursor{Scope: "attacker_sessions", Digest: digest, AsOf: time.Now().UTC().Format(time.RFC3339Nano)}
	if value := values.Get("cursor"); value != "" {
		raw, valid := s.unsign(value)
		if !valid || json.Unmarshal([]byte(raw), &cursor) != nil || cursor.Scope != "attacker_sessions" || cursor.Digest != digest || cursor.Offset < 0 {
			invalid(w)
			return
		}
	}
	asOf, err := time.Parse(time.RFC3339Nano, cursor.AsOf)
	if err != nil {
		invalid(w)
		return
	}

	matched := []SessionItem{}
	now := time.Now()
	sessions := analysis.Sessions()
	for i := range sessions {
		session := &sessions[i]
		if session.InWindow(asOf.Add(-duration), asOf) && (source == "" || session.Source == source) && keep(session) {
			if item := (SessionItem{session, s.placeOf(session, now)}); wanted == "" || item.Visitor.Seen == wanted {
				matched = append(matched, item)
			}
		}
	}
	if cursor.Offset > len(matched) {
		invalid(w)
		return
	}
	end := min(cursor.Offset+count, len(matched))
	next := ""
	if end < len(matched) {
		nextCursor := cursor
		nextCursor.Offset = end
		body, _ := json.Marshal(nextCursor)
		next = s.sign(string(body))
	}
	listed := []string{}
	for _, item := range matched[cursor.Offset:end] {
		listed = append(listed, item.Source)
	}
	boundedJSON(w, map[string]any{
		// Open cases by address, or null without investigations.read.
		"cases":    s.sourceCases(listed, credentials),
		"sessions": matched[cursor.Offset:end], "total_matched": len(matched),
		"next_cursor": next, "as_of": cursor.AsOf, "window": window,
		"bounds": snapshot, "window_coverage": evidenceview.SampleCoverage(snapshot, asOf.Add(-duration), asOf),
		"visitor_memory": s.memory.Status(now),
	})
}

// SessionItem is a visit of the sample and where it stands among the visits
// remembered of its address.
type SessionItem struct {
	*evidenceview.Session
	Visitor visitormemory.Place `json:"visitor"`
}

func (s *Server) findAttackerSession(w http.ResponseWriter, id string) (evidenceview.Session, evidenceindex.Snapshot, bool) {
	if !evidenceindex.ValidID(id) {
		invalid(w)
		return evidenceview.Session{}, evidenceindex.Snapshot{}, false
	}
	analysis := s.analysis()
	for _, session := range analysis.Sessions() {
		if session.ID == id {
			return session, analysis.snapshot, true
		}
	}
	fail(w, 404, "not_found", "session is no longer indexed")
	return evidenceview.Session{}, analysis.snapshot, false
}

func (s *Server) attackerSession(w http.ResponseWriter, r *http.Request, credentials caller) {
	if _, ok := query(w, r); !ok {
		return
	}
	session, snapshot, ok := s.findAttackerSession(w, r.PathValue("id"))
	if !ok {
		return
	}
	now := time.Now()
	boundedJSON(w, struct {
		evidenceview.Detail
		// OtherVisits are those in the sample; Memory has every remembered one.
		OtherVisits   evidenceview.Others    `json:"other_visits"`
		Cases         *[]VisitCase           `json:"cases"`
		Bounds        evidenceindex.Snapshot `json:"bounds"`
		Visitor       visitormemory.Place    `json:"visitor"`
		Memory        *SourceMemory          `json:"memory"`
		VisitorMemory visitormemory.Status   `json:"visitor_memory"`
	}{evidenceview.SessionDetail(session), evidenceview.OtherVisits(s.analysis().Sessions(), &session), s.visitCases(&session, credentials), snapshot,
		s.placeOf(&session, now), s.sourceMemory(session.Source), s.memory.Status(now)})
}

func (s *Server) coverage(w http.ResponseWriter, r *http.Request, _ caller) {
	values, ok := query(w, r, "window")
	if !ok {
		return
	}
	duration, _, err := evidenceindex.Window(values.Get("window"))
	if err != nil {
		invalid(w)
		return
	}
	now := time.Now().UTC()
	snapshot := s.index.SharedAnalysis()
	boundedJSON(w, map[string]any{
		"frameworks": evidenceview.Coverage(snapshot.Events, now.Add(-duration), now),
		"bounds":     snapshot, "since": now.Add(-duration).Format(time.RFC3339Nano),
		"until":          now.Format(time.RFC3339Nano),
		"interpretation": "Editorial rule relations and retained observations; not technique execution or completeness.",
	})
}

// maxJSONBytes bounds one derived response. Downloads have their own limits.
const maxJSONBytes = 2 << 20

func boundedJSON(w http.ResponseWriter, value any) {
	body, err := json.Marshal(value)
	if err != nil || len(body)+1 > maxJSONBytes {
		fail(w, 503, "unavailable", "derived response exceeds 2 MiB; narrow scope or reduce limit")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write(append(body, '\n'))
}
