package evidenceview

import (
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
)

// MaxVisitParts caps the parts listed for one visit; ClientChanges counts all.
const MaxVisitParts = 8

// VisitPart is a stretch of a visit in which the client named itself the same
// way. That name is the client's own claim. The visit stays one visit: two
// tools of one person and two people behind one address look the same.
type VisitPart struct {
	Client    string `json:"client"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	// GapBeforeMS is the quiet before the part, null on the first.
	GapBeforeMS *float64 `json:"gap_before_ms"`
	Cadence     Cadence  `json:"cadence"`
	// Reading is made from this part alone, or null when it has fewer than
	// MinActorEvents interactions.
	Reading *Reading `json:"reading"`
}

// clientChanges counts how often the claimed client differs from the one named
// before it. Interactions that name none change nothing.
func clientChanges(items []interaction) int {
	n, current := 0, ""
	for _, item := range items {
		if item.client == "" || item.client == current {
			continue
		}
		if current != "" {
			n++
		}
		current = item.client
	}
	return n
}

// parts splits a visit where the claimed client changes. An event that names no
// client belongs to the part it falls into, and so does what the correlation
// rules concluded there. It is empty when the client never changed.
func (s *Session) parts() ([]VisitPart, bool) {
	out := []VisitPart{}
	if s.ClientChanges == 0 {
		return out, false
	}
	items := interactions(s.Events)
	from, next, client, rules := 0, 0, "", map[string]bool{}
	end := func() {
		part := VisitPart{Client: client, FirstSeen: Stamp(items[from].at), LastSeen: Stamp(items[next-1].at), Cadence: cadence(items[from:next])}
		if from > 0 {
			gap := float64(items[from].at.Sub(items[from-1].at)) / float64(time.Millisecond)
			part.GapBeforeMS = &gap
		}
		if next-from >= MinActorEvents {
			actor := assessActor(items[from:next], rules)
			part.Reading = &Reading{Assessment: actor.Assessment, Summary: actor.Summary, Basis: actor.Basis}
		}
		out = append(out, part)
	}
	for _, e := range s.Events {
		if e.Classification != event.ClassificationCorrelationSignal {
			if named := items[next].client; named != "" && named != client {
				if client != "" {
					end()
					if len(out) == MaxVisitParts {
						return out, true
					}
					from, rules = next, map[string]bool{}
				}
				client = named
			}
			next++
		}
		for _, id := range e.RuleIDs {
			rules[id] = true
		}
	}
	end()
	return out, false
}
