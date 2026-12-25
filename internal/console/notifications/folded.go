package notifications

import (
	"fmt"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// MaxFoldedSources bounds the addresses named by one overflow item.
const MaxFoldedSources = 5

// Folded is what an overflow item speaks of: every event of one rule in one
// period, whether or not some of them have an item of their own. It is counted
// from the events that can be opened when the item is read, so the event list
// filtered by the same rule, since and until shows exactly these.
type Folded struct {
	Rule  string `json:"rule"`
	Since string `json:"since"`
	Until string `json:"until"` // inclusive, like the filter
	Count int    `json:"count"`
	// SourceCount counts the addresses; Sources are the most frequent ones.
	SourceCount int            `json:"source_count"`
	Sources     []FoldedSource `json:"sources"`
	// Period says whether events of that time are gone by now.
	Period evidenceview.Period `json:"period"`
}

// FoldedSource is one address of a Folded with its number of events.
type FoldedSource struct {
	Source   string `json:"source"`
	Locality string `json:"locality"` // see peeraddr.Locality
	Events   int    `json:"events"`
}

// WithEvents makes an overflow item speak of f throughout: one period, one
// count. Without events left to open the item keeps what it was stored with.
func (v View) WithEvents(f Folded) View {
	if f.Count == 0 {
		return v
	}
	v.Events, v.GroupCount = &f, f.Count
	v.Title = happened(f.Rule, f.Count)
	var out strings.Builder
	matched := "events match"
	if f.Count == 1 {
		matched = "event matches"
	}
	fmt.Fprintf(&out, "%s, %d %s rule %s, from %s.", between(f.Since, f.Until), f.Count, matched, SafeRule(f.Rule), plural(f.SourceCount, "address", "addresses"))
	named := []string{}
	for _, s := range f.Sources {
		if source := SafeSource(s.Source); source != "" && len(named) < 3 {
			if s.Locality == "this_machine" {
				source += ", this machine"
			}
			named = append(named, fmt.Sprintf("%s (%d)", source, s.Events))
		}
	}
	if len(named) > 0 && f.SourceCount > 1 && f.Sources[0].Events > 1 {
		fmt.Fprintf(&out, " Most frequent: %s.", strings.Join(named, ", "))
	} else if len(named) > 0 && f.SourceCount == 1 {
		fmt.Fprintf(&out, " It is %s.", named[0])
	}
	out.WriteString(" " + foldedWhy)
	if !f.Period.Complete {
		out.WriteString(" Older events of that time can no longer be opened and are not counted.")
	}
	v.Summary = out.String()
	return v
}

const foldedWhy = "They came faster than the inbox lists them, so they are counted together; some may also have a notice of their own."

// happened names n events of a rule in plain words.
func happened(rule string, n int) string {
	switch rule {
	case "HT-001":
		return plural(n, "use of a planted credential", "uses of a planted credential")
	case "COR-008":
		return plural(n, "planted credential used on a second sensor", "times a planted credential was used on a second sensor")
	case "AGT-001":
		return plural(n, "time an instruction planted for AI agents was followed", "times an instruction planted for AI agents was followed")
	}
	return plural(n, "serious finding", "serious findings") + " of rule " + orUnknown(SafeRule(rule), "unknown")
}

// between writes a period to the minute. Both values were written by the store.
func between(since, until string) string {
	const layout = "2 January 2006 15:04"
	a, _ := time.Parse(time.RFC3339Nano, since)
	b, _ := time.Parse(time.RFC3339Nano, until)
	first, last := a.UTC().Format(layout), b.UTC().Format(layout)
	if first == last {
		return "At " + first + " UTC"
	}
	return "Between " + first + " and " + last + " UTC"
}
