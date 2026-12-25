package evidenceview

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
)

// Period says which part of what was asked for a set of figures or a file
// covers. Every answer that may lack something carries one.
type Period struct {
	// Since and Until are what was asked for; Since is "" for everything
	// retained.
	Since string `json:"since"`
	Until string `json:"until"`
	// CoversSince is the time from which nothing is missing. It is never before
	// Since, and "" when that cannot be told.
	CoversSince string `json:"covers_since"`
	Complete    bool   `json:"complete"`
	// LimitedBy is a fixed code for what keeps the rest out of reach, and Note a
	// sentence that says so; both are "" when complete.
	LimitedBy string `json:"limited_by"`
	Note      string `json:"note"`
}

// limitReasons say in plain words what the codes of WindowCoverage mean.
var limitReasons = map[string]string{
	LimitIndexEvents:  "only the newest events are kept at hand (console.index_max_events); older ones are still in the stored files",
	LimitIndexBytes:   fmt.Sprintf("only the newest events that fit in %d MiB are kept at hand; older ones are still in the stored files", evidenceindex.MaxBytes>>20),
	LimitSample:       "only the newest events are analysed",
	LimitUnverifiable: "it cannot be told which older events exist, because evidence is encrypted, was not verified, or comes from other nodes",
}

// wholeSecond rounds up: the period is complete from the time shown.
func wholeSecond(at time.Time) string {
	return at.Add(time.Second - 1).UTC().Truncate(time.Second).Format(time.RFC3339)
}

// Stamp formats a time as responses do, and the zero time as "".
func Stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return stampUTC(at)
}

// NewPeriod describes something asked for from since (zero for everything) that
// misses nothing after covers. What names the things that may be missing, and
// reason says why in the words that follow a colon.
func NewPeriod(since, until, covers time.Time, limitedBy, what, reason string) Period {
	p := Period{Since: Stamp(since), Until: Stamp(until)}
	if limitedBy == "" || !covers.IsZero() && !since.IsZero() && !covers.After(since) {
		p.CoversSince, p.Complete = cmp.Or(p.Since, Stamp(covers)), true
		return p
	}
	p.CoversSince, p.LimitedBy = Stamp(covers), limitedBy
	if covers.IsZero() {
		p.Note = fmt.Sprintf("%s may be missing: %s.", what, reason)
	} else {
		p.Note = fmt.Sprintf("%s before %s may be missing: %s.", what, wholeSecond(covers), reason)
	}
	return p
}

// EventPeriod puts a coverage into the words of a Period. since is zero for
// everything retained.
func EventPeriod(coverage WindowCoverage, since, until time.Time) Period {
	oldest, _ := time.Parse(time.RFC3339Nano, coverage.OldestReadable)
	limitedBy := coverage.LimitedBy
	switch {
	case coverage.Status == WindowUnknown:
		oldest = time.Time{} // having older events says nothing about the rest
	case coverage.Status == WindowFull && !since.IsZero():
		limitedBy = ""
	}
	return NewPeriod(since, until, oldest, limitedBy, "Events", limitReasons[limitedBy])
}

// WindowVisitors is the one answer to "how many came in this window", the same
// wherever it is given. Other figures of a response cover the events that can
// still be opened, and say so in a window_coverage of their own.
type WindowVisitors struct {
	Total int `json:"total"`
	// BySeverity counts them by the worst thing each did, or "none".
	BySeverity map[string]int `json:"by_severity"`
	// OnlyRemembered counts those with no event left to open: only the visitor
	// memory knows them.
	OnlyRemembered int `json:"only_remembered"`
	// Local counts the addresses that are not on the Internet. They are part of
	// Total.
	Local  LocalVisitors `json:"local"`
	Period Period        `json:"period"`
}

// NewSeverityCounts has a zero for every severity and for "none".
func NewSeverityCounts() map[string]int {
	return map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "none": 0}
}

// CountSeverity adds one to the right entry of NewSeverityCounts.
func CountSeverity(counts map[string]int, severity string) {
	if evidenceindex.Rank(severity) == 0 {
		severity = "none"
	}
	counts[severity]++
}

// LocalVisitors counts addresses that are not on the Internet.
type LocalVisitors struct {
	// ThisMachine counts loopback addresses: something on the host the decoys
	// run on. It may be a test, a health check, or a program that has no
	// business there.
	ThisMachine int `json:"this_machine"`
	// Other counts private, link-local, reserved and other addresses that are
	// not globally reachable.
	Other int `json:"other"`
	// Note is a sentence about them, or "".
	Note string `json:"note"`
}

// CountLocal counts source keys, each of which must be given once.
func CountLocal(sources []string) LocalVisitors {
	out := LocalVisitors{}
	for _, source := range sources {
		switch peeraddr.Locality(source) {
		case peeraddr.ThisMachine:
			out.ThisMachine++
		case peeraddr.Internet, peeraddr.Unknown:
		default:
			out.Other++
		}
	}
	parts := []string{}
	if out.ThisMachine > 0 {
		parts = append(parts, fmt.Sprintf("%d from this machine itself", out.ThisMachine))
	}
	if out.Other > 0 {
		parts = append(parts, fmt.Sprintf("%d from private or reserved addresses", out.Other))
	}
	if len(parts) > 0 {
		out.Note = "The visitors include " + strings.Join(parts, " and ") + ". That can be a test or a health check, or something inside that should not be there. Address files for blocking leave them out."
	}
	return out
}

// SampleVisitors counts the visitors of [from, until) from events alone.
func SampleVisitors(events []evidenceindex.Summary, coverage WindowCoverage, from, until time.Time) WindowVisitors {
	sources := evidenceindex.Sources(events, from, until)
	out := WindowVisitors{Total: len(sources), BySeverity: NewSeverityCounts(), Period: EventPeriod(coverage, from, until)}
	names := make([]string, len(sources))
	for i, source := range sources {
		names[i] = source.Source
		CountSeverity(out.BySeverity, source.MaxSeverity)
	}
	out.Local = CountLocal(names)
	return out
}
