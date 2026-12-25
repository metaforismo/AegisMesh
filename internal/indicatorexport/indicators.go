// Package indicatorexport renders conservative IP observation proposals. It has
// no network, filesystem, policy mutation, or enforcement capability.
package indicatorexport

import (
	"bytes"
	"crypto/sha1" // UUIDv5 requires SHA-1; not used for evidence integrity.
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
)

const (
	// MaxEvents caps both CLI and console input.
	MaxEvents = evidenceindex.AnalysisLimit
	// MaxBytes bounds any generated file, including STIX relationships. It is
	// measured before the first byte is written.
	MaxBytes = 64 << 20
	// Confidence is deliberately low: decoy contact does not establish malice.
	Confidence = 15
)

// Formats lists the file formats, smallest first.
func Formats() []string { return []string{"txt", "csv", "stix"} }

// ErrLimit marks input or rendered-output exhaustion; no partial output is returned.
var ErrLimit = errors.New("indicator export exceeds bounded input or output")

// Indicator is one canonical IP with deduplicated origin-qualified evidence refs.
type Indicator struct {
	IP        string
	Type      string
	FirstSeen string
	LastSeen  string
	EventRefs []string
	RuleIDs   []string

	// Events counts its events in the scope. It is more than EventRefs when
	// Remembered: some are only counted and cannot be opened any more.
	Events     int  `json:"-"`
	Remembered bool `json:"-"`
}

// Remembered is an address with the figures a summary has of it, for events
// that are no longer at hand one by one. Of an address that has both, these
// figures are used and the events are only referred to.
type Remembered struct {
	Source    string
	FirstSeen string
	LastSeen  string
	Events    int
	RuleIDs   []string
}

// Scope is what a file says about itself. Every text is written by the caller
// from fixed words, never from evidence.
type Scope struct {
	// Title names what was asked for, such as "addresses seen in the last 7d".
	Title string
	// Since is the time the figures reach back to, or "" when nothing limits
	// them. Complete reports that this covers what was asked for; Missing says
	// what may be missing when it does not.
	Since    string
	Complete bool
	Missing  string
}

// Input is everything one file is made from.
type Input struct {
	Events     []evidenceindex.Summary
	Remembered []Remembered
	Scope      Scope
}

// Result includes skip counts even when there are no IP indicators.
type Result struct {
	Indicators    []Indicator
	SkippedSource int
	SkippedEvents int
	// ExcludedSource and ExcludedEvents count addresses left out because they
	// are not globally reachable (this host, private networks, reserved
	// ranges); ExcludedReasons counts the addresses per peeraddr reason.
	ExcludedSource  int
	ExcludedEvents  int
	ExcludedReasons map[string]int
	// Sources counts the different source keys in the scope. Those that are not
	// in the file are skipped, excluded or merged: written in two ways.
	Sources       int
	MergedSources int
	// FromMemory counts the indicators whose figures are remembered ones.
	FromMemory int
	// OnlyRemembered of them have no event left to open, PartlyRemembered have
	// some and were counted more.
	OnlyRemembered, PartlyRemembered int
	// Documentation counts included addresses from ranges reserved for
	// examples, such as those of the seeded demo.
	Documentation int
}

// Excluded names the reasons in fixed order, for example "loopback 1,
// private 2", or "none".
func (r Result) Excluded() string {
	parts := []string{}
	for _, reason := range peeraddr.Reasons() {
		if n := r.ExcludedReasons[reason]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", reason, n))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// Collect skips non-IP source keys (no DNS, ports or IPv6 zones) and leaves
// out addresses that are not globally reachable, counting both. Blocking the
// operator's own host or network would do harm, and identifies nobody.
func Collect(events []evidenceindex.Summary) (Result, error) {
	return collect(Input{Events: events})
}

func collect(in Input) (Result, error) {
	if len(in.Events) > MaxEvents || len(in.Remembered) > MaxEvents {
		return Result{}, ErrLimit
	}
	out := Result{Indicators: []Indicator{}, ExcludedReasons: map[string]int{}}
	type address struct {
		events     []evidenceindex.Summary
		remembered []Remembered
	}
	byIP := map[string]*address{}
	keys, skipped, excluded := map[string]bool{}, map[string]bool{}, map[netip.Addr]bool{}
	known := map[string]bool{}
	for _, r := range in.Remembered {
		known[r.Source] = true
	}
	// place files a source key, or counts why it is left out.
	place := func(source string, events int) *address {
		keys[source] = true
		ip, ok := peeraddr.Parse(source)
		if !ok {
			skipped[source] = true
			out.SkippedEvents += events
			return nil
		}
		if reason := peeraddr.NonGlobal(ip); reason != "" {
			out.ExcludedEvents += events
			if !excluded[ip] {
				excluded[ip] = true
				out.ExcludedReasons[reason]++
			}
			return nil
		}
		a := byIP[ip.String()]
		if a == nil {
			a = &address{}
			byIP[ip.String()] = a
		}
		return a
	}
	for _, r := range in.Remembered {
		if a := place(r.Source, r.Events); a != nil {
			a.remembered = append(a.remembered, r)
		}
	}
	for _, e := range evidenceview.Chronological(in.Events) {
		count := 1
		if known[e.Source] {
			count = 0 // already in the remembered figures
		}
		if a := place(e.Source, count); a != nil {
			a.events = append(a.events, e)
		}
	}
	out.SkippedSource, out.ExcludedSource, out.Sources = len(skipped), len(excluded), len(keys)
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	out.MergedSources = out.Sources - len(ips) - out.SkippedSource - out.ExcludedSource
	for _, ip := range ips {
		a := byIP[ip]
		kind, addr := "ipv6-addr", netip.MustParseAddr(ip)
		if addr.Is4() {
			kind = "ipv4-addr"
		}
		if peeraddr.Documentation(addr) {
			out.Documentation++
		}
		indicator := Indicator{IP: ip, Type: kind, EventRefs: []string{}, RuleIDs: []string{}, Remembered: len(a.remembered) > 0}
		rules, refs := map[string]bool{}, map[string]bool{}
		seen := func(first, last string) {
			if first, last = stamp(first), stamp(last); indicator.FirstSeen == "" {
				indicator.FirstSeen, indicator.LastSeen = first, last
			}
			indicator.FirstSeen, indicator.LastSeen = min(indicator.FirstSeen, first), max(indicator.LastSeen, last)
		}
		for _, r := range a.remembered {
			seen(r.FirstSeen, r.LastSeen)
			indicator.Events += r.Events
			for _, id := range r.RuleIDs {
				rules[id] = true
			}
		}
		if indicator.Remembered {
			out.FromMemory++
		}
		for _, e := range a.events {
			seen(e.Time, e.Time)
			if !known[e.Source] {
				indicator.Events++
			}
			refs[evidenceview.EventKey(e)] = true
			for _, id := range e.RuleIDs {
				rules[id] = true
			}
		}
		for ref := range refs {
			indicator.EventRefs = append(indicator.EventRefs, ref)
		}
		for id := range rules {
			indicator.RuleIDs = append(indicator.RuleIDs, id)
		}
		indicator.Events = max(indicator.Events, len(refs))
		switch {
		case !indicator.Remembered || indicator.Events == len(refs):
		case len(refs) == 0:
			out.OnlyRemembered++
		default:
			out.PartlyRemembered++
		}
		sort.Strings(indicator.EventRefs)
		sort.Strings(indicator.RuleIDs)
		out.Indicators = append(out.Indicators, indicator)
	}
	return out, nil
}

func stamp(value string) string {
	t, _ := time.Parse(time.RFC3339Nano, value)
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// Export is a validated file that has not been written yet.
type Export struct {
	Result
	scope    Scope
	format   string
	instance string
	bundle   string // STIX bundle id
	size     int64
}

// Prepare is Open that also measures the file without keeping it.
func Prepare(in Input, format, instance string) (*Export, error) {
	x, err := Open(in, format, instance)
	if err != nil {
		return nil, err
	}
	x.size, err = x.WriteTo(io.Discard)
	return x, err
}

// Open collects the addresses. The file can still turn out to be too large.
// Instance is a trusted local identity namespace, never an attacker-selected
// path or a provider name.
func Open(in Input, format, instance string) (*Export, error) {
	result, err := collect(in)
	if err != nil {
		return nil, err
	}
	x := &Export{Result: result, scope: in.Scope, format: format, instance: instance}
	if format == "stix" {
		// The bundle is named after its content, so it is written twice.
		content := sha256.New()
		if err := x.objects(func(body []byte) error { _, err := content.Write(append(body, '\n')); return err }); err != nil {
			return nil, err
		}
		x.bundle = objectID("bundle", instance, hex.EncodeToString(content.Sum(nil)))
	}
	return x, nil
}

// Size is the exact length of a file from Prepare.
func (x *Export) Size() int64 { return x.size }

// Render is Prepare and WriteTo into memory.
func Render(in Input, format, instance string) ([]byte, Result, error) {
	x, err := Prepare(in, format, instance)
	if err != nil {
		return nil, Result{}, err
	}
	var buffer bytes.Buffer
	buffer.Grow(int(x.size))
	if _, err := x.WriteTo(&buffer); err != nil {
		return nil, Result{}, err
	}
	return buffer.Bytes(), x.Result, nil
}

// capped counts what is written and stops at MaxBytes.
type capped struct {
	w io.Writer
	n int64
}

func (c *capped) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > MaxBytes {
		return 0, ErrLimit
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// WriteTo writes the file. The output is the same every time.
func (x *Export) WriteTo(w io.Writer) (int64, error) {
	out := &capped{w: w}
	var err error
	switch x.format {
	case "txt":
		err = x.text(out)
	case "csv":
		err = x.csv(out)
	case "stix":
		err = x.stix(out)
	default:
		err = errors.New("format must be stix, csv or txt")
	}
	return out.n, err
}

// coverage is one sentence on what the file covers.
func (s Scope) coverage() string {
	if s.Complete {
		return "Complete."
	}
	return "NOT COMPLETE. " + s.Missing
}

func (x *Export) text(w io.Writer) error {
	var head bytes.Buffer
	fmt.Fprintln(&head, "# PROPOSED blocklist for operator review; never applied by AegisMesh.")
	fmt.Fprintf(&head, "# Decoy contact is an observation, not an incident. Confidence: %d/100 (low).\n", Confidence)
	if x.scope.Title != "" {
		fmt.Fprintf(&head, "# Scope: %s. %s\n", x.scope.Title, x.scope.coverage())
		fmt.Fprintf(&head, "# Source keys in the scope: %d; addresses in this file: %d.\n", x.Sources, len(x.Indicators))
	}
	fmt.Fprintf(&head, "# Skipped non-IP source keys: %d; events: %d.\n", x.SkippedSource, x.SkippedEvents)
	fmt.Fprintf(&head, "# Left out, not globally reachable: %d address(es), %d event(s) (%s).\n", x.ExcludedSource, x.ExcludedEvents, x.Excluded())
	if x.MergedSources > 0 {
		fmt.Fprintf(&head, "# Written once although stored in two notations: %d.\n", x.MergedSources)
	}
	if x.FromMemory > 0 {
		fmt.Fprintf(&head, "# Figures from the visitor memory: %d address(es). Of these, %d have no event left that can be opened in the console, and %d have only some.\n",
			x.FromMemory, x.OnlyRemembered, x.PartlyRemembered)
	}
	if x.Documentation > 0 {
		fmt.Fprintf(&head, "# Included from ranges reserved for documentation: %d address(es). They are synthetic; no real peer has them.\n", x.Documentation)
	}
	if _, err := w.Write(head.Bytes()); err != nil {
		return err
	}
	for _, indicator := range x.Indicators {
		if _, err := io.WriteString(w, indicator.IP+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func (x *Export) csv(w io.Writer) error {
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"indicator", "type", "first_seen", "last_seen", "event_count", "confidence", "interpretation", "skipped_non_ip_sources", "skipped_non_ip_events", "excluded_non_global_addresses", "excluded_non_global_events", "excluded_reasons",
		"figures_from", "scope", "source_keys_in_scope", "scope_complete", "covers_since", "seen_times_cover"})
	for _, indicator := range x.Indicators {
		from := "events"
		if indicator.Remembered {
			from = "visitor_memory"
		}
		_ = writer.Write([]string{indicator.IP, indicator.Type, indicator.FirstSeen, indicator.LastSeen, strconv.Itoa(indicator.Events), strconv.Itoa(Confidence), "observation_not_incident", strconv.Itoa(x.SkippedSource), strconv.Itoa(x.SkippedEvents), strconv.Itoa(x.ExcludedSource), strconv.Itoa(x.ExcludedEvents), x.Excluded(),
			from, x.scope.Title, strconv.Itoa(x.Sources), strconv.FormatBool(x.scope.Complete), x.scope.Since, "the_selection_only"})
	}
	writer.Flush()
	return writer.Error()
}

// UUIDv5 uses the RFC 4122 DNS namespace and a JSON array name to avoid ambiguous
// concatenation. IDs identify immutable export content, including timestamp bounds.
func objectID(kind string, values ...string) string {
	namespace := []byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	name, _ := json.Marshal(append([]string{"aegismesh", kind}, values...))
	hash := sha1.New()
	hash.Write(namespace)
	hash.Write(name)
	uuid := hash.Sum(nil)[:16]
	uuid[6] = uuid[6]&0x0f | 0x50
	uuid[8] = uuid[8]&0x3f | 0x80
	hexID := hex.EncodeToString(uuid)
	return kind + "--" + hexID[:8] + "-" + hexID[8:12] + "-" + hexID[12:16] + "-" + hexID[16:20] + "-" + hexID[20:]
}

func common(kind, id, timestamp, identity string) map[string]any {
	out := map[string]any{"type": kind, "spec_version": "2.1", "id": id, "created": timestamp, "modified": timestamp}
	if identity != "" {
		out["created_by_ref"] = identity
	}
	return out
}

func (x *Export) stix(w io.Writer) error {
	if _, err := fmt.Fprintf(w, `{"id":%q,"objects":[`, x.bundle); err != nil {
		return err
	}
	separator := "\n"
	if err := x.objects(func(body []byte) error {
		_, err := io.WriteString(w, separator)
		separator = ",\n"
		if err == nil {
			_, err = w.Write(body)
		}
		return err
	}); err != nil {
		return err
	}
	// Bundle has no spec_version in STIX 2.1; each contained SDO/SRO does.
	_, err := io.WriteString(w, "\n],\"type\":\"bundle\"}\n")
	return err
}

// selectionTimes keeps readers from taking the first event of a selection for
// the first time an address came.
const selectionTimes = "Times are those of this selection, not of the first contact."

// objects makes the STIX objects one after another.
func (x *Export) objects(yield func([]byte) error) error {
	emit := func(object map[string]any) error {
		body, err := json.Marshal(object)
		if err != nil {
			return err
		}
		return yield(body)
	}
	// Static catalog/identity dates do not depend on wall clock or export time.
	const epoch = "2026-01-01T00:00:00.000000000Z"
	identityID := objectID("identity", x.instance)
	identity := common("identity", identityID, epoch, "")
	identity["name"] = "AegisMesh synthetic instance " + strings.TrimPrefix(identityID, "identity--")[:8]
	identity["identity_class"] = "system"
	if err := emit(identity); err != nil {
		return err
	}
	rules := map[string]bool{}
	for _, indicator := range x.Indicators {
		for _, id := range indicator.RuleIDs {
			rules[id] = true
		}
	}
	all := make([]string, 0, len(rules))
	for id := range rules {
		all = append(all, id)
	}
	patterns := map[string]string{}
	for _, mapping := range evidenceview.Mappings(all) {
		if mapping.Framework != "mitre-attack" && mapping.Framework != "mitre-atlas" {
			continue
		}
		id := objectID("attack-pattern", mapping.Framework, mapping.ID)
		patterns[mapping.Framework+":"+mapping.ID] = id
		pattern := common("attack-pattern", id, epoch, identityID)
		pattern["name"] = mapping.Name
		pattern["description"] = "Editorial rule relation; observation does not establish technique execution."
		pattern["external_references"] = []map[string]string{{"source_name": mapping.Framework, "external_id": mapping.ID}}
		if err := emit(pattern); err != nil {
			return err
		}
	}
	for _, indicator := range x.Indicators {
		content, _ := json.Marshal(indicator)
		id := objectID("indicator", x.instance, string(content))
		object := common("indicator", id, indicator.FirstSeen, identityID)
		object["modified"] = indicator.LastSeen
		object["name"] = "Decoy contact observation: " + indicator.IP
		object["description"] = "Proposed operator-review indicator. Decoy contact alone does not prove malice, compromise or attribution. " + selectionTimes
		object["indicator_types"] = []string{"anomalous-activity"}
		object["pattern"] = "[" + indicator.Type + ":value = '" + indicator.IP + "']"
		object["pattern_type"], object["pattern_version"] = "stix", "2.1"
		object["valid_from"], object["confidence"] = indicator.FirstSeen, Confidence
		if err := emit(object); err != nil {
			return err
		}

		note := common("note", objectID("note", id), indicator.LastSeen, identityID)
		text := "Redacted evidence references (origin:event_id): " + strings.Join(indicator.EventRefs, ", ") + "."
		if len(indicator.EventRefs) == 0 {
			text = "No event of this address can be opened any more."
		}
		if indicator.Remembered {
			text += fmt.Sprintf(" The visitor memory counted %d event(s) in the scope.", indicator.Events)
		}
		note["content"] = text + " Observations, not incidents."
		note["object_refs"] = []string{id}
		if err := emit(note); err != nil {
			return err
		}
		for _, mapping := range evidenceview.Mappings(indicator.RuleIDs) {
			target := patterns[mapping.Framework+":"+mapping.ID]
			if target == "" {
				continue
			}
			relation := common("relationship", objectID("relationship", id, target), indicator.LastSeen, identityID)
			relation["relationship_type"], relation["source_ref"], relation["target_ref"] = "related-to", id, target
			if err := emit(relation); err != nil {
				return err
			}
		}
	}
	text := fmt.Sprintf("Proposed indicators for operator review; never applied. Confidence %d/100.", Confidence)
	if x.scope.Title != "" {
		text += fmt.Sprintf(" Scope: %s. %s Source keys in the scope: %d; addresses in this file: %d; figures of %d from the visitor memory, of which %d have no event left to open.", x.scope.Title, x.scope.coverage(), x.Sources, len(x.Indicators), x.FromMemory, x.OnlyRemembered)
	}
	text += fmt.Sprintf(" Skipped non-IP sources: %d; events: %d. Left out, not globally reachable: %d address(es), %d event(s) (%s). Retained redacted observations only. No incident claim.",
		x.SkippedSource, x.SkippedEvents, x.ExcludedSource, x.ExcludedEvents, x.Excluded())
	summary := common("note", objectID("note", x.instance, "export-summary", text), epoch, identityID)
	summary["content"] = text
	summary["object_refs"] = []string{identityID}
	return emit(summary)
}
