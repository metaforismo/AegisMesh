package indicatorexport

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

func exportEvent(i int, source string, rules ...string) evidenceindex.Summary {
	return evidenceindex.Summary{ID: fmt.Sprintf("%032x", i), Time: time.Unix(1000+int64(i), 0).UTC().Format(time.RFC3339Nano), Source: source, RuleIDs: rules}
}

func TestCollectCanonicalIPsAndSkippedKeys(t *testing.T) {
	events := []evidenceindex.Summary{exportEvent(1, "192.0.2.1"), exportEvent(2, "::ffff:192.0.2.1"), exportEvent(3, "2001:db8::1"), exportEvent(4, "bad.test"), exportEvent(5, "bad.test"), exportEvent(6, "fe80::1%en0"), exportEvent(7, "192.0.2.1:44")}
	result, err := Collect(events)
	if err != nil || len(result.Indicators) != 2 || len(result.Indicators[0].EventRefs) != 2 || result.SkippedSource != 3 || result.SkippedEvents != 4 {
		t.Fatal(result, err)
	}
	for _, format := range []string{"stix", "csv", "txt"} {
		t.Run(format, func(t *testing.T) {
			body, _, err := Render(Input{Events: events}, format, "test")
			if err != nil || bytes.Contains(body, []byte("bad.test")) || bytes.Contains(body, []byte("%en0")) {
				t.Fatal("untrusted non-IP leaked or render failed", err)
			}
			if format == "csv" {
				rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
				if err != nil || len(rows) != 3 || rows[1][7] != "3" {
					t.Fatal(rows, err)
				}
			}
			if format == "txt" && (!bytes.HasPrefix(body, []byte("# PROPOSED")) || !bytes.Contains(body, []byte("never applied"))) {
				t.Fatal("missing proposal boundary")
			}
		})
	}
}

func TestSTIXRequiredPropertiesAndReferences(t *testing.T) {
	events := []evidenceindex.Summary{exportEvent(1, "192.0.2.1", "HT-001", "AGT-001"), exportEvent(2, "2001:db8::1", "COR-006")}
	body, _, err := Render(Input{Events: events}, "stix", "synthetic-instance")
	if err != nil {
		t.Fatal(err)
	}
	events[0], events[1] = events[1], events[0]
	again, _, err := Render(Input{Events: events}, "stix", "synthetic-instance")
	if err != nil || !bytes.Equal(body, again) {
		t.Fatal("non-deterministic export")
	}
	var bundle struct {
		Type    string           `json:"type"`
		ID      string           `json:"id"`
		Objects []map[string]any `json:"objects"`
	}
	if json.Unmarshal(body, &bundle) != nil || bundle.Type != "bundle" || len(bundle.Objects) < 8 {
		t.Fatal("invalid bundle")
	}
	uuid5 := regexp.MustCompile(`^[a-z-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuid5.MatchString(bundle.ID) {
		t.Fatal(bundle.ID)
	}
	required := map[string][]string{
		"identity":       {"name", "identity_class"},
		"indicator":      {"pattern", "pattern_type", "valid_from"},
		"note":           {"content", "object_refs"},
		"attack-pattern": {"name", "external_references"},
		"relationship":   {"relationship_type", "source_ref", "target_ref"},
	}
	ids, types := map[string]bool{}, map[string]int{}
	for _, object := range bundle.Objects {
		kind, ok := object["type"].(string)
		if !ok || required[kind] == nil {
			t.Fatal("unknown type", object)
		}
		types[kind]++
		for _, property := range append([]string{"type", "id", "spec_version", "created", "modified"}, required[kind]...) {
			if object[property] == nil || object[property] == "" {
				t.Fatalf("missing %s: %+v", property, object)
			}
		}
		id := object["id"].(string)
		if !uuid5.MatchString(id) || ids[id] || !strings.HasPrefix(id, kind+"--") || object["spec_version"] != "2.1" {
			t.Fatal("invalid ID/version", object)
		}
		ids[id] = true
		created, ce := time.Parse(time.RFC3339Nano, object["created"].(string))
		modified, me := time.Parse(time.RFC3339Nano, object["modified"].(string))
		if ce != nil || me != nil || modified.Before(created) {
			t.Fatal("invalid timestamps", object)
		}
		if kind == "indicator" {
			if object["pattern_type"] != "stix" || object["pattern_version"] != "2.1" || object["confidence"] != float64(Confidence) {
				t.Fatal(object)
			}
			pattern := object["pattern"].(string)
			parts := strings.Split(pattern, "'")
			if len(parts) != 3 {
				t.Fatal(pattern)
			}
			ip, err := netip.ParseAddr(parts[1])
			kind := "ipv6-addr"
			if ip.Is4() {
				kind = "ipv4-addr"
			}
			if err != nil || pattern != "["+kind+":value = '"+ip.String()+"']" {
				t.Fatal(pattern)
			}
			if _, err := time.Parse(time.RFC3339Nano, object["valid_from"].(string)); err != nil {
				t.Fatal(err)
			}
		}
		if kind == "attack-pattern" {
			ref := object["external_references"].([]any)[0].(map[string]any)
			if (ref["source_name"] != "mitre-attack" && ref["source_name"] != "mitre-atlas") || ref["external_id"] == "" {
				t.Fatal(ref)
			}
		}
	}
	for kind := range required {
		if types[kind] == 0 {
			t.Fatalf("missing type %s", kind)
		}
	}
	for _, object := range bundle.Objects {
		for _, key := range []string{"created_by_ref", "source_ref", "target_ref"} {
			if ref, ok := object[key].(string); ok && !ids[ref] {
				t.Fatalf("dangling %s: %s", key, ref)
			}
		}
		if refs, ok := object["object_refs"].([]any); ok {
			if len(refs) == 0 {
				t.Fatal("empty refs")
			}
			for _, ref := range refs {
				if !ids[ref.(string)] {
					t.Fatal("dangling note ref")
				}
			}
		}
	}
	if !bytes.Contains(body, []byte("local:00000000000000000000000000000001")) {
		t.Fatal("missing event link")
	}
}

func TestExportBounds(t *testing.T) {
	if _, err := Collect(make([]evidenceindex.Summary, MaxEvents+1)); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	if _, err := collect(Input{Remembered: make([]Remembered, MaxEvents+1)}); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
	events, rules := []evidenceindex.Summary{}, []string{}
	for _, rule := range rulecatalog.All() {
		rules = append(rules, rule.ID)
	}
	for i := 0; i < MaxEvents; i++ {
		events = append(events, exportEvent(i, fmt.Sprintf("2001:db8::%x", i+1), rules...))
	}
	body, _, err := Render(Input{Events: events}, "stix", "test")
	if !errors.Is(err, ErrLimit) || body != nil {
		t.Fatal("partial/oversized output", err)
	}
	if _, _, err := Render(Input{}, "invalid", "test"); err == nil {
		t.Fatal("invalid format")
	}
}

// TestNonGlobalAddressesAreLeftOutAndCounted: a list meant for blocking must
// never contain the operator's own host or networks, and says what it omits.
func TestNonGlobalAddressesAreLeftOutAndCounted(t *testing.T) {
	events := []evidenceindex.Summary{
		exportEvent(1, "127.0.0.1"), exportEvent(2, "127.0.0.1"), exportEvent(3, "::1"), exportEvent(4, "10.0.0.8"), exportEvent(5, "169.254.169.254"),
		exportEvent(6, "8.8.8.8"), exportEvent(7, "[2606:4700::1111]"), exportEvent(8, "192.0.2.9"), exportEvent(9, "0.0.0.0"), exportEvent(10, "224.0.0.5"),
	}
	result, err := Collect(events)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, indicator := range result.Indicators {
		got = append(got, indicator.IP)
	}
	if fmt.Sprint(got) != "[192.0.2.9 2606:4700::1111 8.8.8.8]" || result.ExcludedSource != 6 || result.ExcludedEvents != 7 ||
		fmt.Sprint(result.ExcludedReasons) != "map[link_local:1 loopback:2 multicast:1 private:1 unspecified:1]" || result.Documentation != 1 {
		t.Fatalf("%v %+v", got, result)
	}
	for _, format := range []string{"stix", "csv", "txt"} {
		body, _, err := Render(Input{Events: events}, format, "test")
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range []string{"127.0.0.1", "::1'", "10.0.0.8", "169.254.169.254", "0.0.0.0", "224.0.0.5"} {
			if bytes.Contains(body, []byte(address)) {
				t.Errorf("%s contains %s", format, address)
			}
		}
		for _, want := range []string{"loopback", "link_local"} {
			if !bytes.Contains(body, []byte(want)) {
				t.Errorf("%s does not say why addresses were left out (%s):\n%s", format, want, body)
			}
		}
	}
	body, _, err := Render(Input{Events: events[:3]}, "txt", "test")
	if err != nil || !bytes.Contains(body, []byte("# Left out, not globally reachable: 2 address(es), 3 event(s) (loopback 2).")) {
		t.Fatalf("a list of local addresses only must be empty and say so: %v\n%s", err, body)
	}
}

// TestRememberedAddressesAndScope: a file holds the addresses whose events are
// gone, once each and with the remembered figures, and says what it covers.
func TestRememberedAddressesAndScope(t *testing.T) {
	in := Input{
		Events: []evidenceindex.Summary{exportEvent(1, "192.0.2.1", "HT-001"), exportEvent(2, "192.0.2.2"), exportEvent(3, "127.0.0.1"), exportEvent(4, "not-an-ip"), exportEvent(5, "::ffff:192.0.2.2")},
		Remembered: []Remembered{
			{Source: "192.0.2.1", FirstSeen: "2026-01-01T00:00:00Z", LastSeen: "2026-01-03T00:00:00Z", Events: 7, RuleIDs: []string{"AGT-001"}},
			{Source: "192.0.2.3", FirstSeen: "2026-01-01T00:00:00Z", LastSeen: "2026-01-02T00:00:00Z", Events: 2},
			{Source: "127.0.0.1", FirstSeen: "2026-01-01T00:00:00Z", LastSeen: "2026-01-02T00:00:00Z", Events: 9},
			{Source: "::1", FirstSeen: "2026-01-01T00:00:00Z", LastSeen: "2026-01-02T00:00:00Z", Events: 3},
		},
		Scope: Scope{Title: "addresses seen in the last 7d", Since: "2026-01-01T00:00:00Z", Missing: "Synthetic reason."},
	}
	for _, format := range []string{"txt", "csv", "stix"} {
		body, result, err := Render(in, format, "test")
		if err != nil {
			t.Fatal(err)
		}
		if result.Sources != 7 || len(result.Indicators) != 3 || result.SkippedSource != 1 || result.ExcludedSource != 2 || result.ExcludedEvents != 12 || result.MergedSources != 1 || result.FromMemory != 2 || result.OnlyRemembered != 1 || result.PartlyRemembered != 1 {
			t.Fatalf("%+v", result)
		}
		if first := result.Indicators[0]; first.IP != "192.0.2.1" || first.Events != 7 || len(first.EventRefs) != 1 || first.LastSeen != "2026-01-03T00:00:00.000000000Z" || fmt.Sprint(first.RuleIDs) != "[AGT-001 HT-001]" {
			t.Fatalf("%+v", first)
		}
		for _, want := range map[string][]string{
			"txt":  {"NOT COMPLETE. Synthetic reason.", "Source keys in the scope: 7; addresses in this file: 3.", "# Figures from the visitor memory: 2 address(es). Of these, 1 have no event left that can be opened in the console, and 1 have only some.", "\n192.0.2.3\n"},
			"csv":  {"covers_since,seen_times_cover\n", ",the_selection_only\n", "visitor_memory,addresses seen in the last 7d,7,false,2026-01-01T00:00:00Z", "192.0.2.2,ipv4-addr"},
			"stix": {"Times are those of this selection, not of the first contact.", "NOT COMPLETE. Synthetic reason.", "Source keys in the scope: 7; addresses in this file: 3; figures of 2 from the visitor memory, of which 1 have", "No event of this address can be opened any more.", "counted 7 event(s)"},
		}[format] {
			if !bytes.Contains(body, []byte(want)) {
				t.Errorf("%s lacks %q:\n%s", format, want, body)
			}
		}
		if format == "stix" && !json.Valid(body) {
			t.Error("invalid JSON")
		}
	}
	in.Scope.Complete = true
	if body, _, err := Render(in, "txt", "test"); err != nil || !bytes.Contains(body, []byte("last 7d. Complete.")) || bytes.Contains(body, []byte("NOT")) {
		t.Fatalf("%v\n%s", err, body)
	}
}
