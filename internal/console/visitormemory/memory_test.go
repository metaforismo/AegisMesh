package visitormemory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

const day = 24 * time.Hour

// alone returns a memory that is never written, with small limits if given.
func alone(bounds *limits) *Memory {
	m := newMemory(Options{Tenant: "default", MaxAge: 90 * day}, defaultLimits)
	if bounds != nil {
		m.limits = *bounds
	}
	m.unsaved = ReasonEncryption
	m.Ready(start)
	return m
}

func seen(at time.Time, source string, rules ...string) evidenceindex.Summary {
	e := evidenceindex.Summary{Time: format(at.UnixNano()), Source: source, Sensor: event.SensorRef{ID: "web", Kind: "http"}, Classification: "interaction", RuleIDs: rules}
	for _, id := range rules {
		rule, _ := rulecatalog.Lookup(id)
		if evidenceindex.Rank(rule.Severity) > evidenceindex.Rank(e.Severity) {
			e.Severity = rule.Severity
		}
	}
	return e
}

func address(i int) string { return fmt.Sprintf("203.%d.%d.%d", i>>16&255, i>>8&255, i&255) }

func get(t *testing.T, m *Memory, key string) (Source, []Visit) {
	t.Helper()
	s, visits, ok := m.Source(key)
	if !ok {
		t.Fatalf("%s is not remembered", key)
	}
	return s, visits
}

func TestCatalogFitsTheMasks(t *testing.T) {
	if n := len(rulecatalog.All()); n > maxRules {
		t.Fatalf("%d rules", n)
	}
	for _, rule := range rulecatalog.All() {
		if !rulePattern.MatchString(rule.ID) {
			t.Errorf("%s would make a stored memory unreadable", rule.ID)
		}
	}
	if len(stages) > 8 || len(kinds) > 8 {
		t.Fatal("masks too narrow")
	}
}

// A visit cut by a restart is one visit, and the events written before it are
// not counted again when they are read back.
func TestRestartInTheMiddleOfAVisit(t *testing.T) {
	for name, stop := range map[string]func(*node){
		"orderly": (*node).stop,
		"crash after a save": func(n *node) {
			if err := n.memory.save(n.now, false); err != nil {
				n.t.Fatal(err)
			}
			n.append(probe(n.t, 100, n.now, "192.0.2.1", "/after-the-save"))
			if err := n.store.Flush(); err != nil {
				n.t.Fatal(err)
			}
			n.crash()
		},
		"crash before any save": func(n *node) { _ = n.store.Flush(); n.crash() },
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			for i := range 5 {
				n.now = start.Add(time.Duration(i) * time.Minute)
				n.append(probe(t, i+1, n.now, "192.0.2.1", "/a"))
			}
			stop(n)
			n.start()
			for i := range 5 {
				n.now = start.Add(time.Duration(10+i) * time.Minute)
				n.append(probe(t, i+10, n.now, "192.0.2.1", "/b"))
			}
			s, visits := get(t, n.memory, "192.0.2.1")
			if s.Visits != 1 || len(visits) != 1 || visits[0].EventCount != s.Events || s.Events != len(n.stored()) {
				t.Fatalf("%d events stored, remembered %+v %+v", len(n.stored()), s, visits)
			}
			n.check(n.stored())
		})
	}
}

// A visit that left the sample and the index is still there once, and one that
// is in both is not counted again.
func TestVisitInTheSampleIsNotAddedToTheMemory(t *testing.T) {
	n := newNode(t)
	for i := range 3 {
		n.now = start.Add(time.Duration(i) * time.Hour)
		n.append(probe(t, i+1, n.now, "192.0.2.1", "/a"))
	}
	sample := n.index.Analysis()
	sessions := evidenceview.Sessions("default", sample.Events)
	if s, _ := get(t, n.memory, "192.0.2.1"); len(sessions) != 3 || s.Visits != 3 || s.Events != 3 {
		t.Fatalf("sample has %d visits, memory %+v", len(sessions), s)
	}
}

// A late event extends, joins or opens a visit exactly as if it had come in
// order, and a reading made before it is not kept for the changed visit.
func TestLateEventsMoveVisits(t *testing.T) {
	n := newNode(t)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	n.now = at(600)
	n.append(probe(t, 1, at(100), "192.0.2.1", "/a"))
	n.append(probe(t, 2, at(150), "192.0.2.1", "/a"))
	n.append(probe(t, 3, at(300), "192.0.2.1", "/a"))
	n.memory.Tick(n.now)
	if _, visits := get(t, n.memory, "192.0.2.1"); len(visits) != 3 || visits[1].Reading == nil {
		t.Fatalf("%+v", visits)
	}
	n.append(probe(t, 4, at(125), "192.0.2.1", "/b")) // joins the first two
	if _, visits := get(t, n.memory, "192.0.2.1"); len(visits) != 2 || visits[1].EventCount != 3 || visits[1].Reading != nil {
		t.Fatalf("%+v", visits)
	}
	n.append(probe(t, 5, at(20), "192.0.2.1", "/c")) // opens an earlier one
	n.check(n.stored())
	if s, _ := get(t, n.memory, "192.0.2.1"); s.Visits != 3 || s.FirstSeen != format(at(20).UnixNano()) {
		t.Fatalf("%+v", s)
	}
}

// Beyond MaxVisits only sums are kept. They stay exact while events come in
// order, and say so when a late one makes them uncertain.
func TestOlderVisitsAreAddedUp(t *testing.T) {
	n := newNode(t)
	id := 0
	for visit := range 40 {
		for step, path := range scripts[visit/10%2] {
			for _, source := range []string{"192.0.2.1", "192.0.2.2"} {
				id++
				n.now = start.Add(time.Duration(visit)*2*time.Hour + time.Duration(step)*time.Second)
				n.append(probe(t, id, n.now, source, path))
			}
		}
		n.memory.Tick(n.now.Add(time.Hour))
	}
	n.memory.Tick(n.now.Add(time.Hour))
	want := recompute(n.stored())
	s, visits := get(t, n.memory, "192.0.2.1")
	if s.Visits != 40 || len(visits) != MaxVisits || s.VisitsApproximate || s.Events != 160 || s.FirstSeen != format(start.UnixNano()) {
		t.Fatalf("%+v, %d listed", s, len(visits))
	}
	if len(want.campaigns) != 2 {
		t.Fatalf("fixture: %d campaigns", len(want.campaigns))
	}
	for id, campaign := range want.campaigns {
		got, ok := n.memory.Campaigns().Get(id)
		// Readings are kept with listed visits only.
		got.AutomationCount, campaign.AutomationCount = nil, nil
		if !ok || !reflect.DeepEqual(got, campaign) {
			t.Errorf("got %s\nwant %s", text(got), text(campaign))
		}
	}
	n.stop()
	n.start()
	if again, _ := get(t, n.memory, "192.0.2.1"); !reflect.DeepEqual(again, s) {
		t.Fatalf("%+v after a restart, %+v before", again, s)
	}
	n.append(probe(t, 9999, start.Add(5*time.Hour), "192.0.2.1", "/late"))
	if s, _ = get(t, n.memory, "192.0.2.1"); !s.VisitsApproximate || s.Events != 161 {
		t.Fatalf("%+v", s)
	}
	for visit, want := range map[int]string{0: SeenUnknown, 1: SeenBefore, 39: SeenBefore} {
		at := start.Add(time.Duration(visit) * 2 * time.Hour)
		if got := n.memory.PlaceOf("192.0.2.2", at, n.now); got.Seen != want {
			t.Errorf("visit %d: %+v", visit, got)
		}
	}
}

func TestFloodKeepsAddressesThatMatchedARule(t *testing.T) {
	bounds := limits{sources: 1000, matched: 800, perNetwork: 100, networks: 4, bytes: MaxBytes}
	m := alone(&bounds)
	for i := range 700 {
		rule := "PRB-001"
		if i < 50 {
			rule = "HT-001"
		}
		m.Record(seen(start.Add(time.Duration(i)*time.Second), address(i), rule), Position{})
	}
	for i := range 5000 {
		m.Record(seen(start.Add(time.Hour+time.Duration(i)*time.Second), address(100000+i)), Position{})
	}
	for i := range 700 {
		if _, _, ok := m.Source(address(i)); !ok {
			t.Fatalf("one-event addresses pushed out %s, which matched a rule", address(i))
		}
	}
	now := start.Add(3 * time.Hour)
	status := m.Status(now)
	lastEvicted := start.Add(time.Hour + 4699*time.Second)
	if status.Sources != 1000 || status.EvictedSources != 4700 || status.LimitedBy != LimitEvictions || status.CompleteSince != format(lastEvicted.UnixNano()) {
		t.Fatalf("%+v", status)
	}

	// Nobody is called new on a time the memory no longer covers.
	if got := m.Seen([]string{address(104999), address(104999), address(0), "192.0.2.200"}, lastEvicted.Add(-time.Minute), now); got[0] != SeenUnknown || got[2] != SeenBefore || got[3] != SeenUnknown {
		t.Fatalf("%v", got)
	}
	if got := m.Seen([]string{address(104999)}, lastEvicted.Add(time.Second), now); got[0] != SeenFirst {
		t.Fatalf("%v", got)
	}

	// A flood that matches a minor rule cannot displace the severe ones.
	for i := range 5000 {
		m.Record(seen(start.Add(4*time.Hour+time.Duration(i)*time.Second), address(200000+i), "PRB-001"), Position{})
	}
	for i := range 50 {
		if _, _, ok := m.Source(address(i)); !ok {
			t.Fatal("a minor rule pushed out an address that sent a planted credential")
		}
	}
	if status = m.Status(now); status.MatchedRule != 800 || status.Sources != 1000 {
		t.Fatalf("%+v", status)
	}
}

// One host with a whole IPv6 /64 fills its own share and spoils only what can be
// said about its own network.
func TestOneNetworkCannotFillTheMemory(t *testing.T) {
	bounds := limits{sources: 1000, matched: 800, perNetwork: 100, networks: 4, bytes: MaxBytes}
	m := alone(&bounds)
	at := start.Add(time.Hour)
	for i := range 5000 {
		m.Record(seen(at, fmt.Sprintf("[2001:db8:0:1::%x]", i+1)), Position{})
	}
	later := at.Add(time.Minute)
	m.Record(seen(later, "192.0.2.1"), Position{})
	status := m.Status(later)
	if status.Sources != 101 || status.RefusedEvents != 4900 || status.EvictedSources != 0 || status.LimitedBy != LimitStart {
		t.Fatalf("%+v", status)
	}
	got := m.Seen([]string{"192.0.2.1", "[2001:db8:0:1::1]", "[2001:db8:0:1::fff]"}, at, later)
	if !slices.Equal(got, []string{SeenFirst, SeenUnknown, SeenUnknown}) {
		t.Fatalf("%v", got)
	}
	// Too many full networks are no longer told apart.
	for network := range 6 {
		for i := range 101 {
			m.Record(seen(at, fmt.Sprintf("[2001:db8:1:%x::%x]", network, i+1)), Position{})
		}
	}
	if status = m.Status(later); status.LimitedBy != LimitEvictions || len(m.refused) != 4 {
		t.Fatalf("%+v, %d networks", status, len(m.refused))
	}
}

func TestByteLimitHolds(t *testing.T) {
	bounds := limits{sources: 10000, matched: 8000, perNetwork: 512, networks: 4, bytes: 200 << 10}
	m := alone(&bounds)
	at := start
	for i := range 20000 {
		at = at.Add(31 * time.Second)
		e := seen(at, address(i%400))
		if i%3 == 0 {
			e = seen(at, address(i%400), "HT-001")
		}
		m.Record(e, Position{})
		if total := m.bytes[0] + m.bytes[1]; total > bounds.bytes {
			t.Fatalf("%d bytes", total)
		}
	}
	var weighed [2]int64
	matched := 0
	for _, s := range m.sources {
		weighed[min(s.class, 1)] += s.weigh()
		matched += min(s.class, 1)
	}
	if weighed != m.bytes || matched != m.matched || m.facts.Evicted == 0 {
		t.Fatalf("accounted %v, weighed %v; matched %d, counted %d", m.bytes, weighed, m.matched, matched)
	}
}

func TestAgeLimit(t *testing.T) {
	m := alone(nil)
	m.Record(seen(start.Add(time.Hour), "192.0.2.1"), Position{})
	m.Record(seen(start.Add(time.Hour), "192.0.2.2"), Position{})
	m.Record(seen(start.Add(80*day), "192.0.2.2"), Position{})
	now := start.Add(92 * day)
	m.Tick(now)
	if _, _, ok := m.Source("192.0.2.1"); ok {
		t.Fatal("remembered longer than the age limit")
	}
	s, visits := get(t, m, "192.0.2.2")
	if s.Visits != 2 || len(visits) != 1 || s.FirstSeen != format(start.Add(time.Hour).UnixNano()) {
		t.Fatalf("%+v %+v", s, visits)
	}
	if status := m.Status(now); status.LimitedBy != LimitAge || status.CompleteSince != format(now.Add(-90*day).UnixNano()) || status.EvictedSources != 0 {
		t.Fatalf("%+v", status)
	}
}

func TestSeenNeverClaimsMoreThanIsKnown(t *testing.T) {
	n := newNode(t)
	for i := range 4 {
		n.append(probe(t, i+1, start.Add(time.Duration(i)*day), fmt.Sprintf("192.0.2.%d", i+1), "/"))
	}
	n.now = start.Add(4 * day)
	n.stop()
	// Without a file, the memory is built from what is stored.
	if err := os.RemoveAll(filepath.Join(n.state(), dirName)); err != nil {
		t.Fatal(err)
	}
	n.start()
	keys := []string{"192.0.2.1", "192.0.2.2", "192.0.2.4"}
	if got := n.memory.Seen(keys, start, n.now); !slices.Equal(got, []string{SeenUnknown, SeenUnknown, SeenUnknown}) {
		t.Errorf("before counting began: %v", got)
	}
	if got := n.memory.Seen(keys, start.Add(2*day), n.now); !slices.Equal(got, []string{SeenBefore, SeenBefore, SeenFirst}) {
		t.Errorf("%v", got)
	}
	// The very first visit may have begun before the first stored event.
	if got := n.memory.PlaceOf("192.0.2.1", start, n.now); got.Seen != SeenUnknown || *got.Earlier != 0 {
		t.Errorf("%+v", got)
	}
	status := n.memory.Status(n.now)
	if !status.FromEvidence || status.CountingSince != format(start.UnixNano()) || status.State != StateOn || status.LimitedBy != LimitStart {
		t.Errorf("%+v", status)
	}
}

func TestUnreadableRecordsLimitTheClaim(t *testing.T) {
	n := newNode(t)
	n.append(probe(t, 1, start, "192.0.2.1", "/"))
	n.append(probe(t, 2, start.Add(day), "192.0.2.2", "/"))
	n.append(probe(t, 3, start.Add(2*day), "192.0.2.3", "/"))
	n.now = start.Add(3 * day)
	n.stop()
	if err := os.RemoveAll(filepath.Join(n.state(), dirName)); err != nil {
		t.Fatal(err)
	}
	names, _ := filepath.Glob(filepath.Join(n.dir, "data", "*.jsonl"))
	body, _ := os.ReadFile(names[0])
	lines := strings.SplitAfter(string(body), "\n")
	lines[1] = "{damaged\n"
	if err := os.WriteFile(names[0], []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	n.start()
	status := n.memory.Status(n.now)
	if status.UnreadableRecords != 1 || status.LimitedBy != LimitGap || status.CompleteSince != format(start.Add(2*day).UnixNano()) || status.Gap.From != format(start.UnixNano()) {
		t.Fatalf("%+v %+v", status, status.Gap)
	}
	n.stop()
	n.start()
	if again := n.memory.Status(n.now); again.UnreadableRecords != 1 || again.CompleteSince != status.CompleteSince {
		t.Fatalf("counted again after a restart: %+v", again)
	}
}

// If the evidence written after the last save is gone, nobody can say who came
// in between.
func TestLostSegmentIsAGap(t *testing.T) {
	n := newNode(t)
	n.append(probe(t, 1, start, "192.0.2.1", "/"))
	if err := n.memory.save(n.now, false); err != nil {
		t.Fatal(err)
	}
	savedAt := n.now
	n.crash()
	names, _ := filepath.Glob(filepath.Join(n.dir, "data", "*.jsonl"))
	if err := os.Remove(names[0]); err != nil {
		t.Fatal(err)
	}
	n.now = start.Add(day)
	n.start()
	status := n.memory.Status(n.now)
	if status.LimitedBy != LimitGap || status.Gap.From != format(savedAt.UnixNano()) || status.CompleteSince != format(n.now.UnixNano()) || status.Sources != 1 {
		t.Fatalf("%+v %+v", status, status.Gap)
	}
	n.stop()
	n.start()
	if again := n.memory.Status(n.now); again.CompleteSince != status.CompleteSince {
		t.Fatalf("an orderly restart moved it: %+v", again)
	}
}

// Forwarded events are not read back. If any were stored after the last save, or
// before there was a memory, nobody may be called new on their account.
func TestForwardedEventsNobodyCounted(t *testing.T) {
	dir := t.TempDir()
	open := func(now, forwardedAt time.Time) *Memory {
		m := Open(dir, Options{Tenant: "bravo", MaxAge: 90 * day, ForwardedAt: forwardedAt})
		m.Ready(now)
		m.Begin(now)
		return m
	}
	hour := func(n int) time.Time { return start.Add(time.Duration(n) * time.Hour) }

	m := open(hour(0), hour(-5)) // the hub stored events before it had a memory
	if status := m.Status(hour(0)); status.LimitedBy != LimitGap && status.CountingSince != status.CompleteSince || status.CompleteSince != format(hour(0).UnixNano()) {
		t.Fatalf("%+v", status)
	}
	m.Record(seen(hour(1), "192.0.2.1"), Position{})
	if err := m.Close(hour(2)); err != nil {
		t.Fatal(err)
	}
	// In this order: the memory writes down a gap once it has found one.
	for _, test := range []struct {
		name      string
		forwarded time.Time
		gap       bool
	}{
		{"all saved", hour(1), false},
		{"stored after the save, then a crash", hour(3), true},
	} {
		m = open(hour(4), test.forwarded)
		status := m.Status(hour(4))
		if moved := status.CompleteSince == format(hour(4).UnixNano()); moved != test.gap || status.Sources != 1 {
			t.Errorf("%s: %+v", test.name, status)
		}
	}

	// The same for a node that also has evidence of its own to read.
	n := newNode(t)
	n.append(probe(t, 1, start, "192.0.2.1", "/"))
	n.now = start.Add(day)
	n.stop()
	if _, err := Remove(n.state()); err != nil {
		t.Fatal(err)
	}
	n.options = func(opts *Options) { opts.ForwardedAt = start.Add(time.Hour) }
	n.start()
	if status := n.memory.Status(n.now); status.CompleteSince != format(n.now.UnixNano()) || status.CountingSince != format(start.UnixNano()) {
		t.Fatalf("%+v", status)
	}
}

func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(filepath.Join(dir, dirName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(dir, dirName, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[entry.Name()] = string(body)
	}
	return out
}

func TestUnusableFilesAreLeftAlone(t *testing.T) {
	for name, test := range map[string]struct {
		reason string
		change func(body string) string
	}{
		"newer":   {ReasonNewer, func(body string) string { return strings.Replace(body, "visitor-memory/v1", "visitor-memory/v2", 1) }},
		"cut":     {ReasonDamaged, func(body string) string { return body[:len(body)/2] }},
		"unknown": {ReasonDamaged, func(body string) string { return strings.Replace(body, `{"schema"`, `{"extra":1,"schema"`, 1) }},
		"tenant":  {ReasonDamaged, func(body string) string { return strings.Replace(body, `"tenant":"default"`, `"tenant":"other"`, 1) }},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.append(probe(t, 1, start, "192.0.2.1", "/"))
			n.append(probe(t, 2, start.Add(day), "192.0.2.1", "/"))
			n.now = start.Add(2 * day)
			n.stop()
			path := filepath.Join(n.state(), dirName, manifestName)
			body, _ := os.ReadFile(path)
			if err := os.WriteFile(path, []byte(test.change(string(body))), 0o600); err != nil {
				t.Fatal(err)
			}
			before := files(t, n.state())
			n.start()
			status := n.memory.Status(n.now)
			if status.State != StateUnsaved || status.Reason != test.reason {
				t.Fatalf("%+v", status)
			}
			// It still answers from the stored evidence.
			if s, _ := get(t, n.memory, "192.0.2.1"); s.Visits != 2 {
				t.Fatalf("%+v", s)
			}
			n.append(probe(t, 3, start.Add(2*day), "192.0.2.1", "/"))
			n.memory.Tick(n.now.Add(time.Hour))
			n.stop()
			if !reflect.DeepEqual(before, files(t, n.state())) {
				t.Fatal("files that could not be read were changed")
			}
		})
	}
}

// Whatever step a write is interrupted at, the next start finds the state
// before it or after it, and the events in between are counted from storage.
func TestInterruptedWrite(t *testing.T) {
	n := newNode(t)
	for i := range 60 {
		n.append(probe(t, i+1, start.Add(time.Duration(i)*time.Second), address(i), "/"))
	}
	n.stop()
	before := files(t, n.state())
	n.start()
	for i := range 60 {
		n.append(probe(t, i+101, start.Add(time.Duration(i)*time.Hour), address(i), "/"))
	}
	n.now = start.Add(100 * time.Hour)
	n.stop()
	after := files(t, n.state())
	restore := func(state map[string]string) {
		dir := filepath.Join(n.state(), dirName)
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range state {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	union := func(manifest string) map[string]string {
		out := map[string]string{}
		for _, state := range []map[string]string{before, after} {
			for name, body := range state {
				out[name] = body
			}
		}
		out[manifestName] = manifest
		return out
	}
	half := union(before[manifestName])
	for name := range after {
		if _, old := before[name]; !old {
			half[name] = after[name][:len(after[name])/2]
			break
		}
	}
	half[manifestName+".tmp"] = after[manifestName][:100]
	first := map[string]string{}
	for name, body := range after {
		if name != manifestName {
			first[name] = body
		}
	}
	for name, state := range map[string]map[string]string{
		"a part half written":          half,
		"parts written, not committed": union(before[manifestName]),
		"committed, not cleaned":       union(after[manifestName]),
		"the very first write":         first,
	} {
		t.Run(name, func(t *testing.T) {
			restore(state)
			n.start()
			if status := n.memory.Status(n.now); status.State != StateOn || status.Reason != "" {
				t.Fatalf("%+v", status)
			}
			n.check(n.stored())
			n.stop()
			for file := range files(t, n.state()) {
				if strings.HasSuffix(file, ".tmp") || file != manifestName && !strings.Contains(files(t, n.state())[manifestName], file) {
					t.Errorf("%s was left behind", file)
				}
			}
		})
	}
}

func TestNotWrittenBelowTheWatermarkOrAfterAFailure(t *testing.T) {
	n := newNode(t)
	room := false
	var asked int64
	n.memory.opts.Room = func(bytes int64) bool { asked = bytes; return room }
	n.append(probe(t, 1, start, "192.0.2.1", "/"))
	n.memory.Tick(start.Add(time.Hour))
	if status := n.memory.Status(start); status.Reason != ReasonDiskLow || status.State != StateOn || asked < 200 {
		t.Fatalf("%+v, asked for %d bytes", status, asked)
	}
	if body := files(t, n.state())[manifestName]; strings.Contains(body, ".json") {
		t.Fatal("written below the watermark")
	}
	room = true
	n.memory.Tick(start.Add(time.Hour + 30*time.Second)) // too soon
	if n.memory.Status(start).Reason != ReasonDiskLow {
		t.Fatal("the pause between writes is not kept")
	}
	n.memory.Tick(start.Add(2 * time.Hour))
	if n.memory.Status(start).Reason != "" {
		t.Fatalf("%+v", n.memory.Status(start))
	}
	dir := filepath.Join(n.state(), dirName)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	n.append(probe(t, 2, start.Add(2*time.Hour), "192.0.2.2", "/"))
	n.memory.Tick(start.Add(3 * time.Hour))
	if n.memory.Status(start).Reason != ReasonWrite {
		t.Fatalf("%+v", n.memory.Status(start))
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	n.now = start.Add(4 * time.Hour)
	n.stop()
	n.start()
	n.check(n.stored())
}

func TestWritesArePaced(t *testing.T) {
	m := Open(t.TempDir(), Options{Tenant: "default", MaxAge: 90 * day})
	m.Ready(start)
	m.Begin(start)
	for i := range MaxSources {
		m.Record(seen(start.Add(time.Duration(i)*time.Millisecond), address(i)), Position{})
	}
	now := start.Add(time.Hour)
	m.Tick(now)
	written := int64(0)
	for _, ref := range m.files {
		written += ref.Bytes
	}
	if want := time.Duration(written/SaveBytesPerSecond) * time.Second; written == 0 || m.nextSave.Sub(now) != max(want, SaveEvery) {
		t.Fatalf("%d bytes, next write in %s", written, m.nextSave.Sub(now))
	}
	// One address changes one part.
	m.Record(seen(now, address(1)), Position{})
	m.Tick(now.Add(time.Hour))
	changed := 0
	for _, ref := range m.files {
		if strings.HasSuffix(ref.File, fmt.Sprintf("-%d.json", m.fileCount)) {
			changed++
		}
	}
	if changed != 1 {
		t.Fatalf("%d parts written", changed)
	}
}

func TestEncryptedEvidenceIsNeverSummarisedOnDisk(t *testing.T) {
	dir := t.TempDir()
	plain := Open(dir, Options{Tenant: "default", MaxAge: 90 * day})
	plain.Ready(start)
	plain.Begin(start)
	if len(files(t, dir)) == 0 {
		t.Fatal("fixture: nothing written")
	}
	m := Open(dir, Options{Tenant: "default", MaxAge: 90 * day, Unsaved: ReasonEncryption})
	m.Ready(start)
	if len(files(t, dir)) == 0 {
		t.Fatal("deleted before the process was going to run")
	}
	m.Begin(start)
	m.Record(seen(start, "192.0.2.1"), Position{})
	m.Tick(start.Add(time.Hour))
	if err := m.Close(start.Add(2 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	status := m.Status(start)
	if len(entries) != 0 || status.State != StateUnsaved || status.Reason != ReasonEncryption || status.SavedAt != "" || status.Sources != 1 {
		t.Fatalf("%v %+v", entries, status)
	}
}

// Building a system without running it, as a configuration check does beside a
// running one, must not touch the files.
func TestNothingIsWrittenBeforeBegin(t *testing.T) {
	n := newNode(t)
	n.append(probe(t, 1, start, "192.0.2.1", "/"))
	n.stop()
	before := files(t, n.state())
	m := Open(n.state(), Options{Tenant: "default", MaxAge: 90 * day})
	m.Ready(start)
	m.Record(seen(start, "192.0.2.2"), Position{})
	m.Tick(start.Add(time.Hour))
	_ = m.Close(start.Add(time.Hour))
	off := Open(n.state(), Options{Tenant: "default", Unsaved: ReasonDisabled})
	off.Ready(start)
	_ = off.Close(start)
	if !reflect.DeepEqual(before, files(t, n.state())) {
		t.Fatal("files changed")
	}
	if err := os.WriteFile(filepath.Join(n.state(), dirName, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	off.Begin(start)
	if status := off.Status(start); status.State != StateOff || status.Reason != ReasonNotDeleted {
		t.Fatalf("%+v", status)
	}
}

func TestRemove(t *testing.T) {
	n := newNode(t)
	n.append(probe(t, 1, start, "192.0.2.1", "/"))
	n.stop()
	dir := filepath.Join(n.state(), dirName)
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	if had, err := Remove(n.state()); !had || err == nil {
		t.Fatalf("%v %v", had, err)
	}
	if left := files(t, n.state()); len(left) != 1 || left["notes.txt"] == "" {
		t.Fatalf("left %v", left)
	}
	if err := os.Remove(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if had, err := Remove(n.state()); !had || err != nil {
		t.Fatalf("%v %v", had, err)
	}
	if had, err := Remove(n.state()); had || err != nil {
		t.Fatalf("%v %v", had, err)
	}
}

// Nothing an attacker wrote reaches the files: paths, user agents, tool names,
// sensor ids off the grammar and sources that are no address.
func TestNoObservedTextIsStored(t *testing.T) {
	n := newNode(t)
	const mark = "SYNTHETIC-MARK"
	id := 0
	for _, source := range []string{"192.0.2.1", "192.0.2.2"} {
		for i := range 5 {
			id++
			n.append(envelope(t, id, start.Add(time.Duration(id)*time.Second), source, "web", "http", event.ClassificationInteraction,
				fmt.Sprintf(`{"method":"GET","path":"/%s-%c","user_agent":"%s","response":{"status":404}}`, mark, 'a'+i, mark)))
		}
	}
	bad := probe(t, 90, start, mark+".example", "/")
	n.append(bad)
	sensor := probe(t, 91, start.Add(2*time.Hour), "192.0.2.1", "/")
	sensor.Sensor.ID = mark + " <b>"
	n.append(sensor)
	n.append(envelope(t, 92, start, "sensor:"+mark, "correlate", "correlation", event.ClassificationCorrelationSignal, `{"rule_id":"COR-005","summary":"`+mark+`"}`))
	n.now = start.Add(day)
	n.stop()
	for name, body := range files(t, n.state()) {
		if strings.Contains(body, mark) {
			t.Errorf("%s holds observed text: %s", name, body)
		}
	}
	status := n.memory.Status(n.now)
	if s, _ := get(t, n.memory, "192.0.2.1"); status.UnattributedEvents != 2 || !s.SensorsTruncated || len(n.memory.Campaigns().List) != 1 {
		t.Fatalf("%+v %+v", status, s)
	}
}

// Readers and the writer to disk work on sources nobody changes any more.
func TestReadersKeepTheirState(t *testing.T) {
	m := alone(nil)
	m.Record(seen(start, "192.0.2.1", "HT-001"), Position{})
	held := m.all()
	before := text(held[0])
	m.Record(seen(start.Add(time.Minute), "192.0.2.1", "PRB-001"), Position{})
	m.Record(seen(start.Add(day), "192.0.2.1"), Position{})
	if after := text(held[0]); after != before {
		t.Fatalf("%s became %s", before, after)
	}
	if s, _ := get(t, m, "192.0.2.1"); s.Events != 3 || s.Visits != 2 {
		t.Fatalf("%+v", s)
	}
}

// An old reading stays as it was made, with its version, once the events are
// gone; while they are at hand it is made again.
func TestReadingsKeepTheirVersion(t *testing.T) {
	n := newNode(t)
	for i := range 4 {
		n.append(probe(t, i+1, start.Add(time.Duration(i)*time.Second), "192.0.2.1", scripts[0][i]))
	}
	n.now = start.Add(day)
	n.memory.Tick(n.now)
	n.memory.mu.Lock()
	v := &n.memory.mutable(n.memory.sources["192.0.2.1"]).Visits[0]
	v.Version, v.Reading = 0, slices.Index(readings, evidenceview.AssessmentHuman)
	n.memory.touch("192.0.2.1")
	n.memory.mu.Unlock()
	if _, visits := get(t, n.memory, "192.0.2.1"); visits[0].Reading.Current || visits[0].Reading.Assessment != evidenceview.AssessmentHuman {
		t.Fatalf("%+v", visits[0].Reading)
	}
	n.stop()
	n.start()
	if _, visits := get(t, n.memory, "192.0.2.1"); !visits[0].Reading.Current || visits[0].Reading.Assessment != evidenceview.AssessmentInconclusive {
		t.Fatalf("not read again: %+v", visits[0].Reading)
	}
}

// Readers, writers and saves run together in the console; the race detector
// watches, and the figures still add up.
func TestConcurrentUse(t *testing.T) {
	m := Open(t.TempDir(), Options{Tenant: "default", MaxAge: 90 * day})
	m.Ready(start)
	m.Begin(start)
	var wg sync.WaitGroup
	const writers, each = 4, 2000
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				m.Record(seen(start.Add(time.Duration(i)*time.Second), address(i%50), "HT-001"), Position{Segment: "", Record: uint64(w)})
			}
		}()
	}
	done := make(chan struct{})
	for _, read := range []func(){
		func() { m.Sources() }, func() { m.Campaigns() }, func() { m.Source(address(1)); m.About([]string{address(2)}) },
		func() {
			m.Status(start)
			m.PlaceOf(address(3), start, start)
			m.Seen([]string{address(4)}, start, start)
		},
		func() { _ = m.save(start, false) }, func() { m.Tick(start.Add(time.Hour)) },
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					read()
				}
			}
		}()
	}
	for {
		total := 0
		for _, s := range m.Sources() {
			total += s.Events
		}
		if total == writers*each {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(done)
	wg.Wait()
}

func TestLedger(t *testing.T) {
	name := func(i int) string {
		return "events-" + start.Add(time.Duration(i)*time.Second).Format("20060102T150405.000000000Z") + ".jsonl"
	}
	l := ledger{}
	for i := range maxSegments + 100 {
		l.advance(Position{name(i), 7})
	}
	l.prune()
	if len(l.Segments) != maxSegments {
		t.Fatal(len(l.Segments))
	}
	for _, test := range []struct {
		at   Position
		want bool
	}{
		{Position{name(3), 9}, true}, {Position{name(500), 7}, true}, {Position{name(500), 8}, false},
		{Position{name(maxSegments + 200), 1}, false}, {Position{}, false},
	} {
		if got := l.counted(test.at); got != test.want {
			t.Errorf("%+v: %v", test.at, got)
		}
	}
}

func TestNoMemory(t *testing.T) {
	for want, m := range map[string]*Memory{"": nil, ReasonDisabled: Open(t.TempDir(), Options{Unsaved: ReasonDisabled})} {
		m.Record(seen(start, "192.0.2.1"), Position{})
		m.Replay(seen(start, "192.0.2.1"), Position{})
		m.Skip(Position{}, true)
		m.AssessFrom(nil)
		m.Ready(start)
		m.Tick(start)
		if m.Close(start) != nil || m.Status(start) != (Status{State: StateOff, Reason: want}) || len(m.Sources()) != 0 || len(m.Campaigns().List) != 0 ||
			len(m.Members("cmp_000000000000", 5)) != 0 || m.PlaceOf("192.0.2.1", start, start).Seen != SeenUnknown || m.Seen([]string{"x"}, start, start)[0] != SeenUnknown {
			t.Errorf("%q", want)
		}
		if _, _, ok := m.Source("192.0.2.1"); ok {
			t.Error("a source from nowhere")
		}
	}
}

func FuzzDecode(f *testing.F) {
	m := newMemory(Options{Tenant: "default", MaxAge: 90 * day}, defaultLimits)
	for i := range 40 {
		m.count(seen(start.Add(time.Duration(i)*time.Hour), "192.0.2.1", "HT-001"))
		m.sources["192.0.2.1"].Visits[len(m.sources["192.0.2.1"].Visits)-1].Assessed = i % 2
	}
	part := shardOf("192.0.2.1")
	body, _ := json.Marshal(shard{Schema: Schema, Part: part, Sources: []*source{m.sources["192.0.2.1"]}})
	f.Add(body, part)
	head, _ := json.Marshal(manifest{Schema: Schema, Tenant: "default", SavedAt: start.UnixNano(), Facts: facts{Since: start.UnixNano(), Built: start.UnixNano()},
		Ledger: ledger{Segments: []mark{{"events-20261101T080000.000000000Z.jsonl", 3}}}, Refused: []refusedNetwork{{"2001:db8::/64", start.UnixNano()}}, Parts: make([]shardRef, shardCount)})
	f.Add(head, -1)
	f.Add([]byte(`{"schema":"aegismesh.visitor-memory/v1","part":0,"sources":[null]}`), 0)
	f.Fuzz(func(t *testing.T, body []byte, part int) {
		if data, err := decodeManifest(body); err == nil {
			again, err := json.Marshal(data)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeManifest(again); err != nil {
				t.Fatalf("accepted once only: %s", again)
			}
		}
		sources, err := decodeShard(body, part)
		if err != nil {
			return
		}
		again, err := json.Marshal(shard{Schema: Schema, Part: part, Sources: sources})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeShard(again, part); err != nil {
			t.Fatalf("accepted once only: %s", again)
		}
		// What is accepted can be used.
		m := newMemory(Options{Tenant: "default", MaxAge: 90 * day}, defaultLimits)
		m.adopt(manifest{Parts: make([]shardRef, shardCount)}, sources)
		m.Ready(start)
		m.Campaigns()
		for _, s := range m.Sources() {
			_, _, _ = m.Source(s.Source)
			m.Record(seen(start, s.Source, "HT-001"), Position{})
		}
		for _, s := range m.all() {
			if !s.valid() {
				t.Fatalf("became invalid: %s", text(s))
			}
		}
	})
}

// A memory written before correlation signals had a severity says none for
// them. What is stored is corrected by the rules stored with it.
func TestOldSeveritiesFollowTheCatalog(t *testing.T) {
	n := newNode(t)
	n.append(probe(t, 1, start, "192.0.2.1", "/a"))
	n.memory.mu.Lock()
	s := n.memory.mutable(n.memory.sources["192.0.2.1"])
	s.Rules, s.Severity = []string{"COR-005", "COR-008"}, 0
	s.Visits[0].Rules, s.Visits[0].Severity = 1, 0
	s.Older = &older{Visits: 1, FirstEnd: s.First, End: s.First, Folds: []fold{{Campaign: "0123456789ab", Steps: 3, Start: s.First, End: s.First, Visits: 1, Events: 1, Rules: 2}}}
	old := *s.clone(0)
	n.memory.mu.Unlock()
	body, err := json.Marshal(shard{Schema: Schema, Part: shardOf(old.Key), Sources: []*source{&old}})
	if err != nil {
		t.Fatal(err)
	}
	read, err := decodeShard(body, shardOf(old.Key))
	if err != nil {
		t.Fatal(err)
	}
	if got := read[0]; severity[got.Severity] != "critical" || severity[got.Visits[0].Severity] != "low" || severity[got.Older.Folds[0].Severity] != "critical" || !got.valid() {
		t.Fatalf("%+v %+v", got, got.Older)
	}
}
