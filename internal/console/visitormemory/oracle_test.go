package visitormemory

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/storage"
)

var start = time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)

// node is the runtime's wiring in small: a real store, a real index and the
// memory, with crashes and restarts.
type node struct {
	t        *testing.T
	dir      string
	capacity int
	segment  int64
	now      time.Time
	store    *storage.Store
	index    *evidenceindex.Index
	memory   *Memory
	options  func(*Options)
}

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{t: t, dir: t.TempDir(), capacity: 50000, segment: 32 << 10, now: start}
	if err := os.Mkdir(n.state(), 0o700); err != nil {
		t.Fatal(err)
	}
	n.start()
	return n
}

func (n *node) state() string { return filepath.Join(n.dir, "state") }

func (n *node) start() {
	n.t.Helper()
	var err error
	if n.store, err = storage.New(storage.Options{Dir: filepath.Join(n.dir, "data"), MaxFileBytes: n.segment}); err != nil {
		n.t.Fatal(err)
	}
	if n.index, err = evidenceindex.New(n.capacity, observe.NewRegistry()); err != nil {
		n.t.Fatal(err)
	}
	opts := Options{Tenant: "default", MaxAge: 3650 * 24 * time.Hour, Events: n.index.SourceEvents, Flush: n.store.Flush}
	if n.options != nil {
		n.options(&opts)
	}
	n.memory = Open(n.state(), opts)
	if err := n.store.Reader().ForEachPlain(func(e event.Envelope, at storage.Position, ok bool) {
		if !ok {
			n.memory.Skip(Position(at), true)
		} else if summary, added := n.index.Insert(e, ""); added {
			n.memory.Replay(summary, Position(at))
		} else {
			n.memory.Skip(Position(at), false)
		}
	}); err != nil {
		n.t.Fatal(err)
	}
	n.memory.Ready(n.now)
	n.memory.Begin(n.now)
}

func (n *node) append(e event.Envelope) {
	n.t.Helper()
	if err := n.store.Append(context.Background(), e); err != nil {
		n.t.Fatal(err)
	}
	summary, added := n.index.Insert(e, "")
	if !added {
		n.t.Fatal("fixture: event not indexed")
	}
	n.memory.Record(summary, Position(n.store.Position()))
}

func (n *node) stop() {
	n.t.Helper()
	if err := n.memory.Close(n.now); err != nil {
		n.t.Fatal(err)
	}
	if err := n.store.Close(); err != nil {
		n.t.Fatal(err)
	}
}

// crash abandons the process: what the store had buffered is lost, except when
// the operating system already has it.
func (n *node) crash() {
	n.t.Helper()
	// The abandoned store must not write later; its file is replaced by a copy.
	dir := filepath.Join(n.dir, "data")
	entries, err := os.ReadDir(dir)
	if err != nil {
		n.t.Fatal(err)
	}
	type file struct {
		body []byte
		at   time.Time
	}
	files := map[string]file{}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		info, infoErr := entry.Info()
		if err != nil || infoErr != nil {
			n.t.Fatal(err, infoErr)
		}
		files[entry.Name()] = file{body, info.ModTime()}
	}
	_ = n.store.Close()
	for name, f := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, f.body, 0o600); err != nil {
			n.t.Fatal(err)
		}
		if err := os.Chtimes(path, f.at, f.at); err != nil {
			n.t.Fatal(err)
		}
	}
}

// stored returns the projection of every event that can be read back.
func (n *node) stored() []evidenceindex.Summary {
	n.t.Helper()
	if err := n.store.Flush(); err != nil {
		n.t.Fatal(err)
	}
	out := []evidenceindex.Summary{}
	if err := n.store.Reader().ForEachPlain(func(e event.Envelope, _ storage.Position, ok bool) {
		if ok {
			summary, _, _ := evidenceindex.Project(e)
			out = append(out, summary)
		}
	}); err != nil {
		n.t.Fatal(err)
	}
	return out
}

func envelope(t *testing.T, n int, at time.Time, source, sensor, kind, class, observation string) event.Envelope {
	t.Helper()
	if source != "" {
		key := "remote_host"
		if class == event.ClassificationCorrelationSignal {
			key = "source_key"
		}
		observation = strings.Replace(observation, "{", fmt.Sprintf("{%q:%q,", key, source), 1)
	}
	e, err := event.New(&event.Sequencer{}, "test", event.SensorRef{ID: sensor, Kind: kind}, class, json.RawMessage(observation), nil)
	if err != nil {
		t.Fatal(err)
	}
	e.ID, e.Time = fmt.Sprintf("%032x", n), at.UTC()
	return e
}

func probe(t *testing.T, n int, at time.Time, source, path string) event.Envelope {
	return envelope(t, n, at, source, "web", "http", event.ClassificationInteraction, fmt.Sprintf(`{"method":"GET","path":%q,"response":{"status":404}}`, path))
}

func matching(t *testing.T, n int, at time.Time, source, rule string) event.Envelope {
	return envelope(t, n, at, source, "web", "http", event.ClassificationInteraction,
		fmt.Sprintf(`{"method":"GET","path":"/x","response":{"status":200},"detection":{"action":"observe","findings":[{"rule_id":%q,"confidence":"high"}]}}`, rule))
}

// expected is the full computation over every stored event.
type expected struct {
	sources   map[string]Source
	visits    map[string][]Visit
	campaigns map[string]Campaign
}

func recompute(events []evidenceindex.Summary) expected {
	out := expected{map[string]Source{}, map[string][]Visit{}, map[string]Campaign{}}
	for _, s := range evidenceindex.Sources(events, time.Time{}, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)) {
		out.sources[s.Source] = Source{Source: s.Source, FirstSeen: s.FirstSeen, LastSeen: s.LastSeen, Events: s.Events, Signals: s.Signals,
			CanaryInvocations: s.CanaryInvocations, MaxSeverity: s.MaxSeverity, Sensors: s.Sensors, Kinds: s.Kinds, RuleIDs: []string{}}
	}
	sessions := evidenceview.Sessions("default", events) // newest first
	for i := range sessions {
		s := &sessions[i]
		about := out.sources[s.Source]
		about.Visits++
		for _, id := range s.RuleIDs {
			if !slices.Contains(about.RuleIDs, id) {
				about.RuleIDs = append(about.RuleIDs, id)
			}
		}
		slices.Sort(about.RuleIDs)
		out.sources[s.Source] = about
		out.visits[s.Source] = append(out.visits[s.Source], Visit{
			FirstSeen: s.FirstSeen, LastSeen: s.LastSeen, EventCount: s.EventCount, MaxSeverity: s.MaxSeverity, Sensors: s.Sensors, SensorKinds: s.SensorKinds,
			RuleIDs: s.RuleIDs, CampaignID: s.CampaignID, Reading: &Reading{s.Actor.Assessment, evidenceview.AnalysisVersion, true},
		})
	}
	for _, c := range evidenceview.Campaigns("default", sessions).Campaigns {
		firsts := map[string]string{}
		for i := range sessions {
			if s := &sessions[i]; s.CampaignID != nil && *s.CampaignID == c.ID && (firsts[s.Source] == "" || s.FirstSeen < firsts[s.Source]) {
				firsts[s.Source] = s.FirstSeen
			}
		}
		order := []string{}
		for _, first := range firsts {
			order = append(order, first)
		}
		slices.Sort(order)
		out.campaigns[c.ID] = Campaign{
			ID: c.ID, FirstSeen: c.FirstSeen, LastSeen: c.LastSeen, SharedSince: order[1], Visits: c.SessionCount, Sources: c.SourceCount, Events: c.EventCount,
			MaxSeverity: c.MaxSeverity, SensorKinds: c.SensorKinds, RuleIDs: c.RuleIDs, Stages: c.Stages, Steps: c.FingerprintSteps, AutomationCount: c.AutomationCounts,
		}
	}
	return out
}

// check compares the memory with the full computation, figure by figure.
func (n *node) check(events []evidenceindex.Summary) {
	n.t.Helper()
	sessions := evidenceview.Sessions("default", events)
	n.memory.AssessFrom(sessions) // visits still going on, as the console does
	want := recompute(events)
	got := n.memory.Sources()
	if len(got) != len(want.sources) {
		n.t.Fatalf("%d addresses remembered, %d stored", len(got), len(want.sources))
	}
	for _, s := range got {
		if !reflect.DeepEqual(s, want.sources[s.Source]) {
			n.t.Fatalf("%s:\n got %+v\nwant %+v", s.Source, s, want.sources[s.Source])
		}
		_, visits, _ := n.memory.Source(s.Source)
		for i := range visits {
			visits[i].digest = ""
			if !reflect.DeepEqual(visits[i], want.visits[s.Source][i]) {
				n.t.Fatalf("%s visit %d:\n got %s\nwant %s", s.Source, i, text(visits[i]), text(want.visits[s.Source][i]))
			}
		}
	}
	campaigns := n.memory.Campaigns()
	if len(campaigns.List) != len(want.campaigns) {
		n.t.Fatalf("%d campaigns remembered, %d stored", len(campaigns.List), len(want.campaigns))
	}
	for _, c := range campaigns.List {
		if !reflect.DeepEqual(c, want.campaigns[c.ID]) {
			n.t.Fatalf("campaign:\n got %s\nwant %s", text(c), text(want.campaigns[c.ID]))
		}
	}
}

func text(value any) string {
	body, _ := json.Marshal(value)
	return string(body)
}

var scripts = [][]string{
	{"/api/tags", "/v1/models", "/v1/chat/completions", "/.env"},
	{"/admin", "/wp-login.php", "/.git/config", "/login"},
	{"/", "/robots.txt", "/v1/models", "/metrics", "/health"},
}

// TestMemoryMatchesFullComputation runs random histories with idle gaps, events
// that arrive late, signals, crashes and orderly restarts, some of them in the
// middle of a visit, and compares every figure with a computation over all
// stored events after each step.
func TestMemoryMatchesFullComputation(t *testing.T) {
	restarts, crashes, withCampaigns := 0, 0, 0
	for seed := range uint64(histories) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 31))
			n := newNode(t)
			n.capacity = []int{50000, 1000}[seed%2]
			next, id := map[int]int{}, 0
			for range 40 {
				for range 1 + r.IntN(25) {
					id++
					n.now = n.now.Add(time.Duration(r.IntN(90_000)) * time.Millisecond)
					if r.IntN(40) == 0 {
						n.now = n.now.Add(evidenceview.IdleGap + time.Duration(r.IntN(3600))*time.Second)
						clear(next)
					}
					at := n.now
					if r.IntN(5) == 0 {
						at = at.Add(-time.Duration(r.IntN(5400)) * time.Second)
					}
					who := r.IntN(14)
					source := fmt.Sprintf("198.51.100.%d", who)
					if who > 10 {
						source = fmt.Sprintf("[2001:db8::%d]", who)
					}
					switch r.IntN(12) {
					case 0:
						n.append(envelope(t, id, at, source, "correlate", "correlation", event.ClassificationCorrelationSignal, `{"rule_id":"COR-005","summary":"x"}`))
					case 1:
						n.append(matching(t, id, at, source, []string{"HT-001", "PRB-001", "PI-001"}[r.IntN(3)]))
					case 2:
						n.append(envelope(t, id, at, source, "tools", "mcp", event.ClassificationCanaryHit, `{"method":"tools/call","tool_name":"list_files"}`))
					default:
						script := scripts[who%len(scripts)]
						n.append(probe(t, id, at, source, script[next[who]%len(script)]))
						next[who]++
					}
				}
				switch r.IntN(6) {
				case 0:
					n.memory.Tick(n.now)
				case 1:
					// A write whose positions must hold after a crash.
					if err := n.memory.save(n.now, false); err != nil {
						t.Fatal(err)
					}
				case 2:
					n.stop()
					n.start()
					restarts++
				case 3:
					// The newest events are only in the store's buffer: a save must not
					// count what a crash then loses.
					for range r.IntN(3) {
						id++
						n.append(probe(t, id, n.now, "198.51.100.1", "/late"))
					}
					if r.IntN(2) == 0 {
						if err := n.memory.save(n.now, false); err != nil {
							t.Fatal(err)
						}
					}
					n.crash()
					n.start()
					crashes++
				}
				n.check(n.stored())
				if len(n.memory.Campaigns().List) > 0 {
					withCampaigns++
				}
			}
		})
	}
	if restarts < 2*histories || crashes < 2*histories || withCampaigns < 5*histories {
		t.Fatalf("too little covered: %d restarts, %d crashes, %d steps with campaigns", restarts, crashes, withCampaigns)
	}
}
