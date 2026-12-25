// Package visitormemory keeps a bounded summary of every address that reached
// a decoy: when it was first and last seen, its visits, how severe they were,
// and which decoys and catalog rules were involved. It answers "have we seen
// this one before?" for visits that are no longer in the analysis sample, the
// index or the stored evidence.
//
// A summary holds derived facts, never evidence and never observed text
// (ADR-0031). It counts every stored event once, so its figures include those of
// the sample and must not be added to them.
package visitormemory

import (
	"container/list"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

// Fixed limits of one tenant's memory.
const (
	// MaxSources is how many addresses are remembered.
	MaxSources = 10000
	// MaxMatched is how many of them may be addresses that matched a rule. The
	// rest is always there for addresses that matched none, and those can never
	// push out one that did.
	MaxMatched = 8000
	// MaxVisits is how many visits are kept one by one per address; older ones
	// are added up.
	MaxVisits = 16
	// MaxCampaigns is how many step digests of older visits an address keeps.
	MaxCampaigns = 8
	// MaxSensors is how many sensor ids an address keeps.
	MaxSensors = 32
	// MaxPerNetwork is how many addresses of one IPv6 /64 are remembered: a
	// single host can have all of them.
	MaxPerNetwork = 512
	// MaxNetworks is how many full /64 networks are tracked by themselves.
	MaxNetworks = 256
	// MaxBytes bounds the estimated size in memory and on disk.
	MaxBytes = 16 << 20

	maxPendingVisits = 2 * MaxVisits
	maxRules         = 64
	assessEvery      = 2048
	idle             = int64(evidenceview.IdleGap)
)

// limits are variables of one memory so that tests can reach them quickly.
type limits struct {
	sources, matched, perNetwork, networks int
	bytes                                  int64
}

var defaultLimits = limits{MaxSources, MaxMatched, MaxPerNetwork, MaxNetworks, MaxBytes}

var (
	kinds    = []string{"http", "mcp", "ssh", "tcp", "correlation"}
	stages   = evidenceview.Stages()
	readings = evidenceview.Readings()
	severity = []string{"", "info", "low", "medium", "high", "critical"}

	// Sensor ids come from configuration, here or on a forwarding node.
	sensorPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// visit is one visit: events of one address with no gap over
// evidenceview.IdleGap. Everything up to Rules is exact whatever order events
// arrive in; the assessment holds only while Assessed equals Events.
type visit struct {
	Start    int64  `json:"b"`
	End      int64  `json:"e"`
	Events   int    `json:"n"`
	Severity int    `json:"s,omitempty"`
	Kinds    uint8  `json:"k,omitempty"`
	Sensors  uint32 `json:"d,omitempty"` // bits of source.Sensors
	Rules    uint64 `json:"r,omitempty"` // bits of source.Rules

	Assessed int    `json:"a,omitempty"`
	Reading  int    `json:"w,omitempty"`
	Version  int    `json:"v,omitempty"`
	Campaign string `json:"c,omitempty"`
	Steps    int    `json:"p,omitempty"`
	Stages   uint8  `json:"g,omitempty"`
}

func (v *visit) assessed() bool { return v.Assessed == v.Events }

// fold adds up visits that share a step digest and are no longer listed.
type fold struct {
	Campaign string `json:"c"`
	Start    int64  `json:"b"`
	End      int64  `json:"e"`
	Visits   int    `json:"m"`
	Events   int    `json:"n"`
	Severity int    `json:"s,omitempty"`
	Kinds    uint8  `json:"k,omitempty"`
	Rules    uint64 `json:"r,omitempty"`
	Steps    int    `json:"p"`
	Stages   uint8  `json:"g,omitempty"`
}

// older adds up every visit that is no longer listed.
type older struct {
	Visits int `json:"m"`
	// FirstEnd is the end of the first of them, End the end of the last.
	FirstEnd int64  `json:"f"`
	End      int64  `json:"e"`
	Folds    []fold `json:"c,omitempty"`
	// Partial: some digests were left out, or were never known.
	Partial bool `json:"i,omitempty"`
}

type source struct {
	Key      string   `json:"s"`
	First    int64    `json:"b"`
	Last     int64    `json:"e"`
	Events   int      `json:"n"`
	Signals  int      `json:"t,omitempty"`
	Canaries int      `json:"y,omitempty"`
	Severity int      `json:"x,omitempty"`
	Kinds    uint8    `json:"k"`
	Sensors  []string `json:"d,omitempty"`
	Rules    []string `json:"r,omitempty"`
	Visits   []visit  `json:"v,omitempty"` // oldest first
	Older    *older   `json:"o,omitempty"`
	// Approximate: a late event fell among visits that are no longer listed, so
	// the number of visits may be off.
	Approximate bool `json:"q,omitempty"`
	// MoreSensors: ids were left out of Sensors.
	MoreSensors bool `json:"z,omitempty"`

	epoch   uint64
	class   int
	size    int64
	network netip.Prefix
	element *list.Element
}

func (s *source) clone(epoch uint64) *source {
	out := *s
	out.Sensors, out.Rules, out.Visits = slices.Clone(s.Sensors), slices.Clone(s.Rules), slices.Clone(s.Visits)
	if s.Older != nil {
		folded := *s.Older
		folded.Folds = slices.Clone(folded.Folds)
		out.Older = &folded
	}
	out.epoch = epoch
	return &out
}

// weigh estimates the larger of the encoded and the in-memory size.
func (s *source) weigh() int64 {
	size := 400 + len(s.Key) + 160*len(s.Visits) + 24*len(s.Rules)
	for _, id := range s.Sensors {
		size += 24 + len(id)
	}
	if s.Older != nil {
		size += 80 + 160*len(s.Older.Folds)
	}
	return int64(size)
}

// classOf ranks an address for eviction by the worst catalog rule it matched:
// 0 matched none.
func classOf(rules []string) int {
	class := 0
	for _, id := range rules {
		rule, _ := rulecatalog.Lookup(id)
		class = max(class, 1, evidenceindex.Rank(rule.Severity))
	}
	return class
}

func networkOf(addr netip.Addr) netip.Prefix {
	if addr.Is4() {
		return netip.Prefix{}
	}
	prefix, _ := addr.Prefix(64)
	return prefix
}

// Position names a stored record; see storage.Position. The zero value is for
// events that cannot be read again after a restart.
type Position struct {
	Segment string
	Record  uint64
}

// Events returns exactly the n events a source made in [from, to], or false;
// see evidenceindex.Index.SourceEvents.
type Events func(source string, from, to time.Time, n int) ([]evidenceindex.Summary, bool)

// Memory is one tenant's summary. Its methods are safe for concurrent use, and
// on a nil Memory they report that there is none.
type Memory struct {
	opts   Options
	limits limits
	saveMu sync.Mutex

	mu      sync.RWMutex
	sources map[string]*source
	classes [6]*list.List // least recently active first
	matched int
	bytes   [2]int64 // of unmatched and matched addresses
	networks
	pending map[string]bool // addresses with visits to assess
	dirty   [shardCount]bool
	changed bool
	epoch   uint64 // sources of an older epoch are shared with a reader
	version uint64 // advances with every change; readers memoise by it

	ledger ledger
	facts  facts

	// Replay state: events read back at start-up.
	replaying  bool
	replayed   int
	newest     int64
	unreadable bool  // the last new record could not be read
	firstNew   int64 // time of the first event that was not counted before
	loaded     bool  // a stored summary was read
	savedClean bool  // it was written, or last written, by an orderly stop
	savedAt    time.Time
	active     string // the segment being written when it was
	activeSeen bool

	stateDir  string
	begun     bool   // changes on disk are allowed
	unsaved   string // why nothing is written, or ""
	problem   string // why the last write failed, or ""
	nextSave  time.Time
	expiredAt time.Time
	files     [shardCount]shardRef
	fileCount uint64

	campaignsMu      sync.Mutex
	campaigns        *Campaigns
	campaignsVersion uint64
}

// facts are the memory's statements about itself.
type facts struct {
	// Since is when counting began, or the time of the first event read from
	// storage when the memory was built.
	Since int64 `json:"since"`
	Built int64 `json:"built"`
	// FromEvidence: the memory was built by reading stored events.
	FromEvidence bool `json:"from_evidence"`
	// Unreadable counts stored records that could not be read.
	Unreadable int `json:"unreadable,omitempty"`
	// Unattributed counts events without an address to file them under.
	Unattributed int `json:"unattributed,omitempty"`
	// Evicted counts addresses dropped for a limit, and EvictedThrough is the
	// latest last sighting among them.
	Evicted        int   `json:"evicted,omitempty"`
	EvictedThrough int64 `json:"evicted_through,omitempty"`
	// Refused counts events of new addresses in a full /64.
	Refused int `json:"refused,omitempty"`
	// GapFrom and GapTo bound the latest period with events that were stored but
	// may not have been counted.
	GapFrom int64 `json:"gap_from,omitempty"`
	GapTo   int64 `json:"gap_to,omitempty"`
}

// networks bounds what one IPv6 /64 can take. Refused holds the last time a new
// address of a full network was left out.
type networks struct {
	members map[netip.Prefix]int
	refused map[netip.Prefix]int64
}

func newMemory(opts Options, bounds limits) *Memory {
	m := &Memory{opts: opts, limits: bounds, pending: map[string]bool{}, replaying: true, epoch: 1}
	m.reset()
	return m
}

func (m *Memory) reset() {
	m.sources = map[string]*source{}
	for i := range m.classes {
		m.classes[i] = list.New()
	}
	m.matched, m.bytes = 0, [2]int64{}
	m.networks = networks{members: map[netip.Prefix]int{}, refused: map[netip.Prefix]int64{}}
	m.ledger, m.facts = ledger{}, facts{}
	clear(m.pending)
}

// Record counts one event that was just stored. at is its position, or zero for
// an event that is not read again at start-up.
func (m *Memory) Record(e evidenceindex.Summary, at Position) {
	if m.none() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ledger.advance(at)
	m.count(e)
}

// Replay offers a stored event at start-up. An event the memory already counted
// before the restart is only used to assess visits that were still open.
func (m *Memory) Replay(e evidenceindex.Summary, at Position) {
	if m.none() {
		return
	}
	m.mu.Lock()
	when := evidenceview.Time(e).UnixNano()
	if !validTime(when) {
		when = m.newest
	}
	m.newest = max(m.newest, when)
	m.activeSeen = m.activeSeen || at.Segment == m.active
	if !m.ledger.counted(at) {
		m.ledger.advance(at)
		if m.firstNew == 0 {
			m.firstNew = when
		}
		if m.unreadable {
			m.gap(m.facts.GapFrom, when)
			m.unreadable = false
		}
		m.count(e)
	}
	m.replayed++
	due := m.replayed%assessEvery == 0
	newest := m.newest
	m.mu.Unlock()
	if due {
		m.assess(newest-idle, false)
	}
}

// Skip passes over a stored record that is not counted: a repeated event, or,
// when unreadable is set, a record that is no valid event. An unreadable record
// could have been anyone's, so nothing before it is claimed to be complete.
func (m *Memory) Skip(at Position, unreadable bool) {
	if m.none() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ledger.counted(at) {
		return
	}
	m.ledger.advance(at)
	m.changed = true
	if unreadable {
		if !m.unreadable {
			m.facts.GapFrom = m.newest
		}
		m.unreadable = true
		m.facts.Unreadable++
	}
}

// gap notes that events between two times may not have been counted.
func (m *Memory) gap(from, to int64) {
	m.facts.GapFrom, m.facts.GapTo = min(from, to), max(m.facts.GapTo, to)
	m.changed = true
}

func bit(values []string, value string) int { return slices.Index(values, value) }

func addBit[T uint8 | uint32 | uint64](mask T, i int) T {
	if i < 0 {
		return mask
	}
	return mask | 1<<i
}

// mutable returns the current state of an address for writing, copying it when
// a reader may hold it.
func (m *Memory) mutable(s *source) *source {
	if s.epoch == m.epoch {
		return s
	}
	own := s.clone(m.epoch)
	own.element.Value = own
	m.sources[own.Key] = own
	return own
}

func (m *Memory) touch(key string) {
	m.dirty[shardOf(key)] = true
	m.changed = true
	m.version++
}

// count adds one event. Callers hold mu.
func (m *Memory) count(e evidenceindex.Summary) {
	at := evidenceview.Time(e).UnixNano()
	s := m.sources[e.Source]
	if s == nil || !validTime(at) {
		addr, ok := peeraddr.Parse(e.Source)
		if !ok || len(e.Source) > 64 || !validTime(at) {
			m.facts.Unattributed++
			m.changed = true
			return
		}
		network := networkOf(addr)
		if network.IsValid() && m.members[network] >= m.limits.perNetwork {
			m.refuse(network, at)
			return
		}
		s = &source{Key: strings.Clone(e.Source), First: at, Last: at, epoch: m.epoch, network: network}
		m.sources[s.Key] = s
		s.element = m.classes[0].PushBack(s)
		if network.IsValid() {
			m.members[network]++
		}
	} else {
		s = m.mutable(s)
	}

	s.Events++
	s.First, s.Last = min(s.First, at), max(s.Last, at)
	switch e.Classification {
	case event.ClassificationCorrelationSignal:
		s.Signals++
	case event.ClassificationCanaryHit:
		s.Canaries++
	}
	rank := evidenceindex.Rank(e.Severity)
	s.Severity = max(s.Severity, rank)
	kind := addBit(uint8(0), bit(kinds, e.Sensor.Kind))
	s.Kinds |= kind

	v := s.place(at)
	if v != nil {
		v.Events++
		v.Severity = max(v.Severity, rank)
		v.Kinds |= kind
	}
	sensor := bit(s.Sensors, e.Sensor.ID)
	if sensor < 0 {
		if len(s.Sensors) < MaxSensors && sensorPattern.MatchString(e.Sensor.ID) {
			sensor = len(s.Sensors)
			s.Sensors = append(s.Sensors, strings.Clone(e.Sensor.ID))
		} else {
			s.MoreSensors = true
		}
	}
	if v != nil {
		v.Sensors = addBit(v.Sensors, sensor)
	}
	for _, id := range e.RuleIDs {
		rule := bit(s.Rules, id)
		if rule < 0 {
			if _, known := rulecatalog.Lookup(id); !known || len(s.Rules) == maxRules {
				continue
			}
			rule = len(s.Rules)
			s.Rules = append(s.Rules, strings.Clone(id))
		}
		if v != nil {
			v.Rules = addBit(v.Rules, rule)
		}
	}
	if len(s.Visits) > maxPendingVisits {
		s.trim(maxPendingVisits)
	}
	m.pending[s.Key] = true
	m.settle(s)
	m.touch(s.Key)
	m.evict()
}

// place finds the visit an event at a time belongs to, opening or joining
// visits as needed, or returns nil when that visit is no longer listed. Visits
// depend only on the set of times, not on the order they arrive in.
func (s *source) place(at int64) *visit {
	i := len(s.Visits)
	for i > 0 && s.Visits[i-1].Start > at {
		i-- // s.Visits[i:] start after at
	}
	before := i > 0 && at-s.Visits[i-1].End <= idle
	after := i < len(s.Visits) && s.Visits[i].Start-at <= idle
	if s.Older != nil && at-s.Older.End <= idle {
		// Among, or next to, visits that were added up.
		s.Approximate = true
		if !before && !after {
			s.Older.End = max(s.Older.End, at)
			if at <= s.Older.FirstEnd+idle {
				s.Older.FirstEnd = max(s.Older.FirstEnd, at)
			}
			return nil
		}
	}
	switch {
	case before && after:
		joined, next := &s.Visits[i-1], s.Visits[i]
		joined.End = max(joined.End, next.End)
		joined.Events += next.Events
		joined.Severity = max(joined.Severity, next.Severity)
		joined.Kinds |= next.Kinds
		joined.Sensors |= next.Sensors
		joined.Rules |= next.Rules
		s.Visits = slices.Delete(s.Visits, i, i+1)
		return &s.Visits[i-1]
	case before:
		s.Visits[i-1].End = max(s.Visits[i-1].End, at)
		return &s.Visits[i-1]
	case after:
		s.Visits[i].Start = at
		return &s.Visits[i]
	}
	s.Visits = slices.Insert(s.Visits, i, visit{Start: at, End: at})
	return &s.Visits[i]
}

// trim adds up the oldest visits until at most n are listed.
func (s *source) trim(n int) {
	for len(s.Visits) > n {
		v := s.Visits[0]
		s.Visits = slices.Delete(s.Visits, 0, 1)
		if s.Older == nil {
			s.Older = &older{FirstEnd: v.End}
		}
		o := s.Older
		o.Visits++
		o.End = max(o.End, v.End)
		if !v.assessed() {
			o.Partial = true
			continue
		}
		if v.Campaign == "" {
			continue
		}
		i := slices.IndexFunc(o.Folds, func(f fold) bool { return f.Campaign == v.Campaign })
		if i < 0 {
			if len(o.Folds) == MaxCampaigns {
				o.Folds, o.Partial = slices.Delete(o.Folds, 0, 1), true
			}
			o.Folds = append(o.Folds, fold{Campaign: v.Campaign, Start: v.Start, Steps: v.Steps})
			i = len(o.Folds) - 1
		}
		f := &o.Folds[i]
		f.End, f.Visits, f.Events = max(f.End, v.End), f.Visits+1, f.Events+v.Events
		f.Severity = max(f.Severity, v.Severity)
		f.Kinds, f.Rules, f.Stages = f.Kinds|v.Kinds, f.Rules|v.Rules, f.Stages|v.Stages
	}
}

// settle files an address under its class and size after a change.
func (m *Memory) settle(s *source) {
	class, size := classOf(s.Rules), s.weigh()
	m.bytes[min(s.class, 1)] -= s.size
	m.bytes[min(class, 1)] += size
	s.size = size
	if class == s.class {
		m.classes[class].MoveToBack(s.element)
		return
	}
	m.classes[s.class].Remove(s.element)
	s.element = m.classes[class].PushBack(s)
	if s.class == 0 {
		m.matched++
	}
	s.class = class
}

// evict enforces the limits. Addresses that matched a rule and those that did
// not have separate room: matched ones may use up to limits.matched, of the
// least severe first; unmatched ones get what is left and never displace them.
func (m *Memory) evict() {
	matchedBytes := m.limits.bytes / 10 * 8
	for m.matched > m.limits.matched || m.bytes[1] > matchedBytes {
		for class := 1; class < len(m.classes); class++ {
			if front := m.classes[class].Front(); front != nil {
				m.drop(front.Value.(*source), true)
				break
			}
		}
	}
	for len(m.sources) > m.limits.sources || m.bytes[0]+m.bytes[1] > m.limits.bytes {
		m.drop(m.classes[0].Front().Value.(*source), true)
	}
}

// drop forgets an address. An eviction moves the time since which everything is
// remembered; expiry does not, because the age limit already states it.
func (m *Memory) drop(s *source, evicted bool) {
	m.classes[s.class].Remove(s.element)
	m.bytes[min(s.class, 1)] -= s.size
	if s.class > 0 {
		m.matched--
	}
	delete(m.sources, s.Key)
	delete(m.pending, s.Key)
	if s.network.IsValid() {
		if m.members[s.network]--; m.members[s.network] == 0 {
			delete(m.members, s.network)
		}
	}
	if evicted {
		m.facts.Evicted++
		m.facts.EvictedThrough = max(m.facts.EvictedThrough, s.Last)
	}
	m.touch(s.Key)
}

// refuse leaves out a new address of a full /64. That limits what can be said
// about this network only, unless too many networks are full.
func (m *Memory) refuse(network netip.Prefix, at int64) {
	m.facts.Refused++
	m.refused[network] = max(m.refused[network], at)
	for len(m.refused) > m.limits.networks {
		var oldest netip.Prefix
		for candidate, last := range m.refused {
			if !oldest.IsValid() || last < m.refused[oldest] {
				oldest = candidate
			}
		}
		m.facts.EvictedThrough = max(m.facts.EvictedThrough, m.refused[oldest])
		delete(m.refused, oldest)
	}
	m.changed = true
	m.version++
}

// expire forgets addresses not seen for the age limit, and single visits older
// than it.
func (m *Memory) expire(now time.Time) {
	limit := now.Add(-m.opts.MaxAge).UnixNano()
	for _, s := range m.sources {
		switch {
		case s.Last < limit:
			m.drop(s, false)
			continue
		case (len(s.Visits) == 0 || s.Visits[0].End >= limit) && (s.Older == nil || !slices.ContainsFunc(s.Older.Folds, func(f fold) bool { return f.End < limit })):
			continue
		}
		s = m.mutable(s)
		n := 0
		for n < len(s.Visits) && s.Visits[n].End < limit {
			n++
		}
		s.trim(len(s.Visits) - n)
		if s.Older != nil {
			s.Older.Folds = slices.DeleteFunc(s.Older.Folds, func(f fold) bool { return f.End < limit })
		}
		m.resize(s)
		m.touch(s.Key)
	}
	for network, last := range m.refused {
		if last < limit {
			delete(m.refused, network)
			m.changed = true
		}
	}
	m.expiredAt = now
}

func (m *Memory) resize(s *source) {
	size := s.weigh()
	m.bytes[min(s.class, 1)] += size - s.size
	s.size = size
}

type assessment struct {
	key    string
	start  int64
	end    int64
	events int
	trace  evidenceview.Trace
	ok     bool
}

// open lists the visits that ended before a time and have no reading, or one
// made by other rules. The latter keep it if their events are gone.
func (m *Memory) open(before int64) []assessment {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []assessment{}
	for key := range m.pending {
		if s := m.sources[key]; s != nil {
			for i := range s.Visits {
				if v := &s.Visits[i]; (!v.assessed() || v.Version != evidenceview.AnalysisVersion) && v.End < before {
					out = append(out, assessment{key: key, start: v.Start, end: v.End, events: v.Events})
				}
			}
		}
	}
	return out
}

// assess reads visits that ended before a time from the index and keeps their
// reading and step digest. final gives up on those whose events are not all
// there; they stay without a reading.
func (m *Memory) assess(before int64, final bool) {
	found := m.open(before)
	for i := range found {
		a := &found[i]
		if m.opts.Events == nil {
			break
		}
		events, ok := m.opts.Events(a.key, time.Unix(0, a.start), time.Unix(0, a.end), a.events)
		if !ok {
			continue
		}
		if sessions := evidenceview.Sessions(m.opts.Tenant, events); len(sessions) == 1 {
			a.trace, a.ok = sessions[0].Trace(m.opts.Tenant), true
		}
	}
	m.keep(found, before, final)
}

// AssessFrom takes the readings of visits that a sample holds completely.
func (m *Memory) AssessFrom(sessions []evidenceview.Session) {
	if m.none() {
		return
	}
	found := m.open(1<<63 - 1)
	if len(found) == 0 {
		return
	}
	bySource := map[string][]*evidenceview.Session{}
	for i := range sessions {
		bySource[sessions[i].Source] = append(bySource[sessions[i].Source], &sessions[i])
	}
	for i := range found {
		a := &found[i]
		for _, s := range bySource[a.key] {
			if s.EventCount == a.events && parse(s.FirstSeen) == a.start && parse(s.LastSeen) == a.end {
				a.trace, a.ok = s.Trace(m.opts.Tenant), true
			}
		}
	}
	m.keep(found, 0, false)
}

func (m *Memory) keep(found []assessment, before int64, final bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	done := map[string]bool{}
	for _, a := range found {
		done[a.key] = true
		s := m.sources[a.key]
		if s == nil || !a.ok {
			continue
		}
		s = m.mutable(s)
		for i := range s.Visits {
			// An event that arrived meanwhile makes the reading stale.
			if v := &s.Visits[i]; v.Start == a.start && v.End == a.end && v.Events == a.events {
				v.Assessed, v.Version = v.Events, evidenceview.AnalysisVersion
				v.Reading = max(0, slices.Index(readings, a.trace.Reading))
				v.Campaign, v.Steps = strings.TrimPrefix(a.trace.CampaignID, campaignPrefix), a.trace.Steps
				v.Stages = 0
				for _, stage := range a.trace.Stages {
					v.Stages = addBit(v.Stages, bit(stages, stage))
				}
				m.touch(a.key)
			}
		}
	}
	for key := range done {
		s := m.sources[key]
		if s == nil {
			delete(m.pending, key)
			continue
		}
		waiting := slices.ContainsFunc(s.Visits, func(v visit) bool { return !v.assessed() && (!final || v.End >= before) })
		if !waiting {
			delete(m.pending, key)
		}
		if len(s.Visits) > MaxVisits && (!waiting || final) {
			s = m.mutable(s)
			s.trim(MaxVisits)
			m.resize(s)
			m.touch(key)
		}
	}
}

// Ready ends the replay of stored events: from here on Record counts live ones.
func (m *Memory) Ready(now time.Time) {
	if m.none() {
		return
	}
	m.assess(now.UnixNano()-idle, true)
	m.mu.Lock()
	m.replaying = false
	at := now.UnixNano()
	first := at
	if m.firstNew != 0 {
		first = m.firstNew
	}
	switch {
	case !m.loaded:
		m.facts.Since, m.facts.Built, m.facts.FromEvidence = first, at, m.firstNew != 0
		m.changed = true
	case m.active != "" && !m.activeSeen && (m.firstNew != 0 || !m.savedClean):
		// The segment being written at the last save is gone, and with it
		// possibly events nobody counted.
		m.gap(m.savedAt.UnixNano(), first)
	}
	switch forwarded := m.opts.ForwardedAt; {
	case forwarded.IsZero():
	case !m.loaded:
		m.gap(first, at)
	case forwarded.After(m.savedAt):
		m.gap(m.savedAt.UnixNano(), at)
	}
	if m.unreadable {
		m.gap(m.facts.GapFrom, at)
		m.unreadable = false
	}
	m.ledger.prune()
	m.expire(now)
	m.mu.Unlock()
}

// Tick does the periodic work: assess visits that ended, forget what is past
// the age limit, and write when it is due.
func (m *Memory) Tick(now time.Time) {
	if m.none() {
		return
	}
	m.assess(now.UnixNano()-idle, true)
	m.mu.Lock()
	if now.Sub(m.expiredAt) >= time.Hour {
		m.expire(now)
	}
	due := !now.Before(m.nextSave)
	m.mu.Unlock()
	if due {
		_ = m.save(now, false)
	}
}

// Close writes what changed. The memory must not be used for counting after it.
func (m *Memory) Close(now time.Time) error {
	if m.none() {
		return nil
	}
	m.assess(now.UnixNano()-idle, false)
	return m.save(now, true)
}
