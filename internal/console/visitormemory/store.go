package visitormemory

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/stateio"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/peeraddr"
	"github.com/metaforismo/aegismesh/internal/rulecatalog"
)

// On disk, inside the tenant's private state directory:
//
//	visitors/manifest.json   what the memory covers, and the files below
//	visitors/<part>-<n>.json the addresses of one part
//
// A save writes the parts that changed under new names, then replaces the
// manifest, then removes the parts it replaced. Whatever interrupts it, the
// manifest that is there names complete files of one moment, together with the
// stored position they were counted up to.
const (
	// Schema versions the manifest and the parts.
	Schema = "aegismesh.visitor-memory/v1"

	schemaPrefix = "aegismesh.visitor-memory/v"
	dirName      = "visitors"
	manifestName = "manifest.json"
	shardCount   = 32
	maxManifest  = 1 << 20
	maxShard     = 16 << 20
	maxSegments  = 1024

	// SaveEvery is the shortest time between two writes.
	SaveEvery = time.Minute
	// SaveBytesPerSecond bounds the average write rate: after writing n bytes
	// the next write waits at least n/SaveBytesPerSecond seconds.
	SaveBytesPerSecond = 32 << 10

	campaignPrefix = "cmp_"
)

// Why a memory is not written to disk, or does not exist.
const (
	ReasonDisabled   = "disabled"
	ReasonEncryption = "encryption"
	ReasonDamaged    = "file_damaged"
	ReasonNewer      = "file_newer"
	ReasonDiskLow    = "disk_low"
	ReasonWrite      = "write_failed"
	// ReasonNotDeleted: a memory that must not be on disk could not be removed.
	ReasonNotDeleted = "files_not_deleted"
)

var (
	errDamaged = errors.New("visitor memory is damaged")
	errNewer   = errors.New("visitor memory was written by a newer AegisMesh version")

	partPattern     = regexp.MustCompile(`^[0-9]{2}-[0-9]{1,20}\.json(\.tmp)?$`)
	campaignPattern = regexp.MustCompile(`^[0-9a-f]{12}$`)
	rulePattern     = regexp.MustCompile(`^[A-Z]{2,4}-[0-9]{3}$`)
	segmentPattern  = regexp.MustCompile(`^events-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z[0-9-]{0,40}\.jsonl$`)
)

const segmentStamp = len("events-20060102T150405.000000000Z")

// Options configures one tenant's memory.
type Options struct {
	Tenant string
	// Events reads complete visits back from the index, to assess them.
	Events Events
	// MaxAge is how long an address is remembered after its last event.
	MaxAge time.Duration
	// Unsaved keeps the memory in the process only, for a stated reason.
	Unsaved string
	// ForwardedAt is when forwarded events were last stored before this start,
	// or zero. They are not read back, so those stored after the last save were
	// counted by nobody.
	ForwardedAt time.Time
	// Flush makes stored events readable before a position in them is saved.
	Flush func() error
	// Room reports whether n more bytes fit above the free-disk watermark.
	Room func(n int64) bool
	Log  *slog.Logger
}

type mark struct {
	Segment string `json:"f"`
	Records uint64 `json:"n"`
}

// ledger says which stored records are counted: the first Records of each
// listed segment, and every unlisted segment that was opened by Through.
type ledger struct {
	Segments []mark `json:"segments"`
	Through  string `json:"through,omitempty"`
	last     int
}

func stamp(segment string) string { return segment[:min(len(segment), segmentStamp)] }

func (l *ledger) find(segment string) int {
	if l.last < len(l.Segments) && l.Segments[l.last].Segment == segment {
		return l.last
	}
	i := slices.IndexFunc(l.Segments, func(m mark) bool { return m.Segment == segment })
	if i >= 0 {
		l.last = i
	}
	return i
}

func (l *ledger) counted(at Position) bool {
	if at.Segment == "" {
		return false
	}
	if i := l.find(at.Segment); i >= 0 {
		return at.Record <= l.Segments[i].Records
	}
	return l.Through != "" && stamp(at.Segment) <= l.Through
}

func (l *ledger) advance(at Position) {
	if at.Segment == "" {
		return
	}
	i := l.find(at.Segment)
	if i < 0 {
		i = len(l.Segments)
		l.Segments = append(l.Segments, mark{Segment: strings.Clone(at.Segment)})
		l.last = i
	}
	l.Segments[i].Records = max(l.Segments[i].Records, at.Record)
}

// prune keeps the newest segments one by one. The others are complete: only the
// newest is ever written to.
func (l *ledger) prune() {
	if len(l.Segments) <= maxSegments {
		return
	}
	slices.SortStableFunc(l.Segments, func(a, b mark) int { return strings.Compare(stamp(a.Segment), stamp(b.Segment)) })
	for _, old := range l.Segments[:len(l.Segments)-maxSegments] {
		l.Through = max(l.Through, stamp(old.Segment))
	}
	l.Segments, l.last = slices.Clone(l.Segments[len(l.Segments)-maxSegments:]), 0
}

type shardRef struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type refusedNetwork struct {
	Network string `json:"network"`
	Last    int64  `json:"last"`
}

type manifest struct {
	Schema  string           `json:"schema"`
	Tenant  string           `json:"tenant"`
	SavedAt int64            `json:"saved_at"`
	Clean   bool             `json:"clean"`
	Count   uint64           `json:"count"`
	Facts   facts            `json:"facts"`
	Ledger  ledger           `json:"ledger"`
	Active  string           `json:"active,omitempty"`
	Refused []refusedNetwork `json:"refused,omitempty"`
	Parts   []shardRef       `json:"parts"`
}

type shard struct {
	Schema  string    `json:"schema"`
	Part    int       `json:"part"`
	Sources []*source `json:"sources"`
}

func shardOf(key string) int {
	h := fnv.New32a()
	_, _ = io.WriteString(h, key)
	return int(h.Sum32() % shardCount)
}

func partName(part int, count uint64) string {
	return fmt.Sprintf("%02d-%d.json", part, count)
}

// Open loads the memory kept under a tenant's state directory, or starts one.
// It changes nothing on disk; that begins with Begin. It never fails: a file
// that cannot be used is left as it is, and the memory then lives in the process
// only and says why.
func Open(stateDir string, opts Options) *Memory {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	m := newMemory(opts, defaultLimits)
	m.stateDir = stateDir
	if opts.Unsaved != "" {
		m.unsaved = opts.Unsaved
		return m
	}
	if err := m.load(filepath.Join(stateDir, dirName)); err != nil {
		m.reset()
		m.loaded, m.files, m.unsaved = false, [shardCount]shardRef{}, ReasonDamaged
		if errors.Is(err, errNewer) {
			m.unsaved = ReasonNewer
		}
		opts.Log.Warn("visitor memory not used; its files are left as they are, and nothing is saved until they are moved away",
			"tenant", opts.Tenant, "dir", filepath.Join(stateDir, dirName), "err", err)
	}
	return m
}

// Begin allows changes on disk, once the process is really going to run. A
// memory that is turned off or must not be written is deleted.
func (m *Memory) Begin(now time.Time) {
	if m == nil {
		return
	}
	switch m.unsaved {
	case ReasonDisabled, ReasonEncryption:
		had, err := Remove(m.stateDir)
		if err != nil {
			m.mu.Lock()
			m.problem = ReasonNotDeleted
			m.mu.Unlock()
			m.opts.Log.Error("visitor memory must not be kept, but its files could not be deleted", "tenant", m.opts.Tenant,
				"dir", filepath.Join(m.stateDir, dirName), "err", err)
		} else if had {
			m.opts.Log.Info("visitor memory deleted", "tenant", m.opts.Tenant, "reason", m.unsaved)
		}
		return
	}
	m.mu.Lock()
	m.begun = true
	unusable := m.unsaved != ""
	m.mu.Unlock()
	if unusable {
		return
	}
	if err := m.tidy(); err != nil {
		m.opts.Log.Warn("visitor memory: files of an interrupted write not removed; the next write tries again", "tenant", m.opts.Tenant, "err", err)
	}
	_ = m.save(now, false)
}

// tidy removes what an interrupted write left beside the committed files.
func (m *Memory) tidy() error {
	root, err := openDir(filepath.Join(m.stateDir, dirName), false)
	if err != nil {
		return ignoreMissing(err)
	}
	defer root.Close()
	keep := map[string]bool{}
	for _, ref := range m.files {
		keep[ref.File] = true
	}
	return errors.Join(removeParts(root, keep), ignoreMissing(root.Remove(manifestName+".tmp")))
}

// Remove deletes the memory kept under a tenant's state directory, which the
// setting that turns it off promises. Only files of this package go. It reports
// whether there was one.
func Remove(stateDir string) (bool, error) {
	dir := filepath.Join(stateDir, dirName)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	root, err := openDir(dir, false)
	if err != nil {
		return true, err
	}
	defer root.Close()
	// The manifest first: without it the parts mean nothing.
	for _, name := range []string{manifestName, manifestName + ".tmp"} {
		if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
	}
	if err := removeParts(root, nil); err != nil {
		return true, err
	}
	return true, os.Remove(dir)
}

func openDir(dir string, create bool) (*os.Root, error) {
	if create {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("%s must be a real directory with mode 0700", dirName)
	}
	return os.OpenRoot(dir)
}

func removeParts(root *os.Root, keep map[string]bool) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		if partPattern.MatchString(name) && !keep[name] {
			if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

func (m *Memory) load(dir string) error {
	root, err := openDir(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errDamaged, err)
	}
	defer root.Close()
	body, err := stateio.Read(root, manifestName, maxManifest)
	if errors.Is(err, os.ErrNotExist) {
		return nil // nothing was ever committed
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errDamaged, err)
	}
	data, err := decodeManifest(body)
	if err != nil {
		return err
	}
	if data.Tenant != m.opts.Tenant {
		return fmt.Errorf("%w: it belongs to another tenant", errDamaged)
	}
	all := []*source{}
	for part, ref := range data.Parts {
		if ref.File == "" {
			continue
		}
		body, err := stateio.Read(root, ref.File, maxShard)
		if err != nil {
			return fmt.Errorf("%w: %v", errDamaged, err)
		}
		if digest := sha256.Sum256(body); hex.EncodeToString(digest[:]) != ref.SHA256 {
			return fmt.Errorf("%w: %s does not match the manifest", errDamaged, ref.File)
		}
		sources, err := decodeShard(body, part)
		if err != nil {
			return err
		}
		all = append(all, sources...)
		m.files[part] = ref
	}
	m.adopt(data, all)
	return nil
}

func ignoreMissing(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// adopt takes over decoded state, in the order the addresses were last active.
func (m *Memory) adopt(data manifest, all []*source) {
	slices.SortFunc(all, func(a, b *source) int { return cmp.Or(cmp.Compare(a.Last, b.Last), strings.Compare(a.Key, b.Key)) })
	m.facts, m.ledger, m.active, m.fileCount = data.Facts, data.Ledger, data.Active, data.Count
	m.loaded, m.savedClean, m.savedAt = true, data.Clean, time.Unix(0, data.SavedAt)
	for _, refused := range data.Refused {
		network, _ := netip.ParsePrefix(refused.Network)
		m.refused[network] = refused.Last
	}
	for _, s := range all {
		addr, _ := peeraddr.Parse(s.Key)
		s.network, s.epoch = networkOf(addr), m.epoch
		s.element = m.classes[0].PushBack(s)
		m.sources[s.Key] = s
		if s.network.IsValid() {
			m.members[s.network]++
		}
		m.settle(s)
		if slices.ContainsFunc(s.Visits, func(v visit) bool { return !v.assessed() || v.Version != evidenceview.AnalysisVersion }) {
			m.pending[s.Key] = true
		}
	}
	m.evict()
}

func strictDecode(body []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errDamaged
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errDamaged
	}
	return nil
}

func checkSchema(body []byte) error {
	var probe struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(body, &probe) != nil {
		return errDamaged
	}
	if version, ok := strings.CutPrefix(probe.Schema, schemaPrefix); ok {
		if n, err := strconv.Atoi(version); err == nil && n > 1 {
			return errNewer
		}
	}
	if probe.Schema != Schema {
		return errDamaged
	}
	return nil
}

func decodeManifest(body []byte) (manifest, error) {
	if err := checkSchema(body); err != nil {
		return manifest{}, err
	}
	var data manifest
	if err := strictDecode(body, &data); err != nil {
		return manifest{}, err
	}
	f := data.Facts
	valid := len(data.Parts) == shardCount && len(data.Ledger.Segments) <= maxSegments+1 && len(data.Refused) <= MaxNetworks &&
		validTime(data.SavedAt) && validTime(f.Since) && validTime(f.Built) &&
		f.Unreadable >= 0 && f.Unattributed >= 0 && f.Evicted >= 0 && f.Refused >= 0 &&
		validOrZero(f.EvictedThrough) && validOrZero(f.GapFrom) && validOrZero(f.GapTo) && f.GapFrom <= f.GapTo &&
		(data.Active == "" || segmentPattern.MatchString(data.Active)) &&
		(data.Ledger.Through == "" || segmentPattern.MatchString(data.Ledger.Through+".jsonl"))
	seen := map[string]bool{}
	for _, m := range data.Ledger.Segments {
		valid = valid && segmentPattern.MatchString(m.Segment) && !seen[m.Segment]
		seen[m.Segment] = true
	}
	for part, ref := range data.Parts {
		if ref == (shardRef{}) {
			continue
		}
		digest, err := hex.DecodeString(ref.SHA256)
		valid = valid && err == nil && len(digest) == sha256.Size && ref.Bytes >= 0 && ref.Bytes <= maxShard &&
			partPattern.MatchString(ref.File) && !strings.HasSuffix(ref.File, ".tmp") && strings.HasPrefix(ref.File, fmt.Sprintf("%02d-", part))
	}
	for _, refused := range data.Refused {
		network, err := netip.ParsePrefix(refused.Network)
		valid = valid && err == nil && network.Bits() == 64 && network == network.Masked() && validTime(refused.Last) && !seen[refused.Network]
		seen[refused.Network] = true
	}
	if !valid {
		return manifest{}, errDamaged
	}
	return data, nil
}

func decodeShard(body []byte, part int) ([]*source, error) {
	if err := checkSchema(body); err != nil {
		return nil, err
	}
	var data shard
	if err := strictDecode(body, &data); err != nil {
		return nil, err
	}
	if data.Part != part || len(data.Sources) > MaxSources {
		return nil, errDamaged
	}
	seen := make(map[string]bool, len(data.Sources))
	for _, s := range data.Sources {
		if s == nil || seen[s.Key] || shardOf(s.Key) != part || !s.valid() {
			return nil, errDamaged
		}
		seen[s.Key] = true
		s.rate()
	}
	return data.Sources, nil
}

var (
	earliest = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()
	latest   = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()
)

func validTime(at int64) bool   { return at >= earliest && at <= latest }
func validOrZero(at int64) bool { return at == 0 || validTime(at) }

func unique(values []string, valid func(string) bool) bool {
	for i, value := range values {
		if !valid(value) || slices.Contains(values[:i], value) {
			return false
		}
	}
	return true
}

func (s *source) valid() bool {
	if _, ok := peeraddr.Parse(s.Key); !ok || len(s.Key) > 64 {
		return false
	}
	if !validTime(s.First) || !validTime(s.Last) || s.First > s.Last || s.Events < 1 || s.Signals < 0 || s.Canaries < 0 ||
		s.Signals > s.Events || s.Canaries > s.Events || s.Severity < 0 || s.Severity >= len(severity) || s.Kinds>>len(kinds) != 0 ||
		len(s.Sensors) > MaxSensors || len(s.Rules) > maxRules || len(s.Visits) > maxPendingVisits ||
		!unique(s.Sensors, sensorPattern.MatchString) || !unique(s.Rules, rulePattern.MatchString) ||
		len(s.Visits) == 0 && s.Older == nil {
		return false
	}
	events := 0
	for i, v := range s.Visits {
		if v.Start < s.First || v.End > s.Last || v.Start > v.End || v.Events < 1 || v.Events > s.Events ||
			i > 0 && v.Start-s.Visits[i-1].End <= idle || v.Severity < 0 || v.Severity > s.Severity ||
			v.Kinds&^s.Kinds != 0 || uint64(v.Sensors)>>len(s.Sensors) != 0 || !fits(v.Rules, len(s.Rules)) ||
			v.Assessed < 0 || v.Assessed > v.Events || v.Reading < 0 || v.Reading >= len(readings) || v.Version < 0 ||
			!validDigest(v.Campaign, v.Steps) || v.Stages>>len(stages) != 0 {
			return false
		}
		events += v.Events
	}
	if events > s.Events {
		return false
	}
	if o := s.Older; o != nil {
		if o.Visits < 1 || !validTime(o.FirstEnd) || !validTime(o.End) || o.FirstEnd > o.End || len(o.Folds) > MaxCampaigns {
			return false
		}
		for i, f := range o.Folds {
			if !validTime(f.Start) || !validTime(f.End) || f.Start > f.End || f.Visits < 1 || f.Visits > o.Visits || f.Events < 1 || f.Events > s.Events ||
				f.Severity < 0 || f.Severity > s.Severity || f.Kinds&^s.Kinds != 0 || !fits(f.Rules, len(s.Rules)) ||
				f.Campaign == "" || !validDigest(f.Campaign, f.Steps) || f.Stages>>len(stages) != 0 ||
				slices.ContainsFunc(o.Folds[:i], func(g fold) bool { return g.Campaign == f.Campaign }) {
				return false
			}
		}
	}
	return true
}

// rate raises stored severities to what the catalog says of the stored rules.
// Memories written before correlation signals had one say none for them.
func (s *source) rate() {
	ranks := make([]int, len(s.Rules))
	for i, id := range s.Rules {
		if rule, ok := rulecatalog.Lookup(id); ok {
			ranks[i] = evidenceindex.Rank(rule.Severity)
			s.Severity = max(s.Severity, ranks[i])
		}
	}
	raise := func(rank *int, rules uint64) {
		for i, of := range ranks {
			if rules&(1<<i) != 0 {
				*rank = max(*rank, of)
			}
		}
	}
	for i := range s.Visits {
		raise(&s.Visits[i].Severity, s.Visits[i].Rules)
	}
	if s.Older != nil {
		for i := range s.Older.Folds {
			raise(&s.Older.Folds[i].Severity, s.Older.Folds[i].Rules)
		}
	}
}

func fits(mask uint64, n int) bool { return n >= maxRules || mask>>n == 0 }

func validDigest(campaign string, steps int) bool {
	if campaign == "" {
		return steps == 0
	}
	return campaignPattern.MatchString(campaign) && steps >= evidenceview.MinCampaignSteps && steps <= evidenceview.CampaignPrefixSteps
}

// save writes the changed parts and the manifest. clean marks an orderly stop.
func (m *Memory) save(now time.Time, clean bool) (err error) {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	m.mu.Lock()
	if !m.begun || m.unsaved != "" || !m.changed && (!clean || m.savedClean) {
		m.mu.Unlock()
		return nil
	}
	m.ledger.prune()
	m.epoch++ // the sources collected here are not written to any more
	dirty := m.dirty
	var parts [shardCount][]*source
	for _, s := range m.sources {
		if part := shardOf(s.Key); dirty[part] {
			parts[part] = append(parts[part], s)
		}
	}
	data := manifest{
		Schema: Schema, Tenant: m.opts.Tenant, SavedAt: now.UnixNano(), Clean: clean, Count: m.fileCount + 1, Facts: m.facts,
		Ledger: ledger{Segments: append([]mark{}, m.ledger.Segments...), Through: m.ledger.Through}, Active: m.active,
		Parts: slices.Clone(m.files[:]),
	}
	if len(m.ledger.Segments) > 0 {
		data.Active = m.ledger.Segments[m.ledger.last].Segment
	}
	for network, last := range m.refused {
		data.Refused = append(data.Refused, refusedNetwork{network.String(), last})
	}
	m.dirty, m.changed, m.fileCount = [shardCount]bool{}, false, data.Count
	m.mu.Unlock()

	reason, written := ReasonWrite, int64(0)
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		wait := max(SaveEvery, time.Duration(written/SaveBytesPerSecond)*time.Second)
		m.nextSave = now.Add(wait)
		if err == nil {
			copy(m.files[:], data.Parts)
			m.problem, m.savedClean, m.savedAt, m.active = "", clean, now, data.Active
			return
		}
		if m.problem != reason {
			m.opts.Log.Warn("visitor memory not saved; it stays in memory and the next save tries again", "tenant", m.opts.Tenant, "reason", reason, "err", err)
		}
		m.problem, m.changed = reason, true
		for part := range dirty {
			m.dirty[part] = m.dirty[part] || dirty[part]
		}
	}()

	// A position must not run ahead of what a restart can read.
	if m.opts.Flush != nil {
		if err = m.opts.Flush(); err != nil {
			return err
		}
	}
	bodies := map[string][]byte{}
	for part := range dirty {
		if !dirty[part] {
			continue
		}
		if len(parts[part]) == 0 {
			data.Parts[part] = shardRef{}
			continue
		}
		slices.SortFunc(parts[part], func(a, b *source) int { return strings.Compare(a.Key, b.Key) })
		body, err := json.Marshal(shard{Schema: Schema, Part: part, Sources: parts[part]})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(body)
		ref := shardRef{File: partName(part, data.Count), SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(body))}
		data.Parts[part], bodies[ref.File] = ref, body
		written += ref.Bytes
	}
	head, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if m.opts.Room != nil && !m.opts.Room(written+int64(len(head))) {
		reason, written = ReasonDiskLow, 0
		return errors.New("not enough free disk space")
	}
	root, err := openDir(filepath.Join(m.stateDir, dirName), true)
	if err != nil {
		return err
	}
	defer root.Close()
	keep := map[string]bool{}
	for _, ref := range data.Parts {
		keep[ref.File] = true
	}
	for name, body := range bodies {
		if err = writePart(root, name, body); err != nil {
			_ = m.discard(root, bodies)
			return err
		}
	}
	// Replacing the manifest also syncs the directory, new parts included.
	_ = root.Remove(manifestName + ".tmp")
	if err = stateio.Atomic(root, manifestName, head); err != nil {
		return m.uncertain(root, bodies, head, err)
	}
	if err := removeParts(root, keep); err != nil {
		m.opts.Log.Warn("visitor memory: replaced files not removed; the next start tries again", "tenant", m.opts.Tenant, "err", err)
	}
	return nil
}

// uncertain settles a manifest write that reported an error. If the new
// manifest is in place, its parts must stay; otherwise they go.
func (m *Memory) uncertain(root *os.Root, bodies map[string][]byte, head []byte, err error) error {
	if current, readErr := stateio.Read(root, manifestName, maxManifest); readErr == nil && !bytes.Equal(current, head) {
		return errors.Join(err, m.discard(root, bodies))
	}
	return err
}

func (m *Memory) discard(root *os.Root, bodies map[string][]byte) error {
	var out error
	for name := range bodies {
		out = errors.Join(out, ignoreMissing(root.Remove(name)))
	}
	return out
}

func writePart(root *os.Root, name string, body []byte) error {
	// An interrupted save may have left a part of this name, which no manifest
	// refers to.
	if err := ignoreMissing(root.Remove(name)); err != nil {
		return err
	}
	file, err := stateio.File(root, name, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	if _, err = file.Write(body); err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// knownRules keeps the ids the current catalog still has.
func knownRules(ids []string) []string {
	out := []string{}
	for _, id := range ids {
		if _, ok := rulecatalog.Lookup(id); ok {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}
