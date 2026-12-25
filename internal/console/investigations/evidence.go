package investigations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/stateio"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// MaxCaseEvidenceBytes bounds the evidence copies of one investigation. Reading
// a case reads and hashes all of them, so this is also the cost of one read.
const MaxCaseEvidenceBytes = 8 << 20

// Why an attached event has no copy. The reason is fixed when the event is
// attached (or when a copy was last tried) and is not rewritten when the event
// later leaves the index.
const (
	// ReasonBefore marks events attached before copies existed.
	ReasonBefore = "attached_before"
	// ReasonNotIndexed marks events the console could not read when they were attached.
	ReasonNotIndexed = "not_indexed"
	// ReasonEncryption means evidence is encrypted at rest and a copy would not be.
	ReasonEncryption = "encryption"
	// ReasonDisabled means console.case_evidence_max_bytes is -1.
	ReasonDisabled = "disabled"
	// ReasonCaseLimit and ReasonTotalLimit name the byte bound that was reached.
	ReasonCaseLimit  = "case_limit"
	ReasonTotalLimit = "total_limit"
	// ReasonDiskLow means the copy would have crossed storage.min_free_bytes.
	ReasonDiskLow = "disk_low"
	// ReasonUnverifiable means the event did not match its own payload hash, or
	// not the hash recorded when it was attached.
	ReasonUnverifiable = "unverifiable"
)

// Why a stored copy cannot be used.
const (
	ReasonHashMismatch = "hash_mismatch"
	ReasonCopyMissing  = "copy_missing"
)

// Availability of one attached event.
const (
	// StateKept: a copy is stored with the case and matches its recorded hash.
	StateKept = "kept"
	// StateIndexed: readable from the in-memory index only. It will not last:
	// eviction or a restart ends it, unless a stored segment still has the event.
	StateIndexed = "indexed"
	// StateGone: neither a copy nor an index entry is available.
	StateGone = "gone"
	// StateAltered: the stored copy is missing or no longer matches its recorded
	// hash. The index entry, when there is one, is used instead.
	StateAltered = "altered"
)

var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Ref is what a case record remembers about one attached event. Hashes and
// severity are left out when evidence is encrypted at rest.
type Ref struct {
	EventID string `json:"event_id"`
	// PayloadSHA256 is the event's own integrity hash when it was attached.
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
	// RecordSHA256 covers the whole stored envelope; it is set only for copies.
	RecordSHA256 string `json:"record_sha256,omitempty"`
	Bytes        int    `json:"bytes,omitempty"`
	Severity     string `json:"severity,omitempty"`
	KeptAt       string `json:"kept_at,omitempty"`
	// Reason says why there is no copy; empty for copies.
	Reason string `json:"reason,omitempty"`
	// SearchedAt is when a complete search of the stored segments last failed to find the event.
	SearchedAt string `json:"searched_at,omitempty"`
}

func (r Ref) kept() bool { return r.RecordSHA256 != "" }

func validRefs(refs []Ref, eventIDs []string) bool {
	attached, seen := map[string]bool{}, map[string]bool{}
	for _, id := range eventIDs {
		attached[id] = true
	}
	for _, ref := range refs {
		if !attached[ref.EventID] || seen[ref.EventID] {
			return false
		}
		seen[ref.EventID] = true
		if ref.PayloadSHA256 != "" && !hashPattern.MatchString(ref.PayloadSHA256) ||
			ref.Severity != "" && evidenceindex.Rank(ref.Severity) == 0 {
			return false
		}
		for _, at := range []string{ref.KeptAt, ref.SearchedAt} {
			if _, err := time.Parse(time.RFC3339Nano, at); at != "" && err != nil {
				return false
			}
		}
		if ref.kept() {
			if !hashPattern.MatchString(ref.RecordSHA256) || ref.PayloadSHA256 == "" || ref.KeptAt == "" || ref.Reason != "" ||
				ref.Bytes < 1 || ref.Bytes > event.MaxStoredEnvelopeBytes {
				return false
			}
			continue
		}
		switch ref.Reason {
		case ReasonBefore, ReasonNotIndexed, ReasonEncryption, ReasonDisabled, ReasonCaseLimit, ReasonTotalLimit,
			ReasonDiskLow, ReasonUnverifiable:
		default:
			return false
		}
		if ref.Bytes != 0 || ref.KeptAt != "" {
			return false
		}
	}
	return true
}

func keptSize(refs []Ref) int64 {
	var size int64
	for _, ref := range refs {
		if ref.kept() {
			size += int64(ref.Bytes) + 1
		}
	}
	return size
}

// KeepPolicy decides whether copies of attached events may be stored.
type KeepPolicy struct {
	// Refusal is ReasonEncryption or ReasonDisabled when no copy may be stored.
	Refusal string
	// MaxBytes bounds all copies of this store.
	MaxBytes int64
	// Room reports whether n more bytes fit above the free-disk watermark; nil means yes.
	Room func(n int64) bool
}

// withoutCopy describes refs without a copy for the activity log, using fixed words and counts.
func withoutCopy(refs []Ref) string {
	count, reasons := 0, []string{}
	for _, ref := range refs {
		if !ref.kept() {
			count++
			reasons = append(reasons, ref.Reason)
		}
	}
	if count == 0 {
		return ""
	}
	sort.Strings(reasons)
	return fmt.Sprintf("; %d without a stored copy (%s)", count, strings.Join(slices.Compact(reasons), ", "))
}

// lookup returns the readable local envelopes among ids: from the index, else
// from a verified copy another case of this store holds.
func (s *Store) lookup(ids []string) map[string]event.Envelope {
	found := map[string]event.Envelope{}
	if s.index == nil {
		return found
	}
	for chunk := range slices.Chunk(ids, MaxEvents) {
		envelopes, _, err := s.index.LocalEvidence(chunk)
		if err != nil {
			continue
		}
		for _, envelope := range envelopes {
			found[envelope.ID] = envelope
		}
	}
	for _, id := range ids {
		if _, ok := found[id]; ok {
			continue
		}
		if holder := s.keptBy(id); holder != nil {
			if envelope, ok := s.readCopy(holder, id); ok {
				found[id] = envelope
			}
		}
	}
	return found
}

func (s *Store) keptBy(eventID string) *record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, current := range s.items {
		if ref, ok := current.ref(eventID); ok && ref.kept() {
			return current
		}
	}
	return nil
}

// Stored looks for one local event in the stored segments near its own time.
// It returns false whenever it cannot confirm that the event is still there.
type Stored func(id string, at time.Time) (event.Envelope, bool)

// Find looks for local events, given with their times, in all stored segments
// until ctx ends. complete reports that a missing event is not stored; it is
// false whenever a part could not be read.
type Find func(ctx context.Context, wanted map[string]time.Time) (found map[string]event.Envelope, complete bool)

// dropping reports whether detaching would remove a stored copy, or the record
// of one that is damaged, and whether no durable copy remains (see elsewhere).
// Anything unreadable, altered or unconfirmed makes this the last copy. Callers hold the write lock,
// so no other case can drop its copy meanwhile.
func (s *Store) dropping(id string, ref Ref) (drops, last bool, err error) {
	body, err := stateio.Read(s.dir, evidenceFile(id), stateio.MaxStateBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, false, fmt.Errorf("read evidence copies: %w", err)
	}
	// When each envelope that would go happened, by record hash; zero if unknown.
	losing := map[string]time.Time{}
	if ref.kept() {
		losing[ref.RecordSHA256] = time.Time{}
	}
	// Lines the record does not claim (left by an interrupted detach, or by a
	// record restored from an older backup) are copies all the same.
	for line := range bytes.SplitSeq(body, []byte{'\n'}) {
		if copyID(line) != ref.EventID {
			continue
		}
		envelope, ok := decodeCopy(line)
		if !ok {
			return true, true, nil
		}
		digest := sha256.Sum256(line)
		losing[hex.EncodeToString(digest[:])] = envelope.Time
	}
	for hash, at := range losing {
		if !s.elsewhere(id, ref.EventID, hash, at) {
			return true, true, nil
		}
	}
	return len(losing) > 0, false, nil
}

func copyID(line []byte) string {
	var probe struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(line, &probe) != nil {
		return ""
	}
	return probe.ID
}

// elsewhere is the one definition of "the event survives without case id": the
// byte-identical envelope was just read back from disk, from another case's
// verified copy or from a stored segment. The index never counts. It is memory:
// it can hold an event whose segment retention has already deleted, and forgets
// it at the next eviction or restart.
func (s *Store) elsewhere(id, eventID, hash string, at time.Time) bool {
	for _, other := range s.snapshot() {
		if other.item.ID == id {
			continue
		}
		if ref, ok := other.ref(eventID); ok && ref.RecordSHA256 == hash {
			if _, ok := s.readCopy(other, eventID); ok {
				return true
			}
		}
	}
	if s.stored == nil || at.IsZero() {
		return false
	}
	found, ok := s.stored(eventID, at)
	return ok && sameRecord(found, hash)
}

// sameRecord reports that an envelope, as it would be stored, has this hash.
func sameRecord(candidate event.Envelope, hash string) bool {
	line, ok := encodeCopy(candidate)
	digest := sha256.Sum256(line)
	return ok && hex.EncodeToString(digest[:]) == hash
}

// encodeCopy returns the exact line to store, after checking that it reads back
// as the same verified event.
func encodeCopy(envelope event.Envelope) ([]byte, bool) {
	line, err := json.Marshal(envelope)
	if err != nil || len(line) > event.MaxStoredEnvelopeBytes || bytes.ContainsAny(line, "\r\n") {
		return nil, false
	}
	decoded, ok := decodeCopy(line)
	return line, ok && decoded.ID == envelope.ID && decoded.Integrity == envelope.Integrity
}

func decodeCopy(line []byte) (event.Envelope, bool) {
	var envelope event.Envelope
	if json.Unmarshal(line, &envelope) != nil || envelope.Validate() != nil || envelope.VerifyIntegrity() != nil ||
		!evidenceindex.ValidID(envelope.ID) {
		return event.Envelope{}, false
	}
	return envelope, true
}

// copyEvents extends refs with an entry for each id that has no copy yet and
// returns the lines to append to the case's evidence file. Reaching a bound is
// not an error: the reference is kept and says why it has no copy. Callers hold
// the write lock.
func (s *Store) copyEvents(refs []Ref, ids []string, available map[string]event.Envelope) ([]Ref, []byte, error) {
	out := append([]Ref{}, refs...)
	position := map[string]int{}
	for i, ref := range out {
		position[ref.EventID] = i
	}
	s.mu.RLock()
	total := s.keptBytes
	s.mu.RUnlock()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	existing := keptSize(refs)
	var lines []byte
	added := []int{}
	for _, id := range ids {
		i, known := position[id]
		if known && out[i].kept() {
			continue
		}
		if !known {
			i = len(out)
			position[id] = i
			out = append(out, Ref{EventID: id, Reason: ReasonNotIndexed})
		}
		envelope, ok := available[id]
		if !ok {
			continue
		}
		if s.keep.Refusal == ReasonEncryption {
			out[i] = Ref{EventID: id, Reason: ReasonEncryption}
			continue
		}
		original := envelope.Integrity.PayloadSHA256
		line, valid := encodeCopy(envelope)
		if !valid || !hashPattern.MatchString(original) || known && out[i].PayloadSHA256 != "" && out[i].PayloadSHA256 != original {
			out[i].Reason = ReasonUnverifiable
			continue
		}
		summary, _, _ := evidenceindex.Project(envelope)
		next := Ref{EventID: id, PayloadSHA256: original, Severity: summary.Severity}
		size := int64(len(line)) + 1
		switch {
		case s.keep.Refusal != "":
			next.Reason = s.keep.Refusal
		case existing+int64(len(lines))+size > MaxCaseEvidenceBytes:
			next.Reason = ReasonCaseLimit
		case total+int64(len(lines))+size > s.keep.MaxBytes:
			next.Reason = ReasonTotalLimit
		default:
			digest := sha256.Sum256(line)
			next.RecordSHA256, next.Bytes, next.KeptAt = hex.EncodeToString(digest[:]), len(line), now
			lines = append(append(lines, line...), '\n')
			added = append(added, i)
		}
		out[i] = next
	}
	// The file is replaced atomically, so old and new versions coexist briefly.
	if len(lines) > 0 && s.keep.Room != nil && !s.keep.Room(existing+int64(len(lines))) {
		for _, i := range added {
			out[i] = Ref{EventID: out[i].EventID, PayloadSHA256: out[i].PayloadSHA256, Severity: out[i].Severity, Reason: ReasonDiskLow}
		}
		lines = nil
	}
	return out, lines, nil
}

// readLines returns the stored copies of a case by record hash. Content that
// matches no recorded hash is never parsed.
func (s *Store) readLines(id string) (map[string][]byte, error) {
	body, err := stateio.Read(s.dir, evidenceFile(id), stateio.MaxStateBytes)
	if err != nil {
		return nil, err
	}
	lines := map[string][]byte{}
	for line := range bytes.SplitSeq(body, []byte{'\n'}) {
		if len(line) > 0 {
			digest := sha256.Sum256(line)
			lines[hex.EncodeToString(digest[:])] = line
		}
	}
	return lines, nil
}

func (s *Store) readCopy(holder *record, eventID string) (event.Envelope, bool) {
	ref, ok := holder.ref(eventID)
	if !ok || !ref.kept() {
		return event.Envelope{}, false
	}
	lines, err := s.readLines(holder.item.ID)
	if err != nil {
		return event.Envelope{}, false
	}
	return verifiedCopy(lines, ref)
}

func verifiedCopy(lines map[string][]byte, ref Ref) (event.Envelope, bool) {
	line, ok := lines[ref.RecordSHA256]
	if !ok {
		return event.Envelope{}, false
	}
	envelope, ok := decodeCopy(line)
	return envelope, ok && envelope.ID == ref.EventID && envelope.Integrity.PayloadSHA256 == ref.PayloadSHA256
}

// Attached reports the availability of one attached event.
type Attached struct {
	EventID string `json:"event_id"`
	// State is kept, indexed, gone or altered.
	State string `json:"state"`
	// Indexed reports whether the index holds the event as well.
	Indexed bool `json:"indexed"`
	// Reason says why there is no usable copy; empty when kept.
	Reason string `json:"reason"`
	// PayloadSHA256 is the hash recorded when the event was attached, or empty
	// when it was never known or must not be stored.
	PayloadSHA256 string  `json:"payload_sha256"`
	Bytes         int     `json:"bytes"`
	KeptAt        *string `json:"kept_at"`
	SearchedAt    *string `json:"searched_at"`
}

// Counts summarises the availability of a case's attached events.
type Counts struct {
	Kept    int
	Indexed int
	Gone    int
	Altered int
	// InIndex counts attached events the index holds, kept or not.
	InIndex int
	// Available counts events that can be read at all.
	Available int
}

// Evidence is everything a case can still show about its attached events.
type Evidence struct {
	// Items has one entry per attached event, in attachment order.
	Items []Attached
	// Summaries projects the available events, newest first.
	Summaries []evidenceindex.Summary
	// Envelopes holds the available events when they were requested.
	Envelopes map[string]event.Envelope
	Counts    Counts
}

// Unavailable counts attached events that cannot be shown.
func (e Evidence) Unavailable() int { return len(e.Items) - e.Counts.Available }

// Detail returns a case with the verified availability of each attached event.
// withEnvelopes also returns the stored envelopes, preferring kept copies.
func (s *Store) Detail(id string, withEnvelopes bool) (Investigation, Evidence, error) {
	current, ok := s.get(id)
	if !ok {
		return Investigation{}, Evidence{}, ErrNotFound
	}
	evidence := s.resolve(current, withEnvelopes)
	if evidence.Counts.Altered > 0 {
		// A concurrent detach or deletion can replace the file between reading
		// the record and the copies. Look again with writers held off before
		// reporting a problem.
		s.write.Lock()
		defer s.write.Unlock()
		if current, ok = s.get(id); !ok {
			return Investigation{}, Evidence{}, ErrNotFound
		}
		evidence = s.resolve(current, withEnvelopes)
	}
	return copyItem(current.item), evidence, nil
}

func (s *Store) resolve(current *record, withEnvelopes bool) Evidence {
	out := Evidence{Items: make([]Attached, 0, len(current.item.EventIDs)), Summaries: []evidenceindex.Summary{}}
	if withEnvelopes {
		out.Envelopes = map[string]event.Envelope{}
	}
	indexed := map[string]bool{}
	if s.index != nil {
		summaries, _ := s.index.LocalSummaries(current.item.EventIDs)
		for _, summary := range summaries {
			indexed[summary.ID] = true
		}
		out.Summaries = append(out.Summaries, summaries...)
		if withEnvelopes {
			envelopes, _, _ := s.index.LocalEvidence(current.item.EventIDs)
			for _, envelope := range envelopes {
				out.Envelopes[envelope.ID] = envelope
			}
		}
	}
	var lines map[string][]byte
	var readErr error
	if keptSize(current.refs) > 0 {
		lines, readErr = s.readLines(current.item.ID)
	}
	projected := false
	for _, id := range current.item.EventIDs {
		ref, known := current.ref(id)
		if !known {
			ref = Ref{EventID: id, Reason: ReasonNotIndexed}
		}
		item := Attached{EventID: id, Indexed: indexed[id], Reason: ref.Reason, PayloadSHA256: ref.PayloadSHA256,
			KeptAt: timeOrNil(ref.KeptAt), SearchedAt: timeOrNil(ref.SearchedAt)}
		switch {
		case ref.kept():
			line, intact := lines[ref.RecordSHA256]
			var envelope event.Envelope
			if intact && (withEnvelopes || !item.Indexed) {
				envelope, intact = verifiedCopy(lines, ref)
			}
			if !intact {
				item.State, item.Reason = StateAltered, ReasonHashMismatch
				if errors.Is(readErr, os.ErrNotExist) {
					item.Reason = ReasonCopyMissing
				}
				out.Counts.Altered++
				break
			}
			item.State, item.Bytes = StateKept, len(line)
			out.Counts.Kept++
			if withEnvelopes {
				out.Envelopes[id] = envelope
			}
			if !item.Indexed {
				summary, _, _ := evidenceindex.Project(envelope)
				out.Summaries = append(out.Summaries, summary)
				projected = true
			}
		case item.Indexed:
			item.State = StateIndexed
			out.Counts.Indexed++
		default:
			item.State = StateGone
			out.Counts.Gone++
		}
		if item.Indexed {
			out.Counts.InIndex++
		}
		if item.Indexed || item.State == StateKept {
			out.Counts.Available++
		}
		out.Items = append(out.Items, item)
	}
	if projected {
		// Summary times are fixed-width UTC text, so they sort as strings; the
		// stable sort keeps the index's order among equal times.
		sort.SliceStable(out.Summaries, func(i, j int) bool { return out.Summaries[i].Time > out.Summaries[j].Time })
	}
	return out
}

func timeOrNil(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// Link is one investigation an event is attached to.
type Link struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Archived bool   `json:"archived"`
	// Kept reports that this investigation holds a copy of the event.
	Kept bool `json:"kept"`
}

// Linked lists the investigations a local event is attached to, by id.
func (s *Store) Linked(eventID string) []Link {
	out := []Link{}
	for _, current := range s.snapshot() {
		if !slices.Contains(current.item.EventIDs, eventID) {
			continue
		}
		ref, _ := current.ref(eventID)
		out = append(out, Link{ID: current.item.ID, Title: current.item.Title, Status: current.item.Status,
			Archived: current.item.Archived(), Kept: ref.kept()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// KeptEvent returns a verified copy of a local event from any case of this
// store. held reports that some case recorded a copy; when it is true and ok is
// false, every such copy is missing or altered.
func (s *Store) KeptEvent(eventID string) (envelope event.Envelope, held, ok bool) {
	for _, link := range s.Linked(eventID) {
		if !link.Kept {
			continue
		}
		current, exists := s.get(link.ID)
		if !exists {
			continue
		}
		if envelope, ok = s.readCopy(current, eventID); ok {
			return envelope, true, true
		}
		// Same race as in Detail: decide with writers held off.
		s.write.Lock()
		if current, exists = s.get(link.ID); exists {
			if ref, attached := current.ref(eventID); attached && ref.kept() {
				held = true
				envelope, ok = s.readCopy(current, eventID)
			}
		}
		s.write.Unlock()
		if ok {
			return envelope, true, true
		}
	}
	return event.Envelope{}, held, false
}

// KeptBytes returns the bytes used by evidence copies and their bound.
func (s *Store) KeptBytes() (used, limit int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.keptBytes, s.keep.MaxBytes
}

// Refusal returns why this store never keeps copies, or "".
func (s *Store) Refusal() string { return s.keep.Refusal }

// Scan visits stored local events in any order. complete is false when part of
// the stored evidence could not be read, so a missing event proves nothing.
type Scan func(visit func(event.Envelope)) (complete bool, err error)

// adoptBatchBytes bounds envelopes held in memory while a scan runs.
const adoptBatchBytes = 32 << 20

// Adopt stores copies of attached events that have none: first from the index,
// then, once per event, from the stored segments. It runs at start-up, so an
// upgrade or a restart recovers whatever retention has not deleted yet. Events
// a complete scan did not contain are marked as searched and not looked for again.
func (s *Store) Adopt(scan Scan) error {
	if s.keep.Refusal != "" {
		return nil
	}
	s.write.Lock()
	defer s.write.Unlock()
	pending := map[string]bool{}
	for _, current := range s.snapshot() {
		ids := []string{}
		for _, id := range current.item.EventIDs {
			if ref, _ := current.ref(id); !ref.kept() {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			continue
		}
		available := s.lookup(ids)
		if err := s.adopt(current, available); err != nil {
			return err
		}
		for _, id := range ids {
			if ref, _ := current.ref(id); ref.SearchedAt == "" {
				if _, ok := available[id]; !ok {
					pending[id] = true
				}
			}
		}
	}
	if len(pending) == 0 || scan == nil {
		return nil
	}
	batch, size, found := map[string]event.Envelope{}, 0, map[string]bool{}
	var failed error
	flush := func() {
		for _, current := range s.snapshot() {
			if failed == nil {
				failed = s.adopt(current, batch)
			}
		}
		batch, size = map[string]event.Envelope{}, 0
	}
	complete, err := scan(func(envelope event.Envelope) {
		if failed != nil || !pending[envelope.ID] || found[envelope.ID] {
			return
		}
		found[envelope.ID] = true
		batch[envelope.ID] = envelope
		if size += len(envelope.Observation) + 1024; size >= adoptBatchBytes {
			flush()
		}
	})
	flush()
	if err = errors.Join(err, failed); err != nil || !complete {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, current := range s.snapshot() {
		refs, changed := []Ref{}, false
		for _, id := range current.item.EventIDs {
			ref, known := current.ref(id)
			if !known {
				ref = Ref{EventID: id, Reason: ReasonNotIndexed}
			}
			if !ref.kept() && pending[id] && !found[id] {
				ref.SearchedAt, changed = now, true
			}
			refs = append(refs, ref)
		}
		if changed {
			if err := s.commit(current, current.item, refs, nil, ""); err != nil {
				return err
			}
		}
	}
	return nil
}

// adopt stores copies of the case's events found in available, if any.
func (s *Store) adopt(current *record, available map[string]event.Envelope) error {
	ids := []string{}
	for _, id := range current.item.EventIDs {
		if _, ok := available[id]; ok {
			if ref, _ := current.ref(id); !ref.kept() {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	refs, lines, err := s.copyEvents(current.refs, ids, available)
	if err != nil || slices.Equal(refs, current.refs) {
		return err
	}
	return s.commit(current, current.item, refs, lines, "")
}
