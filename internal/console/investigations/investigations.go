// Package investigations persists bounded operator annotations separately from
// evidence, and keeps verified copies of the events a case was built from so
// they outlive index eviction and retention (ADR-0029).
// Untrusted annotation text is stored as data and never selects files or changes runtime behavior.
package investigations

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// MaxInvestigations bounds the number of investigations that are not archived.
const MaxInvestigations = 1000

// MaxArchived bounds archived investigations; deleting one makes room.
const MaxArchived = 2000

// MaxRecordBytes bounds one encoded case record, without its evidence copies.
const MaxRecordBytes = 4 << 20

// MaxTotalRecordBytes bounds all encoded case records of one store. It is twice
// the size of the largest snapshot earlier versions could write, so migration
// always fits.
const MaxTotalRecordBytes = 64 << 20

// MaxNotes bounds notes per investigation.
const MaxNotes = 100

// MaxActivity bounds the activity log per investigation; the oldest entries
// are dropped first and ActivityTruncated is set.
const MaxActivity = 200

// MaxEvents bounds evidence references per investigation.
const MaxEvents = 200

// Activity kinds.
const (
	ActivityCreated  = "created"
	ActivityStatus   = "status"
	ActivityPriority = "priority"
	ActivityTitle    = "title"
	ActivityAssignee = "assignee"
	ActivityNote     = "note"
	ActivityAttach   = "attach"
	ActivityDetach   = "detach"
	ActivityArchive  = "archive"
	ActivityRestore  = "restore"
)

// Origin kinds.
const (
	OriginCampaign = "campaign"
	OriginSession  = "session"
)

var (
	campaignIDPattern  = regexp.MustCompile(`^cmp_[0-9a-f]{12}$`)
	sessionIDPattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	principalIDPattern = regexp.MustCompile(`^(acc_[0-9a-f]{16}|oidc:[0-9a-f]{12}|cfg:[a-z0-9][a-z0-9-]{1,62}[a-z0-9])$`)
)

// ErrInvalid marks invalid fields or a corrupt persisted snapshot.
var ErrInvalid = errors.New("invalid investigation")

// ErrNotFound marks an unknown investigation id.
var ErrNotFound = errors.New("investigation not found")

// ErrLimit marks an exhausted count or encoded-state quota.
var ErrLimit = errors.New("investigation quota reached")

// ErrActiveLimit and ErrArchivedLimit say which count is exhausted; both are ErrLimit.
var (
	ErrActiveLimit   = fmt.Errorf("%w: %d active investigations maximum", ErrLimit, MaxInvestigations)
	ErrArchivedLimit = fmt.Errorf("%w: %d archived investigations maximum", ErrLimit, MaxArchived)
)

// ErrArchived refuses changes to an archived investigation.
var ErrArchived = errors.New("investigation is archived")

// ErrLastCopy refuses to drop the only durable copy of an event that could be confirmed.
var ErrLastCopy = errors.New("last copy of an event")

// ErrNotArchived refuses deleting an investigation that was not archived first.
var ErrNotArchived = errors.New("investigation is not archived")

// Note is an operator annotation stored separately from sensor evidence.
type Note struct {
	// ID is a fresh note identifier.
	ID string `json:"id"`
	// Time is the UTC annotation time in RFC3339Nano format.
	Time string `json:"time"`
	// Author identifies the annotating operator.
	Author string `json:"author"`
	// Text contains 1..4000 UTF-8 characters of operator annotation.
	Text string `json:"text"`
}

// Origin records what an investigation was opened from.
type Origin struct {
	// Kind is campaign or session.
	Kind string `json:"kind"`
	// ID is the campaign or session identifier at creation time.
	ID string `json:"id"`
}

// Activity is one entry of an investigation's change log. Detail is composed
// by the console from fixed words, identifiers and counts; it never copies
// note, title or evidence text.
type Activity struct {
	At        string `json:"at"`
	ActorID   string `json:"actor_id"`
	ActorName string `json:"actor_name"`
	Kind      string `json:"kind"`
	Detail    string `json:"detail"`
}

// Actor identifies the principal making a change.
type Actor struct {
	ID   string
	Name string
}

// Investigation groups operator annotations and evidence references without mutating evidence.
type Investigation struct {
	// ID is the immutable investigation identifier.
	ID string `json:"id"`
	// Title contains 1..200 UTF-8 characters of operator text.
	Title string `json:"title"`
	// Status is open, monitoring, or closed.
	Status string `json:"status"`
	// Priority is low, medium, or high.
	Priority string `json:"priority"`
	// CreatedAt is the UTC creation time in RFC3339Nano format.
	CreatedAt string `json:"created_at"`
	// UpdatedAt is the UTC time of the last persisted change.
	UpdatedAt string `json:"updated_at"`
	// CreatedBy identifies the creating operator.
	CreatedBy string `json:"created_by"`
	// EventIDs contains at most 200 unique evidence references.
	EventIDs []string `json:"event_ids"`
	// Notes contains at most 100 operator notes and is omitted from list responses.
	Notes []Note `json:"notes,omitempty"`
	// Events contains disposable detail projections; it is never persisted as evidence.
	Events []evidenceindex.Summary `json:"events,omitempty"`
	// Origin is the campaign or session the investigation was opened from, or null.
	Origin *Origin `json:"origin"`
	// Assignee is a principal id holding investigations.read, or null.
	Assignee *string `json:"assignee"`
	// AssigneeName is the assignee's display name when assigned, or null.
	AssigneeName *string `json:"assignee_name"`
	// Activity is the bounded change log, newest last; omitted from lists.
	Activity []Activity `json:"activity,omitempty"`
	// ActivityTruncated reports that older activity entries were dropped.
	ActivityTruncated bool `json:"activity_truncated,omitempty"`
	// ArchivedAt is the UTC archive time, or null for an active investigation.
	ArchivedAt *string `json:"archived_at"`
	// ArchivedBy is the display name of the principal who archived it, or null.
	ArchivedBy *string `json:"archived_by"`
}

// Archived reports whether the investigation is archived and therefore read-only.
func (i Investigation) Archived() bool { return i.ArchivedAt != nil }

// Create carries validated fields for a new investigation.
type Create struct {
	// Title contains the proposed 1..200-character title.
	Title string `json:"title"`
	// Priority is an optional priority; empty defaults to medium.
	Priority string `json:"priority"`
	// EventIDs contains at most 200 unique validated evidence references.
	EventIDs []string `json:"event_ids"`
}

// Patch carries optional updates; an empty patch is invalid.
type Patch struct {
	// Title replaces the title when nonnil.
	Title *string `json:"title"`
	// Status replaces the workflow status when nonnil.
	Status *string `json:"status"`
	// Priority replaces the priority when nonnil.
	Priority *string `json:"priority"`
	// Assign changes the assignee when nonnil; a zero Actor unassigns. The
	// caller validates that the principal exists and may read investigations.
	Assign *Actor `json:"-"`
}

// Seed opens an investigation from a campaign or session: the origin, the
// bounded evidence to attach, the first note (composed by the console from
// fixed templates) and the activity detail for the attachment.
type Seed struct {
	Origin       Origin
	Note         string
	AttachDetail string
}

// Store owns bounded investigations, one file per case, replaced atomically.
//
// Published records are immutable: a change builds a new record, persists it
// and swaps the pointer, so readers never wait for a file sync.
type Store struct {
	index          *evidenceindex.Index
	requireIndexed bool
	keep           KeepPolicy
	stored         Stored
	find           Find

	// write serializes changes and every file write.
	write sync.Mutex
	root  *os.Root
	dir   *os.Root // the case files
	// notices is written during Open only.
	notices []string

	// mu guards the maps and totals below; it is never held during I/O.
	mu          sync.RWMutex
	items       map[string]*record
	recordBytes int64
	keptBytes   int64
}

// record is one published case: its annotations, what is known about each
// attached event, and its encoded size.
type record struct {
	item Investigation
	refs []Ref
	size int64
}

func (r *record) ref(eventID string) (Ref, bool) {
	for _, ref := range r.refs {
		if ref.EventID == eventID {
			return ref, true
		}
	}
	return Ref{}, false
}

func validText(text string, min, max int) bool {
	return utf8.ValidString(text) && utf8.RuneCountInString(text) >= min && utf8.RuneCountInString(text) <= max
}

// printable accepts 1..max runes without control characters.
func printable(text string, max int) bool {
	if !validText(text, 1, max) {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validActivity(entry Activity) bool {
	if _, err := time.Parse(time.RFC3339Nano, entry.At); err != nil {
		return false
	}
	if entry.ActorID != "" && !principalIDPattern.MatchString(entry.ActorID) {
		return false
	}
	if entry.ActorName != "" && !printable(entry.ActorName, 80) || len(entry.Detail) > 0 && !printable(entry.Detail, 300) {
		return false
	}
	switch entry.Kind {
	case ActivityCreated, ActivityStatus, ActivityPriority, ActivityTitle, ActivityAssignee, ActivityNote,
		ActivityAttach, ActivityDetach, ActivityArchive, ActivityRestore:
		return true
	}
	return false
}

func validate(investigation Investigation) error {
	if !validText(investigation.Title, 1, 200) ||
		len(investigation.EventIDs) > MaxEvents ||
		len(investigation.Notes) > MaxNotes ||
		len(investigation.Activity) > MaxActivity {
		return ErrInvalid
	}

	if origin := investigation.Origin; origin != nil {
		if !(origin.Kind == OriginCampaign && campaignIDPattern.MatchString(origin.ID) ||
			origin.Kind == OriginSession && sessionIDPattern.MatchString(origin.ID)) {
			return ErrInvalid
		}
	}

	if (investigation.Assignee == nil) != (investigation.AssigneeName == nil) ||
		investigation.Assignee != nil && (!principalIDPattern.MatchString(*investigation.Assignee) ||
			!printable(*investigation.AssigneeName, 80)) {
		return ErrInvalid
	}

	if (investigation.ArchivedAt == nil) != (investigation.ArchivedBy == nil) {
		return ErrInvalid
	}
	if investigation.ArchivedAt != nil {
		if _, err := time.Parse(time.RFC3339Nano, *investigation.ArchivedAt); err != nil {
			return ErrInvalid
		}
		if *investigation.ArchivedBy != "" && !printable(*investigation.ArchivedBy, 80) {
			return ErrInvalid
		}
	}

	for _, entry := range investigation.Activity {
		if !validActivity(entry) {
			return ErrInvalid
		}
	}

	if investigation.Status != "open" && investigation.Status != "monitoring" && investigation.Status != "closed" {
		return ErrInvalid
	}

	if investigation.Priority != "low" && investigation.Priority != "medium" && investigation.Priority != "high" {
		return ErrInvalid
	}

	seen := map[string]bool{}
	for _, id := range investigation.EventIDs {
		if !evidenceindex.ValidID(id) || seen[id] {
			return ErrInvalid
		}
		seen[id] = true
	}

	for _, note := range investigation.Notes {
		if !validText(note.Text, 1, 4000) {
			return ErrInvalid
		}
	}

	return nil
}

func copyItem(investigation Investigation) Investigation {
	investigation.EventIDs = append([]string{}, investigation.EventIDs...)
	investigation.Notes = append([]Note{}, investigation.Notes...)
	investigation.Activity = append([]Activity{}, investigation.Activity...)
	if investigation.Origin != nil {
		origin := *investigation.Origin
		investigation.Origin = &origin
	}
	if investigation.Assignee != nil {
		id, name := *investigation.Assignee, *investigation.AssigneeName
		investigation.Assignee, investigation.AssigneeName = &id, &name
	}
	if investigation.ArchivedAt != nil {
		at, by := *investigation.ArchivedAt, *investigation.ArchivedBy
		investigation.ArchivedAt, investigation.ArchivedBy = &at, &by
	}
	investigation.Events = nil
	return investigation
}

// logChange appends an activity entry, dropping the oldest beyond MaxActivity.
func logChange(investigation *Investigation, actor Actor, kind, detail string) {
	investigation.Activity = append(investigation.Activity, Activity{
		At: time.Now().UTC().Format(time.RFC3339Nano), ActorID: actor.ID, ActorName: truncateRunes(actor.Name, 80),
		Kind: kind, Detail: detail,
	})
	if over := len(investigation.Activity) - MaxActivity; over > 0 {
		investigation.Activity = append([]Activity{}, investigation.Activity[over:]...)
		investigation.ActivityTruncated = true
	}
}

// truncateRunes drops control characters and keeps at most max runes.
func truncateRunes(text string, max int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	runes := []rune(text)
	if len(runes) > max {
		return string(runes[:max])
	}
	return text
}

// Create validates and atomically persists a new investigation with a fresh id.
func (s *Store) Create(input Create, actor string) (Investigation, error) {
	return s.CreateBy(input, Actor{Name: actor}, nil)
}

// CreateBy is Create with a full actor for the activity log and an optional
// campaign or session seed.
func (s *Store) CreateBy(input Create, actor Actor, seed *Seed) (Investigation, error) {
	if seed != nil && !printable(actor.Name, 80) {
		return Investigation{}, ErrInvalid
	}
	for _, id := range input.EventIDs {
		if !s.hasEvent(id) {
			return Investigation{}, ErrNotFound
		}
	}
	s.write.Lock()
	defer s.write.Unlock()

	if active, _ := s.counts(); active >= MaxInvestigations {
		return Investigation{}, ErrActiveLimit
	}

	id, err := auth.Token()
	if err != nil {
		return Investigation{}, err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	if input.Priority == "" {
		input.Priority = "medium"
	}

	investigation := Investigation{
		ID:        "inv_" + id,
		Title:     input.Title,
		Status:    "open",
		Priority:  input.Priority,
		CreatedAt: now,
		UpdatedAt: now,
		CreatedBy: actor.Name,
		EventIDs:  append([]string{}, input.EventIDs...),
		Notes:     []Note{},
		Activity:  []Activity{},
	}
	created := "created"
	if seed != nil {
		origin := seed.Origin
		investigation.Origin = &origin
		created = "created from " + origin.Kind + " " + origin.ID
	}
	logChange(&investigation, actor, ActivityCreated, created)
	if err := validate(investigation); err != nil {
		return Investigation{}, err
	}
	refs, lines, err := s.copyEvents(nil, investigation.EventIDs, s.lookup(investigation.EventIDs))
	if err != nil {
		return Investigation{}, err
	}
	if seed != nil {
		if len(investigation.EventIDs) > 0 {
			logChange(&investigation, actor, ActivityAttach, seed.AttachDetail+withoutCopy(refs))
		}
		noteID, err := auth.Token()
		if err != nil {
			return Investigation{}, err
		}
		investigation.Notes = append(investigation.Notes, Note{
			ID: "note_" + noteID, Time: now, Author: actor.Name, Text: seed.Note,
		})
		logChange(&investigation, actor, ActivityNote, "note added")
	}

	if err = s.commit(nil, investigation, refs, lines, ""); err != nil {
		return Investigation{}, err
	}
	return copyItem(investigation), nil
}

// Get returns an independent copy of a single investigation.
func (s *Store) Get(id string) (Investigation, error) {
	current, ok := s.get(id)
	if !ok {
		return Investigation{}, ErrNotFound
	}
	return copyItem(current.item), nil
}

func (s *Store) get(id string) (*record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	current, ok := s.items[id]
	return current, ok
}

// snapshot returns the published records in no particular order.
func (s *Store) snapshot() []*record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*record, 0, len(s.items))
	for _, current := range s.items {
		out = append(out, current)
	}
	return out
}

func (s *Store) counts() (active, archived int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, current := range s.items {
		if current.item.Archived() {
			archived++
		} else {
			active++
		}
	}
	return active, archived
}

// OpenCount counts investigations that are neither closed nor archived.
func (s *Store) OpenCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	count := 0
	for _, current := range s.items {
		if current.item.Status != "closed" && !current.item.Archived() {
			count++
		}
	}
	return count
}

// List returns recent active investigations, optionally filtered by status, without note bodies.
func (s *Store) List(status string) []Investigation {
	return s.Filter(status, nil)
}

// Filter is List with an optional assignee filter: nil selects all, a pointer
// to "" selects unassigned investigations, otherwise that principal id.
func (s *Store) Filter(status string, assignee *string) []Investigation {
	out := []Investigation{}
	for _, listed := range s.Select(Selection{Status: status, Assignee: assignee}) {
		out = append(out, listed.Investigation)
	}
	return out
}

// Selection narrows a listing. The zero value selects every active investigation.
type Selection struct {
	Status string
	// Assignee is nil for all, "" for unassigned, otherwise a principal id.
	Assignee *string
	// Archived selects archived investigations instead of active ones.
	Archived bool
}

// Listed is one listing row: the investigation without notes or activity, and
// what its record says about kept copies. Listing never opens evidence files.
type Listed struct {
	Investigation
	// Kept lists attached event ids that have a copy.
	Kept []string
	// KeptSeverity is the highest catalog severity among kept copies.
	KeptSeverity string
}

// Select returns matching investigations, most recently changed first.
func (s *Store) Select(selection Selection) []Listed {
	out := []Listed{}
	for _, current := range s.snapshot() {
		investigation := current.item
		if investigation.Archived() != selection.Archived ||
			selection.Status != "" && investigation.Status != selection.Status {
			continue
		}
		if selection.Assignee != nil {
			assigned := ""
			if investigation.Assignee != nil {
				assigned = *investigation.Assignee
			}
			if assigned != *selection.Assignee {
				continue
			}
		}
		investigation.Notes, investigation.Activity = nil, nil
		investigation = copyItem(investigation)
		investigation.Notes, investigation.Activity = nil, nil
		listed := Listed{Investigation: investigation, Kept: []string{}}
		for _, ref := range current.refs {
			if !ref.kept() {
				continue
			}
			listed.Kept = append(listed.Kept, ref.EventID)
			if evidenceindex.Rank(ref.Severity) > evidenceindex.Rank(listed.KeptSeverity) {
				listed.KeptSeverity = ref.Severity
			}
		}
		out = append(out, listed)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt == out[j].UpdatedAt {
			return out[i].ID < out[j].ID
		}
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	return out
}

// edit is a change in progress on a private copy of a case.
type edit struct {
	Investigation
	refs []Ref
	// lines holds new evidence copies to append before the record is written.
	lines []byte
	// drop is the event whose copy is removed after the record is written.
	drop string
}

// change applies fn to a copy of an active investigation and persists it.
func (s *Store) change(id string, fn func(*edit) error) (Investigation, error) {
	return s.changeAny(id, func(e *edit) error {
		if e.Archived() {
			return ErrArchived
		}
		return fn(e)
	})
}

func (s *Store) changeAny(id string, fn func(*edit) error) (Investigation, error) {
	s.write.Lock()
	defer s.write.Unlock()

	current, ok := s.get(id)
	if !ok {
		return Investigation{}, ErrNotFound
	}
	next := edit{Investigation: copyItem(current.item), refs: append([]Ref{}, current.refs...)}
	if err := fn(&next); err != nil {
		return Investigation{}, err
	}
	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.commit(current, next.Investigation, next.refs, next.lines, next.drop); err != nil {
		return Investigation{}, err
	}
	return copyItem(next.Investigation), nil
}

// Patch validates and atomically persists selected annotation fields.
func (s *Store) Patch(id string, patch Patch) (Investigation, error) {
	investigation, _, err := s.PatchBy(id, patch, Actor{})
	return investigation, err
}

// Changed says what a patch did: the fields that are different now, and what
// status and priority were. A title is only named, never quoted.
type Changed struct {
	Fields                     []string
	Assignee, Status, Priority string // as they were
}

// PatchBy is Patch with an actor for the activity log. It also reports the
// previous assignee id ("" when none) so callers can notify a new assignee.
func (s *Store) PatchBy(id string, patch Patch, actor Actor) (Investigation, Changed, error) {
	if patch.Title == nil && patch.Status == nil && patch.Priority == nil && patch.Assign == nil {
		return Investigation{}, Changed{}, ErrInvalid
	}
	if patch.Assign != nil {
		assign := Actor{ID: patch.Assign.ID, Name: truncateRunes(patch.Assign.Name, 80)}
		if assign.Name == "" {
			assign.Name = assign.ID
		}
		patch.Assign = &assign
	}
	if patch.Assign != nil && patch.Assign.ID != "" &&
		(!principalIDPattern.MatchString(patch.Assign.ID) || !printable(patch.Assign.Name, 80)) {
		return Investigation{}, Changed{}, ErrInvalid
	}

	changed := Changed{}
	investigation, err := s.change(id, func(investigation *edit) error {
		changed = Changed{Status: investigation.Status, Priority: investigation.Priority}
		if investigation.Assignee != nil {
			changed.Assignee = *investigation.Assignee
		}
		if patch.Title != nil && *patch.Title != investigation.Title {
			investigation.Title = *patch.Title
			logChange(&investigation.Investigation, actor, ActivityTitle, "title changed")
			changed.Fields = append(changed.Fields, "title")
		}
		if patch.Status != nil && *patch.Status != investigation.Status {
			detail := investigation.Status + " → " + *patch.Status
			investigation.Status = *patch.Status
			logChange(&investigation.Investigation, actor, ActivityStatus, detail)
			changed.Fields = append(changed.Fields, "status")
		}
		if patch.Priority != nil && *patch.Priority != investigation.Priority {
			detail := investigation.Priority + " → " + *patch.Priority
			investigation.Priority = *patch.Priority
			logChange(&investigation.Investigation, actor, ActivityPriority, detail)
			changed.Fields = append(changed.Fields, "priority")
		}
		if patch.Assign != nil && patch.Assign.ID != changed.Assignee {
			changed.Fields = append(changed.Fields, "assignee")
			if patch.Assign.ID == "" {
				investigation.Assignee, investigation.AssigneeName = nil, nil
				logChange(&investigation.Investigation, actor, ActivityAssignee, "unassigned")
			} else {
				assignee, name := patch.Assign.ID, patch.Assign.Name
				investigation.Assignee, investigation.AssigneeName = &assignee, &name
				logChange(&investigation.Investigation, actor, ActivityAssignee, "assigned to "+name+" ("+assignee+")")
			}
		}
		return nil
	})
	return investigation, changed, err
}

// AddNote appends a bounded operator annotation and atomically persists the snapshot.
func (s *Store) AddNote(id, text, actor string) (Investigation, error) {
	return s.NoteBy(id, text, Actor{Name: actor})
}

// NoteBy is AddNote with an actor for the activity log.
func (s *Store) NoteBy(id, text string, actor Actor) (Investigation, error) {
	if !validText(text, 1, 4000) {
		return Investigation{}, ErrInvalid
	}

	return s.change(id, func(investigation *edit) error {
		if len(investigation.Notes) >= MaxNotes {
			return ErrLimit
		}
		noteID, err := auth.Token()
		if err != nil {
			return err
		}
		investigation.Notes = append(investigation.Notes, Note{
			ID:     "note_" + noteID,
			Time:   time.Now().UTC().Format(time.RFC3339Nano),
			Author: actor.Name,
			Text:   text,
		})
		logChange(&investigation.Investigation, actor, ActivityNote, "note added")
		return nil
	})
}

// Attach idempotently adds or removes a validated evidence id; it never reads a path.
func (s *Store) Attach(id, eventID string, attach bool) (Investigation, error) {
	return s.AttachBy(id, eventID, attach, Actor{})
}

// AttachBy is Attach with an actor for the activity log. Attaching also stores a
// verified copy when the policy allows it; attaching an event again retries a
// copy that could not be stored earlier. A repeated call that changes nothing
// records no activity. Detaching refuses to drop a last copy; see Detach.
func (s *Store) AttachBy(id, eventID string, attach bool, actor Actor) (Investigation, error) {
	if !attach {
		return s.Detach(id, eventID, actor, func(last bool) error {
			if last {
				return ErrLastCopy
			}
			return nil
		})
	}
	return s.attach(id, eventID, true, actor, nil)
}

// Detach removes an event from an active case, and its stored copy with it.
// When that would drop a copy, before runs first, under the same lock as the
// change and before anything is written: last reports that no other durable,
// verified copy was found in another case or the stored segments. An error
// from before cancels the change. It does not run when there is no copy.
func (s *Store) Detach(id, eventID string, actor Actor, before func(last bool) error) (Investigation, error) {
	return s.attach(id, eventID, false, actor, before)
}

func (s *Store) attach(id, eventID string, attach bool, actor Actor, before func(last bool) error) (Investigation, error) {
	if !evidenceindex.ValidID(eventID) {
		return Investigation{}, ErrInvalid
	}
	return s.change(id, func(next *edit) error {
		position := -1
		for i, attachedID := range next.EventIDs {
			if attachedID == eventID {
				position = i
			}
		}
		if !attach {
			drops, last, err := s.dropping(next.ID, next.refOf(eventID))
			if err != nil {
				return err
			}
			if drops {
				if err := before(last); err != nil {
					return err
				}
				next.drop = eventID
			}
		}
		switch {
		case !attach && position < 0:
			// Repeating a detach retries a copy that could not be removed.
			if next.drop == "" && !s.hasEvent(eventID) {
				return ErrNotFound
			}
			return nil
		case !attach:
			next.EventIDs = append(next.EventIDs[:position], next.EventIDs[position+1:]...)
			for i, ref := range next.refs {
				if ref.EventID == eventID {
					next.refs = append(next.refs[:i], next.refs[i+1:]...)
					break
				}
			}
			logChange(&next.Investigation, actor, ActivityDetach, "detached event "+eventID)
			return nil
		case position < 0 && !s.hasEvent(eventID):
			return ErrNotFound
		case position < 0 && len(next.EventIDs) >= MaxEvents:
			return ErrLimit
		}
		if position >= 0 && next.refOf(eventID).kept() {
			return nil
		}
		refs, lines, err := s.copyEvents(next.refs, []string{eventID}, s.lookup([]string{eventID}))
		if err != nil {
			return err
		}
		next.refs, next.lines = refs, lines
		after := next.refOf(eventID)
		switch {
		case position < 0:
			next.EventIDs = append(next.EventIDs, eventID)
			logChange(&next.Investigation, actor, ActivityAttach, "attached event "+eventID+withoutCopy([]Ref{after}))
		case after.kept():
			logChange(&next.Investigation, actor, ActivityAttach, "stored a copy of event "+eventID)
		}
		return nil
	})
}

func (e edit) refOf(eventID string) Ref {
	for _, ref := range e.refs {
		if ref.EventID == eventID {
			return ref
		}
	}
	return Ref{EventID: eventID}
}

// Archive makes an investigation read-only and removes it from default lists.
// Its notes and kept evidence stay. Archiving twice changes nothing.
func (s *Store) Archive(id string, actor Actor) (Investigation, error) {
	return s.setArchived(id, true, actor)
}

// Restore makes an archived investigation active again.
func (s *Store) Restore(id string, actor Actor) (Investigation, error) {
	return s.setArchived(id, false, actor)
}

func (s *Store) setArchived(id string, archive bool, actor Actor) (Investigation, error) {
	if current, ok := s.get(id); ok && current.item.Archived() == archive {
		return copyItem(current.item), nil
	}
	return s.changeAny(id, func(next *edit) error {
		if next.Archived() == archive {
			return nil
		}
		active, archived := s.counts()
		if !archive {
			if active >= MaxInvestigations {
				return ErrActiveLimit
			}
			next.ArchivedAt, next.ArchivedBy = nil, nil
			logChange(&next.Investigation, actor, ActivityRestore, "restored")
			return nil
		}
		if archived >= MaxArchived {
			return ErrArchivedLimit
		}
		at, by := time.Now().UTC().Format(time.RFC3339Nano), truncateRunes(actor.Name, 80)
		next.ArchivedAt, next.ArchivedBy = &at, &by
		logChange(&next.Investigation, actor, ActivityArchive, "archived")
		return nil
	})
}

// Released counts what deleting an investigation removes.
type Released struct {
	Events     int   `json:"events"`
	KeptEvents int   `json:"kept_events"`
	KeptBytes  int64 `json:"kept_bytes"`
	Notes      int   `json:"notes"`
}

// Delete permanently removes an archived investigation and its evidence copies.
// before runs once everything is checked and before anything is removed; an
// error from it (an audit record that could not be written) cancels the
// deletion. Files are unlinked, not overwritten.
func (s *Store) Delete(id string, before func(Released) error) (Released, error) {
	s.write.Lock()
	defer s.write.Unlock()
	current, ok := s.get(id)
	if !ok {
		return Released{}, ErrNotFound
	}
	if !current.item.Archived() {
		return Released{}, ErrNotArchived
	}
	released := Released{Events: len(current.item.EventIDs), Notes: len(current.item.Notes)}
	for _, ref := range current.refs {
		if ref.kept() {
			released.KeptEvents++
			released.KeptBytes += int64(ref.Bytes)
		}
	}
	if before != nil {
		if err := before(released); err != nil {
			return Released{}, err
		}
	}
	return released, s.remove(current)
}

// Close releases the investigation state directory handles.
func (s *Store) Close() error {
	return errors.Join(s.dir.Close(), s.root.Close())
}

// hasEvent reports whether an event may be attached. A store scoped to one of
// several tenants accepts only events its own index or its own cases hold.
func (s *Store) hasEvent(id string) bool {
	if !s.requireIndexed {
		return true
	}
	if _, _, _, _, ok := s.index.GetNode(id, "local"); ok {
		return true
	}
	return s.keptBy(id) != nil
}
