package investigations

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/metaforismo/aegismesh/internal/console/stateio"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// On disk (ADR-0029), inside the tenant's private state directory:
//
//	investigations.json         {"schema":"aegismesh.investigations/v3"}
//	investigations/<name>.json  one case: annotations and per-event records
//	investigations/<name>.jsonl the case's evidence copies, one envelope a line
//	investigations/<name>.gone  copies of a case whose deletion is in progress
//
// <name> is a digest of the server-generated case id, so no request value ever
// reaches a path. investigations.json stays as the version marker: earlier
// binaries refuse it instead of starting with an empty list.
const (
	// Schema versions the store layout.
	Schema = "aegismesh.investigations/v3"
	// CaseSchema versions one case file.
	CaseSchema = "aegismesh.investigation/v3"

	schemaV2     = "aegismesh.investigations/v2"
	markerFile   = "investigations.json"
	casesDir     = "investigations"
	migrationDir = "investigations.migrating"
)

// ErrNewer refuses state written by a later version.
var ErrNewer = errors.New("investigations were written by a newer AegisMesh version")

// ErrCopyLeft means the change took effect but a stored copy is still on disk.
var ErrCopyLeft = errors.New("evidence copy could not be removed from disk")

var caseFilePattern = regexp.MustCompile(`^[0-9a-f]{40}\.(json|jsonl|gone)$`)

func fileName(id string) string {
	digest := sha256.Sum256([]byte("aegismesh.case\x00" + id))
	return hex.EncodeToString(digest[:20])
}

func recordFile(id string) string   { return fileName(id) + ".json" }
func evidenceFile(id string) string { return fileName(id) + ".jsonl" }
func deletedFile(id string) string  { return fileName(id) + ".gone" }

type marker struct {
	Schema string `json:"schema"`
}

type caseFile struct {
	Schema   string        `json:"schema"`
	Case     Investigation `json:"case"`
	Evidence []Ref         `json:"evidence"`
}

// snapshotV2 is the previous single-file layout.
type snapshotV2 struct {
	Schema string                   `json:"schema"`
	Items  map[string]Investigation `json:"items"`
}

func strictDecode(body []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil || decoder.More() {
		return ErrInvalid
	}
	return nil
}

// newerSchema reports whether body declares a later version of prefix than known.
func newerSchema(body []byte, prefix string, known int) bool {
	var probe marker
	if json.Unmarshal(body, &probe) != nil || !strings.HasPrefix(probe.Schema, prefix) {
		return false
	}
	version, err := strconv.Atoi(strings.TrimPrefix(probe.Schema, prefix))
	return err == nil && version > known
}

// decodeMarker classifies investigations.json: current is true for this
// version's layout; otherwise items holds the migrated contents of a v2
// snapshot or of the unversioned map that preceded it.
func decodeMarker(body []byte) (items map[string]Investigation, current bool, err error) {
	if newerSchema(body, "aegismesh.investigations/v", 3) {
		return nil, false, ErrNewer
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(body, &probe); err != nil || probe == nil {
		return nil, false, ErrInvalid
	}
	if string(probe["schema"]) == strconv.Quote(Schema) {
		var data marker
		return nil, true, strictDecode(body, &data)
	}
	if _, versioned := probe["schema"]; versioned {
		var data snapshotV2
		if err := strictDecode(body, &data); err != nil || data.Schema != schemaV2 || data.Items == nil {
			return nil, false, ErrInvalid
		}
		items = data.Items
	} else {
		if err := json.Unmarshal(body, &items); err != nil || items == nil {
			return nil, false, ErrInvalid
		}
		for id, item := range items {
			item.Activity, item.ActivityTruncated = []Activity{}, false
			item.Origin, item.Assignee, item.AssigneeName = nil, nil, nil
			items[id] = item
		}
	}
	if len(items) > MaxInvestigations {
		return nil, false, ErrInvalid
	}
	for id, item := range items {
		item = normalized(item)
		item.ArchivedAt, item.ArchivedBy = nil, nil
		items[id] = item
		if id != item.ID || validate(item) != nil {
			return nil, false, ErrInvalid
		}
	}
	return items, false, nil
}

func normalized(item Investigation) Investigation {
	if item.Activity == nil {
		item.Activity = []Activity{}
	}
	if item.Notes == nil {
		item.Notes = []Note{}
	}
	if item.EventIDs == nil {
		item.EventIDs = []string{}
	}
	item.Events = nil
	return item
}

func encodeCase(item Investigation, refs []Ref) ([]byte, error) {
	if refs == nil {
		refs = []Ref{}
	}
	item = normalized(item)
	if err := validate(item); err != nil {
		return nil, err
	}
	if !validRefs(refs, item.EventIDs) {
		return nil, ErrInvalid
	}
	body, err := json.Marshal(caseFile{Schema: CaseSchema, Case: item, Evidence: refs})
	if err != nil {
		return nil, err
	}
	if len(body) > MaxRecordBytes {
		return nil, ErrLimit
	}
	return body, nil
}

func decodeCase(body []byte) (*record, error) {
	if newerSchema(body, "aegismesh.investigation/v", 3) {
		return nil, ErrNewer
	}
	var data caseFile
	if err := strictDecode(body, &data); err != nil || data.Schema != CaseSchema || data.Evidence == nil {
		return nil, ErrInvalid
	}
	data.Case = normalized(data.Case)
	if validate(data.Case) != nil || !validRefs(data.Evidence, data.Case.EventIDs) {
		return nil, ErrInvalid
	}
	return &record{item: data.Case, refs: data.Evidence, size: int64(len(body))}, nil
}

// Options configures a store. The zero value keeps no evidence copies.
type Options struct {
	// Index supplies local events to attach; nil accepts any well-formed id.
	Index *evidenceindex.Index
	// RequireIndexed refuses events that neither the index nor a case of this
	// store holds; consoles with several tenants set it.
	RequireIndexed bool
	Keep           KeepPolicy
	// Stored confirms that an event is still in the stored segments. Set it only
	// for the tenant that owns them; nil means never confirmed.
	Stored Stored
	// Find is the same for many events, and says whether the search was complete.
	Find Find
}

// New opens a store that keeps annotations only.
func New(dir string) (*Store, error) { return Open(dir, Options{}) }

// Open loads private state, migrating earlier layouts, and fails closed on
// corrupt files, newer schemas and interrupted writes.
func Open(dir string, options Options) (*Store, error) {
	if options.RequireIndexed && options.Index == nil {
		return nil, errors.New("console investigations: scoped store needs an index")
	}
	root, err := stateio.Open(dir)
	if err != nil {
		return nil, err
	}
	store := &Store{index: options.Index, requireIndexed: options.RequireIndexed, keep: options.Keep,
		stored: options.Stored, find: options.Find, root: root}
	if err := store.open(); err != nil {
		if store.dir != nil {
			store.dir.Close()
		}
		root.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) open() error {
	if _, err := s.root.Lstat(markerFile + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		return errors.New("console investigations: inspect stale temporary state (investigations.json.tmp) before startup")
	}
	body, err := stateio.Read(s.root, markerFile, stateio.MaxStateBytes)
	fresh := errors.Is(err, os.ErrNotExist)
	if err != nil && !fresh {
		return fmt.Errorf("inspect investigations.json before restart: %w", err)
	}
	if fresh {
		if err := s.initialise(); err != nil {
			return err
		}
	} else {
		items, current, err := decodeMarker(body)
		if errors.Is(err, ErrNewer) {
			return fmt.Errorf("%w; run that version, or restore a backup taken before the upgrade", err)
		}
		if err != nil {
			return fmt.Errorf(
				"%w: investigations.json corrupt, invalid or over quota; inspect state and restore a verified backup", ErrInvalid)
		}
		if !current {
			if err := s.migrate(items); err != nil {
				return fmt.Errorf("migrate investigations.json: %w", err)
			}
		}
	}
	if s.dir, err = s.root.OpenRoot(casesDir); err != nil {
		return fmt.Errorf("open investigations directory; restore it from a verified backup: %w", err)
	}
	items, err := loadCases(s.dir)
	if err != nil {
		return err
	}
	s.items = items
	for _, current := range items {
		s.recordBytes += current.size
		s.keptBytes += keptSize(current.refs)
	}
	return s.clean()
}

func (s *Store) writeMarker() error {
	body, err := json.Marshal(marker{Schema: Schema})
	if err != nil {
		return err
	}
	return stateio.Atomic(s.root, markerFile, body)
}

func (s *Store) initialise() error {
	err := s.root.Mkdir(casesDir, 0700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	dir, err := s.root.OpenRoot(casesDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := caseNames(dir)
	if err != nil {
		return err
	}
	if len(names) > 0 {
		return errors.New("console investigations: investigations.json is missing but investigations/ holds cases; " +
			"restore the file from a backup, or move the directory aside to start empty")
	}
	return s.writeMarker()
}

// migrate writes every case to its own file in a staging directory, reads the
// result back, renames it into place and only then replaces investigations.json.
// A crash at any point leaves either the old file authoritative or the new
// layout complete.
func (s *Store) migrate(items map[string]Investigation) error {
	want := make(map[string]*record, len(items))
	for id, item := range items {
		refs := make([]Ref, 0, len(item.EventIDs))
		for _, eventID := range item.EventIDs {
			refs = append(refs, Ref{EventID: eventID, Reason: ReasonBefore})
		}
		body, err := encodeCase(item, refs)
		if err != nil {
			return err
		}
		if want[id], err = decodeCase(body); err != nil {
			return err
		}
	}
	switch done, err := s.migrated(want); {
	case err != nil:
		return err
	case done:
		return s.writeMarker()
	}
	// The staging directory only ever holds an unfinished migration.
	if err := s.root.RemoveAll(migrationDir); err != nil {
		return err
	}
	if err := s.root.Mkdir(migrationDir, 0700); err != nil {
		return err
	}
	if err := s.stage(want); err != nil {
		return err
	}
	if err := s.root.Rename(migrationDir, casesDir); err != nil {
		return err
	}
	if err := syncDir(s.root); err != nil {
		return err
	}
	return s.writeMarker()
}

// migrated reports whether investigations/ already holds exactly these cases:
// the marker was not replaced before a crash. An empty directory is removed,
// so a backup can be restored into a new installation; different cases mean an
// old investigations.json was put back beside newer ones, which is refused.
func (s *Store) migrated(want map[string]*record) (bool, error) {
	dir, err := s.root.OpenRoot(casesDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer dir.Close()
	names, err := caseNames(dir)
	if err != nil {
		return false, err
	}
	if len(names) == 0 && len(want) > 0 {
		return false, s.root.Remove(casesDir)
	}
	have, err := loadCases(dir)
	if err != nil {
		return false, err
	}
	if !sameRecords(have, want) {
		return false, errors.New("investigations.json uses the earlier format, but investigations/ already holds different cases; " +
			"keep the one you need and move the other aside")
	}
	return true, nil
}

func (s *Store) stage(want map[string]*record) error {
	dir, err := s.root.OpenRoot(migrationDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	// One sync per file is slow on some disks; a few at a time keeps a full
	// store to seconds.
	var workers sync.WaitGroup
	queue := make(chan *record)
	failures := make(chan error, len(want))
	for range 8 {
		workers.Go(func() {
			for item := range queue {
				if err := stageCase(dir, item); err != nil {
					failures <- err
				}
			}
		})
	}
	for _, item := range want {
		queue <- item
	}
	close(queue)
	workers.Wait()
	close(failures)
	if err := <-failures; err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	have, err := loadCases(dir)
	if err != nil {
		return err
	}
	if !sameRecords(have, want) {
		return errors.New("migrated cases do not read back identically")
	}
	return nil
}

func stageCase(dir *os.Root, item *record) error {
	body, err := encodeCase(item.item, item.refs)
	if err != nil {
		return err
	}
	file, err := stateio.File(dir, recordFile(item.item.ID), os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func sameRecords(a, b map[string]*record) bool {
	if len(a) != len(b) {
		return false
	}
	for id, item := range a {
		if other := b[id]; other == nil || !reflect.DeepEqual(item, other) {
			return false
		}
	}
	return true
}

func syncDir(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// caseNames lists this package's files, refusing interrupted writes. Other
// names (a file manager's metadata, say) are ignored.
func caseNames(dir *os.Root) ([]string, error) {
	const most = 2*(MaxInvestigations+MaxArchived) + 64
	directory, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	entries, err := directory.ReadDir(most + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > most {
		return nil, fmt.Errorf("%w: investigations/ holds more than %d files", ErrInvalid, most)
	}
	names := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if base, stale := strings.CutSuffix(name, ".tmp"); stale && caseFilePattern.MatchString(base) {
			return nil, fmt.Errorf("console investigations: inspect stale temporary state (investigations/%s) before startup; "+
				"the file it was replacing is intact", name)
		}
		if caseFilePattern.MatchString(name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func loadCases(dir *os.Root) (map[string]*record, error) {
	names, err := caseNames(dir)
	if err != nil {
		return nil, err
	}
	items := map[string]*record{}
	active, archived, total := 0, 0, int64(0)
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		body, err := stateio.Read(dir, name, MaxRecordBytes)
		if err != nil {
			return nil, fmt.Errorf("inspect investigations/%s before restart: %w", name, err)
		}
		current, err := decodeCase(body)
		if errors.Is(err, ErrNewer) {
			return nil, fmt.Errorf("%w (investigations/%s); run that version, or restore a backup taken before the upgrade", err, name)
		}
		if err != nil || recordFile(current.item.ID) != name {
			return nil, fmt.Errorf("%w: investigations/%s is corrupt or invalid; inspect state and restore a verified backup",
				ErrInvalid, name)
		}
		items[current.item.ID] = current
		if current.item.Archived() {
			archived++
		} else {
			active++
		}
		total += current.size
	}
	if active > MaxInvestigations || archived > MaxArchived || total > MaxTotalRecordBytes {
		return nil, fmt.Errorf("%w: investigations/ is over quota; inspect state and restore a verified backup", ErrInvalid)
	}
	return items, nil
}

// clean finishes or undoes an interrupted deletion. Copies that no record
// claims are never removed here: a record may have been moved aside for
// inspection, and its evidence must survive that. They are only reported.
func (s *Store) clean() error {
	names, err := caseNames(s.dir)
	if err != nil {
		return err
	}
	owners := map[string]*record{}
	for id, current := range s.items {
		owners[evidenceFile(id)], owners[deletedFile(id)] = current, current
	}
	present := map[string]bool{}
	for _, name := range names {
		present[name] = true
		current := owners[name]
		switch {
		case strings.HasSuffix(name, ".gone") && current == nil:
			if err := s.unlink(name); err != nil {
				return fmt.Errorf("finish deleting investigations/%s: %w", name, err)
			}
		case strings.HasSuffix(name, ".gone"):
			if err := s.dir.Rename(name, evidenceFile(current.item.ID)); err != nil {
				return fmt.Errorf("undo an interrupted deletion (investigations/%s): %w", name, err)
			}
		case strings.HasSuffix(name, ".jsonl") && current == nil:
			s.notices = append(s.notices, "investigations/"+name+" holds evidence copies but its case record is missing; "+
				"restore the record or remove the file")
		case strings.HasSuffix(name, ".jsonl"):
			if info, err := s.dir.Lstat(name); err == nil && info.Size() != keptSize(current.refs) {
				s.notices = append(s.notices, "investigations/"+name+" does not have the size its case record expects; "+
					"open investigation "+current.item.ID+" to see which copies are affected")
			}
		}
	}
	for id, current := range s.items {
		if name := evidenceFile(id); keptSize(current.refs) > 0 && !present[name] && !present[deletedFile(id)] {
			s.notices = append(s.notices, "investigations/"+name+" is missing; investigation "+id+" lost its evidence copies")
		}
	}
	return nil
}

// Notices lists problems found at start-up that need an operator's attention
// but do not prevent the store from working.
func (s *Store) Notices() []string { return append([]string{}, s.notices...) }

// dropCopy removes the stored copy of a detached event.
func (s *Store) dropCopy(id, eventID string) error {
	body, err := stateio.Read(s.dir, evidenceFile(id), stateio.MaxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	kept := make([]byte, 0, len(body))
	for line := range bytes.SplitAfterSeq(body, []byte{'\n'}) {
		if copyID(line) != eventID {
			kept = append(kept, line...)
		}
	}
	switch len(kept) {
	case len(body):
		return nil
	case 0:
		return s.unlink(evidenceFile(id))
	}
	return stateio.Atomic(s.dir, evidenceFile(id), kept)
}

func (s *Store) unlink(name string) error {
	if err := s.dir.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(s.dir)
}

// commit persists a changed case and publishes it. Copies are written before
// the record that claims them, and dropped after the record that stops claiming
// them, so an interruption never loses a claimed copy. Callers hold write.
func (s *Store) commit(previous *record, item Investigation, refs []Ref, lines []byte, drop string) error {
	body, err := encodeCase(item, refs)
	if err != nil {
		return err
	}
	next, err := decodeCase(body)
	if err != nil {
		return err
	}
	var before record
	if previous != nil {
		before = *previous
	}
	s.mu.RLock()
	over := s.recordBytes-before.size+next.size > MaxTotalRecordBytes
	s.mu.RUnlock()
	if over {
		return ErrLimit
	}
	name := evidenceFile(item.ID)
	var stored []byte
	if len(lines) > 0 {
		stored, err = stateio.Read(s.dir, name, stateio.MaxStateBytes)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read evidence copies: %w", err)
		}
		// Existing bytes are carried over unchanged, altered lines included.
		if err := stateio.Atomic(s.dir, name, append(stored[:len(stored):len(stored)], lines...)); err != nil {
			return fmt.Errorf("write evidence copies: %w", err)
		}
	}
	if err := stateio.Atomic(s.dir, recordFile(item.ID), body); err != nil {
		// The write can fail after the record was replaced (a directory sync);
		// the copies it then claims must stay.
		current, readErr := stateio.Read(s.dir, recordFile(item.ID), MaxRecordBytes)
		replaced := bytes.Equal(current, body) || readErr != nil && !errors.Is(readErr, os.ErrNotExist)
		if len(lines) > 0 && !replaced {
			if len(stored) == 0 {
				_ = s.unlink(name)
			} else {
				_ = stateio.Atomic(s.dir, name, stored)
			}
		}
		return err
	}
	s.mu.Lock()
	s.items[item.ID] = next
	s.recordBytes += next.size - before.size
	s.keptBytes += keptSize(next.refs) - keptSize(before.refs)
	s.mu.Unlock()
	if drop != "" {
		if err := s.dropCopy(item.ID, drop); err != nil {
			return fmt.Errorf("%w: %w", ErrCopyLeft, err)
		}
	}
	return nil
}

// remove deletes a case. Its copies are first renamed, which marks the
// deletion as decided; after an interruption the next start undoes the rename
// while the record exists, and removes the copies once it does not.
func (s *Store) remove(current *record) error {
	id := current.item.ID
	err := s.dir.Rename(evidenceFile(id), deletedFile(id))
	renamed := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if renamed {
		if err := syncDir(s.dir); err != nil {
			return errors.Join(err, s.dir.Rename(deletedFile(id), evidenceFile(id)))
		}
	}
	if err := s.dir.Remove(recordFile(id)); err != nil {
		if renamed {
			err = errors.Join(err, s.dir.Rename(deletedFile(id), evidenceFile(id)))
		}
		return err
	}
	s.mu.Lock()
	delete(s.items, id)
	s.recordBytes -= current.size
	s.keptBytes -= keptSize(current.refs)
	s.mu.Unlock()
	err = syncDir(s.dir)
	if renamed && err == nil {
		err = s.unlink(deletedFile(id))
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCopyLeft, err)
	}
	return nil
}
