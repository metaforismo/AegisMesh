package investigations

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/stateio"
	"github.com/metaforismo/aegismesh/internal/event"
)

// Copies says what deleting a case would do to the evidence kept with it. Every
// event with a copy in the case is in exactly one of the three groups.
type Copies struct {
	// Kept counts the events the case has a copy of.
	Kept int
	// Elsewhere counts those whose identical copy was just read back from the
	// stored evidence or from another case.
	Elsewhere int
	// OnlyHere lists those that a complete search found nowhere else.
	OnlyHere []string
	// Unconfirmed lists those nobody can vouch for: the copy here is damaged, the
	// stored evidence could not be searched to the end (encrypted, unreadable or
	// out of time). They have to be treated like OnlyHere.
	Unconfirmed []string
}

// Copies looks for the events of a case everywhere else, until ctx ends. Only
// an identical copy counts, as for a detach (see elsewhere). It takes no lock, so its answer
// holds for the moment it was given.
func (s *Store) Copies(ctx context.Context, id string) (Copies, error) {
	out := Copies{OnlyHere: []string{}, Unconfirmed: []string{}}
	current, ok := s.get(id)
	if !ok {
		return out, ErrNotFound
	}
	body, err := stateio.Read(s.dir, evidenceFile(id), stateio.MaxStateBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return out, fmt.Errorf("read evidence copies: %w", err)
	}
	// What each event would lose, by record hash, and when it happened.
	losing, damaged := map[string]map[string]time.Time{}, map[string]bool{}
	for line := range bytes.SplitSeq(body, []byte{'\n'}) {
		eventID := copyID(line)
		if eventID == "" {
			continue
		}
		if losing[eventID] == nil {
			losing[eventID] = map[string]time.Time{}
		}
		envelope, ok := decodeCopy(line)
		if !ok {
			damaged[eventID] = true
			continue
		}
		digest := sha256.Sum256(line)
		losing[eventID][hex.EncodeToString(digest[:])] = envelope.Time
	}
	for _, ref := range current.refs {
		if !ref.kept() {
			continue
		}
		if losing[ref.EventID] == nil {
			losing[ref.EventID] = map[string]time.Time{}
		}
		if _, ok := losing[ref.EventID][ref.RecordSHA256]; !ok {
			damaged[ref.EventID] = true
		}
	}
	safe := s.inOtherCases(ctx, id, losing)
	wanted := map[string]time.Time{}
	for eventID, copies := range losing {
		for hash, at := range copies {
			if !safe[hash] {
				wanted[eventID] = at
			}
		}
	}
	found, complete := map[string]event.Envelope{}, false
	if s.find != nil {
		found, complete = s.find(ctx, wanted)
	}
	// In the order of the case, then lines its record does not claim.
	events := make([]string, 0, len(losing))
	for _, eventID := range current.item.EventIDs {
		if losing[eventID] != nil {
			events = append(events, eventID)
		}
	}
	for _, eventID := range slices.Sorted(maps.Keys(losing)) {
		if _, attached := current.ref(eventID); !attached {
			events = append(events, eventID)
		}
	}
	for _, eventID := range events {
		out.Kept++
		missing, unsure := false, damaged[eventID]
		for hash := range losing[eventID] {
			stored, ok := found[eventID]
			switch {
			case safe[hash] || ok && sameRecord(stored, hash):
			case ok || complete:
				missing = true // nothing there, or something else under this id
			default:
				unsure = true
			}
		}
		switch {
		case unsure:
			out.Unconfirmed = append(out.Unconfirmed, eventID)
		case missing:
			out.OnlyHere = append(out.OnlyHere, eventID)
		default:
			out.Elsewhere++
		}
	}
	return out, nil
}

// inOtherCases returns the record hashes of losing that other cases hold a
// verified copy of. It reads the evidence of each case at most once.
func (s *Store) inOtherCases(ctx context.Context, id string, losing map[string]map[string]time.Time) map[string]bool {
	safe := map[string]bool{}
	for _, other := range s.snapshot() {
		if other.item.ID == id || ctx.Err() != nil {
			continue
		}
		wanted := []Ref{}
		for _, ref := range other.refs {
			if _, ok := losing[ref.EventID][ref.RecordSHA256]; ok && !safe[ref.RecordSHA256] {
				wanted = append(wanted, ref)
			}
		}
		if len(wanted) == 0 {
			continue
		}
		lines, err := s.readLines(other.item.ID)
		if err != nil {
			continue
		}
		for _, ref := range wanted {
			if _, ok := verifiedCopy(lines, ref); ok {
				safe[ref.RecordSHA256] = true
			}
		}
	}
	return safe
}
