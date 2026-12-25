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
)

// Copies says what deleting a case would do to the evidence kept with it. Every
// event with a copy in the case is in exactly one of the three groups.
type Copies struct {
	// Kept counts the events the case has a copy of.
	Kept int
	// Elsewhere counts those whose identical copy was just read back from the
	// stored evidence or from another case.
	Elsewhere int
	// OnlyHere lists those that were looked for and not found anywhere else.
	OnlyHere []string
	// Unconfirmed lists those nobody can vouch for: the copy here is damaged, the
	// stored evidence cannot be searched, or time ran out. They have to be
	// treated like OnlyHere.
	Unconfirmed []string
}

// Copies looks for the events of a case everywhere else, under the same rule as
// a detach (see elsewhere), until ctx ends. It takes no lock, so its answer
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
		event := copyID(line)
		if event == "" {
			continue
		}
		if losing[event] == nil {
			losing[event] = map[string]time.Time{}
		}
		envelope, ok := decodeCopy(line)
		if !ok {
			damaged[event] = true
			continue
		}
		digest := sha256.Sum256(line)
		losing[event][hex.EncodeToString(digest[:])] = envelope.Time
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
	// In the order of the case, then lines its record does not claim.
	events := make([]string, 0, len(losing))
	for _, event := range current.item.EventIDs {
		if losing[event] != nil {
			events = append(events, event)
		}
	}
	for _, event := range slices.Sorted(maps.Keys(losing)) {
		if _, attached := current.ref(event); !attached {
			events = append(events, event)
		}
	}
	for _, event := range events {
		out.Kept++
		missing, unsure := false, damaged[event]
		for hash, at := range losing[event] {
			switch {
			case safe[hash]:
			case s.stored == nil || at.IsZero() || ctx.Err() != nil:
				unsure = true
			default:
				found, ok := s.stored(event, at)
				missing = missing || !ok || !sameRecord(found, hash)
			}
		}
		switch {
		case unsure:
			out.Unconfirmed = append(out.Unconfirmed, event)
		case missing:
			out.OnlyHere = append(out.OnlyHere, event)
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
