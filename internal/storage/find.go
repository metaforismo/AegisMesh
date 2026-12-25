package storage

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
)

const (
	// findSlack is how long after its own time an event may still have been
	// appended (queueing, rotation) for FindPlain to look for it.
	findSlack = 10 * time.Minute
	// findMaxBytes bounds what one lookup reads.
	findMaxBytes = 64 << 20
)

var errFound = errors.New("found")

// FindPlain looks for one plaintext event in the segments that were being
// written around its own time, reading at most 64 MiB. It serves decisions that
// must be conservative: true means the verified event was read from a segment
// that still exists; false means only that this lookup did not confirm it
// (encrypted, unreadable, elsewhere, or outside the bound).
func (r *Reader) FindPlain(id string, at time.Time) (event.Envelope, bool) {
	segments, err := r.segments()
	if err != nil {
		return event.Envelope{}, false
	}
	type started struct {
		Segment
		start time.Time
	}
	candidates := []started{}
	for _, segment := range segments {
		if start, ok := parseSegmentStart(segment.Name); ok && !segment.Encrypted && !start.After(at.Add(findSlack)) {
			candidates = append(candidates, started{segment, start})
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].start.Before(candidates[j].start) })
	// Begin with the last segment opened at or before the event.
	first := sort.Search(len(candidates), func(i int) bool { return candidates[i].start.After(at) })
	budget := int64(findMaxBytes)
	for _, segment := range candidates[max(first-1, 0):] {
		if budget -= segment.SizeBytes; budget < 0 {
			break
		}
		var found event.Envelope
		err := forEachLine(segment.Path, func(line string) error {
			if !strings.Contains(line, id) {
				return nil
			}
			var envelope event.Envelope
			if json.Unmarshal([]byte(line), &envelope) != nil || envelope.ID != id ||
				envelope.Validate() != nil || envelope.VerifyIntegrity() != nil {
				return nil
			}
			found = envelope
			return errFound
		})
		if errors.Is(err, errFound) {
			// Retention may have unlinked the file while it was open here.
			_, statErr := os.Lstat(segment.Path)
			return found, statErr == nil
		}
	}
	return event.Envelope{}, false
}

// FindAllPlain looks for several plaintext events, given with their own times,
// in one pass over the segments. It returns the verified events that are in a
// segment that still exists. complete is true when every segment was read, or
// everything was found: only then does a missing event mean that the store has
// no copy of it. An encrypted or unreadable segment and the end of ctx make the
// search incomplete.
func (r *Reader) FindAllPlain(ctx context.Context, wanted map[string]time.Time) (found map[string]event.Envelope, complete bool) {
	found = map[string]event.Envelope{}
	if len(wanted) == 0 {
		return found, true
	}
	segments, err := r.segments()
	if err != nil {
		return found, false
	}
	oldest := time.Time{}
	for _, at := range wanted {
		if oldest.IsZero() || at.Before(oldest) {
			oldest = at
		}
	}
	// Begin where the oldest event was written, and end with what lies before.
	from := 0
	for i, segment := range segments {
		if start, ok := parseSegmentStart(segment.Name); ok && !start.After(oldest) {
			from = i
		}
	}
	complete = true
	where := map[string]string{}
	for i := range segments {
		segment := segments[(from+i)%len(segments)]
		if len(found) == len(wanted) {
			break
		}
		if ctx.Err() != nil {
			complete = false
			break
		}
		if segment.Encrypted {
			complete = false
			continue
		}
		lines := 0
		err := forEachLine(segment.Path, func(line string) error {
			if lines++; lines%1024 == 0 && ctx.Err() != nil {
				return ctx.Err()
			}
			// A record is written with its own id before anything a visitor sent.
			_, rest, ok := strings.Cut(line, `"id":"`)
			if !ok {
				return nil
			}
			id, _, _ := strings.Cut(rest, `"`)
			if _, ok := wanted[id]; !ok {
				return nil
			}
			var envelope event.Envelope
			if json.Unmarshal([]byte(line), &envelope) == nil && envelope.ID == id && envelope.Validate() == nil && envelope.VerifyIntegrity() == nil {
				found[strings.Clone(id)], where[id] = envelope, segment.Path
			}
			return nil
		})
		// Retention can remove a segment between the listing and here.
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			complete = false
		}
	}
	for id, path := range where {
		if _, err := os.Lstat(path); err != nil {
			delete(found, id)
			complete = complete && errors.Is(err, os.ErrNotExist)
		}
	}
	return found, complete || len(found) == len(wanted)
}
