package storage

import (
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
