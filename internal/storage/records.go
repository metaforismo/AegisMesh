package storage

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/metaforismo/aegismesh/internal/event"
)

// Position names a record of the store: the Record-th (from 1) of a segment.
// Segments only grow and are never reopened for writing, so a position stays
// valid for as long as the segment exists. The zero Position names nothing.
type Position struct {
	Segment string
	Record  uint64
}

// Position returns the newest appended record, or the zero Position when the
// open segment is still empty. It is exact for a caller that serialises its own
// appends.
func (s *Store) Position() Position {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.segmentEvents == 0 {
		return Position{}
	}
	return Position{Segment: s.path, Record: s.segmentEvents}
}

// ForEachPlain visits every record of the plaintext segments in the order of
// ForEach, with its position. ok is false for a record that is not an envelope;
// it still counts as one, as it did when it was written. A segment that cannot
// be read ends the walk with an error.
func (r *Reader) ForEachPlain(visit func(e event.Envelope, at Position, ok bool)) error {
	segments, err := r.segments()
	if err != nil {
		return err
	}
	for _, segment := range segments {
		if segment.Encrypted {
			return fmt.Errorf("%w: segment %s is encrypted", errStore, segment.Name)
		}
		at := Position{Segment: segment.Name}
		if err := forEachLine(segment.Path, func(line string) error {
			if strings.TrimSpace(line) == "" {
				return nil
			}
			at.Record++
			var e event.Envelope
			err := json.Unmarshal([]byte(line), &e)
			visit(e, at, err == nil)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}
