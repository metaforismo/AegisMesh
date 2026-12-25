package correlate

import (
	"testing"
	"time"
)

// Sensors stamp and submit events concurrently, so the contact that came first
// can reach the engine after the replay it explains.
func TestReplayIsFoundInEitherArrivalOrder(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	contact := Event{ID: "contact", Time: base, SourceKey: "192.0.2.1", SensorID: "mcp"}
	replay := Event{ID: "replay", Time: base.Add(time.Second), SourceKey: "192.0.2.1", SensorID: "http", FindingIDs: []string{"HT-001"}}
	sameSensor := contact
	sameSensor.SensorID = replay.SensorID
	afterwards := contact
	afterwards.Time = replay.Time.Add(time.Second)
	tooOld := contact
	tooOld.Time = replay.Time.Add(-24 * time.Hour)
	otherSource := contact
	otherSource.SourceKey = "192.0.2.2"

	for name, tc := range map[string]struct {
		events []Event
		want   int
	}{
		"contact arrives first":          {[]Event{contact, replay}, 1},
		"contact arrives late":           {[]Event{replay, contact}, 1},
		"late contact is reported once":  {[]Event{replay, contact, contact}, 1},
		"late, same sensor":              {[]Event{replay, sameSensor}, 0},
		"contact really came afterwards": {[]Event{replay, afterwards}, 0},
		"late, outside the window":       {[]Event{replay, tooOld}, 0},
		"late, from another source":      {[]Event{replay, otherSource}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := New(Options{})
			var got []Signal
			for _, ev := range tc.events {
				for _, s := range e.Ingest(ev) {
					if s.RuleID == RuleCredentialReplay {
						got = append(got, s)
					}
				}
			}
			if len(got) != tc.want {
				t.Fatalf("got %d replay signals, want %d", len(got), tc.want)
			}
			if tc.want == 0 {
				return
			}
			s := got[0]
			if !s.Time.Equal(replay.Time) {
				t.Errorf("signal time %v, want the time of the replay %v", s.Time, replay.Time)
			}
			if len(s.SourceEventIDs) != 2 || s.SourceEventIDs[0] != "contact" || s.SourceEventIDs[1] != "replay" {
				t.Errorf("source events %v, want contact then replay", s.SourceEventIDs)
			}
		})
	}
}
