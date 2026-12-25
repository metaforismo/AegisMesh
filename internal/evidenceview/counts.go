package evidenceview

import (
	"fmt"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// Signals counts the correlation signals among events: conclusions AegisMesh
// stored itself, which are not something a visitor did.
func Signals(events []evidenceindex.Summary) int {
	n := 0
	for i := range events {
		if events[i].Classification == event.ClassificationCorrelationSignal {
			n++
		}
	}
	return n
}

// CountText says how many events there are, naming the signals apart: "40
// events and 5 signals of AegisMesh". total includes the signals.
func CountText(total, signals int) string {
	some := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %ss", n, one)
	}
	if signals == 0 {
		return some(total, "event")
	}
	return some(total-signals, "event") + " and " + some(signals, "signal") + " of AegisMesh"
}
