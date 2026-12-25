package evidenceindex

import (
	"container/list"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/observe"
)

// linearInsert is the insertion the timeline replaced: walk back from the
// newest entry. It defines the order the timeline must reproduce.
func linearInsert(items *list.List, item *entry) {
	previous := items.Back()
	for previous != nil && newer(previous.Value.(*entry), item) {
		previous = previous.Prev()
	}
	if previous == nil {
		items.PushFront(item)
	} else {
		items.InsertAfter(item, previous)
	}
}

func checkTimeline(t *testing.T, got *timeline, want *list.List) {
	t.Helper()
	if got.Len() != want.Len() {
		t.Fatalf("length %d; want %d", got.Len(), want.Len())
	}
	mark := 0
	a, b := got.Front(), want.Front()
	for ; a != nil; a, b = a.Next(), b.Next() {
		if entryOf(a) != b.Value.(*entry) {
			t.Fatal("order differs from the linear insertion")
		}
		if mark < len(got.marks) && got.marks[mark] == a {
			mark++
		}
	}
	if mark != len(got.marks) {
		t.Fatalf("%d of %d marks are in list order", mark, len(got.marks))
	}
	for a, b = got.Back(), want.Back(); a != nil; a, b = a.Prev(), b.Prev() {
		if entryOf(a) != b.Value.(*entry) {
			t.Fatal("reverse order differs from the linear insertion")
		}
	}
}

func TestTimelineMatchesLinearInsertion(t *testing.T) {
	base := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	// Each pattern returns the offset of the i-th append.
	patterns := map[string]func(*rand.Rand, int) int{
		"in order":      func(_ *rand.Rand, i int) int { return i },
		"ties":          func(r *rand.Rand, i int) int { return i / 50 * 50 },
		"slightly late": func(r *rand.Rand, i int) int { return i - r.IntN(40) },
		"tenth late":    func(r *rand.Rand, i int) int { return []int{i, r.IntN(i + 1)}[btoi(i%10 == 9)] },
		"random":        func(r *rand.Rand, i int) int { return r.IntN(3000) },
		"reversed":      func(_ *rand.Rand, i int) int { return -i },
		"one instant":   func(r *rand.Rand, i int) int { return []int{i, 700}[btoi(i > 1500)] },
		"same gap":      func(_ *rand.Rand, i int) int { return []int{i * 1000, 700500 - i}[btoi(i > 1500)] },
	}
	for name, offset := range patterns {
		for _, capacity := range []int{1, 300, 2000, 1 << 20} {
			t.Run(fmt.Sprintf("%s/capacity=%d", name, capacity), func(t *testing.T) {
				random := rand.New(rand.NewPCG(1, uint64(capacity)))
				got, want := &timeline{}, list.New()
				for i := range 5000 {
					item := &entry{ordinal: uint64(i + 1)}
					item.envelope.Time = base.Add(time.Duration(offset(random, i)) * time.Millisecond)
					if inserted := got.insert(item); entryOf(inserted) != item {
						t.Fatal("insert returned another element")
					}
					linearInsert(want, item)
					for want.Len() > capacity {
						want.Remove(want.Front())
						got.removeOldest()
					}
					if i%997 == 0 {
						checkTimeline(t, got, want)
					}
				}
				checkTimeline(t, got, want)
			})
		}
	}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// The whole index, with its secondary lists, against a rebuilt linear order.
func TestIndexOrderMatchesLinearInsertionWithEviction(t *testing.T) {
	index, err := New(1500, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	random := rand.New(rand.NewPCG(7, 7))
	base := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	reference := list.New()
	for i := range 6000 {
		at := i
		if i%4 == 3 {
			at = max(0, i-random.IntN(1400))
		}
		envelope := event.Envelope{ID: fmt.Sprintf("%032x", i), Time: base.Add(time.Duration(at/3) * time.Second),
			Sensor: event.SensorRef{ID: fmt.Sprintf("sensor-%d", i%3), Kind: "http"}, Classification: "interaction",
			Observation: json.RawMessage(fmt.Sprintf(`{"remote_host":"192.0.2.%d","detection":{"findings":[{"rule_id":"PI-001"}]}}`, i%5))}
		index.Add(envelope)
		shadow := &entry{envelope: envelope, ordinal: uint64(i + 1)}
		linearInsert(reference, shadow)
		for reference.Len() > 1500 {
			reference.Remove(reference.Front())
		}
	}
	order := []uint64{}
	for element := reference.Front(); element != nil; element = element.Next() {
		order = append(order, element.Value.(*entry).ordinal)
	}
	position := 0
	for element := index.items.Front(); element != nil; element = element.Next() {
		if entryOf(element).ordinal != order[position] {
			t.Fatalf("position %d holds ordinal %d; want %d", position, entryOf(element).ordinal, order[position])
		}
		position++
	}
	if position != len(order) || len(index.ids) != position || len(index.ordinals) != position {
		t.Fatalf("retained %d; want %d", position, len(order))
	}
	for field, lists := range index.selectors {
		total := 0
		for key, items := range lists {
			var previous *entry
			for element := items.Front(); element != nil; element = element.Next() {
				item := entryOf(element)
				if previous != nil && !newer(item, previous) || index.ordinals[item.ordinal] == nil {
					t.Fatalf("selector %d/%s is out of order or stale", field, key)
				}
				previous = item
				total++
			}
		}
		if total != position {
			t.Fatalf("selector %d holds %d entries; want %d", field, total, position)
		}
	}
}

func BenchmarkLateInsert(b *testing.B) {
	base := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for _, retained := range []int{5000, 50000} {
		for name, insert := range map[string]func(*timeline, *entry){
			"linear": func(t *timeline, item *entry) { linearInsert(&t.List, item) },
			"marks":  func(t *timeline, item *entry) { t.insert(item) },
		} {
			b.Run(fmt.Sprintf("retained=%d/%s", retained, name), func(b *testing.B) {
				items := &timeline{}
				for i := range retained {
					item := &entry{ordinal: uint64(i)}
					item.envelope.Time = base.Add(time.Duration(i) * time.Millisecond)
					items.insert(item)
				}
				b.ResetTimer()
				for i := range b.N {
					item := &entry{ordinal: uint64(retained + i)}
					item.envelope.Time = base.Add(time.Duration(i*7919%retained) * time.Millisecond)
					insert(items, item)
				}
			})
		}
	}
}
