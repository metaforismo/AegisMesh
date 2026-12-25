package evidenceindex

import (
	"container/list"
	"slices"
	"sort"
)

const (
	// markEvery is the distance between marks, and so roughly the longest walk
	// a late insert makes.
	markEvery = 256
	// nearWalk covers ordinary reordering between sensors without a search.
	nearWalk = 32
)

// timeline is a list of entries ordered by envelope time, then append ordinal.
// Events mostly arrive in order; a late one would have to walk back from the
// newest entry. Marks are references to elements about markEvery apart, in list
// order, so its place is found by a binary search and a short walk. Lists
// shorter than markEvery have none.
type timeline struct {
	list.List
	marks []*list.Element
	// unmarked counts appends since the last mark.
	unmarked int
}

func entryOf(element *list.Element) *entry { return element.Value.(*entry) }

// insert places item after every entry that is not newer. Callers hold the
// index lock; item has the highest ordinal so far.
func (t *timeline) insert(item *entry) *list.Element {
	previous := t.Back()
	for range nearWalk {
		if previous == nil || !newer(entryOf(previous), item) {
			break
		}
		previous = previous.Prev()
	}
	switch {
	case previous == nil:
		return t.PushFront(item)
	case previous == t.Back() && !newer(entryOf(previous), item):
		element := t.PushBack(item)
		if t.unmarked++; t.unmarked >= markEvery {
			t.marks, t.unmarked = append(t.marks, element), 0
		}
		return element
	case !newer(entryOf(previous), item):
		return t.InsertAfter(item, previous)
	}
	next := sort.Search(len(t.marks), func(i int) bool { return newer(entryOf(t.marks[i]), item) })
	current := t.Front()
	if next > 0 {
		current = t.marks[next-1]
	} else if newer(entryOf(current), item) {
		return t.PushFront(item)
	}
	// The walk ends before marks[next], or before the tail examined above. A
	// stretch that late inserts made long gets marks on the way.
	for steps := 1; ; steps++ {
		following := current.Next()
		if following == nil || newer(entryOf(following), item) {
			return t.InsertAfter(item, current)
		}
		current = following
		if steps%markEvery == 0 {
			t.marks = slices.Insert(t.marks, next, current)
			next++
		}
	}
}

// removeOldest drops the front element, which is the only one eviction removes.
func (t *timeline) removeOldest() {
	front := t.Front()
	if front == nil {
		return
	}
	if len(t.marks) > 0 && t.marks[0] == front {
		t.marks[0] = nil
		t.marks = t.marks[1:]
	}
	t.Remove(front)
}
