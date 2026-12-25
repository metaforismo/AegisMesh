package console

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/console/notifications"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
)

// TestSeededDemoProducesRealisticInbox derives the inbox of the seeded small
// demo history: the evidence kinds and campaigns appear, within the bounds.
func TestSeededDemoProducesRealisticInbox(t *testing.T) {
	s, _, _ := seededMemoServer(t)
	view := s.views["local"]
	view.derivePass(true)
	viewer := notifications.Viewer{ID: "cfg:memo", Can: func(string) bool { return true }}
	page := view.inbox.List(viewer, notifications.Filter{Limit: notifications.MaxItems})
	counts := map[string]int{}
	overflow := 0
	for _, item := range page.Items {
		counts[item.Kind]++
		if item.Overflow {
			overflow++
		}
	}
	t.Logf("seeded inbox: %d items %v, %d overflow, %d folded, unread %d", len(page.Items), counts, overflow,
		view.inbox.Dropped(), page.Unread)
	for _, kind := range []string{notifications.KindHoneytoken, notifications.KindCampaign} {
		if counts[kind] == 0 {
			t.Fatalf("seeded inbox lacks %s: %v", kind, counts)
		}
	}
	if counts[notifications.KindCritical]+counts[notifications.KindCanary] == 0 || len(page.Items) > 400 {
		t.Fatalf("seeded inbox shape: %v", counts)
	}
	// A second pass and a restart-free re-derivation add nothing.
	view.derivePass(true)
	if again := view.inbox.List(viewer, notifications.Filter{Limit: notifications.MaxItems}); len(again.Items) != len(page.Items) {
		t.Fatalf("re-derivation added items: %d → %d", len(page.Items), len(again.Items))
	}
}

// TestFoldedNoticesAreTheirEvents follows what an overflow item offers. It said
// "172 more in 10 minutes" of events that spanned 20 hours, above a link that
// found 209.
func TestFoldedNoticesAreTheirEvents(t *testing.T) {
	s := largeServer(t)
	view := s.views["default"]
	view.derivePass(true)
	var page notifications.Page
	if err := json.Unmarshal(call(t, s, "viewer", "GET", "/api/v1/notifications?limit=200", "", 200).Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	folded := 0
	for _, item := range page.Items {
		if !item.Overflow || item.Kind == notifications.KindCampaign {
			if item.Events != nil {
				t.Errorf("%s %q lists events", item.Kind, item.Title)
			}
			continue
		}
		folded++
		f := item.Events
		if f == nil || f.Rule == "" || f.Rule != item.RuleID {
			t.Fatalf("%+v", item)
		}
		t.Logf("%s\n%s", item.Title, item.Summary)
		query := url.Values{"rule": {f.Rule}, "since": {f.Since}, "until": {f.Until}, "limit": {"200"}}
		found, sources, cursor := 0, map[string]int{}, ""
		for {
			if cursor != "" {
				query.Set("cursor", cursor)
			}
			events := fetch[evidenceindex.Page](t, s, "/api/v1/events?"+query.Encode())
			if events.TotalMatched != f.Count {
				t.Fatalf("%s: the link finds %d events, the item says %d", item.Title, events.TotalMatched, f.Count)
			}
			for _, e := range events.Events {
				found++
				sources[e.Source]++
			}
			if cursor = events.NextCursor; cursor == "" {
				break
			}
		}
		if item.GroupCount != f.Count || found != f.Count || len(sources) != f.SourceCount || item.CreatedAt != f.Since || item.UpdatedAt != f.Until ||
			!strings.Contains(item.Title, strconv.Itoa(f.Count)) || !strings.Contains(item.Summary, strconv.Itoa(f.Count)+" event") {
			t.Errorf("%+v: %d events of %d addresses", item, found, len(sources))
		}
		if len(f.Sources) == 0 || len(f.Sources) > notifications.MaxFoldedSources {
			t.Fatalf("%d addresses named", len(f.Sources))
		}
		least := f.Sources[len(f.Sources)-1].Events
		for _, named := range f.Sources {
			if sources[named.Source] != named.Events {
				t.Errorf("%s: %d events, counted %d", named.Source, named.Events, sources[named.Source])
			}
			delete(sources, named.Source)
		}
		for source, n := range sources {
			if n > least {
				t.Errorf("%s came %d times and is not named", source, n)
			}
		}
	}
	if folded == 0 {
		t.Fatal("the seeded history folds nothing")
	}
}
