package console

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/notifications"
	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/posture"
)

func answer[T any](t *testing.T, body []byte) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("%v: %.300s", err, body)
	}
	return out
}

// lastRecord is the newest audit record of an action.
func lastRecord(t *testing.T, s *Server, action string) AuditItem {
	t.Helper()
	trail := answer[struct{ Records []AuditItem }](t, call(t, s, "admin", "GET", "/api/v1/audit?limit=1&action="+action, "", 200).Body.Bytes())
	if len(trail.Records) == 0 {
		t.Fatalf("no %s in the trail", action)
	}
	return trail.Records[0]
}

// TestRevokingAKeySaysHowManyAreLeft: a person had made a second key, and the
// admin who revoked the first believed the access had ended.
func TestRevokingAKeySaysHowManyAreLeft(t *testing.T) {
	s := largeServer(t)
	account := answer[accountView](t, call(t, s, "admin", "POST", "/api/v1/admin/accounts", `{"name":"Review colleague","kind":"person","tenants":["default"],"role":"viewer"}`, 201).Body.Bytes())
	keys := "/api/v1/admin/accounts/" + account.ID + "/keys"
	// A week is a valid life, and so is a day.
	first := answer[keyCreated](t, call(t, s, "admin", "POST", keys, `{"label":"one week","expires_in_days":7}`, 201).Body.Bytes())
	if life := first.Key.ExpiresAt.Sub(first.Key.CreatedAt); life != 7*24*time.Hour {
		t.Errorf("a key of 7 days lasts %s", life)
	}
	own := answer[keyCreated](t, bearer(s, first.Token, "POST", "/api/v1/me/keys", `{"label":"mine","expires_in_days":1}`).Body.Bytes())

	if before := answer[accountDetail](t, call(t, s, "admin", "GET", "/api/v1/admin/accounts/"+account.ID, "", 200).Body.Bytes()); before.ActiveKeys != 2 {
		t.Errorf("%d active keys before the click", before.ActiveKeys)
	}
	if mine := answer[struct {
		ActiveKeys int `json:"active_keys"`
	}](t, bearer(s, own.Token, "GET", "/api/v1/me/keys", "").Body.Bytes()); mine.ActiveKeys != 2 {
		t.Errorf("%d of my own keys", mine.ActiveKeys)
	}
	for i, key := range []string{first.Key.ID, first.Key.ID, own.Key.ID} { // the second call changes nothing
		got := answer[keyRevoked](t, call(t, s, "admin", "DELETE", keys+"/"+key, "", 200).Body.Bytes())
		if want := []int{1, 1, 0}[i]; got.ActiveKeysLeft != want || got.KeyID != key || got.AccountID != account.ID {
			t.Errorf("%+v, want %d left", got, want)
		}
	}
}

// TestFailedSignInNamesTheKeyInTheTrailOnly: "someone failed to sign in" hid
// that a revoked key was used. The caller still learns nothing.
func TestFailedSignInNamesTheKeyInTheTrailOnly(t *testing.T) {
	s := largeServer(t)
	account := answer[accountView](t, call(t, s, "admin", "POST", "/api/v1/admin/accounts", `{"name":"Left us","kind":"person","tenants":["default"],"role":"viewer"}`, 201).Body.Bytes())
	path := "/api/v1/admin/accounts/" + account.ID
	made := answer[keyCreated](t, call(t, s, "admin", "POST", path+"/keys", `{"label":"synthetic","expires_in_days":1}`, 201).Body.Bytes())
	other := answer[keyCreated](t, call(t, s, "admin", "POST", path+"/keys", `{"label":"synthetic too","expires_in_days":1}`, 201).Body.Bytes())
	call(t, s, "admin", "DELETE", path+"/keys/"+made.Key.ID, "", 200)
	call(t, s, "admin", "PATCH", path, `{"status":"disabled"}`, 200)
	bodies := map[string]bool{}
	for _, try := range []struct{ token, target, detail string }{
		{"amk_never_issued", "", "reason=unknown_token"},
		{made.Token, made.Key.ID, "reason=key_revoked account=" + account.ID},
		{other.Token, other.Key.ID, "reason=account_disabled account=" + account.ID},
	} {
		w := bearer(s, "", "POST", "/api/v1/session", `{"token":"`+try.token+`"}`)
		if w.Code != 401 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		bodies[w.Body.String()] = true
		got := lastRecord(t, s, "session.login_failed")
		if got.Target != try.target || got.Detail != try.detail || got.Outcome != "denied" || got.ActorID != "" {
			t.Errorf("%+v", got)
		}
	}
	if len(bodies) != 1 {
		t.Errorf("the caller can tell the keys apart: %v", bodies)
	}
	if whole := call(t, s, "admin", "GET", "/api/v1/audit?limit=200", "", 200).Body.String(); strings.Contains(whole, made.Token) || strings.Contains(whole, other.Token) || strings.Contains(whole, "amk_never") {
		t.Error("a token is in the trail")
	}
}

// TestTheTrailSaysWhatChangedInACase, in fixed words.
func TestTheTrailSaysWhatChangedInACase(t *testing.T) {
	s := largeServer(t)
	opened := answer[investigationDetail](t, call(t, s, "analyst", "POST", "/api/v1/investigations", `{"title":"Rossi, first title"}`, 201).Body.Bytes())
	path := "/api/v1/investigations/" + opened.ID
	for _, step := range []struct{ body, detail string }{
		{`{"status":"closed","priority":"high"}`, "fields=status,priority status=closed status_was=" + opened.Status + " priority=high priority_was=" + opened.Priority},
		{`{"title":"Bianchi, second title"}`, "fields=title"},
		{`{"title":"Bianchi, second title"}`, "fields=none"},
		{`{"status":"` + opened.Status + `","assignee":null}`, "fields=status status=" + opened.Status + " status_was=closed"},
	} {
		call(t, s, "analyst", "PATCH", path, step.body, 200)
		if got := lastRecord(t, s, "investigation.update"); got.Detail != step.detail || got.Target != opened.ID {
			t.Errorf("%s: %+v", step.body, got)
		}
	}
	call(t, s, "analyst", "PATCH", path, `{"status":"Rossi"}`, 400)
	if whole := call(t, s, "admin", "GET", "/api/v1/audit?limit=200", "", 200).Body.String(); strings.Contains(whole, "Rossi") || strings.Contains(whole, "Bianchi") {
		t.Error("operator text is in the trail")
	}
}

// TestAnAddressThatNeverCame: "it may have aged out" was said although every
// address of the last days is remembered.
func TestAnAddressThatNeverCame(t *testing.T) {
	type notSeen struct {
		Error        struct{ Code, Message string }
		NotSeenSince *string `json:"not_seen_since"`
	}
	remembering, _ := rememberingServer(t)
	keys := singleRoles(t, remembering, permission.EvidenceRead)
	since, _, _ := remembering.views["default"].memory.Reach(largeAt())
	got := answer[notSeen](t, callKey(t, remembering, keys[permission.EvidenceRead], "/api/v1/sources/8.8.8.8").Body.Bytes())
	if got.Error.Code != "not_found" || got.NotSeenSince == nil || *got.NotSeenSince != evidenceview.Stamp(since) || !strings.Contains(got.Error.Message, "was not seen since "+since.Format("2006-01-02")) {
		t.Errorf("%+v", got)
	}
	// Another spelling, no address at all, or no memory: nothing can be said.
	for _, source := range []string{"::ffff:8.8.8.8", "not-an-address"} {
		if got := answer[notSeen](t, call(t, remembering, "viewer", "GET", "/api/v1/sources/"+url.PathEscape(source), "", 404).Body.Bytes()); got.NotSeenSince != nil || strings.Contains(got.Error.Message, "not seen since") {
			t.Errorf("%s: %+v", source, got)
		}
	}
	if got := answer[notSeen](t, call(t, largeServer(t), "viewer", "GET", "/api/v1/sources/8.8.8.8", "", 404).Body.Bytes()); got.NotSeenSince != nil {
		t.Errorf("without a memory: %+v", got)
	}
}

// TestAnInboxItemSaysThatItsCheckRecovered: the inbox kept "newly in attention"
// while the posture page had nothing to say.
func TestAnInboxItemSaysThatItsCheckRecovered(t *testing.T) {
	s := largeServer(t)
	view := s.views["default"]
	view.postureFacts = &posture.Facts{ConsoleEnabled: true, ConsoleListen: "127.0.0.1:9120", TokenLogin: true, OperatorRoles: map[string]int{"admin": 1}}
	view.derivePosture(largeAt())
	reader := "synthetic-analyst"
	item := func(kind string) notifications.View {
		t.Helper()
		path := "/api/v1/notifications?kind=posture_attention&limit=200"
		for _, item := range answer[struct{ Items []notifications.View }](t, callKey(t, s, reader, path).Body.Bytes()).Items {
			if item.Link.ID == "POS-006" && strings.Contains(item.Title, kind) {
				return item
			}
		}
		t.Fatalf("no %q item about POS-006", kind)
		return notifications.View{}
	}
	const passed = "This has passed: the check no longer asks for attention."
	if got := item("needs attention"); got.CheckStatus != "attention" || strings.Contains(got.Summary, passed) {
		t.Errorf("%+v", got)
	}
	// Somebody who is no administrator joins: the check is content. The newcomer
	// can read the posture and nothing else, and is told too.
	reader = singleRoles(t, s, permission.AnalysisRead)[permission.AnalysisRead]
	view.inbox.Add(notifications.PostureExpiring("POS-006", "2026-12-31T00:00:00Z", largeAt()), largeAt())
	if got := item("needs attention"); got.CheckStatus != "ok" || !strings.HasPrefix(got.Summary, passed) {
		t.Errorf("%+v", got)
	}
	if got := item("expires"); got.CheckStatus != "ok" || strings.Contains(got.Summary, passed) {
		t.Errorf("%+v", got)
	}
}

// TestAVisitOfTwoClientsReachesEveryScreen: the list, the visit and a case all
// say that the reading mixes two clients.
func TestAVisitOfTwoClientsReachesEveryScreen(t *testing.T) {
	s := largeServer(t)
	page := fetch[struct{ Sessions []SessionItem }](t, s, "/api/v1/sessions?window=7d&limit=200")
	mixed := 0
	for _, item := range page.Sessions {
		if item.Actor.Mixed != (len(item.ClientFamilies) > 1) || item.Actor.Mixed != (item.ClientChanges > 0) || item.ContainedCampaigns == nil {
			t.Fatalf("%+v", item)
		}
		if !item.Actor.Mixed || mixed > 2 {
			continue
		}
		mixed++
		detail := fetch[evidenceview.Detail](t, s, "/api/v1/sessions/"+item.ID)
		n := 0
		for _, part := range detail.Parts {
			n += part.Cadence.Interactions
		}
		if len(detail.Parts) < 2 || !detail.PartsTruncated && n != detail.Cadence.Interactions {
			t.Errorf("%d parts with %d of %d interactions", len(detail.Parts), n, detail.Cadence.Interactions)
		}
		opened := answer[investigationDetail](t, call(t, s, "analyst", "POST", "/api/v1/sessions/"+item.ID+"/investigation", `{}`, 201).Body.Bytes())
		if opened.Visit == nil || !opened.Visit.Reading.Mixed {
			t.Errorf("the case does not say so: %+v", opened.Visit)
		}
	}
	if mixed == 0 {
		t.Error("the seed has no visit of two clients")
	}
}
