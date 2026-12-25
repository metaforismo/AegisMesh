package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/console/auth"
	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/observe"
)

// The large seed is the history a second operator judged. These tests hold the
// answers they could not trust.

// TestCampaignComparisonAgreesWithItsVisits: the comparison said "not
// performed" for 8 of the 39 visits that followed the planted instruction,
// because they had skipped the step before it.
func TestCampaignComparisonAgreesWithItsVisits(t *testing.T) {
	s := largeServer(t)
	checked := 0
	for _, item := range fetch[CampaignList](t, s, "/api/v1/campaigns").Items {
		d := fetch[evidenceview.CampaignDetail](t, s, "/api/v1/campaigns/"+item.ID)
		followed := 0 // visits a step with AGT-001 counts
		steps := map[int]bool{}
		for _, step := range d.Steps {
			for _, rule := range step.Rules {
				if rule.Value == "AGT-001" {
					followed += rule.Sessions
					steps[step.Index] = true
				}
			}
			if step.Sessions+step.SessionsUnknown > d.SessionCount {
				t.Errorf("%s: %d and %d of %d visits", step.Shape, step.Sessions, step.SessionsUnknown, d.SessionCount)
			}
		}
		at := slices.IndexFunc(d.Shared.RuleIDs, func(c evidenceview.ItemCount) bool { return c.Value == "AGT-001" })
		if at < 0 {
			if followed != 0 {
				t.Errorf("%s: %d steps follow an instruction no visit followed", d.ID, followed)
			}
			continue
		}
		if shared := d.Shared.RuleIDs[at]; shared.Sessions != followed || shared.Sessions != d.AutomationCounts[evidenceview.AssessmentAgent] || shared.Sources > d.SourceCount {
			t.Errorf("%s: steps say %d, visits %+v, readings %v", d.ID, followed, shared, d.AutomationCounts)
		}
		t.Logf("%s: %d of %d visits followed the planted instruction", d.ID, followed, d.SessionCount)
		for _, visit := range d.Sessions {
			did := slices.Contains(visit.RuleIDs, "AGT-001")
			if did != (len(visit.PlantedInstructionIDs) == 1) {
				t.Errorf("%s: %v, planted %v", visit.Source, visit.RuleIDs, visit.PlantedInstructionIDs)
			}
			if did != slices.ContainsFunc(visit.StepMarks, func(m evidenceview.StepMark) bool { return steps[m.Index] }) {
				t.Errorf("%s: followed %t, marks %+v", visit.Source, did, visit.StepMarks)
			}
			if did {
				checked++
			}
		}
	}
	if checked == 0 {
		t.Fatal("fixture: no visit followed a planted instruction")
	}
}

// keyFor gives an account with the given role an administrator's key for the
// given days.
func keyFor(t *testing.T, s *Server, role string, days int) (account, token string) {
	t.Helper()
	var made struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	body := fmt.Sprintf(`{"name":"Synthetic %s %d","kind":"person","tenants":["default"],"role":"%s"}`, role, days, role)
	if err := json.Unmarshal(call(t, s, "admin", "POST", "/api/v1/admin/accounts", body, 201).Body.Bytes(), &made); err != nil {
		t.Fatal(err)
	}
	account = made.ID
	if err := json.Unmarshal(call(t, s, "admin", "POST", "/api/v1/admin/accounts/"+account+"/keys", fmt.Sprintf(`{"label":"given","expires_in_days":%d}`, days), 201).Body.Bytes(), &made); err != nil {
		t.Fatal(err)
	}
	return account, made.Token
}

type madeKey struct {
	Key struct {
		ID        string    `json:"id"`
		ExpiresAt time.Time `json:"expires_at"`
	} `json:"key"`
	Token string `json:"token"`
}

// TestNobodyExtendsTheirOwnAccess: a viewer turned a 90-day key into one for
// 365 days. Every way to more credentials ends with the one it started from.
func TestNobodyExtendsTheirOwnAccess(t *testing.T) {
	s := largeServer(t)
	for _, role := range []string{"viewer", "analyst", "admin"} {
		_, token := keyFor(t, s, role, 90)
		end := time.Now().Add(90 * 24 * time.Hour)
		limit := struct {
			LatestExpiry time.Time `json:"latest_expiry"`
			Rule         string    `json:"rule"`
		}{}
		if err := json.Unmarshal(bearer(s, token, "GET", "/api/v1/me/keys", "").Body.Bytes(), &limit); err != nil || limit.LatestExpiry.IsZero() || limit.LatestExpiry.After(end) || limit.Rule == "" {
			t.Fatalf("%+v, %v", limit, err)
		}

		refused := bearer(s, token, "POST", "/api/v1/me/keys", `{"label":"longer","expires_in_days":365}`)
		if body := refused.Body.String(); refused.Code != 409 || !strings.Contains(body, "key_outlives_yours") || !strings.Contains(body, limit.LatestExpiry.Format(time.RFC3339)) || !strings.Contains(body, "administrator") {
			t.Errorf("%s: %d %s", role, refused.Code, body)
		}

		same := madeKey{}
		if w := bearer(s, token, "POST", "/api/v1/me/keys", `{"label":"the days left","expires_in_days":90}`); w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &same) != nil || !same.Key.ExpiresAt.Equal(limit.LatestExpiry) {
			t.Errorf("%s: %d %s", role, w.Code, w.Body)
		}

		// A chain of keys, and a session opened with one of them, keep the end.
		for range 3 {
			next := madeKey{}
			made := bearer(s, token, "POST", "/api/v1/me/keys", `{"label":"next"}`)
			if err := json.Unmarshal(made.Body.Bytes(), &next); err != nil || made.Code != 201 || next.Key.ExpiresAt.After(limit.LatestExpiry) {
				t.Fatalf("%s: %d, %v, expires %s", role, made.Code, err, next.Key.ExpiresAt)
			}
			token = next.Token
		}
		if made := bearer(s, token, "POST", "/api/v1/me/keys", `{"label":"shorter","expires_in_days":7}`); made.Code != 201 {
			t.Errorf("%s: a shorter key: %d %s", role, made.Code, made.Body)
		}

		login := httptest.NewRequest("POST", "http://"+s.Addr()+"/api/v1/session", strings.NewReader(`{"token":"`+token+`"}`))
		login.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, login)
		session := auth.Session{}
		if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil || len(w.Result().Cookies()) == 0 {
			t.Fatal(w.Code, w.Body, err)
		}
		r := httptest.NewRequest("POST", "http://"+s.Addr()+"/api/v1/me/keys", strings.NewReader(`{"label":"from a session","expires_in_days":365}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://"+s.Addr())
		r.Header.Set("X-AegisMesh-CSRF", session.CSRFToken)
		r.AddCookie(w.Result().Cookies()[0])
		w = httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 409 || !strings.Contains(w.Body.String(), "key_outlives_yours") {
			t.Errorf("%s from a session: %d %s", role, w.Code, w.Body)
		}
	}
	// An operator from the configuration has no expiry and makes no keys.
	call(t, s, "viewer", "POST", "/api/v1/me/keys", `{"label":"none"}`, 403)
	if body := call(t, s, "admin", "GET", "/api/v1/audit?limit=100", "", 200).Body.String(); !strings.Contains(body, " made_with=key_") || !strings.Contains(body, " expires=") {
		t.Error("the audit trail does not say which key made the new one")
	}
}

// TestViewerChangesOnlyTheirOwnThings: what the role description says is what
// the permissions allow.
func TestViewerChangesOnlyTheirOwnThings(t *testing.T) {
	own := []string{"/api/v1/session", "/api/v1/session/tenant", "/api/v1/me", "/api/v1/notifications/read"}
	for _, route := range (&Server{}).routeTable() {
		method, path, _ := strings.Cut(route.pattern, " ")
		held := route.perm == permAuthenticated || slices.Contains(permission.Builtin(permission.Viewer), route.perm)
		if method != "GET" && held && !slices.Contains(own, path) && !strings.HasPrefix(path, "/api/v1/me/") {
			t.Errorf("a viewer may %s", route.pattern)
		}
	}
}

// TestAdministratorsCannotExtendThemselvesEither: the rule follows the account a
// key is for, not the route. It is no boundary against somebody who manages
// accounts, who can make another one; it ends the silent extension.
func TestAdministratorsCannotExtendThemselvesEither(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "console")
	index, err := evidenceindex.New(1000, observe.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	open := func(role string) *Server {
		return consoleWith(t, index, nil, func(o *Options) {
			o.StateDir = dir
			o.Config.Operators = []config.Operator{{Name: role, Role: role, TokenSHA256: auth.Digest("synthetic-" + role)}}
		})
	}
	s := open("admin")
	self, token := keyFor(t, s, "admin", 30)
	other, _ := keyFor(t, s, "viewer", 30)
	if w := bearer(s, token, "POST", "/api/v1/admin/accounts/"+other+"/keys", `{"label":"a colleague","expires_in_days":365}`); w.Code != 201 {
		t.Fatalf("another account: %d %s", w.Code, w.Body)
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Now the only administrator is a managed account with a key that ends.
	s = open("viewer")
	for _, path := range []string{"/api/v1/admin/accounts/" + self + "/keys", "/api/v1/me/keys"} {
		w := bearer(s, token, "POST", path, `{"label":"longer","expires_in_days":365}`)
		if body := w.Body.String(); w.Code != 409 || !strings.Contains(body, "key_outlives_yours") || !strings.Contains(body, "another administrator") || !strings.Contains(body, "operator token from the configuration file") {
			t.Errorf("%s: %d %s", path, w.Code, body)
		}
		if w := bearer(s, token, "POST", path, `{"label":"until then"}`); w.Code != 201 {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The way on that the refusal names.
	s = open("admin")
	call(t, s, "admin", "POST", "/api/v1/admin/accounts/"+self+"/keys", `{"label":"renewed","expires_in_days":365}`, 201)
}
