package console

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/metaforismo/aegismesh/internal/console/permission"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
)

// singleRoles gives a managed account to each of the named permissions, held
// alone through a custom role, and returns their keys.
func singleRoles(t *testing.T, s *Server, permissions ...string) map[string]string {
	t.Helper()
	keys := map[string]string{}
	for _, perm := range permissions {
		var role, account struct {
			ID string `json:"id"`
		}
		var key struct {
			Token string `json:"token"`
		}
		name := "Only " + strings.ReplaceAll(perm, ".", " ")
		for _, step := range []struct {
			path, body string
			into       any
		}{
			{"/api/v1/admin/roles", `{"name":"` + name + `","description":"synthetic","permissions":["` + perm + `"]}`, &role},
			{"/api/v1/admin/accounts", `{"name":"` + name + `","kind":"person","tenants":["default"],"role":"ROLE"}`, &account},
			{"/api/v1/admin/accounts/ACCOUNT/keys", `{"label":"synthetic","expires_in_days":1}`, &key},
		} {
			path, body := strings.ReplaceAll(step.path, "ACCOUNT", account.ID), strings.ReplaceAll(step.body, "ROLE", role.ID)
			if err := json.Unmarshal(call(t, s, "admin", "POST", path, body, 201).Body.Bytes(), step.into); err != nil {
				t.Fatal(err)
			}
		}
		keys[perm] = key.Token
	}
	return keys
}

// leaked returns a source address or session id of the sample found in body.
func leaked(s *Server, body string) string {
	for _, v := range s.views["default"].analysis().Sessions() {
		for _, secret := range []string{`"` + v.Source + `"`, v.ID} {
			if strings.Contains(body, secret) {
				return secret
			}
		}
	}
	return ""
}

// TestSinglePermissionRolesSeeOnlyTheirPart calls every surface added with the
// visit groups as roles that hold exactly one permission.
func TestSinglePermissionRolesSeeOnlyTheirPart(t *testing.T) {
	s := largeServer(t)
	view := s.views["default"]
	visit := view.analysis().Sessions()[0]
	campaign := view.analysis().Campaigns().Campaigns[0].ID
	const caseTitle = "Synthetic private title"
	call(t, s, "analyst", "POST", "/api/v1/sessions/"+visit.ID+"/investigation", `{"title":"`+caseTitle+`"}`, 201)

	roles := []string{permission.EvidenceRead, permission.AnalysisRead, permission.EvidenceExport, permission.InvestigationsRead}
	keys := singleRoles(t, s, roles...)
	for path, needs := range map[string]string{
		"/api/v1/visit-groups?window=24h":                                       permission.EvidenceRead,
		"/api/v1/sessions?window=24h&severity=critical":                         permission.EvidenceRead,
		"/api/v1/sessions/" + visit.ID:                                          permission.EvidenceRead,
		"/api/v1/sources?window=24h&sort=severity":                              permission.EvidenceRead,
		"/api/v1/sources/" + visit.Source:                                       permission.EvidenceRead,
		"/api/v1/overview?window=24h":                                           permission.EvidenceRead,
		"/api/v1/digest?window=24h":                                             permission.AnalysisRead,
		"/api/v1/coverage?window=24h":                                           permission.AnalysisRead,
		"/api/v1/recommendations":                                               permission.AnalysisRead,
		"/api/v1/posture":                                                       permission.AnalysisRead,
		"/api/v1/export/indicators?campaign=" + campaign + "&format=txt":        permission.EvidenceExport,
		"/api/v1/export/indicators?window=24h&format=txt":                       permission.EvidenceExport,
		"/api/v1/export/events?campaign=" + campaign + "&format=syslog-rfc5424": permission.EvidenceExport,
	} {
		for _, role := range roles {
			want := 403
			if role == needs {
				want = 200
			}
			w := callKey(t, s, keys[role], path)
			if w.Code != want {
				t.Errorf("%s with only %s: %d, want %d", path, role, w.Code, want)
			}
			body := w.Body.String()
			if role != permission.EvidenceRead && role != permission.EvidenceExport {
				if secret := leaked(s, body); secret != "" {
					t.Errorf("%s gives %s to a role with only %s", path, secret, role)
				}
			}
			if strings.Contains(body, caseTitle) {
				t.Errorf("%s names a case to a role with only %s", path, role)
			}
		}
	}

	// Without investigations.read the cases are withheld, not reported absent.
	var detail map[string]json.RawMessage
	if err := json.Unmarshal(callKey(t, s, keys[permission.EvidenceRead], "/api/v1/sessions/"+visit.ID).Body.Bytes(), &detail); err != nil || string(detail["cases"]) != "null" {
		t.Errorf("cases = %s, %v", detail["cases"], err)
	}

	// Same generation, alternating callers: what one may see never decides
	// what the next one gets.
	type digest struct {
		VisitGroups evidenceview.VisitGroups `json:"visit_groups"`
	}
	full := fetch[digest](t, s, "/api/v1/digest?window=24h").VisitGroups
	for range 2 {
		var counts digest
		if err := json.Unmarshal(callKey(t, s, keys[permission.AnalysisRead], "/api/v1/digest?window=24h").Body.Bytes(), &counts); err != nil {
			t.Fatal(err)
		}
		if !counts.VisitGroups.ExamplesWithheld || !strings.Contains(counts.VisitGroups.Note, "evidence.read") || len(counts.VisitGroups.Groups) != len(full.Groups) {
			t.Fatalf("the digest does not say the examples were left out: %+v", counts.VisitGroups)
		}
		for i, g := range counts.VisitGroups.Groups {
			if g.Examples == nil || len(g.Examples) != 0 || g.LastSeen != "" || g.Visitors != full.Groups[i].Visitors || g.Visits != full.Groups[i].Visits {
				t.Errorf("%s: %+v", g.Code, g)
			}
		}
		again := fetch[digest](t, s, "/api/v1/digest?window=24h").VisitGroups
		if again.ExamplesWithheld || len(again.Groups[0].Examples) == 0 {
			t.Fatal("a restricted caller's digest reached a caller that may read evidence")
		}
	}
}

// TestWindowFiguresNameNobody asks for the figures of a whole window as every
// role that can hold a single permission. The visitor memory knows addresses
// whose events are gone, so none of those may show up either.
func TestWindowFiguresNameNobody(t *testing.T) {
	s, _ := rememberingServer(t)
	roles := []string{}
	for _, p := range permission.Catalogue() {
		if permission.Coherent([]string{p.ID}) {
			roles = append(roles, p.ID)
		}
	}
	keys := singleRoles(t, s, roles...)
	addresses := s.views["default"].windowAddresses(time.Now().Add(-8*24*time.Hour), time.Now())
	gone := 0
	for _, a := range addresses {
		if !a.indexed {
			gone++
		}
	}
	if gone == 0 {
		t.Fatal("no address is known from the visitor memory alone")
	}

	type figures struct {
		Visitors evidenceview.WindowVisitors `json:"visitors"`
	}
	for path, needs := range map[string]string{
		"/api/v1/overview?window=7d":                         permission.EvidenceRead,
		"/api/v1/sources?window=7d&limit=1":                  permission.EvidenceRead,
		"/api/v1/visit-groups?window=7d":                     permission.EvidenceRead,
		"/api/v1/digest?window=7d":                           permission.AnalysisRead,
		"/api/v1/export/plan?window=7d":                      permission.EvidenceExport,
		"/api/v1/export/plan?window=7d&group=canary_touched": permission.EvidenceExport,
	} {
		for _, role := range roles {
			w := callKey(t, s, keys[role], path)
			if role != needs {
				if w.Code != 403 || strings.Contains(w.Body.String(), "visitors") {
					t.Errorf("%s with only %s: %d %.200s", path, role, w.Code, w.Body)
				}
				continue
			}
			if w.Code != 200 {
				t.Errorf("%s with only %s: %d %.200s", path, role, w.Code, w.Body)
			}
			if role == permission.EvidenceRead {
				continue
			}
			for _, a := range addresses {
				if strings.Contains(w.Body.String(), a.source) {
					t.Errorf("%s names %s to a role with only %s", path, a.source, role)
					break
				}
			}
		}
	}

	// The figures themselves are the same for everyone who may have them.
	var counted, seen figures
	if err := json.Unmarshal(callKey(t, s, keys[permission.AnalysisRead], "/api/v1/digest?window=7d").Body.Bytes(), &counted); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(callKey(t, s, keys[permission.EvidenceRead], "/api/v1/overview?window=7d").Body.Bytes(), &seen); err != nil {
		t.Fatal(err)
	}
	if counted.Visitors.Total != len(addresses) || counted.Visitors.OnlyRemembered != gone ||
		counted.Visitors.Total != seen.Visitors.Total || !reflect.DeepEqual(counted.Visitors.BySeverity, seen.Visitors.BySeverity) {
		t.Errorf("digest %+v, overview %+v", counted.Visitors, seen.Visitors)
	}
}
