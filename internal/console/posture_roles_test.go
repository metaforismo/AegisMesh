package console_test

import (
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/console"
	"github.com/metaforismo/aegismesh/internal/posture"
)

// TestRoleSeparationCountsManagedAccounts follows the check's own advice in
// the console: once someone can sign in with a narrower role, it clears.
func TestRoleSeparationCountsManagedAccounts(t *testing.T) {
	h := newConsoleHarness(t, func(opts *console.Options) {
		for _, operator := range opts.Config.Operators {
			if operator.Role == "admin" {
				opts.Config.Operators = append(opts.Config.Operators[:0:0], operator)
			}
		}
		opts.Posture = &posture.Facts{}
		opts.Posture.ConsoleEnabled, opts.Posture.TokenLogin = true, true
		opts.Posture.OperatorRoles = map[string]int{"admin": 1}
	})
	check := func() console.PostureCheck { return acceptability(t, h, "synthetic-admin")["POS-006"] }
	if before := check(); before.Status != "attention" {
		t.Fatalf("one admin token: %+v", before)
	}
	created := h.request(t, apiRequest{method: "POST", path: "/api/v1/admin/accounts", token: "synthetic-admin", body: `{"name":"Reader","kind":"person","role":"viewer","tenants":["default"]}`})
	requireStatus(t, created, 201)
	account := decode[struct {
		ID string `json:"id"`
	}](t, created)
	if without := check(); without.Status != "attention" || !strings.Contains(without.Detail, "0 viewer") {
		t.Fatalf("an account that cannot sign in counts: %+v", without)
	}
	requireStatus(t, h.request(t, apiRequest{method: "POST", path: "/api/v1/admin/accounts/" + account.ID + "/keys", token: "synthetic-admin", body: `{"label":"laptop"}`}), 201)
	if after := check(); after.Status != "ok" || !strings.Contains(after.Detail, "1 viewer") {
		t.Fatalf("the check ignores the managed viewer: %+v", after)
	}
}
