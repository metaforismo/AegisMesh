package console

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/console/audit"
	"github.com/metaforismo/aegismesh/internal/console/investigations"
	"github.com/metaforismo/aegismesh/internal/console/permission"
)

// TestADeletedCaseCanStillBeIdentified: the audit trail outlives a case. It keeps
// what the console wrote itself, and nothing an operator or a visitor wrote.
func TestADeletedCaseCanStillBeIdentified(t *testing.T) {
	s := largeServer(t)
	visit := s.views["default"].analysis().Sessions()[0]
	const title, note = "Call +39 555 0100 about Rossi", "The password is synthetic"
	var opened investigationDetail
	if err := json.Unmarshal(call(t, s, "analyst", "POST", "/api/v1/sessions/"+visit.ID+"/investigation", `{"title":"`+title+`","priority":"high"}`, 201).Body.Bytes(), &opened); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/investigations/" + opened.ID
	call(t, s, "analyst", "POST", path+"/notes", `{"text":"`+note+`"}`, 201)
	call(t, s, "analyst", "PATCH", path, `{"status":"closed"}`, 200)

	// What a deletion would destroy, before it is asked for.
	var plan CaseDeletion
	if err := json.Unmarshal(call(t, s, "admin", "GET", path+"/deletion", "", 200).Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.ID != opened.ID || plan.Archived || plan.Events != len(opened.EventIDs) || plan.KeptEvents == 0 || plan.Notes != 2 ||
		plan.AlsoElsewhere+plan.OnlyHere+plan.Unconfirmed != plan.KeptEvents || len(plan.OnlyHereIDs) != plan.OnlyHere || len(plan.UnconfirmedIDs) != plan.Unconfirmed {
		t.Errorf("%+v", plan)
	}
	// This console has no stored evidence to search, so nothing is called safe.
	if plan.Unconfirmed != plan.KeptEvents || !strings.Contains(plan.Note, "Treat this one as the only copy") {
		t.Errorf("%+v", plan)
	}
	call(t, s, "admin", "GET", path+"/deletion?x=1", "", 400)
	call(t, s, "admin", "GET", "/api/v1/investigations/inv_nothing/deletion", "", 404)

	call(t, s, "analyst", "POST", path+"/archive", "", 200)
	call(t, s, "admin", "DELETE", path, "", 200)
	var trail struct {
		Records []AuditItem `json:"records"`
	}
	body := call(t, s, "admin", "GET", "/api/v1/audit?action=investigation.delete", "", 200).Body.Bytes()
	if err := json.Unmarshal(body, &trail); err != nil || len(trail.Records) != 1 {
		t.Fatal(err, string(body))
	}
	record := trail.Records[0]
	for _, want := range []string{"origin=session:" + visit.ID, "created=20", "status=closed", "priority=high", "severity=" + visit.MaxSeverity,
		"first_event=" + visit.FirstSeen[:16] + "Z", "last_event=" + visit.LastSeen[:16] + "Z", "notes=2"} {
		if !strings.Contains(record.Detail, want) {
			t.Errorf("%q is not in %q", want, record.Detail)
		}
	}
	if record.Label != "Deleted a case for good" || record.Target != opened.ID {
		t.Errorf("%+v", record)
	}
	whole := call(t, s, "admin", "GET", "/api/v1/audit?limit=200", "", 200).Body.String()
	for _, secret := range []string{title, "+39 555 0100", "Rossi", note, visit.Source} {
		if strings.Contains(whole, secret) {
			t.Errorf("the trail keeps %q", secret)
		}
	}
	// The label is not part of the chain, and the chain still verifies.
	if v := s.views["default"].audit.Verify(); !v.Verified {
		t.Errorf("%+v", v)
	}
}

// TestDeletedCaseFitsTheRecord: the longest description is cut between parts.
func TestDeletedCaseFitsTheRecord(t *testing.T) {
	at := "2026-12-25T07:10:55.180582000Z"
	detail := deletedCase(investigations.Released{Events: 200, KeptEvents: 200, KeptBytes: 8 << 20, Notes: 100},
		investigations.Investigation{CreatedAt: at, Status: "monitoring", Priority: "medium", Origin: &investigations.Origin{Kind: "session", ID: strings.Repeat("a", 32)}},
		caseSummary{FirstSeen: &at, LastSeen: &at, MaxSeverity: "critical"})
	if len(detail) > maxAuditDetail || !strings.HasSuffix(detail, "last_event=2026-12-25T07:10Z") {
		t.Errorf("%d: %s", len(detail), detail)
	}
	log, err := audit.New(t.TempDir() + "/audit")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	if err := log.Append(audit.Record{Action: "investigation.delete", Detail: strings.Repeat("x", maxAuditDetail)}); err != nil {
		t.Error("the bound of a record changed: ", err)
	}
}

func TestCaseDeletionNeedsItsPermission(t *testing.T) {
	s := largeServer(t)
	visit := s.views["default"].analysis().Sessions()[0]
	var opened investigationDetail
	if err := json.Unmarshal(call(t, s, "analyst", "POST", "/api/v1/sessions/"+visit.ID+"/investigation", `{}`, 201).Body.Bytes(), &opened); err != nil {
		t.Fatal(err)
	}
	keys := singleRoles(t, s, permission.InvestigationsRead, permission.InvestigationsWrite, permission.EvidenceRead, permission.AuditRead)
	for role, key := range keys {
		if w := callKey(t, s, key, "/api/v1/investigations/"+opened.ID+"/deletion"); w.Code != 403 {
			t.Errorf("only %s: %d", role, w.Code)
		}
	}
	if w := callKey(t, s, keys[permission.AuditRead], "/api/v1/audit"); w.Code != 200 || !strings.Contains(w.Body.String(), `"label":"Opened a case"`) {
		t.Errorf("%d %.300s", w.Code, w.Body)
	}
}
