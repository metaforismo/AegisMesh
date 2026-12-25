package audit

import "strings"

// labels say in plain words what each recorded action is. They are added when
// the trail is read and are no part of a record or its hash, so a label can be
// improved without touching what was written.
var labels = map[string]string{
	"account.create":              "Created an account",
	"account.update":              "Changed an account",
	"audit.export":                "Downloaded the audit trail",
	"audit.read":                  "Read the audit trail",
	"audit.verify":                "Checked the audit trail for changes",
	"authz.denied":                "Was refused, because the role does not allow it",
	"event.read":                  "Opened an event",
	"export.events":               "Downloaded events",
	"export.indicators":           "Downloaded an address list",
	"fleet.node.enroll":           "Enrolled a node",
	"fleet.node.rejected":         "Refused a node that tried to connect",
	"fleet.node.rejected.summary": "Refused more nodes than are listed one by one",
	"fleet.node.revoke":           "Revoked a node",
	"fleet.token.create":          "Created an enrolment token for a node",
	"fleet.token.delete":          "Deleted an enrolment token",
	"investigation.archive":       "Archived a case",
	"investigation.assign":        "Changed who a case is assigned to",
	"investigation.attach":        "Attached an event to a case",
	"investigation.create":        "Opened a case",
	"investigation.delete":        "Deleted a case for good",
	"investigation.detach":        "Removed an event from a case",
	"investigation.note":          "Added a note to a case",
	"investigation.report":        "Downloaded a case report",
	"investigation.restore":       "Restored a case from the archive",
	"investigation.update":        "Changed a case",
	"key.create":                  "Created an API key",
	"key.revoke":                  "Revoked an API key",
	"notification.preferences":    "Changed inbox settings",
	"notification.read":           "Marked notices as read",
	"posture.accept":              "Accepted a risk found by the configuration checks",
	"posture.unaccept":            "Withdrew the acceptance of a risk",
	"preferences.update":          "Changed personal settings",
	"role.create":                 "Created a role",
	"role.delete":                 "Deleted a role",
	"role.update":                 "Changed a role",
	"session.login":               "Signed in",
	"session.login_failed":        "Failed to sign in",
	"session.logout":              "Signed out",
	"session.oidc_denied":         "Was refused at single sign-on",
	"session.oidc_login":          "Signed in with single sign-on",
	"session.report":              "Downloaded a visit report",
	"session.revoke":              "Ended a console session",
	"session.tenant_switch":       "Switched to another tenant",
	"settings.revert":             "Set a setting back to the configuration file",
	"settings.update":             "Changed a setting",
}

// attempts turns the first word of a label into what was tried. Labels that begin
// with another word already speak of a refusal.
var attempts = map[string]string{
	"Accepted": "accept", "Added": "add", "Archived": "archive", "Attached": "attach", "Changed": "change", "Checked": "check",
	"Created": "create", "Deleted": "delete", "Downloaded": "download", "Ended": "end", "Enrolled": "enroll", "Marked": "mark",
	"Opened": "open", "Read": "read", "Removed": "remove", "Restored": "restore", "Revoked": "revoke", "Set": "set",
	"Signed": "sign", "Switched": "switch", "Withdrew": "withdraw",
}

// Label returns the plain words for a recorded action, or "" for one this
// version does not know, which a trail written by another version can hold.
// An action that did not succeed is not said to have happened.
func Label(action, outcome string) string {
	label := labels[action]
	first, rest, _ := strings.Cut(label, " ")
	if verb := attempts[first]; outcome != "ok" && verb != "" {
		return "Tried without success to " + verb + " " + rest
	}
	return label
}
