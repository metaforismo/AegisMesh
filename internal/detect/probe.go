package detect

import (
	"net/url"
	"regexp"
	"strings"
)

// Observe-only request-shape rules (ADR-0028). They look at the bounded
// request text only, never execute or fetch anything, and never drive an
// enforcement action: scanners send these shapes constantly, and refusing
// them would both fingerprint the decoy and hide what was asked for.
const (
	RuleSecretFileProbe RuleID = "PRB-001" // dotfile / secret-file path probing
	RulePathTraversal   RuleID = "TRV-001" // repeated ../ segments, raw or encoded
	RuleDropper         RuleID = "DRP-001" // fetch-and-run download shapes
)

var (
	secretFileRe = regexp.MustCompile(`(?i)(^|[^a-z0-9_])(` +
		`\.env(\.[a-z0-9_-]{1,16})?\b|\.git/(config|head)\b|\.git-credentials\b|\.aws/(credentials|config)\b|\.ssh/` +
		`|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker/config\.json\b|\.kube/config\b|\.htpasswd\b|/etc/(passwd|shadow)\b)`)
	traversalRe = regexp.MustCompile(`(\.\.[/\\]){2,}`)
	dropperRe   = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|;&]{0,256}\|\s*(sudo\s+)?(ba|da|z|k)?sh\b` +
		`|\b(curl|wget)\b[^\n]{0,256}(;|&&)\s*chmod\s+(\+x|[0-7]{3,4})\b` +
		`|\bchmod\s+(\+x|[0-7]*7[0-7]{0,2})\s+[^\n;&|]{1,128}(;|&&)\s*\./`)
)

// decodedLower returns lower plus, when it carries percent escapes, a
// percent-decoded copy (two rounds, for double encoding). Decoding feeds
// matching only; it is never stored or echoed.
func decodedLower(lower string) string {
	if !strings.Contains(lower, "%") {
		return lower
	}
	out := lower
	cur := lower
	for i := 0; i < 2; i++ {
		next, err := url.PathUnescape(cur)
		if err != nil || next == cur {
			break
		}
		out += "\n" + next
		cur = next
	}
	return out
}

func probeRules() []rule {
	return []rule{
		{
			id:         RuleSecretFileProbe,
			severity:   SevLow,
			confidence: ConfMedium,
			reason:     "request named a dotfile or secret-bearing file path (.env, .git/config, .aws/, .ssh/, /etc/passwd, ...)",
			match:      func(_ Input, lower string) bool { return secretFileRe.MatchString(decodedLower(lower)) },
		},
		{
			id:         RulePathTraversal,
			severity:   SevLow,
			confidence: ConfMedium,
			reason:     "request carried repeated parent-directory traversal segments (raw or percent-encoded)",
			match:      func(_ Input, lower string) bool { return traversalRe.MatchString(decodedLower(lower)) },
		},
		{
			id:         RuleDropper,
			severity:   SevMedium,
			confidence: ConfMedium,
			reason:     "request text contained a download-and-execute shape (fetch piped to a shell, or chmod +x then run); nothing was fetched or executed",
			match:      func(_ Input, lower string) bool { return dropperRe.MatchString(decodedLower(lower)) },
		},
	}
}
