package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestEveryActionHasALabel reads the actions out of the source, so that a new
// one cannot be shown raw and a label cannot describe one that does not exist.
func TestEveryActionHasALabel(t *testing.T) {
	action := regexp.MustCompile(`^(account|audit|authz|event|export|fleet\.(node|token)|investigation|key|notification|posture|preferences|role|session|settings)\.[a-z_.]+$`)
	notActions := map[string]bool{"investigations.json": true, "settings.json": true, "settings.read": true, "settings.manage": true, "key.pem": true, "audit.jsonl": true}
	found := map[string]string{}
	for _, dir := range []string{"..", "../../fleet/hub", "../../cli"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatal(dir, err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			source, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				if literal, ok := n.(*ast.BasicLit); ok && literal.Kind == token.STRING {
					if value, err := strconv.Unquote(literal.Value); err == nil && action.MatchString(value) && !notActions[value] {
						found[value] = name
					}
				}
				return true
			})
		}
	}
	for value, name := range found {
		if Label(value, "ok") == "" {
			t.Errorf("%s (%s) has no label", value, name)
		}
	}
	for value, label := range labels {
		if found[value] == "" {
			t.Errorf("%s is not recorded anywhere", value)
		}
		if label == "" || strings.ContainsAny(label, "._") || label[0] < 'A' || label[0] > 'Z' {
			t.Errorf("%s: %q", value, label)
		}
		first, _, _ := strings.Cut(label, " ")
		if refusal := first == "Was" || first == "Failed" || first == "Refused"; refusal == (attempts[first] != "") {
			t.Errorf("%s: %q cannot be said of an attempt", value, label)
		}
	}
	if got := Label("investigation.delete", "error"); got != "Tried without success to delete a case for good" {
		t.Error(got)
	}
	if Label("from.another.version", "ok") != "" {
		t.Error("an unknown action got a label")
	}
}
