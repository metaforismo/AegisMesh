package detect

import (
	"bufio"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestScannerCorpus pins exact findings for benign and attack-shaped scanner
// requests, so a regex edit that adds false positives or loses recall fails.
func TestScannerCorpus(t *testing.T) {
	f, err := os.Open("testdata/scanner-corpus.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	e := New(Options{})
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		wantField, text, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("malformed corpus line %q", line)
		}
		var want []string
		if wantField != "-" {
			want = strings.Split(wantField, ",")
		}
		var got []string
		for _, f := range e.Evaluate(Input{Text: text, TotalBytes: len(text)}) {
			got = append(got, string(f.RuleID))
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q: findings %v, want %v", text, got, want)
		}
		n++
	}
	if n < 30 {
		t.Fatalf("corpus too small: %d", n)
	}
}
