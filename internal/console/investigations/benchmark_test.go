package investigations

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BenchmarkAddNote measures one note on a small case while the store holds
// other investigations: what a save costs must not depend on them.
func BenchmarkAddNote(b *testing.B) {
	for _, size := range []struct{ cases, notes int }{{1, 0}, {1000, 8}} {
		b.Run(fmt.Sprintf("cases=%d", size.cases), func(b *testing.B) {
			dir := filepath.Join(b.TempDir(), "private")
			if err := os.MkdirAll(dir, 0700); err != nil {
				b.Fatal(err)
			}
			items := map[string]Investigation{}
			for i := range size.cases {
				item := Investigation{ID: fmt.Sprintf("inv_%d", i), Title: "Synthetic", Status: "open", Priority: "medium"}
				for range size.notes {
					item.Notes = append(item.Notes, Note{Text: strings.Repeat("a", 3500)})
				}
				items[item.ID] = item
			}
			body, err := json.Marshal(items)
			if err != nil {
				b.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "investigations.json"), body, 0600); err != nil {
				b.Fatal(err)
			}
			store, err := New(dir)
			if err != nil {
				b.Fatal(err)
			}
			defer store.Close()
			b.ReportMetric(float64(len(body))/(1<<20), "store-MiB")
			b.ResetTimer()
			for range b.N {
				if _, err := store.AddNote("inv_0", "short operator note", "alice"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
