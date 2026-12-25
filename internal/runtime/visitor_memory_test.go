package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/console/visitormemory"
	"github.com/metaforismo/aegismesh/internal/event"
	"github.com/metaforismo/aegismesh/internal/evidenceindex"
	"github.com/metaforismo/aegismesh/internal/evidenceview"
	"github.com/metaforismo/aegismesh/internal/storage"
)

func storedSummaries(t *testing.T, dir string) []evidenceindex.Summary {
	t.Helper()
	reader, err := storage.NewReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := []evidenceindex.Summary{}
	if err := reader.ForEach(func(e event.Envelope) error {
		summary, _, _ := evidenceindex.Project(e)
		out = append(out, summary)
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	return out
}

func memoryDir(cfg *config.Config, tenant string) string {
	return filepath.Join(cfg.ConsoleStateDir(), "tenants", tenant, "visitors")
}

// Real decoy requests, correlation signals among them, are counted once across
// eviction from the index, an orderly restart and a crash after a save.
func TestVisitorMemoryCountsStoredEventsOnce(t *testing.T) {
	cfg := consoleConfig(t)
	cfg.Console.IndexMaxEvents = 1000
	enabled := true
	cfg.Correlation.Enabled = &enabled
	system, base := consoleSystem(t, cfg)
	for _, path := range []string{"/one", "/two", "/three"} {
		decoyEvent(t, system, base, path)
	}
	flood(t, system, 1200)

	check := func(stage string, system *System, visits int) {
		t.Helper()
		if err := system.store.Flush(); err != nil {
			t.Fatal(err)
		}
		stored := storedSummaries(t, cfg.Runtime.DataDir)
		want := evidenceindex.Sources(stored, time.Time{}, time.Now().Add(time.Hour))
		got := system.memories["default"].Sources()
		if len(got) != len(want) || len(want) < 1 {
			t.Fatalf("%s: %d addresses remembered, %d stored", stage, len(got), len(want))
		}
		for _, w := range want {
			s, _, ok := system.memories["default"].Source(w.Source)
			if !ok || s.Events != w.Events || s.Signals != w.Signals || s.FirstSeen != w.FirstSeen || s.LastSeen != w.LastSeen || s.Visits != visits {
				t.Fatalf("%s: remembered %+v\nstored %+v in %d visits", stage, s, w, len(evidenceview.Sessions("default", stored)))
			}
		}
	}
	// flood goes through a sink of its own that has no memory, so only the
	// decoy's events are there until the next start reads the rest.
	system.Stop(context.Background())
	system, base = consoleSystem(t, cfg)
	check("after an orderly restart", system, 1)

	decoyEvent(t, system, base, "/four")
	check("counting live", system, 1)
	system.memories["default"].Begin(time.Now())
	system.memories["default"].Tick(time.Now().Add(time.Hour))
	if system.memories["default"].Status(time.Now()).SavedAt == "" {
		t.Fatal("not saved")
	}
	saved := map[string][]byte{}
	entries, _ := os.ReadDir(memoryDir(cfg, "default"))
	for _, entry := range entries {
		saved[entry.Name()], _ = os.ReadFile(filepath.Join(memoryDir(cfg, "default"), entry.Name()))
	}
	decoyEvent(t, system, base, "/five")
	system.Stop(context.Background())
	// Put back the files of the save, as if the last write never happened.
	if err := os.RemoveAll(memoryDir(cfg, "default")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(memoryDir(cfg, "default"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range saved {
		if err := os.WriteFile(filepath.Join(memoryDir(cfg, "default"), name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	system, _ = consoleSystem(t, cfg)
	check("after a crash", system, 1)
}

// The demo builds its configuration in code and declares no tenant.
func TestVisitorMemoryWithoutDeclaredTenants(t *testing.T) {
	cfg := consoleConfig(t)
	cfg.Console.Tenants, cfg.Console.LocalTenant = nil, ""
	system, base := consoleSystem(t, cfg)
	decoyEvent(t, system, base, "/undeclared")
	body := callAPI(t, base, "GET", "/api/v1/sources?scope=remembered", "synthetic-viewer", "", nil, "").body
	if !strings.Contains(string(body), `"state":"on"`) || !strings.Contains(string(body), `"source":"127.0.0.1"`) {
		t.Fatalf("%s", body)
	}
}

func TestVisitorMemoryFollowsItsSettings(t *testing.T) {
	seed := func(t *testing.T) *config.Config {
		cfg := consoleConfig(t)
		system, base := consoleSystem(t, cfg)
		decoyEvent(t, system, base, "/remembered")
		system.Stop(context.Background())
		if _, err := os.Stat(filepath.Join(memoryDir(cfg, "default"), "manifest.json")); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	gone := func(t *testing.T, cfg *config.Config) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(memoryDir(cfg, "default")); os.IsNotExist(err) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the summary is still on disk")
	}
	t.Run("off", func(t *testing.T) {
		cfg := seed(t)
		cfg.Console.VisitorMemoryDays = -1
		system, base := consoleSystem(t, cfg)
		gone(t, cfg)
		decoyEvent(t, system, base, "/not-remembered")
		system.Stop(context.Background())
		if status := system.memories["default"].Status(time.Now()); status.State != visitormemory.StateOff || status.Reason != visitormemory.ReasonDisabled {
			t.Fatalf("%+v", status)
		}
		gone(t, cfg)
	})
	t.Run("a dry run deletes and writes nothing", func(t *testing.T) {
		cfg := seed(t)
		before, _ := os.ReadFile(filepath.Join(memoryDir(cfg, "default"), "manifest.json"))
		cfg.Console.VisitorMemoryDays = -1
		system, err := Build(cfg, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := system.StartDryRun(context.Background()); err != nil {
			t.Fatal(err)
		}
		system.Stop(context.Background())
		after, _ := os.ReadFile(filepath.Join(memoryDir(cfg, "default"), "manifest.json"))
		if len(before) == 0 || string(before) != string(after) {
			t.Fatal("changed by a dry run")
		}
	})
	t.Run("encryption", func(t *testing.T) {
		cfg := consoleConfig(t)
		identity, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Storage.Encryption = &config.StorageEncryption{Enabled: true, Recipient: identity.Recipient().String()}
		system, base := consoleSystem(t, cfg)
		decoyEvent(t, system, base, "/encrypted")
		status := system.memories["default"].Status(time.Now())
		if status.State != visitormemory.StateUnsaved || status.Reason != visitormemory.ReasonEncryption || status.Sources != 1 {
			t.Fatalf("%+v", status)
		}
		system.Stop(context.Background())
		gone(t, cfg)
	})
	t.Run("a damaged file does not stop the start", func(t *testing.T) {
		cfg := seed(t)
		path := filepath.Join(memoryDir(cfg, "default"), "manifest.json")
		if err := os.WriteFile(path, []byte(strings.Repeat("x", 100)), 0o600); err != nil {
			t.Fatal(err)
		}
		system, _ := consoleSystem(t, cfg)
		status := system.memories["default"].Status(time.Now())
		if status.State != visitormemory.StateUnsaved || status.Reason != visitormemory.ReasonDamaged || status.Sources != 1 {
			t.Fatalf("%+v", status)
		}
	})
}
