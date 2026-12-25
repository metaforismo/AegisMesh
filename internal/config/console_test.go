package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestConsoleConfig(t *testing.T) {
	for _, testCase := range []struct {
		name, block string
		bad         bool
	}{
		{
			name:  "defaults",
			block: "",
			bad:   false,
		},
		{
			name:  "enabled empty",
			block: "console:\n  enabled: true",
			bad:   true,
		},
		{
			name:  "unknown",
			block: "console:\n  typo: true",
			bad:   true,
		},
		{
			name:  "ttl low",
			block: "console:\n  session_ttl_seconds: 59",
			bad:   true,
		},
		{
			name:  "ttl high",
			block: "console:\n  session_ttl_seconds: 86401",
			bad:   true,
		},
		{
			name:  "idle disabled",
			block: "console:\n  session_idle_seconds: 0",
			bad:   false,
		},
		{
			name:  "idle minimum",
			block: "console:\n  session_idle_seconds: 300",
			bad:   false,
		},
		{
			name:  "idle maximum",
			block: "console:\n  session_idle_seconds: 86400",
			bad:   false,
		},
		{
			name:  "idle low",
			block: "console:\n  session_idle_seconds: 299",
			bad:   true,
		},
		{
			name:  "idle high",
			block: "console:\n  session_idle_seconds: 86401",
			bad:   true,
		},
		{
			name:  "idle negative",
			block: "console:\n  session_idle_seconds: -1",
			bad:   true,
		},
		{
			name:  "capacity low",
			block: "console:\n  index_max_events: 999",
			bad:   true,
		},
		{
			name:  "capacity high",
			block: "console:\n  index_max_events: 500001",
			bad:   true,
		},
		{name: "visitor memory off", block: "console:\n  visitor_memory_days: -1"},
		{name: "visitor memory longest", block: "console:\n  visitor_memory_days: 3650"},
		{name: "visitor memory too long", block: "console:\n  visitor_memory_days: 3651", bad: true},
		{name: "visitor memory negative", block: "console:\n  visitor_memory_days: -2", bad: true},
		{name: "visitor memory not a number", block: "console:\n  visitor_memory_days: forever", bad: true},
		{name: "case evidence off", block: "console:\n  case_evidence_max_bytes: -1"},
		{name: "case evidence smallest", block: "console:\n  case_evidence_max_bytes: 1048576"},
		{name: "case evidence too small", block: "console:\n  case_evidence_max_bytes: 1048575", bad: true},
		{name: "case evidence negative", block: "console:\n  case_evidence_max_bytes: -2", bad: true},
		{name: "case evidence too large", block: "console:\n  case_evidence_max_bytes: 1099511627777", bad: true},
		{
			name:  "cert only",
			block: "console:\n  tls_cert_file: cert.pem",
			bad:   true,
		},
		{
			name:  "key only",
			block: "console:\n  tls_key_file: key.pem",
			bad:   true,
		},
		{
			name:  "bad digest",
			block: "console:\n  operators: [{name: alice, role: admin, token_sha256: abc}]",
			bad:   true,
		},
		{
			name:  "bad role",
			block: "console:\n  operators: [{name: alice, role: root, token_sha256: '" + strings.Repeat("a", 64) + "'}]",
			bad:   true,
		},
		{
			name:  "bad name",
			block: "console:\n  operators: [{name: '../alice', role: admin, token_sha256: '" + strings.Repeat("a", 64) + "'}]",
			bad:   true,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			cfg, err := Load(writeTemp(t, "mesh.yaml", minimalValid+"\n"+testCase.block))
			if (err != nil) != testCase.bad {
				t.Fatalf("error=%v", err)
			}
			if testCase.name == "idle disabled" && cfg.Console.IdleSeconds() != 0 {
				t.Fatalf("explicit 0 must disable the idle timeout, got %d", cfg.Console.IdleSeconds())
			}
			if testCase.name == "defaults" &&
				(cfg.Console.Enabled ||
					cfg.Console.Listen != "127.0.0.1:9120" ||
					cfg.Console.SessionTTLSeconds != 3600 ||
					cfg.Console.IdleSeconds() != DefaultSessionIdleSeconds ||
					cfg.Console.IndexMaxEvents != 50000 ||
					cfg.Console.CaseEvidenceMaxBytes != 256<<20 ||
					cfg.ConsoleStateDir() != filepath.Join(cfg.Runtime.DataDir, "console")) {
				t.Fatalf("defaults: %+v", cfg.Console)
			}
		})
	}

	cfg, err := Load(writeTemp(t, "mesh.yaml", minimalValid))
	if err != nil {
		t.Fatal(err)
	}

	cfg.Console.Enabled = true
	cfg.Console.Operators = []Operator{{
		Name:        "alice",
		Role:        "admin",
		TokenSHA256: strings.Repeat("a", 64),
	}}
	for _, testCase := range []struct {
		listen          string
		public, tls, ok bool
	}{
		{
			listen: "127.0.0.1:0",
			public: false,
			tls:    false,
			ok:     true,
		},
		{
			listen: "[::1]:9120",
			public: false,
			tls:    false,
			ok:     true,
		},
		{
			listen: "0.0.0.0:9120",
			public: false,
			tls:    false,
			ok:     false,
		},
		{
			listen: "0.0.0.0:9120",
			public: true,
			tls:    false,
			ok:     false,
		},
		{
			listen: "0.0.0.0:9120",
			public: true,
			tls:    true,
			ok:     true,
		},
		{
			listen: ":9120",
			public: true,
			tls:    false,
			ok:     false,
		},
		{
			listen: ":9120",
			public: false,
			tls:    true,
			ok:     false,
		},
		{
			listen: ":9120",
			public: true,
			tls:    true,
			ok:     true,
		},
		{
			listen: "localhost:80",
			public: false,
			tls:    false,
			ok:     false,
		},
	} {
		cfg.Console.Listen = testCase.listen
		cfg.Security.AllowPublicBind = testCase.public
		cfg.Console.TLSCertFile = ""
		cfg.Console.TLSKeyFile = ""
		if testCase.tls {
			cfg.Console.TLSCertFile = "cert.pem"
			cfg.Console.TLSKeyFile = "key.pem"
		}
		if err := cfg.Validate(); (err == nil) != testCase.ok {
			t.Errorf("%+v: %v", testCase, err)
		}
	}

	cfg.Console.Listen = "127.0.0.1:9120"
	cfg.Console.Operators = append(cfg.Console.Operators, cfg.Console.Operators[0])
	if cfg.Validate() == nil {
		t.Fatal("duplicate operator accepted")
	}
}

func TestConsoleEnvOverrides(t *testing.T) {
	t.Setenv("AEGISMESH_CONSOLE_LISTEN", "127.0.0.1:9999")
	t.Setenv("AEGISMESH_CONSOLE_ENABLED", "false")
	cfg, err := Load(writeTemp(t, "mesh.yaml", minimalValid))
	if err != nil || cfg.Console.Listen != "127.0.0.1:9999" || cfg.Console.Enabled {
		t.Fatalf("%+v %v", cfg, err)
	}

	t.Setenv("AEGISMESH_CONSOLE_ENABLED", "yesplease")
	if _, err = Load(writeTemp(t, "mesh.yaml", minimalValid)); err == nil {
		t.Fatal("invalid env accepted")
	}
}

func TestConsolePathAndOperatorLimits(t *testing.T) {
	cfg, err := Load(writeTemp(t, "mesh.yaml", minimalValid+"\nconsole:\n  state_dir: notes\n"+
		"  tls_cert_file: cert.pem\n  tls_key_file: key.pem\n"))
	if err != nil {
		t.Fatal(err)
	}

	base := filepath.Dir(cfg.SourcePath)
	if cfg.ConsoleStateDir() != filepath.Join(base, "notes") ||
		cfg.Console.TLSCertFile != filepath.Join(base, "cert.pem") ||
		cfg.Console.TLSKeyFile != filepath.Join(base, "key.pem") {
		t.Fatal("relative path resolution", cfg.Console)
	}

	cfg.Console.StateDir = filepath.Join(base, "absolute")
	if cfg.ConsoleStateDir() != cfg.Console.StateDir {
		t.Fatal("absolute state path changed")
	}

	cfg.Console.Operators = []Operator{
		{
			Name:        "alice",
			Role:        "admin",
			TokenSHA256: strings.Repeat("a", 64),
		},
		{
			Name:        "carol",
			Role:        "viewer",
			TokenSHA256: strings.Repeat("a", 64),
		},
	}

	if cfg.Validate() == nil {
		t.Fatal("duplicate digests accepted")
	}

	cfg.Console.Operators = make([]Operator, 33)
	if cfg.Validate() == nil {
		t.Fatal("operator count limit")
	}
}

func TestSettingSources(t *testing.T) {
	t.Setenv("AEGISMESH_CONSOLE_LISTEN", "127.0.0.1:9333")
	cfg, err := Load(writeTemp(t, "mesh.yaml", minimalValid+"\nconsole:\n  session_ttl_seconds: 600\n  session_idle_seconds: 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"console.session_ttl_seconds":  SourceConfig,
		"console.session_idle_seconds": SourceConfig,
		"console.listen":               SourceEnv,
		"console.index_max_events":     SourceDefault,
		"console.oidc.enabled":         SourceDefault,
	} {
		if got := cfg.Sources[key]; got != want {
			t.Errorf("%s source = %q; want %q", key, got, want)
		}
	}
	if len(cfg.Sources) != len(SettingSourceKeys) {
		t.Fatalf("sources = %d keys; want %d", len(cfg.Sources), len(SettingSourceKeys))
	}
}

func TestConsoleRound6Fields(t *testing.T) {
	for _, testCase := range []struct {
		name, block string
		bad         bool
	}{
		{"editing console", "console:\n  settings_editing: console", false},
		{"editing off", "console:\n  settings_editing: \"off\"", false},
		{"editing unknown", "console:\n  settings_editing: file", true},
		{"key max 1", "console:\n  key_max_days: 1", false},
		{"key max 365", "console:\n  key_max_days: 365", false},
		{"key max 366", "console:\n  key_max_days: 366", true},
		{"key max negative", "console:\n  key_max_days: -1", true},
		{"key default within", "console:\n  key_max_days: 30\n  key_default_days: 30", false},
		{"key default above max", "console:\n  key_max_days: 30\n  key_default_days: 31", true},
		{"key default negative", "console:\n  key_default_days: -5", true},
		{"banner multiline", "console:\n  sign_in_banner: \"Authorized use only.\\nActivity is logged.\"", false},
		{"banner too long", "console:\n  sign_in_banner: \"" + strings.Repeat("b", 501) + "\"", true},
		{"banner control", "console:\n  sign_in_banner: \"bell\\u0007\"", true},
		{"banner padded", "console:\n  sign_in_banner: \" padded\"", true},
		{"organization", "console:\n  organization_name: \"Example SOC\"", false},
		{"organization newline", "console:\n  organization_name: \"a\\nb\"", true},
		{"organization too long", "console:\n  organization_name: \"" + strings.Repeat("o", 81) + "\"", true},
		{"window 7d", "console:\n  default_window: 7d", false},
		{"window bad", "console:\n  default_window: 30d", true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := Load(writeTemp(t, "mesh.yaml", minimalValid+"\n"+testCase.block))
			if (err != nil) != testCase.bad {
				t.Fatalf("error=%v", err)
			}
		})
	}
	cfg, err := Load(writeTemp(t, "mesh.yaml", minimalValid))
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Console; c.SettingsEditing != SettingsEditingOff || c.KeyMaxDays != 365 || c.KeyDefaultDays != 90 ||
		c.DefaultWindow != "24h" || c.SignInBanner != "" || c.OrganizationName != "" {
		t.Fatalf("round-6 defaults: %+v", c)
	}
	cfg, err = Load(writeTemp(t, "mesh.yaml", minimalValid+"\nconsole:\n  key_max_days: 30\n"))
	if err != nil || cfg.Console.KeyDefaultDays != 30 {
		t.Fatalf("default days follow a lower maximum: %v %d", err, cfg.Console.KeyDefaultDays)
	}
	if cfg.Sources["console.key_max_days"] != SourceConfig || cfg.Sources["console.settings_editing"] != SourceDefault {
		t.Fatalf("provenance: %v", cfg.Sources)
	}
}

// The summary of visitors follows the operator's own age limit for evidence
// unless told otherwise, so an upgrade never keeps an address longer.
func TestVisitorMemoryDays(t *testing.T) {
	for _, test := range []struct{ memory, evidence, want int }{
		{0, 7, 7}, {0, 365, 365}, {0, 0, defaultMaxAgeDays}, {-1, 7, 0}, {90, 7, 90}, {3, 30, 3},
	} {
		c := &Config{Console: Console{VisitorMemoryDays: test.memory}}
		c.Storage.Retention.MaxAgeDays = test.evidence
		if got := c.VisitorMemoryDays(); got != test.want {
			t.Errorf("%+v: %d", test, got)
		}
	}
}
