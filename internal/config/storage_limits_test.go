package config

import (
	"strings"
	"testing"
)

func TestStorageWatermarkAndByteCap(t *testing.T) {
	c, err := Load(writeTemp(t, "mesh.yaml", minimalValid))
	if err != nil {
		t.Fatal(err)
	}
	if c.Storage.MinFreeBytes != DefaultMinFreeBytes || c.Storage.Retention.MaxBytes != 0 {
		t.Fatalf("defaults: min_free=%d max_bytes=%d", c.Storage.MinFreeBytes, c.Storage.Retention.MaxBytes)
	}
	for _, tc := range []struct{ yaml, wantErr string }{
		{"storage:\n  min_free_bytes: -1\n", ""},
		{"storage:\n  min_free_bytes: -2\n", "storage.min_free_bytes"},
		{"storage:\n  retention:\n    max_bytes: 1048576\n", "storage.retention.max_bytes"},
		{"storage:\n  retention:\n    max_bytes: 1073741824\n", ""},
	} {
		_, err := Load(writeTemp(t, "mesh.yaml", minimalValid+tc.yaml))
		if (tc.wantErr == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%q: err = %v, want %q", tc.yaml, err, tc.wantErr)
		}
	}
}

func TestSyncHighValueDecodes(t *testing.T) {
	c, err := Load(writeTemp(t, "mesh.yaml", minimalValid+"storage:\n  sync_high_value: true\n"))
	if err != nil || !c.Storage.SyncHighValue {
		t.Fatalf("sync_high_value not decoded: %v", err)
	}
	if _, err := Load(writeTemp(t, "mesh.yaml", minimalValid+"storage:\n  sync_high_value: maybe\n")); err == nil {
		t.Fatal("non-boolean accepted")
	}
}
