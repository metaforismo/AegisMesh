package config

import (
	"strings"
	"testing"
)

func TestConnectionLimitDefaultsAndValidation(t *testing.T) {
	cases := []struct {
		name, extra, wantErr string
		max, per             int
	}{
		{name: "defaults", max: DefaultHTTPMaxConnections, per: DefaultHTTPMaxConnectionsPerSource},
		{name: "explicit", extra: "max_connections: 100\n    max_connections_per_source: 10", max: 100, per: 10},
		{name: "default per clamps to small max", extra: "max_connections: 8", max: 8, per: 8},
		{name: "per above max", extra: "max_connections: 8\n    max_connections_per_source: 9", wantErr: "exceeds max_connections"},
		{name: "negative", extra: "max_connections: -1", wantErr: "max_connections -1"},
		{name: "above hard cap", extra: "max_connections: 5000", wantErr: "1..4096"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTemp(t, "mesh.yaml", `
api_version: aegismesh.io/v1alpha1
sensors:
  - id: http-one
    kind: http
    listen: "127.0.0.1:8081"
    `+tc.extra+`
    rules:
      - name: catch-all
        path_regex: "^/.*$"
        status: 404
`)
			c, err := Load(p)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := c.Sensors[0]; got.MaxConnections != tc.max || got.MaxConnectionsPerSource != tc.per {
				t.Fatalf("limits = %d/%d, want %d/%d", got.MaxConnections, got.MaxConnectionsPerSource, tc.max, tc.per)
			}
		})
	}
	if max, per := ConnectionLimits(Sensor{Kind: SensorKindSSH}); max != 128 || per != 16 {
		t.Fatalf("ssh programmatic defaults %d/%d", max, per)
	}
	if err := validateConnections(&Sensor{Kind: SensorKindSSH, MaxConnections: 2000}); err == nil {
		t.Fatal("ssh above 1024 accepted")
	}
}
