package config

import (
	"strings"
	"testing"
)

// Wire-visible defaults must never name the product: a decoy that says
// "AegisMesh" in its banner, Server header or serverInfo is fingerprinted.
func TestPersonaDefaultsNeverNameProduct(t *testing.T) {
	p := writeTemp(t, "mesh.yaml", `
api_version: aegismesh.io/v1alpha1
sensors:
  - id: http-one
    kind: http
    listen: "127.0.0.1:8081"
    rules:
      - name: catch-all
        path_regex: "^/.*$"
        status: 404
  - id: mcp-one
    kind: mcp
    listen: "127.0.0.1:8082"
    path: /mcp
    tools:
      - name: t
        description: d
        result_json: '{}'
  - id: ssh-one
    kind: ssh
    listen: "127.0.0.1:2222"
`)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	wire := []string{c.Sensors[0].Persona.ServerHeader, c.Sensors[1].ServerName, c.Sensors[1].ServerVer, c.Sensors[2].SSH.ServerVersion}
	for _, v := range wire {
		if strings.Contains(strings.ToLower(v), "aegis") {
			t.Fatalf("wire-visible default %q names the product", v)
		}
	}
	if !strings.HasPrefix(c.Sensors[2].SSH.ServerVersion, "SSH-2.0-") {
		t.Fatalf("ssh default %q", c.Sensors[2].SSH.ServerVersion)
	}
}
