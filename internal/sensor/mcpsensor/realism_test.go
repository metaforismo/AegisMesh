package mcpsensor

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/metaforismo/aegismesh/internal/config"
	"github.com/metaforismo/aegismesh/internal/observe"
	"github.com/metaforismo/aegismesh/internal/policy"
)

func TestMCPTransportRealism(t *testing.T) {
	_, url := startSensorWithEnforcer(t, mcpCfg(), policy.NewEnforcer(config.Detection{}, observe.NewRegistry()))
	for _, tc := range []struct{ asked, want string }{
		{"2025-03-26", "2025-03-26"}, {"2024-11-05", "2024-11-05"}, {"1999-01-01", "2025-06-18"}, {"", "2025-06-18"},
	} {
		resp, body := rawPost(t, url, "application/json",
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+tc.asked+`"}}`)
		var out struct {
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"result"`
		}
		if json.Unmarshal(body, &out) != nil || out.Result.ProtocolVersion != tc.want {
			t.Fatalf("asked %q: got %s", tc.asked, body)
		}
		if id := resp.Header.Get("Mcp-Session-Id"); len(id) != 32 {
			t.Fatalf("session id %q", id)
		}
	}
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 405 || !strings.Contains(string(b), `"jsonrpc":"2.0"`) || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("GET answered %d %q", resp.StatusCode, b)
	}
	resp, body := rawPost(t, url, "text/xml", "<x/>")
	if resp.StatusCode != 415 || !strings.Contains(string(body), `"code":-32600`) {
		t.Fatalf("415 answered %q", body)
	}
}
