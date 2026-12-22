package console_test

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/metaforismo/aegismesh/internal/console"
)

func TestStaticManifestAndHeaders(t *testing.T) {
	harness := newConsoleHarness(t, nil)
	cases := []struct {
		path        string
		status      int
		contentType string
		cache       string
	}{
		{
			path:        "/",
			status:      200,
			contentType: "text/html",
			cache:       "no-store",
		},
		{
			path:        "/assets/app.js",
			status:      200,
			contentType: "javascript",
			cache:       "no-cache",
		},
		{
			path:        "/assets/style.css",
			status:      200,
			contentType: "text/css",
			cache:       "no-cache",
		},
		{
			path:        "/index.html",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/assets/",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/missing",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/../secret",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/assets/../app.js",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/%2e%2e/secret",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/nested/",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/nested/index.html",
			status:      404,
			contentType: "application/json",
		},
		{
			path:        "/api/v1/session",
			status:      401,
			contentType: "application/json",
			cache:       "no-store",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.path, func(t *testing.T) {
			response := harness.request(t, apiRequest{
				method: "GET",
				path:   testCase.path,
			})
			requireStatus(t, response, testCase.status)
			if !strings.Contains(response.header.Get("Content-Type"), testCase.contentType) {
				t.Fatalf("content type: %v", response.header)
			}
			if !strings.Contains(response.header.Get("Cache-Control"), testCase.cache) {
				t.Fatalf("cache policy: %v", response.header)
			}
			for header, want := range map[string]string{
				"Content-Security-Policy": console.CSP,
				"Referrer-Policy":         "no-referrer",
				"X-Content-Type-Options":  "nosniff",
				"X-Frame-Options":         "DENY",
			} {
				if response.header.Get(header) != want {
					t.Fatalf("%s = %q", header, response.header.Get(header))
				}
			}
		})
	}
}

// A host without a mime.types entry for .woff2 must still serve fonts as
// fonts (the browser refuses anything else under nosniff), and never spend a
// second compression on them.
func TestFontAssetsAreServedAsFontsAndNotCompressed(t *testing.T) {
	font := bytes.Repeat([]byte("wOF2 synthetic "), 200) // compressible on purpose
	h := newConsoleHarness(t, func(opts *console.Options) {
		opts.UI = fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}, "assets/fonts/a.woff2": {Data: font}}
	})
	request, err := http.NewRequest("GET", h.base+"/assets/fonts/a.woff2", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept-Encoding", "gzip")
	response, err := h.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got := response.Header.Get("Content-Type"); response.StatusCode != 200 || got != "font/woff2" {
		t.Fatalf("status %d, Content-Type %q, want font/woff2", response.StatusCode, got)
	}
	if got := response.Header.Get("Content-Encoding"); got != "" || !bytes.Equal(body, font) {
		t.Fatalf("font re-encoded: Content-Encoding %q, %d bytes of %d", got, len(body), len(font))
	}
}
