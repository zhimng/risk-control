package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestConsoleRejectsOtherLocalPages sends requests as a browser would from a page served by
// another program on this machine. Cookies ignore ports, so such a page carries the session.
func TestConsoleRejectsOtherLocalPages(t *testing.T) {
	const toggle, status = "/api/shim/toggle", "/api/shim/status"
	cases := []struct {
		name        string
		method      string
		path        string
		host        string
		origin      string
		fetchSite   string
		contentType string
		want        int
	}{
		{"console page", "POST", toggle, "localhost:8787", "http://localhost:8787", "same-origin", "application/json", 200},
		{"console page on 127.0.0.1", "POST", toggle, "127.0.0.1:8787", "http://127.0.0.1:8787", "same-origin", "application/json; charset=utf-8", 200},
		{"console page on ipv6", "POST", toggle, "[::1]:8787", "http://[::1]:8787", "same-origin", "application/json", 200},
		{"command line client", "POST", toggle, "127.0.0.1:8787", "", "", "application/json", 200},
		{"console page reading", "GET", status, "localhost:8787", "", "same-origin", "", 200},
		{"typed address", "GET", status, "localhost:8787", "", "none", "", 200},

		{"other port", "POST", toggle, "localhost:8787", "http://localhost:3000", "same-site", "application/json", 403},
		{"other port, old browser", "POST", toggle, "localhost:8787", "http://localhost:3000", "", "application/json", 403},
		{"default port", "POST", toggle, "localhost:8787", "http://localhost", "", "application/json", 403},
		{"other loopback name", "POST", toggle, "127.0.0.1:8787", "http://localhost:8787", "", "application/json", 403},
		{"https page", "POST", toggle, "localhost:8787", "https://localhost:8787", "", "application/json", 403},
		{"no origin but same-site", "POST", toggle, "localhost:8787", "", "same-site", "application/json", 403},
		{"other port reading", "GET", status, "localhost:8787", "", "same-site", "", 403},
		{"foreign site reading", "GET", status, "localhost:8787", "", "cross-site", "", 403},
		{"plain text body", "POST", toggle, "localhost:8787", "", "", "text/plain", 415},
		{"form body", "POST", toggle, "localhost:8787", "", "", "application/x-www-form-urlencoded", 415},
		{"no content type", "POST", toggle, "localhost:8787", "", "", "", 415},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			backend := newPhase2MockBackend()
			srv, err := New(Config{Addr: "127.0.0.1:0"}, backend)
			if err != nil {
				t.Fatal(err)
			}
			backend.shim.Enabled = true

			body := ""
			if tc.method == "POST" {
				body = `{"enabled":false}`
			}
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(body))
			req.Host = tc.host
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: srv.cookieVal})
			for name, value := range map[string]string{"Origin": tc.origin, "Sec-Fetch-Site": tc.fetchSite, "Content-Type": tc.contentType} {
				if value != "" {
					req.Header.Set(name, value)
				}
			}
			rec := httptest.NewRecorder()
			srv.httpServer.Handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
			if tc.want != http.StatusOK && !backend.shim.Enabled {
				t.Fatal("rejected request still switched interception off")
			}
		})
	}
}

// The access link printed by "riskctl ui" may be opened from any page or application.
func TestAccessLinkOpensFromElsewhere(t *testing.T) {
	srv, err := New(Config{Addr: "127.0.0.1:0", Token: "tok"}, newMockBackend())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/?token=tok", nil)
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	srv.httpServer.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("status = %d, cookies = %v", rec.Code, rec.Result().Cookies())
	}
}
