package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalOnlyGuard(t *testing.T) {
	h := localOnly(47656, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	cases := []struct {
		name, method, host, origin, site, ctype string
		want                                    int
	}{
		{"UI page load", "GET", "127.0.0.1:47656", "", "none", "", 200},
		{"UI fetch", "POST", "127.0.0.1:47656", "http://127.0.0.1:47656", "same-origin", "application/json", 200},
		{"localhost alias", "GET", "localhost:47656", "", "", "", 200},
		{"build.ps1 / curl (no browser headers)", "POST", "127.0.0.1:47656", "", "", "application/json", 200},
		{"DNS rebinding", "GET", "evil.example:47656", "", "", "", 403},
		{"cross-site fetch", "POST", "127.0.0.1:47656", "https://evil.example", "cross-site", "application/json", 403},
		{"cross-site form post", "POST", "127.0.0.1:47656", "", "cross-site", "text/plain", 403},
		{"no-cors text/plain from a page", "POST", "127.0.0.1:47656", "null", "", "text/plain", 403},
		{"non-JSON POST", "POST", "127.0.0.1:47656", "", "", "application/x-www-form-urlencoded", 415},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "/api/open", strings.NewReader("{}"))
		r.Host = c.host
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		if c.ctype != "" {
			r.Header.Set("Content-Type", c.ctype)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: must not send CORS headers", c.name)
		}
	}
}
