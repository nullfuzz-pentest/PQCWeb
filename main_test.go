package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCleanURLs(t *testing.T) {
	got, err := cleanURLs([]string{"\ufeffurl", "# nota", "", " a.com ", "a.com", `"b.com"`})
	if err != nil || !slices.Equal(got, []string{"a.com", "b.com"}) {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := cleanURLs([]string{"url"}); err == nil {
		t.Fatal("una lista vacía debe fallar")
	}
}

func TestParseTarget(t *testing.T) {
	for raw, want := range map[string]string{
		"example.com":                "example.com:443",
		"https://example.com:8443/x": "example.com:8443",
		"http://10.0.0.1:8080":       "10.0.0.1:443",
		"[2001:db8::1]:444":          "[2001:db8::1]:444",
	} {
		host, port, err := parseTarget(raw)
		if err != nil || net.JoinHostPort(host, port) != want {
			t.Errorf("%s: %s:%s %v", raw, host, port, err)
		}
	}
	for _, raw := range []string{"https://", "a.com:70000", "ñandú.cl"} {
		if _, _, err := parseTarget(raw); err == nil {
			t.Errorf("%s debe fallar", raw)
		}
	}
}

// Servidores TLS locales de Go con grupos conocidos.
func TestCheck(t *testing.T) {
	cases := map[string]struct {
		config *tls.Config
		status string
		groups []string
	}{
		"híbrido":  {&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}, statusPQC, []string{"X25519MLKEM768"}},
		"clásico":  {&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, statusNoPQC, []string{}},
		"solo 1.2": {&tls.Config{MaxVersion: tls.VersionTLS12}, statusNoTLS13, []string{}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			server.TLS = c.config
			server.StartTLS()
			defer server.Close()

			got := Check(t.Context(), server.URL, 3*time.Second)
			if got.Status != c.status || !slices.Equal(got.Groups, c.groups) || got.Signature == "" {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestGuard(t *testing.T) {
	handler := newHandler(8000)
	for _, c := range []struct {
		host, kind string
		want       int
	}{
		{"127.0.0.1:8000", "application/json", http.StatusCreated},
		{"evil.example:8000", "application/json", http.StatusForbidden},
		{"127.0.0.1:8000", "text/plain", http.StatusUnsupportedMediaType},
	} {
		request := httptest.NewRequest("POST", "/api/jobs", strings.NewReader(`{"urls":["https://"]}`))
		request.Host = c.host
		request.Header.Set("Content-Type", c.kind)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != c.want {
			t.Errorf("%s %s: %d, quería %d", c.host, c.kind, response.Code, c.want)
		}
	}
}
