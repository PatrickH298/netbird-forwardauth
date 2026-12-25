package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testCapability = "example.com/cap/services"

var discardLog = slog.New(slog.DiscardHandler)

// fakeTailscaled serves the two LocalAPI calls on a socket, the way
// tailscaled does: whois knows the devices in the map, by address.
func fakeTailscaled(t *testing.T, devices map[string]string) (socket string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET local-tailscaled.sock/localapi/v0/whois", func(w http.ResponseWriter, r *http.Request) {
		answer, ok := devices[r.FormValue("addr")]
		if !ok {
			http.Error(w, "no match for IP:port", http.StatusNotFound)
			return
		}
		io.WriteString(w, answer)
	})
	mux.HandleFunc("GET local-tailscaled.sock/localapi/v0/status", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"BackendState": "Running"}`)
	})
	return serveSocket(t, mux)
}

func serveSocket(t *testing.T, h http.Handler) (socket string) {
	t.Helper()
	socket = filepath.Join(t.TempDir(), "tailscaled.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = listener
	srv.Start()
	t.Cleanup(srv.Close)
	return socket
}

// person is whois's answer for a device with these grants.
func person(login string, grants ...string) string {
	return `{"Node": {"Name": "phone.tailnet.example.com."}, "UserProfile": {"LoginName": "` + login + `"},
		"CapMap": {"` + testCapability + `": [` + strings.Join(grants, ",") + `], "example.com/cap/other": [{"hosts": ["*"]}]}}`
}

func testHandler(socket string, log io.Writer) http.Handler {
	cfg := config{rules: rules{capability: testCapability, domain: "example.com"}}
	return newHandler(cfg, newTailscaled(socket), slog.New(slog.NewTextHandler(log, nil)))
}

func ask(h http.Handler, header http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/auth", nil)
	r.Header = header
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func from(addr, host string) http.Header {
	return http.Header{"X-Forwarded-For": {addr}, "X-Forwarded-Host": {host}}
}

func TestAuth(t *testing.T) {
	socket := fakeTailscaled(t, map[string]string{
		"100.64.0.1":        person("admin", `{"hosts": ["*"]}`),
		"100.64.0.2":        person("user", `{"hosts": ["tv"]}`, `{"hosts": ["Read.Example.com.", "wiki.example.org"]}`),
		"fd7a:115c:a1e0::2": person("user", `{"hosts": ["tv"]}`),
		"100.64.0.3":        person("nobody"),
		"100.64.0.4":        `{"Node": {"Tags": ["tag:tv"]}, "UserProfile": {"LoginName": "tagged-devices"}, "CapMap": null}`,
		"100.64.0.5":        person("typo", `{"hosts": ["*"]}`, `{"host": ["tv"]}`),
		"100.64.0.6":        `not JSON`,
	})
	tests := []struct {
		name   string
		header http.Header
		want   int
	}{
		{"every host", from("100.64.0.1", "vault.example.com"), 200},
		{"short name", from("100.64.0.2", "tv.example.com"), 200},
		{"second grant, other spelling", from("100.64.0.2", "read.example.com"), 200},
		{"full name in another domain", from("100.64.0.2", "wiki.example.org"), 200},
		{"port, case and final dot", from("100.64.0.2", "TV.Example.com.:443"), 200},
		{"IPv6 address", from("fd7a:115c:a1e0::2", "tv.example.com"), 200},
		{"IPv4 address written as IPv6", from("::ffff:100.64.0.2", "tv.example.com"), 200},

		{"host not granted", from("100.64.0.2", "vault.example.com"), 403},
		{"short name in another domain", from("100.64.0.2", "tv.example.org"), 403},
		{"host below a granted one", from("100.64.0.2", "x.tv.example.com"), 403},
		{"granted name as the host itself", from("100.64.0.2", "tv"), 403},
		{"no grants of this capability", from("100.64.0.3", "tv.example.com"), 403},
		{"no capabilities at all", from("100.64.0.4", "tv.example.com"), 403},
		{"address outside the tailnet", from("192.0.2.1", "tv.example.com"), 403},

		{"one unreadable grant", from("100.64.0.5", "tv.example.com"), 500},
		{"unreadable answer", from("100.64.0.6", "tv.example.com"), 503},

		{"no headers", http.Header{}, 400},
		{"no client", http.Header{"X-Forwarded-Host": {"tv.example.com"}}, 400},
		{"no host", http.Header{"X-Forwarded-For": {"100.64.0.1"}}, 400},
		{"empty client", from("", "tv.example.com"), 400},
		{"client is not an address", from("admin", "tv.example.com"), 400},
		{"several clients", from("100.64.0.1, 192.0.2.1", "tv.example.com"), 400},
		{"client header twice", http.Header{"X-Forwarded-For": {"100.64.0.1", "192.0.2.1"}, "X-Forwarded-Host": {"tv.example.com"}}, 400},
		{"host header twice", http.Header{"X-Forwarded-For": {"100.64.0.2"}, "X-Forwarded-Host": {"tv.example.com", "vault.example.com"}}, 400},
		{"empty host", from("100.64.0.1", ""), 400},
		{"wildcard as the host", from("100.64.0.2", "*"), 400},
		{"host with a path", from("100.64.0.1", "tv.example.com/x"), 400},
	}
	h := testHandler(socket, io.Discard)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ask(h, tt.header).Code; got != tt.want {
				t.Errorf("status %d, want %d", got, tt.want)
			}
		})
	}
}

func TestOtherPathsRefuse(t *testing.T) {
	h := testHandler(fakeTailscaled(t, map[string]string{"100.64.0.1": person("admin", `{"hosts": ["*"]}`)}), io.Discard)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header = from("100.64.0.1", "tv.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 404 {
		t.Errorf("status %d, want 404", w.Code)
	}
}

func TestTailscaledFailures(t *testing.T) {
	status := func(code int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, person("admin", `{"hosts": ["*"]}`), code)
		})
	}
	sockets := map[string]string{
		"no socket":      filepath.Join(t.TempDir(), "missing.sock"),
		"access denied":  serveSocket(t, status(403)),
		"internal error": serveSocket(t, status(500)),
		"other success":  serveSocket(t, status(202)),
	}
	for name, socket := range sockets {
		t.Run(name, func(t *testing.T) {
			h := testHandler(socket, io.Discard)
			if got := ask(h, from("100.64.0.1", "tv.example.com")).Code; got != 503 {
				t.Errorf("status %d, want 503", got)
			}
		})
	}
}

func TestLogNamesTheRefused(t *testing.T) {
	var log bytes.Buffer
	h := testHandler(fakeTailscaled(t, map[string]string{"100.64.0.2": person("user", `{"hosts": ["tv"]}`)}), &log)
	ask(h, from("100.64.0.2", "vault.example.com"))
	for _, want := range []string{"client=100.64.0.2", "host=vault.example.com", "owner=user", "device=phone.tailnet.example.com."} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log has no %s: %s", want, log.String())
		}
	}
}

func TestHosts(t *testing.T) {
	tests := []struct {
		grant  string
		domain string
		want   string // joined with spaces, or "" for an error
	}{
		{`{"hosts": ["tv", "a.b"]}`, "example.com", "tv.example.com a.b"},
		{`{"hosts": ["*"]}`, "", "*"},
		{`{"hosts": ["tv"]}`, "", ""},
		{`{"hosts": ["*.example.com"]}`, "example.com", ""},
		{`{"hosts": ["https://tv.example.com"]}`, "example.com", ""},
		{`{"hosts": ["tv:443"]}`, "example.com", ""},
		{`{"hosts": [""]}`, "example.com", ""},
		{`{"hosts": ["tv", 1]}`, "example.com", ""},
		{`{"hosts": "tv"}`, "example.com", ""},
		{`{"hosts": null}`, "example.com", ""},
		{`{"hosts": ["tv"], "paths": ["/public"]}`, "example.com", ""},
		{`{}`, "example.com", ""},
		{`null`, "example.com", ""},
		{`"tv"`, "example.com", ""},
	}
	for _, tt := range tests {
		t.Run(tt.grant, func(t *testing.T) {
			hosts, err := rules{domain: tt.domain}.hosts(json.RawMessage(tt.grant))
			if got := strings.Join(hosts, " "); got != tt.want || (err != nil) != (tt.want == "") {
				t.Errorf("got %q, error %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	capability := "FORWARDAUTH_CAPABILITY=" + testCapability
	cfg, err := loadConfig([]string{"PATH=/bin", capability, "FORWARDAUTH_DOMAIN=Example.com", "FORWARDAUTH_LOG_LEVEL=debug"})
	if err != nil {
		t.Fatal(err)
	}
	want := config{
		listen:   ":8080",
		socket:   "/var/run/tailscale/tailscaled.sock",
		rules:    rules{capability: testCapability, domain: "example.com"},
		cacheTTL: 5 * time.Second,
		logLevel: slog.LevelDebug,
	}
	if cfg != want {
		t.Errorf("got %+v, want %+v", cfg, want)
	}

	for _, environ := range [][]string{
		{},
		{"FORWARDAUTH_CAPABILITY="},
		{"FORWARDAUTH_CAPABILITY=services"},
		{"FORWARDAUTH_CAPABILITY=https://example.com/cap/services"},
		{capability, "FORWARDAUTH_DOMAN=example.com"},
		{capability, "FORWARDAUTH_DOMAIN=*.example.com"},
		{capability, "FORWARDAUTH_LISTEN=8080"},
		{capability, "FORWARDAUTH_SOCKET=tailscaled.sock"},
		{capability, "FORWARDAUTH_LOG_LEVEL=loud"},
		{capability, "FORWARDAUTH_CACHE_TTL=5"},
		{capability, "FORWARDAUTH_CACHE_TTL=-5s"},
	} {
		if _, err := loadConfig(environ); err == nil {
			t.Errorf("%q: no error", environ)
		}
	}
}

func TestHealth(t *testing.T) {
	state := func(answer string) string {
		return serveSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, answer) }))
	}
	tests := map[string]struct {
		socket string
		want   int
	}{
		"running":     {fakeTailscaled(t, nil), 200},
		"needs login": {state(`{"BackendState": "NeedsLogin"}`), 503},
		"no state":    {state(`{}`), 503},
		"no socket":   {filepath.Join(t.TempDir(), "missing.sock"), 503},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			testHandler(tt.socket, io.Discard).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
			if w.Code != tt.want {
				t.Errorf("status %d, want %d", w.Code, tt.want)
			}
		})
	}
}

// The program as the image runs it: the server, its own health check against
// it, and a clean stop.
func TestServe(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := listener.Addr().String()
	listener.Close()
	environ := []string{"FORWARDAUTH_LISTEN=" + listen, "FORWARDAUTH_CAPABILITY=" + testCapability}
	healthcheck := func() int { return run([]string{"healthcheck"}, environ, io.Discard, io.Discard) }

	if got := healthcheck(); got != 1 {
		t.Errorf("healthcheck with nothing running: %d, want 1", got)
	}

	cfg, err := loadConfig(append(environ, "FORWARDAUTH_SOCKET="+fakeTailscaled(t, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { stopped <- serve(ctx, cfg, discardLog) }()
	for deadline := time.Now().Add(5 * time.Second); healthcheck() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not healthy within 5 s")
		}
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Errorf("stopped with %v", err)
	}
}

func TestArguments(t *testing.T) {
	var out bytes.Buffer
	if got := run([]string{"--version"}, nil, &out, io.Discard); got != 0 || out.String() != "tailscale-forwardauth "+version+"\n" {
		t.Errorf("--version: %d, %q", got, out.String())
	}
	for _, args := range [][]string{{"serve"}, {"healthcheck", "now"}, {}} {
		if got := run(args, nil, io.Discard, io.Discard); got != 2 {
			t.Errorf("%q without settings: %d, want 2", args, got)
		}
	}
}
