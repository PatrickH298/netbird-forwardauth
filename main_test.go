package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var discardLog = slog.New(slog.DiscardHandler)

// testHandler answers for the devices of testPeers by testPolicies.
func testHandler(t *testing.T, log io.Writer) http.Handler {
	t.Helper()
	url, _ := fakeNetbird(t)
	devices := newNetbird(url, write(t, "secret\n"), "example.com", discardLog)
	devices.refresh(t.Context())
	return newHandler(devices, slog.New(slog.NewTextHandler(log, nil)))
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
	tests := []struct {
		name   string
		header http.Header
		want   int
	}{
		{"every host", from("100.90.0.2", "vault.example.com"), 200},
		{"short name", from("100.90.0.1", "tv.example.com"), 200},
		{"other spelling", from("100.90.0.1", "read.example.com"), 200},
		{"full name in another domain", from("100.90.0.1", "wiki.example.org"), 200},
		{"port, case and final dot", from("100.90.0.1", "TV.Example.com.:443"), 200},
		{"IPv6 address", from("fd00::1", "tv.example.com"), 200},
		{"IPv4 address written as IPv6", from("::ffff:100.90.0.1", "tv.example.com"), 200},

		{"host not in the rule", from("100.90.0.1", "vault.example.com"), 403},
		{"short name in another domain", from("100.90.0.1", "tv.example.org"), 403},
		{"host below an allowed one", from("100.90.0.1", "x.tv.example.com"), 403},
		{"allowed name as the host itself", from("100.90.0.1", "tv"), 403},
		{"rule for one device", from("100.90.0.5", "tv.example.com"), 200},
		{"host not in the rule for one device", from("100.90.0.5", "read.example.com"), 403},
		{"only a destination of the rule", from("100.90.0.3", "tv.example.com"), 403},
		{"policy off", from("100.90.0.1", "off.example.com"), 403},
		{"policy that drops", from("100.90.0.1", "drop.example.com"), 403},
		{"policy with posture checks", from("100.90.0.1", "posture.example.com"), 403},
		{"policy with a mistake", from("100.90.0.1", "mistake.example.com"), 403},
		{"source that is no device", from("100.90.0.1", "subnet.example.com"), 403},
		{"in no group", from("100.90.0.4", "tv.example.com"), 403},
		{"address outside the network", from("192.0.2.1", "tv.example.com"), 403},

		{"no headers", http.Header{}, 400},
		{"no client", http.Header{"X-Forwarded-Host": {"tv.example.com"}}, 400},
		{"no host", http.Header{"X-Forwarded-For": {"100.90.0.2"}}, 400},
		{"empty client", from("", "tv.example.com"), 400},
		{"client is not an address", from("admin", "tv.example.com"), 400},
		{"several clients", from("100.90.0.2, 192.0.2.1", "tv.example.com"), 400},
		{"client header twice", http.Header{"X-Forwarded-For": {"100.90.0.2", "192.0.2.1"}, "X-Forwarded-Host": {"tv.example.com"}}, 400},
		{"host header twice", http.Header{"X-Forwarded-For": {"100.90.0.1"}, "X-Forwarded-Host": {"tv.example.com", "vault.example.com"}}, 400},
		{"empty host", from("100.90.0.2", ""), 400},
		{"wildcard as the host", from("100.90.0.1", "*"), 400},
		{"host with a path", from("100.90.0.2", "tv.example.com/x"), 400},
	}
	h := testHandler(t, io.Discard)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ask(h, tt.header).Code; got != tt.want {
				t.Errorf("status %d, want %d", got, tt.want)
			}
		})
	}
}

func TestOtherPathsRefuse(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header = from("100.90.0.2", "tv.example.com")
	w := httptest.NewRecorder()
	testHandler(t, io.Discard).ServeHTTP(w, r)
	if w.Code != 404 {
		t.Errorf("status %d, want 404", w.Code)
	}
}

func TestLogNamesTheRefused(t *testing.T) {
	var log bytes.Buffer
	ask(testHandler(t, &log), from("100.90.0.1", "vault.example.com"))
	for _, want := range []string{"client=100.90.0.1", "host=vault.example.com", "owner=u1", "device=phone", "family"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log has no %s: %s", want, log.String())
		}
	}
}

func TestServices(t *testing.T) {
	tests := []struct {
		description string
		domain      string
		want        string // joined with spaces
		wrong       bool
	}{
		{"services: tv, a.b", "example.com", "tv.example.com a.b", false},
		{"services:tv read,,wiki", "example.com", "tv.example.com read.example.com wiki.example.com", false},
		{"For the family.\r\n  Services: TV\r\nservices: read\nAsk before changing it.", "example.com", "tv.example.com read.example.com", false},
		{"services: *", "", "*", false},
		{"", "example.com", "", false},
		{"opens some services", "example.com", "", false},
		{"services: tv", "", "", true},
		{"services:", "example.com", "", true},
		{"services: ,", "example.com", "", true},
		{"services: *.example.com", "example.com", "", true},
		{"services: https://tv.example.com", "example.com", "", true},
		{"services: tv:443", "example.com", "", true},
		{"services: read\nservices: tv;music", "example.com", "", true},
		{"For the family. services: tv", "example.com", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := services(tt.description, tt.domain)
			if got := strings.Join(got, " "); got != tt.want || (err != nil) != tt.wrong {
				t.Errorf("got %q, error %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	const url = "https://netbird.example.com"
	environ := testEnviron(t, url+"/")
	cfg, err := loadConfig(append(environ[:len(environ):len(environ)], "PATH=/bin", "FORWARDAUTH_LOG_LEVEL=debug"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.listen != ":8080" || cfg.url != url || cfg.domain != "example.com" || cfg.logLevel != slog.LevelDebug {
		t.Errorf("got %+v", cfg)
	}

	// All but the domain is required.
	for i := range environ[:2] {
		if _, err := loadConfig(append(environ[:i:i], environ[i+1:]...)); err == nil {
			t.Errorf("without %s: no error", environ[i])
		}
	}
	for _, wrong := range []string{"DOMAN=example.com", "DOMAIN=*.example.com", "LISTEN=8080", "LOG_LEVEL=loud", "RULES_FILE=/rules.json"} {
		if _, err := loadConfig(append(environ[:len(environ):len(environ)], "FORWARDAUTH_"+wrong)); err == nil {
			t.Errorf("with %s: no error", wrong)
		}
	}
	for _, url := range []string{"", "netbird.example.com", "ftp://x", "https://x/api", "https://user@x"} {
		if _, err := loadConfig(testEnviron(t, url)); err == nil {
			t.Errorf("url %q: no error", url)
		}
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
	url, answers := fakeNetbird(t)
	environ := append(testEnviron(t, url), "FORWARDAUTH_LISTEN="+listen)
	healthcheck := func() int { return run([]string{"healthcheck"}, environ, io.Discard, io.Discard) }

	if got := healthcheck(); got != 1 {
		t.Errorf("healthcheck with nothing running: %d, want 1", got)
	}

	cfg, err := loadConfig(environ)
	if err != nil {
		t.Fatal(err)
	}
	start := func() (stop func()) {
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan error, 1)
		go func() { stopped <- serve(ctx, cfg, discardLog) }()
		return func() {
			cancel()
			if err := <-stopped; err != nil {
				t.Errorf("stopped with %v", err)
			}
		}
	}

	stop := start()
	for deadline := time.Now().Add(5 * time.Second); healthcheck() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not healthy within 5 s")
		}
	}
	stop()

	answers.Store("/api/policies", "down")
	stop = start()
	defer stop()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if resp, err := http.Get("http://" + listen + "/healthz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode != 503 {
				t.Errorf("health without a list of devices: status %d, want 503", resp.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no answer within 5 s")
		}
	}
}

func TestArguments(t *testing.T) {
	var out bytes.Buffer
	if got := run([]string{"--version"}, nil, &out, io.Discard); got != 0 || out.String() != "netbird-forwardauth "+version+"\n" {
		t.Errorf("--version: %d, %q", got, out.String())
	}
	for _, args := range [][]string{{"serve"}, {"healthcheck", "now"}, {}} {
		if got := run(args, nil, io.Discard, io.Discard); got != 2 {
			t.Errorf("%q without settings: %d, want 2", args, got)
		}
	}
}
