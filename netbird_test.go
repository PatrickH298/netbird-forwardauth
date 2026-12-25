package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testPeers = `[
	{"name": "phone", "ip": "100.90.0.1", "ipv6": "fd00::1", "user_id": "u1", "groups": [{"id": "a", "name": "All"}, {"id": "b", "name": "family"}]},
	{"name": "laptop", "ip": "100.90.0.2", "groups": [{"name": "family"}, {"name": "admins"}]},
	{"name": "camera", "ip": "100.90.0.3", "groups": [{"name": "All"}]},
	{"name": "new", "ip": "100.90.0.4", "groups": null}
]`

func write(t *testing.T, content string) (file string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func netbirdEnviron(t *testing.T, url, rules string) []string {
	return []string{
		"FORWARDAUTH_NETBIRD_URL=" + url,
		"FORWARDAUTH_NETBIRD_TOKEN_FILE=" + write(t, "secret\n"),
		"FORWARDAUTH_NETBIRD_RULES_FILE=" + write(t, rules),
		"FORWARDAUTH_DOMAIN=example.com",
	}
}

// fakeNetbird answers like the server, with the answer that can be changed.
func fakeNetbird(t *testing.T) (url string, answer *atomic.Value) {
	answer = new(atomic.Value)
	answer.Store(testPeers)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/peers" || r.Header.Get("Authorization") != "Token secret" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		if answer.Load() == "down" {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		io.WriteString(w, answer.Load().(string))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, answer
}

func TestNetbird(t *testing.T) {
	url, answer := fakeNetbird(t)
	cfg, err := loadConfig(netbirdEnviron(t, url+"/", `{"family": {"hosts": ["tv"]}, "admins": {"hosts": ["*"]}, "not there": {"hosts": ["tv"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	now := time.Now()
	n := newNetbird(*cfg.netbird, slog.New(slog.NewTextHandler(&log, nil)))
	n.now = func() time.Time { return now }
	h := newHandler(cfg, n, discardLog)
	expect := func(when, addr, host string, want int) {
		t.Helper()
		if got := ask(h, from(addr, host)).Code; got != want {
			t.Errorf("%s: %s opens %s: status %d, want %d", when, addr, host, got, want)
		}
	}

	expect("before the first list", "100.90.0.1", "tv.example.com", 503)

	n.refresh(t.Context())
	expect("in a group", "100.90.0.1", "tv.example.com", 200)
	expect("by IPv6", "fd00::1", "tv.example.com", 200)
	expect("host of another group", "100.90.0.1", "vault.example.com", 403)
	expect("in two groups", "100.90.0.2", "vault.example.com", 200)
	expect("in no group with a rule", "100.90.0.3", "tv.example.com", 403)
	expect("in no group", "100.90.0.4", "tv.example.com", 403)
	expect("no device", "192.0.2.1", "tv.example.com", 403)

	for _, bad := range []string{"down", "not JSON", `{"message": "odd"}`,
		`[{"name": "x", "ip": "nonsense"}]`,
		`[{"name": "x", "ip": "100.90.0.1"}, {"name": "y", "ip": "100.90.0.1"}]`} {
		answer.Store(bad)
		n.refresh(t.Context())
		expect("after the answer "+bad, "100.90.0.1", "tv.example.com", 200)
		expect("after the answer "+bad, "100.90.0.1", "vault.example.com", 403)
	}
	if got := strings.Count(log.String(), "level=ERROR"); got != 1 {
		t.Errorf("one outage logged %d times:\n%s", got, log.String())
	}
	now = now.Add(netbirdMaxAge + time.Second)
	expect("a day later", "100.90.0.1", "tv.example.com", 503)

	answer.Store(`[{"name": "phone", "ip": "100.90.0.1", "groups": [{"name": "All"}]}]`)
	n.refresh(t.Context())
	expect("out of the group", "100.90.0.1", "tv.example.com", 403)
	expect("deleted", "100.90.0.2", "tv.example.com", 403)
}

func TestNetbirdConfig(t *testing.T) {
	good := `{"family": {"hosts": ["tv"]}}`
	environ := netbirdEnviron(t, "https://netbird.example.com", good)
	if _, err := loadConfig(environ); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := loadConfig(append(append([]string{}, environ[:i]...), environ[i+1:]...)); err == nil {
			t.Errorf("without %s: no error", environ[i])
		}
	}
	for _, extra := range []string{"CAPABILITY=" + testCapability, "SOCKET=/x", "CACHE_TTL=1s"} {
		if _, err := loadConfig(append(environ[:4:4], "FORWARDAUTH_"+extra)); err == nil {
			t.Errorf("with %s: no error", extra)
		}
	}
	for _, rules := range []string{``, `{}`, `[]`, `{"family": ["tv"]}`, `{"family": {"host": ["tv"]}}`, `{"family": {"hosts": ["*.x"]}}`, `{"family": null}`} {
		if _, err := loadConfig(netbirdEnviron(t, "https://netbird.example.com", rules)); err == nil {
			t.Errorf("rules %s: no error", rules)
		}
	}
	for _, url := range []string{"", "netbird.example.com", "ftp://x", "https://x/api", "https://user@x"} {
		if _, err := loadConfig(netbirdEnviron(t, url, good)); err == nil {
			t.Errorf("url %q: no error", url)
		}
	}
}
