package main

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPeers = `[
	{"id": "p1", "name": "phone", "ip": "100.90.0.1", "ipv6": "fd00::1", "user_id": "u1", "groups": [{"id": "all", "name": "All"}, {"id": "f", "name": "family"}]},
	{"id": "p2", "name": "laptop", "ip": "100.90.0.2", "groups": [{"id": "f", "name": "family"}, {"id": "a", "name": "admins"}]},
	{"id": "p3", "name": "camera", "ip": "100.90.0.3", "groups": [{"id": "all", "name": "All"}, {"id": "s", "name": "servers"}]},
	{"id": "p4", "name": "new", "ip": "100.90.0.4", "groups": null},
	{"id": "p5", "name": "television", "ip": "100.90.0.5", "groups": []}
]`

// Every policy but the first three must open nothing.
const testPolicies = `[
	{"name": "family", "description": "For the family.\nservices: tv, Read.Example.com., wiki.example.org", "enabled": true, "source_posture_checks": [],
	 "rules": [{"enabled": true, "action": "accept", "bidirectional": true, "sources": [{"id": "f", "name": "family"}], "destinations": [{"id": "s", "name": "servers"}]}]},
	{"name": "admins", "description": "services: *", "enabled": true, "source_posture_checks": null,
	 "rules": [{"enabled": true, "action": "accept", "sources": [{"id": "a", "name": "admins"}], "destinations": [{"id": "s", "name": "servers"}]}]},
	{"name": "one device", "description": "services: tv", "enabled": true, "source_posture_checks": [],
	 "rules": [{"enabled": true, "action": "accept", "sources": null, "sourceResource": {"id": "p5", "type": "peer"}, "destinations": [{"id": "s"}]}]},

	{"name": "off", "description": "services: off", "enabled": false, "rules": [{"enabled": true, "action": "accept", "sources": [{"id": "f"}]}]},
	{"name": "rule off", "description": "services: off", "enabled": true, "rules": [{"enabled": false, "action": "accept", "sources": [{"id": "f"}]}]},
	{"name": "drop", "description": "services: drop", "enabled": true, "rules": [{"enabled": true, "action": "drop", "sources": [{"id": "f"}]}]},
	{"name": "posture", "description": "services: posture", "enabled": true, "source_posture_checks": ["c"], "rules": [{"enabled": true, "action": "accept", "sources": [{"id": "f"}]}]},
	{"name": "mistake", "description": "services: mistake m/x", "enabled": true, "rules": [{"enabled": true, "action": "accept", "sources": [{"id": "f"}]}]},
	{"name": "plain", "description": "", "enabled": true, "rules": [{"enabled": true, "action": "accept", "sources": [{"id": "all"}]}]},
	{"name": "no device", "description": "services: subnet", "enabled": true, "rules": [{"enabled": true, "action": "accept", "sourceResource": {"id": "p1", "type": "subnet"}}]}
]`

func write(t *testing.T, content string) (file string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func testEnviron(t *testing.T, url string) []string {
	return []string{
		"FORWARDAUTH_NETBIRD_URL=" + url,
		"FORWARDAUTH_NETBIRD_TOKEN_FILE=" + write(t, "secret\n"),
		"FORWARDAUTH_DOMAIN=example.com",
	}
}

// fakeNetbird answers like the server, with answers by path that can be changed.
func fakeNetbird(t *testing.T) (url string, answers *sync.Map) {
	answers = new(sync.Map)
	answers.Store("/api/peers", testPeers)
	answers.Store("/api/policies", testPolicies)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, ok := answers.Load(r.URL.Path)
		switch {
		case !ok || r.Method != http.MethodGet || r.Header.Get("Authorization") != "Token secret":
			http.Error(w, "no", http.StatusUnauthorized)
		case answer == "down":
			http.Error(w, "down", http.StatusBadGateway)
		default:
			io.WriteString(w, answer.(string))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, answers
}

// As TestAuth sees every device and rule once, this is about what changes.
func TestNetbird(t *testing.T) {
	url, answers := fakeNetbird(t)
	var log bytes.Buffer
	now := time.Now()
	n := newNetbird(url, write(t, "secret\n"), "example.com", slog.New(slog.NewTextHandler(&log, nil)))
	n.now = func() time.Time { return now }
	h := newHandler(n, discardLog)
	expect := func(when, addr, host string, want int) {
		t.Helper()
		if got := ask(h, from(addr, host)).Code; got != want {
			t.Errorf("%s: %s opens %s: status %d, want %d", when, addr, host, got, want)
		}
	}

	expect("before the first answers", "100.90.0.1", "tv.example.com", 503)
	n.refresh(t.Context())
	expect("in a group", "100.90.0.1", "tv.example.com", 200)

	for _, bad := range []struct{ path, answer string }{
		{"/api/peers", "down"}, {"/api/policies", "down"},
		{"/api/peers", "not JSON"}, {"/api/policies", "not JSON"},
		{"/api/peers", `{"message": "odd"}`}, {"/api/policies", `{"message": "odd"}`},
		{"/api/peers", `[{"name": "x", "ip": "nonsense"}]`},
		{"/api/peers", `[{"name": "x", "ip": "100.90.0.1"}, {"name": "y", "ip": "100.90.0.1"}]`},
	} {
		good, _ := answers.Swap(bad.path, bad.answer)
		n.refresh(t.Context())
		when := bad.path + " answers " + bad.answer
		expect(when, "100.90.0.1", "tv.example.com", 200)
		expect(when, "100.90.0.1", "vault.example.com", 403)
		if n.err == nil {
			t.Errorf("%s: no error", when)
		}
		answers.Store(bad.path, good)
	}
	if got := strings.Count(log.String(), "level=ERROR"); got != 1 {
		t.Errorf("one outage logged %d times:\n%s", got, log.String())
	}
	now = now.Add(netbirdMaxAge + time.Second)
	expect("a day later", "100.90.0.1", "tv.example.com", 503)

	answers.Store("/api/peers", `[{"id": "p1", "name": "phone", "ip": "100.90.0.1", "groups": [{"id": "all", "name": "All"}]}]`)
	n.refresh(t.Context())
	expect("out of the group", "100.90.0.1", "tv.example.com", 403)
	expect("deleted", "100.90.0.2", "tv.example.com", 403)

	answers.Store("/api/policies", `[{"name": "all", "description": "services: tv", "enabled": true, "rules": [{"enabled": true, "action": "accept", "sources": [{"id": "all"}]}]}]`)
	n.refresh(t.Context())
	expect("new policy", "100.90.0.1", "tv.example.com", 200)
	answers.Store("/api/policies", `[]`)
	n.refresh(t.Context())
	expect("no policy", "100.90.0.1", "tv.example.com", 403)
}

func TestLogSaysWhatPoliciesOpen(t *testing.T) {
	url, answers := fakeNetbird(t)
	var log bytes.Buffer
	n := newNetbird(url, write(t, "secret"), "example.com", slog.New(slog.NewTextHandler(&log, nil)))
	expect := func(when string, wants ...string) {
		t.Helper()
		log.Reset()
		n.refresh(t.Context())
		got := strings.Count(log.String(), " policy=")
		if got != len(wants) {
			t.Errorf("%s: %d policies in the log, want %d:\n%s", when, got, len(wants), log.String())
		}
		for _, want := range wants {
			if !strings.Contains(log.String(), want) {
				t.Errorf("%s: no %s in the log:\n%s", when, want, log.String())
			}
		}
	}
	const one = `[{"name": "one", "description": %q, "enabled": true, "rules": []}]`
	answers.Store("/api/policies", fmt.Sprintf(one, "services: tv read"))
	expect("at first", `policy=one hosts="tv.example.com read.example.com"`)
	expect("unchanged")
	answers.Store("/api/policies", fmt.Sprintf(one, "services: t/v"))
	expect("with a mistake", `level=WARN msg="a policy opens no service" policy=one error=`)
	expect("unchanged")
	answers.Store("/api/policies", fmt.Sprintf(one, "services: tv"))
	expect("corrected", "policy=one hosts=tv.example.com")
}
