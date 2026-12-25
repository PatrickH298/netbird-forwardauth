package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// netbirdInterval is how often the devices and rules are asked for, and so
	// how long a device keeps access that was just taken away.
	netbirdInterval = 10 * time.Second
	// netbirdTimeout is how long one round of questions may take.
	netbirdTimeout = 8 * time.Second
	// netbirdMaxAge is how long the last answers count while the server does
	// not answer. Connected devices stay connected without it, too.
	netbirdMaxAge = 24 * time.Hour
)

// errUnknownDevice: no device in the network has the address.
var errUnknownDevice = errors.New("not the address of a device in the network")

type device struct {
	name   string
	owner  string   // the user's ID, for the log; none for a server
	groups []string // by name, for the log
	hosts  []string // that it may open: full names, or anyHost
}

// mayOpen reports whether the device may open host, which must be normalized.
func (d *device) mayOpen(host string) bool {
	return slices.Contains(d.hosts, anyHost) || slices.Contains(d.hosts, host)
}

// netbird asks a NetBird server for all its devices and rules every few
// seconds: the client on the host does not know the rules' descriptions. So visitors never wait for
// the server, nor lose access while it is down.
type netbird struct {
	url       string
	tokenFile string
	domain    string // completes the short names in the rules
	now       func() time.Time
	log       *slog.Logger

	mu      sync.Mutex
	devices map[netip.Addr]*device // replaced as a whole, never changed
	asOf    time.Time
	err     error  // of the last attempt
	notes   []note // that are in the log
}

func newNetbird(url, tokenFile, domain string, log *slog.Logger) *netbird {
	return &netbird{
		url:       url,
		tokenFile: tokenFile,
		domain:    domain,
		now:       time.Now,
		log:       log,
		err:       errors.New("not asked yet"),
	}
}

// run keeps the list current until ctx ends.
func (n *netbird) run(ctx context.Context) {
	ticker := time.NewTicker(netbirdInterval)
	defer ticker.Stop()
	for {
		n.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (n *netbird) refresh(ctx context.Context) {
	asked := n.now()
	devices, notes, err := n.ask(ctx)
	if ctx.Err() != nil {
		return
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	// Once for each outage, not every few seconds.
	switch {
	case err != nil && (n.err == nil || n.asOf.IsZero() && n.err.Error() != err.Error()):
		n.log.Error("could not get the devices and rules from NetBird: the last ones stay in use", "error", err, "as_of", n.asOf)
	case err == nil && n.err != nil:
		n.log.Info("got the devices and rules from NetBird", "addresses", len(devices))
	}
	n.err = err
	if err != nil {
		return
	}
	n.devices, n.asOf = devices, asked
	// Likewise, once for each change to a policy.
	for _, note := range notes {
		if !slices.Contains(n.notes, note) {
			n.log.Log(ctx, note.level, note.message, "policy", note.policy, note.key, note.value)
		}
	}
	n.notes = notes
}

// note is a line for the log about one policy.
type note struct {
	level                       slog.Level
	message, policy, key, value string
}

// ask returns the server's devices by their addresses, with the hosts that
// the server's policies let each of them open.
func (n *netbird) ask(ctx context.Context) (map[netip.Addr]*device, []note, error) {
	ctx, cancel := context.WithTimeout(ctx, netbirdTimeout)
	defer cancel()
	var policies []policy
	if err := n.get(ctx, "/api/policies", &policies); err != nil {
		return nil, nil, err
	}
	var peers []struct {
		ID     string
		Name   string
		IP     string
		IPv6   string
		UserID string `json:"user_id"`
		Groups []struct{ ID, Name string }
	}
	if err := n.get(ctx, "/api/peers", &peers); err != nil {
		return nil, nil, err
	}

	var grants []grant
	var notes []note
	for _, p := range policies {
		g, err := p.grant(n.domain)
		switch {
		case err != nil:
			notes = append(notes, note{slog.LevelWarn, "a policy opens no service", p.Name, "error", err.Error()})
		case len(g.hosts) > 0:
			grants = append(grants, g)
			notes = append(notes, note{slog.LevelInfo, "a policy opens services", p.Name, "hosts", strings.Join(g.hosts, " ")})
		}
	}

	devices := make(map[netip.Addr]*device, 2*len(peers))
	for _, peer := range peers {
		d := &device{name: peer.Name, owner: peer.UserID}
		var groups []string
		for _, group := range peer.Groups {
			groups = append(groups, group.ID)
			d.groups = append(d.groups, group.Name)
		}
		for _, g := range grants {
			if g.covers(peer.ID, groups) {
				d.hosts = append(d.hosts, g.hosts...)
			}
		}
		for _, address := range []string{peer.IP, peer.IPv6} {
			if address == "" {
				continue
			}
			addr, err := netip.ParseAddr(address)
			if err != nil {
				return nil, nil, fmt.Errorf("reading NetBird's answer: %w", err)
			}
			if _, ok := devices[addr]; ok {
				return nil, nil, fmt.Errorf("NetBird gave %s to two devices", addr)
			}
			devices[addr] = d
		}
	}
	return devices, notes, nil
}

// get reads the server's answer to a request for path into answer.
func (n *netbird) get(ctx context.Context, path string, answer any) error {
	// Read each time, so that a new token needs no restart.
	token, err := os.ReadFile(n.tokenFile)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.url+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token "+strings.TrimSpace(string(token)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("reading NetBird's answer to %s: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("NetBird answered %s to %s: %.200q", resp.Status, path, body)
	}
	if err := json.Unmarshal(body, answer); err != nil {
		return fmt.Errorf("reading NetBird's answer to %s: %w", path, err)
	}
	return nil
}

// whois returns the device that has the address, or errUnknownDevice.
func (n *netbird) whois(addr netip.Addr) (*device, error) {
	if err := n.ready(); err != nil {
		return nil, err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if d, ok := n.devices[addr]; ok {
		return d, nil
	}
	return nil, errUnknownDevice
}

// ready returns an error unless there is a list of devices to go by.
func (n *netbird) ready() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.asOf.IsZero() || n.now().Sub(n.asOf) > netbirdMaxAge {
		return fmt.Errorf("no current list of devices from NetBird: %w", n.err)
	}
	return nil
}
