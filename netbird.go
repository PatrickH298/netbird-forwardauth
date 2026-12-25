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
	"strings"
	"sync"
	"time"
)

const (
	// netbirdInterval is how often the list of devices is asked for, and so
	// how long a device keeps access that was just taken away.
	netbirdInterval = 10 * time.Second
	// netbirdMaxAge is how long the last list counts while the server does
	// not answer. Connected devices stay connected without it, too.
	netbirdMaxAge = 24 * time.Hour
)

// errUnknownDevice: no device in the network has the address.
var errUnknownDevice = errors.New("not the address of a device in the network")

type device struct {
	name   string
	owner  string // the user's ID, for the log; none for a server
	groups []string
}

// netbird asks a NetBird server for all its devices every few seconds: the
// client on the host does not know their groups. So visitors never wait for
// the server, nor lose access while it is down.
type netbird struct {
	url       string
	tokenFile string
	client    *http.Client
	now       func() time.Time
	log       *slog.Logger

	mu      sync.Mutex
	devices map[netip.Addr]*device // replaced as a whole, never changed
	asOf    time.Time
	err     error // of the last attempt
}

func newNetbird(url, tokenFile string, log *slog.Logger) *netbird {
	return &netbird{
		url:       url,
		tokenFile: tokenFile,
		client:    &http.Client{Timeout: 8 * time.Second},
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
	devices, err := n.ask(ctx)
	if ctx.Err() != nil {
		return
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	// Once for each outage, not every few seconds.
	switch {
	case err != nil && (n.err == nil || n.asOf.IsZero() && n.err.Error() != err.Error()):
		n.log.Error("could not get the devices from NetBird: the last list stays in use", "error", err, "as_of", n.asOf)
	case err == nil && n.err != nil:
		n.log.Info("got the devices from NetBird", "addresses", len(devices))
	}
	n.err = err
	if err == nil {
		n.devices, n.asOf = devices, asked
	}
}

// ask returns the server's devices by their addresses.
func (n *netbird) ask(ctx context.Context) (map[netip.Addr]*device, error) {
	// Read each time, so that a new token needs no restart.
	token, err := os.ReadFile(n.tokenFile)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.url+"/api/peers", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Token "+strings.TrimSpace(string(token)))
	resp, err := n.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("reading NetBird's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("NetBird answered %s: %.200q", resp.Status, body)
	}
	var peers []struct {
		Name   string
		IP     string
		IPv6   string
		UserID string `json:"user_id"`
		Groups []struct{ Name string }
	}
	if err := json.Unmarshal(body, &peers); err != nil {
		return nil, fmt.Errorf("reading NetBird's answer: %w", err)
	}

	devices := make(map[netip.Addr]*device, 2*len(peers))
	for _, peer := range peers {
		d := &device{name: peer.Name, owner: peer.UserID}
		for _, group := range peer.Groups {
			d.groups = append(d.groups, group.Name)
		}
		for _, address := range []string{peer.IP, peer.IPv6} {
			if address == "" {
				continue
			}
			addr, err := netip.ParseAddr(address)
			if err != nil {
				return nil, fmt.Errorf("reading NetBird's answer: %w", err)
			}
			if _, ok := devices[addr]; ok {
				return nil, fmt.Errorf("NetBird gave %s to two devices", addr)
			}
			devices[addr] = d
		}
	}
	return devices, nil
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
