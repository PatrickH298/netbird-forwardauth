package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// tailscaled asks the local Tailscale daemon over its socket. It uses two
// read-only calls of the LocalAPI, which any local user may make. Tailscale
// does not promise to keep that API stable, so ci/e2e tests each new release.
type tailscaled struct {
	client *http.Client
}

// errUnknownDevice: no device in the network has the address.
var errUnknownDevice = errors.New("not the address of a device in the network")

// device is what is known about the device behind an address, in the form
// tailscaled answers with.
type device struct {
	Node struct {
		Name string
		Tags []string
	}
	UserProfile struct {
		LoginName string
	}
	// CapMap holds what the policy grants the device towards this one.
	CapMap map[string][]json.RawMessage
}

// owner describes, for the log, whom the device belongs to.
func (d *device) owner() string {
	if len(d.Node.Tags) > 0 {
		return strings.Join(d.Node.Tags, ",")
	}
	return d.UserProfile.LoginName
}

func newTailscaled(socket string) *tailscaled {
	return &tailscaled{client: &http.Client{
		// Traefik holds each request until this answers.
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			// A page makes many requests at once, and tailscaled logs every
			// new connection.
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     time.Minute,
		},
	}}
}

// whois returns the device that has the address, or errUnknownDevice.
func (t *tailscaled) whois(ctx context.Context, addr netip.Addr) (*device, error) {
	var d device
	status, err := t.get(ctx, "whois?addr="+url.QueryEscape(addr.String()), &d)
	if status == http.StatusNotFound {
		return nil, errUnknownDevice
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// ready returns an error unless tailscaled is connected to a tailnet.
func (t *tailscaled) ready(ctx context.Context) error {
	var status struct{ BackendState string }
	if _, err := t.get(ctx, "status?peers=false", &status); err != nil {
		return err
	}
	if status.BackendState != "Running" {
		return fmt.Errorf("tailscaled is not connected: its state is %q", status.BackendState)
	}
	return nil
}

// get decodes the answer to a call. The status is 0 if there was no answer;
// any other than 200 is an error too.
func (t *tailscaled) get(ctx context.Context, call string, answer any) (status int, err error) {
	// tailscaled refuses any other host name.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock/localapi/v0/"+call, nil)
	if err != nil {
		return 0, err
	}
	resp, err := t.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("asking tailscaled: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, fmt.Errorf("reading tailscaled's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("tailscaled answered %s: %.200q", resp.Status, body)
	}
	if err := json.Unmarshal(body, answer); err != nil {
		return resp.StatusCode, fmt.Errorf("reading tailscaled's answer: %w", err)
	}
	return resp.StatusCode, nil
}
