package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// rules reads the app capability that says which hosts a device may open.
type rules struct {
	// capability is the capability's name in the policy.
	capability string
	// domain completes the short names in a grant: "tv" is tv.<domain>.
	domain string
}

// grant is one value of the capability. The policy gives a device one for
// each rule that matches it.
type grant struct {
	Hosts []string `json:"hosts"`
}

// anyHost, as an entry of its own, allows every host.
const anyHost = "*"

// allow reports whether any of the device's grants names host, which must be
// normalized. One grant it cannot read makes it fail as a whole, even if
// another grant names the host: a misspelled rule must show, and what it was
// meant to limit is unknown.
func (r rules) allow(caps map[string][]json.RawMessage, host string) (bool, error) {
	allowed := false
	for i, value := range caps[r.capability] {
		hosts, err := r.hosts(value)
		if err != nil {
			return false, fmt.Errorf("grant %d of %s: %w", i+1, r.capability, err)
		}
		if slices.Contains(hosts, anyHost) || slices.Contains(hosts, host) {
			allowed = true
		}
	}
	return allowed, nil
}

// hosts returns a grant's hosts as full names, and "*" as it is.
func (r rules) hosts(value json.RawMessage) ([]string, error) {
	var g grant
	decoder := json.NewDecoder(bytes.NewReader(value))
	// A field this version does not know may be meant to narrow the grant.
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&g); err != nil {
		return nil, err
	}
	if g.Hosts == nil {
		return nil, errors.New(`"hosts" is missing`)
	}
	hosts := make([]string, 0, len(g.Hosts))
	for _, entry := range g.Hosts {
		host := normalizeHostname(entry)
		switch {
		case entry == anyHost:
			host = anyHost
		case !validHostname(host):
			return nil, fmt.Errorf("%q is not a host name", entry)
		case !strings.Contains(host, "."):
			if r.domain == "" {
				return nil, fmt.Errorf("%q is a short name, and %sDOMAIN is not set", entry, envPrefix)
			}
			host += "." + r.domain
		}
		hosts = append(hosts, host)
	}
	return hosts, nil
}

// normalizeHostname gives a name the one form that names are compared in.
func normalizeHostname(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// validHostname accepts normalized names of letters, digits, hyphens and
// underscores between single dots. It has no need to be stricter: a name that
// passes is only compared with others.
func validHostname(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}
