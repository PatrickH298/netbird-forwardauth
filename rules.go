package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// policy is one of NetBird's own rules, as its API gives it: the dashboard's
// "access control policy".
type policy struct {
	Name          string
	Description   string
	Enabled       bool
	PostureChecks []string `json:"source_posture_checks"`
	Rules         []struct {
		Enabled bool
		Action  string
		Sources []struct{ ID string }
		// A rule can name one device in place of groups.
		SourceResource *struct{ ID, Type string }
	}
}

// grant is what one policy opens, and to whom.
type grant struct {
	policy  string
	hosts   []string // full names, or anyHost
	groups  []string // IDs
	devices []string // IDs
}

const (
	// servicesKey starts the line of a policy's description that says which
	// hosts its sources may open.
	servicesKey = "services:"
	// anyHost, as an entry of its own, allows every host.
	anyHost = "*"
)

// grant returns what the policy opens. Its hosts are empty if it opens
// nothing; the error then says why, if it looks as if it was meant to.
func (p policy) grant(domain string) (grant, error) {
	g := grant{policy: p.Name}
	hosts, err := services(p.Description, domain)
	if err != nil || len(hosts) == 0 || !p.Enabled {
		return g, err
	}
	if len(p.PostureChecks) > 0 {
		// The API does not say which devices pass them.
		return g, errors.New("it has posture checks, which this helper cannot check")
	}
	for _, rule := range p.Rules {
		if !rule.Enabled || rule.Action != "accept" {
			continue
		}
		for _, group := range rule.Sources {
			g.groups = append(g.groups, group.ID)
		}
		if source := rule.SourceResource; source != nil && source.Type == "peer" {
			g.devices = append(g.devices, source.ID)
		}
	}
	g.hosts = hosts
	return g, nil
}

// covers reports whether the grant is for the device with this ID, in the
// groups with these IDs.
func (g grant) covers(device string, groups []string) bool {
	return slices.Contains(g.devices, device) ||
		slices.ContainsFunc(groups, func(group string) bool { return slices.Contains(g.groups, group) })
}

// services returns the hosts that the description's "services:" lines name,
// as full names, and "*" as it is. domain completes the short ones: "tv" is
// tv.<domain>. The other lines are free text. One mistake voids the whole
// description: a service left out would be harder to notice.
func services(description, domain string) ([]string, error) {
	var hosts []string
	for line := range strings.Lines(description) {
		line = strings.ToLower(strings.TrimSpace(line))
		list, ok := strings.CutPrefix(line, servicesKey)
		if !ok {
			if strings.Contains(line, servicesKey) {
				return nil, fmt.Errorf("%q must start its line", servicesKey)
			}
			continue
		}
		entries := strings.FieldsFunc(list, func(c rune) bool { return c == ',' || c == ' ' || c == '\t' })
		if len(entries) == 0 {
			return nil, fmt.Errorf("%q names no service", servicesKey)
		}
		for _, entry := range entries {
			host, err := fullHost(entry, domain)
			if err != nil {
				return nil, err
			}
			hosts = append(hosts, host)
		}
	}
	return hosts, nil
}

func fullHost(entry, domain string) (string, error) {
	host := normalizeHostname(entry)
	switch {
	case entry == anyHost:
		return anyHost, nil
	case !validHostname(host):
		return "", fmt.Errorf("%q is not a host name", entry)
	case strings.Contains(host, "."):
		return host, nil
	case domain == "":
		return "", fmt.Errorf("%q is a short name, and %sDOMAIN is not set", entry, envPrefix)
	}
	return host + "." + domain, nil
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
