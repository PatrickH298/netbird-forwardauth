package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

// rules holds the hosts that the members of each group may open, by the
// group's name: full names, or anyHost.
type rules map[string][]string

// anyHost, as an entry of its own, allows every host.
const anyHost = "*"

// allow reports whether the rule of any of the groups names host, which must
// be normalized.
func (r rules) allow(groups []string, host string) bool {
	return slices.ContainsFunc(groups, func(group string) bool {
		return slices.Contains(r[group], anyHost) || slices.Contains(r[group], host)
	})
}

// loadRules reads the rules file. A mistake in it is an error, so that the
// helper does not start with it: a misspelled rule must show.
func loadRules(file, domain string) (rules, error) {
	content, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var groups map[string]json.RawMessage
	if err := json.Unmarshal(content, &groups); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(groups) == 0 {
		return nil, fmt.Errorf("%s names no group", file)
	}
	r := rules{}
	for name, value := range groups {
		if r[name], err = hosts(value, domain); err != nil {
			return nil, fmt.Errorf("%s: group %q: %w", file, name, err)
		}
	}
	return r, nil
}

// hosts returns a rule's hosts as full names, and "*" as it is. domain
// completes the short ones: "tv" is tv.<domain>.
func hosts(value json.RawMessage, domain string) ([]string, error) {
	var rule struct {
		Hosts []string `json:"hosts"`
	}
	decoder := json.NewDecoder(bytes.NewReader(value))
	// A field this version does not know may be meant to narrow the rule.
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&rule); err != nil {
		return nil, err
	}
	if rule.Hosts == nil {
		return nil, errors.New(`"hosts" is missing`)
	}
	hosts := make([]string, 0, len(rule.Hosts))
	for _, entry := range rule.Hosts {
		host := normalizeHostname(entry)
		switch {
		case entry == anyHost:
			host = anyHost
		case !validHostname(host):
			return nil, fmt.Errorf("%q is not a host name", entry)
		case !strings.Contains(host, "."):
			if domain == "" {
				return nil, fmt.Errorf("%q is a short name, and %sDOMAIN is not set", entry, envPrefix)
			}
			host += "." + domain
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
