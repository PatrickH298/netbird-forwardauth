package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
)

const envPrefix = "FORWARDAUTH_"

type config struct {
	listen    string
	url       string // the NetBird server
	tokenFile string
	domain    string
	rules     rules
	logLevel  slog.Level
}

// loadConfig reads the FORWARDAUTH_* variables, and the rules file. An unknown
// variable is an error: it is most likely a typo, and a setting silently left
// out could change who gets in.
func loadConfig(environ []string) (config, error) {
	cfg := config{listen: ":8080"}
	var rulesFile string
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		setting, ours := strings.CutPrefix(name, envPrefix)
		if !ours {
			continue
		}
		var err error
		switch setting {
		case "LISTEN":
			cfg.listen = value
			_, _, err = net.SplitHostPort(value)
		case "NETBIRD_URL":
			cfg.url, err = checkURL(value)
		case "NETBIRD_TOKEN_FILE":
			cfg.tokenFile = value
		case "RULES_FILE":
			rulesFile = value
		case "DOMAIN":
			cfg.domain = normalizeHostname(value)
			if value != "" && !validHostname(cfg.domain) {
				err = fmt.Errorf("%q is not a domain name", value)
			}
		case "LOG_LEVEL":
			err = cfg.logLevel.UnmarshalText([]byte(value))
		default:
			err = fmt.Errorf("no such setting")
		}
		if err != nil {
			return config{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	for _, required := range []struct{ setting, value string }{
		{"NETBIRD_URL", cfg.url},
		{"NETBIRD_TOKEN_FILE", cfg.tokenFile},
		{"RULES_FILE", rulesFile},
	} {
		if required.value == "" {
			return config{}, fmt.Errorf("%s%s is not set", envPrefix, required.setting)
		}
	}
	var err error
	if cfg.rules, err = loadRules(rulesFile, cfg.domain); err != nil {
		return config{}, fmt.Errorf("%sRULES_FILE: %w", envPrefix, err)
	}
	return cfg, nil
}

// checkURL accepts a server's address without a path.
func checkURL(value string) (string, error) {
	u, err := url.Parse(value)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
		return "", fmt.Errorf("%q does not look like https://netbird.example.com", value)
	}
	return u.Scheme + "://" + u.Host, nil
}
