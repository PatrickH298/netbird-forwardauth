package main

import (
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"
)

const envPrefix = "FORWARDAUTH_"

type config struct {
	listen   string
	socket   string
	rules    rules
	cacheTTL time.Duration
	logLevel slog.Level
	// netbird is nil when the devices come from Tailscale.
	netbird *netbirdConfig
}

// loadConfig reads the FORWARDAUTH_* variables. An unknown one is an error:
// it is most likely a typo, and a setting silently left out could change who
// gets in.
func loadConfig(environ []string) (config, error) {
	cfg := config{
		listen:   ":8080",
		socket:   "/var/run/tailscale/tailscaled.sock",
		cacheTTL: 5 * time.Second,
	}
	var netbird netbirdConfig
	var rulesFile string
	set := map[string]bool{}
	for _, entry := range environ {
		name, value, _ := strings.Cut(entry, "=")
		setting, ours := strings.CutPrefix(name, envPrefix)
		if !ours {
			continue
		}
		set[setting] = true
		var err error
		switch setting {
		case "LISTEN":
			cfg.listen = value
			_, _, err = net.SplitHostPort(value)
		case "SOCKET":
			cfg.socket = value
			if !strings.HasPrefix(value, "/") {
				err = fmt.Errorf("%q is not an absolute path", value)
			}
		case "CAPABILITY":
			cfg.rules.capability = value
			// Tailscale's own form: a domain name, a slash and a path.
			domain, path, _ := strings.Cut(value, "/")
			if !validHostname(domain) || !strings.Contains(domain, ".") || path == "" {
				err = fmt.Errorf("%q does not look like example.com/cap/services", value)
			}
		case "DOMAIN":
			cfg.rules.domain = normalizeHostname(value)
			if value != "" && !validHostname(cfg.rules.domain) {
				err = fmt.Errorf("%q is not a domain name", value)
			}
		case "CACHE_TTL":
			cfg.cacheTTL, err = time.ParseDuration(value)
			if err == nil && cfg.cacheTTL < 0 {
				err = fmt.Errorf("%q is negative", value)
			}
		case "NETBIRD_URL":
			netbird.url, err = checkURL(value)
		case "NETBIRD_TOKEN_FILE":
			netbird.tokenFile = value
		case "NETBIRD_RULES_FILE":
			rulesFile = value
		case "LOG_LEVEL":
			err = cfg.logLevel.UnmarshalText([]byte(value))
		default:
			err = fmt.Errorf("no such setting")
		}
		if err != nil {
			return config{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	if set["NETBIRD_URL"] || set["NETBIRD_TOKEN_FILE"] || set["NETBIRD_RULES_FILE"] {
		if netbird.url == "" || netbird.tokenFile == "" || rulesFile == "" {
			return config{}, fmt.Errorf("NetBird needs all of %[1]sNETBIRD_URL, %[1]sNETBIRD_TOKEN_FILE and %[1]sNETBIRD_RULES_FILE", envPrefix)
		}
		for _, name := range []string{"SOCKET", "CAPABILITY", "CACHE_TTL"} {
			if set[name] {
				return config{}, fmt.Errorf("%s%s is for Tailscale, and the settings for NetBird are there too", envPrefix, name)
			}
		}
		cfg.rules.capability = groupRules
		cfg.socket, cfg.cacheTTL = "", 0
		var err error
		if netbird.groups, err = loadGroups(rulesFile, cfg.rules); err != nil {
			return config{}, fmt.Errorf("%sNETBIRD_RULES_FILE: %w", envPrefix, err)
		}
		cfg.netbird = &netbird
		return cfg, nil
	}
	if cfg.rules.capability == "" {
		return config{}, fmt.Errorf("%sCAPABILITY is not set: it names the capability that holds the rules, such as example.com/cap/services", envPrefix)
	}
	return cfg, nil
}
