package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type handler struct {
	rules   rules
	whois   lookup
	network network
	log     *slog.Logger
}

// network knows the devices and what each may open: tailscaled or netbird.
type network interface {
	// whois returns the device that has the address, or errUnknownDevice.
	whois(context.Context, netip.Addr) (*device, error)
	// ready returns an error unless whois can answer.
	ready(context.Context) error
}

func newHandler(cfg config, n network, log *slog.Logger) http.Handler {
	h := &handler{rules: cfg.rules, whois: newCache(cfg.cacheTTL, n.whois).whois, network: n, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("/auth", h.auth)
	mux.HandleFunc("/healthz", h.health)
	return mux
}

// auth answers one ForwardAuth request. Traefik lets the visitor's request
// through on a 2xx status, and otherwise sends them this answer.
func (h *handler) auth(w http.ResponseWriter, r *http.Request) {
	log := h.log.With("client", r.Header.Get("X-Forwarded-For"), "host", r.Header.Get("X-Forwarded-Host"))

	client, err := clientAddr(r.Header)
	if err == nil {
		var host string
		if host, err = requestedHost(r.Header); err == nil {
			h.decide(w, r, log, client, host)
			return
		}
	}
	log.Warn("refused: not a request Traefik should send", "error", err)
	refuse(w, http.StatusBadRequest, "The access check got a request it could not read.")
}

func (h *handler) decide(w http.ResponseWriter, r *http.Request, log *slog.Logger, client netip.Addr, host string) {
	device, err := h.whois(r.Context(), client)
	switch {
	case errors.Is(err, errUnknownDevice):
		log.Info("refused: " + err.Error())
		refuse(w, http.StatusForbidden, "This service is only open to devices connected to its private network.")
		return
	case err != nil:
		log.Error("refused: could not look up the device", "error", err)
		refuse(w, http.StatusServiceUnavailable, "The access check is not working right now.")
		return
	}

	log = log.With("device", device.Node.Name, "owner", device.owner())
	allowed, err := h.rules.allow(device.CapMap, host)
	switch {
	case err != nil:
		log.Error("refused: could not read the policy's rules for this device", "error", err)
		refuse(w, http.StatusInternalServerError, "The access rules for this device have a mistake in them.")
	case !allowed:
		log.Info("refused: no rule allows this device to open this host")
		refuse(w, http.StatusForbidden, "This device is not allowed to open this service.")
	default:
		log.Debug("allowed")
		w.WriteHeader(http.StatusOK)
	}
}

// health is healthy while requests can be decided.
func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	if err := h.network.ready(r.Context()); err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintln(w, "ok")
}

func refuse(w http.ResponseWriter, status int, message string) {
	// The answer may be different a moment later.
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, message, status)
}

// clientAddr returns the visitor's address. With trustForwardHeader off,
// Traefik sends exactly one: the address it was called from. A list means that
// part of it is the visitor's own claim.
func clientAddr(header http.Header) (netip.Addr, error) {
	value, err := single(header, "X-Forwarded-For")
	if err != nil {
		return netip.Addr{}, err
	}
	if strings.Contains(value, ",") {
		return netip.Addr{}, errors.New("X-Forwarded-For holds several addresses: set trustForwardHeader to false in Traefik's middleware")
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("X-Forwarded-For: %w", err)
	}
	return addr.Unmap(), nil
}

// requestedHost returns the normalized name the visitor asked for.
func requestedHost(header http.Header) (string, error) {
	value, err := single(header, "X-Forwarded-Host")
	if err != nil {
		return "", err
	}
	host := value
	if strings.Contains(value, ":") {
		if host, _, err = net.SplitHostPort(value); err != nil {
			return "", fmt.Errorf("X-Forwarded-Host: %w", err)
		}
	}
	host = normalizeHostname(host)
	if !validHostname(host) {
		return "", fmt.Errorf("X-Forwarded-Host: %q is not a host name", value)
	}
	return host, nil
}

func single(header http.Header, name string) (string, error) {
	values := header.Values(name)
	if len(values) != 1 {
		return "", fmt.Errorf("%s is there %d times instead of once", name, len(values))
	}
	return values[0], nil
}
