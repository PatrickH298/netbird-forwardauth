// Command tailscale-forwardauth answers Traefik's ForwardAuth requests from
// a private network's own access rules: it asks the local tailscaled, or a
// NetBird server, which device a request comes from and what the rules give
// that device, and allows the request only if one names the requested host.
//
// Every doubt is a refusal. Only one path through the handler answers 200.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stdout, os.Stderr))
}

const usage = `usage: tailscale-forwardauth [healthcheck | --version]

Without an argument, serves ForwardAuth requests. Settings are the
FORWARDAUTH_* environment variables described in README.md.
`

func run(args, environ []string, stdout, stderr io.Writer) int {
	command := ""
	if len(args) == 1 {
		command = args[0]
	}
	switch {
	case len(args) == 0, command == "healthcheck":
	case command == "--version":
		fmt.Fprintln(stdout, "tailscale-forwardauth", version)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}

	cfg, err := loadConfig(environ)
	if err != nil {
		fmt.Fprintln(stderr, "tailscale-forwardauth:", err)
		return 2
	}

	if command == "healthcheck" {
		if err := checkHealth(cfg.listen); err != nil {
			fmt.Fprintln(stderr, "unhealthy:", err)
			return 1
		}
		return 0
	}

	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: cfg.logLevel}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, cfg, log); err != nil {
		log.Error("stopped", "error", err)
		return 1
	}
	return 0
}

// serve answers requests until ctx ends.
func serve(ctx context.Context, cfg config, log *slog.Logger) error {
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}
	var devices network = newTailscaled(cfg.socket)
	from := []any{"capability", cfg.rules.capability, "socket", cfg.socket, "cache_ttl", cfg.cacheTTL}
	if cfg.netbird != nil {
		n := newNetbird(*cfg.netbird, log)
		go n.run(ctx)
		devices = n
		from = []any{"netbird", cfg.netbird.url, "groups", len(cfg.netbird.groups)}
	}
	srv := &http.Server{
		Handler:           newHandler(cfg, devices, log),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		// Longer than the 90 s Traefik keeps an idle connection, so that it
		// never sends a request on one this side is just closing.
		IdleTimeout: 2 * time.Minute,
	}
	log.With(from...).Info("serving", "version", version, "listen", listener.Addr().String(), "domain", cfg.rules.domain)

	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(listener) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}

	log.Info("stopping")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

// checkHealth asks the server listening on the given address for /healthz.
// The image has no shell or curl, so its health check runs this program.
func checkHealth(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{}}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s", resp.Status, body)
	}
	return nil
}
