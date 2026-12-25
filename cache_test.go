package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// clock is a time that a test moves by hand.
type clock struct{ time.Time }

func (c *clock) advance(d time.Duration) { c.Time = c.Add(d) }

func testCache(ttl time.Duration, lookup lookup) (*cache, *clock) {
	now := &clock{time.Now()}
	c := newCache(ttl, lookup)
	c.now = func() time.Time { return now.Time }
	return c, now
}

func TestCacheAsksAgainAfterTTL(t *testing.T) {
	asked := 0
	c, now := testCache(5*time.Second, func(context.Context, netip.Addr) (*device, error) {
		asked++
		return &device{}, nil
	})
	addr := netip.MustParseAddr("100.64.0.1")
	for _, step := range []struct {
		advance time.Duration
		want    int // lookups made so far
	}{
		{0, 1},
		{0, 1},
		{4999 * time.Millisecond, 1}, // using an answer does not extend it
		{time.Millisecond, 2},
		{4 * time.Second, 2},
		{time.Hour, 3},
	} {
		now.advance(step.advance)
		if _, err := c.whois(t.Context(), addr); err != nil {
			t.Fatal(err)
		}
		if asked != step.want {
			t.Errorf("after another %v: %d lookups, want %d", step.advance, asked, step.want)
		}
	}
}

// A slow answer may already be old when it arrives.
func TestCacheCountsFromTheQuestion(t *testing.T) {
	var now *clock
	asked := 0
	c, now := testCache(5*time.Second, func(context.Context, netip.Addr) (*device, error) {
		asked++
		now.advance(3 * time.Second)
		return &device{}, nil
	})
	addr := netip.MustParseAddr("100.64.0.1")
	c.whois(t.Context(), addr)
	now.advance(2 * time.Second)
	c.whois(t.Context(), addr)
	if asked != 2 {
		t.Errorf("%d lookups, want 2", asked)
	}
}

func TestCacheKeepsAddressesApart(t *testing.T) {
	c, now := testCache(5*time.Second, func(_ context.Context, addr netip.Addr) (*device, error) {
		d := &device{}
		d.UserProfile.LoginName = addr.String()
		return d, nil
	})
	for range 2 {
		for _, addr := range []string{"100.64.0.1", "100.64.0.2", "fd7a:115c:a1e0::1"} {
			d, err := c.whois(t.Context(), netip.MustParseAddr(addr))
			if err != nil || d.owner() != addr {
				t.Errorf("%s: got %v, error %v", addr, d, err)
			}
		}
	}

	now.advance(time.Minute)
	c.whois(t.Context(), netip.MustParseAddr("100.64.0.1"))
	if len(c.devices) != 1 {
		t.Errorf("%d devices remembered after the others expired, want 1", len(c.devices))
	}
}

func TestCacheForgetsFailures(t *testing.T) {
	for _, failure := range []error{errUnknownDevice, errors.New("no answer")} {
		err := failure
		c, _ := testCache(5*time.Second, func(context.Context, netip.Addr) (*device, error) {
			if err != nil {
				return nil, err
			}
			return &device{}, nil
		})
		addr := netip.MustParseAddr("100.64.0.1")
		if _, got := c.whois(t.Context(), addr); got != failure {
			t.Errorf("got %v, want %v", got, failure)
		}
		if len(c.devices) != 0 {
			t.Errorf("%v was remembered", failure)
		}
		err = nil
		if _, got := c.whois(t.Context(), addr); got != nil {
			t.Errorf("%v after it was over", got)
		}
	}
}

func TestCacheOff(t *testing.T) {
	asked := 0
	c, _ := testCache(0, func(context.Context, netip.Addr) (*device, error) {
		asked++
		return &device{}, nil
	})
	for range 3 {
		c.whois(t.Context(), netip.MustParseAddr("100.64.0.1"))
	}
	if asked != 3 || len(c.devices) != 0 {
		t.Errorf("%d lookups and %d devices remembered, want 3 and 0", asked, len(c.devices))
	}
}

// The handler uses the cache, and from several requests at once.
func TestAuthUsesCache(t *testing.T) {
	devices := map[string]string{"100.64.0.2": person("user", `{"hosts": ["tv"]}`)}
	cfg := config{rules: rules{capability: testCapability, domain: "example.com"}, cacheTTL: time.Hour}
	h := newHandler(cfg, newTailscaled(fakeTailscaled(t, devices)), discardLog)
	if got := ask(h, from("100.64.0.2", "tv.example.com")).Code; got != 200 {
		t.Fatalf("status %d, want 200", got)
	}
	delete(devices, "100.64.0.2") // tailscaled would now answer that it knows no such device

	codes := make(chan int)
	for range 20 {
		go func() { codes <- ask(h, from("100.64.0.2", "tv.example.com")).Code }()
		go func() { codes <- ask(h, from("100.64.0.2", "vault.example.com")).Code }()
	}
	count := map[int]int{}
	for range 40 {
		count[<-codes]++
	}
	if count[200] != 20 || count[403] != 20 {
		t.Errorf("statuses %v, want 20 times 200 and 20 times 403", count)
	}
}
