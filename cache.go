package main

import (
	"context"
	"maps"
	"net/netip"
	"sync"
	"time"
)

type lookup func(context.Context, netip.Addr) (*device, error)

// cache remembers for a few seconds which device an address belongs to and
// what the policy grants it, because opening one page makes many requests.
// That is also how long a device keeps access that was just taken away.
//
// It remembers only devices that were found. A failure is asked again each
// time, so nobody waits once it is over, and no visitor from outside the
// tailnet can fill the memory.
type cache struct {
	lookup lookup
	ttl    time.Duration // 0 remembers nothing
	now    func() time.Time

	mu      sync.Mutex
	devices map[netip.Addr]cachedDevice
}

type cachedDevice struct {
	*device // shared between requests: never changed
	expires time.Time
}

func newCache(ttl time.Duration, lookup lookup) *cache {
	return &cache{lookup: lookup, ttl: ttl, now: time.Now, devices: map[netip.Addr]cachedDevice{}}
}

func (c *cache) whois(ctx context.Context, addr netip.Addr) (*device, error) {
	// Counted from before the question, so that no answer is used longer
	// than ttl after it was true.
	asked := c.now()

	c.mu.Lock()
	known, ok := c.devices[addr]
	c.mu.Unlock()
	if ok && asked.Before(known.expires) {
		return known.device, nil
	}

	found, err := c.lookup(ctx, addr)
	if err != nil || c.ttl <= 0 {
		return found, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.devices, func(_ netip.Addr, d cachedDevice) bool { return !asked.Before(d.expires) })
	c.devices[addr] = cachedDevice{found, asked.Add(c.ttl)}
	return found, nil
}
