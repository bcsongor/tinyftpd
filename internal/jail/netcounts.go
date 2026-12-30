package jail

import (
	"net/netip"
	"sync"
)

// NetCounts counts connections per network, as from Network. The zero value
// is ready to use.
type NetCounts struct {
	mu sync.Mutex
	m  map[netip.Prefix]int
}

// Add counts one more for network and returns the new count. Every Add needs
// a Done, even when the count turns out to be over the caller's limit.
func (c *NetCounts) Add(network netip.Prefix) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[netip.Prefix]int{}
	}
	c.m[network]++
	return c.m[network]
}

// Done counts one less for network.
func (c *NetCounts) Done(network netip.Prefix) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[network]--; c.m[network] <= 0 {
		delete(c.m, network)
	}
}
