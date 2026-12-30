package jail

import (
	"maps"
	"net/netip"
	"sync"
	"time"
)

// After maxFailures failed logins from a network within failureWindow, the
// network's logins fail unchecked until the window ends.
const (
	maxFailures   = 10
	failureWindow = time.Minute
)

// Throttle slows password guessing. The zero value is ready to use.
type Throttle struct {
	mu      sync.Mutex
	settled *sync.Cond // a login finished
	m       map[netip.Prefix]*attempts
	swept   time.Time
}

// attempts are a network's recent logins.
type attempts struct {
	pending int // being checked now
	failed  int
	since   time.Time // the first of the failures
}

func (a *attempts) expired(now time.Time) bool { return now.Sub(a.since) > failureWindow }

// Check runs auth for a login from remote, a "host:port" address, unless its
// network has failed too often lately. A failure takes a second, which also
// slows guessing over a single connection.
func (t *Throttle) Check(auth Auth, remote, user, password string) (Account, bool) {
	network := Network(remote)
	if t.begin(network) {
		acct, ok := auth(user, password)
		t.end(network, ok)
		if ok {
			return acct, true
		}
	}
	time.Sleep(time.Second)
	return Account{}, false
}

// begin reports whether a login from network may be checked. Logins being
// checked count as failures until they end, so sending many at once doesn't
// get around the limit. The rest wait rather than fail, as browsers send
// many requests at once with the right password.
func (t *Throttle) begin(network netip.Prefix) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[netip.Prefix]*attempts{}
		t.settled = sync.NewCond(&t.mu)
	}
	t.sweep()
	for {
		a := t.m[network]
		if a == nil {
			a = &attempts{}
			t.m[network] = a
		}
		if a.expired(time.Now()) {
			a.failed = 0
		}
		if a.failed >= maxFailures {
			return false
		}
		if a.failed+a.pending < maxFailures {
			a.pending++
			return true
		}
		t.settled.Wait()
	}
}

// end records the result of a login that begin allowed.
func (t *Throttle) end(network netip.Prefix, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.m[network]
	a.pending--
	if !ok {
		if now := time.Now(); a.expired(now) {
			a.failed, a.since = 0, now
		}
		a.failed++
	}
	t.settled.Broadcast()
}

// sweep forgets networks without recent failures, once per failureWindow.
func (t *Throttle) sweep() {
	now := time.Now()
	if now.Sub(t.swept) <= failureWindow {
		return
	}
	maps.DeleteFunc(t.m, func(_ netip.Prefix, a *attempts) bool { return a.pending == 0 && a.expired(now) })
	t.swept = now
}

// Network returns the network a "host:port" address counts as for limits:
// its IP, or its /64 for IPv6, since one host can use any address in that.
func Network(remote string) netip.Prefix {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Prefix{}
	}
	ip := ap.Addr().Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}
