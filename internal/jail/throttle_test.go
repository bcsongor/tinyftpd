package jail

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Logins sent all at once must not get around the limit, nor fail when the
// password is right.
func TestThrottle(t *testing.T) {
	const attacker, other = "192.0.2.1:2121", "192.0.2.2:2121"
	synctest.Test(t, func(t *testing.T) {
		var th Throttle
		var checked atomic.Int64
		auth := func(_, password string) (Account, bool) {
			checked.Add(1)
			time.Sleep(50 * time.Millisecond)
			return Account{}, password == "right"
		}
		flood := func(remote, password string) (passed int64) {
			var n atomic.Int64
			var wg sync.WaitGroup
			for range 10 * maxFailures {
				wg.Go(func() {
					if _, ok := th.Check(auth, remote, "user", password); ok {
						n.Add(1)
					}
				})
			}
			wg.Wait()
			return n.Load()
		}

		if got := flood(attacker, "right"); got != 10*maxFailures {
			t.Errorf("%d of %d correct logins passed", got, 10*maxFailures)
		}
		checked.Store(0)
		flood(attacker, "wrong")
		if got := checked.Load(); got != maxFailures {
			t.Errorf("checked %d wrong passwords, want %d", got, maxFailures)
		}
		if _, ok := th.Check(auth, attacker, "user", "right"); ok {
			t.Error("allowed past the limit")
		}
		if _, ok := th.Check(auth, other, "user", "right"); !ok {
			t.Error("another address was refused")
		}
		time.Sleep(failureWindow)
		if _, ok := th.Check(auth, attacker, "user", "right"); !ok {
			t.Error("still refused after the window")
		}
	})
}

func TestNetwork(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"192.0.2.1:21", "[::ffff:192.0.2.1]:21"},
		{"[2001:db8::1]:21", "[2001:db8::ffff]:4000"},
		{"[fe80::1%eth0]:21", "[fe80::2]:21"},
	} {
		if Network(tc.a) != Network(tc.b) {
			t.Errorf("Network(%q) = %v, Network(%q) = %v; want the same", tc.a, Network(tc.a), tc.b, Network(tc.b))
		}
	}
	if Network("192.0.2.1:21") == Network("192.0.2.2:21") {
		t.Error("two IPv4 addresses share a network")
	}
}
