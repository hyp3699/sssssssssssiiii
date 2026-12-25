package bandwidth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// fakeClock drives the tracker's grace period without sleeping.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestTracker(userLimits, inboundLimits map[string]int, grace time.Duration) (*ipLimitTracker, *fakeClock) {
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	tracker := newIPLimitTracker(userLimits, inboundLimits, grace)
	if tracker != nil {
		tracker.now = clock.Now
	}
	return tracker, clock
}

func ipMetadata(user, inbound, sourceIP string) *adapter.InboundContext {
	metadata := &adapter.InboundContext{User: user, Inbound: inbound}
	if sourceIP != "" {
		metadata.Source = M.Socksaddr{Addr: netip.MustParseAddr(sourceIP), Port: 12345}
	}
	return metadata
}

func mustAcquire(t *testing.T, tracker *ipLimitTracker, metadata *adapter.InboundContext) func() {
	t.Helper()
	release, _ := mustAcquireTouch(t, tracker, metadata)
	return release
}

// mustAcquireTouch is mustAcquire plus the traffic touch function, for
// tests that simulate traffic keeping a slot alive.
func mustAcquireTouch(t *testing.T, tracker *ipLimitTracker, metadata *adapter.InboundContext) (release, touch func()) {
	t.Helper()
	release, touch, err := tracker.acquire(metadata)
	if err != nil {
		t.Fatalf("acquire(%s/%s/%s) = %v, want success", metadata.User, metadata.Inbound, metadata.Source.Addr, err)
	}
	if release == nil {
		// Nothing claimed (unlimited scope): hand back no-ops so tests can
		// release/touch unconditionally.
		return func() {}, func() {}
	}
	return release, touch
}

func mustReject(t *testing.T, tracker *ipLimitTracker, metadata *adapter.InboundContext) *ipLimitExceededError {
	t.Helper()
	release, _, err := tracker.acquire(metadata)
	if err == nil {
		if release != nil {
			release()
		}
		t.Fatalf("acquire(%s/%s/%s) succeeded, want ip limit rejection", metadata.User, metadata.Inbound, metadata.Source.Addr)
	}
	var exceeded *ipLimitExceededError
	if !errors.As(err, &exceeded) {
		t.Fatalf("acquire error = %T %v, want *ipLimitExceededError", err, err)
	}
	return exceeded
}

// TestIPLimitUserScopeRejectsOverLimit pins the core behaviour: the first
// `limit` distinct IPs connect, a further IP is rejected at connection time,
// and the same IP may hold any number of connections on its one slot.
func TestIPLimitUserScopeRejectsOverLimit(t *testing.T) {
	tracker, _ := newTestTracker(map[string]int{"alice": 2}, nil, time.Minute)

	release1 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release2 := mustAcquire(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.2"))
	// Same IP again, on either inbound: same slot, always allowed.
	release1b := mustAcquire(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.1"))
	// A third IP is over the user-wide limit, whichever inbound it uses.
	exceeded := mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.3"))
	if exceeded.nodeScope || exceeded.limit != 2 {
		t.Fatalf("rejection = %+v, want user scope limit 2", exceeded)
	}
	// Another user is unaffected (and claims nothing: bob has no limit).
	if releaseBob, _, err := tracker.acquire(ipMetadata("bob", "vless-1", "203.0.113.3")); err != nil || releaseBob != nil {
		t.Fatalf("unlimited user acquire = (release set: %v, %v), want (nil, nil)", releaseBob != nil, err)
	}

	release1()
	release1b()
	release2()
}

// TestIPLimitZeroAndUnconfiguredAreUnlimited covers ip_limit=0 / absent: the
// tracker is nil when nothing is configured, and a user without a limit in a
// configured tracker claims nothing.
func TestIPLimitZeroAndUnconfiguredAreUnlimited(t *testing.T) {
	if tracker := newIPLimitTracker(nil, nil, 0); tracker != nil {
		t.Fatal("tracker created without any limit")
	}
	if tracker := newIPLimitTracker(map[string]int{"alice": 0}, map[string]int{"vless-1": 0}, 0); tracker != nil {
		t.Fatal("tracker created with only zero limits")
	}
	var nilTracker *ipLimitTracker
	if release, touch, err := nilTracker.acquire(ipMetadata("alice", "vless-1", "203.0.113.1")); release != nil || touch != nil || err != nil {
		t.Fatalf("nil tracker acquire = (release set: %v, %v), want (nil, nil)", release != nil, err)
	}

	tracker, _ := newTestTracker(map[string]int{"alice": 1}, nil, time.Minute)
	for i := 0; i < 5; i++ {
		release, _, err := tracker.acquire(ipMetadata("bob", "vless-1", "203.0.113.9"))
		if release != nil || err != nil {
			t.Fatalf("unlimited user acquire = (release set: %v, %v), want (nil, nil)", release != nil, err)
		}
	}
}

// TestIPLimitGracePeriod pins slot release: closing the last connection does
// not free the slot immediately (connection churn must not let another IP
// snatch it), the original IP may reconnect during the grace period, and
// after the grace period a new IP takes the slot.
func TestIPLimitGracePeriod(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, 90*time.Second)

	release := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release()
	// Within grace: a new IP is still rejected, the owner reconnects fine.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	releaseAgain := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	releaseAgain()
	// Grace restarts from the last close.
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(2 * time.Second)
	releaseNew := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	// Now the old IP is the outsider.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	releaseNew()
}

// TestIPLimitReleaseIsIdempotentAndRefcounted: double-closing a
// connection must not corrupt the slot, and releasing a connection
// whose slot already expired (idle-held past the grace period) must not
// free the slot another IP has since taken.
func TestIPLimitReleaseIsIdempotentAndRefcounted(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, time.Minute)

	release1 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release2 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release1()
	release1() // double close
	clock.Advance(30 * time.Second)
	// Within the grace period of the last activity the slot is held.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(31 * time.Second)
	// The second connection is still open but idle past the grace
	// period: the slot expires by inactivity, refs notwithstanding.
	release3 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	// The idle connection finally closes (twice): orphan release must
	// not free the new owner's slot.
	release2()
	release2()
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release3()
	clock.Advance(2 * time.Minute)
	release4 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release4()
}

// TestIPLimitInboundScopeIsNodeTotal: inbound_ip_limits caps the distinct
// source IPs on the inbound in total, across all users combined — not a
// per-user allowance. Connections without an auth_user count towards the
// total, the same IP shared by several users holds one slot, and another
// inbound has its own total.
func TestIPLimitInboundScopeIsNodeTotal(t *testing.T) {
	tracker, _ := newTestTracker(nil, map[string]int{"vless-1": 2, "tuic-1": 1}, time.Minute)

	release1 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release2 := mustAcquire(t, tracker, ipMetadata("bob", "vless-1", "203.0.113.2"))
	// Node total full (2 IPs from two different users): a third user with
	// a third IP is rejected even though she has no user limit at all.
	exceeded := mustReject(t, tracker, ipMetadata("carol", "vless-1", "203.0.113.3"))
	if !exceeded.nodeScope || exceeded.inbound != "vless-1" || exceeded.limit != 2 {
		t.Fatalf("rejection = %+v, want node scope limit 2 on vless-1", exceeded)
	}
	// Same IP as an existing slot, whoever uses it: one shared slot.
	release3 := mustAcquire(t, tracker, ipMetadata("carol", "vless-1", "203.0.113.1"))
	release4 := mustAcquire(t, tracker, ipMetadata("", "vless-1", "203.0.113.2"))
	// No auth_user with a new IP counts towards (and is rejected by) the
	// node total: this is the single-user Shadowsocks / Snell case.
	exceeded = mustReject(t, tracker, ipMetadata("", "vless-1", "203.0.113.4"))
	if !exceeded.nodeScope || exceeded.user != "" {
		t.Fatalf("rejection = %+v, want node scope with no user", exceeded)
	}
	// Another inbound has its own total.
	release5 := mustAcquire(t, tracker, ipMetadata("carol", "tuic-1", "203.0.113.3"))
	mustReject(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.4"))

	release1()
	release2()
	release3()
	release4()
	release5()
}

// TestIPLimitNodeTotalGracePeriod: the grace period applies to the node
// total too — after the last connection from the slot-owning IP closes,
// another user's (or an unauthenticated) new IP stays rejected until the
// grace expires, while the owning IP may reconnect at any time.
func TestIPLimitNodeTotalGracePeriod(t *testing.T) {
	tracker, clock := newTestTracker(nil, map[string]int{"vless-1": 1}, 90*time.Second)

	release := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release()
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("bob", "vless-1", "203.0.113.2"))
	mustReject(t, tracker, ipMetadata("", "vless-1", "203.0.113.2"))
	releaseAgain := mustAcquire(t, tracker, ipMetadata("", "vless-1", "203.0.113.1"))
	releaseAgain()
	// Grace restarts from the last close, whoever held the connection.
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("bob", "vless-1", "203.0.113.2"))
	clock.Advance(2 * time.Second)
	releaseNew := mustAcquire(t, tracker, ipMetadata("bob", "vless-1", "203.0.113.2"))
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	releaseNew()
}

// TestIPLimitBothScopesAtomic: when the node scope rejects, the user scope
// must not claim (or grace-refresh) a slot for the rejected IP; otherwise
// rejected retries would squat the user-wide slot.
func TestIPLimitBothScopesAtomic(t *testing.T) {
	tracker, clock := newTestTracker(
		map[string]int{"alice": 2},
		map[string]int{"vless-1": 1},
		time.Minute,
	)

	// IP1 takes the only vless-1 slot and one user slot.
	release1 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	// IP2 on vless-1 is rejected by the node scope.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	// IP2 on another inbound must still fit the user limit (2): the
	// rejection above claimed nothing.
	release2 := mustAcquire(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.2"))
	// User limit now full: IP3 rejected everywhere.
	mustReject(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.3"))

	release1()
	release2()
	clock.Advance(2 * time.Minute)
	// Everything expired: IP3 fits again.
	release3 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.3"))
	release3()
}

// TestIPLimitBothScopesAtomicUserRejects is the reverse direction: when
// the user scope rejects, the node scope must not claim a slot for the
// rejected IP either.
func TestIPLimitBothScopesAtomicUserRejects(t *testing.T) {
	tracker, _ := newTestTracker(
		map[string]int{"alice": 1},
		map[string]int{"vless-1": 2},
		time.Minute,
	)

	// Alice fills her user limit on another inbound; bob takes one of the
	// two vless-1 node slots.
	release1 := mustAcquire(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.1"))
	release2 := mustAcquire(t, tracker, ipMetadata("bob", "vless-1", "203.0.113.2"))
	// Alice from a new IP on vless-1 is rejected by her user scope.
	exceeded := mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.3"))
	if exceeded.nodeScope {
		t.Fatalf("rejection = %+v, want user scope", exceeded)
	}
	// The rejected IP claimed no node slot: carol may still take the
	// second vless-1 slot from that very IP.
	release3 := mustAcquire(t, tracker, ipMetadata("carol", "vless-1", "203.0.113.3"))
	// Node total now genuinely full.
	mustReject(t, tracker, ipMetadata("dave", "vless-1", "203.0.113.4"))

	release1()
	release2()
	release3()
}

// TestIPLimitUnusableSourceAllowed: loopback / missing source IPs are never
// limited — that is the CDN / SNI-split case where every client would
// otherwise share one bucket. A missing user is not exempt from the node
// total, though: it is only the source identity that can exempt a
// connection.
func TestIPLimitUnusableSourceAllowed(t *testing.T) {
	tracker, _ := newTestTracker(map[string]int{"alice": 1}, map[string]int{"vless-1": 1}, time.Minute)

	release := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	defer release()
	// No auth_user, real source IP, node total full: rejected.
	mustReject(t, tracker, ipMetadata("", "vless-1", "203.0.113.2"))
	for _, metadata := range []*adapter.InboundContext{
		ipMetadata("alice", "vless-1", "127.0.0.1"),
		ipMetadata("alice", "vless-1", "::1"),
		ipMetadata("alice", "vless-1", "0.0.0.0"),
		ipMetadata("alice", "vless-1", "::"),
		ipMetadata("alice", "vless-1", ""),
		ipMetadata("", "vless-1", "127.0.0.1"),
		ipMetadata("", "vless-1", ""),
		nil,
	} {
		release, touch, err := tracker.acquire(metadata)
		if release != nil || touch != nil || err != nil {
			t.Fatalf("acquire(%+v) = (release set: %v, %v), want (nil, nil)", metadata, release != nil, err)
		}
	}
}

// TestIPLimitIPv4MappedAndIPv6: an IPv4-mapped IPv6 source is the same slot
// as the plain IPv4 address; distinct IPv6 addresses are distinct slots.
func TestIPLimitIPv4MappedAndIPv6(t *testing.T) {
	tracker, _ := newTestTracker(map[string]int{"alice": 1}, nil, time.Minute)

	release1 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "::ffff:203.0.113.1"))
	release2 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "2001:db8::1"))
	release1()
	release2()
}

// TestIPLimitRejectLogThrottling: repeat rejections for the same
// user/inbound/IP are marked throttled within the interval, then log again.
func TestIPLimitRejectLogThrottling(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, time.Hour)

	release := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	defer release()
	if exceeded := mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2")); exceeded.throttled {
		t.Fatal("first rejection marked throttled")
	}
	if exceeded := mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2")); !exceeded.throttled {
		t.Fatal("repeat rejection not throttled")
	}
	// A different IP logs on its own.
	if exceeded := mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.3")); exceeded.throttled {
		t.Fatal("rejection for a different IP marked throttled")
	}
	clock.Advance(ipLimitLogInterval + time.Second)
	if exceeded := mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2")); exceeded.throttled {
		t.Fatal("rejection after the throttle interval still throttled")
	}
}

// TestIPLimitConcurrentAcquire: racing connections from distinct IPs admit
// exactly `limit` of them.
func TestIPLimitConcurrentAcquire(t *testing.T) {
	tracker, _ := newTestTracker(map[string]int{"alice": 3}, nil, time.Minute)

	const attempts = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	var releases []func()
	admitted := 0
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			metadata := ipMetadata("alice", "vless-1", netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String())
			release, _, err := tracker.acquire(metadata)
			if err == nil {
				mu.Lock()
				admitted++
				releases = append(releases, release)
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if admitted != 3 {
		t.Fatalf("admitted %d distinct IPs, want exactly 3", admitted)
	}
	for _, release := range releases {
		release()
	}
}

// TestIPLimitConcurrentNodeTotal: racing connections from distinct users
// and distinct IPs admit exactly the node total, no more.
func TestIPLimitConcurrentNodeTotal(t *testing.T) {
	tracker, _ := newTestTracker(nil, map[string]int{"vless-1": 3}, time.Minute)

	const attempts = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	var releases []func()
	admitted := 0
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user := ""
			if i%2 == 0 {
				user = "user-" + netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String()
			}
			metadata := ipMetadata(user, "vless-1", netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String())
			release, _, err := tracker.acquire(metadata)
			if err == nil {
				mu.Lock()
				admitted++
				releases = append(releases, release)
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if admitted != 3 {
		t.Fatalf("admitted %d distinct IPs, want exactly the node total 3", admitted)
	}
	for _, release := range releases {
		release()
	}
}

// TestOutboundIPLimitRejectsNewConnection exercises the outbound wiring: an
// over-limit TCP connection is closed without being forwarded, an allowed
// one is forwarded, and closing it eventually frees the slot.
func TestOutboundIPLimitRejectsNewConnection(t *testing.T) {
	finalOutbound := newFakeOutbound("direct")
	outboundManager := &fakeOutboundManager{
		byTag:           map[string]adapter.Outbound{"direct": finalOutbound},
		defaultOutbound: finalOutbound,
	}
	connectionManager := &recordingConnectionManager{called: make(chan struct{}, 4)}
	ctx := service.ContextWithRegistry(context.Background(), service.NewRegistry())
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outboundManager)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, connectionManager)
	ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())

	instance, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", option.BandwidthLimiterOutboundOptions{
		Strategy: "users",
		Users: []option.BandwidthLimiterUser{{
			Name:     "alice",
			Strategy: "global",
			Mode:     "bidirectional",
			Speed:    mustSpeed(t, "10MB"),
			IPLimit:  1,
		}},
		InboundIPLimits:     map[string]int{"vless-1": 1},
		IPLimitGraceSeconds: 1,
		Route:               option.RouteOptions{Final: "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	limiter := instance.(*Outbound)
	scope := adapter.NewScope(ctx, logger.NOP())
	defer scope.Close()
	if err = limiter.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}

	// Drive the grace period with a fake clock instead of sleeping.
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	limiter.ipLimits.now = clock.Now

	connect := func(sourceIP string) (wrapped net.Conn, forwarded bool) {
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()
		metadata := adapter.InboundContext{
			Inbound:     "vless-1",
			User:        "alice",
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(sourceIP), Port: 12345},
			Destination: M.ParseSocksaddrHostPort("example.com", 443),
		}
		limiter.NewConnection(ctx, clientConn, metadata, nil)
		select {
		case <-connectionManager.called:
			return connectionManager.conn, true
		default:
			return nil, false
		}
	}

	first, forwarded := connect("203.0.113.1")
	if !forwarded {
		t.Fatal("first connection was not forwarded")
	}
	if _, forwarded := connect("203.0.113.2"); forwarded {
		t.Fatal("over-limit connection was forwarded")
	}
	second, forwarded := connect("203.0.113.1")
	if !forwarded {
		t.Fatal("same-IP connection was not forwarded")
	}
	// Closing both wrapped connections starts the grace period; the slot
	// is still held until it expires.
	first.Close()
	second.Close()
	if _, forwarded := connect("203.0.113.2"); forwarded {
		t.Fatal("connection forwarded during the grace period")
	}
	clock.Advance(2 * time.Second)
	third, forwarded := connect("203.0.113.2")
	if !forwarded {
		t.Fatal("connection not forwarded after the grace period")
	}
	third.Close()
}

// TestOutboundIPLimitConfigValidation: negative limits are config errors,
// not silently unlimited.
func TestOutboundIPLimitConfigValidation(t *testing.T) {
	base := option.BandwidthLimiterOutboundOptions{
		Strategy: "users",
		Users: []option.BandwidthLimiterUser{{
			Name: "alice", Strategy: "global", Mode: "bidirectional", Speed: mustSpeed(t, "10MB"),
		}},
		Route: option.RouteOptions{Final: "direct"},
	}
	ctx := service.ContextWithRegistry(context.Background(), service.NewRegistry())

	negativeUser := base
	negativeUser.Users = []option.BandwidthLimiterUser{{
		Name: "alice", Strategy: "global", Mode: "bidirectional", Speed: mustSpeed(t, "10MB"), IPLimit: -1,
	}}
	if _, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", negativeUser); err == nil {
		t.Fatal("negative ip_limit accepted")
	}

	negativeInbound := base
	negativeInbound.InboundIPLimits = map[string]int{"vless-1": -1}
	if _, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", negativeInbound); err == nil {
		t.Fatal("negative inbound_ip_limits accepted")
	}

	negativeGrace := base
	negativeGrace.IPLimitGraceSeconds = -1
	if _, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", negativeGrace); err == nil {
		t.Fatal("negative ip_limit_grace_seconds accepted")
	}

	// No IP limit fields at all: tracker stays nil, behaviour unchanged.
	instance, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", base)
	if err != nil {
		t.Fatal(err)
	}
	if instance.(*Outbound).ipLimits != nil {
		t.Fatal("ip limit tracker created for a config without IP limits")
	}
}

// fakePacketConn is a minimal N.PacketConn for the UDP path test.
type fakePacketConn struct {
	closed bool
}

func (c *fakePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	return M.Socksaddr{}, errors.New("no packets")
}
func (c *fakePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error { return nil }
func (c *fakePacketConn) Close() error                                                  { c.closed = true; return nil }
func (c *fakePacketConn) LocalAddr() net.Addr                                           { return nil }
func (c *fakePacketConn) SetDeadline(t time.Time) error                                 { return nil }
func (c *fakePacketConn) SetReadDeadline(t time.Time) error                             { return nil }
func (c *fakePacketConn) SetWriteDeadline(t time.Time) error                            { return nil }

// TestOutboundIPLimitRejectsNewPacketConnection is the UDP twin of the TCP
// test: a UDP session from an over-limit IP is closed without forwarding,
// and TCP and UDP sessions from the same IP share one slot.
func TestOutboundIPLimitRejectsNewPacketConnection(t *testing.T) {
	finalOutbound := newFakeOutbound("direct")
	outboundManager := &fakeOutboundManager{
		byTag:           map[string]adapter.Outbound{"direct": finalOutbound},
		defaultOutbound: finalOutbound,
	}
	connectionManager := &recordingConnectionManager{called: make(chan struct{}, 4)}
	ctx := service.ContextWithRegistry(context.Background(), service.NewRegistry())
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outboundManager)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, connectionManager)
	ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())

	instance, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", option.BandwidthLimiterOutboundOptions{
		Strategy: "users",
		Users: []option.BandwidthLimiterUser{{
			Name: "alice", Strategy: "global", Mode: "bidirectional",
			Speed: mustSpeed(t, "10MB"), IPLimit: 1,
		}},
		Route: option.RouteOptions{Final: "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	limiter := instance.(*Outbound)
	scope := adapter.NewScope(ctx, logger.NOP())
	defer scope.Close()
	if err = limiter.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}

	packetConnect := func(sourceIP string) (*fakePacketConn, bool) {
		conn := &fakePacketConn{}
		metadata := adapter.InboundContext{
			Inbound:     "tuic-1",
			User:        "alice",
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(sourceIP), Port: 12345},
			Destination: M.ParseSocksaddrHostPort("example.com", 53),
		}
		limiter.NewPacketConnection(ctx, conn, metadata, nil)
		select {
		case <-connectionManager.called:
			return conn, true
		default:
			return conn, false
		}
	}

	if _, forwarded := packetConnect("203.0.113.1"); !forwarded {
		t.Fatal("first UDP session was not forwarded")
	}
	rejected, forwarded := packetConnect("203.0.113.2")
	if forwarded {
		t.Fatal("over-limit UDP session was forwarded")
	}
	if !rejected.closed {
		t.Fatal("over-limit UDP session was not closed")
	}
	// TCP from the slot-owning IP shares the slot with its UDP session.
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	limiter.NewConnection(ctx, clientConn, adapter.InboundContext{
		Inbound:     "vless-1",
		User:        "alice",
		Source:      M.Socksaddr{Addr: netip.MustParseAddr("203.0.113.1"), Port: 12345},
		Destination: M.ParseSocksaddrHostPort("example.com", 443),
	}, nil)
	select {
	case <-connectionManager.called:
	default:
		t.Fatal("TCP connection from the slot-owning IP was not forwarded")
	}
}

// TestOutboundIPLimitNodeTotalAcrossUsers exercises the outbound wiring for
// the whole-node ceiling: alice and bob each have a generous user limit,
// but the node total is 1, so bob's second IP is refused at connection
// time. A connection with no auth_user (single-user protocol routed in by
// inbound tag) counts towards the same total and is forwarded unshaped
// when it fits; an unknown named user is still a config error.
func TestOutboundIPLimitNodeTotalAcrossUsers(t *testing.T) {
	finalOutbound := newFakeOutbound("direct")
	outboundManager := &fakeOutboundManager{
		byTag:           map[string]adapter.Outbound{"direct": finalOutbound},
		defaultOutbound: finalOutbound,
	}
	connectionManager := &recordingConnectionManager{called: make(chan struct{}, 8)}
	ctx := service.ContextWithRegistry(context.Background(), service.NewRegistry())
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outboundManager)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, connectionManager)
	ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())

	instance, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", option.BandwidthLimiterOutboundOptions{
		Strategy: "users",
		Users: []option.BandwidthLimiterUser{
			{Name: "alice", Strategy: "global", Mode: "bidirectional", Speed: mustSpeed(t, "10MB"), IPLimit: 5},
			{Name: "bob", Strategy: "global", Mode: "bidirectional", Speed: mustSpeed(t, "10MB"), IPLimit: 5},
		},
		InboundIPLimits: map[string]int{"vless-1": 1},
		Route:           option.RouteOptions{Final: "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	limiter := instance.(*Outbound)
	scope := adapter.NewScope(ctx, logger.NOP())
	defer scope.Close()
	if err = limiter.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}

	connect := func(user, sourceIP string) (net.Conn, bool) {
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()
		metadata := adapter.InboundContext{
			Inbound:     "vless-1",
			User:        user,
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(sourceIP), Port: 12345},
			Destination: M.ParseSocksaddrHostPort("example.com", 443),
		}
		limiter.NewConnection(ctx, clientConn, metadata, nil)
		select {
		case <-connectionManager.called:
			return connectionManager.conn, true
		default:
			return nil, false
		}
	}

	alice, forwarded := connect("alice", "203.0.113.1")
	if !forwarded {
		t.Fatal("alice's first connection was not forwarded")
	}
	// Bob is well under his own user limit (5), but the node total (1)
	// is already held by alice's IP: refused.
	if _, forwarded := connect("bob", "203.0.113.2"); forwarded {
		t.Fatal("bob's connection forwarded past the node total")
	}
	// Bob from the slot-owning IP shares the one slot.
	bob, forwarded := connect("bob", "203.0.113.1")
	if !forwarded {
		t.Fatal("bob's same-IP connection was not forwarded")
	}
	// No auth_user: a new IP is refused by the node total, the owning IP
	// is forwarded (unshaped: no per-user speed entry exists for it).
	if _, forwarded := connect("", "203.0.113.2"); forwarded {
		t.Fatal("unauthenticated connection forwarded past the node total")
	}
	anon, forwarded := connect("", "203.0.113.1")
	if !forwarded {
		t.Fatal("unauthenticated same-IP connection was not forwarded")
	}
	// An unknown named user remains a config error, not silent bypass.
	if _, forwarded := connect("mallory", "203.0.113.1"); forwarded {
		t.Fatal("unknown user's connection was forwarded")
	}
	// UDP sessions share the same node total.
	packetConn := &fakePacketConn{}
	limiter.NewPacketConnection(ctx, packetConn, adapter.InboundContext{
		Inbound:     "vless-1",
		Source:      M.Socksaddr{Addr: netip.MustParseAddr("203.0.113.2"), Port: 12345},
		Destination: M.ParseSocksaddrHostPort("example.com", 53),
	}, nil)
	select {
	case <-connectionManager.called:
		t.Fatal("unauthenticated UDP session forwarded past the node total")
	default:
	}
	if !packetConn.closed {
		t.Fatal("over-limit UDP session was not closed")
	}

	alice.Close()
	bob.Close()
	anon.Close()
}

// TestOutboundEmptyNameUserPlaceholder: the panel routes no-auth_user
// inbounds into the users limiter by inbound tag and adds an empty-name
// users[] entry to receive that traffic. The kernel must accept the
// empty name (no validation) and shape unauthenticated connections with
// that entry's strategy, while the node total still applies.
func TestOutboundEmptyNameUserPlaceholder(t *testing.T) {
	finalOutbound := newFakeOutbound("direct")
	outboundManager := &fakeOutboundManager{
		byTag:           map[string]adapter.Outbound{"direct": finalOutbound},
		defaultOutbound: finalOutbound,
	}
	connectionManager := &recordingConnectionManager{called: make(chan struct{}, 4)}
	ctx := service.ContextWithRegistry(context.Background(), service.NewRegistry())
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outboundManager)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, connectionManager)
	ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())

	instance, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", option.BandwidthLimiterOutboundOptions{
		Strategy: "users",
		Users: []option.BandwidthLimiterUser{
			{Name: "alice", Strategy: "global", Mode: "bidirectional", Speed: mustSpeed(t, "10MB")},
			{Name: "", Strategy: "global", Mode: "bidirectional", Speed: mustSpeed(t, "10MB")},
		},
		InboundIPLimits: map[string]int{"ss-single-1": 1},
		Route:           option.RouteOptions{Final: "direct"},
	})
	if err != nil {
		t.Fatalf("empty-name placeholder user rejected: %v", err)
	}
	limiter := instance.(*Outbound)
	scope := adapter.NewScope(ctx, logger.NOP())
	defer scope.Close()
	if err = limiter.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}

	connect := func(sourceIP string) (net.Conn, bool) {
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()
		limiter.NewConnection(ctx, clientConn, adapter.InboundContext{
			Inbound:     "ss-single-1",
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(sourceIP), Port: 12345},
			Destination: M.ParseSocksaddrHostPort("example.com", 443),
		}, nil)
		select {
		case <-connectionManager.called:
			return connectionManager.conn, true
		default:
			return nil, false
		}
	}

	first, forwarded := connect("203.0.113.1")
	if !forwarded {
		t.Fatal("unauthenticated connection via empty-name placeholder was not forwarded")
	}
	if _, forwarded := connect("203.0.113.2"); forwarded {
		t.Fatal("second unauthenticated IP forwarded past the node total")
	}
	first.Close()
}

// TestIPLimitIdleHeldConnectionExpires is the 2026-12-24 field bug: the
// slot-owning connection never closes and never moves traffic again
// (phone switched node/network, half-open / idle pooled connection), so
// a close-based release held the slot forever and the new IP was still
// rejected minutes later, far past the grace period. The slot must
// expire one grace period after the last activity, connection still
// open or not, and the old IP then needs a fresh claim like anyone else.
func TestIPLimitIdleHeldConnectionExpires(t *testing.T) {
	tracker, clock := newTestTracker(nil, map[string]int{"vless-1": 1}, 90*time.Second)

	// IP1 connects and goes idle without closing (no release, no touch).
	releaseIdle, touchIdle := mustAcquireTouch(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(2 * time.Second)
	// Past the grace period since the last activity: IP2 takes the slot
	// even though IP1's connection is still open.
	releaseNew := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	// IP1 is now the outsider for new connections.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	// Traffic on the old idle connection touches only its pruned orphan
	// slot; it must not resurrect IP1's claim or disturb IP2's.
	touchIdle()
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	releaseNewAgain := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	// The old connection finally closing is likewise harmless.
	releaseIdle()
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	releaseNew()
	releaseNewAgain()
}

// TestIPLimitTrafficKeepsSlot: a connection that keeps moving traffic
// holds its slot indefinitely, however long it stays open; once the
// traffic stops, the slot expires one grace period after the last touch.
func TestIPLimitTrafficKeepsSlot(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, 90*time.Second)

	release, touch := mustAcquireTouch(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	// Traffic every 60s for ten minutes: never released.
	for i := 0; i < 10; i++ {
		clock.Advance(60 * time.Second)
		touch()
		mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	}
	// Traffic stops but the connection stays open (idle pooled conn):
	// still held inside the grace period, released after it.
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(2 * time.Second)
	releaseNew := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	release()
	releaseNew()
}

// TestIPLimitRejectedAttemptDoesNotRefresh: rejected retries neither
// extend the holder's grace nor claim/refresh a slot for the rejected
// IP, so the slot still frees one grace period after the holder's last
// activity however often the outsider retries inside the window.
func TestIPLimitRejectedAttemptDoesNotRefresh(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, 90*time.Second)

	release := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release() // normal close: grace runs from here
	for _, advance := range []time.Duration{30 * time.Second, 30 * time.Second, 29 * time.Second} {
		clock.Advance(advance)
		mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	}
	// 89s after the close, despite rejections at 30/60/89s.
	clock.Advance(2 * time.Second)
	releaseNew := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	releaseNew()

	// Same while the holder is idle-held open: rejections do not push
	// the expiry out.
	clock.Advance(91 * time.Second) // let IP2's closed slot expire first
	releaseIdle := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	clock.Advance(80 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(11 * time.Second)
	releaseNew2 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	releaseIdle()
	releaseNew2()
}

// TestIPLimitConnWrapperTouchesOnTraffic: the conn wrapper touches the
// slot on Read/Write data (both directions) and releases on Close; the
// packet wrapper does the same on ReadFrom/WriteTo.
func TestIPLimitConnWrapperTouchesOnTraffic(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, 90*time.Second)

	release, touch := mustAcquireTouch(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	wrapped := wrapConnIPLimit(clientConn, release, touch)
	// Idle past half the grace, then traffic in each direction keeps
	// the slot: expiry is measured from the last chunk, not the claim.
	clock.Advance(80 * time.Second)
	go func() { _, _ = serverConn.Write([]byte("ping")) }()
	buf := make([]byte, 4)
	if _, err := wrapped.Read(buf); err != nil {
		t.Fatal(err)
	}
	clock.Advance(80 * time.Second)
	go func() { _, _ = serverConn.Read(buf) }()
	if _, err := wrapped.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	clock.Advance(80 * time.Second)
	// 240s after the claim, 80s after the last traffic: still held.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	// Close is the last activity; the slot frees one grace after it.
	wrapped.Close()
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(2 * time.Second)
	releaseNew := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	releaseNew()
}

// fakeNetPacketConn is a minimal net.PacketConn with scripted reads.
type fakeNetPacketConn struct {
	readData []byte
	closed   bool
}

func (c *fakeNetPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return copy(p, c.readData), &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 12345}, nil
}
func (c *fakeNetPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) { return len(p), nil }
func (c *fakeNetPacketConn) Close() error                                 { c.closed = true; return nil }
func (c *fakeNetPacketConn) LocalAddr() net.Addr                          { return nil }
func (c *fakeNetPacketConn) SetDeadline(t time.Time) error                { return nil }
func (c *fakeNetPacketConn) SetReadDeadline(t time.Time) error            { return nil }
func (c *fakeNetPacketConn) SetWriteDeadline(t time.Time) error           { return nil }

func TestIPLimitPacketConnWrapperTouchesOnTraffic(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, 90*time.Second)

	release, touch := mustAcquireTouch(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.1"))
	raw := &fakeNetPacketConn{readData: []byte("data")}
	wrapped := wrapPacketConnIPLimit(raw, release, touch)
	clock.Advance(80 * time.Second)
	if _, _, err := wrapped.ReadFrom(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	clock.Advance(80 * time.Second)
	if _, err := wrapped.WriteTo([]byte("data"), &net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 53}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(80 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.2"))
	wrapped.Close()
	if !raw.closed {
		t.Fatal("packet wrapper Close did not close the underlying conn")
	}
	clock.Advance(91 * time.Second)
	releaseNew := mustAcquire(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.2"))
	releaseNew()
}

// onlyWriter hides any optional writer interfaces (bytes.Buffer has
// ReadFrom) so io.Copy must take the source's WriteTo path.
type onlyWriter struct{ w io.Writer }

func (w onlyWriter) Write(p []byte) (int, error) { return w.w.Write(p) }

// TestIPLimitConnWrapperReadFromWriteToTouch: ReadFrom and WriteTo on
// the IP-limit conn wrapper must keep touching the slot's lastActivity
// on every non-zero chunk, just like Read/Write, so a busy connection
// copied via io.Copy does not lose its slot after the grace period.
// The wrapper also must not expose SyscallConn (kernel splice would
// bypass Read/Write and skip touch entirely).
func TestIPLimitConnWrapperReadFromWriteToTouch(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, 90*time.Second)
	release, touch := mustAcquireTouch(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	wrapped := wrapConnIPLimit(clientConn, release, touch)
	if _, hasSyscallConn := wrapped.(interface {
		SyscallConn() (syscall.RawConn, error)
	}); hasSyscallConn {
		t.Fatal("IP-limit conn wrapper exposes SyscallConn; splice would bypass touch")
	}

	// ReadFrom (io.Copy into the conn): idle 80s, then one chunk moves
	// through the wrapper and refreshes lastActivity.
	clock.Advance(80 * time.Second)
	readFromDone := make(chan error, 1)
	go func() {
		_, err := wrapped.(io.ReaderFrom).ReadFrom(strings.NewReader("hello"))
		readFromDone <- err
	}()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(serverConn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Fatalf("ReadFrom copied %q, want hello", buf)
	}
	if err := <-readFromDone; err != nil {
		t.Fatal(err)
	}
	clock.Advance(80 * time.Second)
	// 160s after the claim, 80s after the last ReadFrom traffic: held.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))

	// WriteTo (io.Copy out of the conn): server sends a chunk and closes;
	// the chunk read through the wrapper refreshes lastActivity again.
	writeToDone := make(chan error, 1)
	var got bytes.Buffer
	go func() {
		_, err := wrapped.(io.WriterTo).WriteTo(onlyWriter{&got})
		writeToDone <- err
	}()
	if _, err := serverConn.Write([]byte("world")); err != nil {
		t.Fatal(err)
	}
	serverConn.Close()
	if err := <-writeToDone; err != nil {
		t.Fatal(err)
	}
	if got.String() != "world" {
		t.Fatalf("WriteTo copied %q, want world", got.String())
	}
	clock.Advance(80 * time.Second)
	// 240s after the claim, 80s after the last WriteTo traffic: held.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))

	// Close is the last activity; the slot frees one grace later.
	wrapped.Close()
	clock.Advance(89 * time.Second)
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	clock.Advance(2 * time.Second)
	releaseNew := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	releaseNew()
}

// halfCloseConn is a net.Conn stub that records CloseRead / CloseWrite
// pass-through calls.
type halfCloseConn struct {
	net.Conn
	closeReads  int
	closeWrites int
}

func (c *halfCloseConn) CloseRead() error  { c.closeReads++; return nil }
func (c *halfCloseConn) CloseWrite() error { c.closeWrites++; return nil }

// TestIPLimitConnWrapperHalfClose: CloseRead / CloseWrite are passed
// through when the underlying conn supports them, and report an error
// (os.ErrInvalid) instead of faking success when it does not.
func TestIPLimitConnWrapperHalfClose(t *testing.T) {
	base, basePeer := net.Pipe()
	defer basePeer.Close()
	underlying := &halfCloseConn{Conn: base}
	wrapped := wrapConnIPLimit(underlying, func() {}, func() {})
	closeReader, hasCloseRead := wrapped.(interface{ CloseRead() error })
	closeWriter, hasCloseWrite := wrapped.(interface{ CloseWrite() error })
	if !hasCloseRead || !hasCloseWrite {
		t.Fatal("IP-limit conn wrapper does not expose CloseRead / CloseWrite")
	}
	if err := closeReader.CloseRead(); err != nil {
		t.Fatalf("CloseRead = %v", err)
	}
	if err := closeWriter.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite = %v", err)
	}
	if underlying.closeReads != 1 || underlying.closeWrites != 1 {
		t.Fatalf("half-close pass-through = (%d, %d), want (1, 1)", underlying.closeReads, underlying.closeWrites)
	}

	plain, plainPeer := net.Pipe()
	defer plainPeer.Close()
	plainWrapped := wrapConnIPLimit(plain, func() {}, func() {})
	if err := plainWrapped.(interface{ CloseWrite() error }).CloseWrite(); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("CloseWrite on non-supporting conn = %v, want os.ErrInvalid", err)
	}
	if err := plainWrapped.(interface{ CloseRead() error }).CloseRead(); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("CloseRead on non-supporting conn = %v, want os.ErrInvalid", err)
	}
}

// TestOutboundIPLimitIdleHeldConnectionExpires is the outbound wiring of
// the field bug: the first connection stays open and idle (never
// closed, no traffic), and after the grace period a new IP is forwarded
// anyway. The idle connection itself is never kicked.
func TestOutboundIPLimitIdleHeldConnectionExpires(t *testing.T) {
	finalOutbound := newFakeOutbound("direct")
	outboundManager := &fakeOutboundManager{
		byTag:           map[string]adapter.Outbound{"direct": finalOutbound},
		defaultOutbound: finalOutbound,
	}
	connectionManager := &recordingConnectionManager{called: make(chan struct{}, 4)}
	ctx := service.ContextWithRegistry(context.Background(), service.NewRegistry())
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outboundManager)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, connectionManager)
	ctx = service.ContextWith[log.Factory](ctx, log.NewNOPFactory())

	instance, err := NewOutbound(ctx, nil, logger.NOP(), "limit-users", option.BandwidthLimiterOutboundOptions{
		Strategy: "users",
		Users: []option.BandwidthLimiterUser{{
			Name:     "alice",
			Strategy: "global",
			Mode:     "bidirectional",
			Speed:    mustSpeed(t, "10MB"),
			IPLimit:  1,
		}},
		InboundIPLimits:     map[string]int{"vless-1": 1},
		IPLimitGraceSeconds: 90,
		Route:               option.RouteOptions{Final: "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	limiter := instance.(*Outbound)
	scope := adapter.NewScope(ctx, logger.NOP())
	defer scope.Close()
	if err = limiter.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	limiter.ipLimits.now = clock.Now

	connect := func(sourceIP string) (wrapped net.Conn, forwarded bool) {
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()
		metadata := adapter.InboundContext{
			Inbound:     "vless-1",
			User:        "alice",
			Source:      M.Socksaddr{Addr: netip.MustParseAddr(sourceIP), Port: 12345},
			Destination: M.ParseSocksaddrHostPort("example.com", 443),
		}
		limiter.NewConnection(ctx, clientConn, metadata, nil)
		select {
		case <-connectionManager.called:
			return connectionManager.conn, true
		default:
			return nil, false
		}
	}

	idle, forwarded := connect("203.0.113.1")
	if !forwarded {
		t.Fatal("first connection was not forwarded")
	}
	// Idle-held: no close, no traffic. Inside the grace the new IP is
	// still refused; past it, forwarded despite the open idle conn.
	clock.Advance(89 * time.Second)
	if _, forwarded := connect("203.0.113.2"); forwarded {
		t.Fatal("connection forwarded during the grace period")
	}
	clock.Advance(2 * time.Second)
	second, forwarded := connect("203.0.113.2")
	if !forwarded {
		t.Fatal("new IP not forwarded after idle-held slot expiry")
	}
	// The idle connection was never kicked: closing it now is a normal
	// close, and the new owner's slot survives it.
	idle.Close()
	if _, forwarded := connect("203.0.113.1"); forwarded {
		t.Fatal("old IP forwarded while the new owner holds the slot")
	}
	second.Close()
}
