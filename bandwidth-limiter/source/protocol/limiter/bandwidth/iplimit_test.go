package bandwidth

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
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
	release, err := tracker.acquire(metadata)
	if err != nil {
		t.Fatalf("acquire(%s/%s/%s) = %v, want success", metadata.User, metadata.Inbound, metadata.Source.Addr, err)
	}
	if release == nil {
		// Nothing claimed (unlimited scope): hand back a no-op so tests can
		// release unconditionally.
		return func() {}
	}
	return release
}

func mustReject(t *testing.T, tracker *ipLimitTracker, metadata *adapter.InboundContext) *ipLimitExceededError {
	t.Helper()
	release, err := tracker.acquire(metadata)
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
	if releaseBob, err := tracker.acquire(ipMetadata("bob", "vless-1", "203.0.113.3")); err != nil || releaseBob != nil {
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
	if release, err := nilTracker.acquire(ipMetadata("alice", "vless-1", "203.0.113.1")); release != nil || err != nil {
		t.Fatalf("nil tracker acquire = (release set: %v, %v), want (nil, nil)", release != nil, err)
	}

	tracker, _ := newTestTracker(map[string]int{"alice": 1}, nil, time.Minute)
	for i := 0; i < 5; i++ {
		release, err := tracker.acquire(ipMetadata("bob", "vless-1", "203.0.113.9"))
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

// TestIPLimitReleaseIsIdempotentAndRefcounted: one IP with two connections
// keeps its slot until both close, and double-closing a connection must not
// decrement another connection's reference.
func TestIPLimitReleaseIsIdempotentAndRefcounted(t *testing.T) {
	tracker, clock := newTestTracker(map[string]int{"alice": 1}, nil, time.Minute)

	release1 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release2 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	release1()
	release1() // double close
	clock.Advance(2 * time.Minute)
	// Second connection still holds the slot well past the grace period.
	mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	release2()
	release2()
	clock.Advance(2 * time.Minute)
	release3 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	release3()
}

// TestIPLimitInboundScopeIsPerNode: inbound_ip_limits caps each user on that
// inbound only; the same user on another inbound has its own slots, and a
// user without a user-wide limit is still capped per node.
func TestIPLimitInboundScopeIsPerNode(t *testing.T) {
	tracker, _ := newTestTracker(nil, map[string]int{"vless-1": 1}, time.Minute)

	release1 := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	exceeded := mustReject(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.2"))
	if !exceeded.nodeScope || exceeded.inbound != "vless-1" {
		t.Fatalf("rejection = %+v, want node scope on vless-1", exceeded)
	}
	// Same user, same second IP, different inbound: allowed.
	release2 := mustAcquire(t, tracker, ipMetadata("alice", "tuic-1", "203.0.113.2"))
	// Different user on the limited inbound: own slot.
	release3 := mustAcquire(t, tracker, ipMetadata("bob", "vless-1", "203.0.113.2"))

	release1()
	release2()
	release3()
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

// TestIPLimitUnusableSourceAllowed: loopback / missing source IP and missing
// user are never limited — that is the CDN / SNI-split case where every
// client would otherwise share one bucket.
func TestIPLimitUnusableSourceAllowed(t *testing.T) {
	tracker, _ := newTestTracker(map[string]int{"alice": 1}, map[string]int{"vless-1": 1}, time.Minute)

	release := mustAcquire(t, tracker, ipMetadata("alice", "vless-1", "203.0.113.1"))
	defer release()
	for _, metadata := range []*adapter.InboundContext{
		ipMetadata("alice", "vless-1", "127.0.0.1"),
		ipMetadata("alice", "vless-1", "::1"),
		ipMetadata("alice", "vless-1", "0.0.0.0"),
		ipMetadata("alice", "vless-1", ""),
		ipMetadata("", "vless-1", "203.0.113.2"),
		nil,
	} {
		release, err := tracker.acquire(metadata)
		if release != nil || err != nil {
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
			release, err := tracker.acquire(metadata)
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
