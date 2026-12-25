package bandwidth

import (
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// Source-IP limits, enforced when a connection enters this outbound instead
// of after the fact: a new connection whose source IP would exceed a limit
// is rejected, existing connections are never touched.
//
// Two scopes share one tracker and are checked atomically, so a connection
// rejected by one scope consumes no slot in the other:
//
//   - user scope: users[].ip_limit caps the distinct source IPs of one
//     auth_user across every inbound routed through this outbound.
//   - node scope: inbound_ip_limits[tag] caps the distinct source IPs on
//     that inbound in total, across all users combined
//     (metadata.Inbound carries the tag). It is a whole-node ceiling, not
//     a per-user allowance: two users on the same node share the slots,
//     and connections without an auth_user (single-user Shadowsocks,
//     Snell without users, a WireGuard endpoint, ...) count towards the
//     node total too, which is what makes a node limit enforceable on
//     protocols that carry no per-user identity.
//
// Both scopes apply at once; the stricter one wins. The field name
// inbound_ip_limits is unchanged from the earlier per-user-on-node
// semantics: the panel gates emitting it on the string being present in
// the kernel binary, and older panels keep working against a kernel that
// now counts the node total (their per-node value simply becomes the
// stricter whole-node ceiling).
//
// A slot is one distinct source IP, however many TCP connections or UDP
// sessions it holds, and however many users connect from it. A slot is
// kept until the grace period (default 90s, the panel's sticky-slot
// grace) after its last activity — a connection claiming it, traffic on
// any of its connections, or a connection closing — before another IP
// may take it: clients churn connections constantly (video segments,
// QUIC migration), and releasing instantly would let a second device
// snatch the slot during a momentary gap and lock the first one out.
// The cost is symmetric: after a genuine network switch the old IP's
// slot blocks the new IP for up to the grace period.
//
// Expiry is by last activity, not by connection close: a phone that
// switches node or network leaves half-open / idle pooled connections
// behind whose Close may never fire (neither peer closes, no FIN, no
// traffic), and a close-based release would hold the slot forever,
// locking the new IP out well past the grace period (2026-12-24 field
// report: new IP still rejected minutes after the old one went away).
// An idle connection therefore stops holding its slot one grace period
// after its last traffic, while a connection that keeps moving traffic
// holds the slot indefinitely. Existing connections are never kicked
// either way; only new connections are judged.
//
// Connections with no usable source identity are never limited: a missing
// or loopback source IP means the real client address was stripped upstream
// (CDN, SNI splitting, a local reverse proxy), so every client would share
// one bucket and limiting it would lock out everyone at once. A missing
// auth_user is NOT exempt from the node scope (see above); it only means
// no user scope applies. The panel already refuses to configure node
// limits on source-hiding nodes; the loopback/missing exemption keeps the
// node scope from misfiring if such traffic is routed here anyway.

// defaultIPLimitGrace matches the panel's sticky-slot grace (ipSlotGrace in
// fanout) so kernel rejection and panel polling release a slot at roughly
// the same time while both are active.
const defaultIPLimitGrace = 90 * time.Second

// ipLimitLogInterval throttles rejection logs per user/inbound/IP: a client
// over the limit typically retries in a tight loop, and one line per retry
// would flood the log without adding information.
const ipLimitLogInterval = time.Minute

type ipLimitExceededError struct {
	user     string
	inbound  string
	sourceIP netip.Addr
	limit    int
	// nodeScope is true when the inbound (per-node) limit rejected the
	// connection, false for the user-wide limit.
	nodeScope bool
	// throttled is true when an identical rejection was already logged
	// within ipLimitLogInterval; the caller should log at debug level.
	throttled bool
}

func (e *ipLimitExceededError) Error() string {
	if e.nodeScope {
		if e.user != "" {
			return fmt.Sprintf("ip limit exceeded on inbound %s (node total, user %s): source %s would exceed %d IPs",
				e.inbound, e.user, e.sourceIP, e.limit)
		}
		return fmt.Sprintf("ip limit exceeded on inbound %s (node total): source %s would exceed %d IPs",
			e.inbound, e.sourceIP, e.limit)
	}
	return fmt.Sprintf("ip limit exceeded for user %s: source %s would exceed %d IPs",
		e.user, e.sourceIP, e.limit)
}

// ipSlotTouchInterval throttles lastActivity writes from connection
// traffic: a busy connection touches on every Read/Write chunk, and
// recording activity at most once a second is plenty against a grace
// period measured in tens of seconds.
const ipSlotTouchInterval = time.Second

type ipSlot struct {
	// refs counts live connections claiming this slot. It no longer
	// decides release (lastActivity does); it is kept so a release can
	// be accounted and for debugging. A slot whose connections are all
	// idle half-open husks has refs > 0 and still expires.
	refs int
	// lastActivity is the Unix-nano time of the slot's last activity:
	// claim, traffic on any claiming connection, or a claiming
	// connection closing. The slot is released once it has been
	// inactive for the grace period, whatever refs says. Atomic
	// because connection goroutines touch it outside the tracker lock.
	lastActivity atomic.Int64
}

// touch records traffic activity at now, throttled to one write per
// ipSlotTouchInterval. Touching a slot that was already pruned (an idle
// connection outliving its slot) only updates the orphan; the IP must
// claim a fresh slot with a new connection.
func (s *ipSlot) touch(now time.Time) {
	nano := now.UnixNano()
	if cur := s.lastActivity.Load(); nano-cur > int64(ipSlotTouchInterval) {
		s.lastActivity.CompareAndSwap(cur, nano)
	}
}

// setActivity records activity at now unconditionally (claim / close),
// never moving the timestamp backwards.
func (s *ipSlot) setActivity(now time.Time) {
	nano := now.UnixNano()
	for {
		cur := s.lastActivity.Load()
		if nano <= cur {
			return
		}
		if s.lastActivity.CompareAndSwap(cur, nano) {
			return
		}
	}
}

type ipSlotGroupKey struct {
	// scope is "" for the user-wide group (keyed by user), otherwise the
	// inbound tag of the node-total group (user is always "" there: the
	// whole node shares one group, whoever the connection belongs to).
	scope string
	user  string
}

type ipLimitTracker struct {
	userLimits    map[string]int
	inboundLimits map[string]int
	grace         time.Duration
	now           func() time.Time

	mtx          sync.Mutex
	groups       map[ipSlotGroupKey]map[netip.Addr]*ipSlot
	rejectLogged map[string]time.Time
}

// newIPLimitTracker returns nil when no limit is configured at all, so the
// outbound keeps its exact previous behaviour (and cost) for configs
// without ip_limit / inbound_ip_limits.
func newIPLimitTracker(userLimits, inboundLimits map[string]int, grace time.Duration) *ipLimitTracker {
	hasLimit := false
	for _, limit := range userLimits {
		if limit > 0 {
			hasLimit = true
		}
	}
	for _, limit := range inboundLimits {
		if limit > 0 {
			hasLimit = true
		}
	}
	if !hasLimit {
		return nil
	}
	if grace <= 0 {
		grace = defaultIPLimitGrace
	}
	return &ipLimitTracker{
		userLimits:    userLimits,
		inboundLimits: inboundLimits,
		grace:         grace,
		now:           time.Now,
		groups:        make(map[ipSlotGroupKey]map[netip.Addr]*ipSlot),
		rejectLogged:  make(map[string]time.Time),
	}
}

// acquire claims a slot for the connection described by metadata and returns
// the release function to call when the connection closes plus the touch
// function to call whenever the connection moves traffic (it keeps the
// slot's lastActivity fresh, so an active connection never loses its slot
// and an idle half-open one stops holding it after the grace period). The
// release function is idempotent. A nil tracker, an unlimited user, or an
// unusable source identity yields nil functions and no error, so callers
// can skip wrapping the connection entirely and keep the unlimited path
// unchanged. A rejected connection claims nothing and touches nothing, so
// rejected retries never refresh anyone's slot.
func (t *ipLimitTracker) acquire(metadata *adapter.InboundContext) (release func(), touch func(), err error) {
	if t == nil || metadata == nil {
		return nil, nil, nil
	}
	sourceIP := metadata.Source.Addr.Unmap().WithZone("")
	if !sourceIP.IsValid() || sourceIP.IsLoopback() || sourceIP.IsUnspecified() {
		return nil, nil, nil
	}
	type scopeLimit struct {
		key   ipSlotGroupKey
		limit int
		node  bool
	}
	var scopes []scopeLimit
	// User scope only applies to an identified user; the node scope
	// applies to every connection on the inbound, identified or not.
	if metadata.User != "" {
		if limit := t.userLimits[metadata.User]; limit > 0 {
			scopes = append(scopes, scopeLimit{ipSlotGroupKey{user: metadata.User}, limit, false})
		}
	}
	if metadata.Inbound != "" {
		if limit := t.inboundLimits[metadata.Inbound]; limit > 0 {
			scopes = append(scopes, scopeLimit{ipSlotGroupKey{scope: metadata.Inbound}, limit, true})
		}
	}
	if len(scopes) == 0 {
		return nil, nil, nil
	}

	t.mtx.Lock()
	defer t.mtx.Unlock()
	now := t.now()
	// Check every scope before claiming any, so a rejection leaves no
	// half-claimed slot behind (which would also refresh that IP's grace
	// in the other scope on every rejected retry).
	for _, scope := range scopes {
		group := t.pruneGroupLocked(scope.key, now)
		if _, held := group[sourceIP]; held {
			// This IP already owns a slot (active, or idle within the
			// grace period): always allowed, even if the group is over
			// a limit that was lowered after the slot was claimed.
			continue
		}
		if len(group) >= scope.limit {
			return nil, nil, t.rejectLocked(metadata, sourceIP, scope.limit, scope.node, now)
		}
	}
	claimed := make([]*ipSlot, 0, len(scopes))
	for _, scope := range scopes {
		group := t.groups[scope.key]
		if group == nil {
			group = make(map[netip.Addr]*ipSlot)
			t.groups[scope.key] = group
		}
		slot := group[sourceIP]
		if slot == nil {
			slot = &ipSlot{}
			group[sourceIP] = slot
		}
		slot.refs++
		slot.setActivity(now)
		claimed = append(claimed, slot)
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			t.mtx.Lock()
			defer t.mtx.Unlock()
			releasedAt := t.now()
			for _, slot := range claimed {
				slot.refs--
				// A normal close is the slot's last activity: the
				// grace period runs from the close, exactly as
				// before, so churn gaps stay protected.
				slot.setActivity(releasedAt)
			}
		})
	}
	touch = func() {
		now := t.now()
		for _, slot := range claimed {
			slot.touch(now)
		}
	}
	return release, touch, nil
}

// pruneGroupLocked drops slots inactive past the grace period and returns
// the group (possibly nil). Inactivity is judged by lastActivity alone,
// not refs: a slot held only by idle half-open connections (refs > 0,
// Close never fires) expires one grace period after its last traffic,
// while a slot with traffic inside the grace period is kept however
// long its connections have been open. Groups are pruned lazily on
// access; a group nobody touches again stays in memory, bounded by the
// distinct users, inbounds and IPs that ever connected.
func (t *ipLimitTracker) pruneGroupLocked(key ipSlotGroupKey, now time.Time) map[netip.Addr]*ipSlot {
	group := t.groups[key]
	for ip, slot := range group {
		if now.UnixNano()-slot.lastActivity.Load() > int64(t.grace) {
			delete(group, ip)
		}
	}
	if len(group) == 0 {
		delete(t.groups, key)
		return nil
	}
	return group
}

func (t *ipLimitTracker) rejectLocked(metadata *adapter.InboundContext, sourceIP netip.Addr, limit int, nodeScope bool, now time.Time) error {
	err := &ipLimitExceededError{
		user:      metadata.User,
		inbound:   metadata.Inbound,
		sourceIP:  sourceIP,
		limit:     limit,
		nodeScope: nodeScope,
	}
	logKey := metadata.User + "\x00" + metadata.Inbound + "\x00" + sourceIP.String()
	if last, ok := t.rejectLogged[logKey]; ok && now.Sub(last) < ipLimitLogInterval {
		err.throttled = true
		return err
	}
	if !throttleLogInsert(t.rejectLogged, logKey, now) {
		err.throttled = true
	}
	return err
}

// rejectLogMaxEntries is the hard cap for rejection-log throttle maps.
const rejectLogMaxEntries = 4096

// throttleLogInsert records a rejection-log timestamp under key, keeping
// the map at rejectLogMaxEntries: expired entries are dropped first, and
// if the map is still full the insert is refused (returns false) so the
// caller suppresses the log line instead of letting a spray of distinct
// source IPs grow the map without bound within one log interval.
func throttleLogInsert(m map[string]time.Time, key string, now time.Time) bool {
	if _, ok := m[key]; !ok && len(m) >= rejectLogMaxEntries {
		for k, loggedAt := range m {
			if now.Sub(loggedAt) >= ipLimitLogInterval {
				delete(m, k)
			}
		}
		if len(m) >= rejectLogMaxEntries {
			return false
		}
	}
	m[key] = now
	return true
}
