package bandwidth

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// Per-user source-IP limit, enforced when a connection enters this outbound
// instead of after the fact: a new connection whose source IP would exceed
// the limit is rejected, existing connections are never touched.
//
// Two scopes share one tracker and are checked atomically, so a connection
// rejected by one scope consumes no slot in the other:
//
//   - user scope: users[].ip_limit caps the distinct source IPs of one
//     auth_user across every inbound routed through this outbound.
//   - inbound scope: inbound_ip_limits[tag] caps the distinct source IPs of
//     one auth_user on that inbound (metadata.Inbound carries the tag).
//
// Both scopes apply at once; the stricter one wins. This mirrors the panel's
// polling semantics (user limit is a cross-node total, node limit is per
// node, both judged), so the panel can keep polling as a fallback for older
// kernels without the two disagreeing on the outcome.
//
// A slot is one distinct source IP, however many TCP connections or UDP
// sessions it holds. When the last connection from an IP closes, the slot is
// kept for a grace period (default 90s, the panel's sticky-slot grace)
// before another IP may take it: clients churn connections constantly
// (video segments, QUIC migration), and releasing instantly would let a
// second device snatch the slot during a momentary gap and lock the first
// one out. The cost is symmetric: after a genuine network switch the old
// IP's slot blocks the new IP for up to the grace period once the old
// connections have actually closed.
//
// Connections with no usable source identity are never limited: a missing
// or loopback source IP means the real client address was stripped upstream
// (CDN, SNI splitting, a local reverse proxy), so every client would share
// one bucket and limiting it would lock out everyone at once. The same
// applies to a missing auth_user. The panel already refuses to configure
// node limits on such nodes; this keeps the user scope from misfiring when
// the same user also connects through one.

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
		return fmt.Sprintf("ip limit exceeded for user %s on inbound %s: source %s would exceed %d IPs",
			e.user, e.inbound, e.sourceIP, e.limit)
	}
	return fmt.Sprintf("ip limit exceeded for user %s: source %s would exceed %d IPs",
		e.user, e.sourceIP, e.limit)
}

type ipSlot struct {
	refs int
	// idleSince is when refs last dropped to zero; the slot is released
	// once it has been idle for the grace period.
	idleSince time.Time
}

type ipSlotGroupKey struct {
	// scope is "" for the user-wide group, otherwise the inbound tag.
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
// the release function to call when the connection closes. The release
// function is idempotent. A nil tracker, an unlimited user, or an unusable
// source identity yields a nil release and no error, so callers can skip
// wrapping the connection entirely and keep the unlimited path unchanged.
func (t *ipLimitTracker) acquire(metadata *adapter.InboundContext) (func(), error) {
	if t == nil || metadata == nil || metadata.User == "" {
		return nil, nil
	}
	sourceIP := metadata.Source.Addr.Unmap().WithZone("")
	if !sourceIP.IsValid() || sourceIP.IsLoopback() || sourceIP.IsUnspecified() {
		return nil, nil
	}
	type scopeLimit struct {
		key   ipSlotGroupKey
		limit int
		node  bool
	}
	var scopes []scopeLimit
	if limit := t.userLimits[metadata.User]; limit > 0 {
		scopes = append(scopes, scopeLimit{ipSlotGroupKey{user: metadata.User}, limit, false})
	}
	if metadata.Inbound != "" {
		if limit := t.inboundLimits[metadata.Inbound]; limit > 0 {
			scopes = append(scopes, scopeLimit{ipSlotGroupKey{scope: metadata.Inbound, user: metadata.User}, limit, true})
		}
	}
	if len(scopes) == 0 {
		return nil, nil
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
			return nil, t.rejectLocked(metadata, sourceIP, scope.limit, scope.node, now)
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
		claimed = append(claimed, slot)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			t.mtx.Lock()
			defer t.mtx.Unlock()
			releasedAt := t.now()
			for _, slot := range claimed {
				slot.refs--
				if slot.refs == 0 {
					slot.idleSince = releasedAt
				}
			}
		})
	}, nil
}

// pruneGroupLocked drops slots idle past the grace period and returns the
// group (possibly nil). Groups are pruned lazily on access; a group nobody
// touches again stays in memory, bounded by the distinct user/IP pairs that
// ever connected.
func (t *ipLimitTracker) pruneGroupLocked(key ipSlotGroupKey, now time.Time) map[netip.Addr]*ipSlot {
	group := t.groups[key]
	for ip, slot := range group {
		if slot.refs == 0 && now.Sub(slot.idleSince) > t.grace {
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
	// Opportunistic cleanup so the throttle map cannot grow without bound
	// under a spray of distinct source IPs.
	if len(t.rejectLogged) > 4096 {
		for key, loggedAt := range t.rejectLogged {
			if now.Sub(loggedAt) >= ipLimitLogInterval {
				delete(t.rejectLogged, key)
			}
		}
	}
	t.rejectLogged[logKey] = now
	return err
}
