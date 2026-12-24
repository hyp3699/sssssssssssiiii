package option

import "github.com/sagernet/sing/common/byteformats"

type BandwidthLimiterOutboundOptions struct {
	Strategy       string                          `json:"strategy"`
	ConnectionType string                          `json:"connection_type,omitempty"`
	Mode           string                          `json:"mode"`
	FlowKeys       []string                        `json:"flow_keys,omitempty"`
	Speed          *byteformats.NetworkBytesCompat `json:"speed,omitempty"`
	Users          []BandwidthLimiterUser          `json:"users,omitempty"`
	// InboundIPLimits caps, per inbound tag, how many distinct source IPs
	// may connect to that inbound at once in total, across all users
	// combined and including connections without an auth_user (the
	// panel's whole-node IP limit). It combines with each user's
	// IPLimit: a new connection must satisfy both. Missing or 0 means
	// unlimited.
	InboundIPLimits map[string]int `json:"inbound_ip_limits,omitempty"`
	// IPLimitGraceSeconds is how long an IP keeps its slot after its last
	// connection closes, before another IP may take it. 0 uses the
	// default (90 seconds, matching the panel's sticky-slot grace).
	IPLimitGraceSeconds int          `json:"ip_limit_grace_seconds,omitempty"`
	Route               RouteOptions `json:"route"`
}

type BandwidthLimiterUser struct {
	Name           string                          `json:"name"`
	Strategy       string                          `json:"strategy"`
	ConnectionType string                          `json:"connection_type,omitempty"`
	Mode           string                          `json:"mode"`
	Speed          *byteformats.NetworkBytesCompat `json:"speed"`
	// IPLimit caps how many distinct source IPs this user may connect
	// from at once, across every inbound routed through this outbound.
	// A new connection from an IP over the limit is rejected; existing
	// connections are never dropped. 0 means unlimited.
	IPLimit int `json:"ip_limit,omitempty"`
}
