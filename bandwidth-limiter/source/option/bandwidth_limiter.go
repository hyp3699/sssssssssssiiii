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
	IPLimitGraceSeconds int `json:"ip_limit_grace_seconds,omitempty"`
	// InboundProvinceDB is the path to the panel's offline province
	// database (cn_province_db.bin, FCPDB3; legacy FCPDB2 / FCPDB1 also
	// accepted). Read once when the outbound is
	// created and kept in memory; a missing or invalid file only disables
	// the gate with a warning (fail open) and never fails startup.
	InboundProvinceDB string `json:"inbound_province_db,omitempty"`
	// InboundAllowedProvinces maps an inbound tag to the Chinese province
	// names allowed to connect to it (the panel's node province whitelist).
	// With InboundProvinceDB loaded, a connection from a known foreign IPv4
	// or IPv6 range (or from a province outside the list) is rejected at
	// connection time, before any IP-limit slot is claimed. Unknown
	// sources, missing/unknown ranges and IPv6 with a legacy IPv4-only
	// database stay fail-open for the panel's online fallback.
	InboundAllowedProvinces map[string][]string `json:"inbound_allowed_provinces,omitempty"`
	Route                   RouteOptions        `json:"route"`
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
