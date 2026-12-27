package xhttp

import (
	"net/http"
	"net/netip"
	"net/textproto"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/net/http/httpguts"
)

// TrustedSourceRule is one vendor rule of TrustedSourceRules (server
// only; mirrors trusted_source_rules in the sing-box trusted-xff
// patch). The first rule whose Peers contain the TCP peer IP owns the
// connection: only its Header (plus X-Forwarded-For when FallbackXFF is
// set) is honoured, never another vendor's header. Peers must not be
// empty.
type TrustedSourceRule struct {
	// Header is the header carrying the client address
	// (CF-Connecting-IP, CloudFront-Viewer-Address, X-Real-IP, ...).
	Header string `json:"header"`
	// Peers are the edge ranges (CIDRs or single IPs) allowed to
	// assert Header. Must contain at least one entry.
	Peers []string `json:"peers"`
	// StripPort accepts "IP:port" / "[IPv6]:port" values
	// (CloudFront-Viewer-Address).
	StripPort bool `json:"strip_port,omitempty"`
	// FallbackXFF falls back to the rightmost valid, non-edge
	// X-Forwarded-For entry when Header is missing or invalid.
	FallbackXFF bool `json:"fallback_xff,omitempty"`
}

// compiledTrustedRule is one validated TrustedSourceRule.
type compiledTrustedRule struct {
	header      string // canonical MIME header name
	peers       []netip.Prefix
	stripPort   bool
	fallbackXFF bool
}

// parseTrustedSourceRules validates and compiles TrustedSourceRules.
// A rule without a valid header name or without at least one valid
// peer is a config error (an empty peer list would trust every TCP
// peer).
func parseTrustedSourceRules(rules []TrustedSourceRule) ([]compiledTrustedRule, error) {
	var compiled []compiledTrustedRule
	for i, rule := range rules {
		header := strings.TrimSpace(rule.Header)
		if header == "" {
			return nil, E.New("xhttp: trusted_source_rules[", i, "]: header is required")
		}
		if !httpguts.ValidHeaderFieldName(header) {
			return nil, E.New("xhttp: trusted_source_rules[", i, "]: invalid header name: ", header)
		}
		peers, err := parseTrustedSourcePeers(rule.Peers)
		if err != nil {
			return nil, E.Cause(err, "trusted_source_rules[", i, "]")
		}
		if len(peers) == 0 {
			return nil, E.New("xhttp: trusted_source_rules[", i, "]: peers must not be empty")
		}
		compiled = append(compiled, compiledTrustedRule{
			header:      textproto.CanonicalMIMEHeaderKey(header),
			peers:       peers,
			stripPort:   rule.StripPort,
			fallbackXFF: rule.FallbackXFF,
		})
	}
	return compiled, nil
}

// matchTrustedRule returns the index of the first rule whose peers
// contain the TCP peer IP. Zoned / invalid peers never match.
func (s *Server) matchTrustedRule(peer M.Socksaddr) (int, bool) {
	addr := peer.Addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return -1, false
	}
	for i := range s.trustedSourceRules {
		for _, prefix := range s.trustedSourceRules[i].peers {
			if prefix.Contains(addr) {
				return i, true
			}
		}
	}
	return -1, false
}

// isTrustedEdgeAddr reports whether addr is inside any rule's peer
// list (a CDN edge / configured trusted peer, not a client address).
func (s *Server) isTrustedEdgeAddr(addr netip.Addr) bool {
	for i := range s.trustedSourceRules {
		for _, prefix := range s.trustedSourceRules[i].peers {
			if prefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// parseTrustedRuleHeaderValue parses a rule header value: a single
// plain IP (IPv4 or IPv6), or, when stripPort is set, an "IP:port" /
// "[IPv6]:port" pair. Lists, garbage and zoned addresses are rejected;
// IPv4-mapped IPv6 is unmapped.
func parseTrustedRuleHeaderValue(value string, stripPort bool) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Addr{}, false
	}
	if stripPort {
		if addrPort, err := netip.ParseAddrPort(value); err == nil {
			if addrPort.Addr().Zone() != "" {
				return netip.Addr{}, false
			}
			return addrPort.Addr().Unmap(), true
		}
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// parseTrustedXFFEntry parses one X-Forwarded-For entry: a plain IP or
// an "IP:port" / "[IPv6]:port" pair. Zoned addresses are rejected.
func parseTrustedXFFEntry(entry string) (netip.Addr, bool) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(entry); err == nil {
		if addr.Zone() != "" {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	}
	if addrPort, err := netip.ParseAddrPort(entry); err == nil {
		if addrPort.Addr().Zone() != "" {
			return netip.Addr{}, false
		}
		return addrPort.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// trustedXFFRightmostClientIP picks the client address from a rule's
// X-Forwarded-For fallback: entries are scanned right to left and the
// first valid entry that is not inside any rule's peer list wins
// (left-side spoofed entries are ignored, edge addresses appended by a
// local proxy are skipped). When every valid entry is an edge address
// the rightmost valid one is returned.
func (s *Server) trustedXFFRightmostClientIP(xff string) (netip.Addr, bool) {
	if strings.TrimSpace(xff) == "" {
		return netip.Addr{}, false
	}
	parts := strings.Split(xff, ",")
	var rightmost netip.Addr
	found := false
	for i := len(parts) - 1; i >= 0; i-- {
		addr, ok := parseTrustedXFFEntry(parts[i])
		if !ok {
			continue
		}
		if !found {
			rightmost = addr
			found = true
		}
		if !s.isTrustedEdgeAddr(addr) {
			return addr, true
		}
	}
	if found {
		return rightmost, true
	}
	return netip.Addr{}, false
}

// resolveTrustedRule applies the matched rule: the rule's header first
// (unless the value is an edge address), then X-Forwarded-For when
// fallback_xff is set, otherwise the TCP peer stands.
func (s *Server) resolveTrustedRule(peer M.Socksaddr, index int, r *http.Request) M.Socksaddr {
	peer = peer.Unwrap()
	rule := s.trustedSourceRules[index]
	if addr, ok := parseTrustedRuleHeaderValue(r.Header.Get(rule.header), rule.stripPort); ok && !s.isTrustedEdgeAddr(addr) {
		peer.Addr = addr
		return peer.Unwrap()
	}
	if rule.fallbackXFF {
		if addr, ok := s.trustedXFFRightmostClientIP(r.Header.Get("X-Forwarded-For")); ok {
			peer.Addr = addr
			return peer.Unwrap()
		}
	}
	return peer
}
