// Package trustedsource resolves the connection source address for the
// HTTP-class inbounds patched by trusted-xff (see trusted-xff/README.md
// in the fanout repository). It is not part of upstream sing-box.
//
// Resolution order:
//
//  1. trusted_source_rules non-empty: each rule carries a header, a
//     non-empty peer list (IPs / CIDRs) and optional strip_port /
//     fallback_xff. The first rule whose peers contain the TCP peer IP
//     owns the connection: ONLY that rule's header (and, when
//     fallback_xff is set, X-Forwarded-For) is consulted. Another
//     vendor's header is never tried, so a CloudFront / Gcore edge
//     peer cannot get its client-supplied CF-Connecting-IP honoured.
//     A missing/invalid value (or one inside any configured rule peer
//     range) falls back to X-Forwarded-For when fallback_xff is set,
//     otherwise to the TCP peer.
//  2. No rule matched the peer, trusted_source_header set: only that
//     header's value is honoured, and only when it is a single valid
//     IP and (when trusted_source_peers is non-empty) the TCP peer IP
//     falls inside the peer list. X-Forwarded-For is never consulted in
//     this mode. A missing/invalid header value or an unlisted peer
//     falls back to the TCP peer. The peer port is kept.
//  3. No rule matched and no trusted_source_header, trusted_x_forwarded_for
//     set: stock sing-box behaviour (sHttp.SourceAddress, first valid
//     X-Forwarded-For entry).
//  4. Otherwise: the TCP peer.
//
// Header values are validated strictly: IPv6 zones are rejected, IPv4
// mapped IPv6 addresses are normalized (Unmap), and a rule with an
// empty peer list is a configuration error at startup so it can never
// trust every TCP peer by accident.
package trustedsource

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	sHttp "github.com/sagernet/sing/protocol/http"
)

// Config is the parsed trusted-source configuration of one inbound or
// transport. The zero value trusts nothing: source is the TCP peer.
type Config struct {
	trustedXForwardedFor bool
	// header is the canonical MIME form of trusted_source_header;
	// empty means header mode is off.
	header string
	peers  []netip.Prefix
	// rules are the parsed trusted_source_rules, in config order.
	rules []Rule
	// edgePeers is the union of every rule's peers: X-Forwarded-For
	// fallback skips these addresses and a rule's own header value
	// falling inside them is treated as invalid (an edge / proxy
	// address, not a client).
	edgePeers []netip.Prefix
}

// Rule is one parsed trusted_source_rules entry. It is only ever
// applied to TCP peers inside its (non-empty) peer list.
type Rule struct {
	header      string // canonical MIME header name
	peers       []netip.Prefix
	stripPort   bool
	fallbackXFF bool
}

// HeaderLookup returns the value of one request header (or gRPC
// metadata key), or "" when it is absent. Case handling belongs to the
// lookup: http.Header.Get canonicalizes, the map lookups built here
// compare lowercased names.
type HeaderLookup func(name string) string

// NewConfig validates and parses the option fields.
// trusted_source_peers and rule peers entries may be CIDRs or single
// IPs; an invalid entry is a config error (fail at startup rather than
// silently widening or narrowing who may assert a source address).
// A trusted_source_rules entry without a header name, with an invalid
// header name, or without at least one valid peer is a config error:
// an empty peer list would trust every TCP peer.
func NewConfig(trustedXForwardedFor bool, header string, peers []string, rules []option.TrustedSourceRule) (Config, error) {
	config := Config{trustedXForwardedFor: trustedXForwardedFor}
	header = strings.TrimSpace(header)
	if header != "" {
		if !validHeaderName(header) {
			return config, E.New("trusted_source_header: invalid header name: ", header)
		}
		config.header = textproto.CanonicalMIMEHeaderKey(header)
	}
	for _, peer := range peers {
		peer = strings.TrimSpace(peer)
		if peer == "" {
			continue
		}
		prefix, err := parsePeer(peer)
		if err != nil {
			return config, E.Cause(err, "trusted_source_peers")
		}
		config.peers = append(config.peers, prefix)
	}
	for i, ruleOption := range rules {
		rule := Rule{stripPort: ruleOption.StripPort, fallbackXFF: ruleOption.FallbackXFF}
		ruleHeader := strings.TrimSpace(ruleOption.Header)
		if ruleHeader == "" {
			return config, E.New("trusted_source_rules[", i, "]: header is required")
		}
		if !validHeaderName(ruleHeader) {
			return config, E.New("trusted_source_rules[", i, "]: invalid header name: ", ruleHeader)
		}
		rule.header = textproto.CanonicalMIMEHeaderKey(ruleHeader)
		for _, peer := range ruleOption.Peers {
			peer = strings.TrimSpace(peer)
			if peer == "" {
				continue
			}
			prefix, err := parsePeer(peer)
			if err != nil {
				return config, E.Cause(err, "trusted_source_rules[", i, "].peers")
			}
			rule.peers = append(rule.peers, prefix)
		}
		if len(rule.peers) == 0 {
			return config, E.New("trusted_source_rules[", i, "]: peers must not be empty")
		}
		config.rules = append(config.rules, rule)
		config.edgePeers = append(config.edgePeers, rule.peers...)
	}
	// trusted_source_peers without trusted_source_header is accepted
	// and ignored: the peer list only gates the trusted header.
	return config, nil
}

func parsePeer(peer string) (netip.Prefix, error) {
	if strings.Contains(peer, "/") {
		prefix, err := netip.ParsePrefix(peer)
		if err != nil {
			return netip.Prefix{}, E.New("invalid CIDR: ", peer)
		}
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return netip.Prefix{}, E.New("invalid IP address: ", peer)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// validHeaderName reports whether name is an RFC 7230 token, the only
// shape http.Header canonicalisation and gRPC metadata keys accept.
func validHeaderName(name string) bool {
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return len(name) > 0
}

// TrustedXForwardedFor reports the legacy trusted_x_forwarded_for flag.
func (c Config) TrustedXForwardedFor() bool {
	return c.trustedXForwardedFor
}

// HeaderMode reports whether the legacy trusted_source_header is set.
func (c Config) HeaderMode() bool {
	return c.header != ""
}

// HeaderName returns the canonical legacy trusted_source_header name,
// or "" when header mode is off.
func (c Config) HeaderName() string {
	return c.header
}

// RuleCount reports how many trusted_source_rules are configured.
func (c Config) RuleCount() int {
	return len(c.rules)
}

// PeerTrusted reports whether peer may assert a source address via the
// legacy trusted header: always when trusted_source_peers is empty,
// otherwise only when the peer IP is inside one of the listed prefixes.
func (c Config) PeerTrusted(peer M.Socksaddr) bool {
	if len(c.peers) == 0 {
		return true
	}
	addr := peer.Addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	for _, prefix := range c.peers {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// matchRule returns the index of the first rule whose peers contain
// the TCP peer IP. Zoned / invalid peers never match.
func (c Config) matchRule(peer M.Socksaddr) (int, bool) {
	addr := peer.Addr.Unmap()
	if !addr.IsValid() || addr.Zone() != "" {
		return -1, false
	}
	for i := range c.rules {
		for _, prefix := range c.rules[i].peers {
			if prefix.Contains(addr) {
				return i, true
			}
		}
	}
	return -1, false
}

// isEdgeAddr reports whether addr is inside any rule's peer list
// (a CDN edge / configured trusted peer, not a client address).
func (c Config) isEdgeAddr(addr netip.Addr) bool {
	for _, prefix := range c.edgePeers {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// isPublicClientAddr reports whether addr is usable as a public client
// address: unspecified, loopback, private, link-local, multicast and
// reserved ranges (IPv4 CGNAT 100.64/10, 0/8, 192.0.0/24, 198.18/15,
// 240/4; IPv6 fc00::/7, fe80::/10, ff00::/8, ::, ::1) are rejected so a
// forged CDN header value can never hit loopback/private exemptions.
// IPv6 documentation 2001:db8::/32 is left accepted (tests use it).
func isPublicClientAddr(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		switch {
		case b[0] == 0:
			return false
		case b[0] == 100 && b[1] >= 64 && b[1] <= 127:
			return false
		case b[0] == 192 && b[1] == 0 && b[2] == 0:
			return false
		case b[0] == 198 && (b[1] == 18 || b[1] == 19):
			return false
		case b[0] >= 240:
			return false
		}
	}
	return true
}

// splitUnbracketedIPv6Port splits an unbracketed "IPv6:port" value (AWS
// CloudFront-Viewer-Address can arrive that way, e.g. 2001:db8::1:46532)
// at the last colon when the tail is a 1-5 digit port and the prefix is a
// valid IPv6 address. A plain IPv6 like 2001:db8::1234 leaves the invalid
// prefix "2001:db8:" and returns false.
func splitUnbracketedIPv6Port(v string) (netip.Addr, bool) {
	i := strings.LastIndexByte(v, ':')
	if i <= 0 || i >= len(v)-1 {
		return netip.Addr{}, false
	}
	portStr := v[i+1:]
	if len(portStr) < 1 || len(portStr) > 5 {
		return netip.Addr{}, false
	}
	for j := 0; j < len(portStr); j++ {
		if portStr[j] < '0' || portStr[j] > '9' {
			return netip.Addr{}, false
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return netip.Addr{}, false
	}
	prefix, err := netip.ParseAddr(v[:i])
	if err != nil || prefix.Zone() != "" || !prefix.Is6() {
		return netip.Addr{}, false
	}
	return prefix, true
}

// parseCloudFrontViewerAddress parses CloudFront-Viewer-Address:
// "1.2.3.4:56789", "[IPv6]:port", plain "1.2.3.4", plain IPv6, and
// AWS's unbracketed "IPv6:port" when it is unambiguous. An ambiguous
// value (valid as both a plain IPv6 and IPv6:port, e.g. 2001:db8::1:443)
// is rejected so the caller falls back to X-Forwarded-For.
func parseCloudFrontViewerAddress(v string) (netip.Addr, bool) {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, ", \t\r\n") {
		return netip.Addr{}, false
	}
	if addrPort, err := netip.ParseAddrPort(v); err == nil {
		if addrPort.Addr().Zone() != "" {
			return netip.Addr{}, false
		}
		return addrPort.Addr().Unmap(), true
	}
	if addr, err := netip.ParseAddr(v); err == nil {
		if addr.Zone() != "" {
			return netip.Addr{}, false
		}
		addr = addr.Unmap()
		if addr.Is6() && strings.Count(v, ":") >= 2 {
			if _, ok := splitUnbracketedIPv6Port(v); ok {
				return netip.Addr{}, false
			}
		}
		return addr, true
	}
	if prefix, ok := splitUnbracketedIPv6Port(v); ok {
		return prefix.Unmap(), true
	}
	return netip.Addr{}, false
}

// parseRuleHeaderValue parses a rule header value: a single plain public
// IP (IPv4 or IPv6), or, when stripPort is set, an "IP:port" /
// "[IPv6]:port" / unambiguous unbracketed IPv6:port pair
// (CloudFront-Viewer-Address). Lists (comma/space, which is also how nginx
// and this package expose duplicate single-value headers), garbage, zoned
// and non-public addresses are rejected; IPv4-mapped IPv6 is unmapped.
func parseRuleHeaderValue(value string, stripPort bool) (netip.Addr, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, ", \t\r\n") {
		return netip.Addr{}, false
	}
	if stripPort {
		addr, ok := parseCloudFrontViewerAddress(value)
		if !ok || !isPublicClientAddr(addr) {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !isPublicClientAddr(addr) {
		return netip.Addr{}, false
	}
	return addr, true
}

// parseXFFEntry parses one X-Forwarded-For entry: a plain IP or an
// "IP:port" / "[IPv6]:port" pair. Zoned and non-public addresses are
// rejected (invalid entries are skipped by the right-to-left scan).
func parseXFFEntry(entry string) (netip.Addr, bool) {
	entry = strings.TrimSpace(entry)
	if entry == "" || strings.ContainsAny(entry, ", \t\r\n") {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(entry); err == nil {
		if addr.Zone() != "" {
			return netip.Addr{}, false
		}
		addr = addr.Unmap()
		if !isPublicClientAddr(addr) {
			return netip.Addr{}, false
		}
		return addr, true
	}
	if addrPort, err := netip.ParseAddrPort(entry); err == nil {
		if addrPort.Addr().Zone() != "" {
			return netip.Addr{}, false
		}
		addr := addrPort.Addr().Unmap()
		if !isPublicClientAddr(addr) {
			return netip.Addr{}, false
		}
		return addr, true
	}
	return netip.Addr{}, false
}

// xffRightmostClientIP picks the client address from a rule's
// X-Forwarded-For fallback. CDNs append the real client address to the
// right of anything the client sent, so entries are scanned right to
// left: the first valid entry that is not inside any rule's peer list
// wins (left-side spoofed entries are ignored, edge addresses appended
// by a local proxy are skipped). When every valid entry is an edge
// address the rightmost valid one is returned; no valid entry returns
// false.
func (c Config) xffRightmostClientIP(xff string) (netip.Addr, bool) {
	if strings.TrimSpace(xff) == "" {
		return netip.Addr{}, false
	}
	parts := strings.Split(xff, ",")
	var rightmost netip.Addr
	found := false
	for i := len(parts) - 1; i >= 0; i-- {
		addr, ok := parseXFFEntry(parts[i])
		if !ok {
			continue
		}
		if !found {
			rightmost = addr
			found = true
		}
		if !c.isEdgeAddr(addr) {
			return addr, true
		}
	}
	if found {
		return rightmost, true
	}
	return netip.Addr{}, false
}

// resolveRule applies one matched rule: the rule's header first (unless
// the value is an edge address), then X-Forwarded-For when
// fallback_xff is set, otherwise the TCP peer stands.
func (c Config) resolveRule(peer M.Socksaddr, rule Rule, get HeaderLookup) M.Socksaddr {
	peer = peer.Unwrap()
	if addr, ok := parseRuleHeaderValue(get(rule.header), rule.stripPort); ok && !c.isEdgeAddr(addr) {
		peer.Addr = addr
		return peer.Unwrap()
	}
	if rule.fallbackXFF {
		if addr, ok := c.xffRightmostClientIP(get("X-Forwarded-For")); ok {
			peer.Addr = addr
			return peer.Unwrap()
		}
	}
	return peer
}

// httpHeaderLookup adapts http.Header to HeaderLookup: duplicate lines of
// X-Forwarded-For are joined with commas (a comma-separated list), while
// duplicate lines of a single-value header are joined with commas so the
// strict single-IP parser rejects them as invalid (matching nginx).
func httpHeaderLookup(header http.Header) HeaderLookup {
	return func(name string) string {
		vals := header.Values(name)
		switch len(vals) {
		case 0:
			return ""
		case 1:
			return vals[0]
		default:
			return strings.Join(vals, ",")
		}
	}
}

// Resolve applies legacy header mode to one header value: when the
// peer is trusted and value is a single valid public IP, the source IP is
// replaced (peer port kept); in every other case the peer is returned
// as-is.
func (c Config) Resolve(peer M.Socksaddr, headerValue string) M.Socksaddr {
	peer = peer.Unwrap()
	if c.header == "" || !c.PeerTrusted(peer) {
		return peer
	}
	addr, ok := parseRuleHeaderValue(headerValue, false)
	if !ok {
		return peer
	}
	peer.Addr = addr
	return peer.Unwrap()
}

func headerMapLookup(values map[string]string) HeaderLookup {
	return func(name string) string {
		return values[strings.ToLower(name)]
	}
}

// SourceHTTP resolves the source for an HTTP request (transports and
// the naive inbound).
func (c Config) SourceHTTP(request *http.Request) M.Socksaddr {
	peer := M.ParseSocksaddr(request.RemoteAddr).Unwrap()
	get := httpHeaderLookup(request.Header)
	if i, ok := c.matchRule(peer); ok {
		return c.resolveRule(peer, c.rules[i], get)
	}
	if c.header != "" {
		return c.Resolve(peer, get(c.header))
	}
	if c.trustedXForwardedFor {
		return sHttp.SourceAddress(request)
	}
	return peer
}

// ResolveMetadata resolves the source from gRPC metadata (keys are
// lowercased on the wire, so the lookup must lowercase the requested
// name). handled=false means neither a rule matched nor legacy header
// mode is on, so the caller may apply the stock trusted_x_forwarded_for
// behaviour.
func (c Config) ResolveMetadata(peer M.Socksaddr, get HeaderLookup) (source M.Socksaddr, handled bool) {
	peer = peer.Unwrap()
	if i, ok := c.matchRule(peer); ok {
		return c.resolveRule(peer, c.rules[i], get), true
	}
	if c.header != "" {
		return c.Resolve(peer, get(c.header)), true
	}
	return peer, false
}

// SniffNames returns the header names that must be read from the first
// request head for peer: the matched rule's header (plus
// X-Forwarded-For when fallback_xff is set), the legacy trusted header,
// or nil when nothing needs sniffing.
func (c Config) SniffNames(peer M.Socksaddr) []string {
	peer = peer.Unwrap()
	if i, ok := c.matchRule(peer); ok {
		names := []string{c.rules[i].header}
		if c.rules[i].fallbackXFF {
			names = append(names, "X-Forwarded-For")
		}
		return names
	}
	if c.header != "" {
		return []string{c.header}
	}
	return nil
}

// Gate decides the source for inbounds whose handshake library
// (sing protocol/http) unconditionally overwrites it from
// X-Forwarded-For. When gate is false the library result stands
// (trusted_x_forwarded_for stock behaviour); when true the caller
// must force source, ignoring whatever the library derived.
// sniffedHeaders holds the values read from the first request head
// (see SniffHeaders, lowercase keys); it is only consulted for a
// matched rule or in legacy header mode.
func (c Config) Gate(peer M.Socksaddr, sniffedHeaders map[string]string) (source M.Socksaddr, gate bool) {
	peer = peer.Unwrap()
	if i, ok := c.matchRule(peer); ok {
		return c.resolveRule(peer, c.rules[i], headerMapLookup(sniffedHeaders)), true
	}
	if c.header != "" {
		return c.Resolve(peer, sniffedHeaders[strings.ToLower(c.header)]), true
	}
	if c.trustedXForwardedFor {
		return peer, false
	}
	return peer, true
}

// GateHandler wraps next so every connection it receives reports
// source, whatever source the handshake library derived (from
// X-Forwarded-For). Used with Gate for the http/mixed inbounds.
func GateHandler(next N.TCPConnectionHandlerEx, source M.Socksaddr) N.TCPConnectionHandlerEx {
	return gatedHandler{next: next, source: source}
}

type gatedHandler struct {
	next   N.TCPConnectionHandlerEx
	source M.Socksaddr
}

func (h gatedHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.next.NewConnectionEx(ctx, conn, h.source, destination, onClose)
}

// HeaderSniffTimeout bounds reading the first request head in header
// mode on the http/mixed inbounds.
const HeaderSniffTimeout = 5 * time.Second

// MaxSniffHeadBytes caps the request head SniffHeaders will buffer.
const MaxSniffHeadBytes = 64 * 1024

// SniffHeaders reads one HTTP request head from reader, extracts every
// header named in names (case-insensitive) and returns them keyed by
// lowercase name, together with a replay reader that yields the head
// followed by the rest of the stream, so the handshake library still
// sees the untouched request. Duplicate lines of a header are joined
// with commas (X-Forwarded-For becomes one list; a duplicated single-
// value header like CF-Connecting-IP becomes invalid when parsed).
// Headers that are absent are not in the map. The caller is responsible
// for any read deadline on the underlying connection.
func SniffHeaders(reader io.Reader, names []string) (values map[string]string, replay io.Reader, err error) {
	want := make(map[string]bool, len(names))
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			want[name] = true
		}
	}
	values = make(map[string]string, len(want))
	seen := make(map[string]bool, len(want))
	buffered := bufio.NewReader(reader)
	var head bytes.Buffer
	firstLine := true
	for {
		line, readErr := readHeadLine(buffered, MaxSniffHeadBytes-head.Len())
		head.Write(line)
		if readErr != nil {
			return nil, nil, readErr
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		if trimmed == "" {
			break
		}
		if firstLine {
			firstLine = false
			continue
		}
		if name, val, ok := strings.Cut(trimmed, ":"); ok {
			lower := strings.ToLower(strings.TrimSpace(name))
			if want[lower] {
				v := strings.TrimSpace(val)
				if !seen[lower] {
					values[lower] = v
					seen[lower] = true
				} else {
					values[lower] += "," + v
				}
			}
		}
	}
	return values, io.MultiReader(bytes.NewReader(head.Bytes()), buffered), nil
}

// SniffHeader reads one HTTP request head from reader, extracts the
// first value of header (case-insensitive), and returns a replay
// reader that yields the head followed by the rest of the stream, so
// the handshake library still sees the untouched request. The caller
// is responsible for any read deadline on the underlying connection.
func SniffHeader(reader io.Reader, header string) (value string, replay io.Reader, err error) {
	values, replay, err := SniffHeaders(reader, []string{header})
	if err != nil {
		return "", nil, err
	}
	return values[strings.ToLower(strings.TrimSpace(header))], replay, nil
}

// readHeadLine reads one \n-terminated line, refusing to buffer more
// than limit bytes so a peer cannot make the sniffer allocate without
// bound on a single unterminated line.
func readHeadLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		line = append(line, fragment...)
		if len(line) > limit {
			return line, E.New("trusted_source_header: request head too large")
		}
		switch err {
		case nil:
			return line, nil
		case bufio.ErrBufferFull:
			continue
		default:
			return line, err
		}
	}
}
