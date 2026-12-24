// Package trustedsource resolves the connection source address for the
// HTTP-class inbounds patched by trusted-xff (see trusted-xff/README.md
// in the fanout repository). It is not part of upstream sing-box.
//
// Resolution order:
//
//  1. trusted_source_header set: only that header's value is honoured,
//     and only when it is a single valid IP and (when
//     trusted_source_peers is non-empty) the TCP peer IP falls inside
//     the peer list. X-Forwarded-For is never consulted in this mode.
//     A missing/invalid header value or an unlisted peer falls back to
//     the TCP peer. The peer port is kept.
//  2. trusted_x_forwarded_for set: stock sing-box behaviour
//     (sHttp.SourceAddress, first valid X-Forwarded-For entry).
//  3. Otherwise: the TCP peer.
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
	"strings"
	"time"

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
}

// NewConfig validates and parses the three option fields.
// trusted_source_peers entries may be CIDRs or single IPs; an invalid
// entry is a config error (fail at startup rather than silently
// widening or narrowing who may assert a source address).
func NewConfig(trustedXForwardedFor bool, header string, peers []string) (Config, error) {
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

// HeaderMode reports whether trusted_source_header is set.
func (c Config) HeaderMode() bool {
	return c.header != ""
}

// HeaderName returns the canonical trusted_source_header name, or ""
// when header mode is off.
func (c Config) HeaderName() string {
	return c.header
}

// PeerTrusted reports whether peer may assert a source address via the
// trusted header: always when trusted_source_peers is empty, otherwise
// only when the peer IP is inside one of the listed prefixes.
func (c Config) PeerTrusted(peer M.Socksaddr) bool {
	if len(c.peers) == 0 {
		return true
	}
	addr := peer.Addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	for _, prefix := range c.peers {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Resolve applies header mode to one header value: when the peer is
// trusted and value is a single valid IP, the source IP is replaced
// (peer port kept); in every other case the peer is returned as-is.
func (c Config) Resolve(peer M.Socksaddr, headerValue string) M.Socksaddr {
	peer = peer.Unwrap()
	if c.header == "" || !c.PeerTrusted(peer) {
		return peer
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(headerValue))
	if err != nil {
		return peer
	}
	peer.Addr = addr.Unmap().WithZone("")
	return peer.Unwrap()
}

// SourceHTTP resolves the source for an HTTP request (transports and
// the naive inbound).
func (c Config) SourceHTTP(request *http.Request) M.Socksaddr {
	if c.header != "" {
		peer := M.ParseSocksaddr(request.RemoteAddr).Unwrap()
		return c.Resolve(peer, request.Header.Get(c.header))
	}
	if c.trustedXForwardedFor {
		return sHttp.SourceAddress(request)
	}
	return M.ParseSocksaddr(request.RemoteAddr).Unwrap()
}

// Gate decides the source for inbounds whose handshake library
// (sing protocol/http) unconditionally overwrites it from
// X-Forwarded-For. When gate is false the library result stands
// (trusted_x_forwarded_for stock behaviour); when true the caller
// must force source, ignoring whatever the library derived.
// sniffedHeaderValue is the trusted header value read from the first
// request head (see SniffHeader); it is only consulted in header mode.
func (c Config) Gate(peer M.Socksaddr, sniffedHeaderValue string) (source M.Socksaddr, gate bool) {
	if c.header != "" {
		return c.Resolve(peer, sniffedHeaderValue), true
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

// MaxSniffHeadBytes caps the request head SniffHeader will buffer.
const MaxSniffHeadBytes = 64 * 1024

// SniffHeader reads one HTTP request head from reader, extracts the
// first value of header (case-insensitive), and returns a replay
// reader that yields the head followed by the rest of the stream, so
// the handshake library still sees the untouched request. The caller
// is responsible for any read deadline on the underlying connection.
func SniffHeader(reader io.Reader, header string) (value string, replay io.Reader, err error) {
	buffered := bufio.NewReader(reader)
	var head bytes.Buffer
	found := false
	firstLine := true
	for {
		line, readErr := readHeadLine(buffered, MaxSniffHeadBytes-head.Len())
		head.Write(line)
		if readErr != nil {
			return "", nil, readErr
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		if trimmed == "" {
			break
		}
		if firstLine {
			firstLine = false
			continue
		}
		if !found {
			if name, val, ok := strings.Cut(trimmed, ":"); ok &&
				strings.EqualFold(strings.TrimSpace(name), header) {
				value = strings.TrimSpace(val)
				found = true
			}
		}
	}
	return value, io.MultiReader(bytes.NewReader(head.Bytes()), buffered), nil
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
