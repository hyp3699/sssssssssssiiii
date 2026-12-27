#!/usr/bin/env python3
"""Apply trusted source-address handling to an official SagerNet/sing-box
source tree (after xhttp/apply.py: the xhttp transport options struct only
exists once that has run).

Stock sing-box HTTP-class transports unconditionally trust
X-Forwarded-For for the connection source address: full gRPC overwrites
the peer address from the XFF metadata, lite gRPC / WebSocket /
HTTPUpgrade / HTTP take the first XFF entry via sing's
sHttp.SourceAddress, the naive inbound does the same in its ServeHTTP,
and the http/mixed inbounds get it from sing's protocol/http handshake.
A direct client can therefore spoof its source IP, which also defeats
source-IP based limits (bandwidth-limiter ip_limit) and poisons
clash_api sourceIP.

This patch makes source restoration opt-in, per inbound, inside its
transport object (naive / http / mixed have no transport object, so the
fields sit directly on the inbound):

    "transport": { "type": "ws", "trusted_x_forwarded_for": true }
    "transport": { "type": "ws",
                   "trusted_source_header": "CF-Connecting-IP",
                   "trusted_source_peers": ["173.245.48.0/20", ...] }

- absent/false: XFF is ignored, the source is the TCP peer.
- trusted_x_forwarded_for=true: behaviour is exactly stock sing-box
  (XFF restored), for nodes behind a CDN / reverse proxy that sets XFF.
- trusted_source_header non-empty: only that header's value is
  honoured (single valid IP, peer port kept); XFF is never consulted.
  Missing/invalid value falls back to the TCP peer. Takes precedence
  over trusted_x_forwarded_for. trusted_source_peers (CIDRs or single
  IPs, same location) optionally restricts which TCP peers may assert
  the header; empty means any peer. Full gRPC reads the header from
  metadata (key lowercased).
- trusted_source_rules non-empty: a list of vendor rules, each with a
  header, a non-empty peers list and optional strip_port /
  fallback_xff. The first rule whose peers contain the TCP peer IP owns
  the connection: only that rule's header (plus X-Forwarded-For when
  fallback_xff is set, rightmost valid non-edge entry) is consulted,
  never another vendor's header; a missing/invalid value falls back to
  the TCP peer. A rule with empty peers is a config error at startup.

The fields exist on the http, ws, grpc, httpupgrade and xhttp
transport options; the xhttp server side lives in the vendored library
(xhttp/library, same JSON fields), so this script only adds the option
fields for xhttp.

It also revives the PROXY protocol listen fields upstream removed in
1.6.0 (option/inbound.go still parses them):

    { "type": "vless", "listen_port": 443, "proxy_protocol": true,
      "proxy_protocol_accept_no_header": false, ... }

common/listener wraps the TCP listener with a v1+v2 PROXY header
parser (source/common/listener/proxy_protocol.go); strict mode drops
connections without a valid header, accept_no_header passes plain
connections through with their peer address. The asserted source
flows into metadata via conn.RemoteAddr(). Error strings carry the
fanout_proxy_protocol_v1 marker so the panel can detect support by
scanning the binary (the bare proxy_protocol string exists in old
binaries too); trusted_source_header is its own probe string.

Older kernels reject the unknown fields, so the panel must only emit
them when the installed kernel supports them. Probes: the JSON field
name trusted_source_header marks the single-header fields, and
trusted_source_rules marks the per-vendor rule list (option structs +
config errors carry both strings).

Usage (run inside the sing-box source root, after xhttp/apply.py):
    python3 <this-dir>/apply.py
"""
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "source"
ROOT = Path.cwd()


def die(msg):
    raise SystemExit(f"ERROR: {msg}")


def replace_exact(path, old, new, expected=1):
    p = ROOT / path
    source = p.read_text()
    count = source.count(old)
    if count != expected:
        die(f"{path}: expected {expected} occurrence(s), found {count}")
    p.write_text(source.replace(old, new, expected))
    print(f"PATCHED: {path}")


# ----------------------------------------------------------------------------
# 0. Copy new source files: common/trustedsource (resolution logic shared
#    by the transports and naive/http/mixed inbounds) and the PROXY
#    protocol listener wrapper, with their unit tests.
# ----------------------------------------------------------------------------

for f in sorted(SRC.rglob("*.go")):
    rel = f.relative_to(SRC)
    dst = ROOT / rel
    if dst.exists():
        die(f"{rel} already exists in sing-box tree")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(f, dst)
    print(f"CREATED: {rel}")

FIELDS = (
    '\tTrustedXForwardedFor bool `json:"trusted_x_forwarded_for,omitempty"`\n'
    '\tTrustedSourceHeader string `json:"trusted_source_header,omitempty"`\n'
    '\tTrustedSourcePeers []string `json:"trusted_source_peers,omitempty"`\n'
    '\tTrustedSourceRules []TrustedSourceRule `json:"trusted_source_rules,omitempty"`\n'
)

# ----------------------------------------------------------------------------
# 1. option/v2ray_transport.go: the three fields on every HTTP-class
#    transport options struct (xhttp's struct comes from xhttp/apply.py)
# ----------------------------------------------------------------------------

replace_exact(
    "option/v2ray_transport.go",
    '\tPingTimeout badoption.Duration         `json:"ping_timeout,omitempty"`\n'
    '}\n'
    '\n'
    'type V2RayWebsocketOptions struct {\n',
    '\tPingTimeout badoption.Duration         `json:"ping_timeout,omitempty"`\n'
    + FIELDS +
    '}\n'
    '\n'
    'type V2RayWebsocketOptions struct {\n',
)

replace_exact(
    "option/v2ray_transport.go",
    '\tEarlyDataHeaderName string               `json:"early_data_header_name,omitempty"`\n'
    '}\n',
    '\tEarlyDataHeaderName string               `json:"early_data_header_name,omitempty"`\n'
    + FIELDS +
    '}\n',
)

replace_exact(
    "option/v2ray_transport.go",
    '\tPermitWithoutStream bool               `json:"permit_without_stream,omitempty"`\n',
    '\tPermitWithoutStream bool               `json:"permit_without_stream,omitempty"`\n'
    + FIELDS,
)

# No leading-whitespace anchor: xhttp/apply.py inserts this struct with
# space indentation and gofmt only runs later in the workflow.
replace_exact(
    "option/v2ray_transport.go",
    'ServerMaxHeaderBytes int32 `json:"server_max_header_bytes,omitempty"`\n',
    'ServerMaxHeaderBytes int32 `json:"server_max_header_bytes,omitempty"`\n'
    + FIELDS,
)

replace_exact(
    "option/v2ray_transport.go",
    'type V2RayHTTPUpgradeOptions struct {\n'
    '\tHost    string               `json:"host,omitempty"`\n'
    '\tPath    string               `json:"path,omitempty"`\n'
    '\tHeaders badoption.HTTPHeader `json:"headers,omitempty"`\n'
    '}\n',
    'type V2RayHTTPUpgradeOptions struct {\n'
    '\tHost    string               `json:"host,omitempty"`\n'
    '\tPath    string               `json:"path,omitempty"`\n'
    '\tHeaders badoption.HTTPHeader `json:"headers,omitempty"`\n'
    + FIELDS +
    '}\n',
)

CONFIG_INIT = (
    '\ttrustedSource, err := trustedsource.NewConfig(options.TrustedXForwardedFor, options.TrustedSourceHeader, options.TrustedSourcePeers, options.TrustedSourceRules)\n'
    '\tif err != nil {\n'
    '\t\treturn nil, err\n'
    '\t}\n'
)

HELPER = (
    '// sourceAddress returns the connection source: the TCP peer, unless\n'
    '// trusted_source_rules / trusted_source_header /\n'
    '// trusted_x_forwarded_for say otherwise (see common/trustedsource).\n'
    'func (s *Server) sourceAddress(request *http.Request) M.Socksaddr {\n'
    '\treturn s.trustedSource.SourceHTTP(request)\n'
    '}\n'
    '\n'
)

CLOSE = (
    'func (s *Server) Close() error {\n'
    '\treturn common.Close(common.PtrOrNil(s.httpServer))\n'
    '}\n'
)


def patch_http_server(path, struct_anchor, init_anchor, call_old, call_new):
    # sHttp.SourceAddress was the only sHttp use in these servers; the
    # trustedsource package wraps it now.
    replace_exact(path,
                  '\tsHttp "github.com/sagernet/sing/protocol/http"\n', '')
    replace_exact(path,
                  '\t"github.com/sagernet/sing-box/adapter"\n',
                  '\t"github.com/sagernet/sing-box/adapter"\n'
                  '\t"github.com/sagernet/sing-box/common/trustedsource"\n')
    replace_exact(path, struct_anchor,
                  struct_anchor[:-2] + '\ttrustedSource trustedsource.Config\n}\n')
    replace_exact(path, '\tserver := &Server{\n',
                  CONFIG_INIT + '\tserver := &Server{\n')
    replace_exact(path, init_anchor,
                  init_anchor + '\t\ttrustedSource: trustedSource,\n')
    replace_exact(path, call_old, call_new)
    replace_exact(path, CLOSE, HELPER + CLOSE)


patch_http_server(
    "transport/v2raygrpclite/server.go",
    '\tpath       string\n}\n',
    '\t\tpath:      "/" + options.ServiceName + "/Tun",\n',
    'sHttp.SourceAddress(request)',
    's.sourceAddress(request)',
)

patch_http_server(
    "transport/v2raywebsocket/server.go",
    '\tupgrader            ws.HTTPUpgrader\n}\n',
    '\t\tearlyDataHeaderName: options.EarlyDataHeaderName,\n',
    'source := sHttp.SourceAddress(request)',
    'source := s.sourceAddress(request)',
)

patch_http_server(
    "transport/v2rayhttpupgrade/server.go",
    '\theaders    http.Header\n}\n',
    '\t\theaders:   options.Headers.Build(),\n',
    'sHttp.SourceAddress(request)',
    's.sourceAddress(request)',
)

patch_http_server(
    "transport/v2rayhttp/server.go",
    '\theaders    http.Header\n}\n',
    '\t\theaders: options.Headers.Build(),\n',
    'source := sHttp.SourceAddress(request)',
    'source := s.sourceAddress(request)',
)

# ----------------------------------------------------------------------------
# 2. Full gRPC: header mode reads the trusted header from metadata (keys
#    are lowercased on the wire); legacy XFF mode is byte-for-byte the
#    stock logic; otherwise the peer address stands.
# ----------------------------------------------------------------------------

replace_exact(
    "transport/v2raygrpc/server.go",
    '\t"github.com/sagernet/sing-box/adapter"\n',
    '\t"github.com/sagernet/sing-box/adapter"\n'
    '\t"github.com/sagernet/sing-box/common/trustedsource"\n',
)

replace_exact(
    "transport/v2raygrpc/server.go",
    '\tserver  *grpc.Server\n}\n',
    '\tserver  *grpc.Server\n'
    '\ttrustedSource trustedsource.Config\n'
    '}\n',
)

replace_exact(
    "transport/v2raygrpc/server.go",
    '\tserver := &Server{ctx, logger, handler, grpc.NewServer(serverOptions...)}\n',
    CONFIG_INIT +
    '\tserver := &Server{ctx, logger, handler, grpc.NewServer(serverOptions...), trustedSource}\n',
)

# Normalise a 4-in-6 peer like the other transports do (stock left it
# wrapped when neither header mode nor XFF trust replaced the source).
replace_exact(
    "transport/v2raygrpc/server.go",
    '\t\tsource = M.SocksaddrFromNet(remotePeer.Addr)\n',
    '\t\tsource = M.SocksaddrFromNet(remotePeer.Addr).Unwrap()\n',
)

replace_exact(
    "transport/v2raygrpc/server.go",
    '\tif grpcMetadata, loaded := gM.FromIncomingContext(server.Context()); loaded {\n'
    '\t\tforwardFrom := strings.Join(grpcMetadata.Get("X-Forwarded-For"), ",")\n'
    '\t\tif forwardFrom != "" {\n'
    '\t\t\tfor from := range strings.SplitSeq(forwardFrom, ",") {\n'
    '\t\t\t\toriginAddr := M.ParseSocksaddr(from)\n'
    '\t\t\t\tif originAddr.IsValid() {\n'
    '\t\t\t\t\tsource = originAddr.Unwrap()\n'
    '\t\t\t\t}\n'
    '\t\t\t}\n'
    '\t\t}\n'
    '\t}\n',
    '\tif grpcMetadata, loaded := gM.FromIncomingContext(server.Context()); loaded {\n'
    '\t\t// gRPC metadata keys are lowercased on the wire.\n'
    '\t\tmetadataHeader := func(name string) string {\n'
    '\t\t\treturn strings.Join(grpcMetadata.Get(strings.ToLower(name)), ",")\n'
    '\t\t}\n'
    '\t\thandled := false\n'
    '\t\tif s.trustedSource.HeaderMode() || s.trustedSource.RuleCount() > 0 {\n'
    '\t\t\t// A matched trusted_source_rules rule or the legacy trusted\n'
    '\t\t\t// header decides the source; handled=false means no rule\n'
    '\t\t\t// matched and no legacy header is set, so the stock\n'
    '\t\t\t// trusted_x_forwarded_for loop below still applies.\n'
    '\t\t\tsource, handled = s.trustedSource.ResolveMetadata(source, metadataHeader)\n'
    '\t\t}\n'
    '\t\tif !handled && s.trustedSource.TrustedXForwardedFor() {\n'
    '\t\t\tforwardFrom := strings.Join(grpcMetadata.Get("X-Forwarded-For"), ",")\n'
    '\t\t\tif forwardFrom != "" {\n'
    '\t\t\t\tfor from := range strings.SplitSeq(forwardFrom, ",") {\n'
    '\t\t\t\t\toriginAddr := M.ParseSocksaddr(from)\n'
    '\t\t\t\t\tif originAddr.IsValid() {\n'
    '\t\t\t\t\t\tsource = originAddr.Unwrap()\n'
    '\t\t\t\t\t}\n'
    '\t\t\t\t}\n'
    '\t\t\t}\n'
    '\t\t}\n'
    '\t}\n',
)

# ----------------------------------------------------------------------------
# 3. Naive inbound: no transport object, so the fields live directly on
#    NaiveInboundOptions (same JSON names/semantics). ServeHTTP also
#    serves the HTTP/3 (QUIC) listener, so both paths are covered.
# ----------------------------------------------------------------------------

replace_exact(
    "option/naive.go",
    '\tQUICCongestionControl string      `json:"quic_congestion_control,omitempty" enum:"bbr,cubic,reno"`\n',
    '\tQUICCongestionControl string      `json:"quic_congestion_control,omitempty" enum:"bbr,cubic,reno"`\n'
    + FIELDS,
)

replace_exact(
    "protocol/naive/inbound.go",
    '\t"github.com/sagernet/sing-box/common/listener"\n',
    '\t"github.com/sagernet/sing-box/common/listener"\n'
    '\t"github.com/sagernet/sing-box/common/trustedsource"\n',
)

replace_exact(
    "protocol/naive/inbound.go",
    '\thttpServer       *http.Server\n}\n',
    '\thttpServer       *http.Server\n'
    '\ttrustedSource    trustedsource.Config\n'
    '}\n',
)

replace_exact(
    "protocol/naive/inbound.go",
    '\tinbound := &Inbound{\n',
    CONFIG_INIT + '\tinbound := &Inbound{\n',
)

replace_exact(
    "protocol/naive/inbound.go",
    '\t\tauthenticator:    auth.NewAuthenticator(options.Users),\n',
    '\t\tauthenticator:    auth.NewAuthenticator(options.Users),\n'
    '\t\ttrustedSource:    trustedSource,\n',
)

replace_exact(
    "protocol/naive/inbound.go",
    '\tsource := sHttp.SourceAddress(request)\n',
    '\tsource := n.sourceAddress(request)\n',
)

NAIVE_HELPER = (
    '// sourceAddress returns the connection source: the TCP peer, unless\n'
    '// trusted_source_header / trusted_x_forwarded_for say otherwise\n'
    '// (see common/trustedsource).\n'
    'func (n *Inbound) sourceAddress(request *http.Request) M.Socksaddr {\n'
    '\treturn n.trustedSource.SourceHTTP(request)\n'
    '}\n'
    '\n'
)

replace_exact(
    "protocol/naive/inbound.go",
    'func (n *Inbound) badRequest(ctx context.Context, request *http.Request, err error) {\n',
    NAIVE_HELPER
    + 'func (n *Inbound) badRequest(ctx context.Context, request *http.Request, err error) {\n',
)

# ----------------------------------------------------------------------------
# 4. http / mixed inbounds: sing's protocol/http handshake unconditionally
#    overwrites the source from X-Forwarded-For inside the library, so
#    gate at the handler boundary instead: unless legacy XFF trust is
#    on, force the resolved source (peer, or the trusted header value
#    sniffed from the first request head and replayed untouched).
#    The fields live on HTTPMixedInboundOptions (shared by both).
# ----------------------------------------------------------------------------

replace_exact(
    "option/simple.go",
    '\tSetSystemProxy bool                  `json:"set_system_proxy,omitempty"`\n',
    '\tSetSystemProxy bool                  `json:"set_system_proxy,omitempty"`\n'
    + FIELDS,
)

# --- protocol/http ---
replace_exact(
    "protocol/http/inbound.go",
    'import (\n\t"context"\n\t"net"\n',
    'import (\n\t"context"\n\t"net"\n\t"time"\n',
)

replace_exact(
    "protocol/http/inbound.go",
    '\t"github.com/sagernet/sing-box/common/listener"\n',
    '\t"github.com/sagernet/sing-box/common/listener"\n'
    '\t"github.com/sagernet/sing-box/common/trustedsource"\n',
)

replace_exact(
    "protocol/http/inbound.go",
    '\ttlsConfig     tls.ServerConfig\n}\n',
    '\ttlsConfig     tls.ServerConfig\n'
    '\ttrustedSource trustedsource.Config\n'
    '}\n',
)

replace_exact(
    "protocol/http/inbound.go",
    '\tinbound := &Inbound{\n',
    CONFIG_INIT + '\tinbound := &Inbound{\n',
)

replace_exact(
    "protocol/http/inbound.go",
    '\t\tauthenticator: auth.NewAuthenticator(options.Users),\n',
    '\t\tauthenticator: auth.NewAuthenticator(options.Users),\n'
    '\t\ttrustedSource: trustedSource,\n',
)

# handler is adapter.UpstreamHandlerAdapter; GateHandler returns the
# narrower N.TCPConnectionHandlerEx the handshake library takes, so
# declare the variable with that type.
replace_exact(
    "protocol/http/inbound.go",
    '\terr := http.HandleConnectionEx(ctx, conn, http.NewReader(conn), h.authenticator, adapter.NewUpstreamHandler(metadata, h.newUserConnection, h.streamUserPacketConnection), metadata.Source, onClose)\n',
    '\tvar handler N.TCPConnectionHandlerEx = adapter.NewUpstreamHandler(metadata, h.newUserConnection, h.streamUserPacketConnection)\n'
    '\treader := http.NewReader(conn)\n'
    '\tvar sniffedHeaders map[string]string\n'
    '\tif names := h.trustedSource.SniffNames(metadata.Source); len(names) > 0 {\n'
    '\t\tconn.SetReadDeadline(time.Now().Add(trustedsource.HeaderSniffTimeout))\n'
    '\t\tvalues, replay, sniffErr := trustedsource.SniffHeaders(conn, names)\n'
    '\t\tconn.SetReadDeadline(time.Time{})\n'
    '\t\tif sniffErr != nil {\n'
    '\t\t\tN.CloseOnHandshakeFailure(conn, onClose, sniffErr)\n'
    '\t\t\th.logger.ErrorContext(ctx, E.Cause(sniffErr, "process connection from ", metadata.Source))\n'
    '\t\t\treturn\n'
    '\t\t}\n'
    '\t\tsniffedHeaders = values\n'
    '\t\treader = http.NewReader(replay)\n'
    '\t}\n'
    '\tif source, gate := h.trustedSource.Gate(metadata.Source, sniffedHeaders); gate {\n'
    '\t\thandler = trustedsource.GateHandler(handler, source)\n'
    '\t}\n'
    '\terr := http.HandleConnectionEx(ctx, conn, reader, h.authenticator, handler, metadata.Source, onClose)\n',
)

# --- protocol/mixed (same options struct; HTTP branch only, SOCKS has
#     no headers to trust) ---
replace_exact(
    "protocol/mixed/inbound.go",
    '\t"github.com/sagernet/sing-box/common/listener"\n',
    '\t"github.com/sagernet/sing-box/common/listener"\n'
    '\t"github.com/sagernet/sing-box/common/trustedsource"\n',
)

replace_exact(
    "protocol/mixed/inbound.go",
    '\tudpTimeout    time.Duration\n}\n',
    '\tudpTimeout    time.Duration\n'
    '\ttrustedSource trustedsource.Config\n'
    '}\n',
)

replace_exact(
    "protocol/mixed/inbound.go",
    '\tinbound := &Inbound{\n',
    CONFIG_INIT + '\tinbound := &Inbound{\n',
)

replace_exact(
    "protocol/mixed/inbound.go",
    '\t\tudpTimeout:    udpTimeout,\n',
    '\t\tudpTimeout:    udpTimeout,\n'
    '\t\ttrustedSource: trustedSource,\n',
)

replace_exact(
    "protocol/mixed/inbound.go",
    '\tdefault:\n'
    '\t\terr = http.HandleConnectionEx(ctx, conn, reader, h.authenticator, adapter.NewUpstreamHandler(metadata, h.newUserConnection, h.streamUserPacketConnection), metadata.Source, onClose)\n',
    '\tdefault:\n'
    '\t\tvar handler N.TCPConnectionHandlerEx = adapter.NewUpstreamHandler(metadata, h.newUserConnection, h.streamUserPacketConnection)\n'
    '\t\thttpReader := reader\n'
    '\t\tvar sniffedHeaders map[string]string\n'
    '\t\tif names := h.trustedSource.SniffNames(metadata.Source); len(names) > 0 {\n'
    '\t\t\tconn.SetReadDeadline(time.Now().Add(trustedsource.HeaderSniffTimeout))\n'
    '\t\t\tvalues, replay, sniffErr := trustedsource.SniffHeaders(reader, names)\n'
    '\t\t\tconn.SetReadDeadline(time.Time{})\n'
    '\t\t\tif sniffErr != nil {\n'
    '\t\t\t\tN.CloseOnHandshakeFailure(conn, onClose, sniffErr)\n'
    '\t\t\t\treturn sniffErr\n'
    '\t\t\t}\n'
    '\t\t\tsniffedHeaders = values\n'
    '\t\t\thttpReader = http.NewReader(replay)\n'
    '\t\t}\n'
    '\t\tif source, gate := h.trustedSource.Gate(metadata.Source, sniffedHeaders); gate {\n'
    '\t\t\thandler = trustedsource.GateHandler(handler, source)\n'
    '\t\t}\n'
    '\t\terr = http.HandleConnectionEx(ctx, conn, httpReader, h.authenticator, handler, metadata.Source, onClose)\n',
)

# ----------------------------------------------------------------------------
# 5. PROXY protocol: revive the listen fields. option/inbound.go already
#    parses them; ListenTCP used to reject them, now it wraps the
#    listener with the parser from source/common/listener.
# ----------------------------------------------------------------------------

replace_exact(
    "option/inbound.go",
    '\t// Deprecated: removed\n'
    '\tProxyProtocol bool `json:"proxy_protocol,omitempty" schema:"omit"`\n'
    '\t// Deprecated: removed\n'
    '\tProxyProtocolAcceptNoHeader bool `json:"proxy_protocol_accept_no_header,omitempty" schema:"omit"`\n',
    '\t// Revived by the fanout trusted-xff patch: expect a PROXY\n'
    '\t// protocol (v1/v2) header on every TCP connection and use its\n'
    '\t// asserted source address. See common/listener/proxy_protocol.go.\n'
    '\tProxyProtocol bool `json:"proxy_protocol,omitempty" schema:"omit"`\n'
    '\t// With ProxyProtocol, also accept connections without a PROXY\n'
    '\t// header (source stays the TCP peer).\n'
    '\tProxyProtocolAcceptNoHeader bool `json:"proxy_protocol_accept_no_header,omitempty" schema:"omit"`\n',
)

replace_exact(
    "common/listener/listener_tcp.go",
    '\t//nolint:staticcheck\n'
    '\tif l.listenOptions.ProxyProtocol || l.listenOptions.ProxyProtocolAcceptNoHeader {\n'
    '\t\treturn nil, E.New("Proxy Protocol is deprecated and removed in sing-box 1.6.0")\n'
    '\t}\n',
    '',
)

replace_exact(
    "common/listener/listener_tcp.go",
    '\tl.logger.Info("tcp server started at ", tcpListener.Addr())\n'
    '\tl.tcpListener = tcpListener\n'
    '\treturn tcpListener, err\n',
    '\tl.logger.Info("tcp server started at ", tcpListener.Addr())\n'
    '\t//nolint:staticcheck\n'
    '\tif l.listenOptions.ProxyProtocol {\n'
    '\t\ttcpListener = wrapProxyProtocolListener(tcpListener, l.listenOptions.ProxyProtocolAcceptNoHeader, l.logger)\n'
    '\t}\n'
    '\tl.tcpListener = tcpListener\n'
    '\treturn tcpListener, err\n',
)

print("trusted-xff applied.")
