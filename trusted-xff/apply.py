#!/usr/bin/env python3
"""Apply opt-in X-Forwarded-For trust to an official SagerNet/sing-box
source tree (after xhttp/apply.py: the xhttp transport options struct only
exists once that has run).

Stock sing-box HTTP-class transports unconditionally trust
X-Forwarded-For for the connection source address: full gRPC overwrites
the peer address from the XFF metadata, and lite gRPC / WebSocket /
HTTPUpgrade / HTTP take the first XFF entry via sing's
sHttp.SourceAddress. The naive inbound does the same in its ServeHTTP.
A direct client can therefore spoof its source IP, which also defeats
source-IP based limits (bandwidth-limiter ip_limit) and poisons
clash_api sourceIP.

This patch adds a per-inbound transport option, mirroring Xray's
trustedXForwardedFor:

    "transport": { "type": "ws", "trusted_x_forwarded_for": true }

Default (absent/false): XFF is ignored, the source is the TCP peer.
True: behaviour is exactly stock sing-box (CDN / reverse-proxy nodes
keep real-client-IP restoration). The field exists on the http, ws,
grpc, httpupgrade and xhttp transport options; the xhttp server side
lives in the vendored library (xhttp/library, same JSON field), so this
script only adds the option field for xhttp. Naive has no transport
object, so the same-named field sits directly on the naive inbound
options:

    { "type": "naive", "trusted_x_forwarded_for": true, ... }

Older kernels reject the unknown field, so the panel must only emit it
when the installed kernel supports it.

Usage (run inside the sing-box source root, after xhttp/apply.py):
    python3 <this-dir>/apply.py
"""
from pathlib import Path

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


FIELD = '\tTrustedXForwardedFor bool `json:"trusted_x_forwarded_for,omitempty"`\n'

# ----------------------------------------------------------------------------
# 1. option/v2ray_transport.go: trusted_x_forwarded_for on every HTTP-class
#    transport options struct (xhttp's struct comes from xhttp/apply.py)
# ----------------------------------------------------------------------------

replace_exact(
    "option/v2ray_transport.go",
    '\tPingTimeout badoption.Duration         `json:"ping_timeout,omitempty"`\n'
    '}\n'
    '\n'
    'type V2RayWebsocketOptions struct {\n',
    '\tPingTimeout badoption.Duration         `json:"ping_timeout,omitempty"`\n'
    + FIELD +
    '}\n'
    '\n'
    'type V2RayWebsocketOptions struct {\n',
)

replace_exact(
    "option/v2ray_transport.go",
    '\tEarlyDataHeaderName string               `json:"early_data_header_name,omitempty"`\n'
    '}\n',
    '\tEarlyDataHeaderName string               `json:"early_data_header_name,omitempty"`\n'
    + FIELD +
    '}\n',
)

replace_exact(
    "option/v2ray_transport.go",
    '\tPermitWithoutStream bool               `json:"permit_without_stream,omitempty"`\n',
    '\tPermitWithoutStream bool               `json:"permit_without_stream,omitempty"`\n'
    + FIELD,
)

# No leading-whitespace anchor: xhttp/apply.py inserts this struct with
# space indentation and gofmt only runs later in the workflow.
replace_exact(
    "option/v2ray_transport.go",
    'ServerMaxHeaderBytes int32 `json:"server_max_header_bytes,omitempty"`\n',
    'ServerMaxHeaderBytes int32 `json:"server_max_header_bytes,omitempty"`\n'
    + FIELD,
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
    + FIELD +
    '}\n',
)

# ----------------------------------------------------------------------------
# 2. HTTP-class servers: gate sHttp.SourceAddress behind the option.
#    Untrusted source is the TCP peer (request.RemoteAddr), unwrapped the
#    same way sHttp.SourceAddress unwraps its result.
# ----------------------------------------------------------------------------

HELPER = (
    '// sourceAddress returns the connection source: the TCP peer, unless\n'
    '// trusted_x_forwarded_for is set, in which case X-Forwarded-For is\n'
    '// honoured exactly as stock sing-box does (sHttp.SourceAddress).\n'
    'func (s *Server) sourceAddress(request *http.Request) M.Socksaddr {\n'
    '\tif s.trustedXForwardedFor {\n'
    '\t\treturn sHttp.SourceAddress(request)\n'
    '\t}\n'
    '\treturn M.ParseSocksaddr(request.RemoteAddr).Unwrap()\n'
    '}\n'
    '\n'
)

CLOSE = (
    'func (s *Server) Close() error {\n'
    '\treturn common.Close(common.PtrOrNil(s.httpServer))\n'
    '}\n'
)


def patch_http_server(path, struct_anchor, init_anchor, call_old, call_new):
    replace_exact(path, struct_anchor,
                  struct_anchor[:-2] + '\ttrustedXForwardedFor bool\n}\n')
    replace_exact(path, init_anchor,
                  init_anchor + '\t\ttrustedXForwardedFor: options.TrustedXForwardedFor,\n')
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
# 3. Full gRPC: only overwrite the peer address from XFF metadata when
#    trusted. Trusted path is byte-for-byte the stock logic.
# ----------------------------------------------------------------------------

replace_exact(
    "transport/v2raygrpc/server.go",
    '\tserver  *grpc.Server\n}\n',
    '\tserver  *grpc.Server\n'
    '\ttrustedXForwardedFor bool\n'
    '}\n',
)

replace_exact(
    "transport/v2raygrpc/server.go",
    'server := &Server{ctx, logger, handler, grpc.NewServer(serverOptions...)}\n',
    'server := &Server{ctx, logger, handler, grpc.NewServer(serverOptions...), options.TrustedXForwardedFor}\n',
)

replace_exact(
    "transport/v2raygrpc/server.go",
    '\tif grpcMetadata, loaded := gM.FromIncomingContext(server.Context()); loaded {\n',
    '\tif grpcMetadata, loaded := gM.FromIncomingContext(server.Context()); loaded && s.trustedXForwardedFor {\n',
)

# ----------------------------------------------------------------------------
# 4. Naive inbound: no transport object, so the switch lives directly on
#    NaiveInboundOptions (same JSON name/semantics). The Inbound already
#    carries its options, so gating needs no extra struct field. ServeHTTP
#    also serves the HTTP/3 (QUIC) listener, so both paths are covered.
# ----------------------------------------------------------------------------

replace_exact(
    "option/naive.go",
    '\tQUICCongestionControl string      `json:"quic_congestion_control,omitempty" enum:"bbr,cubic,reno"`\n',
    '\tQUICCongestionControl string      `json:"quic_congestion_control,omitempty" enum:"bbr,cubic,reno"`\n'
    + FIELD,
)

replace_exact(
    "protocol/naive/inbound.go",
    '\tsource := sHttp.SourceAddress(request)\n',
    '\tsource := n.sourceAddress(request)\n',
)

NAIVE_HELPER = (
    '// sourceAddress returns the connection source: the TCP peer, unless\n'
    '// trusted_x_forwarded_for is set, in which case X-Forwarded-For is\n'
    '// honoured exactly as stock sing-box does (sHttp.SourceAddress).\n'
    'func (n *Inbound) sourceAddress(request *http.Request) M.Socksaddr {\n'
    '\tif n.options.TrustedXForwardedFor {\n'
    '\t\treturn sHttp.SourceAddress(request)\n'
    '\t}\n'
    '\treturn M.ParseSocksaddr(request.RemoteAddr).Unwrap()\n'
    '}\n'
    '\n'
)

replace_exact(
    "protocol/naive/inbound.go",
    'func (n *Inbound) badRequest(ctx context.Context, request *http.Request, err error) {\n',
    NAIVE_HELPER
    + 'func (n *Inbound) badRequest(ctx context.Context, request *http.Request, err error) {\n',
)

print("trusted-xff applied.")
