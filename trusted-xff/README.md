# trusted-xff

Opt-in source-address restoration for the HTTP-class V2Ray transports,
the naive inbound and the http/mixed inbounds, plus a revived PROXY
protocol receiver. Mirrors Xray's `trustedXForwardedFor` and extends
it with a single trusted header gated by peer ranges.

Stock sing-box unconditionally trusts `X-Forwarded-For` for the
connection source address: full gRPC overwrites the peer address from
the XFF metadata, lite gRPC / WebSocket / HTTPUpgrade / HTTP take the
first XFF entry via sing's `sHttp.SourceAddress`, the naive inbound
does the same in its `ServeHTTP`, the vendored xhttp server did the
same, and the http/mixed inbounds get it from sing's `protocol/http`
handshake library. A direct client can spoof its source IP, which
defeats source-IP limits (`bandwidth-limiter` `ip_limit` /
`inbound_ip_limits`) and poisons clash_api `sourceIP`.

## Switches

Per inbound, inside its `transport` object, off by default:

```json
"transport": { "type": "ws", "path": "/ws", "trusted_x_forwarded_for": true }
```

```json
"transport": { "type": "ws", "path": "/ws",
               "trusted_source_header": "CF-Connecting-IP",
               "trusted_source_peers": ["173.245.48.0/20", "103.21.244.0/22"] }
```

Per-vendor rules (Cloudflare + AWS CloudFront + Gcore on the same node):

```json
"transport": { "type": "ws", "path": "/ws",
               "trusted_source_rules": [
                 { "header": "CF-Connecting-IP", "peers": ["173.245.48.0/20"] },
                 { "header": "CloudFront-Viewer-Address", "peers": ["52.84.0.0/15"],
                   "strip_port": true, "fallback_xff": true },
                 { "header": "X-Forwarded-For", "peers": ["92.223.84.0/24"],
                   "fallback_xff": true }
               ] }
```

Gcore does not guarantee overwriting a client-supplied `X-Real-IP`; the
fanout panel therefore emits a Gcore rule with `header: X-Forwarded-For`
(+ `fallback_xff`) by default, and only switches back to `X-Real-IP` when
`FANOUT_GCORE_TRUST_X_REAL_IP=1` is set after verifying real Gcore traffic.

Rule header values, XFF fallback entries and legacy header values must be
public addresses: private, loopback, link-local, unspecified, multicast and
reserved ranges are rejected as invalid (a forged `10.x` / `127.0.0.1`
header cannot hit loopback/private exemptions). Duplicate lines of a
single-value header are invalid; duplicate `X-Forwarded-For` lines are
joined as a comma list before the right-to-left scan. For
`CloudFront-Viewer-Address`, `strip_port` also accepts AWS's unbracketed
`IPv6:port` form when unambiguous (e.g. `2001:db8::1:46532`); ambiguous
values such as `2001:db8::1:443` are rejected so XFF is used instead.

Naive / http / mixed have no transport object, so the same fields sit
directly on the inbound:

```json
{ "type": "naive", "trusted_source_header": "CF-Connecting-IP",
  "trusted_source_peers": ["127.0.0.0/8"], "users": [ ... ] }
```

Resolution order:

1. `trusted_source_rules` non-empty: the first rule whose `peers`
   (non-empty list of CIDRs / single IPs) contain the TCP peer IP owns
   the connection. ONLY that rule's `header` is honoured — another
   vendor's header (e.g. a client-supplied `CF-Connecting-IP` arriving
   through CloudFront / Gcore) is never consulted. When the header is
   missing/invalid (a list, garbage, a zoned address, or an address
   inside any configured rule peer range) and `fallback_xff` is set,
   `X-Forwarded-For` is read right-to-left: the rightmost valid,
   non-zoned entry that is not inside any rule's peer range wins (the
   CDN appends the real client address, so left-side spoofed entries
   are ignored and local-proxy-appended edge entries are skipped); if
   every valid entry is an edge address the rightmost valid one is
   used. Otherwise the TCP peer stands — a matched rule never falls
   back to another vendor's header or to the legacy fields. `strip_port`
   additionally accepts `IP:port` / `[IPv6]:port` values
   (`CloudFront-Viewer-Address`); without it only a plain IP is valid.
   IPv4-mapped IPv6 is unmapped, IPv6 zones are rejected. A rule with
   an empty `peers` list, empty header or invalid header/peer entry is
   a config error at startup (an empty peer list would trust every TCP
   peer).
2. No rule matched, `trusted_source_header` non-empty: only that
   header's value is honoured — it must be a single valid IP (a list,
   `ip:port`, zoned or garbage falls back to the TCP peer; the peer
   port is kept). `X-Forwarded-For` is never consulted in this mode, and
   the header takes precedence over `trusted_x_forwarded_for`.
   `trusted_source_peers` (CIDRs or single IPs, same location) limits
   which TCP peers may assert the header; empty/absent means any
   peer. A peer outside the list is its own source even when it sends
   the header. Full gRPC reads the header from metadata (keys are
   lowercased on the wire). Invalid peer entries or header names are
   a config error at startup; `trusted_source_peers` without a header
   is accepted and ignored.
3. No rule matched, `trusted_x_forwarded_for: true`: behaviour is
   exactly stock sing-box (XFF restored, first valid entry), for nodes
   behind a CDN / reverse proxy that sets XFF.
4. Otherwise: XFF is ignored; the source is the TCP peer.

Covered transport types: `http`, `ws`, `grpc` (full and lite),
`httpupgrade`, `xhttp`, plus the `naive` inbound (TCP and its HTTP/3
listener share the same `ServeHTTP`) and the `http` / `mixed`
inbounds. Note the http/mixed default changed with this patch: stock
sing-box trusted XFF there unconditionally (inside the sing library
handshake); now it is gated like everywhere else, so a CDN-fronted
http inbound needs `trusted_x_forwarded_for` or
`trusted_source_header` to keep real-client-IP restoration. The gate
is applied at the handler boundary (the library still parses XFF,
its result is overridden), and in header mode the trusted header(s) are
sniffed from the first request head (5s / 64 KiB cap, bytes replayed
untouched — a matched rule sniffs its header, plus `X-Forwarded-For`
when `fallback_xff` is set) — keep-alive requests on the same
connection keep the first request's resolved source. SNI-split /
self-steal paths are unaffected: their source stays the loopback peer
either way.

## PROXY protocol

The `proxy_protocol` / `proxy_protocol_accept_no_header` listen
fields (removed upstream in 1.6.0, still parsed) work again on any
TCP inbound:

```json
{ "type": "vless", "listen": "127.0.0.1", "listen_port": 443,
  "proxy_protocol": true, "users": [ ... ] }
```

`common/listener` wraps the TCP listener with a v1 (text) + v2
(binary) header parser; the asserted source/destination flow into
connection metadata via `conn.RemoteAddr()` / `LocalAddr()`. Strict
mode (default) drops connections without a valid header;
`proxy_protocol_accept_no_header: true` additionally passes plain
connections through with their peer address (a malformed PROXY
header is still dropped). The flag alone, without `proxy_protocol`,
does nothing. Headers must arrive within 5s; parsing runs per
connection in its own goroutine, so a silent connection cannot stall
acceptance of others. v1 `UNKNOWN` and v2 `LOCAL`/UNIX/UNSPEC keep
the peer address. UDP is unaffected. Typical sender: nginx stream
`proxy_protocol on;` in front of a loopback inbound.

Probes for the panel: `trusted_source_header` in the binary means
the header fields exist; `trusted_source_rules` in the binary means
per-vendor rules (`trusted_source_rules` + `strip_port` /
`fallback_xff`) exist and the kernel understands that JSON field;
`fanout_proxy_protocol_v1` (embedded in
parser error strings) means PROXY protocol receiving exists. The
bare `proxy_protocol` string is present in old binaries too and
must not be used as a probe.

Older kernels reject the unknown fields, so the panel must only emit
them when the installed kernel supports them.

## How it is applied

`build-xhttp-limiter.yml` and `build-xhttp.yml` run `apply.py` inside
the official sing-box tree, after `xhttp/apply.py` (the xhttp options
struct only exists once that has run). It copies `source/` into the
tree (`common/trustedsource` with the shared resolution logic and
unit tests, `option/trusted_source.go` with the
`TrustedSourceRule` JSON struct, `common/listener/proxy_protocol.go`
with its tests), adds the option fields to the five transport option
structs, `option/naive.go` and `option/simple.go` (http/mixed), gates the
source-address lookup in `transport/v2raygrpc`,
`transport/v2raygrpclite`, `transport/v2raywebsocket`,
`transport/v2rayhttpupgrade`, `transport/v2rayhttp`,
`protocol/naive`, `protocol/http` and `protocol/mixed`, and wraps
the listener in `common/listener/listener_tcp.go`. The xhttp server
side is in the vendored library (`xhttp/library/xhttp/options.go` /
`server.go` / `validate.go` / `trusted_rules.go`, same JSON fields,
including `trusted_source_rules`; unit tests in
`xhttp/library/xhttp/trusted_xff_test.go`). The workflows run
`go test ./common/trustedsource ./common/listener` and the xhttp
library suite on every build.

See `example.json`.
