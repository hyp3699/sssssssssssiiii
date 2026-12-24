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

Naive / http / mixed have no transport object, so the same fields sit
directly on the inbound:

```json
{ "type": "naive", "trusted_source_header": "CF-Connecting-IP",
  "trusted_source_peers": ["127.0.0.0/8"], "users": [ ... ] }
```

Resolution order:

1. `trusted_source_header` non-empty: only that header's value is
   honoured — it must be a single valid IP (a list, `ip:port` or
   garbage falls back to the TCP peer; the peer port is kept).
   `X-Forwarded-For` is never consulted in this mode, and the header
   takes precedence over `trusted_x_forwarded_for`.
   `trusted_source_peers` (CIDRs or single IPs, same location) limits
   which TCP peers may assert the header; empty/absent means any
   peer. A peer outside the list is its own source even when it sends
   the header. Full gRPC reads the header from metadata (keys are
   lowercased on the wire). Invalid peer entries or header names are
   a config error at startup; `trusted_source_peers` without a header
   is accepted and ignored.
2. `trusted_x_forwarded_for: true`: behaviour is exactly stock
   sing-box (XFF restored), for nodes behind a CDN / reverse proxy
   that sets XFF.
3. Otherwise: XFF is ignored; the source is the TCP peer.

Covered transport types: `http`, `ws`, `grpc` (full and lite),
`httpupgrade`, `xhttp`, plus the `naive` inbound (TCP and its HTTP/3
listener share the same `ServeHTTP`) and the `http` / `mixed`
inbounds. Note the http/mixed default changed with this patch: stock
sing-box trusted XFF there unconditionally (inside the sing library
handshake); now it is gated like everywhere else, so a CDN-fronted
http inbound needs `trusted_x_forwarded_for` or
`trusted_source_header` to keep real-client-IP restoration. The gate
is applied at the handler boundary (the library still parses XFF,
its result is overridden), and in header mode the trusted header is
sniffed from the first request head (5s / 64 KiB cap, bytes replayed
untouched) — keep-alive requests on the same connection keep the
first request's resolved source. SNI-split / self-steal paths are
unaffected: their source stays the loopback peer either way.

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
the header fields exist; `fanout_proxy_protocol_v1` (embedded in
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
unit tests, `common/listener/proxy_protocol.go` with its tests),
adds the option fields to the five transport option structs,
`option/naive.go` and `option/simple.go` (http/mixed), gates the
source-address lookup in `transport/v2raygrpc`,
`transport/v2raygrpclite`, `transport/v2raywebsocket`,
`transport/v2rayhttpupgrade`, `transport/v2rayhttp`,
`protocol/naive`, `protocol/http` and `protocol/mixed`, and wraps
the listener in `common/listener/listener_tcp.go`. The xhttp server
side is in the vendored library (`xhttp/library/xhttp/options.go` /
`server.go` / `validate.go`, same JSON fields; unit tests in
`xhttp/library/xhttp/trusted_xff_test.go`). The workflows run
`go test ./common/trustedsource ./common/listener` and the xhttp
library suite on every build.

See `example.json`.
