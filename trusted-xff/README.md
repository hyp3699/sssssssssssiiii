# trusted-xff

Opt-in `X-Forwarded-For` trust for the HTTP-class V2Ray transports
and the naive inbound, mirroring Xray's `trustedXForwardedFor`.

Stock sing-box unconditionally trusts `X-Forwarded-For` for the
connection source address: full gRPC overwrites the peer address from
the XFF metadata, lite gRPC / WebSocket / HTTPUpgrade / HTTP take the
first XFF entry via sing's `sHttp.SourceAddress`, the naive inbound
does the same in its `ServeHTTP`, and the vendored xhttp server did
the same. A direct client can spoof its source IP, which defeats
source-IP limits (`bandwidth-limiter` `ip_limit` /
`inbound_ip_limits`) and poisons clash_api `sourceIP`.

## Switch

Per inbound, inside its `transport` object, off by default:

```json
"transport": { "type": "ws", "path": "/ws", "trusted_x_forwarded_for": true }
```

Naive has no transport object, so the same-named field sits directly
on the inbound:

```json
{ "type": "naive", "trusted_x_forwarded_for": true, "users": [ ... ] }
```

- absent / `false`: XFF is ignored; the source is the TCP peer.
- `true`: behaviour is exactly stock sing-box (XFF restored), for
  nodes behind a CDN / reverse proxy that sets XFF.

Covered transport types: `http`, `ws`, `grpc` (full and lite),
`httpupgrade`, `xhttp`, plus the `naive` inbound (TCP and its
HTTP/3 listener share the same `ServeHTTP`). SNI-split / self-steal
paths are unaffected: their source stays the loopback peer either way.

Older kernels reject the unknown field, so the panel must only emit
`trusted_x_forwarded_for` when the installed kernel supports it.

## How it is applied

`build-xhttp-limiter.yml` and `build-xhttp.yml` run `apply.py` inside
the official sing-box tree, after `xhttp/apply.py` (the xhttp options
struct only exists once that has run). It adds the option field to the
five transport option structs and gates the source-address lookup in
`transport/v2raygrpc`, `transport/v2raygrpclite`,
`transport/v2raywebsocket`, `transport/v2rayhttpupgrade` and
`transport/v2rayhttp`. The xhttp server side is in the vendored
library (`xhttp/library/xhttp/options.go` / `server.go`, same JSON
field; unit test `xhttp/library/xhttp/trusted_xff_test.go`). For
naive it adds the field to `option/naive.go` (`NaiveInboundOptions`)
and gates the lookup in `protocol/naive/inbound.go`.

See `example.json`.
