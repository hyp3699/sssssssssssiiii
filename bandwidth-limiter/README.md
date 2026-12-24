# bandwidth-limiter

`bandwidth-limiter` outbound ported from
[shtorm-7/sing-box-extended](https://github.com/shtorm-7/sing-box-extended)
(`protocol/limiter/bandwidth`, commit 5956780) to official SagerNet/sing-box.

`build-xhttp.yml` runs `apply.py` inside the official sing-box tree before building.

Changes vs. upstream:
- `route.NewRouter` call adapted to the official signature (no name argument)
- removed `hwid` / `mux` connection types and flow keys (not available in official sing-box)
- removed `manager` strategy (needs extended's manager service)
- fix: `users` strategy now uses each user's own `speed` (upstream used the top-level speed)
- missing `speed` returns a config error instead of panicking
- fix: `route.final` is honoured. With no rules of its own the outbound now
  hands the connection straight to its final outbound. With rules, the
  sub-router's fallback (`Default()`) resolves to `route.final` instead of the
  global default outbound, which before could silently send traffic elsewhere
  or straight back into the limiter.
- fix: the declared dependencies now include `route.final` and every outbound
  named by a route rule (nested logical rules included), so those outbounds are
  started before this one.
- fix: a single read/write larger than the 64 KiB burst is consumed in pieces
  instead of failing with `exceeds limiter's burst` and dropping the connection.
- fix: `FairQueueLimiter` propagates the underlying limiter's error instead of
  reporting success after a cancelled or rejected wait.
- `protocol/limiter/bandwidth/limiter_test.go`: unit tests for the three points
  above plus a `route.final` routing test; `build-xhttp-limiter.yml` runs
  `go test ./protocol/limiter/bandwidth` on every build.
- per-user source-IP limit enforced at connection time (not in upstream):
  `users[].ip_limit` caps one user's distinct source IPs across all inbounds
  routed through this outbound, `inbound_ip_limits` caps them per inbound tag;
  both apply at once and a new connection over either limit is rejected while
  existing connections are left alone. One IP holds one slot however many
  TCP/UDP connections it has, and keeps it for `ip_limit_grace_seconds`
  (default 90, the panel's sticky-slot grace) after its last connection
  closes. Missing/loopback source IPs and missing `auth_user` are never
  limited (CDN / SNI-split nodes share one apparent source). Older kernels
  reject these fields as unknown, so the panel must only emit them when the
  installed kernel supports them. See `protocol/limiter/bandwidth/iplimit.go`.

## Options

- `strategy`: `global` | `connection` | `users` | `bypass`
- `mode`: `upload` | `download` | `bidirectional`
- `connection_type` (connection strategy): `default` | `source_ip`
- `flow_keys` (fair queue inside one limit): `user` | `source_ip` | `protocol` | `destination`
- `speed`: e.g. `100KB`, `5MB`
- `users[].ip_limit`: max distinct source IPs per user, `0`/absent = unlimited
- `inbound_ip_limits`: `{ "<inbound tag>": <max distinct source IPs per user on that inbound> }`
- `ip_limit_grace_seconds`: slot grace after an IP's last connection closes, `0` = 90
- `route`: nested route (`rules`, `final`) used after limiting

Per inbound: route rule `{"inbound": ["tag"], "outbound": "<global limiter>"}`.
Per user: route rule `{"auth_user": ["name"], "outbound": "<users limiter>"}`.
See `example.json`.
