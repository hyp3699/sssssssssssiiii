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
- source-IP limits enforced at connection time (not in upstream):
  `users[].ip_limit` caps one user's distinct source IPs across all inbounds
  routed through this outbound; `inbound_ip_limits` caps the distinct source
  IPs on one inbound tag in total, across all users combined. Both apply at
  once (atomically: a connection rejected by one scope consumes no slot in
  the other) and a new connection over either limit is rejected while
  existing connections are left alone. One IP holds one slot however many
  TCP/UDP connections or users it carries, and keeps it for
  `ip_limit_grace_seconds` (default 90, the panel's sticky-slot grace) after
  its last connection closes. Missing/loopback source IPs are never limited
  (CDN / SNI-split nodes share one apparent source). A missing `auth_user`
  is not exempt from the node total: single-user protocols (Shadowsocks
  method inbound, Snell without users, WireGuard endpoint) routed here by
  inbound tag count towards it, and pass the `users` speed strategy
  unshaped since they have no per-user entry. Note a WireGuard endpoint's
  source is the peer's tunnel address, not its public UDP address, so the
  node total counts tunnel IPs there. Older kernels reject these fields as
  unknown, so the panel must only emit them when the installed kernel
  supports them. See `protocol/limiter/bandwidth/iplimit.go`.
- connection-time province/foreign gate (not in upstream):
  `inbound_province_db` points at the panel's offline province database
  (`cn_province_db.bin`, format FCPDB3: 34 Chinese province indices plus
  index 254 for FOREIGN, an IPv4 range table and an IPv6 range table),
  and `inbound_allowed_provinces` maps an inbound tag to the Chinese
  province names allowed on it. When the database loads, a new connection
  on that inbound from a FOREIGN range or from a province outside the
  allow-list is rejected before any IP-limit slot is claimed and without
  forwarding a byte (TCP and UDP, including the `DialContext` /
  `ListenPacket` detour paths). IPv4-mapped IPv6 is unmapped and checked
  against the IPv4 table. Legacy FCPDB2 / FCPDB1 databases (IPv4 only) are
  still read; with no IPv6 table, unknown sources, private/loopback and
  IPv6 addresses stay fail-open for the panel's online fallback. A missing
  or corrupt database only logs a warning and disables the gate (sing-box
  still starts). See `protocol/limiter/bandwidth/province.go`.

## Options

- `strategy`: `global` | `connection` | `users` | `bypass`
- `mode`: `upload` | `download` | `bidirectional`
- `connection_type` (connection strategy): `default` | `source_ip`
- `flow_keys` (fair queue inside one limit): `user` | `source_ip` | `protocol` | `destination`
- `speed`: e.g. `100KB`, `5MB`
- `users[].ip_limit`: max distinct source IPs per user, `0`/absent = unlimited
- `inbound_ip_limits`: `{ "<inbound tag>": <max distinct source IPs on that inbound in total, all users combined> }`
- `ip_limit_grace_seconds`: slot grace after an IP's last connection closes, `0` = 90
- `inbound_province_db`: path to the panel's FCPDB3 (or legacy FCPDB2 / FCPDB1) offline province database
- `inbound_allowed_provinces`: `{ "<inbound tag>": ["广东", ...] }`, allowed Chinese provinces per inbound
- `route`: nested route (`rules`, `final`) used after limiting

Per inbound: route rule `{"inbound": ["tag"], "outbound": "<global limiter>"}`.
Per user: route rule `{"auth_user": ["name"], "outbound": "<users limiter>"}`.
Node-total IP limit on a no-`auth_user` inbound: route it by inbound tag
into the same `users` limiter that carries `inbound_ip_limits`.
See `example.json`.
