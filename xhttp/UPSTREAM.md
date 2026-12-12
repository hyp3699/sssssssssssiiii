# Upstream provenance

- Repository: https://github.com/justinwoo280/sing-xhttp
- Version: v0.1.6 (latest tag; no newer tag exists yet)
- Commit: c50b4961b6f046638c3ea56a08e8f407dfb3da83 (2026-12-10)
- License: see `library/LICENSE` and `library/NOTICE`

Vendored on 2026-11-02 so this repository is self-contained: the build
workflows previously fetched this module from GitHub at build time
(`go mod download github.com/justinwoo280/sing-xhttp@<latest tag>`).

## Sync 2026-12-02: v0.1.6 tag → HEAD `4d9b1bf`

Upstream has no tag newer than v0.1.6, so the vendored tree is now the
upstream HEAD commit `4d9b1bf` ("feat(download): support independent
request settings and XMUX"), nine commits past the v0.1.6 tag
(`43219ff`). `VERSION` stays `v0.1.6`: the build workflow requires a
`vX.Y.Z` value there and uses it as the `-require` version while the
`replace` directive points at this vendored tree, so the tree may be
newer than the tag. The exact commit is recorded here (and in
`README.md`).

Upstream changes in `43219ff..4d9b1bf`:

- `ff44f49` fix(h2): close XHTTP streams before END_STREAM
- `8075190` deps: sing v0.9.0-beta.4, quic-go v0.61.0-sing-box-mod.7,
  x/net v0.57.0, go 1.25.5
- `2aefffc` / `7befeca` fix(h2): batch transformed frames per write
  (one TLS record per transport flush)
- `6f71916` feat(stream): gRPC framing (`grpc_framing`, `xhttp/grpc.go`)
  and stream-lifecycle fixes
- `ff87b29` fix(xhttp): validate session metadata and packet uploads
- `a7c1133` fix(transport): honor TLS and keep dial destinations
  separate from HTTP routes
- `805cf31` fix(client): cancel pending requests, release H1 and XMUX
  connections; H1 pool rewritten (explicit idle list, `close`/`reset`)
- `4d9b1bf` feat(download): independent download request settings and
  XMUX (`DownloadConfig` now overrides headers, padding, session
  placement and XMUX for the GET, not just host/path)

New upstream dependencies: `google.golang.org/protobuf` (used by
`grpc.go`) and `google.golang.org/grpc` (interoperability tests only).

## Sync 2026-12-12: HEAD `4d9b1bf` → `c50b496`

One upstream commit past `4d9b1bf`, still no tag newer than v0.1.6,
so `VERSION` stays `v0.1.6` as before:

- `c50b496` fix(http2): preserve Chromium frame size on Go 1.27 —
  `newChromeLikeH2Transport` now sets `MaxReadFrameSize: 16384`
  explicitly. Go 1.27's net/http-backed HTTP/2 transport defaults
  SETTINGS 0x5 MAX_FRAME_SIZE to 1 MiB when left at zero, while
  Chromium relies on the RFC default of 16384 (and omits the
  setting); the chromeH2Conn adapter validates that exact initial
  value. Dependency bumps only: x/net v0.58.0, x/crypto v0.55.0,
  x/text v0.41.0 — the same versions sing-box v1.14.9 pins.

The build workflows now compile with Go 1.27.5 (pinned in
`setup-go` instead of reading a `go.mod`), verified locally against
sing-box v1.14.9 before this sync.

## Local changes vs. upstream HEAD `c50b496`

1. `xhttp/util.go` — **unbiased `rangeRand`.** The modulo reduction of
   a random uint32 biased results toward small residues and ignored
   `crypto/rand` errors. Now uses `crypto/rand.Int` (rejection
   sampling), falling back to `From` on error. Upstream untouched.
2. `xhttp/h2_conn.go` — **`chromiumInitialSettings` no longer requires
   exactly five settings.** It validates the four settings Chrome
   sends (0x1, 0x2, 0x4, 0x6) and the default 0x5, emits them in
   Chrome's order, and drops any other setting instead of forwarding it
   (Chrome does not send those either). Upstream untouched.
3. `xhttp/upload_queue.go` — **`Read` drains and never returns
   `(0, nil)`.** `Read` now waits through a `next()` helper that
   drains packets already queued before `Close` instead of returning
   EOF at once, and loops on a stale duplicate packet instead of
   falling out of the loop and returning `(0, nil)`, which violates
   the `io.Reader` contract. (The Push/Close race itself is now fixed
   upstream with the same separate-`done`-channel approach, so the
   local `Push` fast-path was dropped in favour of upstream's
   version.)
4. `xhttp/upload_queue_test.go` — upstream's
   `TestUploadQueueCloseUnblocksPush` kept, plus local tests:
   Push/Close race (run with `-race`), in-order reassembly with a
   stale duplicate, `rangeRand` bounds.
5. `xhttp/h2_conn_test.go` —
   `TestChromiumInitialSettingsDropsSettingsChromeOmits` (extra
   settings tolerated and dropped, non-default MAX_FRAME_SIZE /
   unexpected core value / duplicate id still rejected).
6. `xhttp/server.go` — removed a redundant `Cache-Control` set in
   `handlePacketUpPost` (already set for every request in `ServeHTTP`).
   Upstream still has it.
7. `xhttp/server.go` — **`Server.Close` closes every accepted
   connection.** `net/http`'s `Server.Close` only closes connections it
   still owns, but every HTTP/2 connection (TLS ALPN `h2`, served via the
   `PRI` preface, and h2c prior knowledge) is hijacked by the h2c handler
   and survived `Close`, still served by the closed server. After a
   sing-box reload (SIGHUP: old box closed, new box started) a running
   client kept reusing that connection and got EOF/502 forever until it
   reconnected. `Serve` now wraps the raw listener in a tracking listener
   (below TLS; the wrapper keeps `CloseWrite` for REALITY and exposes
   `Upstream()`), and `Close` closes all tracked connections, tears down
   every pending session, and closes the QUIC listener it created for
   HTTP/3 (`http3.Server.Close` does not close a listener it did not
   create). Upstream untouched.
8. `test/reload_test.go` — `TestServerCloseDropsClientConnections`
   (TLS: packet-up / stream-up / stream-one / auto; plaintext:
   packet-up / auto — the same client must work against a new server on
   the same address after `Close`) and
   `TestServerCloseDropsH2CConnections` (h2c prior-knowledge connection
   is closed by `Close`). Both fail without the fix.

Everything else is byte-identical to upstream HEAD `c50b496`.

## Local changes withdrawn — now fixed upstream

- `xhttp/client.go` — **TLS was skipped on the HTTP/1.1 path** and the
  **nil-TLS guard** in the HTTP/2 branch. Upstream `a7c1133` rewrote
  the transports around its own `dialHTTP1Conn` (TCP dial, then
  `aTLS.ClientHandshake` when a TLS config is present; the dial
  destination is now the configured server address, never the HTTP
  Host/route), and the H2 path is only reached when a TLS config
  exists. The local `h1_tls_test.go` was replaced by upstream's
  rewritten version (tracking dialer, TLS-prefix check).
- `xhttp/server.go` — **stream-one handler hang.** Upstream `6f71916`
  reworked `handleStreamOne`: `onClose` now closes `done`, the
  handler selects on it, and the connection is closed before
  trailers/END_STREAM.
- `xhttp/h1_conn.go` — the dead `if isNew` check is gone: upstream
  `805cf31` rewrote the H1 pool (explicit idle list, `close`/`reset`,
  stale-response draining removed).
- `xhttp/validate.go` — the duplicated doc comment line is gone
  (upstream `ff87b29` removed it while adding
  `validGRPCServicePath`).

## Integration notes for the sing-box side

- `apply.py` mirrors the new `xhttp.Options`: `GRPCFraming` was added
  to `V2RayXHTTPOptions`, and `V2RayXHTTPDownloadConfig` now mirrors
  the expanded `DownloadConfig` (headers, XMUX, padding, session
  placement/key overrides). The bridge (`source/transport/v2ray/
  xhttp.go`, JSON round-trip) needed no change.
- **REALITY detection changed upstream — verified against sing-box
  v1.14.7.** The library no longer treats a `STDConfig()` error as
  REALITY; a TLS config must implement the optional `IsReality()
  bool` (`xhttp/adapter.go: RealityConfig`) for `auto` mode to select
  `stream-one`. sing-box v1.14.7 has no `IsReality` anywhere:
  `RealityClientConfig` (`common/tls/reality_client.go`) still just
  returns an error from `STDConfig()`. So in a build from latest
  sing-box, REALITY + `mode: "auto"` now resolves to `packet-up`
  instead of `stream-one`; set `mode: "stream-one"` explicitly for
  REALITY, or wait for sing-box to add the marker. Explicit modes
  are unaffected.
- `Client` gained `Reset()` (discard pooled connections on a network
  change, keep the client usable) and `Close()` now releases H1 pools.
  The `ClientTransport`/`ServerTransport` interfaces are unchanged,
  so the bridge is unaffected.
