# vless-encryption

VLESS encryption (XRAY VLESS 加密) ported from
[shtorm-7/sing-box-extended](https://github.com/shtorm-7/sing-box-extended)
(`protocol/vless/encryption`, upstream HEAD `ec8956a`, 2026-12-01) to
official SagerNet/sing-box v1.14.7.

`build-xhttp.yml` and `build-xhttp-limiter.yml` run `apply.py` inside the
official sing-box tree before building.

## Switch

Per-VLESS-protocol, off by default. The behaviour of a config without the
fields is unchanged (classic VLESS):

- outbound `encryption`: empty or `"none"` = off; a key string = on.
- inbound `decryption`: empty or `"none"` = off; a key string = on.

Key format: `mlkem768x25519plus.<mode>.<seconds>.<key>`

- `mode`: `native` (xorMode 0) / `xorpub` (1) / `random` (2, full-random XOR).
- outbound `seconds`: `1rtt` (new handshake every connection) / `0rtt`
  (session tickets, reuse the PFS key for 1 second).
- inbound `seconds`: ticket lifetime range, e.g. `0s` (no 0-RTT tickets) or
  `300-3600s`.
- `key`: base64url (no padding). Outbound keys are 32 bytes (X25519 public
  key) or 1184 bytes (ML-KEM-768 encapsulation key); inbound keys are 32
  bytes (X25519 private key) or 64 bytes (ML-KEM-768 seed). Several keys
  may be listed, separated by `.`; optional padding segments
  (`<len>-<min>-<max>`, e.g. `100-111-1111`) may precede the keys.

## Key generation

Generate a fresh ML-KEM-768 pair (Go 1.24+, stdlib `crypto/mlkem`):

```go
dk, _ := mlkem.GenerateKey768()
serverDecryption := "mlkem768x25519plus.native.0s." +
    base64.RawURLEncoding.EncodeToString(dk.Bytes()) // 64-byte seed
clientEncryption := "mlkem768x25519plus.native.1rtt." +
    base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()) // 1184 bytes
```

`example.json` contains a throwaway pair generated this way — do not use
it in production, generate your own.

## What was ported

`source/` mirrors the target tree layout; `apply.py` copies it in and
patches the integration points:

- `protocol/vless/encryption/{client,common,server,xor}.go` — verbatim
  from upstream (957 lines). Key exchange is `mlkem768x25519plus`
  (ML-KEM-768 + X25519); AEAD is AES-128-GCM on AES-NI CPUs, otherwise
  ChaCha20-Poly1305.
- `common/xray/cpuid/cpuid.go`, `common/xray/crypto/crypto.go` — verbatim
  from upstream. Official sing-box has no `common/xray/` directory, so
  these two tiny helpers (AES-GCM capability detection, `RandBetween`)
  are ported along.
- `option/vless.go`: `Decryption` (inbound) and `Encryption` (outbound)
  fields only.
- `protocol/vless/inbound.go`: `decryption` field, parse + `Init` in
  `NewInbound`, `scope.Add(h.decryption.Close)` in `Start`, handshake in
  `NewConnection` (after TLS, before the VLESS service), plus
  `parseServerDecryption`.
- `protocol/vless/outbound.go`: `encryption` field, parse + `Init` in
  `NewOutbound`, handshake in `vlessDialer.DialContext` and
  `vlessDialer.ListenPacket` (after dial, before the VLESS client wraps
  the connection), plus `parseClientEncryption`.

## Changes vs. upstream (deliberately not ported)

- Upstream's VISION rework (`vision` field, `common/vision`, `setupVision`,
  `visionConnWrapper`, `findEncryptionLayer`) — not ported. Instead
  `protocol/vless/vision_encryption.go` makes stock sing-vmess Vision work
  over the encryption layer the way Xray-core does (see below).
- `UpdateUsers` method — unrelated, not ported.
- The `muxOpts` flow-clearing hunk (`options.Flow = ""` when multiplex
  is enabled) — unrelated, not ported.
- `v2ray.NewClientTransport(ctx, logger, ...)` logger-signature change —
  official v1.14.7 keeps the old signature; not ported.
- Upstream's `NewConnectionWithOptions(..., canSplice)` is not used: it
  comes from upstream's forked `sing-vmess`, and stock sing-vmess has no
  such API. The `canSplice` value only feeds Vision handling in that
  fork, and official sing-box v1.14.7 has no splice path that could
  bypass the encryption layer (the only `splice` mentions are inside
  `common/ktls`). The inbound therefore keeps the stock
  `h.service.NewConnection(...)` call.

## Vision (`xtls-rprx-vision`) + encryption

Stock sing-vmess Vision only accepts a TLS/uTLS/REALITY connection directly
under it, so `flow` + `encryption` failed with `vision: not a valid
supported TLS connection: *encryption.CommonConn`.
`protocol/vless/vision_encryption.go` registers `*encryption.CommonConn`
first in sing-vmess' (unexported, reached via `go:linkname`) Vision TLS
registry, exactly mirroring Xray-core (`target = commonConn` in
proxy/vless/inbound+outbound, `UnwrapRawConn` stopping at
`commonConn.Conn`):

- Vision reads the encryption layer's `input`/`rawInput` buffers (they
  mirror crypto/tls.Conn's fields for this purpose) when it switches to
  direct mode;
- the direct copy then uses `CommonConn.Conn`: only the VLESS encryption
  layer is skipped for inner TLS 1.3 traffic, the outer TLS/REALITY (or the
  XorConn of `xorpub`/`random`, or the raw TCP connection) stays.

Works for TCP+TLS, REALITY and plain TCP (no TLS) with encryption, all
modes (native/xorpub/random, 1rtt/0rtt), interoperable with Xray-core
(tested against Xray 26.11.9 as client and server). Vision without
encryption is unchanged (still requires TLS/REALITY). Both ends need this
build: an older binary still rejects Vision + encryption. The workflows add
the marker build tag `with_vless_vision_encryption` (shown in `sing-box
version` → `Tags:`) so tools such as fanout can tell the builds apart: the
version string itself is unchanged.

## Dependencies

- `lukechampine.com/blake3 v1.3.0` — already in official go.mod/go.sum
  (as an indirect dependency); the workflow promotes it to a direct
  require, mirroring how the limiter workflow handles `x/time`.
- `golang.org/x/crypto` (chacha20poly1305), `golang.org/x/sys` (cpuid) —
  already direct dependencies of official sing-box.
- `crypto/mlkem` — Go 1.24+ stdlib; official sing-box v1.14.7 requires
  Go >= 1.26.0.
