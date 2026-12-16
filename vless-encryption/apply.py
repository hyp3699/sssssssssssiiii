#!/usr/bin/env python3
"""Apply VLESS encryption (ported from shtorm-7/sing-box-extended) to an
official SagerNet/sing-box source tree.

Only the encryption parts are ported, plus protocol/vless/vision_encryption.go
(Vision over encryption, Xray-core style, on stock sing-vmess). Deliberately
NOT ported from the upstream diff: upstream's VISION rework (vision field,
common/vision, setupVision), the
UpdateUsers method, the muxOpts flow-clearing hunk, and the
v2ray.NewClientTransport logger-signature change.

Usage (run inside the sing-box source root):
    python3 <this-dir>/apply.py
"""
import re
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "source"
ROOT = Path.cwd()


def die(msg):
    raise SystemExit(f"ERROR: {msg}")


def patch(path, anchor, new_text, name, marker, before=False, split=None):
    """Insert new_text right after (default) or right before the first
    occurrence of anchor. With split set, insert right after the first
    occurrence of split inside the matched anchor. Dies if the anchor
    (or split) is missing; skips (idempotent) if marker is present."""
    p = ROOT / path
    s = p.read_text()
    if marker in s:
        print(f"SKIP: {path} ({name} already present)")
        return
    m = re.search(re.escape(anchor), s)
    if m is None:
        die(f"{path}: anchor for {name} not found")
    if before:
        pos = m.start()
    elif split is not None:
        idx = m.group(0).find(split)
        if idx < 0:
            die(f"{path}: split for {name} not found in anchor")
        pos = m.start() + idx + len(split)
    else:
        pos = m.end()
    p.write_text(s[:pos] + new_text + s[pos:])
    print(f"PATCHED: {path} ({name})")


# 1. copy source files (encryption package + xray helpers missing in official)
for f in sorted(SRC.rglob("*.go")):
    rel = f.relative_to(SRC)
    dst = ROOT / rel
    if dst.exists():
        die(f"{rel} already exists in sing-box tree")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(f, dst)
    print(f"CREATED: {rel}")

# 2. option/vless.go: Decryption (inbound) + Encryption (outbound) fields
patch("option/vless.go",
      '\tUsers []VLESSUser `json:"users,omitempty"`\n',
      '\tDecryption string      `json:"decryption,omitempty"`\n',
      "inbound Decryption field", "Decryption string")
patch("option/vless.go",
      '\tFlow    string      `json:"flow,omitempty"`\n',
      '\tEncryption string      `json:"encryption,omitempty"`\n',
      "outbound Encryption field", "Encryption string")

# 3. protocol/vless/inbound.go
patch("protocol/vless/inbound.go",
      '\t"context"\n',
      '\t"encoding/base64"\n',
      "inbound imports (base64)", '"encoding/base64"')
patch("protocol/vless/inbound.go",
      '\t"os"\n',
      '\t"strconv"\n\t"strings"\n',
      "inbound imports (strconv/strings)", '"strconv"')
patch("protocol/vless/inbound.go",
      '\t"github.com/sagernet/sing-box/option"\n',
      '\t"github.com/sagernet/sing-box/protocol/vless/encryption"\n',
      "inbound imports (encryption)", "protocol/vless/encryption")
patch("protocol/vless/inbound.go",
      '\ttransport  adapter.V2RayServerTransport\n',
      '\tdecryption *encryption.ServerInstance\n',
      "inbound decryption field", "decryption *encryption.ServerInstance")
patch("protocol/vless/inbound.go",
      '\tinbound.listener = listener.New(listener.Options{\n',
      '\t// Parse decryption configuration\n'
      '\tif options.Decryption != "" && options.Decryption != "none" {\n'
      '\t\tdecryptionConfig, err := parseServerDecryption(options.Decryption)\n'
      '\t\tif err != nil {\n'
      '\t\t\treturn nil, E.Cause(err, "parse decryption")\n'
      '\t\t}\n'
      '\t\tinbound.decryption = &encryption.ServerInstance{}\n'
      '\t\tif err := inbound.decryption.Init(decryptionConfig.keys, decryptionConfig.xorMode, decryptionConfig.secondsFrom, decryptionConfig.secondsTo, decryptionConfig.padding); err != nil {\n'
      '\t\t\treturn nil, E.Cause(err, "initialize decryption")\n'
      '\t\t}\n'
      '\t\tlogger.Debug("decryption initialized with ", len(decryptionConfig.keys), " keys xorMode=", decryptionConfig.xorMode, " secondsFrom=", decryptionConfig.secondsFrom, " secondsTo=", decryptionConfig.secondsTo, " padding=", decryptionConfig.padding)\n'
      '\t}\n',
      "inbound decryption init", "parseServerDecryption(options.Decryption)",
      before=True)
patch("protocol/vless/inbound.go",
      '\tif h.tlsConfig != nil {\n',
      '\tif h.decryption != nil {\n'
      '\t\tscope.Add(h.decryption.Close)\n'
      '\t}\n',
      "inbound Start scope.Add(decryption.Close)", "scope.Add(h.decryption.Close)",
      before=True)
patch("protocol/vless/inbound.go",
      '\terr := h.service.NewConnection(adapter.WithContext(ctx, &metadata), conn, metadata.Source, onClose)\n',
      '\t// Apply decryption if configured\n'
      '\tif h.decryption != nil {\n'
      '\t\tencConn, err := h.decryption.Handshake(conn, nil)\n'
      '\t\tif err != nil {\n'
      '\t\t\tN.CloseOnHandshakeFailure(conn, onClose, err)\n'
      '\t\t\th.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": encryption handshake"))\n'
      '\t\t\treturn\n'
      '\t\t}\n'
      '\t\tconn = encConn\n'
      '\t}\n',
      "inbound decryption handshake", "h.decryption.Handshake(conn, nil)",
      before=True)
patch("protocol/vless/inbound.go",
      'func (h *Inbound) References() ([]string, []string) {\n'
      '\treturn h.references, nil\n'
      '}\n',
      '\n'
      'type serverDecryptionConfig struct {\n'
      '\tkeys        [][]byte\n'
      '\txorMode     uint32\n'
      '\tsecondsFrom int64\n'
      '\tsecondsTo   int64\n'
      '\tpadding     string\n'
      '}\n'
      '\n'
      'func parseServerDecryption(raw string) (serverDecryptionConfig, error) {\n'
      '\tvar cfg serverDecryptionConfig\n'
      '\traw = strings.TrimSpace(raw)\n'
      '\tif raw == "" {\n'
      '\t\treturn cfg, E.New("empty decryption string")\n'
      '\t}\n'
      '\tparts := strings.Split(raw, ".")\n'
      '\tif len(parts) < 4 {\n'
      '\t\treturn cfg, E.New("invalid decryption string: missing components")\n'
      '\t}\n'
      '\tif parts[0] != "mlkem768x25519plus" {\n'
      '\t\treturn cfg, E.New("unsupported decryption prefix: ", parts[0])\n'
      '\t}\n'
      '\tswitch parts[1] {\n'
      '\tcase "native":\n'
      '\t\tcfg.xorMode = 0\n'
      '\tcase "xorpub":\n'
      '\t\tcfg.xorMode = 1\n'
      '\tcase "random":\n'
      '\t\tcfg.xorMode = 2\n'
      '\tdefault:\n'
      '\t\treturn cfg, E.New("unknown decryption mode: ", parts[1])\n'
      '\t}\n'
      '\n'
      '\tsecondsToken := strings.TrimSpace(parts[2])\n'
      '\tif secondsToken == "" {\n'
      '\t\treturn cfg, E.New("invalid decryption seconds segment")\n'
      '\t}\n'
      '\ttrimmed := strings.TrimSuffix(secondsToken, "s")\n'
      '\tif trimmed == "" {\n'
      '\t\treturn cfg, E.New("invalid decryption seconds segment")\n'
      '\t}\n'
      '\tvalues := strings.SplitN(trimmed, "-", 2)\n'
      '\tsecondsFrom, err := strconv.ParseInt(values[0], 10, 64)\n'
      '\tif err != nil {\n'
      '\t\treturn cfg, E.Cause(err, "parse decryption seconds_from")\n'
      '\t}\n'
      '\tcfg.secondsFrom = secondsFrom\n'
      '\tif len(values) == 2 && values[1] != "" {\n'
      '\t\tsecondsTo, err := strconv.ParseInt(values[1], 10, 64)\n'
      '\t\tif err != nil {\n'
      '\t\t\treturn cfg, E.Cause(err, "parse decryption seconds_to")\n'
      '\t\t}\n'
      '\t\tcfg.secondsTo = secondsTo\n'
      '\t}\n'
      '\n'
      '\tpaddingPhase := true\n'
      '\tvar paddingParts []string\n'
      '\tfor _, segment := range parts[3:] {\n'
      '\t\tsegment = strings.TrimSpace(segment)\n'
      '\t\tif segment == "" {\n'
      '\t\t\treturn cfg, E.New("invalid empty segment in decryption string")\n'
      '\t\t}\n'
      '\t\tif paddingPhase && len(segment) < 20 {\n'
      '\t\t\tpaddingParts = append(paddingParts, segment)\n'
      '\t\t\tcontinue\n'
      '\t\t}\n'
      '\t\tif data, err := base64.RawURLEncoding.DecodeString(segment); err == nil {\n'
      '\t\t\tif len(data) == 32 || len(data) == 64 {\n'
      '\t\t\t\tcfg.keys = append(cfg.keys, data)\n'
      '\t\t\t\tpaddingPhase = false\n'
      '\t\t\t\tcontinue\n'
      '\t\t\t}\n'
      '\t\t\treturn cfg, E.New("invalid decryption key length: ", len(data))\n'
      '\t\t}\n'
      '\t\treturn cfg, E.New("invalid decryption key: ", segment)\n'
      '\t}\n'
      '\tif len(cfg.keys) == 0 {\n'
      '\t\treturn cfg, E.New("no valid decryption keys found in decryption string")\n'
      '\t}\n'
      '\tif len(paddingParts) > 0 {\n'
      '\t\tcfg.padding = strings.Join(paddingParts, ".")\n'
      '\t}\n'
      '\treturn cfg, nil\n'
      '}\n',
      "inbound parseServerDecryption", "func parseServerDecryption")

# 4. protocol/vless/outbound.go
patch("protocol/vless/outbound.go",
      '\t"context"\n',
      '\t"encoding/base64"\n\t"regexp"\n\t"strings"\n',
      "outbound imports (base64/regexp/strings)", '"encoding/base64"')
patch("protocol/vless/outbound.go",
      '\t"github.com/sagernet/sing-box/option"\n',
      '\t"github.com/sagernet/sing-box/protocol/vless/encryption"\n',
      "outbound imports (encryption)", "protocol/vless/encryption")
patch("protocol/vless/outbound.go",
      '\txudp            bool\n',
      '\tencryption      *encryption.ClientInstance\n',
      "outbound encryption field", "encryption      *encryption.ClientInstance")
patch("protocol/vless/outbound.go",
      '\toutbound.client, err = vless.NewClient(options.UUID, options.Flow, logger)\n',
      '\tif options.Encryption != "" && options.Encryption != "none" {\n'
      '\t\tencryptionConfig, err := parseClientEncryption(options.Encryption)\n'
      '\t\tif err != nil {\n'
      '\t\t\treturn nil, E.Cause(err, "parse encryption")\n'
      '\t\t}\n'
      '\t\toutbound.encryption = &encryption.ClientInstance{}\n'
      '\t\tif err := outbound.encryption.Init(encryptionConfig.keys, encryptionConfig.xorMode, encryptionConfig.seconds, encryptionConfig.padding); err != nil {\n'
      '\t\t\treturn nil, E.Cause(err, "initialize encryption")\n'
      '\t\t}\n'
      '\t\tlogger.Debug("encryption initialized: keys=", len(encryptionConfig.keys), " xorMode=", encryptionConfig.xorMode, " seconds=", encryptionConfig.seconds, " padding=", encryptionConfig.padding)\n'
      '\t}\n'
      '\n',
      "outbound encryption init", "parseClientEncryption(options.Encryption)",
      before=True)
patch("protocol/vless/outbound.go",
      '\tif err != nil {\n'
      '\t\treturn nil, err\n'
      '\t}\n'
      '\tswitch N.NetworkName(network) {\n',
      '\n'
      '\tif h.encryption != nil {\n'
      '\t\tvar encConn net.Conn\n'
      '\t\tencConn, err = h.encryption.Handshake(conn)\n'
      '\t\tif err != nil {\n'
      '\t\t\tcommon.Close(conn)\n'
      '\t\t\treturn nil, E.Cause(err, "encryption handshake")\n'
      '\t\t}\n'
      '\t\tconn = encConn\n'
      '\t}\n',
      "outbound DialContext encryption handshake",
      "conn = encConn\n\t}\n\n\tswitch N.NetworkName(network) {",
      split='\tif err != nil {\n'
      '\t\treturn nil, err\n'
      '\t}\n')
patch("protocol/vless/outbound.go",
      '\tif err != nil {\n'
      '\t\tcommon.Close(conn)\n'
      '\t\treturn nil, err\n'
      '\t}\n'
      '\tif h.xudp {\n',
      '\tif h.encryption != nil {\n'
      '\t\tvar encConn net.Conn\n'
      '\t\tencConn, err = h.encryption.Handshake(conn)\n'
      '\t\tif err != nil {\n'
      '\t\t\tcommon.Close(conn)\n'
      '\t\t\treturn nil, E.Cause(err, "encryption handshake")\n'
      '\t\t}\n'
      '\t\tconn = encConn\n'
      '\t}\n',
      "outbound ListenPacket encryption handshake",
      "conn = encConn\n\t}\n\tif h.xudp {",
      split='\tif err != nil {\n'
      '\t\tcommon.Close(conn)\n'
      '\t\treturn nil, err\n'
      '\t}\n')
patch("protocol/vless/outbound.go",
      '\t} else {\n'
      '\t\treturn h.client.DialEarlyPacketConn(conn, destination)\n'
      '\t}\n'
      '}\n',
      '\n'
      'type clientEncryptionConfig struct {\n'
      '\tkeys    [][]byte\n'
      '\txorMode uint32\n'
      '\tseconds uint32\n'
      '\tpadding string\n'
      '}\n'
      '\n'
      'var clientEncryptionPaddingPattern = regexp.MustCompile(`^[0-9]+-[0-9]+-[0-9]+$`)\n'
      '\n'
      'func parseClientEncryption(raw string) (clientEncryptionConfig, error) {\n'
      '\tvar cfg clientEncryptionConfig\n'
      '\traw = strings.TrimSpace(raw)\n'
      '\tif raw == "" {\n'
      '\t\treturn cfg, E.New("empty encryption string")\n'
      '\t}\n'
      '\tparts := strings.Split(raw, ".")\n'
      '\tif len(parts) < 4 {\n'
      '\t\treturn cfg, E.New("invalid encryption string: missing components")\n'
      '\t}\n'
      '\tif parts[0] != "mlkem768x25519plus" {\n'
      '\t\treturn cfg, E.New("unsupported encryption prefix: ", parts[0])\n'
      '\t}\n'
      '\tswitch parts[1] {\n'
      '\tcase "native":\n'
      '\t\tcfg.xorMode = 0\n'
      '\tcase "xorpub":\n'
      '\t\tcfg.xorMode = 1\n'
      '\tcase "random":\n'
      '\t\tcfg.xorMode = 2\n'
      '\tdefault:\n'
      '\t\treturn cfg, E.New("unknown encryption mode: ", parts[1])\n'
      '\t}\n'
      '\tswitch parts[2] {\n'
      '\tcase "0rtt":\n'
      '\t\tcfg.seconds = 1\n'
      '\tcase "1rtt":\n'
      '\t\tcfg.seconds = 0\n'
      '\tdefault:\n'
      '\t\treturn cfg, E.New("unsupported encryption RTT value: ", parts[2])\n'
      '\t}\n'
      '\tpaddingPhase := true\n'
      '\tvar paddingParts []string\n'
      '\tfor _, segment := range parts[3:] {\n'
      '\t\tsegment = strings.TrimSpace(segment)\n'
      '\t\tif segment == "" {\n'
      '\t\t\treturn cfg, E.New("invalid empty segment in encryption string")\n'
      '\t\t}\n'
      '\t\tif paddingPhase && len(segment) < 20 && clientEncryptionPaddingPattern.MatchString(segment) {\n'
      '\t\t\tpaddingParts = append(paddingParts, segment)\n'
      '\t\t\tcontinue\n'
      '\t\t}\n'
      '\t\tif data, err := base64.RawURLEncoding.DecodeString(segment); err == nil {\n'
      '\t\t\tif len(data) == 32 || len(data) == 1184 {\n'
      '\t\t\t\tcfg.keys = append(cfg.keys, data)\n'
      '\t\t\t\tpaddingPhase = false\n'
      '\t\t\t\tcontinue\n'
      '\t\t\t}\n'
      '\t\t\treturn cfg, E.New("invalid encryption key length: ", len(data))\n'
      '\t\t}\n'
      '\t\treturn cfg, E.New("invalid encryption key: ", segment)\n'
      '\t}\n'
      '\tif len(cfg.keys) == 0 {\n'
      '\t\treturn cfg, E.New("no valid encryption keys found in encryption string")\n'
      '\t}\n'
      '\tif len(paddingParts) > 0 {\n'
      '\t\tcfg.padding = strings.Join(paddingParts, ".")\n'
      '\t}\n'
      '\treturn cfg, nil\n'
      '}\n',
      "outbound parseClientEncryption", "func parseClientEncryption")

print("vless-encryption applied.")
