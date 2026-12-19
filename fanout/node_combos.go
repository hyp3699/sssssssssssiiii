package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// 协议 × 传输 × 安全 组合矩阵（v1.5.17，s-ui 矩阵为底 + XHTTP + VLESS 加密；
// v1.5.18 加回 Snell v6 与 http/grpc/xhttp-reality，见下面）。
//
// 规则（全部用真 sing-box v1.14.7 带补丁构建实测过，见 ~/workspace/sb-check/validate_shapes*.py
// 与 ~/workspace/sb-check/retest/）：
//   - 传输只有 VLESS / VMess / Trojan 能选：tcp / ws / http / grpc / quic / httpupgrade / xhttp；
//     Hysteria2 / TUIC / AnyTLS / Naive / Shadowsocks / ShadowTLS / SOCKS5 / Snell 是原生传输，没有传输选择。
//   - QUIC 必须配 TLS（不配 TLS 时 sing-box 报 "quic: TLS required"，启动失败），
//     所以 quic 只有 tls 一档，没有 none。
//   - Reality：VLESS / Trojan + TCP 是老组合；v1.5.18 加回 VLESS + http / grpc / xhttp 三档
//     （复测：服务端 check 通过，sing-box 客户端 + uTLS 能握手连通；Xray 客户端不认
//     Reality+非 TCP 传输，界面上注明）。Hysteria2 / TUIC 走 QUIC 配 Reality 会报
//     unsupported usage for reality；VMess / AnyTLS 配 Reality 时订阅链接表达不出公钥与 short ID。
//   - Snell：只做 v6（mode default / unshaped / unsafe-raw）。v1.5.17 测 v2/v3/v4 报
//     unsupported version 是核心真不支持（复测：v1/v2/v3/v4 入站全部报 unsupported version: N，
//     v5 入站能跑但 sing-box 出站没有 v5、Throne 也不支持 v5，建出来客户端连不上，所以 v5 也不做）。
//     Snell 入站没有 users 数组，psk 是顶层字段（见 buildInboundDoc）。
//   - XHTTP 是我们自己编译的 vendored xhttp 库才有的传输；xhttp-udp 是
//     XHTTP over UDP（alpn h3，TCP/UDP 端口都放行），只有 VLESS + TLS 这一档。
//   - v1.7.11 补齐：HTTP 代理、Mixed（同端口 SOCKS5+HTTP）两种原生入站，
//     安全 none / tls 两档（TLS 走域名证书，客户端会校验证书，自签不给）；
//     SS 方法补 none / aes-192-gcm / 2022-blake3-chacha20-poly1305（后者在
//     v1.14.9 上复测 check + 联通通过，v1.14.7 的 invalid argument 不再复现）；
//     Trojan + Reality 补 http / grpc / xhttp 三档（v1.14.9 带补丁构建实测连通）。

// comboEntry 是矩阵里的一行：三项选择 → 入站类型。
type comboEntry struct {
	Protocol  string `json:"protocol"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	Kind      string `json:"kind"`
	Cert      string `json:"cert"`      // none / self / domain：建入站时证书怎么来
	NeedsSNI  bool   `json:"needs_sni"` // Reality 伪装域名
	NeedsHS   bool   `json:"needs_hs"`  // ShadowTLS 握手域名
}

var comboProtocolOrder = []string{
	"vless", "vmess", "trojan", "shadowsocks", "hysteria2",
	"tuic", "anytls", "naive", "socks5", "http", "mixed", "shadowtls", "snell",
	"wireguard",
}

var comboProtocolLabels = map[string]string{
	"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan",
	"shadowsocks": "Shadowsocks", "hysteria2": "Hysteria2", "tuic": "TUIC",
	"anytls": "AnyTLS", "naive": "NaiveProxy", "socks5": "SOCKS5",
	"http": "HTTP 代理", "mixed": "Mixed",
	"shadowtls": "ShadowTLS", "snell": "Snell",
	"wireguard": "WireGuard",
}

var comboTransportOrder = []string{
	"tcp", "ws", "http", "grpc", "quic", "httpupgrade", "xhttp", "xhttp-udp", "native",
}

var comboTransportLabels = map[string]string{
	"tcp": "TCP", "ws": "WebSocket", "http": "HTTP", "grpc": "gRPC",
	"quic": "QUIC", "httpupgrade": "HTTPUpgrade", "xhttp": "XHTTP",
	"xhttp-udp": "XHTTP (UDP)", "native": "原生",
}

var comboSecurityLabels = map[string]string{
	"none": "无", "tls": "TLS", "reality": "Reality",
	"default": "默认", "unshaped": "无塑形", "unsafe-raw": "原始",
}

// comboTable 是全部合法组合。Security 一栏对 Shadowsocks 是加密方法，
// 对 ShadowTLS 是版本号（v1/v2/v3），对 Snell 是模式（default/unshaped/unsafe-raw）。
var comboTable = []comboEntry{
	// ---- VLESS ----
	{Protocol: "vless", Transport: "tcp", Security: "none", Kind: "vless-tcp", Cert: "none"},
	{Protocol: "vless", Transport: "tcp", Security: "tls", Kind: "vless-tcp-tls", Cert: "domain"},
	{Protocol: "vless", Transport: "tcp", Security: "reality", Kind: "vless-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "vless", Transport: "ws", Security: "none", Kind: "vless-ws", Cert: "none"},
	{Protocol: "vless", Transport: "ws", Security: "tls", Kind: "vless-ws", Cert: "domain"},
	{Protocol: "vless", Transport: "http", Security: "none", Kind: "vless-http", Cert: "none"},
	{Protocol: "vless", Transport: "http", Security: "tls", Kind: "vless-http-tls", Cert: "domain"},
	{Protocol: "vless", Transport: "http", Security: "reality", Kind: "http-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "vless", Transport: "grpc", Security: "none", Kind: "vless-grpc", Cert: "none"},
	{Protocol: "vless", Transport: "grpc", Security: "tls", Kind: "vless-grpc-tls", Cert: "domain"},
	{Protocol: "vless", Transport: "grpc", Security: "reality", Kind: "grpc-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "vless", Transport: "quic", Security: "tls", Kind: "vless-quic-tls", Cert: "domain"},
	{Protocol: "vless", Transport: "httpupgrade", Security: "none", Kind: "vless-httpupgrade", Cert: "none"},
	{Protocol: "vless", Transport: "httpupgrade", Security: "tls", Kind: "vless-httpupgrade-tls", Cert: "domain"},
	{Protocol: "vless", Transport: "xhttp", Security: "none", Kind: "vless-xhttp", Cert: "none"},
	{Protocol: "vless", Transport: "xhttp", Security: "tls", Kind: "vless-xhttp", Cert: "domain"},
	{Protocol: "vless", Transport: "xhttp", Security: "reality", Kind: "xhttp-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "vless", Transport: "xhttp-udp", Security: "tls", Kind: "xhttp-udp-tls", Cert: "domain"},
	// ---- VMess ----
	{Protocol: "vmess", Transport: "tcp", Security: "none", Kind: "vmess-tcp", Cert: "none"},
	{Protocol: "vmess", Transport: "tcp", Security: "tls", Kind: "vmess-tcp-tls", Cert: "domain"},
	{Protocol: "vmess", Transport: "ws", Security: "none", Kind: "vmess-ws", Cert: "none"},
	{Protocol: "vmess", Transport: "ws", Security: "tls", Kind: "vmess-ws", Cert: "domain"},
	{Protocol: "vmess", Transport: "http", Security: "none", Kind: "vmess-http", Cert: "none"},
	{Protocol: "vmess", Transport: "http", Security: "tls", Kind: "vmess-http-tls", Cert: "domain"},
	{Protocol: "vmess", Transport: "grpc", Security: "none", Kind: "vmess-grpc", Cert: "none"},
	{Protocol: "vmess", Transport: "grpc", Security: "tls", Kind: "vmess-grpc-tls", Cert: "domain"},
	{Protocol: "vmess", Transport: "quic", Security: "tls", Kind: "vmess-quic-tls", Cert: "domain"},
	{Protocol: "vmess", Transport: "httpupgrade", Security: "none", Kind: "vmess-httpupgrade", Cert: "none"},
	{Protocol: "vmess", Transport: "httpupgrade", Security: "tls", Kind: "vmess-httpupgrade-tls", Cert: "domain"},
	{Protocol: "vmess", Transport: "xhttp", Security: "none", Kind: "vmess-xhttp", Cert: "none"},
	{Protocol: "vmess", Transport: "xhttp", Security: "tls", Kind: "vmess-xhttp", Cert: "domain"},
	// ---- Trojan ----
	{Protocol: "trojan", Transport: "tcp", Security: "none", Kind: "trojan-tcp", Cert: "none"},
	{Protocol: "trojan", Transport: "tcp", Security: "tls", Kind: "trojan-tcp-tls", Cert: "domain"},
	{Protocol: "trojan", Transport: "tcp", Security: "reality", Kind: "trojan-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "trojan", Transport: "http", Security: "reality", Kind: "trojan-http-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "trojan", Transport: "grpc", Security: "reality", Kind: "trojan-grpc-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "trojan", Transport: "xhttp", Security: "reality", Kind: "trojan-xhttp-reality", Cert: "none", NeedsSNI: true},
	{Protocol: "trojan", Transport: "ws", Security: "none", Kind: "trojan-ws", Cert: "none"},
	{Protocol: "trojan", Transport: "ws", Security: "tls", Kind: "trojan-ws", Cert: "domain"},
	{Protocol: "trojan", Transport: "http", Security: "none", Kind: "trojan-http", Cert: "none"},
	{Protocol: "trojan", Transport: "http", Security: "tls", Kind: "trojan-http-tls", Cert: "domain"},
	{Protocol: "trojan", Transport: "grpc", Security: "none", Kind: "trojan-grpc", Cert: "none"},
	{Protocol: "trojan", Transport: "grpc", Security: "tls", Kind: "trojan-grpc-tls", Cert: "domain"},
	{Protocol: "trojan", Transport: "quic", Security: "tls", Kind: "trojan-quic-tls", Cert: "domain"},
	{Protocol: "trojan", Transport: "httpupgrade", Security: "none", Kind: "trojan-httpupgrade", Cert: "none"},
	{Protocol: "trojan", Transport: "httpupgrade", Security: "tls", Kind: "trojan-httpupgrade-tls", Cert: "domain"},
	{Protocol: "trojan", Transport: "xhttp", Security: "none", Kind: "trojan-xhttp", Cert: "none"},
	{Protocol: "trojan", Transport: "xhttp", Security: "tls", Kind: "trojan-xhttp", Cert: "domain"},
	// ---- Shadowsocks：Security 一栏是加密方法 ----
	{Protocol: "shadowsocks", Transport: "native", Security: "aes-128-gcm", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "aes-192-gcm", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "aes-256-gcm", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "chacha20-ietf-poly1305", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "xchacha20-ietf-poly1305", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "2022-blake3-aes-128-gcm", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "2022-blake3-aes-256-gcm", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "2022-blake3-chacha20-poly1305", Kind: "shadowsocks", Cert: "none"},
	{Protocol: "shadowsocks", Transport: "native", Security: "none", Kind: "shadowsocks", Cert: "none"},
	// ---- 原生传输的协议：没有传输选择 ----
	{Protocol: "hysteria2", Transport: "native", Security: "tls", Kind: "hysteria2", Cert: "self"},
	{Protocol: "tuic", Transport: "native", Security: "tls", Kind: "tuic", Cert: "self"},
	{Protocol: "anytls", Transport: "native", Security: "tls", Kind: "anytls", Cert: "self"},
	{Protocol: "naive", Transport: "native", Security: "tls", Kind: "naiveproxy", Cert: "domain"},
	{Protocol: "socks5", Transport: "native", Security: "none", Kind: "socks5", Cert: "none"},
	// HTTP 代理 / Mixed：可选 TLS，TLS 走域名证书（客户端校验证书，自签不给）
	{Protocol: "http", Transport: "native", Security: "none", Kind: "http-proxy", Cert: "none"},
	{Protocol: "http", Transport: "native", Security: "tls", Kind: "http-proxy", Cert: "domain"},
	{Protocol: "mixed", Transport: "native", Security: "none", Kind: "mixed", Cert: "none"},
	{Protocol: "mixed", Transport: "native", Security: "tls", Kind: "mixed", Cert: "domain"},
	// ---- ShadowTLS：Security 一栏是版本号 ----
	{Protocol: "shadowtls", Transport: "native", Security: "v1", Kind: "shadowtls", Cert: "none", NeedsHS: true},
	{Protocol: "shadowtls", Transport: "native", Security: "v2", Kind: "shadowtls", Cert: "none", NeedsHS: true},
	{Protocol: "shadowtls", Transport: "native", Security: "v3", Kind: "shadowtls", Cert: "none", NeedsHS: true},
	// ---- Snell：只做 v6，Security 一栏是模式（default / unshaped / unsafe-raw）----
	// v1–v4 入站核心不支持（unsupported version），v5 入站能跑但 sing-box 出站
	// 与 Throne 都不支持 v5，建出来客户端连不上，所以都不做。
	{Protocol: "snell", Transport: "native", Security: "default", Kind: "snell", Cert: "none"},
	{Protocol: "snell", Transport: "native", Security: "unshaped", Kind: "snell", Cert: "none"},
	{Protocol: "snell", Transport: "native", Security: "unsafe-raw", Kind: "snell", Cert: "none"},
	// ---- WireGuard：endpoint 不是普通入站，没有传输/安全选择，UDP 监听，
	// 每用户一个 peer（独立密钥对 + 隧道内 /32），见 wireguard.go。
	{Protocol: "wireguard", Transport: "native", Security: "none", Kind: "wireguard", Cert: "none"},
}

// resolveCombo 把三项选择解析成入站类型；不合法直接报错。
// 返回 kind 与 addTLS（可选 TLS 的类型在 security==tls 时要加证书）。
func resolveCombo(protocol, transport, security string) (kind string, addTLS bool, err error) {
	protocol = strings.TrimSpace(protocol)
	transport = strings.TrimSpace(transport)
	security = strings.TrimSpace(security)
	if protocol == "" {
		return "", false, fmt.Errorf("请选择协议")
	}
	if transport == "" {
		transport = "native"
	}
	if security == "" {
		return "", false, fmt.Errorf("请选择安全选项")
	}
	for _, c := range comboTable {
		if c.Protocol == protocol && c.Transport == transport && c.Security == security {
			if _, ok := nodeKindInfos[c.Kind]; !ok {
				return "", false, fmt.Errorf("组合 %s / %s / %s 没有对应的入站模板", protocol, transport, security)
			}
			return c.Kind, comboNeedsAddTLS(c), nil
		}
	}
	return "", false, fmt.Errorf("不支持的组合：%s / %s / %s", protocol, transport, security)
}

// comboNeedsAddTLS：可选 TLS 的类型在 security==tls 时要加证书。
func comboNeedsAddTLS(c comboEntry) bool {
	info, ok := nodeKindInfos[c.Kind]
	return ok && info.TLS == "optional" && c.Security == "tls"
}

// comboForKind 按类型名反查组合（给 buildInboundDoc 派生协议与传输用；
// 一个类型只对应一种协议+传输，安全由 info.TLS + AddTLS 定）。
func comboForKind(kind string) (comboEntry, bool) {
	for _, c := range comboTable {
		if c.Kind == kind {
			return c, true
		}
	}
	return comboEntry{}, false
}

// comboOptions 是 GET /api/nodes 里给添加入站表单用的矩阵数据。
func comboOptions() map[string]any {
	protos := make([]map[string]any, 0, len(comboProtocolOrder))
	for _, id := range comboProtocolOrder {
		protos = append(protos, map[string]any{"id": id, "label": comboProtocolLabels[id]})
	}
	return map[string]any{
		"protocols":        protos,
		"combos":           comboTable,
		"transport_labels": comboTransportLabels,
		"security_labels":  comboSecurityLabels,
		"transport_order":  comboTransportOrder,
	}
}

// ssMethods 是创建 Shadowsocks 入站时能选的方法，与官方入站文档的 9 种一致。
// 2022-blake3-chacha20-poly1305 在 v1.14.7 带补丁构建上用合法 32 字节密钥
// 报 invalid argument，v1.7.11 在 v1.14.9 上复测 check + 联通通过后补回。
var ssMethods = []string{
	"aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
	"chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
	"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
	"2022-blake3-chacha20-poly1305", "none",
}

// ss2022KeyLen 返回 2022 方法需要的密钥字节数；非 2022 方法返回 0（任意口令都行）。
func ss2022KeyLen(method string) int {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return 32
	}
	return 0
}

// ssSingleUserMethod 判断方法是不是只能单用户：none 与
// 2022-blake3-chacha20-poly1305 带 users[] 时 sing-box v1.14.9 check 直接
// 报错（none: unsupported method: none；2022-chacha: invalid argument），
// 只有顶层 method + password 的单用户形态能过（实测 check + 联通）。
// 这两种入站不写 users 数组，面板合成一个用户显示（与 Snell 同款），
// 不能再加订阅用户。
func ssSingleUserMethod(method string) bool {
	return method == "none" || method == "2022-blake3-chacha20-poly1305"
}

// ssPasswordForMethod 给方法生成一个合法口令：2022 方法是 base64 密钥，
// 其他方法是随机口令。
func ssPasswordForMethod(method string) string {
	if n := ss2022KeyLen(method); n > 0 {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return base64.StdEncoding.EncodeToString(b)
	}
	return randomAPIKey(24)
}
