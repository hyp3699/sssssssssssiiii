package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// v1.5.17 组合式添加入站的回归测试。
//
// 覆盖：
//   - resolveCombo：全部合法组合解析到正确类型名；非法组合被拒绝。
//   - comboForKind / comboOptions：矩阵与后端下发一致。
//   - buildInboundDoc：新建组合类型能建出入站。
//   - buildNodeLinks：新类型链接格式正确。
//   - trojan 加用户不带 uuid；Shadowsocks 2022 方法加用户用合法密钥。
//
// 真实 sing-box 校验：只在 FANOUT_SINGBOX_BIN 指向 sing-box 二进制时运行，
// 并且要用带 XHTTP 补丁的构建（v1.14.9 本地试验产物在
// ~/workspace/go127-check/sing-box/dist/sing-box；旧的 ~/workspace/sb-check/
// 是 v1.14.7，2022-blake3-chacha20-poly1305 在那版上会报 invalid argument），
// 否则 xhttp 类入站会在 stock sing-box 上 check 失败：
//
//	FANOUT_SINGBOX_BIN=$HOME/workspace/go127-check/sing-box/dist/sing-box go test -run 'TestBuildStream|TestBuildShadow' -v .

// checkInboundWithRealBin 把单个入站写进临时配置目录，用真实 sing-box 跑 check。
// 没设 FANOUT_SINGBOX_BIN 时跳过。
func checkInboundWithRealBin(t *testing.T, ib map[string]any) {
	t.Helper()
	bin := os.Getenv("FANOUT_SINGBOX_BIN")
	if bin == "" {
		t.Skip("没设 FANOUT_SINGBOX_BIN，跳过真实 sing-box 校验")
	}
	conf := t.TempDir()
	cfg, err := json.Marshal(map[string]any{
		"log":      map[string]any{"level": "error"},
		"inbounds": []any{ib},
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"config.json":    cfg,
		"outbounds.json": []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`),
		"route.json":     []byte(`{"route":{"final":"direct"}}`),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(conf, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(bin, "check", "-C", conf).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check 失败：%s", out)
	}
}

// checkEndpointWithRealBin 同上，但对象是 endpoint（WireGuard 入站不是
// inbounds[]，要放进 endpoints[] 才能 check）。
func checkEndpointWithRealBin(t *testing.T, ep map[string]any) {
	t.Helper()
	bin := os.Getenv("FANOUT_SINGBOX_BIN")
	if bin == "" {
		t.Skip("没设 FANOUT_SINGBOX_BIN，跳过真实 sing-box 校验")
	}
	conf := t.TempDir()
	cfg, err := json.Marshal(map[string]any{
		"log":       map[string]any{"level": "error"},
		"endpoints": []any{ep},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "config.json"), cfg, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "check", "-C", conf).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check 失败：%s", out)
	}
}

// setupFakeDomainCert 在临时布局的证书目录里放一张 example.com 的假证书，
// 让 buildInboundDoc 里“domain”类 TLS 能找到证书文件。
func setupFakeDomainCert(t *testing.T, lp panelLayout) {
	t.Helper()
	cert, key := testSelfSignedCert(t, "example.com")
	dir := filepath.Join(lp.CertDirs[0], "example.com")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct{ src, dst string }{
		{cert, filepath.Join(dir, "fullchain.pem")},
		{key, filepath.Join(dir, "privkey.pem")},
	} {
		blob, err := os.ReadFile(f.src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.dst, blob, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// 全部合法组合（协议，传输，安全，期望类型）。
var legalCombos = []struct {
	proto, transport, security, kind string
}{
	// VLESS
	{"vless", "tcp", "none", "vless-tcp"},
	{"vless", "tcp", "tls", "vless-tcp-tls"},
	{"vless", "tcp", "reality", "vless-reality"},
	{"vless", "ws", "none", "vless-ws"},
	{"vless", "ws", "tls", "vless-ws"},
	{"vless", "http", "none", "vless-http"},
	{"vless", "http", "tls", "vless-http-tls"},
	{"vless", "http", "reality", "http-reality"},
	{"vless", "grpc", "none", "vless-grpc"},
	{"vless", "grpc", "tls", "vless-grpc-tls"},
	{"vless", "grpc", "reality", "grpc-reality"},
	{"vless", "quic", "tls", "vless-quic-tls"},
	{"vless", "httpupgrade", "none", "vless-httpupgrade"},
	{"vless", "httpupgrade", "tls", "vless-httpupgrade-tls"},
	{"vless", "xhttp", "none", "vless-xhttp"},
	{"vless", "xhttp", "tls", "vless-xhttp"},
	{"vless", "xhttp", "reality", "xhttp-reality"},
	{"vless", "xhttp-udp", "tls", "xhttp-udp-tls"},
	// VMess
	{"vmess", "tcp", "none", "vmess-tcp"},
	{"vmess", "tcp", "tls", "vmess-tcp-tls"},
	{"vmess", "ws", "none", "vmess-ws"},
	{"vmess", "ws", "tls", "vmess-ws"},
	{"vmess", "http", "none", "vmess-http"},
	{"vmess", "http", "tls", "vmess-http-tls"},
	{"vmess", "grpc", "none", "vmess-grpc"},
	{"vmess", "grpc", "tls", "vmess-grpc-tls"},
	{"vmess", "quic", "tls", "vmess-quic-tls"},
	{"vmess", "httpupgrade", "none", "vmess-httpupgrade"},
	{"vmess", "httpupgrade", "tls", "vmess-httpupgrade-tls"},
	{"vmess", "xhttp", "none", "vmess-xhttp"},
	{"vmess", "xhttp", "tls", "vmess-xhttp"},
	// Trojan
	{"trojan", "tcp", "none", "trojan-tcp"},
	{"trojan", "tcp", "tls", "trojan-tcp-tls"},
	{"trojan", "tcp", "reality", "trojan-reality"},
	{"trojan", "http", "reality", "trojan-http-reality"},
	{"trojan", "grpc", "reality", "trojan-grpc-reality"},
	{"trojan", "xhttp", "reality", "trojan-xhttp-reality"},
	{"trojan", "ws", "none", "trojan-ws"},
	{"trojan", "ws", "tls", "trojan-ws"},
	{"trojan", "http", "none", "trojan-http"},
	{"trojan", "http", "tls", "trojan-http-tls"},
	{"trojan", "grpc", "none", "trojan-grpc"},
	{"trojan", "grpc", "tls", "trojan-grpc-tls"},
	{"trojan", "quic", "tls", "trojan-quic-tls"},
	{"trojan", "httpupgrade", "none", "trojan-httpupgrade"},
	{"trojan", "httpupgrade", "tls", "trojan-httpupgrade-tls"},
	{"trojan", "xhttp", "none", "trojan-xhttp"},
	{"trojan", "xhttp", "tls", "trojan-xhttp"},
	// 原生传输的协议
	{"hysteria2", "native", "tls", "hysteria2"},
	{"tuic", "native", "tls", "tuic"},
	{"anytls", "native", "tls", "anytls"},
	{"naive", "native", "tls", "naiveproxy"},
	{"socks5", "native", "none", "socks5"},
	{"http", "native", "none", "http-proxy"},
	{"http", "native", "tls", "http-proxy"},
	{"mixed", "native", "none", "mixed"},
	{"mixed", "native", "tls", "mixed"},
	{"shadowsocks", "native", "aes-128-gcm", "shadowsocks"},
	{"shadowsocks", "native", "aes-192-gcm", "shadowsocks"},
	{"shadowsocks", "native", "aes-256-gcm", "shadowsocks"},
	{"shadowsocks", "native", "chacha20-ietf-poly1305", "shadowsocks"},
	{"shadowsocks", "native", "xchacha20-ietf-poly1305", "shadowsocks"},
	{"shadowsocks", "native", "2022-blake3-aes-128-gcm", "shadowsocks"},
	{"shadowsocks", "native", "2022-blake3-aes-256-gcm", "shadowsocks"},
	{"shadowsocks", "native", "2022-blake3-chacha20-poly1305", "shadowsocks"},
	{"shadowsocks", "native", "none", "shadowsocks"},
	{"shadowtls", "native", "v1", "shadowtls"},
	{"shadowtls", "native", "v2", "shadowtls"},
	{"shadowtls", "native", "v3", "shadowtls"},
	{"snell", "native", "default", "snell"},
	{"snell", "native", "unshaped", "snell"},
	{"snell", "native", "unsafe-raw", "snell"},
	{"wireguard", "native", "none", "wireguard"},
}

// 不合法组合：解析必须报错。
var illegalCombos = []struct{ proto, transport, security string }{
	{"vless", "quic", "none"},            // QUIC 必须配 TLS
	{"vless", "quic", "reality"},         // QUIC 只有 TLS 一档
	{"vless", "ws", "reality"},           // Reality 只给 TCP/HTTP/gRPC/XHTTP
	{"vmess", "tcp", "reality"},          // Reality 不给 VMess
	{"trojan", "ws", "reality"},          // Reality 只给 TCP/HTTP/gRPC/XHTTP
	{"trojan", "quic", "reality"},        // QUIC 只有 TLS 一档
	{"trojan", "httpupgrade", "reality"}, // Reality 只给 TCP/HTTP/gRPC/XHTTP
	{"http", "tcp", "none"},              // HTTP 代理无传输选择
	{"mixed", "native", "reality"},       // Mixed 不能选 Reality
	{"hysteria2", "ws", "tls"},           // 原生传输，无传输选择
	{"hysteria2", "native", "none"},      // HY2 强制 TLS
	{"hysteria2", "native", "reality"},   // HY2 不能选 Reality
	{"tuic", "native", "reality"},        // TUIC 不能选 Reality
	{"tuic", "native", "none"},           // TUIC 强制 TLS
	{"anytls", "native", "reality"},      // AnyTLS 不能选 Reality
	{"socks5", "native", "tls"},          // SOCKS5 只有“无”
	{"socks5", "tcp", "none"},            // SOCKS5 无传输选择
	{"shadowsocks", "ws", "aes-256-gcm"}, // SS 无传输选择
	{"shadowsocks", "native", "tls"},     // SS 第三栏是方法，不是安全
	{"shadowtls", "native", "tls"},       // ShadowTLS 第三栏是版本
	{"shadowtls", "native", "v9"},        // 不存在的版本
	{"naive", "native", "none"},          // Naive 强制 TLS
	{"", "tcp", "none"},                  // 没选协议
	{"vless", "", "none"},                // 没选传输
	{"vless", "tcp", ""},                 // 没选安全
	{"snell", "native", "none"},          // Snell 第三栏是模式，没有 none
	{"wireguard", "tcp", "none"},         // WireGuard 无传输选择
	{"wireguard", "native", "tls"},       // WireGuard 无 TLS 档
	{"vless", "xhttp-udp", "none"},       // XHTTP(UDP) 必须配 TLS
	{"vmess", "xhttp-udp", "tls"},        // XHTTP(UDP) 仅 VLESS
	{"trojan", "xhttp-udp", "tls"},       // XHTTP(UDP) 仅 VLESS
}

func TestResolveComboLegal(t *testing.T) {
	for _, c := range legalCombos {
		kind, addTLS, err := resolveCombo(c.proto, c.transport, c.security)
		if err != nil {
			t.Errorf("resolveCombo(%q,%q,%q) 报错：%v", c.proto, c.transport, c.security, err)
			continue
		}
		if kind != c.kind {
			t.Errorf("resolveCombo(%q,%q,%q) = %q，想要 %q", c.proto, c.transport, c.security, kind, c.kind)
		}
		// addTLS 只在“可选 TLS”的类型上为真（vless-ws / vmess-ws /
		// vless-xhttp / trojan-ws / vmess-xhttp / trojan-xhttp / http-proxy /
		// mixed 选了 tls），其它类型的 TLS 是模板自带的，不用 spec.AddTLS。
		wantTLS := c.security == "tls" && (c.kind == "vless-ws" || c.kind == "vmess-ws" || c.kind == "vless-xhttp" ||
			c.kind == "trojan-ws" || c.kind == "vmess-xhttp" || c.kind == "trojan-xhttp" ||
			c.kind == "http-proxy" || c.kind == "mixed")
		if addTLS != wantTLS {
			t.Errorf("resolveCombo(%q,%q,%q) addTLS=%v，想要 %v", c.proto, c.transport, c.security, addTLS, wantTLS)
		}
	}
}

func TestResolveComboIllegal(t *testing.T) {
	for _, c := range illegalCombos {
		kind, _, err := resolveCombo(c.proto, c.transport, c.security)
		if err == nil {
			t.Errorf("resolveCombo(%q,%q,%q) 应该报错，却解析成 %q", c.proto, c.transport, c.security, kind)
		}
	}
}

func TestComboForKindRoundTrip(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range legalCombos {
		if seen[c.kind] {
			continue
		}
		seen[c.kind] = true
		got, ok := comboForKind(c.kind)
		if !ok {
			t.Errorf("comboForKind(%q) 找不到", c.kind)
			continue
		}
		// shadowsocks / shadowtls / snell 一个类型对应多条组合（方法/版本/模式不同），
		// 这里只核对协议与传输；安全项由 TestResolveComboLegal 逐条核对。
		if got.Protocol != c.proto || got.Transport != c.transport {
			t.Errorf("comboForKind(%q) = %+v，想要 %s/%s", c.kind, got, c.proto, c.transport)
			continue
		}
		if c.kind != "shadowsocks" && c.kind != "shadowtls" && c.kind != "snell" &&
			c.kind != "http-proxy" && c.kind != "mixed" && got.Security != c.security {
			t.Errorf("comboForKind(%q) = %+v，想要 %s/%s/%s", c.kind, got, c.proto, c.transport, c.security)
		}
	}
}

func TestComboOptionsCoversAllKinds(t *testing.T) {
	opts := comboOptions()
	combos, _ := opts["combos"].([]comboEntry)
	if len(combos) != len(legalCombos) {
		t.Errorf("comboOptions 下发 %d 条组合，想要 %d 条", len(combos), len(legalCombos))
	}
	// 每种 nodeKinds 里可新建的类型都有一条组合（除 cf-quick 临时隧道）。
	// v1.5.18 起 http-reality / grpc-reality / xhttp-reality 与 snell 都在矩阵里。
	byKind := map[string]bool{}
	for _, c := range combos {
		byKind[c.Kind] = true
	}
	for _, kind := range nodeKinds {
		if kind == quickKindAlias {
			continue
		}
		if !byKind[kind] {
			t.Errorf("类型 %q 没有对应的组合", kind)
		}
	}
}

// TestBuildStreamInboundNewKinds：新类型能建出入站；有真实二进制时直接 check。
func TestBuildStreamInboundNewKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp)

	kinds := []string{
		"vless-tcp", "vless-http", "vless-http-tls", "vless-grpc", "vless-grpc-tls",
		"vless-quic-tls", "vless-httpupgrade", "vless-httpupgrade-tls",
		"vmess-tcp", "vmess-tcp-tls", "vmess-http", "vmess-http-tls",
		"vmess-grpc", "vmess-grpc-tls", "vmess-quic-tls",
		"vmess-httpupgrade", "vmess-httpupgrade-tls", "vmess-xhttp",
		"trojan-tcp", "trojan-tcp-tls", "trojan-reality", "trojan-ws",
		"trojan-http", "trojan-http-tls", "trojan-grpc", "trojan-grpc-tls",
		"trojan-quic-tls", "trojan-httpupgrade", "trojan-httpupgrade-tls", "trojan-xhttp",
	}
	var ibs []struct {
		kind string
		ib   map[string]any
	}
	for _, kind := range kinds {
		sp := nodeCreateSpec{Kind: kind, Port: 20001, SNI: "example.com", Domain: "example.com", AddTLS: true}
		doc, user, err := buildInboundDoc(sp, 1, 20001)
		if err != nil {
			t.Errorf("buildInboundDoc(%q) 报错：%v", kind, err)
			continue
		}
		ib := firstInbound(doc)
		if ib == nil {
			t.Errorf("buildInboundDoc(%q) 没有入站", kind)
			continue
		}
		if str(ib["type"]) == "" || str(ib["tag"]) == "" {
			t.Errorf("buildInboundDoc(%q) 缺 type/tag：%v", kind, ib)
		}
		if user.Name == "" {
			t.Errorf("buildInboundDoc(%q) 没给用户", kind)
		}
		ibs = append(ibs, struct {
			kind string
			ib   map[string]any
		}{kind, ib})
	}
	// 有真实二进制时逐个 check（没设时整个跳过，不影响上面的建 doc 断言）。
	for _, e := range ibs {
		t.Run(e.kind, func(t *testing.T) { checkInboundWithRealBin(t, e.ib) })
	}
}

func TestBuildShadowsocksAndShadowTLS(t *testing.T) {
	setupPanel(t)

	var ibs []struct {
		name string
		ib   map[string]any
	}
	// SS：经典方法 + 2022 方法。
	for _, m := range ssMethods {
		doc, _, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowsocks", Port: 20002, Security: m}, 1, 20002)
		if err != nil {
			t.Errorf("buildInboundDoc(shadowsocks %s) 报错：%v", m, err)
			continue
		}
		ib := firstInbound(doc)
		if str(ib["method"]) != m {
			t.Errorf("ss method = %q，想要 %q", str(ib["method"]), m)
		}
		// none / 2022-chacha 只能单用户（带 users[] check 不过），不写 users。
		if ssSingleUserMethod(m) {
			if _, ok := ib["users"]; ok {
				t.Errorf("ss %s 不该有 users 数组", m)
			}
			if str(ib["password"]) == "" {
				t.Errorf("ss %s 顶层 password 为空", m)
			}
			ibs = append(ibs, struct {
				name string
				ib   map[string]any
			}{"shadowsocks-" + m, ib})
			continue
		}
		users, _ := ib["users"].([]any)
		if len(users) != 1 {
			t.Errorf("ss users 数量 = %d，想要 1", len(users))
			continue
		}
		pw := str(obj(users[0])["password"])
		if strings.HasPrefix(m, "2022-") {
			raw, err := base64.StdEncoding.DecodeString(pw)
			if err != nil {
				t.Errorf("ss 2022 口令不是合法 base64：%v", err)
			} else if len(raw) != ss2022KeyLen(m) {
				t.Errorf("ss 2022 口令解出来 %d 字节，想要 %d", len(raw), ss2022KeyLen(m))
			}
		}
		ibs = append(ibs, struct {
			name string
			ib   map[string]any
		}{"shadowsocks-" + m, ib})
	}

	// ShadowTLS v1/v2/v3。
	for _, v := range []string{"v1", "v2", "v3"} {
		doc, _, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowtls", Port: 20003, Security: v, Handshake: "www.bing.com"}, 1, 20003)
		if err != nil {
			t.Errorf("buildInboundDoc(shadowtls %s) 报错：%v", v, err)
			continue
		}
		ib := firstInbound(doc)
		if num(ib["version"]) != map[string]int{"v1": 1, "v2": 2, "v3": 3}[v] {
			t.Errorf("shadowtls version = %v，想要 %s", ib["version"], v)
		}
		ibs = append(ibs, struct {
			name string
			ib   map[string]any
		}{"shadowtls-" + v, ib})
	}
	// 有真实二进制时逐个 check（没设时整个跳过，不影响上面的建 doc 断言）。
	for _, e := range ibs {
		t.Run(e.name, func(t *testing.T) { checkInboundWithRealBin(t, e.ib) })
	}
}

func TestTrojanAddUserNoUUID(t *testing.T) {
	ib := map[string]any{
		"type":  "trojan",
		"users": []any{map[string]any{"name": "a", "password": "pw-a"}},
	}
	if err := addUserToInbound(ib, "b", "11111111-2222-3333-4444-555555555555"); err != nil {
		t.Fatalf("addUserToInbound(trojan) 报错：%v", err)
	}
	users, _ := ib["users"].([]any)
	u := obj(users[1])
	if _, ok := u["uuid"]; ok {
		t.Errorf("trojan 用户带了 uuid 字段，会被 sing-box check 拒绝：%v", u)
	}
	if str(u["password"]) != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("trojan 用户密码 = %q，想要传入的 uuid", str(u["password"]))
	}
}

func TestSS2022AddUserKey(t *testing.T) {
	// 2022-chacha 是单用户方法、加不了用户（见 TestV1711SSMethods），不在此列。
	for _, m := range []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"} {
		ib := map[string]any{
			"type":   "shadowsocks",
			"method": m,
			"users":  []any{map[string]any{"name": "a", "password": "x"}},
		}
		if err := addUserToInbound(ib, "b", "11111111-2222-3333-4444-555555555555"); err != nil {
			t.Fatalf("addUserToInbound(ss %s) 报错：%v", m, err)
		}
		users, _ := ib["users"].([]any)
		pw := str(obj(users[1])["password"])
		raw, err := base64.StdEncoding.DecodeString(pw)
		if err != nil {
			t.Errorf("ss %s 新用户口令不是合法 base64：%v", m, err)
		} else if len(raw) != ss2022KeyLen(m) {
			t.Errorf("ss %s 新用户口令解出来 %d 字节，想要 %d", m, len(raw), ss2022KeyLen(m))
		}
	}
	// 经典方法不受影响：口令照旧是 uuid。
	ib := map[string]any{
		"type":   "shadowsocks",
		"method": "aes-256-gcm",
		"users":  []any{map[string]any{"name": "a", "password": "x"}},
	}
	if err := addUserToInbound(ib, "b", "11111111-2222-3333-4444-555555555555"); err != nil {
		t.Fatalf("addUserToInbound(ss aes) 报错：%v", err)
	}
	users, _ := ib["users"].([]any)
	if str(obj(users[1])["password"]) != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("ss aes 新用户口令被改了：%v", obj(users[1]))
	}
}

func TestStreamLinkNewKinds(t *testing.T) {
	setupPanel(t) // 公网 IP 覆盖成 203.0.113.9，链接里的 host 就是它
	host := "203.0.113.9"
	u := nodeUser{Name: "testuser", UUID: "11111111-2222-3333-4444-555555555555", Password: "11111111-2222-3333-4444-555555555555"}
	cases := []struct {
		kind string
		want string // 链接必须包含的子串
	}{
		{"vless-tcp", "vless://11111111-2222-3333-4444-555555555555@" + host + ":20001?"},
		{"vless-tcp", "&security=none&type=tcp"},
		{"vless-tcp-tls", "&security=tls&sni=" + host + "&type=tcp"},
		{"vless-http-tls", "&security=tls&sni=" + host + "&type=http"},
		{"vless-grpc-tls", "&security=tls&sni=" + host + "&type=grpc&serviceName=grpc"},
		{"vless-quic-tls", "&security=tls&sni=" + host + "&type=quic"},
		{"vless-httpupgrade-tls", "&security=tls&sni=" + host + "&type=httpupgrade&path="},
		{"trojan-tcp", "trojan://11111111-2222-3333-4444-555555555555@" + host + ":20001?security=none&type=tcp"},
		{"trojan-reality", "trojan://11111111-2222-3333-4444-555555555555@" + host + ":20001?security=reality"},
		{"trojan-ws", "trojan://11111111-2222-3333-4444-555555555555@" + host + ":20001?ed=2048"},
		{"shadowsocks", "ss://"},
		{"shadowtls", "shadowtls://11111111-2222-3333-4444-555555555555@" + host + ":20001?version=3"},
	}
	for _, c := range cases {
		n := &node{Kind: c.kind, Port: 20001, Tag: c.kind + "-1", TLS: strings.HasSuffix(c.kind, "-tls")}
		if c.kind == "trojan-reality" {
			n.SNI = "www.iij.ad.jp"
		}
		if c.kind == "shadowsocks" {
			n.Method = "aes-256-gcm"
		}
		if c.kind == "shadowtls" {
			n.Handshake = "www.bing.com"
		}
		links := buildNodeLinks(n, u, nil)
		if len(links) == 0 {
			t.Errorf("buildNodeLinks(%q) 没生成链接", c.kind)
			continue
		}
		if !strings.Contains(links[0], c.want) {
			t.Errorf("buildNodeLinks(%q) = %q，不包含 %q", c.kind, links[0], c.want)
		}
	}
	// vmess 链接是 base64 JSON：解出来看 net/tls。
	n := &node{Kind: "vmess-grpc-tls", Port: 20001, Tag: "vmess-grpc-tls-1", TLS: true, SNI: "example.com"}
	links := buildNodeLinks(n, u, nil)
	if len(links) == 0 {
		t.Fatalf("buildNodeLinks(vmess-grpc-tls) 没生成链接")
	}
	enc := strings.TrimPrefix(links[0], "vmess://")
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("vmess 链接解不出来：%v", err)
	}
	var vm map[string]any
	if err := json.Unmarshal(raw, &vm); err != nil {
		t.Fatalf("vmess JSON 解不出来：%v", err)
	}
	if vm["net"] != "grpc" || vm["tls"] != "tls" || vm["sni"] != "example.com" {
		t.Errorf("vmess-grpc-tls JSON = %v", vm)
	}
}

func TestSSUserinfoPassword(t *testing.T) {
	old := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:oldpass"))
	got, ok := ssUserinfoPassword(old, "newpass")
	if !ok {
		t.Fatalf("ssUserinfoPassword 解不出来")
	}
	raw, err := base64.RawURLEncoding.DecodeString(got)
	if err != nil || string(raw) != "aes-256-gcm:newpass" {
		t.Errorf("ssUserinfoPassword = %q（%v），想要 aes-256-gcm:newpass", got, err)
	}
	// 解不出来的链接原样返回 false。
	if _, ok := ssUserinfoPassword("!!!not-base64!!!", "x"); ok {
		t.Errorf("ssUserinfoPassword 对非法 userinfo 应该返回 false")
	}
}

func TestKindNetProtos(t *testing.T) {
	cases := map[string][]string{
		"vless-ws":       {"tcp"},
		"vless-quic-tls": {"udp"},
		"hysteria2":      {"udp"},
		"tuic":           {"udp"},
		"xhttp-udp-tls":  {"tcp", "udp"},
		"naiveproxy":     {"tcp", "udp"},
		"trojan-tcp-tls": {"tcp"},
		"shadowsocks":    {"tcp"},
		"vless-tcp-tls":  {"tcp"},
	}
	for kind, want := range cases {
		got := kindNetProtos(kind)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("kindNetProtos(%q) = %v，想要 %v", kind, got, want)
		}
	}
}

func TestLegacyKindsUntouched(t *testing.T) {
	// 老 14 种类型的组合解析结果与原来固定模板的 kind 一致；
	// 特别是 vless-tcp-tls / vless-ws / vmess-ws / vless-xhttp / xhttp-udp-tls。
	cases := []struct{ p, tr, s, kind string }{
		{"vless", "tcp", "tls", "vless-tcp-tls"},
		{"vless", "ws", "none", "vless-ws"},
		{"vless", "ws", "tls", "vless-ws"},
		{"vmess", "ws", "none", "vmess-ws"},
		{"vmess", "ws", "tls", "vmess-ws"},
		{"vless", "xhttp", "none", "vless-xhttp"},
		{"vless", "xhttp-udp", "tls", "xhttp-udp-tls"},
		{"vless", "tcp", "reality", "vless-reality"},
		{"hysteria2", "native", "tls", "hysteria2"},
		{"tuic", "native", "tls", "tuic"},
		{"anytls", "native", "tls", "anytls"},
		{"naive", "native", "tls", "naiveproxy"},
		{"socks5", "native", "none", "socks5"},
	}
	for _, c := range cases {
		kind, _, err := resolveCombo(c.p, c.tr, c.s)
		if err != nil {
			t.Errorf("resolveCombo(%q,%q,%q) 报错：%v", c.p, c.tr, c.s, err)
			continue
		}
		if kind != c.kind {
			t.Errorf("resolveCombo(%q,%q,%q) = %q，想要 %q", c.p, c.tr, c.s, kind, c.kind)
		}
	}
	// 老类型在 nodeKinds 里一个没少。
	for _, k := range []string{"vless-reality", "http-reality", "grpc-reality", "xhttp-reality",
		"hysteria2", "tuic", "anytls", "socks5", "vless-tcp-tls", "xhttp-udp-tls",
		"naiveproxy", "vmess-ws", "vless-ws", "vless-xhttp"} {
		if !slices.Contains(nodeKinds, k) {
			t.Errorf("老类型 %q 从 nodeKinds 里丢了", k)
		}
	}
	// 新类型加进来了。
	for _, k := range []string{"trojan-tcp", "trojan-reality", "shadowsocks", "shadowtls",
		"vmess-grpc-tls", "vless-quic-tls", "trojan-xhttp", "vmess-xhttp"} {
		if !slices.Contains(nodeKinds, k) {
			t.Errorf("新类型 %q 没进 nodeKinds", k)
		}
	}
}
