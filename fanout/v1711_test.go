package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.11 协议补齐回归测试：
//   - HTTP 代理 / Mixed 入站（无 TLS / TLS、链接、加用户、证书可选 TLS）
//   - SS 方法补 none / aes-192-gcm / 2022-blake3-chacha20-poly1305
//   - TUIC 拥塞控制、Hysteria2 参数、VLESS TCP+TLS flow、Trojan fallback
//     的创建与编辑（setNodeOptions）
//   - Trojan + Reality 的 http / grpc / xhttp 三档
//
// 真实 sing-box check 只在 FANOUT_SINGBOX_BIN 指向带补丁构建时运行
// （v1.14.9：~/workspace/go127-check/sing-box/dist/sing-box）。

func v1711StrPtr(v string) *string { return &v }
func v1711IntPtr(v int) *int       { return &v }

// v1711Check 在子测试里跑真实 sing-box check：没设 FANOUT_SINGBOX_BIN 时
// 只跳过子测试，不把整个测试的其余断言一起跳过。
func v1711Check(t *testing.T, name string, ib map[string]any) {
	t.Helper()
	t.Run("real-check-"+name, func(t *testing.T) { checkInboundWithRealBin(t, ib) })
}

func v1711WriteNode(t *testing.T, lp panelLayout, file string, doc map[string]any, links []string) {
	t.Helper()
	blob, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeTestNode(t, lp, file, string(blob))
	urlFile := filepath.Join(lp.URLDir, strings.TrimSuffix(file, ".json")+".txt")
	if err := os.WriteFile(urlFile, []byte(strings.Join(links, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestV1711HTTPMixedBuildLinksAndUsers(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp)

	cases := []struct {
		proto, security, kind, typ string
		wantLinks                  []string // 每条链接应有的前缀
	}{
		{"http", "none", "http-proxy", "http", []string{"http://"}},
		{"http", "tls", "http-proxy", "http", []string{"https://"}},
		{"mixed", "none", "mixed", "mixed", []string{"socks://", "http://"}},
		// mixed+TLS 只给 HTTPS 代理链接：SOCKS 出站没有 TLS 字段，
		// 明文 socks:// 链接连不上（实测 sing-box check 报 unknown field "tls"）。
		{"mixed", "tls", "mixed", "mixed", []string{"https://"}},
	}
	for _, c := range cases {
		doc, user, err := buildInboundDoc(nodeCreateSpec{
			Protocol: c.proto, Transport: "native", Security: c.security,
			Domain: "example.com", Port: 20011,
		}, 1, 20011)
		if err != nil {
			t.Fatalf("建 %s/%s 失败: %v", c.proto, c.security, err)
		}
		ib := firstInbound(doc)
		if str(ib["type"]) != c.typ {
			t.Errorf("%s type = %q，想要 %q", c.kind, str(ib["type"]), c.typ)
		}
		if c.security == "tls" {
			tls := obj(ib["tls"])
			if tls == nil || tls["enabled"] != true || str(tls["server_name"]) != "example.com" {
				t.Errorf("%s TLS 节不对: %+v", c.kind, tls)
			}
		} else if _, ok := ib["tls"]; ok {
			t.Errorf("%s 无 TLS 时不该有 tls 节: %+v", c.kind, ib["tls"])
		}
		// 主用户 + 占位用户都只有 username + password，没有 name
		//（http/mixed 带 name 会被 sing-box check 以 unknown field 拒绝）。
		rawUsers, _ := ib["users"].([]any)
		if len(rawUsers) != 2 {
			t.Fatalf("%s users 数量 = %d，想要主用户+占位用户 2 个", c.kind, len(rawUsers))
		}
		hasPlaceholder := false
		for _, ru := range rawUsers {
			m := obj(ru)
			if _, ok := m["name"]; ok {
				t.Errorf("%s 用户带了 name 字段: %v", c.kind, m)
			}
			if str(m["username"]) == placeholderUser {
				hasPlaceholder = true
			}
			if str(m["password"]) == "" {
				t.Errorf("%s 用户没有 password: %v", c.kind, m)
			}
		}
		if !hasPlaceholder {
			t.Errorf("%s 缺占位用户（空 users 等于无认证开放代理）", c.kind)
		}
		if user.Username == "" || user.Password == "" {
			t.Errorf("%s 主用户凭据不全: %+v", c.kind, user)
		}
		v1711Check(t, c.proto+"-"+c.security, ib)

		n := describeNode(c.kind+"-1.json", doc)
		links := buildNodeLinks(n, user, nil)
		if len(links) != len(c.wantLinks) {
			t.Fatalf("%s/%s 链接 %d 条，想要 %d 条: %v", c.proto, c.security, len(links), len(c.wantLinks), links)
		}
		for i, prefix := range c.wantLinks {
			if !strings.HasPrefix(links[i], prefix+user.Username+":"+user.Password+"@") {
				t.Errorf("%s/%s 链接[%d] 格式不对: %s", c.proto, c.security, i, links[i])
			}
		}
		if c.security == "tls" && !strings.Contains(links[0], "@example.com:20011#") {
			t.Errorf("%s TLS 链接主机应是证书域名: %s", c.kind, links[0])
		}
		if c.security == "none" && !strings.Contains(links[0], "@203.0.113.9:20011#") {
			t.Errorf("%s 无 TLS 链接主机应是公网 IP: %s", c.kind, links[0])
		}

		// 加用户：不带 name，username 就是订阅用户名；取凭据与换凭据走 username:password。
		if err := addUserToInbound(ib, "alice", "uuid-alice"); err != nil {
			t.Fatalf("%s 加用户失败: %v", c.kind, err)
		}
		users := inboundUserMaps(ib)
		var alice map[string]any
		for _, u := range users {
			if userDisplayName(u) == "alice" {
				alice = u
			}
		}
		if alice == nil {
			t.Fatalf("%s 加完用户找不到 alice: %v", c.kind, users)
		}
		if _, ok := alice["name"]; ok {
			t.Errorf("%s 新用户带了 name 字段: %v", c.kind, alice)
		}
		if str(alice["username"]) != "alice" || str(alice["password"]) != "uuid-alice" {
			t.Errorf("%s 新用户凭据不对: %v", c.kind, alice)
		}
		cred := userLineFor(doc, "alice", "uuid-alice")
		if cred != "socks://alice:uuid-alice@0.0.0.0:1" {
			t.Errorf("%s userLineFor = %q", c.kind, cred)
		}
		for _, link := range links {
			got := applyUserCred(link, cred, "uuid-alice")
			if !strings.Contains(got, "://alice:uuid-alice@") {
				t.Errorf("%s applyUserCred 没换成 alice 凭据: %s -> %s", c.kind, link, got)
			}
		}
		// 轮换凭据的链接文本替换也要认 http/https 前缀。
		rotated := rewriteCredInText(strings.Join(links, "\n")+"\n", user.Password, "newpass123",
			map[string]any{"username": user.Username, "password": user.Password})
		if strings.Contains(rotated, user.Password) || !strings.Contains(rotated, user.Username+":newpass123@") {
			t.Errorf("%s rewriteCredInText 没换掉旧密码: %s", c.kind, rotated)
		}
	}
}

func TestV1711HTTPMixedCertOptionalTLS(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp) // node.example.com 是 CA 签发证书（假自签会被绑证书逻辑拒绝）

	// 无 TLS 的 http 入站：证书入口可用（添加证书 = 启用 TLS），自签不给。
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "http", Transport: "native", Security: "none"}, 1, 20012)
	if err != nil {
		t.Fatal(err)
	}
	n := describeNode("http-proxy-1.json", doc)
	if ok, reason := nodeCertEligibility(n); !ok {
		t.Errorf("http-proxy 无 TLS 应可添加证书启用 TLS，实际不可用: %s", reason)
	}
	if nodeCertSelfAllowed(n) {
		t.Error("http-proxy 不该允许自签证书（客户端校验证书）")
	}
	v1711WriteNode(t, lp, "http-proxy-1.json", doc, buildNodeLinks(n, user, nil))

	// 绑域名证书 → TLS 开、链接变 https；解绑 → 回到明文 http。
	bound, err := setNodeCert("http-proxy-1.json", "node.example.com")
	if err != nil {
		t.Fatalf("http-proxy 绑证书失败: %v", err)
	}
	if !bound.TLS || len(bound.Links) != 1 || !strings.HasPrefix(bound.Links[0], "https://") {
		t.Errorf("绑证书后应为 https 链接: tls=%v links=%v", bound.TLS, bound.Links)
	}
	unbound, err := unbindNodeCert("http-proxy-1.json")
	if err != nil {
		t.Fatalf("http-proxy 解绑证书失败: %v", err)
	}
	if unbound.TLS || len(unbound.Links) != 1 || !strings.HasPrefix(unbound.Links[0], "http://") {
		t.Errorf("解绑后应回到明文 http 链接: tls=%v links=%v", unbound.TLS, unbound.Links)
	}
	// 自签证书直接调接口也要拦住。
	if _, err := setNodeCert("http-proxy-1.json", "self"); err == nil {
		t.Error("http-proxy 绑自签证书应被拒绝")
	}
}

func TestV1711SSMethods(t *testing.T) {
	lp, _ := setupPanel(t)
	if len(ssMethods) != 9 {
		t.Fatalf("ssMethods 应为 9 种，实际 %d: %v", len(ssMethods), ssMethods)
	}
	for _, m := range []string{"none", "aes-192-gcm", "2022-blake3-chacha20-poly1305"} {
		doc, user, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowsocks", Security: m}, 1, 20013)
		if err != nil {
			t.Fatalf("建 SS %s 失败: %v", m, err)
		}
		ib := firstInbound(doc)
		if str(ib["method"]) != m || user.Password == "" {
			t.Errorf("SS %s method/password 不对: method=%q pw=%q", m, str(ib["method"]), user.Password)
		}
		if m == "2022-blake3-chacha20-poly1305" {
			raw, err := base64.StdEncoding.DecodeString(user.Password)
			if err != nil || len(raw) != 32 {
				t.Errorf("2022-chacha 口令应为 base64 32 字节密钥: %q err=%v", user.Password, err)
			}
		}
		// none / 2022-chacha 只能单用户：不写 users 数组（带了 check 不过），
		// describeNode 合成一个用户；加订阅用户直接拒绝。
		if ssSingleUserMethod(m) {
			if _, ok := ib["users"]; ok {
				t.Errorf("SS %s 不该有 users 数组", m)
			}
			if err := addUserToInbound(ib, "alice", "uuid-alice"); err == nil {
				t.Errorf("SS %s 加用户应被拒绝（单用户方法）", m)
			}
		}
		n := describeNode("shadowsocks-1.json", doc)
		if ssSingleUserMethod(m) && (len(n.Users) != 1 || n.Users[0].Password != user.Password) {
			t.Errorf("SS %s 应合成一个用户: %+v", m, n.Users)
		}
		links := buildNodeLinks(n, user, nil)
		if len(links) != 1 || !strings.HasPrefix(links[0], "ss://") {
			t.Fatalf("SS %s 链接不对: %v", m, links)
		}
		ui := strings.TrimPrefix(links[0], "ss://")
		ui = ui[:strings.Index(ui, "@")]
		raw, err := decodeSSUserinfo(ui)
		if err != nil || raw != m+":"+user.Password {
			t.Errorf("SS %s 链接 userinfo 解出来 %q err=%v", m, raw, err)
		}
		v1711Check(t, "ss-"+m, ib)
	}
	// 单用户方法轮换顶层 password，链接跟着换。
	doc, user, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowsocks", Security: "2022-blake3-chacha20-poly1305"}, 1, 20013)
	if err != nil {
		t.Fatal(err)
	}
	n := describeNode("shadowsocks-1.json", doc)
	v1711WriteNode(t, lp, "shadowsocks-1.json", doc, buildNodeLinks(n, user, nil))
	newVal, err := rotateNodeCred("shadowsocks-1.json", n.Users[0].Name, "")
	if err != nil {
		t.Fatalf("轮换 SS 2022-chacha 口令失败: %v", err)
	}
	if newVal == user.Password {
		t.Error("轮换后口令应变")
	}
	if raw, err := base64.StdEncoding.DecodeString(newVal); err != nil || len(raw) != 32 {
		t.Errorf("轮换后的 2022-chacha 口令应为 base64 32 字节: %q err=%v", newVal, err)
	}
	blob, err := os.ReadFile(filepath.Join(lp.URLDir, "shadowsocks-1.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ui := strings.TrimPrefix(strings.TrimSpace(string(blob)), "ss://")
	ui = ui[:strings.Index(ui, "@")]
	rawUI, err := decodeSSUserinfo(ui)
	if err != nil || rawUI != "2022-blake3-chacha20-poly1305:"+newVal {
		t.Errorf("轮换后链接口令没换: %q err=%v", rawUI, err)
	}
}

func TestV1711TUICAndHY2CreateOptions(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp)

	// TUIC：默认 bbr；可选 cubic/new_reno；非法值与错协议拒绝。
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "tuic", Transport: "native", Security: "tls"}, 1, 20014)
	if err != nil {
		t.Fatal(err)
	}
	if got := str(firstInbound(doc)["congestion_control"]); got != "bbr" {
		t.Errorf("TUIC 默认拥塞应为 bbr，实际 %q", got)
	}
	for _, congestion := range []string{"cubic", "new_reno", "bbr"} {
		d, u, err := buildInboundDoc(nodeCreateSpec{
			Protocol: "tuic", Transport: "native", Security: "tls", Congestion: congestion,
		}, 1, 20014)
		if err != nil {
			t.Fatalf("建 TUIC %s 失败: %v", congestion, err)
		}
		if got := str(firstInbound(d)["congestion_control"]); got != congestion {
			t.Errorf("TUIC congestion_control = %q，想要 %q", got, congestion)
		}
		n := describeNode("tuic-1.json", d)
		if n.Congestion != congestion {
			t.Errorf("describeNode Congestion = %q，想要 %q", n.Congestion, congestion)
		}
		links := buildNodeLinks(n, u, nil)
		if len(links) != 1 || !strings.Contains(links[0], "congestion_control="+congestion) {
			t.Errorf("TUIC %s 链接没带拥塞参数: %v", congestion, links)
		}
		v1711Check(t, "tuic-"+congestion, firstInbound(d))
	}
	_ = user
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "tuic", Transport: "native", Security: "tls", Congestion: "reno"}, 1, 20014); err == nil {
		t.Error("TUIC 非法拥塞控制应报错")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "hysteria2", Transport: "native", Security: "tls", Congestion: "cubic"}, 1, 20014); err == nil {
		t.Error("非 TUIC 传 congestion 应报错")
	}

	// HY2：默认与旧版写死值一致；自定义参数落盘；非法值拒绝。
	doc, _, err = buildInboundDoc(nodeCreateSpec{Protocol: "hysteria2", Transport: "native", Security: "tls"}, 1, 20015)
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	// v1.7.12 起 masquerade 照 s-ui 默认关：不写字段（旧版默认 bing.com 已去掉）。
	if _, ok := ib["masquerade"]; ok {
		t.Errorf("HY2 默认不该写 masquerade: %v", ib["masquerade"])
	}
	if str(ib["bbr_profile"]) != "standard" || ib["ignore_client_bandwidth"] != false {
		t.Errorf("HY2 默认参数变了: bbr_profile=%v ignore=%v",
			ib["bbr_profile"], ib["ignore_client_bandwidth"])
	}
	if _, ok := ib["up_mbps"]; ok {
		t.Error("HY2 默认不该写 up_mbps（不限速）")
	}
	if _, ok := ib["down_mbps"]; ok {
		t.Error("HY2 默认不该写 down_mbps（不限速）")
	}
	doc, _, err = buildInboundDoc(nodeCreateSpec{
		Protocol: "hysteria2", Transport: "native", Security: "tls",
		Masquerade: &masqueradeSpec{URL: "https://example.org"}, BBRProfile: "aggressive",
		UpMbps: 50, DownMbps: 100, IgnoreClientBW: true,
	}, 1, 20015)
	if err != nil {
		t.Fatal(err)
	}
	ib = firstInbound(doc)
	if str(ib["masquerade"]) != "https://example.org" || str(ib["bbr_profile"]) != "aggressive" ||
		num(ib["up_mbps"]) != 50 || num(ib["down_mbps"]) != 100 || ib["ignore_client_bandwidth"] != true {
		t.Errorf("HY2 自定义参数没落盘: %+v", ib)
	}
	n := describeNode("hysteria2-1.json", doc)
	if n.Masquerade == nil || n.Masquerade.URL != "https://example.org" || n.BBRProfile != "aggressive" ||
		n.UpMbps != 50 || n.DownMbps != 100 || !n.IgnoreClientBW {
		t.Errorf("describeNode HY2 参数不对: %+v", n)
	}
	v1711Check(t, "hy2-custom", ib)
	for _, profile := range []string{"standard", "conservative"} {
		d, _, err := buildInboundDoc(nodeCreateSpec{
			Protocol: "hysteria2", Transport: "native", Security: "tls", BBRProfile: profile,
		}, 1, 20015)
		if err != nil {
			t.Fatalf("建 HY2 bbr_profile=%s 失败: %v", profile, err)
		}
		v1711Check(t, "hy2-"+profile, firstInbound(d))
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "hysteria2", Transport: "native", Security: "tls", BBRProfile: "fast"}, 1, 20015); err == nil {
		t.Error("HY2 非法 bbr_profile 应报错")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "hysteria2", Transport: "native", Security: "tls", UpMbps: -1}, 1, 20015); err == nil {
		t.Error("HY2 负带宽应报错")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "tuic", Transport: "native", Security: "tls", Masquerade: &masqueradeSpec{URL: "https://example.org"}}, 1, 20015); err == nil {
		t.Error("非 HY2 传 masquerade 应报错")
	}
}

func TestV1711VLESSFlowAndTrojanFallbackCreate(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp)

	// VLESS TCP+TLS 可选 vision；不选与旧版一致（无 flow）。
	doc, user, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "example.com",
	}, 1, 20016)
	if err != nil {
		t.Fatal(err)
	}
	if user.Flow != "" {
		t.Errorf("VLESS TCP+TLS 默认不该带 flow，实际 %q", user.Flow)
	}
	doc, user, err = buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "example.com",
		Flow: "xtls-rprx-vision",
	}, 1, 20016)
	if err != nil {
		t.Fatal(err)
	}
	if user.Flow != "xtls-rprx-vision" {
		t.Errorf("VLESS flow 没落到主用户: %+v", user)
	}
	users := inboundUserMaps(firstInbound(doc))
	if len(users) != 1 || str(users[0]["flow"]) != "xtls-rprx-vision" {
		t.Errorf("VLESS users flow 不对: %v", users)
	}
	n := describeNode("vless-tcp-tls-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 || !strings.Contains(links[0], "flow=xtls-rprx-vision") {
		t.Errorf("VLESS flow 链接没带 flow 参数: %v", links)
	}
	v1711Check(t, "vless-flow", firstInbound(doc))
	if _, _, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "ws", Security: "tls", Domain: "example.com", Flow: "xtls-rprx-vision",
	}, 1, 20016); err == nil {
		t.Error("VLESS WS 传 flow 应报错（flow 只对 TCP）")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "example.com", Flow: "vision",
	}, 1, 20016); err == nil {
		t.Error("非法 flow 应报错")
	}

	// Trojan fallback：地址+端口一起填才写；只填一半、非 Trojan 都拒绝。
	doc, user, err = buildInboundDoc(nodeCreateSpec{
		Protocol: "trojan", Transport: "tcp", Security: "tls", Domain: "example.com",
		FallbackServer: "127.0.0.1", FallbackPort: 8080,
	}, 1, 20017)
	if err != nil {
		t.Fatal(err)
	}
	fb := obj(firstInbound(doc)["fallback"])
	if fb == nil || str(fb["server"]) != "127.0.0.1" || num(fb["server_port"]) != 8080 {
		t.Errorf("Trojan fallback 没落盘: %+v", fb)
	}
	n = describeNode("trojan-tcp-tls-1.json", doc)
	if n.FallbackServer != "127.0.0.1" || n.FallbackPort != 8080 {
		t.Errorf("describeNode fallback 不对: %q:%d", n.FallbackServer, n.FallbackPort)
	}
	v1711Check(t, "trojan-fallback", firstInbound(doc))
	_ = user
	if _, _, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "trojan", Transport: "tcp", Security: "tls", Domain: "example.com", FallbackServer: "127.0.0.1",
	}, 1, 20017); err == nil {
		t.Error("Trojan fallback 只填地址应报错")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "example.com",
		FallbackServer: "127.0.0.1", FallbackPort: 8080,
	}, 1, 20017); err == nil {
		t.Error("非 Trojan 传 fallback 应报错")
	}
}

func TestV1711TrojanRealityTransports(t *testing.T) {
	setupPanel(t)
	for _, tc := range []struct{ transport, kind, want string }{
		{"http", "trojan-http-reality", "&type=http"},
		{"grpc", "trojan-grpc-reality", "&type=grpc&serviceName=grpc"},
		{"xhttp", "trojan-xhttp-reality", "&type=xhttp&path=/sssisuiu-xhttp&mode=auto"},
	} {
		doc, user, err := buildInboundDoc(nodeCreateSpec{
			Protocol: "trojan", Transport: tc.transport, Security: "reality", SNI: "www.microsoft.com",
		}, 1, 20018)
		if err != nil {
			t.Fatalf("建 trojan+%s+reality 失败: %v", tc.transport, err)
		}
		ib := firstInbound(doc)
		if str(ib["type"]) != "trojan" {
			t.Errorf("%s type = %q", tc.kind, str(ib["type"]))
		}
		tr := obj(ib["transport"])
		if tr == nil || str(tr["type"]) != tc.transport {
			t.Errorf("%s transport 不对: %+v", tc.kind, tr)
		}
		n := describeNode(tc.kind+"-1.json", doc)
		if !n.Reality {
			t.Errorf("%s describeNode 应为 Reality", tc.kind)
		}
		links := buildNodeLinks(n, user, nil)
		if len(links) != 1 {
			t.Fatalf("%s 应生成 1 条链接: %v", tc.kind, links)
		}
		for _, frag := range []string{"trojan://", "security=reality", "sni=www.microsoft.com", "pbk=", "sid=", tc.want} {
			if !strings.Contains(links[0], frag) {
				t.Errorf("%s 链接缺 %q: %s", tc.kind, frag, links[0])
			}
		}
		v1711Check(t, tc.kind, ib)
	}
}

func TestV1711SetNodeOptions(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp)

	// TUIC 拥塞：改配置 + 重建链接。
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "tuic", Transport: "native", Security: "tls"}, 1, 20019)
	if err != nil {
		t.Fatal(err)
	}
	n := describeNode("tuic-1.json", doc)
	v1711WriteNode(t, lp, "tuic-1.json", doc, buildNodeLinks(n, user, nil))
	out, err := setNodeOptions("tuic-1.json", nodeOptions{Congestion: v1711StrPtr("cubic")})
	if err != nil {
		t.Fatalf("改 TUIC 拥塞失败: %v", err)
	}
	if out.Congestion != "cubic" {
		t.Errorf("TUIC congestion = %q，想要 cubic", out.Congestion)
	}
	if len(out.Links) != 1 || !strings.Contains(out.Links[0], "congestion_control=cubic") {
		t.Errorf("TUIC 链接没跟着改拥塞: %v", out.Links)
	}
	if _, err := setNodeOptions("tuic-1.json", nodeOptions{Congestion: v1711StrPtr("reno")}); err == nil {
		t.Error("TUIC 非法拥塞应报错")
	}
	if _, err := setNodeOptions("tuic-1.json", nodeOptions{Masquerade: json.RawMessage(`"https://example.org"`)}); err == nil {
		t.Error("TUIC 改 masquerade 应报错")
	}

	// HY2 参数：改、清带宽（0 删字段）、masquerade 传 null 关闭删字段。
	doc, user, err = buildInboundDoc(nodeCreateSpec{
		Protocol: "hysteria2", Transport: "native", Security: "tls",
		Masquerade: &masqueradeSpec{URL: "https://example.org"}, UpMbps: 50, DownMbps: 100,
	}, 1, 20020)
	if err != nil {
		t.Fatal(err)
	}
	n = describeNode("hysteria2-1.json", doc)
	v1711WriteNode(t, lp, "hysteria2-1.json", doc, buildNodeLinks(n, user, nil))
	out, err = setNodeOptions("hysteria2-1.json", nodeOptions{
		Masquerade: json.RawMessage("null"), BBRProfile: v1711StrPtr("conservative"),
		UpMbps: v1711IntPtr(0), DownMbps: v1711IntPtr(200), IgnoreClientBW: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("改 HY2 参数失败: %v", err)
	}
	if out.Masquerade != nil || out.BBRProfile != "conservative" ||
		out.UpMbps != 0 || out.DownMbps != 200 || !out.IgnoreClientBW {
		t.Errorf("HY2 参数编辑结果不对: %+v", out)
	}
	raw, err := readNodeDoc("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := firstInbound(raw)["up_mbps"]; ok {
		t.Error("HY2 up_mbps 设 0 应删字段（不限速）")
	}
	if _, err := setNodeOptions("hysteria2-1.json", nodeOptions{BBRProfile: v1711StrPtr("fast")}); err == nil {
		t.Error("HY2 非法 bbr_profile 应报错")
	}
	if _, err := setNodeOptions("hysteria2-1.json", nodeOptions{DownMbps: v1711IntPtr(-5)}); err == nil {
		t.Error("HY2 负带宽应报错")
	}

	// VLESS flow：开 → 全部用户带 flow、链接带参数；关 → 都去掉。
	doc, user, err = buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "example.com",
	}, 1, 20021)
	if err != nil {
		t.Fatal(err)
	}
	n = describeNode("vless-tcp-tls-1.json", doc)
	v1711WriteNode(t, lp, "vless-tcp-tls-1.json", doc, buildNodeLinks(n, user, nil))
	out, err = setNodeOptions("vless-tcp-tls-1.json", nodeOptions{Flow: v1711StrPtr("xtls-rprx-vision")})
	if err != nil {
		t.Fatalf("开 VLESS flow 失败: %v", err)
	}
	if len(out.Users) == 0 || out.Users[0].Flow != "xtls-rprx-vision" {
		t.Errorf("VLESS 主用户 flow 没开: %+v", out.Users)
	}
	if len(out.Links) != 1 || !strings.Contains(out.Links[0], "flow=xtls-rprx-vision") {
		t.Errorf("VLESS 链接没带 flow: %v", out.Links)
	}
	raw, err = readNodeDoc("vless-tcp-tls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	rawUsers, _ := firstInbound(raw)["users"].([]any)
	for _, ru := range rawUsers {
		if str(obj(ru)["flow"]) != "xtls-rprx-vision" {
			t.Errorf("VLESS 全部用户（含占位）都应带 flow: %v", obj(ru))
		}
	}
	out, err = setNodeOptions("vless-tcp-tls-1.json", nodeOptions{Flow: v1711StrPtr("")})
	if err != nil {
		t.Fatalf("关 VLESS flow 失败: %v", err)
	}
	if len(out.Users) == 0 || out.Users[0].Flow != "" {
		t.Errorf("VLESS flow 没关掉: %+v", out.Users)
	}
	if len(out.Links) != 1 || strings.Contains(out.Links[0], "flow=") {
		t.Errorf("VLESS 链接还带 flow: %v", out.Links)
	}
	if _, err := setNodeOptions("vless-tcp-tls-1.json", nodeOptions{Flow: v1711StrPtr("vision")}); err == nil {
		t.Error("非法 flow 应报错")
	}

	// Trojan fallback：开、改、关；只填一半拒绝。
	doc, user, err = buildInboundDoc(nodeCreateSpec{
		Protocol: "trojan", Transport: "tcp", Security: "tls", Domain: "example.com",
	}, 1, 20022)
	if err != nil {
		t.Fatal(err)
	}
	n = describeNode("trojan-tcp-tls-1.json", doc)
	v1711WriteNode(t, lp, "trojan-tcp-tls-1.json", doc, buildNodeLinks(n, user, nil))
	out, err = setNodeOptions("trojan-tcp-tls-1.json", nodeOptions{
		FallbackServer: v1711StrPtr("127.0.0.1"), FallbackPort: v1711IntPtr(8080),
	})
	if err != nil {
		t.Fatalf("开 Trojan fallback 失败: %v", err)
	}
	if out.FallbackServer != "127.0.0.1" || out.FallbackPort != 8080 {
		t.Errorf("Trojan fallback 没开: %q:%d", out.FallbackServer, out.FallbackPort)
	}
	if _, err := setNodeOptions("trojan-tcp-tls-1.json", nodeOptions{
		FallbackServer: v1711StrPtr(""), FallbackPort: v1711IntPtr(8080),
	}); err == nil {
		t.Error("Trojan fallback 只清地址留端口应报错")
	}
	out, err = setNodeOptions("trojan-tcp-tls-1.json", nodeOptions{
		FallbackServer: v1711StrPtr(""), FallbackPort: v1711IntPtr(0),
	})
	if err != nil {
		t.Fatalf("关 Trojan fallback 失败: %v", err)
	}
	if out.FallbackServer != "" || out.FallbackPort != 0 {
		t.Errorf("Trojan fallback 没关掉: %q:%d", out.FallbackServer, out.FallbackPort)
	}
	raw, err = readNodeDoc("trojan-tcp-tls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := firstInbound(raw)["fallback"]; ok {
		t.Error("Trojan fallback 关闭后不该留 fallback 节")
	}
	if _, err := setNodeOptions("vless-tcp-tls-1.json", nodeOptions{
		FallbackServer: v1711StrPtr("127.0.0.1"), FallbackPort: v1711IntPtr(8080),
	}); err == nil {
		t.Error("非 Trojan 设 fallback 应报错")
	}
}

func TestV1711LooseKeyMutableOptions(t *testing.T) {
	// 改 flow / TUIC 拥塞后，订阅里的旧链接要能对上新链接（looseKey 忽略这两项）。
	pairs := [][2]string{
		{"vless://u@1.2.3.4:443?security=tls&sni=a.com&type=tcp#n",
			"vless://u@1.2.3.4:443?flow=xtls-rprx-vision&security=tls&sni=a.com&type=tcp#n"},
		{"tuic://u:p@1.2.3.4:443/?congestion_control=bbr&alpn=h3#n",
			"tuic://u:p@1.2.3.4:443/?congestion_control=cubic&alpn=h3#n"},
		// HTTP 代理绑证书：http://IP#http_proxy -> https://域名#https_proxy。
		{"http://u:p@1.2.3.4:8080#http_proxy",
			"https://u:p@node.example.com:8080#https_proxy"},
	}
	for _, pair := range pairs {
		a, b := splitShareLink(pair[0]), splitShareLink(pair[1])
		if a == nil || b == nil {
			t.Fatalf("链接解析失败: %q / %q", pair[0], pair[1])
		}
		if looseKey(a) != looseKey(b) {
			t.Errorf("looseKey 应相等:\n%s\n%s", pair[0], pair[1])
		}
	}
}
