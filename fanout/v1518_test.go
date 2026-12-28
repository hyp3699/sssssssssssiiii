package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v1.5.18 回归测试：
//   - 事 1：Snell v6（default/unshaped/unsafe-raw）与 http/grpc/xhttp-reality 加回矩阵。
//   - 事 2：hy2/tuic/anytls 创建时可选域名/IP 证书；自签证书可指定域名生成；
//     节点证书弹窗列出指定域名的自签证书；自签证书绑到 VLESS/VMess 入站要拒绝。
//   - 事 4：链接备注的国旗按服务器国家码刷新。
//   - 事 3（确认弹窗改黑）是前端改动，断言在 web/test_ui.mjs 里。
//
// 真实 sing-box 校验只在 FANOUT_SINGBOX_BIN 指向 sing-box 二进制时运行，
// 要用带 XHTTP 补丁的构建（~/workspace/sb-check/sing-box）：
//
//	FANOUT_SINGBOX_BIN=$HOME/workspace/sb-check/sing-box go test -run 'TestV1518' -v .

func TestV1518ResolveCombo(t *testing.T) {
	// Reality + 非 TCP 传输：加回来了
	for _, c := range []struct{ p, tr, s, kind string }{
		{"vless", "http", "reality", "http-reality"},
		{"vless", "grpc", "reality", "grpc-reality"},
		{"vless", "xhttp", "reality", "xhttp-reality"},
	} {
		kind, _, err := resolveCombo(c.p, c.tr, c.s)
		if err != nil {
			t.Errorf("resolveCombo(%s/%s/%s) 失败: %v", c.p, c.tr, c.s, err)
			continue
		}
		if kind != c.kind {
			t.Errorf("resolveCombo(%s/%s/%s)=%q，期望 %q", c.p, c.tr, c.s, kind, c.kind)
		}
	}
	// Snell v6 三档模式
	for _, mode := range []string{"default", "unshaped", "unsafe-raw"} {
		kind, _, err := resolveCombo("snell", "native", mode)
		if err != nil {
			t.Errorf("resolveCombo(snell/native/%s) 失败: %v", mode, err)
			continue
		}
		if kind != "snell" {
			t.Errorf("resolveCombo(snell/native/%s)=%q，期望 snell", mode, kind)
		}
	}
	// 仍不合法的组合：照样拒绝
	for _, c := range []struct{ p, tr, s string }{
		{"vless", "quic", "reality"}, // QUIC 只有 TLS
		{"snell", "tcp", "default"},  // Snell 没有传输选择
		{"snell", "native", "v3"},    // Snell 第三栏是模式，不是版本
		{"trojan", "ws", "reality"},  // Trojan + Reality 只给 TCP/HTTP/gRPC/XHTTP（v1.7.11 起）
		{"vmess", "ws", "reality"},   // VMess 不给 Reality
		{"snell", "native", "v6"},    // 模式不是版本号
	} {
		if _, _, err := resolveCombo(c.p, c.tr, c.s); err == nil {
			t.Errorf("resolveCombo(%s/%s/%s) 应该拒绝", c.p, c.tr, c.s)
		}
	}
	// 矩阵总数：v1.5.18 时 62 条；v1.7.11 补 HTTP/Mixed 4 条 + SS 方法 3 条 +
	// Trojan Reality 三传输 3 条 = 72 条；WireGuard 入站 1 条 = 73 条。
	if len(comboTable) != 73 {
		t.Errorf("组合表应为 73 条，实际 %d 条", len(comboTable))
	}
}

func TestV1518BuildSnell(t *testing.T) {
	for _, mode := range []string{"default", "unshaped", "unsafe-raw"} {
		doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: mode}, 1, 21300)
		if err != nil {
			t.Fatalf("建 Snell(%s) 失败: %v", mode, err)
		}
		ib := firstInbound(doc)
		if ib == nil {
			t.Fatalf("Snell(%s) 没有 inbounds", mode)
		}
		if num(ib["version"]) != 6 {
			t.Errorf("Snell version 应为 6，实际 %v", ib["version"])
		}
		psk := str(ib["psk"])
		// v1.5.23：psk 全程用 base64url（与链接同一个字符串）。
		raw, err := base64.RawURLEncoding.DecodeString(psk)
		if err != nil || len(raw) != 32 {
			t.Errorf("Snell psk 应为 base64url 32 字节，实际 %q (err=%v)", psk, err)
		}
		if str(ib["mode"]) != mode {
			t.Errorf("Snell mode 应为 %q，实际 %q", mode, str(ib["mode"]))
		}
		if _, ok := ib["users"]; ok {
			t.Errorf("Snell 入站不应有 users 数组")
		}
		if user.Password != psk {
			t.Errorf("返回的 user.Password 应与 psk 一致")
		}
		// 真实 sing-box check（v6 三档都要过）
		checkInboundWithRealBin(t, ib)
	}
	// 非法模式直接报错
	if _, _, err := buildInboundDoc(nodeCreateSpec{Kind: "snell", Security: "v3"}, 1, 21300); err == nil {
		t.Error("Snell 模式 v3 应该报错")
	}
}

func TestV1518RealityNonTCPLinks(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	for _, tc := range []struct{ tr, sec, want string }{
		{"http", "reality", "&type=http"},
		{"grpc", "reality", "&type=grpc&serviceName=grpc"},
		{"xhttp", "reality", "&type=xhttp&path=/sssisuiu-xhttp&mode=auto"},
	} {
		doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: tc.tr, Security: tc.sec, SNI: "www.microsoft.com"}, 1, 21100)
		if err != nil {
			t.Fatalf("建 vless+%s+reality 失败: %v", tc.tr, err)
		}
		kind := map[string]string{"http": "http-reality", "grpc": "grpc-reality", "xhttp": "xhttp-reality"}[tc.tr]
		n := describeNode(fmt.Sprintf("%s-1.json", kind), doc)
		if n == nil {
			t.Fatalf("%s describeNode 为空", kind)
		}
		links := buildNodeLinks(n, user, nil)
		if len(links) != 1 {
			t.Fatalf("%s 应生成 1 条链接，实际 %v", kind, links)
		}
		for _, frag := range []string{"security=reality", "sni=www.microsoft.com", "pbk=", "sid=", tc.want} {
			if !strings.Contains(links[0], frag) {
				t.Errorf("%s 链接缺 %q: %s", kind, frag, links[0])
			}
		}
		checkInboundWithRealBin(t, firstInbound(doc))
	}
}

func TestV1518SnellLinksAndRotate(t *testing.T) {
	lp, _ := setupPanel(t)
	oldEmoji := nodeRemarkEmoji
	nodeRemarkEmoji = "🇯🇵"
	t.Cleanup(func() { nodeRemarkEmoji = oldEmoji })

	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "unshaped"}, 1, 21301)
	if err != nil {
		t.Fatalf("建 Snell 失败: %v", err)
	}
	n := describeNode("snell-1.json", doc)
	if n == nil {
		t.Fatal("describeNode 为空")
	}
	if n.Psk != user.Password || n.SnellMode != "unshaped" {
		t.Errorf("节点应读出 psk/mode: psk=%q mode=%q", n.Psk, n.SnellMode)
	}
	if len(n.Users) != 1 || n.Users[0].Name != "snell-user1" || n.Users[0].Password != user.Password {
		t.Errorf("Snell 应合成一个用户 snell-user1（凭据为 psk），实际 %+v", n.Users)
	}
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("Snell 应生成 1 条链接，实际 %v", links)
	}
	if !strings.HasPrefix(links[0], "snell://"+snellLinkPSK(user.Password)+"@203.0.113.9:21301?version=6&mode=unshaped#") {
		t.Errorf("Snell 链接格式不对（psk 应为 base64url）: %s", links[0])
	}
	if !strings.HasSuffix(links[0], "#"+urlEscape("🇯🇵snell")) {
		t.Errorf("Snell 链接备注应带国旗 🇯🇵snell: %s", links[0])
	}

	// 写盘后轮换 psk：配置与链接里的 psk 都换
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "snell-1.json", string(blob))
	if err := os.WriteFile(filepath.Join(lp.URLDir, "snell-1.txt"), []byte(links[0]+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	newVal, err := rotateNodeCred("snell-1.json", "snell-user1", "")
	if err != nil {
		t.Fatalf("轮换 Snell psk 失败: %v", err)
	}
	if newVal == user.Password {
		t.Error("轮换后 psk 应变")
	}
	// v1.5.23：轮换后的 psk 是 base64url（与配置、链接同一个字符串），
	// 不再是标准 base64；解出来应为同一批 32 字节。
	if raw, err := base64.RawURLEncoding.DecodeString(newVal); err != nil || len(raw) != 32 {
		t.Errorf("轮换后的 psk 应为 base64url 32 字节，实际 %q", newVal)
	}
	if strings.ContainsAny(newVal, "+/=") {
		t.Errorf("轮换后的 psk 不应含 URI 保留字符: %q", newVal)
	}
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "snell-1.txt"))
	if !strings.Contains(string(linkBlob), "snell://"+snellLinkPSK(newVal)+"@") {
		t.Errorf("链接文件里的 psk 没换成新的（应为 base64url）: %s", linkBlob)
	}

	// Snell 加用户应直接拒绝
	if err := addUserToInbound(firstInbound(doc), "snell-user2", "x"); err == nil || !strings.Contains(err.Error(), "Snell") {
		t.Errorf("Snell 加用户应报 Snell 相关错误，实际 %v", err)
	}
}

func TestV1518Hy2CreateWithDomainCert(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp) // node.example.com CA 证书 + 共享自签

	// 创建时选域名证书：配置写 server_name，链接走 sni 分支
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "hysteria2", Transport: "native", Security: "tls", Domain: "node.example.com"}, 1, 23456)
	if err != nil {
		t.Fatalf("hy2 创建时选域名证书失败: %v", err)
	}
	ib := firstInbound(doc)
	tls := obj(ib["tls"])
	if str(tls["server_name"]) != "node.example.com" {
		t.Errorf("hy2 选域名证书时应写 server_name，实际 %+v", tls)
	}
	n := describeNode("hysteria2-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("hy2 应生成 1 条链接，实际 %v", links)
	}
	if !strings.Contains(links[0], "sni=node.example.com") || strings.Contains(links[0], "insecure=1") {
		t.Errorf("hy2 域名证书链接应走 sni 分支、不带 insecure: %s", links[0])
	}
	checkInboundWithRealBin(t, ib)

	// 不选证书：还是共享自签，链接走指纹分支、不开启 insecure
	doc2, user2, err := buildInboundDoc(nodeCreateSpec{Protocol: "hysteria2", Transport: "native", Security: "tls"}, 2, 23457)
	if err != nil {
		t.Fatalf("hy2 默认创建失败: %v", err)
	}
	tls2 := obj(firstInbound(doc2)["tls"])
	if str(tls2["certificate_path"]) != lp.SelfCert || str(tls2["server_name"]) != "" {
		t.Errorf("hy2 默认应为共享自签且无 server_name，实际 %+v", tls2)
	}
	n2 := describeNode("hysteria2-2.json", doc2)
	links2 := buildNodeLinks(n2, user2, nil)
	if !strings.Contains(links2[0], "pinSHA256=") || strings.Contains(links2[0], "insecure=1") {
		t.Errorf("hy2 自签有指纹链接应带 pinSHA256、不带 insecure: %s", links2[0])
	}
}

func TestV1518IssueSelfSignedCert(t *testing.T) {
	lp, _ := setupPanel(t)
	var cr *cfCreds
	item, log, err := issueCert(cr, certIssueSpec{Mode: "self", Domain: "self.example.com"})
	if err != nil {
		t.Fatalf("生成指定域名自签证书失败: %v", err)
	}
	if item.Domain != "self.example.com" {
		t.Errorf("证书域名不对: %+v", item)
	}
	if !strings.Contains(log, "自签证书") {
		t.Errorf("日志应说明是自签证书: %q", log)
	}
	certFile := filepath.Join(lp.CertDirs[0], "self.example.com", "fullchain.pem")
	info := readCertInfo(certFile)
	if info == nil || !info.selfSigned {
		t.Fatalf("生成的文件应是自签证书: %+v", info)
	}
	if len(info.dnsNames) != 1 || info.dnsNames[0] != "self.example.com" {
		t.Errorf("自签证书的 SAN 应为域名本身，实际 %v", info.dnsNames)
	}
	if info.notAfter.Before(time.Now().AddDate(9, 0, 0)) {
		t.Errorf("自签证书有效期应为 10 年，实际到期 %v", info.notAfter)
	}
	// listCerts 能看到它，SelfSign=true
	found := false
	for _, c := range listCerts() {
		if c.Domain == "self.example.com" && c.SelfSign {
			found = true
		}
	}
	if !found {
		t.Error("listCerts 里找不到新生成的自签证书")
	}
	// 域名无效
	if _, _, err := issueCert(cr, certIssueSpec{Mode: "self", Domain: "not a domain!!"}); err == nil {
		t.Error("无效域名应报错")
	}
	// 泛域名不支持
	if _, _, err := issueCert(cr, certIssueSpec{Mode: "self", Domain: "*.example.com"}); err == nil {
		t.Error("泛域名自签应报错")
	}
	// 已有 CA 证书的域名不许覆盖
	domPEM, domKey := makeCAIssuedCert(t, "node.example.com", "Test CA")
	writeTestCertDir(t, lp, "node.example.com", domPEM, domKey)
	if _, _, err := issueCert(cr, certIssueSpec{Mode: "self", Domain: "node.example.com"}); err == nil || !strings.Contains(err.Error(), "已有 CA") {
		t.Errorf("已有 CA 证书的域名生成自签应报错，实际 %v", err)
	}
	// IP 也能签（SAN-IP）
	item, _, err = issueCert(cr, certIssueSpec{Mode: "self", Domain: "203.0.113.10"})
	if err != nil {
		t.Fatalf("IP 自签失败: %v", err)
	}
	if item.Domain != "203.0.113.10" {
		t.Errorf("IP 自签域名不对: %+v", item)
	}
}

func TestV1518NodeCertSelfDomainCerts(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	// 再加一张指定域名的自签证书
	selfPEM, selfKey := makeTestCert(t, "self.example.com")
	writeTestCertDir(t, lp, "self.example.com", selfPEM, selfKey)
	writeTestNode(t, lp, "hysteria2-1.json", hy2SelfNode(lp))

	// 自签组应列出 2 项：共享 + self.example.com
	out, err := nodeCertOptions("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	types, _ := out["types"].([]nodeCertTypeOption)
	if len(types) != 3 {
		t.Fatalf("types 应为 3 组，实际 %+v", types)
	}
	if len(types[0].Certs) != 2 || types[0].Certs[0].Domain != "self" || types[0].Certs[1].Domain != "self.example.com" {
		t.Errorf("自签组应为 [共享 self, self.example.com]，实际 %+v", types[0].Certs)
	}

	// 绑指定域名的自签证书：节点信息按域名区分，链接 sni 用该域名 + 指纹
	n, err := setNodeCert("hysteria2-1.json", "self.example.com")
	if err != nil {
		t.Fatalf("绑指定域名自签证书失败: %v", err)
	}
	if n.CertDomain != "self.example.com" || n.CertKind != "self" {
		t.Errorf("绑定后节点证书信息不对: %+v", n)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "sni=self.example.com") || !strings.Contains(string(blob), "pinSHA256=") {
		t.Errorf("绑指定域名自签后链接应为 sni=该域名 + 指纹: %s", blob)
	}
	// 订阅文件里也有新链接
	sub, _ := os.ReadFile(lp.SubFile)
	decoded, _ := base64.StdEncoding.DecodeString(string(sub))
	if !strings.Contains(string(decoded), "sni=self.example.com") {
		t.Errorf("总订阅里没有新链接: %s", decoded)
	}

	// VLESS 入站绑自签证书（接口直调）应拒绝
	writeTestNode(t, lp, "vless-ws-1.json", wsNode(false, lp))
	if _, err := setNodeCert("vless-ws-1.json", "self.example.com"); err == nil || !strings.Contains(err.Error(), "仅 hysteria2") {
		t.Errorf("VLESS 绑自签应拒绝，实际 %v", err)
	}
}

func TestV1518RefreshRemarkEmoji(t *testing.T) {
	oldEmoji := nodeRemarkEmoji
	oldFn := probeCountryCodeFunc
	oldCache, oldAt := geoipCache, geoipAt
	t.Cleanup(func() {
		nodeRemarkEmoji = oldEmoji
		probeCountryCodeFunc = oldFn
		geoipMu.Lock()
		geoipCache, geoipAt = oldCache, oldAt
		geoipMu.Unlock()
	})
	resetGeoip := func() {
		geoipMu.Lock()
		geoipCache, geoipAt = "", time.Time{}
		geoipMu.Unlock()
	}

	// 查到日本 → 国旗换成 🇯🇵
	resetGeoip()
	probeCountryCodeFunc = func() string { return "JP" }
	nodeRemarkEmoji = "🌐"
	refreshRemarkEmoji()
	if nodeRemarkEmoji != "🇯🇵" {
		t.Errorf("应刷新成日本国旗，实际 %q", nodeRemarkEmoji)
	}
	// 查不到 → 保持 🌐
	resetGeoip()
	probeCountryCodeFunc = func() string { return "" }
	nodeRemarkEmoji = "🌐"
	refreshRemarkEmoji()
	if nodeRemarkEmoji != "🌐" {
		t.Errorf("查不到时应保持 🌐，实际 %q", nodeRemarkEmoji)
	}
	// hostCountryCode 带缓存：第二次不调 probe
	resetGeoip()
	calls := 0
	probeCountryCodeFunc = func() string { calls++; return "US" }
	if got := hostCountryCode(); got != "US" {
		t.Errorf("hostCountryCode 应为 US，实际 %q", got)
	}
	if got := hostCountryCode(); got != "US" || calls != 1 {
		t.Errorf("第二次应走缓存（probe 只调 1 次），实际 got=%q calls=%d", got, calls)
	}
}
