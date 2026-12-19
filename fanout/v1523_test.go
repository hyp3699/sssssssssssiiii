package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v1.5.23：外部审计核实属实的 6 条（P1-1、P1-3、P1-4、P1-5、P2-1、P2-2，
// P1-2 用户要求排除）的回归测试。

// ---------- P1-1：Snell 配置与链接用同一个 psk 字符串 ----------

func TestV1523SnellConfigAndLinkSamePSK(t *testing.T) {
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default"}, 1, 35423)
	if err != nil {
		t.Fatalf("建 Snell 入站失败: %v", err)
	}
	ib := firstInbound(doc)
	psk := str(ib["psk"])
	if psk == "" {
		t.Fatal("入站配置里没有 psk")
	}
	// 配置里的 psk 本身就是 base64url（v1.5.23），不再是标准 base64。
	if strings.ContainsAny(psk, "+/=") {
		t.Fatalf("配置里的 psk 应为 base64url，不应含 +、/、=：%q", psk)
	}
	raw, err := base64.RawURLEncoding.DecodeString(psk)
	if err != nil || len(raw) != 32 {
		t.Fatalf("配置里的 psk 应解出 32 字节：%q err=%v", psk, err)
	}
	if user.Password != psk {
		t.Fatalf("合成用户的 Password 应与配置 psk 一致：%q vs %q", user.Password, psk)
	}
	n := describeNode("snell-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("Snell 链接应为 1 条，实际 %v", links)
	}
	// 链接里的 psk 与配置里的 psk 是同一个字符串（sing-box 把 psk 当原样
	// 字符串做密钥，两边不一致就报 cipher 认证失败）。
	if !strings.Contains(links[0], "snell://"+psk+"@") {
		t.Fatalf("链接里的 psk 应与配置 psk 完全一致：%s", links[0])
	}
	u, err := url.Parse(links[0])
	if err != nil || u.Port() != "35423" || u.User == nil || u.User.Username() != psk {
		t.Fatalf("链接解析不对：%v port=%q user=%v", err, u.Port(), u.User)
	}
}

// TestV1523SnellOldConfigHealedOnLoad：老入站（v1.5.21/22 建的，配置里是
// 标准 base64、链接也是标准 base64），面板加载时配置与链接一起迁成
// base64url，且两边保持同一个字符串。
func TestV1523SnellOldConfigHealedOnLoad(t *testing.T) {
	lp, _ := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default"})
	if err != nil {
		t.Fatalf("建 Snell 入站失败: %v", err)
	}
	// 模拟老版本：配置与链接里的 psk 都还原成标准 base64。
	doc, err := readNodeDoc(n.File)
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	urlPSK := str(ib["psk"])
	raw, err := base64.RawURLEncoding.DecodeString(urlPSK)
	if err != nil {
		t.Fatalf("新建的 psk 应为 base64url：%q", urlPSK)
	}
	oldPSK := base64.StdEncoding.EncodeToString(raw)
	ib["psk"] = oldPSK
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, n.File, string(blob))
	linkFile := filepath.Join(lp.URLDir, n.File[:len(n.File)-len(".json")]+".txt")
	oldLine := fmt.Sprintf("snell://%s@203.0.113.9:%d?version=6&mode=default#x", oldPSK, n.Port)
	if err := os.WriteFile(linkFile, []byte(oldLine+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// 面板加载节点列表（走 fillNodeRuntime 自愈 + 配置迁移）。
	if _, _, err := loadNode(n.File); err != nil {
		t.Fatalf("loadNode 失败: %v", err)
	}
	// 配置里的 psk 已迁成 base64url。
	doc2, err := readNodeDoc(n.File)
	if err != nil {
		t.Fatal(err)
	}
	if got := str(firstInbound(doc2)["psk"]); got != urlPSK {
		t.Fatalf("配置里的 psk 没迁成 base64url：实际 %q，期望 %q", got, urlPSK)
	}
	// 链接也已迁成 base64url，且与配置是同一个字符串。
	fixed, err := os.ReadFile(linkFile)
	if err != nil {
		t.Fatal(err)
	}
	fixedLine := strings.TrimSpace(string(fixed))
	if !strings.Contains(fixedLine, "snell://"+urlPSK+"@") {
		t.Fatalf("链接没迁成 base64url：%s", fixedLine)
	}
	if u, err := url.Parse(fixedLine); err != nil || u.Port() == "" || u.User == nil || u.User.Username() != urlPSK {
		t.Fatalf("迁后的链接解析不对：%v", err)
	}
}

// ---------- P1-5：SS / ShadowTLS 换凭据 ----------

func writeSSNodeForTest(t *testing.T, lp panelLayout) (*node, string) {
	t.Helper()
	doc, user, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowsocks", Port: 20002, Security: "aes-256-gcm"}, 1, 20002)
	if err != nil {
		t.Fatalf("建 SS 入站失败: %v", err)
	}
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "shadowsocks-1.json", string(blob))
	n := describeNode("shadowsocks-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("SS 链接应为 1 条，实际 %v", links)
	}
	if err := os.WriteFile(filepath.Join(lp.URLDir, "shadowsocks-1.txt"), []byte(links[0]+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return n, user.Password
}

func TestV1523RotateSSUpdatesTopPasswordAndLink(t *testing.T) {
	lp, _ := setupPanel(t)
	_, oldPW := writeSSNodeForTest(t, lp)
	newVal, err := rotateNodeCred("shadowsocks-1.json", "shadowsocks-user1", "NewPass123456")
	if err != nil {
		t.Fatalf("轮换 SS 凭据失败: %v", err)
	}
	if newVal != "NewPass123456" {
		t.Fatalf("轮换返回值应为新口令，实际 %q", newVal)
	}
	doc, err := readNodeDoc("shadowsocks-1.json")
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	// 顶层 password 与 users[] 口令都要是新的。
	if str(ib["password"]) != newVal {
		t.Errorf("顶层 password 没换：%q", str(ib["password"]))
	}
	users := inboundUserMaps(ib)
	if len(users) != 1 || str(users[0]["password"]) != newVal {
		t.Errorf("users[] 口令没换：%+v", users)
	}
	// 链接文件里的口令也是新的（解出来应为 method:新口令）。
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "shadowsocks-1.txt"))
	line := strings.TrimSpace(string(blob))
	sl := splitShareLink(line)
	if sl == nil || sl.Scheme != "ss" {
		t.Fatalf("链接文件不是 ss 链接：%s", line)
	}
	raw, err := decodeSSUserinfo(sl.Userinfo)
	if err != nil {
		t.Fatalf("链接 userinfo 解不出来：%v", err)
	}
	if raw != "aes-256-gcm:NewPass123456" {
		t.Errorf("链接里的口令没换：解出来是 %q", raw)
	}
	if raw == "aes-256-gcm:"+oldPW {
		t.Errorf("链接里还留着旧口令：%q", raw)
	}
	// 订阅刷新后用户行口令也不应是双重 base64（见 TestV1523ApplyUserCredSSNoDoubleBase64）。
}

func TestV1523RotateShadowTLSUpdatesTopPasswordAndLink(t *testing.T) {
	lp, _ := setupPanel(t)
	doc, user, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowtls", Port: 20003, Security: "v2", Handshake: "www.bing.com"}, 1, 20003)
	if err != nil {
		t.Fatalf("建 ShadowTLS 入站失败: %v", err)
	}
	oldPW := user.Password
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "shadowtls-1.json", string(blob))
	n := describeNode("shadowtls-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("ShadowTLS 链接应为 1 条，实际 %v", links)
	}
	if err := os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(links[0]+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	newVal, err := rotateNodeCred("shadowtls-1.json", "shadowtls-user1", "NewPass123456")
	if err != nil {
		t.Fatalf("轮换 ShadowTLS 凭据失败: %v", err)
	}
	doc2, err := readNodeDoc("shadowtls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc2)
	if str(ib["password"]) != newVal {
		t.Errorf("顶层 password 没换：%q", str(ib["password"]))
	}
	users := inboundUserMaps(ib)
	if len(users) != 1 || str(users[0]["password"]) != newVal {
		t.Errorf("users[] 口令没换：%+v", users)
	}
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"))
	line := strings.TrimSpace(string(linkBlob))
	if !strings.HasPrefix(line, "shadowtls://NewPass123456@") {
		t.Errorf("链接里的口令没换：%s", line)
	}
	if strings.Contains(line, oldPW) {
		t.Errorf("链接里还留着旧口令：%s", line)
	}
}

func TestV1523ApplyUserCredSSNoDoubleBase64(t *testing.T) {
	// 订阅刷新时 applyUserCred(src=入站当前链接, userLine=用户旧链接)：
	// 两边 userinfo 都是 base64(method:密码)，结果必须是一次 base64，
	// 不能把 base64 串再当明文密码编一次（双重 base64）。
	mk := func(pw string) string {
		return "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:"+pw)) + "@203.0.113.9:20002#x"
	}
	// 旧口令与新口令不同：结果应为 method:新口令。
	out := applyUserCred(mk("OldPass123"), mk("NewPass456"), "uuid-1")
	sl := splitShareLink(out)
	if sl == nil {
		t.Fatalf("结果解析失败：%s", out)
	}
	raw, err := decodeSSUserinfo(sl.Userinfo)
	if err != nil {
		t.Fatalf("结果 userinfo 解不出来：%v", err)
	}
	if raw != "aes-256-gcm:NewPass456" {
		t.Errorf("订阅刷新后口令应为 NewPass456，实际解出来是 %q（双重 base64？）", raw)
	}
	// 口令相同：结果与原来一致，不应变坏。
	out2 := applyUserCred(mk("SamePass789"), mk("SamePass789"), "uuid-1")
	raw2, err := decodeSSUserinfo(splitShareLink(out2).Userinfo)
	if err != nil || raw2 != "aes-256-gcm:SamePass789" {
		t.Errorf("口令相同时刷新不应改坏：%q err=%v", raw2, err)
	}
}

func TestV1523RewriteCredSSAndShadowTLS(t *testing.T) {
	ssOld := "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:OldPass123")) + "@203.0.113.9:20002#x"
	out := rewriteCredInText(ssOld+"\n", "OldPass123", "NewPass456", map[string]any{})
	raw, err := decodeSSUserinfo(splitShareLink(strings.TrimSpace(out)).Userinfo)
	if err != nil || raw != "aes-256-gcm:NewPass456" {
		t.Errorf("ss 链接轮换后口令应为 NewPass456，实际 %q err=%v", raw, err)
	}
	// 口令对不上时不乱改。
	out2 := rewriteCredInText(ssOld+"\n", "WrongOld", "NewPass456", map[string]any{})
	if strings.TrimSpace(out2) != ssOld {
		t.Errorf("旧口令对不上时不应改动：%s", out2)
	}
	stOld := "shadowtls://OldPass123@203.0.113.9:20003?version=2&sni=www.bing.com#x"
	out3 := rewriteCredInText(stOld+"\n", "OldPass123", "NewPass456", map[string]any{})
	if !strings.HasPrefix(strings.TrimSpace(out3), "shadowtls://NewPass456@") {
		t.Errorf("shadowtls 链接轮换后口令应为 NewPass456，实际 %s", out3)
	}
}

// ---------- P1-3：NaiveProxy / SOCKS5 去掉 name ----------

func TestV1523Socks5NaiveNoNameField(t *testing.T) {
	lp, _ := setupPanel(t)
	// naiveproxy 建入站要域名证书（TLS 必配），先放一张假证书。
	setupFakeDomainCert(t, lp)
	// 新建：users 里没有 name 字段，只留 username + password。
	specs := map[string]nodeCreateSpec{
		"socks5":     {Kind: "socks5", Port: 20010},
		"naiveproxy": {Kind: "naiveproxy", Port: 20011, SNI: "example.com", Domain: "example.com"},
	}
	for _, kind := range []string{"socks5", "naiveproxy"} {
		doc, _, err := buildInboundDoc(specs[kind], 1, specs[kind].Port)
		if err != nil {
			t.Fatalf("建 %s 失败: %v", kind, err)
		}
		ib := firstInbound(doc)
		users, _ := ib["users"].([]any)
		if len(users) == 0 {
			t.Fatalf("%s 没有用户", kind)
		}
		for _, u := range users {
			m := obj(u)
			if _, has := m["name"]; has {
				t.Errorf("%s 的用户不应带 name 字段：%+v", kind, m)
			}
			if str(m["username"]) == "" || str(m["password"]) == "" {
				t.Errorf("%s 的用户应有 username + password：%+v", kind, m)
			}
		}
	}
	// 占位用户：socks 不补（空 users 能起），naive 补无 name 的
	//（username "tttttt"，不能写 name）。
	socksDoc, _, _ := buildInboundDoc(nodeCreateSpec{Kind: "socks5", Port: 20010}, 1, 20010)
	socksIB := firstInbound(socksDoc)
	if len(socksIB["users"].([]any)) != 1 {
		t.Errorf("socks 不应补占位用户，实际 %d 个用户", len(socksIB["users"].([]any)))
	}
	naiveDoc, _, _ := buildInboundDoc(nodeCreateSpec{Kind: "naiveproxy", Port: 20011, SNI: "example.com", Domain: "example.com"}, 1, 20011)
	naiveIB := firstInbound(naiveDoc)
	naiveUsers, _ := naiveIB["users"].([]any)
	if len(naiveUsers) != 2 {
		t.Fatalf("naive 应有 1 真实用户 + 1 占位用户，实际 %d 个", len(naiveUsers))
	}
	ph := obj(naiveUsers[1])
	if _, has := ph["name"]; has {
		t.Errorf("naive 占位用户不应带 name 字段：%+v", ph)
	}
	if str(ph["username"]) != placeholderUser {
		t.Errorf("naive 占位用户 username 应为 %q，实际 %+v", placeholderUser, ph)
	}
	// 读回：显示名回落到 username（登录账号），限速键与 auth_user 一致。
	n := describeNode("socks5-1.json", socksDoc)
	if len(n.Users) != 1 || n.Users[0].Name != n.Users[0].Username || n.Users[0].Name == "" {
		t.Errorf("socks5 读回显示名应为 username：%+v", n.Users)
	}
	// 加用户：socks / naive 不写 name 字段。
	for _, kind := range []string{"socks", "naive"} {
		ib := map[string]any{"type": kind, "users": []any{map[string]any{"username": "u123456789012345", "password": "p123456789012345"}}}
		if err := addUserToInbound(ib, "alice", "uuid-alice"); err != nil {
			t.Fatalf("%s 加用户失败: %v", kind, err)
		}
		added := obj(ib["users"].([]any)[1])
		if _, has := added["name"]; has {
			t.Errorf("%s 加用户不应写 name 字段：%+v", kind, added)
		}
		if str(added["username"]) != "alice" {
			t.Errorf("%s 新用户 username 应为 alice：%+v", kind, added)
		}
	}
}

// TestV1523Socks5NaiveOldConfigHealedOnLoad：老格式配置（users 带 name、
// 有 name 占位用户），面板加载时迁移成新格式：strip name；socks 的占位
// 用户直接删（空 users 能起），naive 的占位用户换成无 name 的
// （username "tttttt"，naive 空 users 起不来）。
func TestV1523Socks5NaiveOldConfigHealedOnLoad(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "socks5-1.json", `{"inbounds":[{"type":"socks","tag":"socks-1","listen":"::","listen_port":23459,
      "users":[{"name":"socks1","username":"su1234567890123","password":"pw12345678901234567890"},
               {"name":"tttttt","username":"tabc123","password":"ph12345678901234567890"}]}]}`)
	writeTestNode(t, lp, "naiveproxy-1.json", `{"inbounds":[{"type":"naive","tag":"naive-1","listen":"::","listen_port":24443,
      "users":[{"name":"naive1","username":"nu12345678901234","password":"nu12345678901234"},
               {"name":"tttttt","username":"tabc123","password":"ph12345678901234567890"}],
      "tls":{"enabled":true,"certificate_path":"/nonexistent/cert.pem","key_path":"/nonexistent/key.pem"}}]}`)
	if _, _, err := loadNode("socks5-1.json"); err != nil {
		t.Fatalf("loadNode socks5 失败: %v", err)
	}
	doc, _ := readNodeDoc("socks5-1.json")
	users, _ := firstInbound(doc)["users"].([]any)
	if len(users) != 1 {
		t.Fatalf("socks 迁移后应只剩 1 个真实用户（占位用户删掉），实际 %d 个：%v", len(users), users)
	}
	if _, has := obj(users[0])["name"]; has {
		t.Errorf("socks 迁移后用户不应带 name：%v", users[0])
	}
	if str(obj(users[0])["username"]) != "su1234567890123" {
		t.Errorf("socks 迁移后 username 不对：%v", users[0])
	}
	if _, _, err := loadNode("naiveproxy-1.json"); err != nil {
		t.Fatalf("loadNode naive 失败: %v", err)
	}
	doc2, _ := readNodeDoc("naiveproxy-1.json")
	users2, _ := firstInbound(doc2)["users"].([]any)
	if len(users2) != 2 {
		t.Fatalf("naive 迁移后应有 1 真实用户 + 1 无 name 占位用户，实际 %d 个：%v", len(users2), users2)
	}
	if _, has := obj(users2[0])["name"]; has {
		t.Errorf("naive 迁移后真实用户不应带 name：%v", users2[0])
	}
	ph := obj(users2[1])
	if _, has := ph["name"]; has {
		t.Errorf("naive 迁移后占位用户不应带 name：%v", ph)
	}
	if str(ph["username"]) != placeholderUser {
		t.Errorf("naive 迁移后占位用户 username 应为 %q：%v", placeholderUser, ph)
	}
}

// TestV1523Socks5NaiveRealCheck：真实 sing-box check 跑去 name 后的
// socks5 / naive 配置（FANOUT_SINGBOX_BIN 未设时跳过）。
func TestV1523Socks5NaiveRealCheck(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp)
	specs := map[string]nodeCreateSpec{
		"socks5":     {Kind: "socks5", Port: 20010},
		"naiveproxy": {Kind: "naiveproxy", Port: 20011, SNI: "example.com", Domain: "example.com"},
	}
	for _, kind := range []string{"socks5", "naiveproxy"} {
		doc, _, err := buildInboundDoc(specs[kind], 1, specs[kind].Port)
		if err != nil {
			t.Fatalf("建 %s 失败: %v", kind, err)
		}
		checkInboundWithRealBin(t, firstInbound(doc))
	}
}

// ---------- P1-4：续期自签证书重建链接 ----------

func TestV1523RenewCertRebuildsNodeLinks(t *testing.T) {
	lp, _ := setupPanel(t)
	certPEM, keyPEM := makeTestCert(t, "self.example.com")
	writeTestCertDir(t, lp, "self.example.com", certPEM, keyPEM)
	c, k := certPathsFor("self.example.com")
	hy2Doc := fmt.Sprintf(`{"inbounds":[{"type":"hysteria2","tag":"hysteria2-1","listen":"::","listen_port":23456,
      "users":[{"name":"hysteria2-user1","password":"pw123456"}],
      "tls":{"enabled":true,"alpn":["h3"],"certificate_path":%q,"key_path":%q}}]}`, c, k)
	writeTestNode(t, lp, "hysteria2-1.json", hy2Doc)
	n, _, err := loadNode("hysteria2-1.json")
	if err != nil {
		t.Fatalf("loadNode 失败: %v", err)
	}
	links := buildNodeLinks(n, n.Users[0], nil)
	if len(links) != 1 || !strings.Contains(links[0], "pinSHA256=") {
		t.Fatalf("hy2 自签链接应带 pinSHA256：%v", links)
	}
	linkFile := filepath.Join(lp.URLDir, "hysteria2-1.txt")
	if err := os.WriteFile(linkFile, []byte(links[0]+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	oldPin := pinFromLink(t, links[0])
	if _, _, _, err := renewCert("self.example.com", ""); err != nil {
		t.Fatalf("续期失败: %v", err)
	}
	// 链接文件里的 pin 已换成新证书的指纹，旧指纹不在了。
	blob, _ := os.ReadFile(linkFile)
	newLine := strings.TrimSpace(string(blob))
	newPin := pinFromLink(t, newLine)
	if newPin == oldPin {
		t.Fatalf("续期后链接里的 pinSHA256 没变：%s", newPin)
	}
	want := certFingerprints(c).PinSHA256
	if newPin != want {
		t.Errorf("链接里的 pin 应为新证书指纹 %q，实际 %q", want, newPin)
	}
	// 续期后重建的入站配置本身必须能过真实 sing-box check（新证书路径真实存在）。
	doc2, err := readNodeDoc("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	checkInboundWithRealBin(t, firstInbound(doc2))
}

func pinFromLink(t *testing.T, line string) string {
	t.Helper()
	i := strings.Index(line, "pinSHA256=")
	if i < 0 {
		t.Fatalf("链接里没有 pinSHA256：%s", line)
	}
	rest := line[i+len("pinSHA256="):]
	if j := strings.IndexAny(rest, "&#"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// ---------- P2-1：添加用户 dry-run，不留孤儿用户 ----------

func TestV1523AddSubscriberSnellDryRun(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?ed=2048&encryption=none&security=tls&sni=node.example.com&type=ws&path=/abcd-ws?ed=2048#x\n"), 0644)
	snellDoc, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default"}, 1, 21301)
	if err != nil {
		t.Fatalf("建 Snell 入站失败: %v", err)
	}
	blob, _ := json.Marshal(snellDoc)
	writeTestNode(t, lp, "snell-1.json", string(blob))

	// vless + snell 一起加用户：Snell 加不了人，应整体拒绝。
	_, err = addSubscriber(subAddRequest{Name: "alice", Files: []string{"vless-ws-1.json", "snell-1.json"}})
	if err == nil || !strings.Contains(err.Error(), "Snell") {
		t.Fatalf("含 Snell 时添加用户应报 Snell 相关错误，实际 %v", err)
	}
	// 前面入站（vless）里不应留下孤儿用户。
	doc, _ := readNodeDoc("vless-ws-1.json")
	users := inboundUserMaps(firstInbound(doc))
	if len(users) != 1 {
		t.Errorf("dry-run 失败后 vless 入站不应多用户，实际 %+v", users)
	}
	// 用户目录也不应建出来。
	if pathExists(filepath.Join(lp.URLDir, "alice")) {
		t.Error("dry-run 失败后不应建出用户目录")
	}
}

// ---------- P2-2：防火墙 custom 空列表直接报错 ----------

func TestV1523ValidateIPModeEmptyCustom(t *testing.T) {
	if err := validateIPMode("custom", nil, nil); err == nil {
		t.Error("custom 模式 IP 列表为空应该报错")
	}
	if err := validateIPMode("custom", []string{}, nil); err == nil {
		t.Error("custom 模式 IP 列表为空应该报错")
	}
	if err := validateIPMode("custom", []string{"1.2.3.4"}, nil); err != nil {
		t.Errorf("custom 模式填了 IP 不该报错: %v", err)
	}
	// “放行全部”模式不受影响。
	if err := validateIPMode("none", nil, nil); err != nil {
		t.Errorf("none 模式不该报错: %v", err)
	}
}

// ---------- 联通实测：真实 sing-box 服务端 + 客户端，curl 经代理 ----------
// 只在 FANOUT_SINGBOX_BIN 指向 sing-box 二进制时运行（与 TestV1523Socks5NaiveRealCheck 同款）。

func v1523LiveBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("FANOUT_SINGBOX_BIN")
	if bin == "" {
		t.Skip("没设 FANOUT_SINGBOX_BIN，跳过真实 sing-box 联通实测")
	}
	return bin
}

func v1523FreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// v1523RunConfig 把面板生成的一个入站包成可 run 的最小配置（direct 出站 + final）。
func v1523RunConfig(ib map[string]any) map[string]any {
	return map[string]any{
		"log":      map[string]any{"level": "error"},
		"inbounds": []any{ib},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "direct"},
	}
}

// v1523StartRun 写配置、check、启动 sing-box run，等 mixed/监听端口能连上才返回 stop。
func v1523StartRun(t *testing.T, bin string, cfg map[string]any, waitPort int) func() {
	t.Helper()
	dir := t.TempDir()
	blob, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, blob, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", cfgPath).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check 失败：%s", out)
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout = nil
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动 sing-box 失败: %v", err)
	}
	stop := func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	t.Cleanup(stop)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", waitPort), 300*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return stop
		}
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			t.Fatalf("sing-box 提前退出：%s", errBuf.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("sing-box %d 端口 15 秒没起来：%s", waitPort, errBuf.String())
	return stop
}

// v1523HTTPViaMixed 经客户端 mixed 代理 GET 目标站，返回 body（失败返回 error）。
func v1523HTTPViaMixed(mixedPort int, target string) (string, error) {
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort))
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return string(body), nil
}

// v1523ClientConfig 拼一个 mixed 入站 + 指定出站的客户端配置，
// 目标站端口的流量走 proxy，其余走 direct。
func v1523ClientConfig(mixedPort, targetPort int, proxyOutbound map[string]any) map[string]any {
	return map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{
			map[string]any{"type": "mixed", "tag": "mix", "listen": "127.0.0.1", "listen_port": mixedPort},
		},
		"outbounds": []any{
			proxyOutbound,
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"outbound": "proxy", "port": []any{targetPort}},
			},
			"final": "direct",
		},
	}
}

// TestV1523SnellLiveConnect：面板建的 Snell v6 入站，
// 服务端配置与链接里的 psk 是同一个 base64url 字符串，
// 客户端用链接里的 psk 必须连通；用旧标准 base64 psk 必须连不上
// （阴性对照：证明这个测试能抓到 v1.5.21 那个“两边不一致就 cipher 认证失败”的 bug）。
func TestV1523SnellLiveConnect(t *testing.T) {
	bin := v1523LiveBin(t)
	srvPort := v1523FreePort(t)
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default"}, 1, srvPort)
	if err != nil {
		t.Fatalf("建 Snell 入站失败: %v", err)
	}
	n := describeNode("snell-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("Snell 链接应为 1 条，实际 %v", links)
	}
	u, err := url.Parse(links[0])
	if err != nil || u.User == nil {
		t.Fatalf("Snell 链接解析失败: %v", err)
	}
	psk := u.User.Username()
	v1523StartRun(t, bin, v1523RunConfig(firstInbound(doc)), srvPort)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("SNELL-OK"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	targetPort := 0
	_, _ = fmt.Sscanf(tu.Port(), "%d", &targetPort)

	mixedPort := v1523FreePort(t)
	cli := v1523ClientConfig(mixedPort, targetPort, map[string]any{
		"type": "snell", "tag": "proxy", "server": "127.0.0.1", "server_port": srvPort,
		"version": 6, "psk": psk, "mode": "default",
	})
	v1523StartRun(t, bin, cli, mixedPort)
	body, err := v1523HTTPViaMixed(mixedPort, target.URL)
	if err != nil || body != "SNELL-OK" {
		t.Fatalf("Snell 联通失败：body=%q err=%v", body, err)
	}

	// 阴性对照：客户端用旧标准 base64 的 psk（v1.5.21 链接改 base64url 之前服务端用的格式），
	// 与服务端 base64url 不一致，必须连不上。
	raw, err := base64.RawURLEncoding.DecodeString(psk)
	if err != nil {
		t.Fatal(err)
	}
	stdPSK := base64.StdEncoding.EncodeToString(raw)
	mixedPort2 := v1523FreePort(t)
	cli2 := v1523ClientConfig(mixedPort2, targetPort, map[string]any{
		"type": "snell", "tag": "proxy", "server": "127.0.0.1", "server_port": srvPort,
		"version": 6, "psk": stdPSK, "mode": "default",
	})
	v1523StartRun(t, bin, cli2, mixedPort2)
	if body, err := v1523HTTPViaMixed(mixedPort2, target.URL); err == nil && body == "SNELL-OK" {
		t.Fatalf("阴性对照失败：标准 base64 psk 居然也连通了")
	}
}

// TestV1523SSRotateLiveConnect：面板轮换 SS 凭据后，
// 新口令能连、旧口令连不上（轮换前链接与顶层 password 都已是新口令）。
func TestV1523SSRotateLiveConnect(t *testing.T) {
	bin := v1523LiveBin(t)
	lp, _ := setupPanel(t)
	_, oldPW := writeSSNodeForTest(t, lp)
	newPW := "NewPass123456"
	if _, err := rotateNodeCred("shadowsocks-1.json", "shadowsocks-user1", newPW); err != nil {
		t.Fatalf("轮换 SS 凭据失败: %v", err)
	}
	doc, err := readNodeDoc("shadowsocks-1.json")
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	srvPort := 0
	if p, ok := ib["listen_port"].(float64); ok {
		srvPort = int(p)
	} else if p, ok := ib["listen_port"].(int); ok {
		srvPort = p
	}
	if srvPort == 0 {
		t.Fatal("读不到 SS 入站端口")
	}
	v1523StartRun(t, bin, v1523RunConfig(ib), srvPort)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("SS-OK"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	targetPort := 0
	_, _ = fmt.Sscanf(tu.Port(), "%d", &targetPort)

	method := str(ib["method"])
	mkClient := func(pw string) (int, func()) {
		mixedPort := v1523FreePort(t)
		cli := v1523ClientConfig(mixedPort, targetPort, map[string]any{
			"type": "shadowsocks", "tag": "proxy", "server": "127.0.0.1", "server_port": srvPort,
			"method": method, "password": pw,
		})
		return mixedPort, v1523StartRun(t, bin, cli, mixedPort)
	}
	newMixed, _ := mkClient(newPW)
	if body, err := v1523HTTPViaMixed(newMixed, target.URL); err != nil || body != "SS-OK" {
		t.Fatalf("轮换后新口令连不上：body=%q err=%v", body, err)
	}
	oldMixed, _ := mkClient(oldPW)
	if body, err := v1523HTTPViaMixed(oldMixed, target.URL); err == nil && body == "SS-OK" {
		t.Fatalf("轮换后旧口令居然还能连")
	}
}

// TestV1523ShadowTLSRotateLiveConnect：面板轮换 ShadowTLS v3 凭据后，
// 新口令能连（握手走真实 www.bing.com:443）、旧口令连不上。
//
// 注意：这里必须用 detour 拓扑——ShadowTLS 出站是个纯传输包装，
// Dial 时根本不发目标地址（sing-box 源码 protocol/shadowtls/outbound.go 的
// DialContext 只返回一条“干净”连接）；裸 ShadowTLS 入站收到的目标地址
// 永远是 :0，direct 出站报 invalid address，裸连永远走不通。
// 这与轮换无关：补丁版与官方版 sing-box 1.14.7、v2/v3 都复现了 :0；
// 而 ShadowTLS 入站 detour 到内层 SS 入站、客户端 SS 出站 detour 到
// ShadowTLS 出站时，新口令实测能通。所以本测试用 detour 拓扑验证
// “轮换后的口令在传输层真实可用”，裸入站本身连不上是面板设计问题
// （ShadowTLS 节点缺内层协议），不在 v1.5.23 轮换修复的范围内，
// 需 huang 另定设计（给 ShadowTLS 配内层 SS）才能让节点独立可用。
func TestV1523ShadowTLSRotateLiveConnect(t *testing.T) {
	bin := v1523LiveBin(t)
	lp, _ := setupPanel(t)
	srvPort := v1523FreePort(t)
	doc, user, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowtls", Port: srvPort, Security: "v3", Handshake: "www.bing.com"}, 1, srvPort)
	if err != nil {
		t.Fatalf("建 ShadowTLS 入站失败: %v", err)
	}
	oldPW := user.Password
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "shadowtls-1.json", string(blob))
	n := describeNode("shadowtls-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("ShadowTLS 链接应为 1 条，实际 %v", links)
	}
	if err := os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(links[0]+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	newPW := "NewPass123456"
	if _, err := rotateNodeCred("shadowtls-1.json", "shadowtls-user1", newPW); err != nil {
		t.Fatalf("轮换 ShadowTLS 凭据失败: %v", err)
	}
	doc2, err := readNodeDoc("shadowtls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	// 服务端：面板生成的 ShadowTLS 入站（已是新口令）detour 到内层 SS 入站。
	ib := firstInbound(doc2)
	ib["detour"] = "ss-in"
	innerPort := v1523FreePort(t)
	innerPW := "InnerSSPass123456"
	srvCfg := map[string]any{
		"log": map[string]any{"level": "error"},
		"inbounds": []any{ib, map[string]any{
			"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "listen_port": innerPort,
			"method": "aes-256-gcm", "password": innerPW,
		}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	}
	v1523StartRun(t, bin, srvCfg, srvPort)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ST-OK"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	targetPort := 0
	_, _ = fmt.Sscanf(tu.Port(), "%d", &targetPort)

	// 客户端：mixed → SS 出站（detour 到 ShadowTLS 出站），目标端口走 proxy。
	mkClient := func(pw string) int {
		mixedPort := v1523FreePort(t)
		cli := map[string]any{
			"log": map[string]any{"level": "error"},
			"inbounds": []any{
				map[string]any{"type": "mixed", "tag": "mix", "listen": "127.0.0.1", "listen_port": mixedPort},
			},
			"outbounds": []any{
				map[string]any{"type": "shadowsocks", "tag": "proxy", "server": "127.0.0.1", "server_port": innerPort,
					"method": "aes-256-gcm", "password": innerPW, "detour": "st-out"},
				map[string]any{"type": "shadowtls", "tag": "st-out", "server": "127.0.0.1", "server_port": srvPort,
					"version": 3, "password": pw,
					"tls": map[string]any{"enabled": true, "server_name": "www.bing.com"}},
				map[string]any{"type": "direct", "tag": "direct"},
			},
			"route": map[string]any{
				"rules": []any{map[string]any{"outbound": "proxy", "port": []any{targetPort}}},
				"final": "direct",
			},
		}
		v1523StartRun(t, bin, cli, mixedPort)
		return mixedPort
	}
	newMixed := mkClient(newPW)
	if body, err := v1523HTTPViaMixed(newMixed, target.URL); err != nil || body != "ST-OK" {
		t.Fatalf("轮换后新口令连不上：body=%q err=%v", body, err)
	}
	oldMixed := mkClient(oldPW)
	if body, err := v1523HTTPViaMixed(oldMixed, target.URL); err == nil && body == "ST-OK" {
		t.Fatalf("轮换后旧口令居然还能连")
	}
}

// TestV1523AllCombosRealCheck：v1.5.23 全量组合回归——legalCombos 里的 73 种
// 合法组合逐个 buildInboundDoc，再用真实 sing-box（带 XHTTP 补丁）逐个 check。
// P1-3 只改了 socks5/naive 的 users[]，其余组合代码未变，但仍全量跑一遍确认
// 没有波及；socks5/naive 在其中（去 name 后必须 check 通过）。
// 没设 FANOUT_SINGBOX_BIN 时只断言能建出 doc，跳过 check。
func TestV1523AllCombosRealCheck(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp)
	for _, c := range legalCombos {
		c := c
		t.Run(c.proto+"-"+c.transport+"-"+c.security, func(t *testing.T) {
			sp := nodeCreateSpec{
				Protocol: c.proto, Transport: c.transport, Security: c.security,
				Port: 20001, Domain: "example.com", SNI: "example.com",
				Handshake: "www.bing.com",
			}
			doc, _, err := buildInboundDoc(sp, 1, 20001)
			if err != nil {
				t.Fatalf("buildInboundDoc 报错：%v", err)
			}
			if c.proto == "wireguard" {
				// WireGuard 是 endpoint，不是 inbounds[]。
				ep := endpointOf(doc)
				if ep == nil {
					t.Fatal("没有 endpoint")
				}
				checkEndpointWithRealBin(t, ep)
				return
			}
			ib := firstInbound(doc)
			if ib == nil {
				t.Fatal("没有入站")
			}
			checkInboundWithRealBin(t, ib)
		})
	}
}

// TestV1523Socks5NaiveLimitKeyIsLoginName：P1-3 去 name 后的限速键验证。
// socks5/naive 入站去掉了 users[] 里的 name，只留 username+password；
// 面板限速的键来自 inboundUserNames（先读 name、没有才回落 username），
// 所以去 name 前限速键是显示名、和 sing-box 的 auth_user（登录账号）对不上，
// 限速大概率本来就没匹配上；去 name 后键回落到 username，与登录账号一致。
// 本测试用真实 speed_limit_sync.py + 真实 sing-box check 验证：
// 给该用户设限速后，生成的 00-limiter.json 里 route 规则的 auth_user 与
// limiter users 里的 name 都是登录账号，且整个配置目录能过 sing-box check。
func TestV1523Socks5NaiveLimitKeyIsLoginName(t *testing.T) {
	bin := v1523LiveBin(t)
	lp, _ := setupPanel(t)
	setupFakeDomainCert(t, lp) // naive 是 domain 类 TLS，要一张 example.com 证书
	for _, proto := range []string{"socks5", "naive"} {
		proto := proto
		t.Run(proto, func(t *testing.T) {
			doc, _, err := buildInboundDoc(nodeCreateSpec{Protocol: proto, Transport: "native", Security: map[string]string{"socks5": "none", "naive": "tls"}[proto], Domain: "example.com"}, 1, 20001)
			if err != nil {
				t.Fatalf("建 %s 入站失败: %v", proto, err)
			}
			ib := firstInbound(doc)
			users := inboundUserMaps(ib)
			if len(users) != 1 {
				t.Fatalf("%s users 数量 = %d，想要 1", proto, len(users))
			}
			if _, hasName := users[0]["name"]; hasName {
				t.Fatalf("%s users[0] 还有 name 字段：%v", proto, users[0])
			}
			loginName := str(users[0]["username"])
			if loginName == "" {
				t.Fatalf("%s users[0] 没有 username：%v", proto, users[0])
			}
			if str(users[0]["password"]) == "" {
				t.Fatalf("%s users[0] 没有 password", proto)
			}
			// 面板用户列表显示的必须是登录账号（回落到 username），不是显示名。
			names := inboundUserNames(ib)
			if len(names) != 1 || names[0] != loginName {
				t.Fatalf("inboundUserNames = %v，想要 [%s]", names, loginName)
			}
			// 模拟面板给该用户设限速：speed_limits.json 按登录账号存。
			dir := t.TempDir()
			confDir := filepath.Join(dir, "conf")
			if err := os.MkdirAll(confDir, 0755); err != nil {
				t.Fatal(err)
			}
			store := filepath.Join(dir, "speed_limits.json")
			blob, _ := json.Marshal(map[string]any{"users": map[string]any{
				loginName: map[string]any{"speed": "10MB", "mode": "bidirectional"},
			}})
			if err := os.WriteFile(store, blob, 0600); err != nil {
				t.Fatal(err)
			}
			// 配置目录里放一条带 direct 出站的最小配置，供同步脚本复制分流规则与 check。
			base, _ := json.Marshal(map[string]any{
				"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
				"route":     map[string]any{"final": "direct"},
			})
			if err := os.WriteFile(filepath.Join(confDir, "config.json"), base, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("python3", "speed_limit_sync.py")
			cmd.Dir = "."
			cmd.Env = append(os.Environ(),
				"SB_CONF_DIR="+confDir, "SB_SPEED_STORE="+store, "SB_BIN="+bin)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("speed_limit_sync.py 失败：%s", out)
			}
			limBlob, err := os.ReadFile(filepath.Join(confDir, "00-limiter.json"))
			if err != nil {
				t.Fatalf("没生成 00-limiter.json：%v", err)
			}
			var lim map[string]any
			if err := json.Unmarshal(limBlob, &lim); err != nil {
				t.Fatal(err)
			}
			// route 规则的 auth_user 必须是登录账号。
			rules, _ := obj(obj(lim["route"]))["rules"].([]any)
			if len(rules) != 2 {
				t.Fatalf("00-limiter.json route rules = %d，想要 2", len(rules))
			}
			authUsers, _ := obj(rules[1])["auth_user"].([]any)
			if len(authUsers) != 1 || str(authUsers[0]) != loginName {
				t.Fatalf("auth_user = %v，想要 [%s]", authUsers, loginName)
			}
			// limiter 里的用户 name 也必须是登录账号。
			obs, _ := lim["outbounds"].([]any)
			if len(obs) != 1 {
				t.Fatalf("00-limiter.json outbounds = %d，想要 1", len(obs))
			}
			lusers, _ := obj(obs[0])["users"].([]any)
			if len(lusers) != 1 || str(obj(lusers[0])["name"]) != loginName {
				t.Fatalf("limiter users = %v，想要 name=[%s]", lusers, loginName)
			}
			// 脚本里已经跑过 sing-box check -C（SB_BIN 存在时）；这里再显式跑一次。
			if out, err := exec.Command(bin, "check", "-C", confDir).CombinedOutput(); err != nil {
				t.Fatalf("含 00-limiter.json 的配置目录 sing-box check 失败：%s", out)
			}
		})
	}
}
