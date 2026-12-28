package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.5.14 回归测试：全局凭证移除、证书自动续期状态、入站绑证书。

// ---- 任务 A：全局凭证已移除（HTTP 层） ----

func TestCFCredsAPIHasNoGlobal(t *testing.T) {
	_, _ = setupPanel(t)
	mux := newAdminMux()

	// GET 一开始：只有 creds + defaults，没有任何 global 字段
	_, out := callAPI(t, mux, http.MethodGet, "/api/cf/creds", "")
	for _, k := range []string{"global", "global_configured", "global_kind", "global_hint"} {
		if _, ok := out[k]; ok {
			t.Errorf("GET /api/cf/creds 不应再有字段 %q: %+v", k, out)
		}
	}
	if _, ok := out["creds"]; !ok {
		t.Errorf("GET /api/cf/creds 应有 creds: %+v", out)
	}
	if _, ok := out["defaults"]; !ok {
		t.Errorf("GET /api/cf/creds 应有 defaults: %+v", out)
	}

	// POST add 带 global=true 也只存命名凭证（名字必填）
	_, out = callAPI(t, mux, http.MethodPost, "/api/cf/creds",
		`{"action":"add","name":"主站","kind":"token","token":"named-token-1234567890abcdef","global":true}`)
	if out["error"] != nil {
		t.Fatalf("带 global=true 的 add 应该存成命名凭证，实际: %+v", out)
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/cf/creds", "")
	creds, _ := out["creds"].([]any)
	if len(creds) != 1 {
		t.Fatalf("应有 1 条命名凭证，实际: %+v", out)
	}
	row, _ := creds[0].(map[string]any)
	if row["name"] != "主站" || row["id"] == "global" {
		t.Errorf("add 的结果不对: %+v", row)
	}
	if _, ok := row["global"]; ok {
		t.Errorf("凭证行里不应有 global 字段: %+v", row)
	}
	// add 不带名字 → 拒绝（名字必填）
	_, out = callAPI(t, mux, http.MethodPost, "/api/cf/creds",
		`{"action":"add","kind":"token","token":"named-token-1234567890abcdef","global":true}`)
	if out["error"] == nil {
		t.Error("不带名字的 add 应该报错")
	}
	// rename / delete 的 id="global" 视为不存在
	_, out = callAPI(t, mux, http.MethodPost, "/api/cf/creds",
		`{"action":"rename","id":"global","name":"x"}`)
	if out["error"] == nil {
		t.Error("rename id=global 应该报错")
	}
	_, out = callAPI(t, mux, http.MethodPost, "/api/cf/creds",
		`{"action":"delete","id":"global"}`)
	if out["error"] == nil {
		t.Error("delete id=global 应该报错")
	}
}

func TestCFStatusUsesFirstNamedCred(t *testing.T) {
	_, _ = setupCF(t) // 带 cfMock，但本测试只看 configured/kind/hint，不走网络也行
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodGet, "/api/cf", "")
	if out["configured"] != false {
		t.Errorf("没有命名凭证时 configured 应为 false: %+v", out)
	}
	if _, err := addNamedCred(&namedCred{Name: "乙站", Kind: "token", Token: "other-token-1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	if _, err := addNamedCred(&namedCred{Name: "甲站", Kind: "token", Token: "named-token-1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	// 按名字排序的第一条是“甲站”
	_, out = callAPI(t, mux, http.MethodGet, "/api/cf", "")
	if out["configured"] != true {
		t.Errorf("有命名凭证时 configured 应为 true: %+v", out)
	}
	if out["kind"] != "token" {
		t.Errorf("kind 应为 token: %+v", out)
	}
	hint, _ := out["hint"].(string)
	if hint == "" || strings.Contains(hint, "named-token-1234567890abcdef") {
		t.Errorf("hint 应为掩码且不含完整凭证值: %q", hint)
	}
	// handleCerts 的 cf_configured 同理
	_, out = callAPI(t, mux, http.MethodGet, "/api/certs", "")
	if out["cf_configured"] != true {
		t.Errorf("/api/certs 的 cf_configured 应为 true: %+v", out)
	}
}

func TestCFCredLegacyEndpointRemoved(t *testing.T) {
	_, _ = setupPanel(t)
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodPost, "/api/cf/cred",
		`{"action":"save","kind":"token","token":"abcdefghijklmnopqrstuvwxyz123456"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "命名凭证") {
		t.Errorf("旧的 /api/cf/cred save 应明确提示用命名凭证，实际: %+v", out)
	}
}

// ---- 任务 B：证书自动续期状态 ----

func TestCertAutoRenewTable(t *testing.T) {
	cases := []struct {
		kind string
		cron bool
		want string
	}{
		{"acme", true, "on"},
		{"acme", false, "off"},
		{"self", true, "na"},
		{"self", false, "na"},
		{"origin_ca", true, "na"},
		{"origin_ca", false, "na"},
		{"unknown", true, "off"},
		{"unknown", false, "off"},
	}
	for _, c := range cases {
		if got := certAutoRenew(c.kind, c.cron); got != c.want {
			t.Errorf("certAutoRenew(%q, %v)=%q，期望 %q", c.kind, c.cron, got, c.want)
		}
	}
}

func TestAcmeCronInstalled(t *testing.T) {
	_, fake := setupPanel(t)
	emptyDir := t.TempDir()
	oldDirs := acmeCronExtraDirs
	acmeCronExtraDirs = []string{emptyDir}
	t.Cleanup(func() { acmeCronExtraDirs = oldDirs })

	// 默认：fake crontab 没输出 → false
	if acmeCronInstalled() {
		t.Error("没有 cron 任务时应返回 false")
	}
	// crontab 里有 acme.sh --cron → true
	fake.out["crontab -l"] = "0 3 * * * \"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" > /dev/null\n"
	if !acmeCronInstalled() {
		t.Error("crontab 里有 acme.sh --cron 时应返回 true")
	}
	// 只有 acme.sh、没有 --cron → false
	fake.out["crontab -l"] = "0 3 * * * /root/.acme.sh/acme.sh --upgrade --auto-upgrade\n"
	if acmeCronInstalled() {
		t.Error("只有 acme.sh、没有 --cron 时应返回 false")
	}
	// crontab 里没有，/etc/cron.d 补充目录里有 → true
	fake.out["crontab -l"] = ""
	if err := os.WriteFile(filepath.Join(emptyDir, "acme"), []byte("0 3 * * * root /root/.acme.sh/acme.sh --cron\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if !acmeCronInstalled() {
		t.Error("cron.d 里有 acme.sh --cron 时应返回 true")
	}
}

func TestListCertsAutoRenew(t *testing.T) {
	lp, fake := setupPanel(t)
	emptyDir := t.TempDir()
	oldDirs := acmeCronExtraDirs
	acmeCronExtraDirs = []string{emptyDir}
	t.Cleanup(func() { acmeCronExtraDirs = oldDirs })

	// acme 证书（签发者 O=Let's Encrypt、CN=YE2）
	acmePEM, acmeKey := makeCAIssuedCertOrg(t, "acme.example.com", "YE2", "Let's Encrypt")
	writeTestCertDir(t, lp, "acme.example.com", acmePEM, acmeKey)
	// 自签证书
	selfPEM, selfKey := makeTestCert(t, "self.example.com")
	writeTestCertDir(t, lp, "self.example.com", selfPEM, selfKey)
	// Origin CA 证书
	originPEM, originKey := makeCAIssuedCert(t, "origin.example.com", "CloudFlare Origin ECC Certificate Authority")
	writeTestCertDir(t, lp, "origin.example.com", originPEM, originKey)
	// 未知签发者
	weirdPEM, weirdKey := makeCAIssuedCert(t, "weird.example.com", "Some Other CA")
	writeTestCertDir(t, lp, "weird.example.com", weirdPEM, weirdKey)

	// 没有 cron：acme → off，自签/Origin → na，未知 → off
	byDomain := map[string]certItem{}
	for _, c := range listCerts() {
		byDomain[c.Domain] = c
	}
	if byDomain["acme.example.com"].AutoRenew != "off" {
		t.Errorf("acme 无 cron 时应为 off，实际 %q", byDomain["acme.example.com"].AutoRenew)
	}
	if byDomain["self.example.com"].AutoRenew != "na" {
		t.Errorf("自签应为 na，实际 %q", byDomain["self.example.com"].AutoRenew)
	}
	if byDomain["origin.example.com"].AutoRenew != "na" {
		t.Errorf("Origin CA 应为 na，实际 %q", byDomain["origin.example.com"].AutoRenew)
	}
	if byDomain["weird.example.com"].AutoRenew != "off" {
		t.Errorf("未知签发方式应为 off，实际 %q", byDomain["weird.example.com"].AutoRenew)
	}

	// 有 cron：acme → on，自签/Origin 仍是 na（绝不能写成已开启）
	fake.out["crontab -l"] = "0 3 * * * /root/.acme.sh/acme.sh --cron --home /root/.acme.sh > /dev/null\n"
	byDomain = map[string]certItem{}
	for _, c := range listCerts() {
		byDomain[c.Domain] = c
	}
	if byDomain["acme.example.com"].AutoRenew != "on" {
		t.Errorf("acme 有 cron 时应为 on，实际 %q", byDomain["acme.example.com"].AutoRenew)
	}
	if byDomain["self.example.com"].AutoRenew != "na" || byDomain["origin.example.com"].AutoRenew != "na" {
		t.Errorf("有 cron 时自签/Origin 仍应为 na，实际 %q / %q",
			byDomain["self.example.com"].AutoRenew, byDomain["origin.example.com"].AutoRenew)
	}

	// GET /api/certs 也带 auto_renew
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodGet, "/api/certs", "")
	certs, _ := out["certs"].([]any)
	found := false
	for _, c := range certs {
		m, _ := c.(map[string]any)
		if m["domain"] == "acme.example.com" {
			found = true
			if m["auto_renew"] != "on" {
				t.Errorf("GET /api/certs 里 acme 证书的 auto_renew 应为 on，实际 %v", m["auto_renew"])
			}
		}
	}
	if !found {
		t.Errorf("GET /api/certs 里没找到 acme.example.com: %+v", out)
	}
}

// ---- 任务 C：入站绑证书 ----

// certTestSetup 准备三张证书：域名证书、IP 证书、共享自签证书。
func certTestSetup(t *testing.T, lp panelLayout) {
	t.Helper()
	domPEM, domKey := makeCAIssuedCert(t, "node.example.com", "Test CA")
	writeTestCertDir(t, lp, "node.example.com", domPEM, domKey)
	ipPEM, ipKey := makeCAIssuedCert(t, "203.0.113.10", "Test CA")
	writeTestCertDir(t, lp, "203.0.113.10", ipPEM, ipKey)
	if _, _, err := ensureSelfSignedCert(); err != nil {
		t.Fatal(err)
	}
}

func hy2SelfNode(lp panelLayout) string {
	return fmt.Sprintf(`{"inbounds":[{"type":"hysteria2","tag":"hysteria2-1","listen":"::","listen_port":23456,
      "users":[{"name":"hysteria2-user1","password":"pw123456"}],
      "tls":{"enabled":true,"alpn":["h3"],"certificate_path":%q,"key_path":%q}}]}`,
		lp.SelfCert, lp.SelfKey)
}

// tcpTLSNodeWithCert 用真实证书路径写一条 vless-tcp-tls 入站。
func tcpTLSNodeWithCert(lp panelLayout) string {
	c, k := certPathsFor("node.example.com")
	return fmt.Sprintf(`{"inbounds":[{"type":"vless","tag":"vless-tcp-tls-1","listen":"::","listen_port":23457,
      "users":[{"name":"vless-tcp-tls-user1","uuid":"11111111-2222-3333-4444-555555555555"}],
      "tls":{"enabled":true,"server_name":"node.example.com","certificate_path":%q,"key_path":%q}}]}`,
		c, k)
}

func wsNode(tls bool, lp panelLayout) string {
	tlsPart := ""
	if tls {
		c, k := certPathsFor("node.example.com")
		tlsPart = fmt.Sprintf(`,"tls":{"enabled":true,"server_name":"node.example.com","certificate_path":%q,"key_path":%q}`, c, k)
	}
	return fmt.Sprintf(`{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23458,
      "users":[{"name":"vless-ws-user1","uuid":"22222222-2222-3333-4444-555555555555"}],
      "transport":{"type":"ws","path":"/abcd-ws","max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol"}%s}]}`,
		tlsPart)
}

func socks5Node() string {
	// v1.5.23：socks 用户结构没有 name 字段（写了会被 sing-box check 拒绝），
	// 夹具用新格式；老格式的迁移另见 TestV1523Socks5NaiveOldConfigHealedOnLoad。
	return `{"inbounds":[{"type":"socks","tag":"socks-1","listen":"::","listen_port":23459,
      "users":[{"username":"su1234567890123","password":"pw12345678901234567890"}]}]}`
}

func readConf(t *testing.T, lp panelLayout, file string) map[string]any {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, file))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(blob, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func confTLS(t *testing.T, lp panelLayout, file string) map[string]any {
	t.Helper()
	doc := readConf(t, lp, file)
	ib := firstInbound(doc)
	if ib == nil {
		t.Fatalf("%s 没有 inbounds", file)
	}
	return obj(ib["tls"])
}

func TestNodeCertFields(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	writeTestNode(t, lp, "hysteria2-1.json", hy2SelfNode(lp))
	writeTestNode(t, lp, "vless-tcp-tls-1.json", tcpTLSNodeWithCert(lp))
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	writeTestNode(t, lp, "socks5-1.json", socks5Node())
	writeTestNode(t, lp, "vless-ws-1.json", wsNode(false, lp))
	// 临时隧道：vmess-ws + dedicated 标记
	writeTestNode(t, lp, "vmess-ws-1.json", `{"inbounds":[{"type":"vmess","tag":"vmess-ws-1","listen":"127.0.0.1","listen_port":8101,
      "users":[{"name":"vmess-ws-user1","uuid":"33333333-2222-3333-4444-555555555555"}],
      "transport":{"type":"ws","path":"/abcd-ws"}}]}`)
	if err := os.WriteFile(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated"), nil, 0644); err != nil {
		t.Fatal(err)
	}

	nodes, err := listNodes()
	if err != nil {
		t.Fatal(err)
	}
	byFile := map[string]*node{}
	for _, n := range nodes {
		byFile[n.File] = n
	}
	check := func(file, domain, kind string, eligible bool) {
		t.Helper()
		n, ok := byFile[file]
		if !ok {
			t.Fatalf("没列出 %s", file)
		}
		if n.CertDomain != domain || n.CertKind != kind || n.CertEligible != eligible {
			t.Errorf("%s: cert_domain=%q cert_kind=%q cert_eligible=%v，期望 %q/%q/%v",
				file, n.CertDomain, n.CertKind, n.CertEligible, domain, kind, eligible)
		}
	}
	check("hysteria2-1.json", "自签证书", "self", true)
	check("vless-tcp-tls-1.json", "node.example.com", "domain", true)
	check("vless-reality-1.json", "", "", false)
	check("socks5-1.json", "", "", false)
	check("vless-ws-1.json", "", "", true) // 可选 TLS、没加 TLS：eligible（添加证书）
	check("vmess-ws-1.json", "", "", false)
}

func TestNodeCertOptions(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	writeTestNode(t, lp, "hysteria2-1.json", hy2SelfNode(lp))
	writeTestNode(t, lp, "vless-tcp-tls-1.json", tcpTLSNodeWithCert(lp))
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	writeTestNode(t, lp, "socks5-1.json", socks5Node())
	writeTestNode(t, lp, "vless-ws-1.json", wsNode(false, lp))

	// hysteria2：三种类型都 available；self 列出 1 项
	out, err := nodeCertOptions("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if out["eligible"] != true {
		t.Errorf("hy2 应 eligible: %+v", out)
	}
	types, _ := out["types"].([]nodeCertTypeOption)
	if len(types) != 3 || types[0].Type != "self" || types[1].Type != "domain" || types[2].Type != "ip" {
		t.Fatalf("types 顺序应为 self/domain/ip: %+v", types)
	}
	if !types[0].Available || len(types[0].Certs) != 1 || types[0].Certs[0].Domain != "self" || types[0].Certs[0].Label != "自签证书" {
		t.Errorf("hy2 的 self 类型不对: %+v", types[0])
	}
	if !types[1].Available || len(types[1].Certs) != 1 || types[1].Certs[0].Domain != "node.example.com" {
		t.Errorf("hy2 的 domain 类型不对: %+v", types[1])
	}
	if !types[2].Available || len(types[2].Certs) != 1 || types[2].Certs[0].Domain != "203.0.113.10" {
		t.Errorf("hy2 的 ip 类型不对: %+v", types[2])
	}
	cur, _ := out["current"].(map[string]any)
	if cur["domain"] != "自签证书" || cur["kind"] != "self" {
		t.Errorf("hy2 的 current 不对: %+v", cur)
	}

	// vless-tcp-tls：self / domain / ip 都可用（v1.10.4 起支持自签 + pcs 指纹）
	out, err = nodeCertOptions("vless-tcp-tls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	types, _ = out["types"].([]nodeCertTypeOption)
	if !types[0].Available || len(types[0].Certs) == 0 || types[0].Certs[0].Domain != "self" {
		t.Errorf("tcp-tls 的 self 应可用并列出共享自签: %+v", types[0])
	}
	if !types[1].Available || !types[2].Available {
		t.Errorf("tcp-tls 的 domain/ip 应可用: %+v", types)
	}

	// reality / socks5：全部不可用，reason 写清
	for _, file := range []string{"vless-reality-1.json", "socks5-1.json"} {
		out, err = nodeCertOptions(file)
		if err != nil {
			t.Fatal(err)
		}
		if out["eligible"] != false {
			t.Errorf("%s 应不 eligible: %+v", file, out)
		}
		reason, _ := out["reason"].(string)
		if reason == "" {
			t.Errorf("%s 应有 reason: %+v", file, out)
		}
		types, _ = out["types"].([]nodeCertTypeOption)
		for _, ty := range types {
			if ty.Available {
				t.Errorf("%s 的 %s 类型不应可用: %+v", file, ty.Type, ty)
			}
		}
	}

	// 没加 TLS 的 vless-ws：eligible，current 为 null
	out, err = nodeCertOptions("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if out["eligible"] != true || out["current"] != nil {
		t.Errorf("没加 TLS 的 vless-ws 应 eligible 且 current 为 null: %+v", out)
	}
}

func TestSetNodeCertBindAndSwap(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	writeTestNode(t, lp, "hysteria2-1.json", hy2SelfNode(lp))
	_ = os.WriteFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"),
		[]byte("hysteria2://pw123456@203.0.113.9:23456/?insecure=1&sni=www.bing.com&pinSHA256=AAAA&alpn=h3#hysteria2\n"), 0644)

	// 自签 → 域名证书
	n, err := setNodeCert("hysteria2-1.json", "node.example.com")
	if err != nil {
		t.Fatalf("绑定域名证书失败: %v", err)
	}
	if n.CertDomain != "node.example.com" || n.CertKind != "domain" {
		t.Errorf("绑定后节点证书信息不对: %+v", n)
	}
	tls := confTLS(t, lp, "hysteria2-1.json")
	c, k := certPathsFor("node.example.com")
	if str(tls["certificate_path"]) != c || str(tls["key_path"]) != k || str(tls["server_name"]) != "node.example.com" {
		t.Errorf("配置里的证书路径/SNI 不对: %+v", tls)
	}
	if tls["alpn"] == nil {
		t.Errorf("原有的 alpn 不应被删掉: %+v", tls)
	}
	// 链接：直连行 sni 已是新域名，旧 insecure/pinSHA256 无残留
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "sni=node.example.com") {
		t.Errorf("链接里的 sni 没换成新域名: %s", blob)
	}
	if strings.Contains(string(blob), "insecure=1") || strings.Contains(string(blob), "pinSHA256") {
		t.Errorf("链接里还有旧的 insecure/pinSHA256: %s", blob)
	}
	// 订阅文件含新链接
	sub, _ := os.ReadFile(lp.SubFile)
	decoded, _ := base64.StdEncoding.DecodeString(string(sub))
	if !strings.Contains(string(decoded), "sni=node.example.com") {
		t.Errorf("总订阅里没有新链接: %s", decoded)
	}

	// 域名 → IP 证书
	n, err = setNodeCert("hysteria2-1.json", "203.0.113.10")
	if err != nil {
		t.Fatalf("换 IP 证书失败: %v", err)
	}
	if n.CertDomain != "203.0.113.10" || n.CertKind != "ip" {
		t.Errorf("换 IP 证书后节点信息不对: %+v", n)
	}
	tls = confTLS(t, lp, "hysteria2-1.json")
	if str(tls["server_name"]) != "203.0.113.10" {
		t.Errorf("IP 证书的 server_name 不对: %+v", tls)
	}

	// IP → 自签
	n, err = setNodeCert("hysteria2-1.json", "self")
	if err != nil {
		t.Fatalf("换回自签失败: %v", err)
	}
	if n.CertDomain != "自签证书" || n.CertKind != "self" {
		t.Errorf("换回自签后节点信息不对: %+v", n)
	}
	tls = confTLS(t, lp, "hysteria2-1.json")
	if str(tls["certificate_path"]) != lp.SelfCert || str(tls["server_name"]) != "" {
		t.Errorf("换回自签后配置不对: %+v", tls)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "pinSHA256=") || strings.Contains(string(blob), "insecure=1") {
		t.Errorf("换回自签后链接应带指纹、不带 insecure: %s", blob)
	}
}

func TestSetNodeCertRejects(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	writeTestNode(t, lp, "vless-tcp-tls-1.json", tcpTLSNodeWithCert(lp))
	writeTestNode(t, lp, "vless-ws-1.json", wsNode(true, lp))
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	writeTestNode(t, lp, "socks5-1.json", socks5Node())
	writeTestNode(t, lp, "vmess-ws-1.json", `{"inbounds":[{"type":"vmess","tag":"vmess-ws-1","listen":"127.0.0.1","listen_port":8101,
      "users":[{"name":"vmess-ws-user1","uuid":"33333333-2222-3333-4444-555555555555"}],
      "transport":{"type":"ws","path":"/abcd-ws"}}]}`)
	if err := os.WriteFile(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated"), nil, 0644); err != nil {
		t.Fatal(err)
	}

	// 自签绑到 vless-ws：报错，配置不变（vless-tcp-tls 已支持自签，不在此列）
	for _, file := range []string{"vless-ws-1.json"} {
		before, _ := os.ReadFile(filepath.Join(lp.ConfDir, file))
		if _, err := setNodeCert(file, "self"); err == nil || !strings.Contains(err.Error(), "仅 hysteria2 / TUIC / AnyTLS") {
			t.Errorf("%s 绑自签应该报错并注明原因，实际 %v", file, err)
		}
		after, _ := os.ReadFile(filepath.Join(lp.ConfDir, file))
		if string(before) != string(after) {
			t.Errorf("%s 拒绝绑定时配置不能被改动", file)
		}
	}
	// 不存在的证书：报错
	if _, err := setNodeCert("vless-tcp-tls-1.json", "nope.example.com"); err == nil {
		t.Error("绑定不存在的证书应该报错")
	}
	// Reality / socks5 / 临时隧道：报错，配置不变
	for _, file := range []string{"vless-reality-1.json", "socks5-1.json", "vmess-ws-1.json"} {
		before, _ := os.ReadFile(filepath.Join(lp.ConfDir, file))
		if _, err := setNodeCert(file, "node.example.com"); err == nil {
			t.Errorf("%s 绑定应该报错", file)
		}
		after, _ := os.ReadFile(filepath.Join(lp.ConfDir, file))
		if string(before) != string(after) {
			t.Errorf("%s 拒绝绑定时配置不能被改动", file)
		}
	}
}

func TestSetNodeCertEnablesTLSOnOptional(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	writeTestNode(t, lp, "vless-ws-1.json", wsNode(false, lp))
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://22222222-2222-3333-4444-555555555555@203.0.113.9:23458?ed=2048&eh=Sec-WebSocket-Protocol&encryption=none&security=none&type=ws&path=/abcd-ws?ed=2048#vless_ws\n"), 0644)

	n, err := setNodeCert("vless-ws-1.json", "node.example.com")
	if err != nil {
		t.Fatalf("给没加 TLS 的 vless-ws 绑证书失败: %v", err)
	}
	if !n.TLS || n.CertDomain != "node.example.com" {
		t.Errorf("绑定后应启用 TLS: %+v", n)
	}
	tls := confTLS(t, lp, "vless-ws-1.json")
	if tls == nil || str(tls["server_name"]) != "node.example.com" {
		t.Errorf("新建的 tls 节不对: %+v", tls)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(blob), "security=tls&sni=node.example.com") {
		t.Errorf("链接应变成 TLS: %s", blob)
	}
}

func TestUnbindNodeCert(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	// hy2（域名证书）→ 解绑回自签
	writeTestNode(t, lp, "hysteria2-1.json", `{"inbounds":[{"type":"hysteria2","tag":"hysteria2-1","listen":"::","listen_port":23456,
      "users":[{"name":"hysteria2-user1","password":"pw123456"}],
      "tls":{"enabled":true,"alpn":["h3"],"server_name":"node.example.com","certificate_path":"/x/node.example.com/fullchain.pem","key_path":"/x/node.example.com/privkey.pem"}}]}`)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"),
		[]byte("hysteria2://pw123456@203.0.113.9:23456/?sni=node.example.com&alpn=h3#hysteria2\n"), 0644)
	n, err := unbindNodeCert("hysteria2-1.json")
	if err != nil {
		t.Fatalf("hy2 解绑失败: %v", err)
	}
	if n.CertDomain != "自签证书" || n.CertKind != "self" {
		t.Errorf("hy2 解绑后应回自签: %+v", n)
	}
	tls := confTLS(t, lp, "hysteria2-1.json")
	if str(tls["certificate_path"]) != lp.SelfCert || str(tls["server_name"]) != "" {
		t.Errorf("hy2 解绑后配置不对: %+v", tls)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "pinSHA256=") || strings.Contains(string(blob), "insecure=1") {
		t.Errorf("hy2 解绑回自签后链接应带指纹、不带 insecure: %s", blob)
	}

	// vless-ws（带 TLS）→ 解绑删掉整个 tls 节，回到明文
	writeTestNode(t, lp, "vless-ws-1.json", wsNode(true, lp))
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://22222222-2222-3333-4444-555555555555@203.0.113.9:23458?ed=2048&eh=Sec-WebSocket-Protocol&encryption=none&security=tls&sni=node.example.com&type=ws&path=/abcd-ws?ed=2048#vless_ws\n"), 0644)
	n, err = unbindNodeCert("vless-ws-1.json")
	if err != nil {
		t.Fatalf("vless-ws 解绑失败: %v", err)
	}
	if n.TLS || n.CertDomain != "" {
		t.Errorf("vless-ws 解绑后应回到明文: %+v", n)
	}
	if tls := confTLS(t, lp, "vless-ws-1.json"); tls != nil {
		t.Errorf("vless-ws 解绑后 tls 节应整个删掉，实际: %+v", tls)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(blob), "security=none") {
		t.Errorf("vless-ws 解绑后链接应为 security=none: %s", blob)
	}

	// vless-tcp-tls → 解绑恢复成共享自签证书（仍保留 TLS，链接带 pcs 指纹）
	writeTestNode(t, lp, "vless-tcp-tls-1.json", tcpTLSNodeWithCert(lp))
	n, err = unbindNodeCert("vless-tcp-tls-1.json")
	if err != nil {
		t.Fatalf("vless-tcp-tls 解绑失败: %v", err)
	}
	if n.CertKind != "self" || n.CertDomain != "自签证书" {
		t.Errorf("vless-tcp-tls 解绑后应回共享自签: %+v", n)
	}
	if tls := confTLS(t, lp, "vless-tcp-tls-1.json"); str(tls["certificate_path"]) != lp.SelfCert || str(tls["server_name"]) != "" {
		t.Errorf("vless-tcp-tls 解绑后 tls 配置不对: %+v", tls)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "vless-tcp-tls-1.txt"))
	if !strings.Contains(string(blob), "pcs="+certFingerprints(lp.SelfCert).SHA256) || strings.Contains(string(blob), "insecure=1") {
		t.Errorf("vless-tcp-tls 解绑后链接应带 pcs、不带 insecure: %s", blob)
	}
}

func TestNodeCertLinkRebuildKeepsCDNAndTunnel(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	// 再准备第二张域名证书当新证书
	dom2PEM, dom2Key := makeCAIssuedCert(t, "node2.example.com", "Test CA")
	writeTestCertDir(t, lp, "node2.example.com", dom2PEM, dom2Key)
	writeTestNode(t, lp, "vless-ws-1.json", wsNode(true, lp))
	direct := "vless://22222222-2222-3333-4444-555555555555@203.0.113.9:23458?ed=2048&eh=Sec-WebSocket-Protocol&encryption=none&security=tls&sni=node.example.com&type=ws&path=/abcd-ws?ed=2048#vless_ws"
	cdn := "vless://22222222-2222-3333-4444-555555555555@203.0.113.9:23458?ed=2048&eh=Sec-WebSocket-Protocol&encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/abcd-ws?ed=2048#vless_ws_cdn"
	tunnel := "vless://22222222-2222-3333-4444-555555555555@203.0.113.9:443?ed=2048&eh=Sec-WebSocket-Protocol&encryption=none&security=tls&sni=tun.example.com&type=ws&host=tun.example.com&path=/abcd-ws?ed=2048#Tunnel-vless-ws"
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte(direct+"\n"+cdn+"\n"+tunnel+"\n"), 0644)

	if _, err := setNodeCert("vless-ws-1.json", "node2.example.com"); err != nil {
		t.Fatalf("换证书失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	lines := strings.Split(strings.TrimSpace(string(blob)), "\n")
	if len(lines) != 3 {
		t.Fatalf("换证书后应仍有 3 行链接，实际 %d 行: %s", len(lines), blob)
	}
	if !strings.Contains(lines[0], "sni=node2.example.com") || strings.Contains(lines[0], "sni=node.example.com") {
		t.Errorf("直连行 sni 应换成新域名: %s", lines[0])
	}
	if lines[1] != cdn {
		t.Errorf("CDN 行应原样保留，实际: %s", lines[1])
	}
	if lines[2] != tunnel {
		t.Errorf("隧道行应原样保留，实际: %s", lines[2])
	}
	// 订阅文件含新直连链接，也含 CDN 行
	sub, _ := os.ReadFile(lp.SubFile)
	decoded, _ := base64.StdEncoding.DecodeString(string(sub))
	if !strings.Contains(string(decoded), "sni=node2.example.com") || !strings.Contains(string(decoded), "sni=cdn.example.com") {
		t.Errorf("订阅文件内容不对: %s", decoded)
	}
}

func TestNodeCertKeepsHy2HopParam(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	writeTestNode(t, lp, "hysteria2-1.json", hy2SelfNode(lp))
	_ = os.WriteFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"),
		[]byte("hysteria2://pw123456@203.0.113.9:23456/?insecure=1&sni=www.bing.com&pinSHA256=AAAA&alpn=h3&mport=23456,20000-20100#hysteria2\n"), 0644)
	if _, err := setNodeCert("hysteria2-1.json", "node.example.com"); err != nil {
		t.Fatalf("换证书失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "mport=23456,20000-20100") {
		t.Errorf("换证书后端口跳跃参数不应丢: %s", blob)
	}
	if strings.Contains(string(blob), "insecure=1") || strings.Contains(string(blob), "pinSHA256") {
		t.Errorf("换成域名证书后不应再有 insecure/pin: %s", blob)
	}
}

func TestNodeCertAPIHandlers(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	writeTestNode(t, lp, "hysteria2-1.json", hy2SelfNode(lp))
	_ = os.WriteFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"),
		[]byte("hysteria2://pw123456@203.0.113.9:23456/?insecure=1&sni=www.bing.com&pinSHA256=AAAA&alpn=h3#hysteria2\n"), 0644)
	mux := newAdminMux()

	_, out := callAPI(t, mux, http.MethodGet, "/api/nodes/cert-options?file=hysteria2-1.json", "")
	if out["error"] != nil {
		t.Fatalf("cert-options 失败: %+v", out)
	}
	if out["eligible"] != true {
		t.Errorf("hy2 应 eligible: %+v", out)
	}
	types, _ := out["types"].([]any)
	if len(types) != 3 {
		t.Fatalf("types 应有 3 项: %+v", out)
	}

	_, out = callAPI(t, mux, http.MethodPost, "/api/nodes/cert",
		`{"file":"hysteria2-1.json","action":"bind","domain":"node.example.com"}`)
	if out["error"] != nil {
		t.Fatalf("POST bind 失败: %+v", out)
	}
	n, _ := out["node"].(map[string]any)
	if n["cert_domain"] != "node.example.com" || n["cert_kind"] != "domain" || n["cert_eligible"] != true {
		t.Errorf("bind 返回的节点证书字段不对: %+v", n)
	}

	_, out = callAPI(t, mux, http.MethodPost, "/api/nodes/cert",
		`{"file":"hysteria2-1.json","action":"bind","domain":"self"}`)
	if out["error"] != nil {
		t.Fatalf("POST bind self 失败: %+v", out)
	}
	_, out = callAPI(t, mux, http.MethodPost, "/api/nodes/cert",
		`{"file":"vless-reality-1.json","action":"bind","domain":"node.example.com"}`)
	if out["error"] == nil {
		t.Error("不存在的入站绑定应该报错")
	}
	_, out = callAPI(t, mux, http.MethodPost, "/api/nodes/cert",
		`{"file":"hysteria2-1.json","action":"wat"}`)
	if out["error"] == nil {
		t.Error("未知操作应该报错")
	}

	// 节点列表里也带证书字段
	writeTestNode(t, lp, "vless-tcp-tls-1.json", tcpTLSNodeWithCert(lp))
	_, out = callAPI(t, mux, http.MethodGet, "/api/nodes", "")
	nodes, _ := out["nodes"].([]any)
	for _, item := range nodes {
		m, _ := item.(map[string]any)
		if _, ok := m["cert_domain"]; !ok {
			t.Errorf("节点 JSON 应带 cert_domain: %+v", m)
		}
		if _, ok := m["cert_eligible"]; !ok {
			t.Errorf("节点 JSON 应带 cert_eligible: %+v", m)
		}
	}
}
