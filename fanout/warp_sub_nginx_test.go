package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeWarpSubTestSite(t *testing.T, lp panelLayout, name, body string) string {
	t.Helper()
	path := filepath.Join(lp.NginxConfDir, name)
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatalf("写 %s 失败: %v", name, err)
	}
	return path
}

// 「80 跳 HTTPS + 443 业务」两个同名 server 块。
const warpSubTestTwoBlocks = `server {
    listen 80;
    listen [::]:80;
    server_name attach.example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name attach.example.com;
    ssl_certificate /tmp/x.pem;
    ssl_certificate_key /tmp/x.key;
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`

// 五种状态分类、精确 vs 通配、SSL 优先于 80 跳转块、通配证书覆盖子域。
func TestClassifyWarpSubDomainAllStates(t *testing.T) {
	lp, _ := setupPanel(t)
	writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	writeWarpSubTestSite(t, lp, "ready.conf", `server {
    listen 443 ssl;
    server_name ready.example.com;
    location ^~ /sub-warp/ {
        proxy_pass http://127.0.0.1:8899;
    }
}
`)
	writeSelfStealCert(t, lp, "certonly.test")
	writeSelfStealCert(t, lp, "*.wc.test")

	req := httptest.NewRequest(http.MethodGet, "/api/warp/vpngate-sub", nil)
	req.Host = "panel.example.com:8899"
	certs := listCerts()

	cases := []struct {
		domain, status, label, nginxSite, certDomain string
	}{
		{"panel.example.com", warpSubStatusPanel, "面板域名 · 免改", "", ""},
		{"ready.example.com", warpSubStatusNginxReady, "已有 Nginx · 已挂接 /sub-warp/", "ready.conf", ""},
		{"attach.example.com", warpSubStatusNginxAttach, "已有 Nginx · 保存时挂接 /sub-warp/", "attach.conf", ""},
		{"certonly.test", warpSubStatusNoNginxCert, "无 Nginx · 可建站", "", "certonly.test"},
		{"a.wc.test", warpSubStatusNoNginxCert, "无 Nginx · 可建站", "", "*.wc.test"},
		{"nocert.test", warpSubStatusNoCert, "无证书 · 不可用", "", ""},
	}
	for _, tc := range cases {
		info := classifyWarpSubDomain(tc.domain, req, certs)
		if info.Status != tc.status || info.Label != tc.label {
			t.Errorf("%s: 期望 %s/%s，得到 %s/%s", tc.domain, tc.status, tc.label, info.Status, info.Label)
		}
		if tc.nginxSite != "" && info.NginxSite != tc.nginxSite {
			t.Errorf("%s: 期望命中站点 %s，得到 %q", tc.domain, tc.nginxSite, info.NginxSite)
		}
		if tc.certDomain != "" && info.CertDomain != tc.certDomain {
			t.Errorf("%s: 期望证书 %s，得到 %q", tc.domain, tc.certDomain, info.CertDomain)
		}
		if info.Note == "" {
			t.Errorf("%s: 应有保存行为说明", tc.domain)
		}
	}
	// 通配证书不覆盖裸域（apex）。
	if info := classifyWarpSubDomain("wc.test", req, certs); info.Status != warpSubStatusNoCert {
		t.Errorf("wc.test 不应被 *.wc.test 覆盖: %+v", info)
	}
}

// SSL 块优先于 80 跳转块；通配匹配低于精确匹配。
func TestWarpSubMatchPrefersSSLAndExact(t *testing.T) {
	lp, _ := setupPanel(t)
	writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	matches := scanWarpSubNginx("attach.example.com")
	if len(matches) != 2 {
		t.Fatalf("应匹配 2 个 server 块，得到 %d: %+v", len(matches), matches)
	}
	best, ok := bestWarpSubMatch(matches)
	if !ok || !best.SSL || !best.Exact {
		t.Fatalf("应优先 SSL 且精确的块，得到 %+v", best)
	}
	if best.BlockIdx != 1 {
		t.Fatalf("应选中第二个（443）块，得到索引 %d", best.BlockIdx)
	}

	writeWarpSubTestSite(t, lp, "wild.conf", `server {
    listen 443 ssl;
    server_name *.wild.test;
    location / { proxy_pass http://127.0.0.1:3000; }
}
`)
	writeWarpSubTestSite(t, lp, "exact.conf", `server {
    listen 443 ssl;
    server_name foo.wild.test;
    location / { proxy_pass http://127.0.0.1:3000; }
}
`)
	best, ok = bestWarpSubMatch(scanWarpSubNginx("foo.wild.test"))
	if !ok || !best.Exact || best.FileName != "exact.conf" {
		t.Fatalf("精确 server_name 应优先于通配：%+v", best)
	}
	best, ok = bestWarpSubMatch(scanWarpSubNginx("bar.wild.test"))
	if !ok || best.Exact || best.FileName != "wild.conf" || !best.SSL {
		t.Fatalf("应命中通配 HTTPS 块：%+v", best)
	}
}

// 生成的片段只反代 /sub-warp/，绝不代理 /，且带上可信反代密钥头。
func TestBuildWarpSubSnippetOnlySubWarp(t *testing.T) {
	snippet := buildWarpSubSnippet(8899, "KEY123")
	for _, want := range []string{
		"location ^~ /sub-warp/ {",
		"proxy_pass http://127.0.0.1:8899;",
		"proxy_set_header Host $host;",
		"proxy_set_header X-Real-IP $remote_addr;",
		"proxy_set_header X-Forwarded-Proto https;",
		"proxy_set_header X-Fanout-Proxy KEY123;",
		"proxy_buffering off;",
	} {
		if !strings.Contains(snippet, want) {
			t.Errorf("片段缺少 %q:\n%s", want, snippet)
		}
	}
	if strings.Count(snippet, "location ") != 1 {
		t.Errorf("片段只应有 1 个 location（/sub-warp/）:\n%s", snippet)
	}
	if strings.Contains(snippet, "location / {") || strings.Contains(snippet, "proxy_pass http://127.0.0.1:8899/;") {
		t.Errorf("片段不能代理 /:\n%s", snippet)
	}
	if strings.Contains(buildWarpSubSnippet(8899, ""), "X-Fanout-Proxy") {
		t.Errorf("没有反代密钥时不应写空密钥头")
	}
}

// include 注入幂等：同一片段只注入一次，且在 server_name 行之后。
func TestAddWarpSubIncludeIdempotent(t *testing.T) {
	text := warpSubTestTwoBlocks
	parsed, err := parseNginxConf(text)
	if err != nil {
		t.Fatal(err)
	}
	inc := "/etc/nginx/conf.d/singbox_users/subwarp/warp-sub-attach-example-com.conf"
	var sslIdx = -1
	for i, b := range parsed.Blocks {
		if b.Name == "server" && i == 1 {
			sslIdx = i
		}
	}
	if sslIdx < 0 {
		t.Fatal("没找到第二个 server 块")
	}
	out, changed, err := addWarpSubIncludeToBlock(text, parsed, &parsed.Blocks[sslIdx], inc)
	if err != nil || !changed {
		t.Fatalf("首次注入失败: changed=%v err=%v", changed, err)
	}
	if strings.Count(out, "include "+inc+";") != 1 {
		t.Fatalf("应注入 1 处 include:\n%s", out)
	}
	// include 必须落在第二个 server 块里（80 跳转块之前不能有）
	firstBlockEnd := strings.Index(out, "}\n")
	incPos := strings.Index(out, "include "+inc+";")
	if firstBlockEnd < 0 || incPos < firstBlockEnd {
		t.Fatalf("include 不应注入到第一个（80 跳转）块:\n%s", out)
	}
	if !strings.Contains(out, "server_name attach.example.com;\n    include "+inc+";") {
		t.Fatalf("include 应紧跟在 server_name 行后:\n%s", out)
	}
	parsed2, err := parseNginxConf(out)
	if err != nil {
		t.Fatal(err)
	}
	out2, changed2, err := addWarpSubIncludeToBlock(out, parsed2, &parsed2.Blocks[sslIdx], inc)
	if err != nil || changed2 {
		t.Fatalf("重复注入应保持不变: changed=%v err=%v", changed2, err)
	}
	if out2 != out || strings.Count(out2, "include "+inc+";") != 1 {
		t.Fatalf("重复注入不应多出 include:\n%s", out2)
	}
}

// 保存已有 Nginx 站点域名：只注入 HTTPS 块，80 跳转块不动，片段只含 /sub-warp/。
func TestAttachWarpSubNginxInjectsIntoSSLBlock(t *testing.T) {
	lp, _ := setupPanel(t)
	confPath := writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	if _, _, err := applyWarpSubNginx("attach.example.com", nil); err != nil {
		t.Fatalf("挂接失败: %v", err)
	}
	snippetPath := warpSubSnippetPath("attach.example.com")
	snippet, err := os.ReadFile(snippetPath)
	if err != nil {
		t.Fatalf("应写出片段文件: %v", err)
	}
	if !strings.Contains(string(snippet), "location ^~ /sub-warp/ {") || strings.Contains(string(snippet), "location / {") {
		t.Fatalf("片段应只含 /sub-warp/:\n%s", snippet)
	}
	conf, _ := os.ReadFile(confPath)
	conft := string(conf)
	inc := "include " + snippetPath + ";"
	if strings.Count(conft, inc) != 1 {
		t.Fatalf("应注入 1 处片段 include:\n%s", conft)
	}
	if strings.Index(conft, inc) < strings.Index(conft, "listen 443 ssl;") {
		t.Fatalf("include 应注入 443 块，不能落在 80 跳转块:\n%s", conft)
	}
	// 原反代不受影响
	if !strings.Contains(conft, "proxy_pass http://127.0.0.1:3000;") {
		t.Fatalf("原 location / 不应被改动:\n%s", conft)
	}
	// 状态立刻变成已挂接
	info := classifyWarpSubDomain("attach.example.com", nil, listCerts())
	if info.Status != warpSubStatusNginxReady || info.NginxSite != "attach.conf" {
		t.Fatalf("挂接后状态应为 nginx_ready，得到 %+v", info)
	}
	// 再挂一次幂等
	if _, _, err := applyWarpSubNginx("attach.example.com", nil); err != nil {
		t.Fatalf("重复挂接失败: %v", err)
	}
	conf2, _ := os.ReadFile(confPath)
	if strings.Count(string(conf2), inc) != 1 {
		t.Fatalf("重复挂接不应重复注入 include:\n%s", conf2)
	}
}

// 无 Nginx 但有证书：新建仅 /sub-warp/ 的 HTTPS 站点，location / 返回 404。
func TestCreateWarpSubNginxSiteForCertOnlyDomain(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "certonly.test")
	action, msg, err := applyWarpSubNginx("certonly.test", nil)
	if err != nil {
		t.Fatalf("建站失败: %v", err)
	}
	if action != "created" || !strings.Contains(msg, "新建仅 /sub-warp/ 站点") {
		t.Fatalf("动作/提示不对: %q %q", action, msg)
	}
	sitePath := warpSubSitePath("certonly.test")
	blob, err := os.ReadFile(sitePath)
	if err != nil {
		t.Fatalf("应写出站点文件 %s: %v", sitePath, err)
	}
	site := string(blob)
	for _, want := range []string{
		"server_name certonly.test;",
		"listen 443 ssl",
		"ssl_certificate ",
		"ssl_certificate_key ",
		"include " + warpSubSnippetPath("certonly.test") + ";",
		"location / {\n        return 404;\n    }",
	} {
		if !strings.Contains(site, want) {
			t.Errorf("站点配置缺少 %q:\n%s", want, site)
		}
	}
	if strings.Contains(site, "location / {\n        proxy_pass") {
		t.Fatalf("站点不能把 / 反代到面板:\n%s", site)
	}
	snippet, err := os.ReadFile(warpSubSnippetPath("certonly.test"))
	if err != nil || !strings.Contains(string(snippet), "location ^~ /sub-warp/ {") {
		t.Fatalf("片段应只含 /sub-warp/: %v\n%s", err, snippet)
	}
	if strings.Contains(string(snippet), "location / {") {
		t.Fatalf("片段不能代理 /:\n%s", snippet)
	}
	info := classifyWarpSubDomain("certonly.test", nil, listCerts())
	if info.Status != warpSubStatusNginxReady || info.NginxSite != filepath.Base(sitePath) {
		t.Fatalf("建站后状态应为 nginx_ready: %+v", info)
	}
}

// 无证书域名直接拒绝，面板域名不改 Nginx。
func TestApplyWarpSubNginxGuards(t *testing.T) {
	lp, _ := setupPanel(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "panel.example.com:8899"
	if _, _, err := applyWarpSubNginx("nocert.test", req); err == nil || !strings.Contains(err.Error(), "证书") {
		t.Fatalf("无证书域名应明确报错: %v", err)
	}
	action, msg, err := applyWarpSubNginx("panel.example.com", req)
	if err != nil || action != "" || msg != "" {
		t.Fatalf("面板域名不应改 Nginx: %q %q %v", action, msg, err)
	}
	if pathExists(warpSubSnippetPath("panel.example.com")) || pathExists(warpSubSitePath("panel.example.com")) {
		t.Fatal("面板域名不应生成片段或站点")
	}
	if entries, _ := os.ReadDir(lp.NginxConfDir); len(entries) != 0 {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "warp-sub-") {
				t.Fatalf("面板域名不应写 conf.d: %s", e.Name())
			}
		}
	}
}

// 保存域名后的返回：domain_info 里状态翻转、nginx_action/nginx_message 带回给 UI。
func TestVPNGateSubDomainInfoAndConfigHook(t *testing.T) {
	lp, _ := setupPanel(t)
	warpStoreMu.Lock()
	err := saveWarpStoreLocked(&warpStore{Nodes: []*warpIdentity{{
		ID: "w1", Name: "WARP", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}}})
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	writeSelfStealCert(t, lp, "attach.example.com")
	writeSelfStealCert(t, lp, "sub.example.com")

	req := httptest.NewRequest(http.MethodGet, "/api/warp/vpngate-sub", nil)
	req.Host = "panel.example.com"
	payload := vpngateSubPayload(req, warpSubKindVPNGate)
	raw, _ := json.Marshal(payload)
	var decoded struct {
		DomainInfo []warpSubDomainInfo `json:"domain_info"`
		Domains    []string            `json:"domains"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	byDomain := map[string]warpSubDomainInfo{}
	for _, it := range decoded.DomainInfo {
		byDomain[it.Domain] = it
	}
	checks := map[string]string{
		"panel.example.com":  warpSubStatusPanel,
		"attach.example.com": warpSubStatusNginxAttach,
		"sub.example.com":    warpSubStatusNoNginxCert,
	}
	for d, want := range checks {
		got, ok := byDomain[d]
		if !ok {
			t.Fatalf("domain_info 缺少 %s: %s", d, raw)
		}
		if got.Status != want || got.Label != warpSubStatusLabel(want) {
			t.Errorf("%s 期望状态 %s，得到 %+v", d, want, got)
		}
	}

	post := func(body string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/config", strings.NewReader(body))
		r.Host = "panel.example.com"
		handleVPNGateSubConfig(rec, r)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
		}
		return out
	}

	// 已有 Nginx 站点：挂接并翻转状态
	out := post(`{"domain":"attach.example.com"}`)
	if out["error"] != nil {
		t.Fatalf("保存 attach.example.com 失败: %v", out["error"])
	}
	if out["nginx_action"] != "attached" || !strings.Contains(out["nginx_message"].(string), "已挂接 /sub-warp/ 到现有 Nginx") {
		t.Fatalf("应返回挂接动作与提示: %v / %v", out["nginx_action"], out["nginx_message"])
	}
	if !domainInfoStatus(t, out, "attach.example.com", warpSubStatusNginxReady) {
		t.Fatalf("保存后 attach.example.com 应显示已挂接: %v", out["domain_info"])
	}

	// 无 Nginx 有证书：建站并翻转状态
	out = post(`{"domain":"sub.example.com"}`)
	if out["error"] != nil {
		t.Fatalf("保存 sub.example.com 失败: %v", out["error"])
	}
	if out["nginx_action"] != "created" || !strings.Contains(out["nginx_message"].(string), "新建仅 /sub-warp/ 站点") {
		t.Fatalf("应返回建站动作与提示: %v / %v", out["nginx_action"], out["nginx_message"])
	}
	if !domainInfoStatus(t, out, "sub.example.com", warpSubStatusNginxReady) {
		t.Fatalf("保存后 sub.example.com 应显示已挂接: %v", out["domain_info"])
	}

	// 无证书：报错且不保存域名
	out = post(`{"domain":"nocert.test"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "证书") {
		t.Fatalf("无证书应报错: %v", out)
	}
	st := loadVPNGateSubLocked()
	if st.Domain == "nocert.test" {
		t.Fatalf("无证书域名不应被保存: %q", st.Domain)
	}
}

func domainInfoStatus(t *testing.T, out map[string]any, domain, want string) bool {
	t.Helper()
	raw, _ := json.Marshal(out["domain_info"])
	var infos []warpSubDomainInfo
	if err := json.Unmarshal(raw, &infos); err != nil {
		t.Fatal(err)
	}
	for _, it := range infos {
		if it.Domain == domain {
			return it.Status == want && it.Label == warpSubStatusLabel(want)
		}
	}
	return false
}

// nginx -t 不过时：站点/配置文件恢复原样，新写的片段也清掉。
func TestWarpSubNginxRollbackOnTestFailure(t *testing.T) {
	lp, fake := setupPanel(t)
	confPath := writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	writeSelfStealCert(t, lp, "certonly.test")
	fake.fail = []string{"nginx -t"}

	if _, _, err := applyWarpSubNginx("attach.example.com", nil); err == nil {
		t.Fatal("nginx -t 不过时挂接应报错")
	}
	if blob, _ := os.ReadFile(confPath); string(blob) != warpSubTestTwoBlocks {
		t.Fatalf("挂接失败应回滚站点配置:\n%s", blob)
	}
	if pathExists(warpSubSnippetPath("attach.example.com")) {
		t.Fatal("挂接失败应清掉新写的片段")
	}

	if _, _, err := applyWarpSubNginx("certonly.test", nil); err == nil {
		t.Fatal("nginx -t 不过时建站应报错")
	}
	if pathExists(warpSubSitePath("certonly.test")) {
		t.Fatal("建站失败应删掉新站点文件")
	}
	if pathExists(warpSubSnippetPath("certonly.test")) {
		t.Fatal("建站失败应清掉新写的片段")
	}
}

// v1.7.86：删除订阅接口——清理挂接 include、删掉新建的专属站点与片段，
// 删 warp-vpngate-sub.json 让旧令牌 403、旧设置清空，其它 Nginx 配置不动。
func TestVPNGateSubDeleteCleansNginxAndInvalidatesToken(t *testing.T) {
	lp, fake := setupPanel(t)
	attachPath := writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	keepBody := "server {\n    listen 443 ssl;\n    server_name keep.example.com;\n    location / { return 200; }\n}\n"
	keepPath := writeWarpSubTestSite(t, lp, "keep.conf", keepBody)
	writeSelfStealCert(t, lp, "certonly.test")
	if _, _, err := applyWarpSubNginx("attach.example.com", nil); err != nil {
		t.Fatalf("挂接失败: %v", err)
	}
	if _, _, err := applyWarpSubNginx("certonly.test", nil); err != nil {
		t.Fatalf("建站失败: %v", err)
	}
	sitePath := warpSubSitePath("certonly.test")
	if !pathExists(sitePath) || !pathExists(warpSubSnippetPath("attach.example.com")) || !pathExists(warpSubSnippetPath("certonly.test")) {
		t.Fatal("删除前应已有站点与片段")
	}
	oldToken := "oldtoken1234567890abcdef"
	vpngateSubMu.Lock()
	st := loadVPNGateSubLocked()
	st.Token = oldToken
	st.Enabled = true
	st.Domain = "attach.example.com"
	st.Nodes = []vpngateSubNode{{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Config: testOVPN}}
	if err := saveVPNGateSubLocked(st); err != nil {
		vpngateSubMu.Unlock()
		t.Fatal(err)
	}
	vpngateSubMu.Unlock()

	mark := fake.snapshot()
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/delete", strings.NewReader("{}"))
	r.Host = "panel.example.com"
	handleVPNGateSubDelete(rec, r)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
	}
	if out["error"] != nil {
		t.Fatalf("删除订阅失败: %v", out["error"])
	}
	if out["kind"] != "vpngate" || out["enabled"] != false {
		t.Fatalf("返回应是干净的默认状态: %+v", out)
	}
	msg, _ := out["nginx_message"].(string)
	if !strings.Contains(msg, "已清理") || !strings.Contains(msg, "站点 1 个") {
		t.Fatalf("应带回 Nginx 清理提示: %q", msg)
	}
	if url, _ := out["url"].(string); url != "" {
		t.Fatalf("删除后不应自动生成新令牌链接: %q", url)
	}
	if out["has_token"] != false {
		t.Fatalf("删除后应 has_token=false: %+v", out)
	}
	if !fake.hasSince(mark, "nginx -t") {
		t.Fatal("清理 Nginx 配置应跑 nginx -t 校验")
	}

	// 旧令牌立即失效（403）。
	oldRec := httptest.NewRecorder()
	handleVPNGateSub(oldRec, httptest.NewRequest(http.MethodGet, "/sub-warp/"+oldToken, nil))
	if oldRec.Code != http.StatusForbidden {
		t.Fatalf("旧令牌应 403，得到 %d: %s", oldRec.Code, oldRec.Body.String())
	}
	// 状态文件已删除，重新读取为默认空状态（无令牌、关闭、无域名/缓存）。
	st2 := loadVPNGateSubLocked()
	if st2.Token != "" || st2.Enabled || st2.Domain != "" || len(st2.Nodes) != 0 {
		t.Fatalf("删除后状态应是全新的默认空状态: %+v", st2)
	}
	if _, err := os.Stat(warpSubPathForKind(warpSubKindVPNGate)); !os.IsNotExist(err) {
		t.Fatalf("删除后状态文件应不存在: %v", err)
	}
	// 已有站点的 include 行摘干净，原文逐字恢复；新建站点与片段都没了。
	if blob, _ := os.ReadFile(attachPath); string(blob) != warpSubTestTwoBlocks {
		t.Fatalf("attach.conf 应恢复到挂接前原文:\n%s", blob)
	}
	if pathExists(sitePath) {
		t.Fatal("新建的 warp-sub 专属站点应被删除")
	}
	if pathExists(warpSubSnippetPath("attach.example.com")) || pathExists(warpSubSnippetPath("certonly.test")) {
		t.Fatal("托管片段应被删除")
	}
	if entries, err := os.ReadDir(warpSubSnippetDir()); err == nil && len(entries) != 0 {
		t.Fatalf("subwarp 目录应清空: %v", entries)
	}
	if blob, _ := os.ReadFile(keepPath); string(blob) != keepBody {
		t.Fatalf("无关 Nginx 配置不应被改动:\n%s", blob)
	}
}

// v1.7.86：nginx -t 不过时删除订阅要整体回滚——Nginx 配置、片段、状态
// 文件与旧令牌都原样保留，并返回错误。
func TestVPNGateSubDeleteRollbackOnNginxFailure(t *testing.T) {
	lp, fake := setupPanel(t)
	attachPath := writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	writeSelfStealCert(t, lp, "certonly.test")
	if _, _, err := applyWarpSubNginx("attach.example.com", nil); err != nil {
		t.Fatalf("挂接失败: %v", err)
	}
	if _, _, err := applyWarpSubNginx("certonly.test", nil); err != nil {
		t.Fatalf("建站失败: %v", err)
	}
	sitePath := warpSubSitePath("certonly.test")
	oldToken := "oldtoken1234567890abcdef"
	vpngateSubMu.Lock()
	st := loadVPNGateSubLocked()
	st.Token = oldToken
	st.Enabled = true
	st.Domain = "attach.example.com"
	if err := saveVPNGateSubLocked(st); err != nil {
		vpngateSubMu.Unlock()
		t.Fatal(err)
	}
	vpngateSubMu.Unlock()
	attachAfter, _ := os.ReadFile(attachPath)

	fake.fail = []string{"nginx -t"}
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/delete", strings.NewReader("{}"))
	r.Host = "panel.example.com"
	handleVPNGateSubDelete(rec, r)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
	}
	if out["error"] == nil {
		t.Fatalf("nginx -t 不过时应返回错误: %+v", out)
	}
	if blob, _ := os.ReadFile(attachPath); string(blob) != string(attachAfter) {
		t.Fatalf("attach.conf 应回滚回删除前内容:\n%s", blob)
	}
	if !pathExists(sitePath) || !pathExists(warpSubSnippetPath("attach.example.com")) || !pathExists(warpSubSnippetPath("certonly.test")) {
		t.Fatal("失败时站点与片段应回滚保留")
	}
	st2 := loadVPNGateSubLocked()
	if st2.Token != oldToken || !st2.Enabled || st2.Domain != "attach.example.com" {
		t.Fatalf("失败时订阅状态应与删除前一致: %+v", st2)
	}
}

// v1.7.87：两组订阅的令牌/状态完全独立；共用 /sub-warp/ Nginx 挂接时，删一组
// 时另一组仍用该域名则保留 Nginx，删最后一组才清理。
func TestWarpSubTwoKindsIndependentAndSharedNginx(t *testing.T) {
	lp, fake := setupPanel(t)
	attachPath := writeWarpSubTestSite(t, lp, "attach.conf", warpSubTestTwoBlocks)
	writeSelfStealCert(t, lp, "attach.example.com")
	mark := fake.snapshot()
	warpStoreMu.Lock()
	err := saveWarpStoreLocked(&warpStore{Nodes: []*warpIdentity{{
		ID: "w1", Name: "WARP", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}}})
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	oldFetch := vpngateSubFetch
	t.Cleanup(func() { vpngateSubFetch = oldFetch })
	vpngateSubFetch = func() ([]Node, error) {
		return []Node{{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Residential: true, Config: testOVPN}}, nil
	}
	postConfig := func(body string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/config", strings.NewReader(body))
		r.Host = "panel.example.com"
		handleVPNGateSubConfig(rec, r)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
		}
		if out["error"] != nil {
			t.Fatalf("配置保存失败: %v", out["error"])
		}
		return out
	}
	vout := postConfig(`{"kind":"vpngate","domain":"attach.example.com","enabled":true}`)
	if vout["nginx_action"] != "attached" {
		t.Fatalf("vpngate 应挂接 Nginx: %+v", vout)
	}
	eout := postConfig(`{"kind":"endpoints","domain":"attach.example.com","enabled":true}`)
	if eout["nginx_action"] != "" {
		t.Fatalf("endpoints 复用同一域名不应重复改 Nginx: %+v", eout)
	}
	vtoken := strings.TrimPrefix(vout["url"].(string), "https://attach.example.com/sub-warp/")
	etoken := strings.TrimPrefix(eout["url"].(string), "https://attach.example.com/sub-warp/")
	if vtoken == "" || etoken == "" || vtoken == etoken {
		t.Fatalf("两组应有各自独立令牌: vpngate=%q endpoints=%q", vtoken, etoken)
	}
	get := func(tok string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handleVPNGateSub(rec, httptest.NewRequest(http.MethodGet, "/sub-warp/"+tok, nil))
		return rec
	}
	if rec := get(vtoken); rec.Code != http.StatusOK {
		t.Fatalf("vpngate 订阅应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(etoken); rec.Code != http.StatusOK {
		t.Fatalf("endpoints 订阅应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}

	// 重置 endpoints 令牌：只影响 endpoints。
	rr := httptest.NewRecorder()
	handleVPNGateSubResetToken(rr, httptest.NewRequest(http.MethodPost,
		"/api/warp/vpngate-sub/reset-token", strings.NewReader(`{"kind":"endpoints"}`)))
	var rout map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &rout); err != nil {
		t.Fatalf("重置返回不是 JSON: %s", rr.Body.String())
	}
	if rout["error"] != nil || rout["kind"] != "endpoints" {
		t.Fatalf("重置 endpoints 令牌失败: %+v", rout)
	}
	newEToken := strings.TrimPrefix(rout["url"].(string), "https://attach.example.com/sub-warp/")
	if newEToken == "" || newEToken == etoken {
		t.Fatalf("重置后应换新令牌: old=%q new=%q", etoken, newEToken)
	}
	if rec := get(etoken); rec.Code != http.StatusForbidden {
		t.Fatalf("旧 endpoints 令牌应 403，得到 %d", rec.Code)
	}
	if rec := get(newEToken); rec.Code != http.StatusOK {
		t.Fatalf("新 endpoints 令牌应 200，得到 %d", rec.Code)
	}
	if rec := get(vtoken); rec.Code != http.StatusOK {
		t.Fatalf("重置 endpoints 不应影响 vpngate: %d", rec.Code)
	}

	// 关闭 vpngate：只拒 vpngate，endpoints 照常。
	postConfig(`{"kind":"vpngate","enabled":false}`)
	if rec := get(vtoken); rec.Code != http.StatusForbidden {
		t.Fatalf("关闭后 vpngate 应 403，得到 %d", rec.Code)
	}
	if rec := get(newEToken); rec.Code != http.StatusOK {
		t.Fatalf("关闭 vpngate 不应影响 endpoints: %d", rec.Code)
	}
	postConfig(`{"kind":"vpngate","enabled":true}`)
	if rec := get(vtoken); rec.Code != http.StatusOK {
		t.Fatalf("重新开启后 vpngate 应 200，得到 %d", rec.Code)
	}

	del := func(kind string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/delete",
			strings.NewReader(`{"kind":"`+kind+`"}`))
		r.Host = "panel.example.com"
		handleVPNGateSubDelete(rec, r)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("删除返回不是 JSON: %v %s", err, rec.Body.String())
		}
		if out["error"] != nil {
			t.Fatalf("删除 %s 失败: %v", kind, out["error"])
		}
		if out["enabled"] != false || out["has_token"] != false || out["url"] != "" {
			t.Fatalf("删除 %s 后应返回空链接默认状态（不自动生成令牌）: %+v", kind, out)
		}
		return out
	}
	before, _ := os.ReadFile(attachPath)
	// 删除 vpngate：endpoints 仍配置 attach.example.com → 保留共享 Nginx。
	dv := del("vpngate")
	if dv["nginx_kept"] != true {
		t.Fatalf("endpoints 仍用同域名时应保留 Nginx: %+v", dv)
	}
	if msg, _ := dv["nginx_message"].(string); !strings.Contains(msg, "保留") {
		t.Fatalf("应提示保留 Nginx: %q", msg)
	}
	if blob, _ := os.ReadFile(attachPath); string(blob) != string(before) {
		t.Fatalf("保留时 Nginx 挂接不应被改动:\n%s", blob)
	}
	if !pathExists(warpSubSnippetPath("attach.example.com")) {
		t.Fatal("保留时托管片段不应被删")
	}
	if rec := get(vtoken); rec.Code != http.StatusForbidden {
		t.Fatalf("删除后旧 vpngate 令牌应 403，得到 %d", rec.Code)
	}
	if rec := get(newEToken); rec.Code != http.StatusOK {
		t.Fatalf("删除 vpngate 不应影响 endpoints: %d", rec.Code)
	}

	// 删除最后一组 endpoints：另一组（vpngate）已无域名 → 清理 Nginx。
	de := del("endpoints")
	if de["nginx_kept"] != false || !strings.Contains(de["nginx_message"].(string), "已清理") {
		t.Fatalf("删最后一组应清理 Nginx: %+v", de)
	}
	if blob, _ := os.ReadFile(attachPath); string(blob) != warpSubTestTwoBlocks {
		t.Fatalf("attach.conf 应恢复到挂接前原文:\n%s", blob)
	}
	if pathExists(warpSubSnippetPath("attach.example.com")) {
		t.Fatal("删最后一组后托管片段应被删除")
	}
	if rec := get(newEToken); rec.Code != http.StatusForbidden {
		t.Fatalf("删除后旧 endpoints 令牌应 403，得到 %d", rec.Code)
	}
	if !fake.hasSince(mark, "nginx -t") {
		t.Fatal("挂接/清理 Nginx 应跑 nginx -t 校验")
	}
}
