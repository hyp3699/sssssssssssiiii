package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const testOVPN = "client\r\ndev tun\r\nproto udp\r\nremote 203.0.113.7 1194\r\n" +
	"cipher AES-128-CBC\r\nauth SHA1\r\ncomp-lzo\r\nauth-user-pass\r\n" +
	"<ca>\n-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n</ca>\n" +
	"<cert>\n-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----\n</cert>\n" +
	"<key>\n-----BEGIN PRIVATE KEY-----\nMIIBkey\n-----END PRIVATE KEY-----\n</key>\n"

func testSubLayout(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	old := layoutOverride
	layoutOverride = &panelLayout{
		WarpFile: filepath.Join(dir, "warp-nodes.json"),
		ConfDir:  filepath.Join(dir, "conf"),
	}
	t.Cleanup(func() { layoutOverride = old })
	warpStoreMu.Lock()
	err := saveWarpStoreLocked(&warpStore{Nodes: []*warpIdentity{{
		ID: "w1", Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}}})
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}

func TestOvpnToThroneProfile(t *testing.T) {
	doc, err := ovpnToThroneProfile(testOVPN, "出口-JP-203.0.113.7-家宽")
	if err != nil {
		t.Fatal(err)
	}
	if doc["type"] != "openvpn" || doc["tag"] != "出口-JP-203.0.113.7-家宽" {
		t.Fatalf("type/tag 不对: %+v", doc)
	}
	servers := doc["servers"].([]map[string]any)
	if len(servers) != 1 || servers[0]["server"] != "203.0.113.7" || servers[0]["server_port"] != 1194 {
		t.Fatalf("servers 不对: %+v", servers)
	}
	if doc["network"] != "udp" || doc["auth"] != "SHA1" {
		t.Fatalf("network/auth 不对: %+v", doc)
	}
	// v1.7.86：TLS 模式不能带顶层 cipher（Throne 导入会报「只有静态密钥模式使用 Cipher」），
	// 老算法只能放进 data_ciphers。
	if _, has := doc["cipher"]; has {
		t.Fatalf("TLS 模式不应写顶层 cipher: %+v", doc)
	}
	dc := doc["data_ciphers"].([]string)
	if len(dc) != 1 || dc[0] != "AES-128-CBC" {
		t.Fatalf("data_ciphers 应带上 cipher 老算法: %v", dc)
	}
	if doc["username"] != "vpn" || doc["password"] != "vpn" {
		t.Fatalf("凭据应默认 vpn/vpn: %+v", doc)
	}
	tls := doc["tls"].(map[string]any)
	if _, ok := tls["certificate"]; !ok {
		t.Fatalf("tls 缺 certificate: %+v", tls)
	}
	if _, err := ovpnToThroneProfile("client\ndev tun\n", "x"); err == nil {
		t.Fatal("没 remote 应报错")
	}
}

func TestBuildVPNGateSubLinesGroups(t *testing.T) {
	testSubLayout(t)
	warp := &warpIdentity{
		ID: "w1", Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}
	exits := []vpngateSubNode{
		{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Residential: true, Config: testOVPN},
		{HostName: "b", IP: "203.0.113.7", CountryCode: "JP", Residential: false, Config: testOVPN},
	}
	lines, _ := buildVPNGateSubLines(warp, exits, nil)
	if len(lines) != 3 {
		t.Fatalf("应 1 直连 + 2 出口 = 3 行，得到 %d: %v", len(lines), lines)
	}
	if !strings.HasPrefix(lines[0], "throne://add/") {
		t.Fatalf("WARP 直连应是 throne 链接: %s", lines[0])
	}
	names := map[string]bool{}
	for _, line := range lines {
		blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, "throne://add/"))
		if err != nil {
			t.Fatalf("链接解不开: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(blob, &doc); err != nil {
			t.Fatal(err)
		}
		tag, _ := doc["tag"].(string)
		if tag == "" || names[tag] {
			t.Fatalf("命名应非空且唯一: %q", tag)
		}
		names[tag] = true
	}
	if !names["WARP直连-WARP-MASQUE"] {
		t.Fatalf("缺 WARP 直连命名: %v", names)
	}
	found := 0
	for n := range names {
		if strings.HasPrefix(n, "出口-JP-203.0.113.7-") {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("出口命名应 2 条且唯一: %v", names)
	}
}

func TestPanelNodeSubLines(t *testing.T) {
	used := map[string]bool{}
	unique := func(name string) string {
		if !used[name] {
			used[name] = true
			return name
		}
		return name + "-2"
	}
	nodes := []*node{
		{Kind: "vless-reality", Protocol: "vless", Remark: "美西",
			Links: []string{"vless://u@example.com:443?security=reality#%E7%BE%8E%E8%A5%BF"}},
		{Kind: "shadowtls", Protocol: "shadowtls", Remark: "影子",
			Links: []string{"shadowtls://x@example.com:443#影子"}},
		{Kind: "socks5", Protocol: "socks", Remark: "无链"},
	}
	lines, skipped := panelNodeSubLines(nodes, unique)
	if len(lines) != 1 || !strings.Contains(lines[0], "#") ||
		!strings.HasPrefix(linkFragmentName(lines[0]), "面板节点-") {
		t.Fatalf("面板节点行不对: %v", lines)
	}
	if len(skipped) != 2 {
		t.Fatalf("应跳过并列明 2 个: %v", skipped)
	}
}

func TestVPNGateSubFetchIntervalAndFallback(t *testing.T) {
	testSubLayout(t)
	var calls atomic.Int32
	old := vpngateSubFetch
	t.Cleanup(func() { vpngateSubFetch = old })
	vpngateSubFetch = func() ([]Node, error) {
		calls.Add(1)
		return []Node{
			{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Residential: true, Config: testOVPN},
			{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Config: testOVPN},
			{HostName: "bad", IP: "203.0.113.8", CountryCode: "US", Config: "client\n"},
		}, nil
	}
	st, err := refreshVPNGateSub(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Nodes) != 1 || st.Skipped != 2 {
		t.Fatalf("去重/坏配置跳过不对: nodes=%d skipped=%d", len(st.Nodes), st.Skipped)
	}
	// 间隔内再请求不重复拉。
	if _, err := refreshVPNGateSub(false); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("间隔内不应重复拉取，calls=%d", calls.Load())
	}
	// 强制刷新拉取失败：降级旧缓存，不报错，状态记下。
	vpngateSubFetch = func() ([]Node, error) { return nil, errors.New("镜像 429") }
	st, err = refreshVPNGateSub(true)
	if err != nil {
		t.Fatalf("有缓存时拉取失败不应报错: %v", err)
	}
	if len(st.Nodes) != 1 || st.LastError == "" {
		t.Fatalf("应保留旧缓存并记失败状态: %+v", st)
	}
}

func TestVPNGateSubHandlerAuthAndFetch(t *testing.T) {
	testSubLayout(t)
	var calls atomic.Int32
	old := vpngateSubFetch
	t.Cleanup(func() { vpngateSubFetch = old })
	vpngateSubFetch = func() ([]Node, error) {
		calls.Add(1)
		return []Node{{HostName: "a", IP: "203.0.113.7", CountryCode: "JP",
			Residential: true, Config: testOVPN}}, nil
	}
	// 先建令牌。
	vpngateSubMu.Lock()
	st := loadVPNGateSubLocked()
	ensureVPNGateSubTokenLocked(st)
	token := st.Token
	_ = saveVPNGateSubLocked(st)
	vpngateSubMu.Unlock()

	// 默认关闭：正确令牌也拒绝，且不触发拉取。
	off := httptest.NewRecorder()
	handleVPNGateSub(off, httptest.NewRequest(http.MethodGet, "/sub-warp/"+token, nil))
	if off.Code != http.StatusForbidden || calls.Load() != 0 {
		t.Fatalf("默认关闭应 403 且不拉取: code=%d calls=%d", off.Code, calls.Load())
	}
	vpngateSubMu.Lock()
	st = loadVPNGateSubLocked()
	st.Enabled = true
	_ = saveVPNGateSubLocked(st)
	vpngateSubMu.Unlock()

	bad := httptest.NewRecorder()
	handleVPNGateSub(bad, httptest.NewRequest(http.MethodGet, "/sub-warp/wrong", nil))
	if bad.Code != http.StatusForbidden {
		t.Fatalf("错令牌应 403，得到 %d", bad.Code)
	}
	if calls.Load() != 0 {
		t.Fatal("错令牌不应触发拉取")
	}

	rec := httptest.NewRecorder()
	handleVPNGateSub(rec, httptest.NewRequest(http.MethodGet, "/sub-warp/"+token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("订阅应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}
	if calls.Load() != 1 {
		t.Fatalf("订阅请求应触发拉取，calls=%d", calls.Load())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "throne://add/") {
		t.Fatalf("订阅应含 throne 链接: %s", body)
	}
	// 间隔内第二次更新不重复拉。
	rec2 := httptest.NewRecorder()
	handleVPNGateSub(rec2, httptest.NewRequest(http.MethodGet, "/sub-warp/"+token, nil))
	if rec2.Code != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("间隔内第二次应 200 且不拉取: code=%d calls=%d", rec2.Code, calls.Load())
	}
}

// 有访问路径时 /sub-warp/<token> 不能被 StripBasePath 拦成 404（和 /sub-json/ 一样直通），
// 且 GET 能穿过 auth.Wrap 到达内层 handler。
func TestVPNGateSubBypassesBasePath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "basepath"), []byte("abc123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	basePathMu.RLock()
	oldCur, oldDir := basePathCur, basePathDir
	basePathMu.RUnlock()
	t.Cleanup(func() {
		basePathMu.Lock()
		basePathCur, basePathDir = oldCur, oldDir
		basePathMu.Unlock()
	})
	if _, err := initBasePath(dir); err != nil {
		t.Fatal(err)
	}
	if currentBasePath() == "" {
		t.Skip("访问路径没生效")
	}
	hit := ""
	reached := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = r.URL.Path
		w.WriteHeader(http.StatusOK)
	})
	h := StripBasePath((&Auth{}).Wrap(reached))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub-warp/tok123", nil))
	if rec.Code != http.StatusOK || hit != "/sub-warp/tok123" {
		t.Fatalf("/sub-warp/ 应绕过访问路径并穿过鉴权到达内层: code=%d hit=%q", rec.Code, hit)
	}
	hit = ""
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/servers", nil))
	if hit != "" || rec.Code != http.StatusNotFound {
		t.Fatalf("其它路径仍要访问路径: code=%d hit=%q", rec.Code, hit)
	}
}

// 单页小窗里单独切开关（只发 enabled）不能冲掉已保存的域名/内容选项，
// 保存后返回的订阅链接始终带非空令牌。
func TestVPNGateSubConfigTogglePreservesAndReturnsURL(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "sub.example.com")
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
	cfg := func(body string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		handleVPNGateSubConfig(rec, httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/config", strings.NewReader(body)))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
		}
		if out["error"] != nil {
			t.Fatalf("配置保存失败: %v", out["error"])
		}
		return out
	}
	out := cfg(`{"warp_id":"w1","domain":"sub.example.com","panel_mode":"custom","panel_keys":["a.json"],"exit_mode":"custom","exit_countries":["JP"]}`)
	url, _ := out["url"].(string)
	token := strings.TrimPrefix(url, "https://sub.example.com/sub-warp/")
	if token == "" || token == url || strings.ContainsAny(token, "/") {
		t.Fatalf("保存后应返回带非空令牌的完整订阅链接: %q", url)
	}
	if out["domain"] != "sub.example.com" || out["panel_mode"] != "custom" || out["exit_mode"] != "custom" {
		t.Fatalf("保存后配置回显不对: %+v", out)
	}
	out = cfg(`{"enabled":true}`)
	if out["enabled"] != true {
		t.Fatalf("开关应已打开: %+v", out)
	}
	if out["domain"] != "sub.example.com" || out["panel_mode"] != "custom" || out["exit_mode"] != "custom" {
		t.Fatalf("只切开关不应冲掉域名/内容选项: %+v", out)
	}
	if ks, _ := out["panel_keys"].([]any); len(ks) != 1 || ks[0] != "a.json" {
		t.Fatalf("面板节点选择被冲掉: %v", out["panel_keys"])
	}
	if cs, _ := out["exit_countries_sel"].([]any); len(cs) != 1 || cs[0] != "JP" {
		t.Fatalf("出口国家选择被冲掉: %v", out["exit_countries_sel"])
	}
	out = cfg(`{"enabled":false}`)
	if out["enabled"] != false || out["domain"] != "sub.example.com" {
		t.Fatalf("关开关后设置应保留: %+v", out)
	}
}

// v1.7.86：panel_mode / exit_mode 为 none 时必须原样保存，生成订阅时
// 确实产出 0 条面板节点 / 0 条出口（只剩 WARP 直连），不能回落到 all。
func TestVPNGateSubNoneModesPersistAndEmitNothing(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-reality-1.txt"),
		[]byte("vless://u@node.example.com:23456?security=reality#节点A\n"), 0644); err != nil {
		t.Fatal(err)
	}
	warp := &warpIdentity{
		ID: "w1", Name: "WARP", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}
	warpStoreMu.Lock()
	err := saveWarpStoreLocked(&warpStore{Nodes: []*warpIdentity{warp}})
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	exits := []vpngateSubNode{
		{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Residential: true, Config: testOVPN},
		{HostName: "b", IP: "203.0.113.8", CountryCode: "US", Config: testOVPN},
	}
	// all：1 条 WARP 直连 + 1 条面板节点 + 2 条出口。
	allLines, _ := buildVPNGateSubLines(warp, exits, &vpngateSubState{PanelMode: "all", ExitMode: "all"})
	if len(allLines) != 4 {
		t.Fatalf("all 模式应 4 行（1 直连 + 1 面板 + 2 出口），得到 %d: %v", len(allLines), allLines)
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
		if out["error"] != nil {
			t.Fatalf("保存失败: %v", out["error"])
		}
		return out
	}
	out := post(`{"panel_mode":"custom","panel_keys":["vless-reality-1.json"],"exit_mode":"custom","exit_countries":["JP"]}`)
	if out["panel_mode"] != "custom" || out["exit_mode"] != "custom" {
		t.Fatalf("custom 模式回显不对: %+v", out)
	}
	customLines, _ := buildVPNGateSubLines(warp, exits, loadVPNGateSubLocked())
	if len(customLines) != 3 { // 1 直连 + 1 面板 + 1 出口（JP）
		t.Fatalf("custom 模式应 3 行，得到 %d: %v", len(customLines), customLines)
	}

	out = post(`{"panel_mode":"none","panel_keys":[],"exit_mode":"none","exit_countries":[]}`)
	if out["panel_mode"] != "none" || out["exit_mode"] != "none" {
		t.Fatalf("none 模式回显不对: %+v", out)
	}
	st := loadVPNGateSubLocked()
	if st.PanelMode != "none" || st.ExitMode != "none" {
		t.Fatalf("none 模式没有持久化: %+v", st)
	}
	noneLines, _ := buildVPNGateSubLines(warp, exits, st)
	if len(noneLines) != 1 || !strings.HasPrefix(noneLines[0], "throne://add/") {
		t.Fatalf("none 模式应只剩 WARP 直连 1 行，得到 %d: %v", len(noneLines), noneLines)
	}
	blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(noneLines[0], "throne://add/"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(blob, &doc); err != nil {
		t.Fatal(err)
	}
	if tag, _ := doc["tag"].(string); !strings.HasPrefix(tag, "WARP直连-") {
		t.Fatalf("剩下的一行应是 WARP 直连，得到 tag=%q", tag)
	}
	if _, has := doc["cipher"]; has {
		t.Fatalf("订阅里的 OpenVPN 配置不应带顶层 cipher: %+v", doc)
	}
}
