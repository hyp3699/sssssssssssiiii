package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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

func decodeThroneLines(t *testing.T, lines []string) []map[string]any {
	t.Helper()
	var docs []map[string]any
	for _, line := range lines {
		if !strings.HasPrefix(line, "throne://add/") {
			t.Fatalf("不是 throne 链接: %q", line)
		}
		blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, "throne://add/"))
		if err != nil {
			t.Fatalf("链接解不开: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(blob, &doc); err != nil {
			t.Fatalf("载荷不是 JSON: %v", err)
		}
		if _, has := doc["cipher"]; has {
			t.Fatalf("订阅里的配置不应带顶层 cipher: %+v", doc)
		}
		docs = append(docs, doc)
	}
	return docs
}

// vpngate 订阅：WARP 直连 + 全部 VPN Gate 出口，0 条面板节点（即使面板里有节点
// 带分享链接也不加入），也不按国家过滤。
func TestBuildVPNGateSubLinesGroupsNoPanel(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-reality-1.txt"),
		[]byte("vless://u@node.example.com:23456?security=reality#节点A\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if nodes, _ := listNodes(); len(nodes) == 0 {
		t.Fatal("测试环境应能列出面板节点（用于验证不会进订阅）")
	}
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
	warp := &warpIdentity{
		ID: "w1", Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}
	exits := []vpngateSubNode{
		{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Residential: true, Config: testOVPN},
		{HostName: "b", IP: "203.0.113.7", CountryCode: "JP", Residential: false, Config: testOVPN},
		{HostName: "c", IP: "203.0.113.8", CountryCode: "US", Config: testOVPN},
	}
	lines := buildVPNGateSubLines(warp, exits)
	if len(lines) != 4 {
		t.Fatalf("应 1 直连 + 3 出口 = 4 行，得到 %d: %v", len(lines), lines)
	}
	for _, line := range lines {
		if strings.Contains(line, "vless://") || strings.Contains(line, "面板节点-") {
			t.Fatalf("不应含面板节点: %s", line)
		}
	}
	docs := decodeThroneLines(t, lines)
	names := map[string]bool{}
	for _, doc := range docs {
		tag, _ := doc["tag"].(string)
		if tag == "" || names[tag] {
			t.Fatalf("命名应非空且唯一: %q", tag)
		}
		names[tag] = true
	}
	if !names["WARP直连-WARP-MASQUE"] {
		t.Fatalf("缺 WARP 直连命名: %v", names)
	}
	if docs[0]["type"] != "masque" {
		t.Fatalf("第一行应是 WARP 直连 masque 档: %+v", docs[0])
	}
	foundJP, foundUS := 0, 0
	for _, doc := range docs {
		if doc["type"] != "openvpn" {
			continue
		}
		tag, _ := doc["tag"].(string)
		if strings.HasPrefix(tag, "出口-JP-") {
			foundJP++
		}
		if strings.HasPrefix(tag, "出口-US-") {
			foundUS++
		}
	}
	if foundJP != 2 || foundUS != 1 {
		t.Fatalf("出口应全部加入（JP 2 + US 1），实际 JP=%d US=%d: %v", foundJP, foundUS, names)
	}
}

// endpoints 订阅：WARP 直连 + 四组全部地址跨组去重，名字带国家/组/地址且唯一。
func TestBuildWarpEndpointsSubLinesAllGroupsDedupe(t *testing.T) {
	warp := &warpIdentity{
		ID: "w1", Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}
	groups := warpEndpointGroups{
		WarpIPv6: []warpEndpointItem{
			{Endpoint: "[2606:4700::1]:443", Country: "美国"},
			{Endpoint: "[2606:4700::1]:443", Country: "美国"}, // 组内重复
		},
		WarpIPv4: []warpEndpointItem{
			{Endpoint: "47.236.6.10:8883", Country: "新加坡"},
			{Endpoint: "[2606:4700::1]:443", Country: "跨组重复"},
		},
		ZTIPv6: []warpEndpointItem{{Endpoint: "[2606:4700::2]:443", Country: "美国"}},
		ZTIPv4: []warpEndpointItem{{Endpoint: "103.192.212.176:443", Country: "日本"}},
	}
	lines := buildWarpEndpointsSubLines(warp, &groups)
	if len(lines) != 5 { // 1 直连 + 4 个去重端点
		t.Fatalf("应 1 直连 + 4 去重端点 = 5 行，得到 %d: %v", len(lines), lines)
	}
	docs := decodeThroneLines(t, lines)
	names := map[string]bool{}
	for _, doc := range docs {
		tag, _ := doc["tag"].(string)
		if tag == "" || names[tag] {
			t.Fatalf("命名应非空且唯一: %q", tag)
		}
		names[tag] = true
	}
	for _, want := range []string{
		"WARP直连-WARP-MASQUE",
		"端点-美国-WARP-IPv6-[2606:4700::1]:443",
		"端点-新加坡-WARP-IPv4-47.236.6.10:8883",
		"端点-美国-ZeroTrust-IPv6-[2606:4700::2]:443",
		"端点-日本-ZeroTrust-IPv4-103.192.212.176:443",
	} {
		if !names[want] {
			t.Errorf("缺命名 %q，实际: %v", want, names)
		}
	}
	// WARP 直连仍是原 endpoint；端点行换了地址/端口。
	servers := map[string]int{}
	for _, doc := range docs {
		if doc["type"] != "masque" {
			t.Fatalf("masque 身份应生成 masque 配置档: %+v", doc)
		}
		host, _ := doc["server"].(string)
		port, _ := doc["server_port"].(float64)
		servers[net.JoinHostPort(host, strconv.Itoa(int(port)))] = 1
	}
	for _, ep := range []string{"162.159.198.2:443", "[2606:4700::1]:443", "47.236.6.10:8883", "[2606:4700::2]:443", "103.192.212.176:443"} {
		if servers[ep] == 0 {
			t.Errorf("订阅里缺 endpoint %s，实际: %v", ep, servers)
		}
	}
}

// 内置快照（loadWarpEndpoints 无缓存时回退）四组全部地址都要进 endpoints 订阅。
func TestWarpEndpointsSubBuiltinCoversAllFourGroups(t *testing.T) {
	_, _ = setupPanel(t)
	cache := loadWarpEndpoints()
	items := warpEndpointSubItems(&cache.Groups)
	if len(items) != 41 {
		t.Fatalf("内置快照应有 41 个去重端点（24+1+12+4），得到 %d", len(items))
	}
	perGroup := map[string]int{}
	seen := map[string]bool{}
	for _, it := range items {
		perGroup[it.GroupKey]++
		if seen[it.Endpoint] {
			t.Fatalf("端点重复: %s", it.Endpoint)
		}
		seen[it.Endpoint] = true
	}
	for _, key := range []string{"warp_ipv6", "warp_ipv4", "zt_ipv6", "zt_ipv4"} {
		if perGroup[key] == 0 {
			t.Errorf("内置快照缺组 %s: %v", key, perGroup)
		}
	}
	warp := &warpIdentity{
		ID: "w1", Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}
	lines := buildWarpEndpointsSubLines(warp, &cache.Groups)
	if len(lines) != 1+len(items) {
		t.Fatalf("应 1 直连 + %d 端点，得到 %d", len(items), len(lines))
	}
	docs := decodeThroneLines(t, lines)
	names := map[string]bool{}
	for _, doc := range docs {
		if tag, _ := doc["tag"].(string); tag != "" {
			if names[tag] {
				t.Fatalf("命名重复: %q", tag)
			}
			names[tag] = true
		}
	}
	// 四组都至少有一个具体地址出现在订阅里。
	for _, needle := range []string{
		"[2602:fc59:b0:64::a29f:c602]:443", // WARP IPv6
		"47.236.6.10:8883",                 // WARP IPv4
		"[2602:fc59:b0:64::a29f:c502]:443", // ZeroTrust IPv6
		"103.192.212.176:443",              // ZeroTrust IPv4
	} {
		found := false
		for tag := range names {
			if strings.Contains(tag, needle) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("订阅缺组内地址 %s", needle)
		}
	}
}

// 公开订阅入口：两组令牌各自独立；面板节点绝不进订阅；Profile-Title 区分两组。
func TestWarpSubHandlerEmitsBothKindsWithoutPanelNodes(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-reality-1.txt"),
		[]byte("vless://u@node.example.com:23456?security=reality#节点A\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if nodes, _ := listNodes(); len(nodes) == 0 {
		t.Fatal("测试环境应能列出面板节点")
	}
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
	// vpngate 用缓存（FetchedAt 刚更新）避免联网拉取。
	vpngateSubMu.Lock()
	vst := loadWarpSubLocked(warpSubKindVPNGate)
	vst.Token = "vpngatetok1234567890abcdef12345"
	vst.Enabled = true
	vst.Nodes = []vpngateSubNode{{HostName: "a", IP: "203.0.113.7", CountryCode: "JP", Residential: true, Config: testOVPN}}
	vst.FetchedAt = time.Now().Format(time.RFC3339)
	if err := saveWarpSubLocked(warpSubKindVPNGate, vst); err != nil {
		vpngateSubMu.Unlock()
		t.Fatal(err)
	}
	est := loadWarpSubLocked(warpSubKindEndpoints)
	est.Token = "endpointtok1234567890abcdef123"
	est.Enabled = true
	if err := saveWarpSubLocked(warpSubKindEndpoints, est); err != nil {
		vpngateSubMu.Unlock()
		t.Fatal(err)
	}
	vpngateSubMu.Unlock()

	rec := httptest.NewRecorder()
	handleVPNGateSub(rec, httptest.NewRequest(http.MethodGet, "/sub-warp/"+vst.Token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("vpngate 订阅应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Profile-Title") != "WARP+VPN Gate 出口" {
		t.Fatalf("vpngate Profile-Title 不对: %q", rec.Header().Get("Profile-Title"))
	}
	body := rec.Body.String()
	if strings.Contains(body, "vless://") || strings.Contains(body, "面板节点-") {
		t.Fatalf("vpngate 订阅不应含面板节点:\n%s", body)
	}
	if n := strings.Count(strings.TrimSpace(body), "\n") + 1; n != 2 {
		t.Fatalf("vpngate 订阅应 1 直连 + 1 出口 = 2 行，得到 %d:\n%s", n, body)
	}

	rec2 := httptest.NewRecorder()
	handleVPNGateSub(rec2, httptest.NewRequest(http.MethodGet, "/sub-warp/"+est.Token, nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("endpoints 订阅应 200，得到 %d: %s", rec2.Code, rec2.Body.String())
	}
	if rec2.Header().Get("Profile-Title") != "WARP 端点" {
		t.Fatalf("endpoints Profile-Title 不对: %q", rec2.Header().Get("Profile-Title"))
	}
	body2 := rec2.Body.String()
	if strings.Contains(body2, "vless://") || strings.Contains(body2, "面板节点-") {
		t.Fatalf("endpoints 订阅不应含面板节点:\n%s", body2)
	}
	if n := strings.Count(strings.TrimSpace(body2), "\n") + 1; n != 42 {
		t.Fatalf("endpoints 订阅应 1 直连 + 41 端点 = 42 行，得到 %d", n)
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
	// endpoints 的状态文件/令牌不存在时，其错令牌同样 403。
	rec3 := httptest.NewRecorder()
	handleVPNGateSub(rec3, httptest.NewRequest(http.MethodGet, "/sub-warp/endpoints-not-enabled", nil))
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("未开启的 endpoints 令牌应 403，得到 %d", rec3.Code)
	}
}

// 有访问路径时 /sub-warp/<token> 不能被 StripBasePath 拦成 404（和 /sub-json/ 一样直通），
// 且两组令牌的 GET 都能穿过 auth.Wrap 到达内层 handler。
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
	for _, tok := range []string{"vpngatetok1234567890", "endpointtok1234567890"} {
		hit = ""
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub-warp/"+tok, nil))
		if rec.Code != http.StatusOK || hit != "/sub-warp/"+tok {
			t.Fatalf("/sub-warp/%s 应绕过访问路径并穿过鉴权到达内层: code=%d hit=%q", tok, rec.Code, hit)
		}
	}
	hit = ""
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/servers", nil))
	if hit != "" || rec.Code != http.StatusNotFound {
		t.Fatalf("其它路径仍要访问路径: code=%d hit=%q", rec.Code, hit)
	}
}

// 单页小窗里单独切开关（只发 kind+enabled）不能冲掉已保存的域名/WARP 身份，
// 保存后返回的订阅链接始终带非空令牌；两组订阅的状态/令牌互不影响。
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
	out := cfg(`{"kind":"vpngate","warp_id":"w1","domain":"sub.example.com"}`)
	if out["kind"] != "vpngate" {
		t.Fatalf("kind 回显不对: %+v", out)
	}
	url, _ := out["url"].(string)
	token := strings.TrimPrefix(url, "https://sub.example.com/sub-warp/")
	if token == "" || token == url || strings.ContainsAny(token, "/") {
		t.Fatalf("保存后应返回带非空令牌的完整订阅链接: %q", url)
	}
	if out["domain"] != "sub.example.com" || out["warp_id"] != "w1" {
		t.Fatalf("保存后配置回显不对: %+v", out)
	}
	out = cfg(`{"kind":"vpngate","enabled":true}`)
	if out["enabled"] != true {
		t.Fatalf("开关应已打开: %+v", out)
	}
	if out["domain"] != "sub.example.com" || out["warp_id"] != "w1" {
		t.Fatalf("只切开关不应冲掉域名/WARP 身份: %+v", out)
	}
	if u, _ := out["url"].(string); u != url {
		t.Fatalf("只切开关不应重置令牌/域名: %q vs %q", u, url)
	}
	out = cfg(`{"kind":"vpngate","enabled":false}`)
	if out["enabled"] != false || out["domain"] != "sub.example.com" {
		t.Fatalf("关开关后设置应保留: %+v", out)
	}

	// endpoints 独立保存：自己的 token / 域名 / 开关，不动 vpngate。
	eout := cfg(`{"kind":"endpoints","domain":"sub.example.com","enabled":true}`)
	if eout["kind"] != "endpoints" || eout["enabled"] != true || eout["domain"] != "sub.example.com" {
		t.Fatalf("endpoints 配置回显不对: %+v", eout)
	}
	eurl, _ := eout["url"].(string)
	etoken := strings.TrimPrefix(eurl, "https://sub.example.com/sub-warp/")
	if etoken == "" || etoken == token {
		t.Fatalf("endpoints 应有独立令牌: vpngate=%q endpoints=%q", token, etoken)
	}
	cfg(`{"kind":"vpngate","enabled":true}`)
	st := loadWarpSubLocked(warpSubKindEndpoints)
	if !st.Enabled || st.Token != etoken || st.Domain != "sub.example.com" {
		t.Fatalf("改 vpngate 不应影响 endpoints: %+v", st)
	}
	// GET 状态按 kind 区分，缺省仍按 vpngate（兼容旧调用）。
	req := httptest.NewRequest(http.MethodGet, "/api/warp/vpngate-sub?kind=endpoints", nil)
	req.Host = "panel.example.com"
	rec := httptest.NewRecorder()
	handleVPNGateSubStatus(rec, req)
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["kind"] != "endpoints" || got["enabled"] != true {
		t.Fatalf("?kind=endpoints 状态不对: %+v", got)
	}
	req2 := httptest.NewRequest(http.MethodGet, "/api/warp/vpngate-sub", nil)
	req2.Host = "panel.example.com"
	rec2 := httptest.NewRecorder()
	handleVPNGateSubStatus(rec2, req2)
	var got2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &got2); err != nil {
		t.Fatal(err)
	}
	if got2["kind"] != "vpngate" {
		t.Fatalf("省略 kind 应默认 vpngate: %+v", got2)
	}
}
