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

// endpoints 订阅（普通 WARP MASQUE 身份）：WARP 直连 + 官方展开 28 条 +
// 只取 WarpIPv6+WarpIPv4 两组并按 endpoint 去重，绝不能混入 ZeroTrust
// 端点；名字带国家/组/地址且唯一。
func TestBuildWarpEndpointsSubLinesNormalPoolOnly(t *testing.T) {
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
	if len(lines) != 31 { // 1 直连 + 28 官方展开 + 2 个普通 WARP 去重端点
		t.Fatalf("应 1 直连 + 28 官方 + 2 普通 WARP 端点 = 31 行，得到 %d", len(lines))
	}
	docs := decodeThroneLines(t, lines)
	names := map[string]bool{}
	for _, doc := range docs {
		tag, _ := doc["tag"].(string)
		if tag == "" || names[tag] {
			t.Fatalf("命名应非空且唯一: %q", tag)
		}
		names[tag] = true
		if strings.Contains(tag, "ZeroTrust") {
			t.Fatalf("普通 WARP 身份订阅不应含 ZeroTrust 端点: %q", tag)
		}
	}
	for _, want := range []string{
		"WARP直连-WARP-MASQUE",
		"端点-美国-WARP-IPv6-[2606:4700::1]:443",
		"端点-新加坡-WARP-IPv4-47.236.6.10:8883",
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
	for _, ep := range []string{"162.159.198.2:443", "[2606:4700::1]:443", "47.236.6.10:8883"} {
		if servers[ep] == 0 {
			t.Errorf("订阅里缺 endpoint %s，实际: %v", ep, servers)
		}
	}
	for _, ep := range []string{"[2606:4700::2]:443", "103.192.212.176:443"} {
		if servers[ep] != 0 {
			t.Errorf("普通 WARP 订阅不应含 ZeroTrust endpoint %s: %v", ep, servers)
		}
	}
}

// endpoints 订阅（ZeroTrust 身份）：WARP 直连 + 只取 ZTIPv6+ZTIPv4 两组
// 并按 endpoint 去重，绝不能混入普通 WARP 端点。
func TestBuildWarpEndpointsSubLinesZeroTrustPoolOnly(t *testing.T) {
	warp := &warpIdentity{
		ID: "w2", Name: "ZT-TEAM", Type: "masque", ZeroTrust: true,
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.3", Endpoint: "162.159.197.2:443",
	}
	groups := warpEndpointGroups{
		WarpIPv6: []warpEndpointItem{{Endpoint: "[2606:4700::1]:443", Country: "美国"}},
		WarpIPv4: []warpEndpointItem{{Endpoint: "47.236.6.10:8883", Country: "新加坡"}},
		ZTIPv6: []warpEndpointItem{
			{Endpoint: "[2606:4700::2]:443", Country: "美国"},
			{Endpoint: "[2606:4700::2]:443", Country: "美国"}, // 组内重复
		},
		ZTIPv4: []warpEndpointItem{
			{Endpoint: "103.192.212.176:443", Country: "日本"},
			{Endpoint: "[2606:4700::2]:443", Country: "跨组重复"},
		},
	}
	lines := buildWarpEndpointsSubLines(warp, &groups)
	if len(lines) != 3 { // 1 直连 + 2 个 ZeroTrust 去重端点
		t.Fatalf("应 1 直连 + 2 ZeroTrust 端点 = 3 行，得到 %d: %v", len(lines), lines)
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
	firstTag, _ := docs[0]["tag"].(string)
	if firstTag != "WARP直连-ZT-TEAM" {
		t.Fatalf("第一行应是 WARP 直连: %q", firstTag)
	}
	for _, want := range []string{
		"WARP直连-ZT-TEAM",
		"端点-美国-ZeroTrust-IPv6-[2606:4700::2]:443",
		"端点-日本-ZeroTrust-IPv4-103.192.212.176:443",
	} {
		if !names[want] {
			t.Errorf("缺命名 %q，实际: %v", want, names)
		}
	}
	servers := map[string]int{}
	for _, doc := range docs {
		if doc["type"] != "masque" {
			t.Fatalf("masque 身份应生成 masque 配置档: %+v", doc)
		}
		host, _ := doc["server"].(string)
		port, _ := doc["server_port"].(float64)
		servers[net.JoinHostPort(host, strconv.Itoa(int(port)))] = 1
	}
	for _, ep := range []string{"162.159.197.2:443", "[2606:4700::2]:443", "103.192.212.176:443"} {
		if servers[ep] == 0 {
			t.Errorf("ZeroTrust 订阅里缺 endpoint %s，实际: %v", ep, servers)
		}
	}
	for _, ep := range []string{"[2606:4700::1]:443", "47.236.6.10:8883"} {
		if servers[ep] != 0 {
			t.Errorf("ZeroTrust 订阅不应含普通 WARP endpoint %s: %v", ep, servers)
		}
	}
}

// 内置快照（loadWarpEndpoints 无缓存时回退）按 WARP 身份分池：普通 WARP 只含
// WarpIPv6+WarpIPv4 去重 25 条，ZeroTrust 只含 ZTIPv6+ZTIPv4 去重 16 条。
func TestWarpEndpointsSubBuiltinPoolsSeparated(t *testing.T) {
	_, _ = setupPanel(t)
	cache := loadWarpEndpoints()
	normal := &warpIdentity{
		ID: "w1", Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}
	zt := &warpIdentity{
		ID: "w2", Name: "WARP-ZT", Type: "masque", ZeroTrust: true,
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.3", Endpoint: "162.159.197.2:443",
	}
	normalItems := warpEndpointSubItems(normal, &cache.Groups)
	if len(normalItems) != 25 {
		t.Fatalf("普通 WARP 端点池应有 25 个去重端点（24+1），得到 %d", len(normalItems))
	}
	ztItems := warpEndpointSubItems(zt, &cache.Groups)
	if len(ztItems) != 16 {
		t.Fatalf("ZeroTrust 端点池应有 16 个去重端点（12+4），得到 %d", len(ztItems))
	}
	for _, tc := range []struct {
		name  string
		items []warpEndpointSubItem
		want  []string
		ban   []string
	}{
		{"普通 WARP", normalItems, []string{"warp_ipv6", "warp_ipv4"}, []string{"zt_ipv6", "zt_ipv4"}},
		{"ZeroTrust", ztItems, []string{"zt_ipv6", "zt_ipv4"}, []string{"warp_ipv6", "warp_ipv4"}},
	} {
		perGroup := map[string]int{}
		seen := map[string]bool{}
		for _, it := range tc.items {
			perGroup[it.GroupKey]++
			if seen[it.Endpoint] {
				t.Fatalf("%s 端点重复: %s", tc.name, it.Endpoint)
			}
			seen[it.Endpoint] = true
		}
		for _, key := range tc.want {
			if perGroup[key] == 0 {
				t.Errorf("%s 池缺组 %s: %v", tc.name, key, perGroup)
			}
		}
		for _, key := range tc.ban {
			if perGroup[key] != 0 {
				t.Errorf("%s 池不应含组 %s: %v", tc.name, key, perGroup)
			}
		}
	}
	normalLines := buildWarpEndpointsSubLines(normal, &cache.Groups)
	if len(normalLines) != 1+28+len(normalItems) {
		t.Fatalf("普通 WARP 应 1 直连 + 28 官方 + %d 端点，得到 %d", len(normalItems), len(normalLines))
	}
	ztLines := buildWarpEndpointsSubLines(zt, &cache.Groups)
	if len(ztLines) != 1+len(ztItems) {
		t.Fatalf("ZeroTrust 应 1 直连 + %d 端点，得到 %d", len(ztItems), len(ztLines))
	}
	// 订阅正文是 throne://add/<base64>，要解码后看配置档名/服务器。
	tagsOf := func(lines []string) string {
		var b strings.Builder
		for _, doc := range decodeThroneLines(t, lines) {
			if tag, _ := doc["tag"].(string); tag != "" {
				b.WriteString(tag)
				b.WriteByte('\n')
			}
		}
		return b.String()
	}
	normalTags := tagsOf(normalLines)
	ztTags := tagsOf(ztLines)
	for _, needle := range []string{
		"[2602:fc59:b0:64::a29f:c602]:443", // WARP IPv6
		"47.236.6.10:8883",                 // WARP IPv4
	} {
		if !strings.Contains(normalTags, needle) {
			t.Errorf("普通 WARP 订阅缺地址 %s", needle)
		}
	}
	for _, needle := range []string{
		"[2602:fc59:b0:64::a29f:c502]:443", // ZeroTrust IPv6
		"103.192.212.176:443",              // ZeroTrust IPv4
	} {
		if !strings.Contains(ztTags, needle) {
			t.Errorf("ZeroTrust 订阅缺地址 %s", needle)
		}
	}
	// 两种订阅互不包含对方端点。
	for _, bad := range []string{"[2602:fc59:b0:64::a29f:c502]:443", "103.192.212.176:443", "ZeroTrust"} {
		if strings.Contains(normalTags, bad) {
			t.Errorf("普通 WARP 订阅不应含 ZeroTrust 地址 %s", bad)
		}
	}
	for _, bad := range []string{"[2602:fc59:b0:64::a29f:c602]:443", "47.236.6.10:8883", "WARP-IPv6", "WARP-IPv4"} {
		if strings.Contains(ztTags, bad) {
			t.Errorf("ZeroTrust 订阅不应含普通 WARP 地址 %s", bad)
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
	if n := strings.Count(strings.TrimSpace(body2), "\n") + 1; n != 54 {
		t.Fatalf("普通 WARP 身份 endpoints 订阅应 1 直连 + 28 官方 + 25 端点 = 54 行，得到 %d", n)
	}
	if strings.Contains(body2, "ZeroTrust") || strings.Contains(body2, "103.192.212.176:443") {
		t.Fatalf("普通 WARP 身份 endpoints 订阅不应含 ZeroTrust 端点:\n%s", body2)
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

// 单页小窗里单独切开关（只发 kind+enabled）不能冲掉已保存的域名/WARP 身份；
// 未开启时保存域名/身份不生成令牌也不返回链接；开启才生成令牌并返回链接；
// 关闭后保留令牌，重新开启恢复同一链接；两组订阅的状态/令牌互不影响。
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
	// 未开启：保存域名/WARP 身份不应静默生成令牌或返回链接。
	out := cfg(`{"kind":"vpngate","warp_id":"w1","domain":"sub.example.com"}`)
	if out["kind"] != "vpngate" {
		t.Fatalf("kind 回显不对: %+v", out)
	}
	if out["has_token"] != false || out["url"] != "" {
		t.Fatalf("未开启时保存域名不应生成令牌/链接: %+v", out)
	}
	if st := loadVPNGateSubLocked(); st.Token != "" || st.Enabled {
		t.Fatalf("未开启时不应落盘令牌: %+v", st)
	}
	if out["domain"] != "sub.example.com" || out["warp_id"] != "w1" {
		t.Fatalf("保存后配置回显不对: %+v", out)
	}
	// 开启才生成令牌并返回链接。
	out = cfg(`{"kind":"vpngate","enabled":true}`)
	if out["enabled"] != true || out["has_token"] != true {
		t.Fatalf("开关应已打开并生成令牌: %+v", out)
	}
	if out["domain"] != "sub.example.com" || out["warp_id"] != "w1" {
		t.Fatalf("只切开关不应冲掉域名/WARP 身份: %+v", out)
	}
	url, _ := out["url"].(string)
	token := strings.TrimPrefix(url, "https://sub.example.com/sub-warp/")
	if token == "" || token == url || strings.ContainsAny(token, "/") {
		t.Fatalf("开启后应返回带非空令牌的完整订阅链接: %q", url)
	}
	// 关闭保留令牌与原链接（不逼 Throne 重新导入）。
	out = cfg(`{"kind":"vpngate","enabled":false}`)
	if out["enabled"] != false || out["has_token"] != true || out["domain"] != "sub.example.com" {
		t.Fatalf("关开关后设置与令牌应保留: %+v", out)
	}
	if u, _ := out["url"].(string); u != url {
		t.Fatalf("关闭后应保留原链接: %q vs %q", u, url)
	}
	// 重新开启恢复同一链接。
	out = cfg(`{"kind":"vpngate","enabled":true}`)
	if out["enabled"] != true {
		t.Fatalf("重新开启失败: %+v", out)
	}
	if u, _ := out["url"].(string); u != url {
		t.Fatalf("重新开启应恢复原链接: %q vs %q", u, url)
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

// 全新状态（从未开启）GET /api/warp/vpngate-sub 是只读的：不生成令牌、
// url 为空、has_token=false，也不落盘状态文件；reset-token 在空状态同样
// 不凭空造令牌。
func TestVPNGateSubStatusFreshDoesNotGenerateToken(t *testing.T) {
	setupPanel(t)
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
	for _, kind := range []string{warpSubKindVPNGate, warpSubKindEndpoints} {
		req := httptest.NewRequest(http.MethodGet, "/api/warp/vpngate-sub?kind="+kind, nil)
		req.Host = "panel.example.com"
		rec := httptest.NewRecorder()
		handleVPNGateSubStatus(rec, req)
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
		}
		if got["kind"] != kind || got["enabled"] != false || got["has_token"] != false || got["url"] != "" {
			t.Fatalf("全新 %s 状态应无令牌且 url 为空: %+v", kind, got)
		}
		if st := loadWarpSubLocked(kind); st.Token != "" {
			t.Fatalf("GET 状态不应为 %s 生成令牌: %+v", kind, st)
		}
		if _, err := os.Stat(warpSubPathForKind(kind)); !os.IsNotExist(err) {
			t.Fatalf("GET 状态不应为 %s 创建状态文件: %v", kind, err)
		}
	}
	rr := httptest.NewRecorder()
	handleVPNGateSubResetToken(rr, httptest.NewRequest(http.MethodPost,
		"/api/warp/vpngate-sub/reset-token", strings.NewReader(`{"kind":"vpngate"}`)))
	var rout map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &rout); err != nil {
		t.Fatalf("重置返回不是 JSON: %s", rr.Body.String())
	}
	if rout["error"] != nil || rout["has_token"] != false || rout["url"] != "" {
		t.Fatalf("空状态重置令牌不应凭空生成令牌: %+v", rout)
	}
	if st := loadVPNGateSubLocked(); st.Token != "" {
		t.Fatalf("空状态重置令牌不应落盘令牌: %+v", st)
	}
}

// WARP端点 状态按所选 WARP 身份给对应池的条数与文案：普通 WARP MASQUE
// 官方 28 + 端点池 25 = 53 条、ZeroTrust 16 条（不加官方）；切换进入
// 节点后接口返回的统计立即跟着换。
func TestWarpEndpointsSubPayloadFollowsSelectedWarpIdentity(t *testing.T) {
	setupPanel(t)
	warpStoreMu.Lock()
	err := saveWarpStoreLocked(&warpStore{Nodes: []*warpIdentity{
		{ID: "w1", Name: "WARP", Type: "masque", PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
			IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443"},
		{ID: "w2", Name: "ZT", Type: "masque", ZeroTrust: true, Team: "team", PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
			IPv4: "172.16.0.3", Endpoint: "162.159.197.2:443"},
	}})
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	selectWarp := func(id string) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/select",
			strings.NewReader(`{"kind":"endpoints","warp_id":"`+id+`"}`))
		r.Host = "panel.example.com"
		handleVPNGateSubSelect(rec, r)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
		}
		if out["error"] != nil {
			t.Fatalf("切换 WARP 身份失败: %v", out["error"])
		}
		return out
	}
	check := func(out map[string]any, pool, label string, count int, groups map[string]int) {
		t.Helper()
		if out["endpoint_pool"] != pool || out["endpoint_pool_label"] != label {
			t.Fatalf("端点池标识不对，期望 %s/%s: %+v", pool, label, out)
		}
		if n, ok := out["endpoints"].(float64); !ok || int(n) != count {
			t.Fatalf("端点数应为 %d: %+v", count, out["endpoints"])
		}
		rawGroups, _ := out["endpoint_groups"].(map[string]any)
		for k, want := range groups {
			if n, _ := rawGroups[k].(float64); int(n) != want {
				t.Errorf("endpoint_groups[%s] 应为 %d，实际 %v: %+v", k, want, rawGroups[k], rawGroups)
			}
		}
	}
	check(selectWarp("w1"), "warp", "普通 WARP 端点", 53,
		map[string]int{"official": 28, "warp_ipv6": 24, "warp_ipv4": 1, "zt_ipv6": 0, "zt_ipv4": 0})
	check(selectWarp("w2"), "zerotrust", "ZeroTrust 端点", 16,
		map[string]int{"official": 0, "warp_ipv6": 0, "warp_ipv4": 0, "zt_ipv6": 12, "zt_ipv4": 4})
	check(selectWarp("w1"), "warp", "普通 WARP 端点", 53,
		map[string]int{"official": 28, "warp_ipv6": 24, "warp_ipv4": 1, "zt_ipv6": 0, "zt_ipv4": 0})
}

// 从节点进入订阅：GET ?warp_id= 只读预览对应端点池（不写状态文件、不生成
// 令牌）；开启时带 warp_id 才写入绑定，后续状态按该节点生成对应端点池；
// 无 warp_id 的 GET 用已绑定节点；带 warp_id 的 GET 仍只预览不覆盖状态。
func TestVPNGateSubWarpIDPreviewReadOnlyAndBindOnEnable(t *testing.T) {
	setupPanel(t)
	warpStoreMu.Lock()
	err := saveWarpStoreLocked(&warpStore{Nodes: []*warpIdentity{
		{ID: "w1", Name: "WARP", Type: "masque", PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
			IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443"},
		{ID: "w3", Name: "ZT", Type: "masque", ZeroTrust: true, Team: "team", PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
			IPv4: "172.16.0.3", Endpoint: "162.159.197.2:443"},
	}})
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	preview := func(kind, warpID string) map[string]any {
		t.Helper()
		url := "/api/warp/vpngate-sub?kind=" + kind
		if warpID != "" {
			url += "&warp_id=" + warpID
		}
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.Host = "panel.example.com"
		rec := httptest.NewRecorder()
		handleVPNGateSubStatus(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
		}
		return out
	}
	assertPool := func(out map[string]any, pool, label, name string, zt bool, count int) {
		t.Helper()
		if out["endpoint_pool"] != pool || out["endpoint_pool_label"] != label || out["endpoint_zt"] != zt {
			t.Fatalf("端点池不对，期望 %s/%s/%v: %+v", pool, label, zt, out)
		}
		if n, _ := out["endpoints"].(float64); int(n) != count {
			t.Fatalf("端点数应为 %d: %+v", count, out["endpoints"])
		}
		if out["warp_name"] != name || out["warp_zerotrust"] != zt {
			t.Fatalf("节点信息不对，期望 %s/%v: %+v", name, zt, out)
		}
	}
	// GET 带 warp_id 只读预览：普通节点 53 条（官方 28 + 池 25）/
	// ZeroTrust 节点 16 条，均不落盘。
	out := preview(warpSubKindEndpoints, "w1")
	assertPool(out, "warp", "普通 WARP 端点", "WARP", false, 53)
	if out["has_token"] != false || out["url"] != "" {
		t.Fatalf("只读预览不应生成令牌/链接: %+v", out)
	}
	if _, err := os.Stat(warpSubPathForKind(warpSubKindEndpoints)); !os.IsNotExist(err) {
		t.Fatalf("GET 预览不应创建状态文件: %v", err)
	}
	out = preview(warpSubKindEndpoints, "w3")
	assertPool(out, "zerotrust", "ZeroTrust 端点", "ZT", true, 16)
	if _, err := os.Stat(warpSubPathForKind(warpSubKindEndpoints)); !os.IsNotExist(err) {
		t.Fatalf("GET 预览 ZeroTrust 也不应创建状态文件: %v", err)
	}
	// 开启时带 warp_id=w3 才真正绑定并生成令牌。
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/warp/vpngate-sub/config",
		strings.NewReader(`{"kind":"endpoints","enabled":true,"warp_id":"w3"}`))
	r.Host = "panel.example.com"
	handleVPNGateSubConfig(rec, r)
	var enabled map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &enabled); err != nil {
		t.Fatalf("返回不是 JSON: %v %s", err, rec.Body.String())
	}
	if enabled["error"] != nil {
		t.Fatalf("开启失败: %v", enabled["error"])
	}
	assertPool(enabled, "zerotrust", "ZeroTrust 端点", "ZT", true, 16)
	if enabled["enabled"] != true || enabled["has_token"] != true || enabled["warp_id"] != "w3" {
		t.Fatalf("开启后应绑定 w3 并生成令牌: %+v", enabled)
	}
	if u, _ := enabled["url"].(string); !strings.HasPrefix(u, "https://panel.example.com/sub-warp/") {
		t.Fatalf("开启后应返回订阅链接: %q", u)
	}
	st := loadWarpSubLocked(warpSubKindEndpoints)
	if !st.Enabled || st.WarpID != "w3" || st.Token == "" {
		t.Fatalf("开启后状态应绑定 w3 并有令牌: %+v", st)
	}
	// 不带 warp_id 的 GET 用已绑定节点（w3）；带 w1 的 GET 只预览不覆盖状态。
	assertPool(preview(warpSubKindEndpoints, ""), "zerotrust", "ZeroTrust 端点", "ZT", true, 16)
	assertPool(preview(warpSubKindEndpoints, "w1"), "warp", "普通 WARP 端点", "WARP", false, 53)
	if st := loadWarpSubLocked(warpSubKindEndpoints); st.WarpID != "w3" {
		t.Fatalf("只读预览不应改掉已绑定节点: %+v", st)
	}
	// 重置令牌带 warp_id=w1 同步绑定到进入节点。
	rr := httptest.NewRecorder()
	handleVPNGateSubResetToken(rr, httptest.NewRequest(http.MethodPost,
		"/api/warp/vpngate-sub/reset-token", strings.NewReader(`{"kind":"endpoints","warp_id":"w1"}`)))
	var reset map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &reset); err != nil {
		t.Fatalf("重置返回不是 JSON: %s", rr.Body.String())
	}
	assertPool(reset, "warp", "普通 WARP 端点", "WARP", false, 53)
	if reset["warp_id"] != "w1" || reset["has_token"] != true {
		t.Fatalf("重置应绑定 w1 并保留新令牌: %+v", reset)
	}
	if st := loadWarpSubLocked(warpSubKindEndpoints); st.WarpID != "w1" || st.Token == "" {
		t.Fatalf("重置后状态应绑定 w1: %+v", st)
	}
}

// 官方展开（WG 身份）：直连 + 64 条官方（15 网段 + engage × 4 端口）+
// 端点池，顺序固定；命名 WARP官方-WG-01…64 唯一，网段/端口集合正确，
// 网段主机位在 1–254。
func TestBuildWarpEndpointsSubLinesWGOfficial(t *testing.T) {
	warp := &warpIdentity{
		ID: "w1", Name: "WARP-WG", Type: "wireguard",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.192.1:2408",
	}
	groups := warpEndpointGroups{
		WarpIPv4: []warpEndpointItem{{Endpoint: "47.236.6.10:8883", Country: "新加坡"}},
	}
	lines := buildWarpEndpointsSubLines(warp, &groups)
	if len(lines) != 1+64+1 {
		t.Fatalf("应 1 直连 + 64 官方 + 1 端点池 = 66 行，得到 %d", len(lines))
	}
	if !strings.HasSuffix(lines[0], "#WARP直连-WARP-WG") {
		t.Fatalf("第一行应是 WARP 直连: %q", lines[0])
	}
	if !strings.Contains(lines[len(lines)-1], "#端点-新加坡-WARP-IPv4-47.236.6.10:8883") {
		t.Fatalf("最后一行应是端点池: %q", lines[len(lines)-1])
	}
	wantPrefixes := map[string]int{}
	for _, prefix := range warpOfficialWGRanges {
		wantPrefixes[prefix] = 4
	}
	wantPrefixes["engage.cloudflareclient.com"] = 4
	gotPrefixes := map[string]int{}
	gotPorts := map[int]int{}
	names := map[string]bool{}
	for i, line := range lines[1 : 1+64] {
		if !strings.HasPrefix(line, "wg://") {
			t.Fatalf("官方 WG 行应是 wg:// 链接: %q", line)
		}
		rest := strings.TrimPrefix(line, "wg://")
		hostPort := rest[:strings.Index(rest, "?")]
		host, portStr, err := net.SplitHostPort(hostPort)
		if err != nil {
			t.Fatalf("官方 WG endpoint 解析失败 %q: %v", hostPort, err)
		}
		port, _ := strconv.Atoi(portStr)
		gotPorts[port]++
		if host == "engage.cloudflareclient.com" {
			gotPrefixes[host]++
		} else {
			parts := strings.Split(host, ".")
			if len(parts) != 4 {
				t.Fatalf("官方 WG host 不是 IPv4: %q", host)
			}
			last, _ := strconv.Atoi(parts[3])
			if last < 1 || last > 254 {
				t.Fatalf("官方 WG 主机位应在 1–254: %q", host)
			}
			gotPrefixes[strings.Join(parts[:3], ".")]++
		}
		name := line[strings.LastIndex(line, "#")+1:]
		wantName := "WARP官方-WG-" + strconv.Itoa(i+1)
		if i+1 < 10 {
			wantName = "WARP官方-WG-0" + strconv.Itoa(i+1)
		}
		if name != wantName {
			t.Fatalf("第 %d 条官方命名应为 %q，得到 %q", i+1, wantName, name)
		}
		if names[name] {
			t.Fatalf("官方命名重复: %q", name)
		}
		names[name] = true
	}
	if len(gotPrefixes) != len(wantPrefixes) {
		t.Fatalf("官方 WG 网段集合不对: %v", gotPrefixes)
	}
	for prefix, want := range wantPrefixes {
		if gotPrefixes[prefix] != want {
			t.Errorf("网段 %s 应有 %d 条，得到 %d", prefix, want, gotPrefixes[prefix])
		}
	}
	for _, port := range []int{2408, 500, 1701, 4500} {
		if gotPorts[port] != 16 {
			t.Errorf("端口 %d 应有 16 条，得到 %d", port, gotPorts[port])
		}
	}
	if len(gotPorts) != 4 {
		t.Errorf("官方 WG 只应有 4 个端口: %v", gotPorts)
	}
}

// 官方展开（MASQUE 身份）：H2 14 条锁定 http_version 2、H3 14 条锁定
// http_version 3，两者 disable_version_fallback 均为 true；H2 主机位
// 避开 .1，H3 只用服务 MASQUE 证书的固定 2 个 .2 地址；顺序为直连 → 官方 → 端点池。
func TestBuildWarpEndpointsSubLinesMasqueOfficial(t *testing.T) {
	warp := &warpIdentity{
		ID: "w1", Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: "dGVzdA==", PeerPublicKey: "dGVzdA==",
		IPv4: "172.16.0.2", Endpoint: "162.159.198.2:443",
	}
	groups := warpEndpointGroups{
		WarpIPv4: []warpEndpointItem{{Endpoint: "47.236.6.10:8883", Country: "新加坡"}},
	}
	lines := buildWarpEndpointsSubLines(warp, &groups)
	if len(lines) != 1+28+1 {
		t.Fatalf("应 1 直连 + 28 官方 + 1 端点池 = 30 行，得到 %d", len(lines))
	}
	docs := decodeThroneLines(t, lines)
	if tag, _ := docs[0]["tag"].(string); tag != "WARP直连-WARP-MASQUE" {
		t.Fatalf("第一行应是 WARP 直连: %q", tag)
	}
	if tag, _ := docs[len(docs)-1]["tag"].(string); tag != "端点-新加坡-WARP-IPv4-47.236.6.10:8883" {
		t.Fatalf("最后一行应是端点池: %q", tag)
	}
	h2Ports := map[int]int{}
	h3Hosts := map[string]int{}
	h3Ports := map[int]int{}
	names := map[string]bool{}
	for i, doc := range docs[1 : 1+28] {
		tag, _ := doc["tag"].(string)
		if names[tag] {
			t.Fatalf("官方命名重复: %q", tag)
		}
		names[tag] = true
		host, _ := doc["server"].(string)
		port := int(doc["server_port"].(float64))
		if doc["disable_version_fallback"] != true {
			t.Fatalf("官方行应锁定传输（disable_version_fallback=true）: %+v", doc)
		}
		if i < 14 {
			want := "WARP官方-MASQUE-H2-" + strconv.Itoa(i+1)
			if i+1 < 10 {
				want = "WARP官方-MASQUE-H2-0" + strconv.Itoa(i+1)
			}
			if tag != want {
				t.Fatalf("H2 第 %d 条命名应为 %q，得到 %q", i+1, want, tag)
			}
			if doc["http_version"] != float64(2) {
				t.Fatalf("H2 行 http_version 应为 2: %+v", doc)
			}
			parts := strings.Split(host, ".")
			if len(parts) != 4 || (strings.Join(parts[:3], ".") != "162.159.198" && strings.Join(parts[:3], ".") != "162.159.199") {
				t.Fatalf("H2 host 应在 162.159.198/199 段: %q", host)
			}
			if last, _ := strconv.Atoi(parts[3]); last < 2 || last > 254 {
				t.Fatalf("H2 主机位应在 2–254（避开 .1）: %q", host)
			}
			h2Ports[port]++
		} else {
			j := i - 14
			want := "WARP官方-MASQUE-H3-" + strconv.Itoa(j+1)
			if j+1 < 10 {
				want = "WARP官方-MASQUE-H3-0" + strconv.Itoa(j+1)
			}
			if tag != want {
				t.Fatalf("H3 第 %d 条命名应为 %q，得到 %q", j+1, want, tag)
			}
			if doc["http_version"] != float64(3) {
				t.Fatalf("H3 行 http_version 应为 3: %+v", doc)
			}
			h3Hosts[host]++
			h3Ports[port]++
		}
	}
	for _, port := range []int{443, 500, 1701, 4500, 4443, 8443, 8095} {
		if h2Ports[port] != 2 {
			t.Errorf("H2 端口 %d 应有 2 条，得到 %d", port, h2Ports[port])
		}
		if h3Ports[port] != 2 {
			t.Errorf("H3 端口 %d 应有 2 条，得到 %d", port, h3Ports[port])
		}
	}
	for _, host := range []string{"162.159.198.2", "162.159.199.2"} {
		if h3Hosts[host] != 7 {
			t.Errorf("H3 地址 %s 应有 7 条，得到 %d", host, h3Hosts[host])
		}
	}
	for _, bad := range []string{"162.159.198.1", "162.159.199.1"} {
		if h3Hosts[bad] != 0 {
			t.Errorf("不服务 MASQUE 证书的 %s 应已剔除，得到 %d 条", bad, h3Hosts[bad])
		}
	}
}

// ZeroTrust 身份官方展开为 0 条；计数函数与实际生成条数一致。
func TestWarpOfficialEndpointCount(t *testing.T) {
	wg := &warpIdentity{Type: "wireguard"}
	masque := &warpIdentity{Type: "masque"}
	zt := &warpIdentity{Type: "masque", ZeroTrust: true}
	if got := warpOfficialEndpointCount(wg); got != 64 {
		t.Errorf("WG 官方应 64 条，得到 %d", got)
	}
	if got := warpOfficialEndpointCount(masque); got != 28 {
		t.Errorf("MASQUE 官方应 28 条，得到 %d", got)
	}
	if got := warpOfficialEndpointCount(zt); got != 0 {
		t.Errorf("ZeroTrust 官方应 0 条，得到 %d", got)
	}
	if got := warpOfficialEndpointCount(nil); got != 0 {
		t.Errorf("无身份官方应 0 条，得到 %d", got)
	}
	unique := newSubUniqueNamer()
	if lines := buildWarpOfficialSubLines(zt, unique); len(lines) != 0 {
		t.Errorf("ZeroTrust 不应生成官方行，得到 %d", len(lines))
	}
}
