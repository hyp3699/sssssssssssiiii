package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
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
	if doc["network"] != "udp" || doc["cipher"] != "AES-128-CBC" || doc["auth"] != "SHA1" {
		t.Fatalf("network/cipher/auth 不对: %+v", doc)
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
