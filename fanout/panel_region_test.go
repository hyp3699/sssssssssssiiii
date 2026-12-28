package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// 面板访问地区限制：样本离线库里 1.0.0.x=广东、2.0.0.x=北京、5.0.0.x=境外，
// 240e:1::=广东、2606:4700::=境外。允许省份统一用广东。
func setupPanelRegionTest(t *testing.T) *Auth {
	t.Helper()
	setupProvinceTest(t)
	installSampleDB(t)
	a := newTestAuth()
	a.proxyKey = "test-proxy-key"
	a.localToken = "test-local-token"
	st := loadUserLimits()
	st.PanelProvinces = []string{"广东"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	panelRegionCache.mu.Lock()
	panelRegionCache.key = ""
	panelRegionCache.mu.Unlock()
	return a
}

func panelRegionReq(a *Auth, path, remote string, headers map[string]string) *httptest.ResponseRecorder {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = remote
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	panelRegionGate(a, next).ServeHTTP(rec, req)
	return rec
}

// 经 nginx 可信反代的请求头（RemoteAddr 恒为回环）。
func viaNginx(realIP, cfIP string) map[string]string {
	h := map[string]string{"X-Fanout-Proxy": "test-proxy-key", "X-Real-IP": realIP, "X-Fanout-Peer": realIP}
	if cfIP != "" {
		h["CF-Connecting-IP"] = cfIP
	}
	return h
}

func TestPanelRegionGate(t *testing.T) {
	a := setupPanelRegionTest(t)
	withPanelOrigRealIPSite(t, true)
	cases := []struct {
		name    string
		path    string
		remote  string
		headers map[string]string
		want    int
	}{
		{"CDN回源广东放行", "/", "127.0.0.1:1000", viaNginx("104.16.0.1", "1.0.0.5"), 200},
		{"CDN回源北京拒绝", "/", "127.0.0.1:1000", viaNginx("104.16.0.1", "2.0.0.5"), 403},
		{"CDN回源境外拒绝", "/login", "127.0.0.1:1000", viaNginx("104.16.0.1", "5.0.0.5"), 403},
		{"隧道回源广东放行", "/", "127.0.0.1:1000", viaNginx("127.0.0.1", "1.0.0.5"), 200},
		// v1.9.9：本机没有 cloudflared 隧道回源到面板站点时，回环对端带的
		// CF 头不认（本机进程/代理用户可伪造），按回环豁免。
		{"无隧道回环CF头不认", "/", "127.0.0.1:1000", viaNginx("127.0.0.1", "5.0.0.5"), 200},
		{"直连广东放行", "/", "127.0.0.1:1000", viaNginx("1.0.0.5", ""), 200},
		{"直连北京拒绝", "/", "127.0.0.1:1000", viaNginx("2.0.0.5", ""), 403},
		{"直连伪造CF头不认", "/", "127.0.0.1:1000", viaNginx("2.0.0.5", "1.0.0.5"), 403},
		{"无反代密钥伪造头不认", "/", "2.0.0.5:1000", map[string]string{"X-Real-IP": "1.0.0.5", "CF-Connecting-IP": "1.0.0.5"}, 403},
		{"IPv6广东放行", "/", "127.0.0.1:1000", viaNginx("104.16.0.1", "240e:1::5"), 200},
		{"IPv6境外拒绝", "/", "127.0.0.1:1000", viaNginx("104.16.0.1", "2606:4700::5"), 403},
		{"回环豁免", "/", "127.0.0.1:1000", viaNginx("127.0.0.1", ""), 200},
		{"私网豁免", "/", "127.0.0.1:1000", viaNginx("192.168.1.5", ""), 200},
		{"未命中放行", "/", "127.0.0.1:1000", viaNginx("8.8.8.8", ""), 200},
		{"订阅不拦", "/sub-warp/abc", "127.0.0.1:1000", viaNginx("5.0.0.5", ""), 200},
		{"JSON订阅不拦", "/sub-json/u1", "127.0.0.1:1000", viaNginx("5.0.0.5", ""), 200},
		{"本机令牌不拦", "/api/settings", "127.0.0.1:1000", map[string]string{"X-Fanout-Local": "test-local-token"}, 200},
		{"假本机令牌照拦", "/api/settings", "127.0.0.1:1000", map[string]string{"X-Fanout-Local": "wrong", "X-Fanout-Proxy": "test-proxy-key", "X-Real-IP": "5.0.0.5"}, 403},
	}
	for _, c := range cases {
		if rec := panelRegionReq(a, c.path, c.remote, c.headers); rec.Code != c.want {
			t.Errorf("%s: 状态 %d，期望 %d（%s）", c.name, rec.Code, c.want, rec.Body.String())
		}
	}
}

func TestPanelRegionDBMissingFailOpen(t *testing.T) {
	a := setupPanelRegionTest(t)
	if err := os.Remove(provinceDBPath()); err != nil {
		t.Fatal(err)
	}
	invalidateProvinceDBCache()
	if rec := panelRegionReq(a, "/", "127.0.0.1:1000", viaNginx("5.0.0.5", "")); rec.Code != 200 {
		t.Fatalf("离线库缺失应放行防锁死，实际 %d", rec.Code)
	}
}

func TestPanelRegionClearViaStateFile(t *testing.T) {
	a := setupPanelRegionTest(t)
	if rec := panelRegionReq(a, "/", "127.0.0.1:1000", viaNginx("5.0.0.5", "")); rec.Code != 403 {
		t.Fatalf("清除前境外应拒绝，实际 %d", rec.Code)
	}
	// 模拟 SSH 菜单清除：直接改状态文件删 panel_provinces
	blob, err := os.ReadFile(userLimitsPath())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(blob, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "panel_provinces")
	out, _ := json.Marshal(m)
	if err := os.WriteFile(userLimitsPath(), out, 0600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(userLimitsPath(), now, now)
	if rec := panelRegionReq(a, "/", "127.0.0.1:1000", viaNginx("5.0.0.5", "")); rec.Code != 200 {
		t.Fatalf("SSH 清除后应立即放行，实际 %d", rec.Code)
	}
	if fi, err := os.Stat(userLimitsPath()); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("状态文件权限应 0600: %v %v", fi, err)
	}
}

func TestPanelRegionSaveAPI(t *testing.T) {
	a := setupPanelRegionTest(t)
	withPanelOrigRealIPSite(t, true)
	// 当前在北京，保存只允许广东：先回 need_confirm，不落盘
	post := func(body string, realIP string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/panel-region", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:1000"
		for k, v := range viaNginx(realIP, "") {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		apiPanelRegion(a)(rec, req)
		return rec
	}
	provinceFetch = sampleProvinceFetch(t)
	if rec := post(`{"provinces":["广东"]}`, "2.0.0.5"); rec.Code != http.StatusConflict {
		t.Fatalf("当前不在允许省份应回 409 need_confirm，实际 %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(`{"provinces":["广东"],"confirm":true}`, "2.0.0.5"); rec.Code != 200 {
		t.Fatalf("二次确认后应保存，实际 %d %s", rec.Code, rec.Body.String())
	}
	if got := loadUserLimits().PanelProvinces; len(got) != 1 || got[0] != "广东" {
		t.Fatalf("落盘省份不对: %v", got)
	}
	// 当前在广东保存广东：不用确认
	if rec := post(`{"provinces":["广东","北京"]}`, "1.0.0.5"); rec.Code != 200 {
		t.Fatalf("当前在允许省份应直接保存，实际 %d %s", rec.Code, rec.Body.String())
	}
	// 关闭限制
	if rec := post(`{"provinces":[]}`, "5.0.0.5"); rec.Code != 200 {
		t.Fatalf("关闭限制应成功，实际 %d %s", rec.Code, rec.Body.String())
	}
	if got := loadUserLimits().PanelProvinces; len(got) != 0 {
		t.Fatalf("关闭后应为空: %v", got)
	}
	// GET 回当前识别结果
	req := httptest.NewRequest(http.MethodGet, "/api/settings/panel-region", nil)
	req.RemoteAddr = "127.0.0.1:1000"
	for k, v := range viaNginx("104.16.0.1", "1.0.0.5") {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	apiPanelRegion(a)(rec, req)
	var d map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d["current_ip"] != "1.0.0.5" || d["current_province"] != "广东" || d["db_loaded"] != true {
		t.Fatalf("GET 识别结果不对: %v", d)
	}
}

// v1.9.9：确有 cloudflared 隧道回源到面板站点端口时，回环对端才采信
// CF 头（隧道回源境外拒绝）；直连面板端口的回环同理只在隧道指向面板
// 端口时采信。
func TestPanelRegionTunnelLoopbackTrust(t *testing.T) {
	a := setupPanelRegionTest(t)
	lp := panelPaths()
	dir := t.TempDir()
	old := panelNginxConf
	panelNginxConf = dir + "/fanout-panel.conf"
	t.Cleanup(func() { panelNginxConf = old; invalidateTunnelPorts() })
	if err := os.WriteFile(panelNginxConf, []byte("server {\n    listen 8443 ssl;\n    location / { proxy_pass http://127.0.0.1:9999; }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lp.QuickUnitDir, 0755); err != nil {
		t.Fatal(err)
	}
	invalidateTunnelPorts()
	if rec := panelRegionReq(a, "/", "127.0.0.1:1000", viaNginx("127.0.0.1", "5.0.0.5")); rec.Code != 200 {
		t.Fatalf("无隧道时回环 CF 头不应采信，实际 %d", rec.Code)
	}
	unit := lp.QuickUnitDir + "/cf-quick-panel.service"
	if err := os.WriteFile(unit, []byte("ExecStart=/usr/bin/cloudflared tunnel --url https://127.0.0.1:8443 --no-tls-verify\n"), 0644); err != nil {
		t.Fatal(err)
	}
	invalidateTunnelPorts()
	if rec := panelRegionReq(a, "/", "127.0.0.1:1000", viaNginx("127.0.0.1", "5.0.0.5")); rec.Code != 403 {
		t.Fatalf("隧道回源境外应拒绝，实际 %d", rec.Code)
	}
	if rec := panelRegionReq(a, "/", "127.0.0.1:1000", viaNginx("127.0.0.1", "1.0.0.5")); rec.Code != 200 {
		t.Fatalf("隧道回源广东应放行，实际 %d", rec.Code)
	}
}

// ---- v1.10.0：三家 CDN 真实 IP 还原（面板层）----

// 写入 AWS CloudFront / Gcore 测试段（CF 用内置快照）。
func savePanelThreeCDNRanges(t *testing.T) {
	t.Helper()
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::/72"}); err != nil {
		t.Fatal(err)
	}
}

// 造一个面板反代站点（新配置：含 X-Fanout-Peer 原始对端与 X-Fanout-Orig-Real-IP
// 透传头；legacy 测试用 withLegacyPanelSite）。
func withPanelOrigRealIPSite(t *testing.T, present bool) {
	t.Helper()
	dir := t.TempDir()
	old := panelNginxConf
	panelNginxConf = dir + "/fanout-panel.conf"
	t.Cleanup(func() { panelNginxConf = old })
	line := "        proxy_set_header X-Fanout-Peer $realip_remote_addr;\n"
	if present {
		line += "        proxy_set_header X-Fanout-Orig-Real-IP $http_x_real_ip;\n"
	}
	conf := "server {\n    listen 443 ssl;\n    location / {\n        proxy_pass http://127.0.0.1:8899;\n" + line + "    }\n}\n"
	if err := os.WriteFile(panelNginxConf, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
}

// 旧反代配置：没配 X-Fanout-Peer（启动迁移前的存量）。
func withLegacyPanelSite(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	old := panelNginxConf
	panelNginxConf = dir + "/fanout-panel.conf"
	t.Cleanup(func() { panelNginxConf = old })
	conf := "server {\n    listen 443 ssl;\n    location / {\n        proxy_pass http://127.0.0.1:8899;\n        proxy_set_header X-Real-IP $remote_addr;\n    }\n}\n"
	if err := os.WriteFile(panelNginxConf, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
}

// panelProxyReq 模拟经本机 nginx 可信反代（X-Fanout-Proxy 密钥 + nginx 写的
// X-Real-IP = $remote_addr、X-Fanout-Peer = $realip_remote_addr 对端）转给面板的请求。
func panelProxyReq(a *Auth, peer string, extra map[string]string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1000"
	req.Header.Set("X-Fanout-Proxy", "test-proxy-key")
	req.Header.Set("X-Real-IP", peer)
	req.Header.Set("X-Fanout-Peer", peer)
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	return req
}

func TestPanelRealIPThreeCDNs(t *testing.T) {
	a := setupPanelRegionTest(t)
	savePanelThreeCDNRanges(t)
	cases := []struct {
		name    string
		peer    string
		headers map[string]string
		want    string
	}{
		{"CF 回源取 CF-Connecting-IP", "104.16.0.1", map[string]string{"CF-Connecting-IP": "1.0.0.5"}, "1.0.0.5"},
		{"CF 回源缺头按无效拒绝", "104.16.0.1", map[string]string{}, cdnInvalidClientIP},
		{"CF 头私网判无效拒绝", "104.16.0.1", map[string]string{"CF-Connecting-IP": "10.0.0.1"}, cdnInvalidClientIP},
		{"CF 头回环判无效拒绝", "104.16.0.1", map[string]string{"CF-Connecting-IP": "127.0.0.1"}, cdnInvalidClientIP},
		{"AWS 回源取 CloudFront-Viewer-Address（剥端口）", "52.84.0.1", map[string]string{"CloudFront-Viewer-Address": "1.0.0.5:56789"}, "1.0.0.5"},
		{"AWS 回源 IPv6 Viewer-Address（剥端口）", "2600:9000::1", map[string]string{"CloudFront-Viewer-Address": "[240e:1::5]:443"}, "240e:1::5"},
		{"AWS 回源无方括号 IPv6:port", "2600:9000::1", map[string]string{"CloudFront-Viewer-Address": "240e:1::5:46532"}, "240e:1::5"},
		{"AWS 回源无 Viewer-Address 取 XFF 最右非边缘", "52.84.0.1", map[string]string{"X-Forwarded-For": "2.0.0.9, 1.0.0.9, 52.84.0.1"}, "1.0.0.9"},
		{"AWS 回源 Viewer-Address 垃圾值退回 XFF", "52.84.0.1", map[string]string{"CloudFront-Viewer-Address": "garbage", "X-Forwarded-For": "1.0.0.8, 52.84.0.1"}, "1.0.0.8"},
		{"AWS 回源缺头无 XFF 按无效", "52.84.0.1", map[string]string{"X-Real-IP": "52.84.0.1"}, cdnInvalidClientIP},
		{"AWS 回源伪造 CF 头不认", "52.84.0.1", map[string]string{"CF-Connecting-IP": "1.0.0.5", "X-Forwarded-For": "5.0.0.9, 52.84.0.1"}, "5.0.0.9"},
		{"Gcore 默认不信 X-Real-IP 而取 XFF", "92.223.84.9", map[string]string{"X-Real-IP": "92.223.84.9", "X-Fanout-Orig-Real-IP": "1.0.0.6", "X-Forwarded-For": "1.0.0.7, 92.223.84.9"}, "1.0.0.7"},
		{"Gcore 无 XFF 按无效拒绝", "92.223.84.9", map[string]string{"X-Real-IP": "92.223.84.9", "X-Fanout-Orig-Real-IP": "1.0.0.6"}, cdnInvalidClientIP},
		{"Gcore 回源伪造 CF/Viewer 头不认", "92.223.84.9", map[string]string{"X-Real-IP": "92.223.84.9", "CF-Connecting-IP": "1.0.0.5", "CloudFront-Viewer-Address": "1.0.0.5:1", "X-Forwarded-For": "5.0.0.7, 92.223.84.9"}, "5.0.0.7"},
		{"普通对端伪造其他所有头不认", "8.8.8.8", map[string]string{"CF-Connecting-IP": "1.0.0.5", "CloudFront-Viewer-Address": "1.0.0.5:1", "X-Fanout-Orig-Real-IP": "1.0.0.5", "X-Forwarded-For": "1.0.0.5"}, "8.8.8.8"},
		// 链式信任：对端实际是普通 IP（8.8.8.8），但客户端伪造 Gcore 头 → 不认 Gcore 头，按对端判。
		{"普通对端伪造 Gcore 头不认", "8.8.8.8", map[string]string{"X-Fanout-Orig-Real-IP": "1.0.0.5", "X-Forwarded-For": "1.0.0.5"}, "8.8.8.8"},
	}
	withPanelOrigRealIPSite(t, true)
	for _, c := range cases {
		if got := panelRealIP(a, panelProxyReq(a, c.peer, c.headers)); got != c.want {
			t.Errorf("%s: 得到 %q，期望 %q", c.name, got, c.want)
		}
	}
	// 单值头重复出现判无效。
	req := panelProxyReq(a, "52.84.0.1", nil)
	req.Header.Add("CloudFront-Viewer-Address", "1.0.0.5:56789")
	req.Header.Add("CloudFront-Viewer-Address", "2.0.0.5:443")
	if got := panelRealIP(a, req); got != cdnInvalidClientIP {
		t.Errorf("重复 CloudFront-Viewer-Address 应判无效，得到 %q", got)
	}
	// X-Forwarded-For 多行合并取最右非边缘。
	req = panelProxyReq(a, "52.84.0.1", nil)
	req.Header.Add("X-Forwarded-For", "2.0.0.9")
	req.Header.Add("X-Forwarded-For", "1.0.0.9, 52.84.0.1")
	if got := panelRealIP(a, req); got != "1.0.0.9" {
		t.Errorf("多行 XFF 应合并取最右非边缘，得到 %q", got)
	}
}

// 旧反代配置（没配 X-Fanout-Peer）：不信任链式厂商头，按 X-Real-IP 回退。
func TestPanelRealIPLegacyProxyConfig(t *testing.T) {
	a := setupPanelRegionTest(t)
	savePanelThreeCDNRanges(t)
	withLegacyPanelSite(t)
	// 套 CF 的真实场景：nginx server 级 real_ip 已把 X-Real-IP 还原为客户端 IP。
	if got := panelRealIP(a, panelProxyReq(a, "1.0.0.5", map[string]string{"CF-Connecting-IP": "2.0.0.5"})); got != "1.0.0.5" {
		t.Errorf("旧配置应直接按 X-Real-IP，得到 %q", got)
	}
	// 不能拿伪造的 Gcore 头/透传头绕过：对端 X-Real-IP=8.8.8.8 不认这些头。
	got := panelRealIP(a, panelProxyReq(a, "8.8.8.8", map[string]string{
		"X-Fanout-Orig-Real-IP": "1.0.0.5", "X-Forwarded-For": "1.0.0.5", "CF-Connecting-IP": "1.0.0.5",
	}))
	if got != "8.8.8.8" {
		t.Fatalf("旧配置不该采信链式厂商头，得到 %q", got)
	}
}

// Gcore 显式信任 X-Real-IP 的退路：需同时打开环境变量与反代配了
// X-Fanout-Orig-Real-IP 透传头（否则客户端经 Gcore 原样带进来的头不认）。
func TestPanelRealIPGcoreOrigHeaderRequiresNginxConfig(t *testing.T) {
	a := setupPanelRegionTest(t)
	savePanelThreeCDNRanges(t)
	t.Setenv("FANOUT_GCORE_TRUST_X_REAL_IP", "1")
	withPanelOrigRealIPSite(t, false)
	got := panelRealIP(a, panelProxyReq(a, "92.223.84.9", map[string]string{
		"X-Real-IP": "92.223.84.9", "X-Fanout-Orig-Real-IP": "1.0.0.5", "X-Forwarded-For": "5.0.0.8, 92.223.84.9",
	}))
	if got != "5.0.0.8" {
		t.Fatalf("未配透传头时不该采信 X-Fanout-Orig-Real-IP，得到 %q", got)
	}
	withPanelOrigRealIPSite(t, true)
	got = panelRealIP(a, panelProxyReq(a, "92.223.84.9", map[string]string{
		"X-Real-IP": "92.223.84.9", "X-Fanout-Orig-Real-IP": "1.0.0.5", "X-Forwarded-For": "5.0.0.8, 92.223.84.9",
	}))
	if got != "1.0.0.5" {
		t.Fatalf("配了透传头应优先用原始 X-Real-IP，得到 %q", got)
	}
}

// 直连面板（无 X-Fanout-Proxy 密钥）：伪造全部头不认，按连接对端（北京→403）。
// 对端本文就是在 CDN 边缘段的直连请求（不经 nginx）：按该家头还原。
func TestPanelRegionGateDirectSpoofAndDirectCDNEdge(t *testing.T) {
	a := setupPanelRegionTest(t)
	savePanelThreeCDNRanges(t)
	spoof := map[string]string{
		"CF-Connecting-IP": "1.0.0.5", "CloudFront-Viewer-Address": "1.0.0.5:1",
		"X-Real-IP": "1.0.0.5", "X-Forwarded-For": "1.0.0.5", "X-Fanout-Orig-Real-IP": "1.0.0.5",
	}
	if rec := panelRegionReq(a, "/", "2.0.0.5:1000", spoof); rec.Code != 403 {
		t.Fatalf("直连伪造全部 CDN 头必须仍按真实来源拒绝，实际 %d", rec.Code)
	}
	if rec := panelRegionReq(a, "/", "52.84.0.1:1000", map[string]string{"CloudFront-Viewer-Address": "1.0.0.5:1"}); rec.Code != 200 {
		t.Fatalf("直连 AWS 边缘来源应按 Viewer-Address 还原（广东放行），实际 %d", rec.Code)
	}
	if rec := panelRegionReq(a, "/", "52.84.0.1:1000", map[string]string{"CloudFront-Viewer-Address": "2.0.0.5:1"}); rec.Code != 403 {
		t.Fatalf("直连 AWS 边缘来源 Viewer-Address 北京应拒绝，实际 %d", rec.Code)
	}
	// Gcore 默认不信 X-Real-IP，只认 X-Forwarded-For 最右非边缘。
	if rec := panelRegionReq(a, "/", "92.223.84.9:1000", map[string]string{"X-Forwarded-For": "1.0.0.6"}); rec.Code != 200 {
		t.Fatalf("直连 Gcore 边缘来源应按 XFF 还原（广东放行），实际 %d", rec.Code)
	}
	if rec := panelRegionReq(a, "/", "92.223.84.9:1000", map[string]string{"X-Forwarded-For": "2.0.0.6"}); rec.Code != 403 {
		t.Fatalf("直连 Gcore 边缘来源 XFF 北京应拒绝，实际 %d", rec.Code)
	}
	if rec := panelRegionReq(a, "/", "92.223.84.9:1000", map[string]string{"X-Real-IP": "1.0.0.6"}); rec.Code != 403 {
		t.Fatalf("直连 Gcore 只带 X-Real-IP 应判无效拒绝，实际 %d", rec.Code)
	}
	if rec := panelRegionReq(a, "/", "52.84.0.1:1000", map[string]string{"CloudFront-Viewer-Address": "10.0.0.5:443"}); rec.Code != 403 {
		t.Fatalf("AWS 头值为私网应拦（不能命中豁免），实际 %d", rec.Code)
	}
	if rec := panelRegionReq(a, "/", "104.16.0.1:1000", nil); rec.Code != 403 {
		t.Fatalf("CF 对端缺头应按无效拒绝，实际 %d", rec.Code)
	}
}

// 经 nginx 反代的三家 CDN 端到端：广东放行 / 北京境外拒绝。
func TestPanelRegionGateThreeCDNsViaNginx(t *testing.T) {
	a := setupPanelRegionTest(t)
	savePanelThreeCDNRanges(t)
	withPanelOrigRealIPSite(t, true)
	via := func(peer string, extra map[string]string) map[string]string {
		h := map[string]string{"X-Fanout-Proxy": "test-proxy-key", "X-Real-IP": peer, "X-Fanout-Peer": peer}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	cases := []struct {
		name string
		peer string
		hdr  map[string]string
		want int
	}{
		{"AWS 广东放行", "52.84.0.1", via("52.84.0.1", map[string]string{"CloudFront-Viewer-Address": "1.0.0.5:56789"}), 200},
		{"AWS 北京拒绝", "52.84.0.1", via("52.84.0.1", map[string]string{"CloudFront-Viewer-Address": "2.0.0.5:56789"}), 403},
		{"AWS IPv6 广东放行", "2600:9000::1", via("2600:9000::1", map[string]string{"CloudFront-Viewer-Address": "[240e:1::5]:443"}), 200},
		{"AWS XFF 兑底广东放行", "52.84.0.1", via("52.84.0.1", map[string]string{"X-Forwarded-For": "2.0.0.9, 1.0.0.9, 52.84.0.1"}), 200},
		{"AWS XFF 兑底境外拒绝", "52.84.0.1", via("52.84.0.1", map[string]string{"X-Forwarded-For": "5.0.0.9, 52.84.0.1"}), 403},
		{"Gcore 默认取 XFF 广东放行", "92.223.84.9", via("92.223.84.9", map[string]string{"X-Forwarded-For": "1.0.0.7, 92.223.84.9"}), 200},
		{"Gcore 默认取 XFF 北京拒绝", "92.223.84.9", via("92.223.84.9", map[string]string{"X-Forwarded-For": "2.0.0.7, 92.223.84.9"}), 403},
		{"Gcore 透传 X-Real-IP 默认不认拒绝", "92.223.84.9", via("92.223.84.9", map[string]string{"X-Fanout-Orig-Real-IP": "1.0.0.6"}), 403},
		{"Gcore 伪造 CF 头不认", "92.223.84.9", via("92.223.84.9", map[string]string{"CF-Connecting-IP": "1.0.0.5", "X-Forwarded-For": "5.0.0.7, 92.223.84.9"}), 403},
		{"Gcore 缺头拒绝", "92.223.84.9", via("92.223.84.9", nil), 403},
		{"AWS 缺头拒绝", "52.84.0.1", via("52.84.0.1", nil), 403},
		{"CF 缺头拒绝", "104.16.0.1", via("104.16.0.1", nil), 403},
		{"AWS 头值私网不能命中豁免拒绝", "52.84.0.1", via("52.84.0.1", map[string]string{"CloudFront-Viewer-Address": "10.0.0.5:443"}), 403},
		{"CF 头值回环不能命中豁免拒绝", "104.16.0.1", via("104.16.0.1", map[string]string{"CF-Connecting-IP": "127.0.0.1"}), 403},
		{"链式伪造头不认境外拒", "5.0.0.9", via("5.0.0.9", map[string]string{"CF-Connecting-IP": "1.0.0.5", "X-Fanout-Orig-Real-IP": "1.0.0.6", "X-Forwarded-For": "1.0.0.6"}), 403},
	}
	for _, c := range cases {
		if rec := panelRegionReq(a, "/", "127.0.0.1:1000", c.hdr); rec.Code != c.want {
			t.Errorf("%s: 状态 %d，期望 %d", c.name, rec.Code, c.want)
		}
	}
	_ = via
}
