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
	h := map[string]string{"X-Fanout-Proxy": "test-proxy-key", "X-Real-IP": realIP}
	if cfIP != "" {
		h["CF-Connecting-IP"] = cfIP
	}
	return h
}

func TestPanelRegionGate(t *testing.T) {
	a := setupPanelRegionTest(t)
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
