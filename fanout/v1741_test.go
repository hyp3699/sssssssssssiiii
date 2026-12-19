package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// ---- Reality 偷自己 ----

// 无 SNI（按 IP 扫 443）必须转伪装站：map 里空串写 ""，~^$ nginx 匹配不到空值。
func TestSelfStealStreamEmptySNIKey(t *testing.T) {
	conf := buildSelfStealStreamConf(selfStealState{
		Enabled: true, Domain: "drive.example.com", NginxPort: 8443, RealityPort: 18443, HTTPSPort: 18444,
	}, true, nil)
	if !strings.Contains(conf, "\"\" 127.0.0.1:8443;") || strings.Contains(conf, "~^$") {
		t.Fatalf("无 SNI 应用 \"\" 键:\n%s", conf)
	}
	// 读回端口两种写法都认（老配置 ~^$ / 新配置 ""）。
	lp, _ := setupPanel(t)
	for _, key := range []string{`""`, `~^$`} {
		body := strings.Replace(conf, `""`, key, 1)
		if err := os.WriteFile(lp.NginxStreamConf, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
		st := selfStealState{}
		parseSelfStealStreamPorts(&st)
		if st.NginxPort != 8443 || st.HTTPSPort != 18444 || st.RealityPort != 18443 {
			t.Fatalf("%s 读回端口不对: %+v", key, st)
		}
	}
}

// v1.7.39/40 写下的 ~^$ 启动时就地改成 ""。
func TestSelfStealStreamMigrate(t *testing.T) {
	lp, _ := setupPanel(t)
	old := "stream {\n    map $ssl_preread_server_name $fanout_selfsteal_backend {\n        ~^$ 127.0.0.1:8443;\n        default 127.0.0.1:18444;\n    }\n}\n"
	if err := os.WriteFile(lp.NginxStreamConf, []byte(old), 0644); err != nil {
		t.Fatal(err)
	}
	migrateSelfStealStreamConf()
	got := readFileString(t, lp.NginxStreamConf)
	if strings.Contains(got, "~^$") || !strings.Contains(got, "\"\" 127.0.0.1:8443;") {
		t.Fatalf("应改成 \"\":\n%s", got)
	}
}

// nginx < 1.25.1 不认「http2 on;」，用 listen … http2。
func TestSelfStealNginxHTTP2Compat(t *testing.T) {
	st := selfStealState{Domain: "d.example.com", Service: selfStealSpeedtest, NginxPort: 8443, SpeedPort: 18081}
	old := selfStealNginxHTTP2On
	t.Cleanup(func() { selfStealNginxHTTP2On = old })
	selfStealNginxHTTP2On = func() bool { return false }
	conf := buildSelfStealNginxConf(st, "/c.pem", "/k.pem")
	if !strings.Contains(conf, "listen 127.0.0.1:8443 ssl http2;") || strings.Contains(conf, "http2 on;") {
		t.Fatalf("老 nginx 应 listen … http2:\n%s", conf)
	}
	selfStealNginxHTTP2On = func() bool { return true }
	conf = buildSelfStealNginxConf(st, "/c.pem", "/k.pem")
	if !strings.Contains(conf, "listen 127.0.0.1:8443 ssl;") || !strings.Contains(conf, "http2 on;") {
		t.Fatalf("新 nginx 应 http2 on:\n%s", conf)
	}
}

// 域名没灰云直指本机就不开（链接地址是域名，指别处客户端连不到这台）。
func TestSelfStealDNSMustPointHere(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "drive.example.com")
	selfStealDNSCheck = func(d string) error { return fmt.Errorf("%s 解析到 104.16.1.1，不是本机", d) }
	if _, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true, Domain: "drive.example.com",
		SelfStealService: selfStealSpeedtest, Port: 24443,
	}); err == nil || !strings.Contains(err.Error(), "不是本机") {
		t.Fatalf("解析不到本机应拒绝: %v", err)
	}
	if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("拒绝时不应写伪装站")
	}
}

// 偷自己节点切回普通 Reality：handshake 改回第三方 443、链接地址换回 IP、
// 最后一个偷自己节点没了伪装站一并关掉；删最后一个节点同样关掉。
func TestSelfStealSwitchBackAndCleanup(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "drive.example.com")
	t.Cleanup(stopSpeedtestServer)
	n, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true, Domain: "drive.example.com",
		SelfStealService: selfStealSpeedtest, Port: 24443,
	})
	if err != nil {
		t.Fatalf("建偷自己节点失败: %v", err)
	}
	link := readFileString(t, nodeURLFile(n))
	if !strings.Contains(link, "@drive.example.com:24443") || !strings.Contains(link, "sni=drive.example.com") ||
		!strings.Contains(link, "pbk=") || strings.Contains(link, "pbk=&") || strings.Contains(link, "sid=&") {
		t.Fatalf("偷自己链接不对: %s", link)
	}
	confPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)
	if !pathExists(confPath) {
		t.Fatal("伪装站应已开")
	}
	if err := setRealitySNI(n.File, "www.iij.ad.jp"); err != nil {
		t.Fatalf("切回普通 Reality 失败: %v", err)
	}
	doc, err := readNodeDoc(n.File)
	if err != nil {
		t.Fatal(err)
	}
	sni, hs, port := realityHandshakeOf(t, doc)
	if sni != "www.iij.ad.jp" || hs != "www.iij.ad.jp" || port != 443 {
		t.Fatalf("handshake 应改回第三方 443: %s %s:%d", sni, hs, port)
	}
	link = readFileString(t, nodeURLFile(n))
	if !strings.Contains(link, "@203.0.113.9:24443") || !strings.Contains(link, "sni=www.iij.ad.jp") {
		t.Fatalf("链接应换回 IP 与新 SNI: %s", link)
	}
	if st := loadSelfStealState(); st.Enabled || pathExists(confPath) {
		t.Fatalf("没有偷自己节点了伪装站应关掉: %+v", st)
	}

	// 删最后一个偷自己节点也关伪装站。
	n2, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true, Domain: "drive.example.com",
		SelfStealService: selfStealSpeedtest, Port: 24444,
	})
	if err != nil {
		t.Fatalf("再建偷自己节点失败: %v", err)
	}
	if !pathExists(confPath) {
		t.Fatal("伪装站应重新开")
	}
	if err := deleteNode(n2.File, false); err != nil {
		t.Fatal(err)
	}
	if st := loadSelfStealState(); st.Enabled || pathExists(confPath) || speedtestRunning() {
		t.Fatalf("删最后一个偷自己节点应关伪装站: %+v", st)
	}
}

// ---- Cloudflare 凭证只在主面板，按请求带给子机 ----

func TestRewriteForwardBodyCreds(t *testing.T) {
	setupPanel(t)
	tok, err := addNamedCred(&namedCred{Name: "主账号", Kind: "token", Token: strings.Repeat("t", 40)})
	if err != nil {
		t.Fatal(err)
	}
	gl, err := addNamedCred(&namedCred{Name: "老账号", Kind: "global", Email: "a@b.com", Key: strings.Repeat("k", 37)})
	if err != nil {
		t.Fatal(err)
	}
	decode := func(b []byte) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("改写后不是 JSON: %s", b)
		}
		return m
	}
	// cred_id 换成凭证值，cred_id 去掉
	out, err := rewriteForwardBody("/api/nodes/cdn", []byte(`{"file":"a.json","action":"enable","cred_id":"`+tok.ID+`"}`), "v1.7.20")
	if err != nil || out == nil {
		t.Fatalf("应改写: %v", err)
	}
	m := decode(out)
	if m["cf_token"] != strings.Repeat("t", 40) || m["cred_id"] != nil || m["file"] != "a.json" {
		t.Fatalf("改写不对: %v", m)
	}
	out, _ = rewriteForwardBody("/api/cf/manage/dns-add", []byte(`{"zone":"x.com","cred_id":"`+gl.ID+`"}`), "")
	m = decode(out)
	if m["cf_email"] != "a@b.com" || m["cf_key"] != strings.Repeat("k", 37) || m["cf_token"] != nil {
		t.Fatalf("Global Key 改写不对: %v", m)
	}
	// 凭证不存在
	if _, err := rewriteForwardBody("/api/certs/issue", []byte(`{"cred_id":"nope"}`), ""); err == nil {
		t.Fatal("凭证不存在应报错")
	}
	// 没带凭证：CDN 用第一条（按名字排序：主账号 < 老账号）
	out, _ = rewriteForwardBody("/api/nodes/tunnel", []byte(`{"file":"a.json"}`), "")
	if m = decode(out); m["cf_token"] == nil && m["cf_email"] == nil {
		t.Fatalf("没带凭证应补默认: %v", m)
	}
	// 自签 / IP 证书、不删 DNS、不删 CDN：不发凭证
	for p, body := range map[string]string{
		"/api/certs/issue":  `{"mode":"ip"}`,
		"/api/certs/delete": `{"domain":"x.com"}`,
		"/api/nodes/delete": `{"file":"a.json"}`,
		"/api/nodes/port":   `{"file":"a.json","port":1}`,
	} {
		if out, err := rewriteForwardBody(p, []byte(body), ""); err != nil || out != nil {
			t.Fatalf("%s 不该带凭证: %s %v", p, out, err)
		}
	}
	// 续期：按主面板记的该域名默认凭证
	if err := setDefaultCred("x.com", gl.ID); err != nil {
		t.Fatal(err)
	}
	out, _ = rewriteForwardBody("/api/certs/renew", []byte(`{"domain":"x.com"}`), "v1.7.41")
	if m = decode(out); m["cf_email"] != "a@b.com" {
		t.Fatalf("续期应按域名默认凭证: %v", m)
	}
	// 老子机不认续期/删 DNS/删 CDN 的凭证字段：明确报要升级
	for _, c := range []struct{ p, body string }{
		{"/api/certs/renew", `{"domain":"x.com"}`},
		{"/api/certs/delete", `{"domain":"x.com","delete_dns":true}`},
		{"/api/nodes/delete", `{"file":"a.json","remove_cdn":true}`},
	} {
		if _, err := rewriteForwardBody(c.p, []byte(c.body), "v1.7.40"); err == nil || !strings.Contains(err.Error(), "v1.7.41") {
			t.Fatalf("%s 老子机应报升级: %v", c.p, err)
		}
	}
	// 老子机认一次性字段的接口照常带（v1.4 起就有）
	if out, err := rewriteForwardBody("/api/certs/issue", []byte(`{"mode":"sub","cred_id":"`+tok.ID+`"}`), "v1.6.0"); err != nil || out == nil {
		t.Fatalf("老子机申请证书照常带凭证: %v", err)
	}
	// 偷自己建节点：老子机不认 self_steal，拒绝
	if _, err := rewriteForwardBody("/api/nodes/create", []byte(`{"self_steal":true}`), "v1.7.37"); err == nil {
		t.Fatal("老子机建偷自己应拒绝")
	}
	if out, err := rewriteForwardBody("/api/nodes/create", []byte(`{"self_steal":true}`), "v1.7.40"); err != nil || out != nil {
		t.Fatalf("新子机建偷自己原样转: %v", err)
	}
}

// 主面板 → 子机全链路：凭证列表在主面板本机处理；cred_id 换成凭证值经
// mTLS 带到子机；子机原样看不到 cred_id。
func TestProxyCFCredsToChild(t *testing.T) {
	setupPanel(t)
	tok, err := addNamedCred(&namedCred{Name: "主账号", Kind: "token", Token: strings.Repeat("t", 40)})
	if err != nil {
		t.Fatal(err)
	}
	_, e, h := pairedPair(t, echoAPI())
	for _, p := range []string{"/api/cf/creds", "/api/cf", "/api/cf/zones", "/api/cf/cred"} {
		if _, out := doProxy(h, "GET", p, e.ID, "", nil); out["local"] != true {
			t.Fatalf("%s 应在主面板处理", p)
		}
	}
	code, out := doProxy(h, "POST", "/api/nodes/cdn", e.ID, `{"file":"a.json","action":"enable","cred_id":"`+tok.ID+`"}`,
		map[string]string{"Content-Type": "application/json"})
	if code != 200 {
		t.Fatalf("转发失败: %d %v", code, out)
	}
	body, _ := out["body"].(string)
	if !strings.Contains(body, strings.Repeat("t", 40)) || strings.Contains(body, "cred_id") || !strings.Contains(body, `"file":"a.json"`) {
		t.Fatalf("子机收到的请求体不对: %s", body)
	}
	// 不涉及凭证的接口原样转发
	_, out = doProxy(h, "POST", "/api/nodes/port", e.ID, `{"file":"a.json","port":1234}`, nil)
	if out["body"] != `{"file":"a.json","port":1234}` {
		t.Fatalf("无关接口应原样转: %v", out["body"])
	}
}

// 子机侧：删证书顺带删 DNS 用请求带来的一次性凭证，不落盘、不存命名凭证。
func TestChildCertDeleteUsesOnceCreds(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "x.example.com")
	var mu sync.Mutex
	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"success":true,"result":[]}`))
	}))
	t.Cleanup(srv.Close)
	cfBaseURL = srv.URL
	token := strings.Repeat("z", 40)
	r := httptest.NewRequest("POST", "/api/certs/delete",
		strings.NewReader(`{"domain":"x.example.com","delete_dns":true,"cf_token":"`+token+`"}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handleCertDelete(w, r)
	mu.Lock()
	defer mu.Unlock()
	if len(auth) == 0 || auth[0] != "Bearer "+token {
		t.Fatalf("删 DNS 应用请求带来的凭证: %v (%s)", auth, w.Body.String())
	}
	if strings.Contains(w.Body.String(), token) {
		t.Fatal("返回里不能出现凭证值")
	}
	if hasNamedCred() || pathExists(lp.CFCredsFile) {
		t.Fatal("子机不应存下凭证")
	}
}
