package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// countSubInclude 数文本里出现了几处订阅站点片段的 include。
func countSubInclude(text, inc string) int {
	return strings.Count(text, "include "+inc+";")
}

// assertIncludeInHTTPSBlockOnly 断言伪装站配置里 include 只落入 HTTPS（带 ssl
// 监听）的 server 块、且在 location / 之前；80 跳 301 的块里不能有。
func assertIncludeInHTTPSBlockOnly(t *testing.T, conf, inc string) {
	t.Helper()
	if n := countSubInclude(conf, inc); n != 1 {
		t.Fatalf("伪装站应只注入 1 处 include，实际 %d:\n%s", n, conf)
	}
	httpsIdx := strings.Index(conf, "listen 127.0.0.1:8443 ssl")
	incIdx := strings.Index(conf, "include "+inc+";")
	if httpsIdx < 0 || incIdx < httpsIdx {
		t.Fatalf("include 应在 HTTPS server 块里:\n%s", conf)
	}
	httpsStart := strings.LastIndex(conf[:httpsIdx], "server {")
	if httpsStart < 0 {
		t.Fatalf("找不到 HTTPS server 块:\n%s", conf)
	}
	if strings.Contains(conf[:httpsStart], "include "+inc+";") {
		t.Fatalf("80 跳转块里不该被注入 include:\n%s", conf)
	}
	// 必须放在 HTTPS 块里的 location / 之前
	secondLoc := strings.LastIndex(conf, "location / {")
	if incIdx > secondLoc {
		t.Fatalf("include 应放在 location / 之前:\n%s", conf)
	}
}

// 伪装站域名当订阅域名（直连偷自己，443 被 Reality 占着）：订阅主站挂到
// 与伪装站相同的回环端口，不抢 443；伪装站 HTTPS 块自动注入 include，
// 80 跳转块不注入；对外端口仍报 443。
func TestEnsureSubIncludesSelfStealDirectDomain(t *testing.T) {
	lp, _ := setupPanel(t)
	oldH2 := selfStealNginxHTTP2On
	selfStealNginxHTTP2On = func() bool { return true }
	t.Cleanup(func() { selfStealNginxHTTP2On = oldH2 })

	writeSelfStealCert(t, lp, "drive.example.com")
	doc, _, err := buildInboundDoc(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true, Domain: "drive.example.com",
	}, 1, 443)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveNodeDoc("vless-reality-1.json", doc); err != nil {
		t.Fatal(err)
	}
	st := selfStealState{
		Enabled: true, Domain: "drive.example.com", Service: selfStealSpeedtest,
		NginxPort: 8443, SpeedPort: 18081, Mode: selfStealModeDirect,
	}
	if err := saveSelfStealState(st); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := certPathsFor("drive.example.com")
	stealPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)
	if err := os.WriteFile(stealPath, []byte(buildSelfStealNginxConf(st, certPath, keyPath)), 0644); err != nil {
		t.Fatal(err)
	}

	if err := writeSubSite("drive.example.com", "", 443); err != nil {
		t.Fatalf("订阅域名选伪装站域名失败: %v", err)
	}
	inc := filepath.Join(lp.NginxUserDir, "*.conf")
	subConf, _ := os.ReadFile(lp.NginxSubConf)
	sub := string(subConf)
	if !strings.Contains(sub, "listen 127.0.0.1:8443 ssl;") {
		t.Fatalf("应挂到伪装站回环端口，不抢 443:\n%s", sub)
	}
	if strings.Contains(sub, "listen 443 ssl") || strings.Contains(sub, "listen [::]:443") {
		t.Fatalf("直连偷自己占着 443，订阅主站不能再 listen 443:\n%s", sub)
	}
	if host, port := nginxSubDomain(); host != "drive.example.com" || port != "443" {
		t.Fatalf("对外订阅域名端口应是 drive.example.com:443，实际 %s:%s", host, port)
	}
	steal, _ := os.ReadFile(stealPath)
	assertIncludeInHTTPSBlockOnly(t, string(steal), inc)
	if ensureSubIncludes() {
		t.Fatal("已经注入过，第二次不应再改")
	}
	// 加一个无关域名的站点：不该被注入
	otherPath := filepath.Join(lp.NginxConfDir, "ys-web.conf")
	other := "server {\n    listen 443 ssl;\n    server_name ys.example.com;\n    location / { proxy_pass http://127.0.0.1:9; }\n}\n"
	if err := os.WriteFile(otherPath, []byte(other), 0644); err != nil {
		t.Fatal(err)
	}
	if ensureSubIncludes() {
		t.Fatal("无关域名的站点不该被改")
	}
	if blob, _ := os.ReadFile(otherPath); string(blob) != other {
		t.Fatalf("无关域名站点被改坏了:\n%s", blob)
	}
}

// SNI 分流开启（18444 + proxy_protocol）时伪装站域名当订阅域名：
// 订阅站写回环 18444（带 proxy_protocol），伪装站 8443 块注入 include，
// 对外仍报 443。
func TestEnsureSubIncludesSelfStealSNIDomain(t *testing.T) {
	lp, _ := setupPanel(t)
	oldH2 := selfStealNginxHTTP2On
	selfStealNginxHTTP2On = func() bool { return true }
	t.Cleanup(func() { selfStealNginxHTTP2On = oldH2 })

	writeSelfStealCert(t, lp, "drive.example.com")
	st := selfStealState{
		Enabled: true, Domain: "drive.example.com", Service: selfStealSpeedtest,
		NginxPort: 8443, SpeedPort: 18081, Mode: selfStealModeSNI,
		StreamInstalled: true, RealityPort: 18443, HTTPSPort: 18444,
		StripNginxPort: 18445, StripRealityPort: 18446,
	}
	if err := saveSelfStealState(st); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := certPathsFor("drive.example.com")
	stealPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)
	if err := os.WriteFile(stealPath, []byte(buildSelfStealNginxConf(st, certPath, keyPath)), 0644); err != nil {
		t.Fatal(err)
	}
	// 已有面板站点已被 SNI 分流挪到回环后端
	panelPath := filepath.Join(lp.NginxConfDir, "fanout-panel.conf")
	panel := "server {\n    listen 127.0.0.1:18444 ssl proxy_protocol;\n    listen [::1]:18444 ssl proxy_protocol;\n    server_name panel.example.com;\n    location / { proxy_pass http://127.0.0.1:8899; }\n}\n"
	if err := os.WriteFile(panelPath, []byte(panel), 0644); err != nil {
		t.Fatal(err)
	}

	if err := writeSubSite("drive.example.com", "", 443); err != nil {
		t.Fatalf("SNI 分流下订阅域名选伪装站域名失败: %v", err)
	}
	sub, _ := os.ReadFile(lp.NginxSubConf)
	for _, want := range []string{
		"listen 127.0.0.1:18444 ssl proxy_protocol;",
		"listen [::1]:18444 ssl proxy_protocol;",
		"server_name drive.example.com;",
		"real_ip_header proxy_protocol;",
	} {
		if !strings.Contains(string(sub), want) {
			t.Fatalf("SNI 订阅主站缺 %q:\n%s", want, sub)
		}
	}
	if host, port := nginxSubDomain(); host != "drive.example.com" || port != "443" {
		t.Fatalf("对外订阅域名端口应是 drive.example.com:443，实际 %s:%s", host, port)
	}
	inc := filepath.Join(lp.NginxUserDir, "*.conf")
	steal, _ := os.ReadFile(stealPath)
	assertIncludeInHTTPSBlockOnly(t, string(steal), inc)
	if blob, _ := os.ReadFile(panelPath); string(blob) != panel {
		t.Fatalf("别的域名站点不该被改:\n%s", blob)
	}
}

// 普通反代站点（conf.d/ys-web.conf）与 sites-enabled 下的站点（符号链接）
// 当订阅域名时自动注入 include；符号链接保持为链接；无关站点、隐藏文件、
// 备份文件、目录都不动；改订阅域名走 API 立即生效并重载 nginx。
func TestEnsureSubIncludesNormalSitesAndSitesEnabled(t *testing.T) {
	lp, fake := setupPanel(t)
	writeSelfStealCert(t, lp, "ys.example.com")
	writeSelfStealCert(t, lp, "sub.example.com")
	inc := filepath.Join(lp.NginxUserDir, "*.conf")

	ysPath := filepath.Join(lp.NginxConfDir, "ys-web.conf")
	ysConf := "server {\n    listen 443 ssl;\n    listen [::]:443 ssl;\n    server_name ys.example.com;\n    location / {\n        proxy_pass http://127.0.0.1:7000;\n    }\n}\n"
	if err := os.WriteFile(ysPath, []byte(ysConf), 0644); err != nil {
		t.Fatal(err)
	}
	otherPath := filepath.Join(lp.NginxConfDir, "other.conf")
	otherConf := "server {\n    listen 443 ssl;\n    server_name other.example.com;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(otherPath, []byte(otherConf), 0644); err != nil {
		t.Fatal(err)
	}
	hiddenPath := filepath.Join(lp.NginxConfDir, ".hidden.conf")
	if err := os.WriteFile(hiddenPath, []byte(ysConf), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(lp.NginxConfDir, "dir.conf"), 0755); err != nil {
		t.Fatal(err)
	}
	// sites-enabled：面板站用符号链接指向 sites-available（跟 Debian 默认布局一样）
	availDir := filepath.Join(filepath.Dir(lp.NginxSitesEnabledDir), "sites-available")
	if err := os.MkdirAll(availDir, 0755); err != nil {
		t.Fatal(err)
	}
	siteTarget := filepath.Join(availDir, "sub-site")
	siteConf := "server {\n    listen 443 ssl http2;\n    server_name sub.example.com;\n    location / { return 404; }\n}\n"
	if err := os.WriteFile(siteTarget, []byte(siteConf), 0644); err != nil {
		t.Fatal(err)
	}
	siteLink := filepath.Join(lp.NginxSitesEnabledDir, "sub-site")
	if err := os.Symlink(siteTarget, siteLink); err != nil {
		t.Fatal(err)
	}
	bakPath := filepath.Join(lp.NginxSitesEnabledDir, "old.conf.bak")
	if err := os.WriteFile(bakPath, []byte(siteConf), 0644); err != nil {
		t.Fatal(err)
	}

	// 先把订阅域名设成 ys-web.conf 的域名：走 API 立即生效
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodPost, "/api/nginx/subsite",
		`{"cert":"ys.example.com","prefix":"","port":443}`)
	if out["error"] != nil {
		t.Fatalf("修改订阅域名失败: %+v", out)
	}
	if out["sub_domain"] != "ys.example.com" || out["sub_port"] != "443" {
		t.Fatalf("返回的订阅域名端口不对: %+v", out)
	}
	if !fake.has("nginx -s reload") {
		t.Fatal("改订阅域名后应重载 nginx")
	}
	ysNow, _ := os.ReadFile(ysPath)
	if countSubInclude(string(ysNow), inc) != 1 {
		t.Fatalf("ys-web.conf 应注入一处 include:\n%s", ysNow)
	}
	if i, j := strings.Index(string(ysNow), "server_name ys.example.com;"), strings.Index(string(ysNow), "location / {"); !(i > 0 && j > i && strings.Index(string(ysNow), "include "+inc+";") > i) {
		t.Fatalf("include 位置不对:\n%s", ysNow)
	}
	for name, path := range map[string]string{
		"无关站点": otherPath, "隐藏文件": hiddenPath, "备份文件": bakPath,
	} {
		if blob, _ := os.ReadFile(path); strings.Contains(string(blob), "include "+inc+";") {
			t.Fatalf("%s 不该被注入:\n%s", name, blob)
		}
	}
	if blob, _ := os.ReadFile(siteTarget); strings.Contains(string(blob), "include "+inc+";") {
		t.Fatalf("换了域名前 sites-enabled 站点不该被注入:\n%s", blob)
	}

	// 再把订阅域名换成 sites-enabled 站点的域名
	_, out = callAPI(t, mux, http.MethodPost, "/api/nginx/subsite",
		`{"cert":"sub.example.com","prefix":"","port":443}`)
	if out["error"] != nil {
		t.Fatalf("第二次修改订阅域名失败: %+v", out)
	}
	if out["sub_domain"] != "sub.example.com" {
		t.Fatalf("返回的订阅域名不对: %+v", out)
	}
	siteNow, _ := os.ReadFile(siteTarget)
	if countSubInclude(string(siteNow), inc) != 1 {
		t.Fatalf("sites-enabled 站点（真实文件）应注入一处 include:\n%s", siteNow)
	}
	if fi, err := os.Lstat(siteLink); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("sites-enabled 符号链接应保持为链接: %v %v", fi, err)
	}
	if blob, _ := os.ReadFile(siteLink); string(blob) != string(siteNow) {
		t.Fatal("链接读取内容应与目标文件一致")
	}

	// 非法证书 / 端口要拒绝
	_, out = callAPI(t, mux, http.MethodPost, "/api/nginx/subsite",
		`{"cert":"nocert.example.com","prefix":"","port":443}`)
	if out["error"] == nil {
		t.Fatal("没有证书的域名应报错")
	}
	_, out = callAPI(t, mux, http.MethodPost, "/api/nginx/subsite",
		`{"cert":"sub.example.com","prefix":"","port":1234}`)
	if out["error"] == nil {
		t.Fatal("不支持的订阅端口应报错")
	}
	// GET 不允许
	code, _ := callAPI(t, mux, http.MethodGet, "/api/nginx/subsite", "")
	if code != http.StatusMethodNotAllowed {
		t.Fatalf("GET 应 405，实际 %d", code)
	}
}

// 重建/更新伪装站（buildSelfStealNginxConf）时，如果订阅域名就是伪装站
// 域名，生成的 HTTPS 块里直接带订阅 include；换了别的域名就不带。
func TestBuildSelfStealNginxConfKeepsSubInclude(t *testing.T) {
	lp, _ := setupPanel(t)
	oldH2 := selfStealNginxHTTP2On
	selfStealNginxHTTP2On = func() bool { return true }
	t.Cleanup(func() { selfStealNginxHTTP2On = oldH2 })
	inc := filepath.Join(lp.NginxUserDir, "*.conf")

	if err := os.WriteFile(lp.NginxSubConf, []byte("server {\n    listen 443 ssl;\n    server_name drive.example.com;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	st := selfStealState{
		Enabled: true, Domain: "drive.example.com", Service: selfStealSpeedtest,
		NginxPort: 8443, SpeedPort: 18081,
	}
	conf := buildSelfStealNginxConf(st, "/c/full.pem", "/c/key.pem")
	if countSubInclude(conf, inc) != 1 {
		t.Fatalf("订阅域名与伪装站域名一致时应带 include:\n%s", conf)
	}
	// include 必须在 HTTPS 块里、location / 之前，不在 80 块里
	httpsIdx := strings.Index(conf, "listen 127.0.0.1:8443 ssl")
	httpsStart := strings.LastIndex(conf[:httpsIdx], "server {")
	incIdx := strings.Index(conf, "include "+inc+";")
	secondLoc := strings.LastIndex(conf, "location / {")
	if httpsStart < 0 || incIdx < httpsIdx || incIdx > secondLoc ||
		strings.Contains(conf[:httpsStart], "include "+inc+";") {
		t.Fatalf("include 位置不对:\n%s", conf)
	}

	// 订阅域名是别的域名：重写伪装站不能带上这个域名的 include
	if err := os.WriteFile(lp.NginxSubConf, []byte("server {\n    listen 443 ssl;\n    server_name sub.example.com;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	conf2 := buildSelfStealNginxConf(st, "/c/full.pem", "/c/key.pem")
	if strings.Contains(conf2, inc) {
		t.Fatalf("别的订阅域名不该往伪装站里加 include:\n%s", conf2)
	}
}

// 伪装站配置解析：addSubIncludeSelfSteal 只认带 ssl 监听的块，且幂等。
func TestAddSubIncludeSelfStealUnit(t *testing.T) {
	conf := "server {\n    listen 80;\n    server_name a.com;\n    location / { return 301 https://$host$request_uri; }\n}\n" +
		"server {\n    listen 127.0.0.1:8443 ssl;\n    server_name a.com;\n    location / { proxy_pass http://127.0.0.1:9; }\n}\n"
	out, ok := addSubIncludeSelfSteal(conf, "a.com", "/u/*.conf")
	if !ok || countSubInclude(out, "/u/*.conf") != 1 {
		t.Fatalf("应只往 HTTPS 块补一行 include:\n%s", out)
	}
	if strings.Index(out, "include /u/*.conf;") < strings.Index(out, "listen 127.0.0.1:8443 ssl") {
		t.Fatalf("include 进了 80 块:\n%s", out)
	}
	if _, ok := addSubIncludeSelfSteal(out, "a.com", "/u/*.conf"); ok {
		t.Fatal("已有 include 不该重复加")
	}
	if _, ok := addSubIncludeSelfSteal(conf, "b.com", "/u/*.conf"); ok {
		t.Fatal("别的域名不该动")
	}
}
