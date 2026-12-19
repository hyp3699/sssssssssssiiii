package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeSelfStealCert 在临时布局里放一份域名证书（内容不重要，路径存在即可）。
func writeSelfStealCert(t *testing.T, lp panelLayout, domain string) {
	t.Helper()
	dir := filepath.Join(lp.CertDirs[0], domain)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

func realityHandshakeOf(t *testing.T, doc map[string]any) (serverName, hsServer string, hsPort int) {
	t.Helper()
	ib := firstInbound(doc)
	tls := obj(ib["tls"])
	r := obj(tls["reality"])
	hs := obj(r["handshake"])
	return str(tls["server_name"]), str(hs["server"]), num(hs["server_port"])
}

// 偷自己入站：SNI=自己域名，handshake 指本机伪装站；普通 Reality 不受影响。
func TestSelfStealInboundDoc(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "drive.example.com")

	for _, kind := range []string{"vless-reality", "trojan-reality", "grpc-reality"} {
		doc, _, err := buildInboundDoc(nodeCreateSpec{
			Kind: kind, SelfSteal: true, Domain: "drive.example.com",
		}, 1, 443)
		if err != nil {
			t.Fatalf("%s 偷自己建站失败: %v", kind, err)
		}
		sni, hs, port := realityHandshakeOf(t, doc)
		if sni != "drive.example.com" || hs != "127.0.0.1" || port != selfStealDefaultTLS {
			t.Fatalf("%s 偷自己 handshake 不对: sni=%s hs=%s:%d", kind, sni, hs, port)
		}
		n := describeNode(kind+"-1.json", doc)
		if !n.SelfSteal {
			t.Fatalf("%s 应标记 self_steal", kind)
		}
	}

	// 没证书的域名不能偷自己。
	if _, _, err := buildInboundDoc(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true, Domain: "nocert.example.com",
	}, 2, 443); err == nil {
		t.Fatal("没证书还偷自己应报错")
	}

	// 普通 Reality 照旧借第三方：handshake 就是 SNI 本身 443。
	doc, _, err := buildInboundDoc(nodeCreateSpec{Kind: "vless-reality", SNI: "www.iij.ad.jp"}, 3, 20001)
	if err != nil {
		t.Fatal(err)
	}
	sni, hs, port := realityHandshakeOf(t, doc)
	if sni != "www.iij.ad.jp" || hs != "www.iij.ad.jp" || port != 443 {
		t.Fatalf("普通 Reality handshake 被改了: %s %s:%d", sni, hs, port)
	}
	if describeNode("vless-reality-3.json", doc).SelfSteal {
		t.Fatal("普通 Reality 不应标记 self_steal")
	}
}

// nginx 伪装站配置：只听回环、反代到选中服务、带真证书。
func TestSelfStealNginxConf(t *testing.T) {
	// 本机可能没装 nginx，版本探测读不到就按老版本写 listen … http2；
	// 这里固定成新版本，断言与发行版无关。
	oldH2 := selfStealNginxHTTP2On
	selfStealNginxHTTP2On = func() bool { return true }
	t.Cleanup(func() { selfStealNginxHTTP2On = oldH2 })
	st := selfStealState{
		Enabled: true, Domain: "drive.example.com", Service: selfStealCloudreve,
		NginxPort: 8443,
	}
	st.CR.Port = 5212
	conf := buildSelfStealNginxConf(st, "/root/cert/drive.example.com/fullchain.pem",
		"/root/cert/drive.example.com/privkey.pem")
	for _, want := range []string{
		"listen 127.0.0.1:8443 ssl;", "server_name drive.example.com;",
		"proxy_pass http://127.0.0.1:5212;",
		"ssl_certificate /root/cert/drive.example.com/fullchain.pem;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("nginx 配置缺 %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "listen 8443") || strings.Contains(conf, "0.0.0.0") {
		t.Fatalf("伪装站不能对外监听:\n%s", conf)
	}
}

// 两网盘单元：只绑回环；Cloudreve 注册前后关注册 env 的两阶段。
func TestSelfStealUnits(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	st := selfStealState{Domain: "drive.example.com"}
	st.FB.Port = 8080
	st.CR.Port = 5212

	fb := fbUnitContent(st)
	for _, want := range []string{"--address 127.0.0.1", "--port 8080", "--baseurl \"\""} {
		if !strings.Contains(fb, want) {
			t.Fatalf("File Browser 单元缺 %q:\n%s", want, fb)
		}
	}
	if strings.Contains(fb, "0.0.0.0") {
		t.Fatal("File Browser 不能绑 0.0.0.0")
	}

	crOpen := crUnitContent(st, false)
	if strings.Contains(crOpen, "register_enabled") {
		t.Fatal("注册管理员前不能关注册")
	}
	if !strings.Contains(crOpen, "CR_SETTING_DEFAULT_siteURL=https://drive.example.com") {
		t.Fatalf("Cloudreve 单元缺 siteURL:\n%s", crOpen)
	}
	crClosed := crUnitContent(st, true)
	if !strings.Contains(crClosed, "CR_SETTING_register_enabled=0") {
		t.Fatal("注册完应关公开注册")
	}
}

// Cloudreve conf.ini：Listen 改回环、补 ProxyHeader，重复 patch 不叠加。
func TestPatchCloudreveConf(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "data", "conf.ini")
	if err := patchCloudreveConf(conf, 5212); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(conf)
	if !strings.Contains(string(blob), "Listen = 127.0.0.1:5212") ||
		!strings.Contains(string(blob), "ProxyHeader = X-Forwarded-For") {
		t.Fatalf("conf.ini 不对:\n%s", blob)
	}
	// 已有 Listen = :5212 时改掉，不留两行。
	if err := os.WriteFile(conf, []byte("[System]\nListen = :5212\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := patchCloudreveConf(conf, 5213); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(conf)
	if strings.Count(string(blob), "Listen") != 1 ||
		!strings.Contains(string(blob), "Listen = 127.0.0.1:5213") {
		t.Fatalf("conf.ini Listen 没改干净:\n%s", blob)
	}
}

// 资产挑选认两种命名；校验和对不上/没有校验和都拒绝。
func TestSelfStealAssetPickAndVerify(t *testing.T) {
	rel := &releaseInfo{TagName: "v2.62.2", Assets: []releaseAsset{
		{Name: "linux-amd64-filebrowser.tar.gz", URL: "http://x/a"},
		{Name: "linux-arm64-filebrowser.tar.gz", URL: "http://x/b"},
		{Name: "filebrowser_2.62.2_checksums.txt", URL: "http://x/sums"},
	}}
	a, ok := pickReleaseAsset(rel, "linux", "amd64", "filebrowser")
	if !ok || a.Name != "linux-amd64-filebrowser.tar.gz" {
		t.Fatalf("资产挑选不对: %+v %v", a, ok)
	}
	rel2 := &releaseInfo{Assets: []releaseAsset{
		{Name: "cloudreve_4.19.1_linux_arm64.tar.gz", URL: "http://x/c"},
		{Name: "checksums.txt", URL: "http://x/s"},
	}}
	a, ok = pickReleaseAsset(rel2, "linux", "arm64")
	if !ok || !strings.Contains(a.Name, "cloudreve") {
		t.Fatalf("Cloudreve 资产挑选不对: %+v %v", a, ok)
	}

	payload := []byte("fake-tarball")
	sum := sha256.Sum256(payload)
	good := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "checksums.txt") {
			_, _ = fmt.Fprintf(w, "%s  pkg.tar.gz\n", good)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	dst := filepath.Join(t.TempDir(), "pkg.tar.gz")

	// checksums 对得上：过。
	relOK := &releaseInfo{Assets: []releaseAsset{
		{Name: "pkg.tar.gz", URL: srv.URL + "/pkg.tar.gz"},
		{Name: "checksums.txt", URL: srv.URL + "/checksums.txt"},
	}}
	if err := downloadVerifiedTarball(relOK, relOK.Assets[0], dst); err != nil {
		t.Fatalf("校验和对得上应通过: %v", err)
	}
	// API digest 对不上：拒。
	relBad := &releaseInfo{Assets: []releaseAsset{
		{Name: "pkg.tar.gz", URL: srv.URL + "/pkg.tar.gz",
			Digest: "sha256:" + strings.Repeat("0", 64)},
	}}
	if err := downloadVerifiedTarball(relBad, relBad.Assets[0], dst); err == nil {
		t.Fatal("digest 对不上应拒绝")
	}
	// 没有任何校验和：拒。
	relNone := &releaseInfo{Assets: []releaseAsset{
		{Name: "pkg.tar.gz", URL: srv.URL + "/pkg.tar.gz"},
	}}
	if err := downloadVerifiedTarball(relNone, relNone.Assets[0], dst); err == nil {
		t.Fatal("没有校验和应拒绝")
	}
}

// 测速端点：ping/download/upload 都通；并发限流生效。
func TestSpeedtestEndpoints(t *testing.T) {
	srv := httptest.NewServer(speedtestMux())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/ping")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("ping 不通: %v %v", resp, err)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(srv.URL + "/download?bytes=1048576")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if n != 1048576 {
		t.Fatalf("download 字节数不对: %d", n)
	}

	resp, err = http.Post(srv.URL+"/upload", "application/octet-stream",
		strings.NewReader(strings.Repeat("x", 100000)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "100000" {
		t.Fatalf("upload 计数不对: %s", body)
	}

	// 单 IP 并发上限
	for i := 0; i < speedPerIPConc; i++ {
		if !speedAcquire("198.51.100.7") {
			t.Fatalf("第 %d 个名额应能占", i)
		}
	}
	if speedAcquire("198.51.100.7") {
		t.Fatal("超单 IP 并发上限应拒绝")
	}
	for i := 0; i < speedPerIPConc; i++ {
		speedRelease("198.51.100.7")
	}
}

// 测速站全流程：开启写 nginx 站点+状态，关闭删站点；状态文件 0600。
func TestEnableSelfStealSpeedtest(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)

	st, err := enableSelfSteal("speed.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("开启测速伪装站失败: %v", err)
	}
	if !st.Enabled || st.Service != selfStealSpeedtest || st.SpeedPort == 0 {
		t.Fatalf("状态不对: %+v", st)
	}
	confPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)
	blob, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("nginx 站点没写: %v", err)
	}
	if !strings.Contains(string(blob), fmt.Sprintf("proxy_pass http://127.0.0.1:%d;", st.SpeedPort)) {
		t.Fatalf("nginx 没反代到测速端口:\n%s", blob)
	}
	if !speedtestRunning() {
		t.Fatal("测速监听没起来")
	}
	fi, err := os.Stat(selfStealStatePath())
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("状态文件权限应 0600: %v %v", fi, err)
	}

	st, err = disableSelfSteal()
	if err != nil {
		t.Fatalf("关闭失败: %v", err)
	}
	if st.Enabled || pathExists(confPath) || speedtestRunning() {
		t.Fatal("关闭后站点/监听应都停掉")
	}

	// 没证书 / 服务名不对直接拒，不留半成品状态。
	if _, err := enableSelfSteal("nocert.example.com", selfStealSpeedtest); err == nil {
		t.Fatal("没证书应拒绝开启")
	}
	if _, err := enableSelfSteal("speed.example.com", "alist"); err == nil {
		t.Fatal("服务只能三选一")
	}
}

// v1.7.40：建偷自己节点自包含，入站创建失败要把伪装站回滚到建节点前。
func TestCreateSelfStealNodeFailureRollsBackSite(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)
	confPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)

	// 端口不合法在装好伪装站之后才报错：站点/监听/状态都应回滚干净。
	if _, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true, Domain: "speed.example.com",
		SelfStealService: selfStealSpeedtest, Port: 70000,
	}); err == nil {
		t.Fatal("端口 70000 应报错")
	}
	if st := loadSelfStealState(); st.Enabled {
		t.Fatalf("建节点失败后伪装站不应留着开启: %+v", st)
	}
	if pathExists(confPath) || speedtestRunning() {
		t.Fatal("建节点失败后 nginx 站点/测速监听应回滚掉")
	}

	// 原来就开着的伪装站，建节点失败不能把它关掉。
	if _, err := enableSelfSteal("speed.example.com", selfStealSpeedtest); err != nil {
		t.Fatalf("预先开启伪装站失败: %v", err)
	}
	if _, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true, Domain: "speed.example.com",
		SelfStealService: selfStealSpeedtest, Port: 70000,
	}); err == nil {
		t.Fatal("端口 70000 应报错")
	}
	if st := loadSelfStealState(); !st.Enabled || !pathExists(confPath) || !speedtestRunning() {
		t.Fatalf("原来开着的伪装站不应被失败的建节点关掉: %+v", st)
	}
}
