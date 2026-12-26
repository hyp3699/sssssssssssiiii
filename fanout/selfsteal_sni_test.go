package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const selfStealPanelSite = `server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name panel.example.com;
    ssl_certificate /root/cert/panel.example.com/fullchain.pem;
    ssl_certificate_key /root/cert/panel.example.com/privkey.pem;
    location / { proxy_pass http://127.0.0.1:18080; }
}
`

const selfStealSubSite = `server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name sub.example.com;
    ssl_certificate /root/cert/sub.example.com/fullchain.pem;
    ssl_certificate_key /root/cert/sub.example.com/privkey.pem;
    location / { return 404; }
}
`

// setupSelfStealSNIPanel 造一个 nginx 已占 443（面板+订阅站）的环境。
func setupSelfStealSNIPanel(t *testing.T) (panelLayout, *fakeExec) {
	t.Helper()
	lp, fake := setupPanel(t)
	writeSelfStealCert(t, lp, "drive.example.com")
	if err := os.WriteFile(filepath.Join(lp.NginxConfDir, "fanout-panel.conf"),
		[]byte(selfStealPanelSite), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lp.NginxSubConf, []byte(selfStealSubSite), 0644); err != nil {
		t.Fatal(err)
	}
	fake.out["nginx -V"] = "nginx version: nginx/1.27.0\nconfigure arguments: --prefix=/etc/nginx --with-stream --with-stream_ssl_preread_module\n"
	fake.out["ss -lntup"] = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=100,fd=6))\n" +
		"tcp LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=100,fd=7))\n"
	t.Cleanup(stopSpeedtestServer)
	return lp, fake
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读 %s 失败: %v", path, err)
	}
	return string(blob)
}

// 443 占用分类：空闲 / nginx / 自己直连节点 / 其他程序。
func TestSelfSteal443Classify(t *testing.T) {
	t.Run("nginx", func(t *testing.T) {
		setupSelfStealSNIPanel(t)
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443Nginx || len(info.Sites) != 2 {
			t.Fatalf("应判 nginx 且找到 2 个站点: %+v err=%v", info, err)
		}
	})
	t.Run("other", func(t *testing.T) {
		_, fake := setupPanel(t)
		fake.out["ss -lntup"] = "tcp LISTEN 0 4096 *:443 *:* users:((\"caddy\",pid=200,fd=3))\n"
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443Other || info.Process != "caddy" {
			t.Fatalf("应判其他程序 caddy: %+v err=%v", info, err)
		}
	})
	t.Run("own-node", func(t *testing.T) {
		lp, _ := setupPanel(t)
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
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443OwnNode {
			t.Fatalf("应判自己直连节点: %+v err=%v", info, err)
		}
	})
	t.Run("free", func(t *testing.T) {
		_, fake := setupPanel(t)
		fake.out["ss -lntup"] = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
		info, err := classifySelfSteal443(selfStealState{})
		if err != nil || info.Class != selfSteal443Free {
			t.Fatalf("应判空闲: %+v err=%v", info, err)
		}
	})
}

// stream 配置渲染：SNI map、默认路由、无 SNI 路由、load_module。
func TestSelfStealStreamConfRender(t *testing.T) {
	st := selfStealState{
		Enabled: true, Domain: "drive.example.com", NginxPort: 8443,
		RealityPort: 18443, HTTPSPort: 18444,
	}
	conf := buildSelfStealStreamConf(st, true, []string{"/usr/lib/nginx/modules/ngx_stream_module.so"})
	for _, want := range []string{
		"load_module /usr/lib/nginx/modules/ngx_stream_module.so;",
		"stream {",
		"map $ssl_preread_server_name $fanout_selfsteal_backend",
		`"" 127.0.0.1:8443;`,
		`~*^drive\.example\.com\.?$ 127.0.0.1:18443;`,
		"default 127.0.0.1:18444;",
		"listen 443;",
		"listen [::]:443;",
		"ssl_preread on;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("stream 配置缺 %q:\n%s", want, conf)
		}
	}
	// 已有 stream 块时文件不带外壳，include 塞进块里。
	main := "events {}\nstream {\n    server { listen 1234; }\n}\nhttp {}\n"
	next, wrap, err := prepareMainConfForStream(main, nil)
	if err != nil || wrap {
		t.Fatalf("已有 stream 块应 wrap=false: wrap=%v err=%v", wrap, err)
	}
	if !strings.Contains(next, "stream {\n    include ") {
		t.Fatalf("include 应塞进 stream 块:\n%s", next)
	}
	if stripped := stripSelfStealStreamMarkers(next); strings.Contains(stripped, "fanout-selfsteal-stream") {
		t.Fatalf("撤分流应删掉 include 行:\n%s", stripped)
	}
	// 没有 stream 块时 include 写在 http 前。
	next, wrap, err = prepareMainConfForStream("events {}\nhttp {}\n", nil)
	if err != nil || !wrap || !strings.Contains(next, "include ") ||
		strings.Index(next, "include ") > strings.Index(next, "http {") {
		t.Fatalf("include 应在 http 前且 wrap=true:\n%s err=%v", next, err)
	}
}

// 现有站点 listen 改写：v4/v6 挪回环，QUIC 不动；非 TLS/proxy_protocol 拒绝。
func TestSelfStealRewrite443Sites(t *testing.T) {
	lp, _ := setupPanel(t)
	site := `server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    listen 443 quic reuseport;
    # listen 443 ssl; 注释里的不算
    server_name a.example.com;
}
`
	if err := os.WriteFile(filepath.Join(lp.NginxConfDir, "a.conf"), []byte(site), 0644); err != nil {
		t.Fatal(err)
	}
	rewrites, err := scanNginx443Sites(18444)
	if err != nil || len(rewrites) != 1 {
		t.Fatalf("应改写 1 个文件: %d err=%v", len(rewrites), err)
	}
	got := string(rewrites[0].Rewritten)
	for _, want := range []string{
		// stream 会给回环上游带 PROXY 头，listen 必须声明收它；
		// 站点再从 PROXY 头取真实客户端 IP，重定向不带后端端口。
		"listen 127.0.0.1:18444 ssl http2 proxy_protocol;",
		"listen [::1]:18444 ssl http2 proxy_protocol;",
		"set_real_ip_from 127.0.0.1; # " + selfStealStreamMarker,
		"real_ip_header proxy_protocol; # " + selfStealStreamMarker,
		"port_in_redirect off; # " + selfStealStreamMarker,
		"listen 443 quic reuseport;",
		"# listen 443 ssl; 注释里的不算",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("改写结果缺 %q:\n%s", want, got)
		}
	}
	if len(rewrites[0].OriginalListens) != 2 {
		t.Fatalf("应记 2 条原 listen: %v", rewrites[0].OriginalListens)
	}

	for name, bad := range map[string]string{
		"plain": "server {\n    listen 443;\n    server_name b.example.com;\n}\n",
		"proxy": "server {\n    listen 443 ssl proxy_protocol;\n    server_name b.example.com;\n}\n",
	} {
		if err := os.WriteFile(filepath.Join(lp.NginxConfDir, "a.conf"), []byte(bad), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := scanNginx443Sites(18444); err == nil {
			t.Fatalf("%s 站点应拒绝自动迁移", name)
		}
	}
}

// nginx 占 443 时开偷自己：走 SNI 分流，站点挪回环；关伪装站保留分流，
// 只清伪装站配置并把 stream map 恢复纯默认分流。
func TestEnableSelfStealSNIAndDisableRestores(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	mainBefore := readFileString(t, lp.NginxMainConf)

	st, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("开偷自己失败: %v", err)
	}
	if st.Mode != selfStealModeSNI || !st.StreamInstalled ||
		st.RealityPort == 0 || st.HTTPSPort == 0 || st.RealityPort == st.HTTPSPort {
		t.Fatalf("应是 SNI 分流模式: %+v", st)
	}
	panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf"))
	if !strings.Contains(panel, "listen 127.0.0.1:"+itoa(st.HTTPSPort)+" ssl http2 proxy_protocol;") ||
		!strings.Contains(panel, "real_ip_header proxy_protocol;") ||
		!strings.Contains(panel, "port_in_redirect off;") ||
		strings.Contains(panel, "listen 443 ssl") {
		t.Fatalf("面板站应挪到回环后端并透传真实 IP:\n%s", panel)
	}
	stream := readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "drive") || !strings.Contains(stream, itoa(st.RealityPort)) {
		t.Fatalf("stream 配置不对:\n%s", stream)
	}
	if main := readFileString(t, lp.NginxMainConf); !strings.Contains(main, "fanout-selfsteal-stream.conf") {
		t.Fatalf("主配置应 include stream 文件:\n%s", main)
	}
	if !fake.has("nft add rule inet filter script_input tcp dport 443 accept") {
		t.Fatalf("443 应放行，calls=%v", fake.calls)
	}
	// 订阅站对外仍报 443，链接不带后端端口。
	if host, port := nginxSubDomain(); host != "sub.example.com" || port != "443" {
		t.Fatalf("订阅站应仍是 sub.example.com:443，实际 %s:%s", host, port)
	}
	status := selfStealStatus()
	if status["mode"] != selfStealModeSNI || status["stream_installed"] != true {
		t.Fatalf("状态应明示 SNI 模式: %v", status)
	}

	// 分流期间站点被改过（加注释）：关闭时保留分流与用户改动。
	panelPath := filepath.Join(lp.NginxConfDir, "fanout-panel.conf")
	if err := os.WriteFile(panelPath, []byte(panel+"# user tweak\n"), 0644); err != nil {
		t.Fatal(err)
	}
	subAfter := readFileString(t, lp.NginxSubConf)
	httpsPort := st.HTTPSPort
	st, err = disableSelfSteal()
	if err != nil {
		t.Fatalf("关偷自己失败: %v", err)
	}
	if st.Enabled || !st.StreamInstalled || st.Mode != "" {
		t.Fatalf("关伪装站后应保留分流: %+v", st)
	}
	panel = readFileString(t, panelPath)
	if !strings.Contains(panel, "listen 127.0.0.1:"+itoa(httpsPort)+" ssl http2 proxy_protocol;") ||
		!strings.Contains(panel, "listen [::1]:"+itoa(httpsPort)+" ssl http2 proxy_protocol;") ||
		!strings.Contains(panel, "real_ip_header proxy_protocol;") ||
		!strings.Contains(panel, "port_in_redirect off;") ||
		!strings.Contains(panel, "# user tweak") || strings.Contains(panel, "listen 443 ssl") {
		t.Fatalf("面板站应继续留在回环后端（保留分流与用户改动）:\n%s", panel)
	}
	if sub := readFileString(t, lp.NginxSubConf); sub != subAfter {
		t.Fatalf("订阅站应保持分流后的配置不变:\n%s", sub)
	}
	if main := readFileString(t, lp.NginxMainConf); !strings.Contains(main, "fanout-selfsteal-stream.conf") {
		t.Fatalf("主配置应继续 include stream 文件:\n%s", main)
	}
	if !pathExists(lp.NginxStreamConf) {
		t.Fatal("stream 文件应保留")
	}
	stream = readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "default 127.0.0.1:"+itoa(httpsPort)+";") ||
		strings.Contains(stream, "drive") || strings.Contains(stream, `""`) ||
		strings.Contains(stream, "proxy_protocol;") || !strings.Contains(stream, "proxy_protocol on;") {
		t.Fatalf("stream map 应恢复纯默认分流（带 PROXY protocol）:\n%s", stream)
	}
	if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("伪装站 nginx 配置应删掉")
	}
	_ = mainBefore
}

// SNI 模式建偷自己节点：入站只听回环后端，链接仍域名:443，
// 删掉最后一个节点撤分流恢复站点。
func TestCreateSelfStealNodeSNI(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	n, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	})
	if err != nil {
		t.Fatalf("建偷自己节点失败: %v", err)
	}
	st := loadSelfStealState()
	if n.Listen != "127.0.0.1" || n.Port != st.RealityPort ||
		n.PublicPort != 443 || n.SelfStealMode != selfStealModeSNI {
		t.Fatalf("入站应只听回环后端且对外 443: %+v state=%+v", n, st)
	}
	links := buildNodeLinks(n, n.Users[0], nil)
	if len(links) == 0 || !strings.Contains(links[0], "@drive.example.com:443?") {
		t.Fatalf("链接应是域名:443: %v", links)
	}
	if fake.has("nft add rule inet filter script_input tcp dport " + itoa(st.RealityPort) + " accept") {
		t.Fatal("回环后端端口不应放行")
	}
	if !fake.has("nft add rule inet filter script_input tcp dport 443 accept") {
		t.Fatal("443 应放行")
	}
	// 第二个 443 偷自己节点应拒绝（同一域名只能路由一个）。
	if _, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	}); err == nil {
		t.Fatal("第二个 443 偷自己节点应报错")
	}
	// SNI 节点不能用普通改端口。
	if _, err := setNodePort(n.File, 24443); err == nil {
		t.Fatal("SNI 节点改端口应报错")
	}

	httpsPort := st.HTTPSPort
	if err := deleteNode(n.File, false); err != nil {
		t.Fatalf("删节点失败: %v", err)
	}
	st = loadSelfStealState()
	if !st.StreamInstalled || st.Mode != "" {
		t.Fatalf("删最后一个节点应保留 SNI 分流并恢复默认 map: %+v", st)
	}
	if st.Enabled {
		t.Fatal("删最后一个偷自己节点应关掉伪装站（节点没了伪装站就没地方管）")
	}
	if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("伪装站 nginx 配置应删掉")
	}
	panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf"))
	if !strings.Contains(panel, "listen 127.0.0.1:"+itoa(httpsPort)+" ssl http2 proxy_protocol;") ||
		strings.Contains(panel, "listen 443 ssl") {
		t.Fatalf("面板站应继续留在回环后端:\n%s", panel)
	}
	if !pathExists(lp.NginxStreamConf) {
		t.Fatal("stream 文件应保留")
	}
	stream := readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "default 127.0.0.1:"+itoa(httpsPort)+";") ||
		strings.Contains(stream, "drive") || strings.Contains(stream, `""`) {
		t.Fatalf("stream 应恢复纯默认分流:\n%s", stream)
	}
}

// nginx -t 失败时全部回滚：站点/主配置原样，不留 stream 与伪装站配置。
func TestEnableSelfStealSNIRollback(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	mainBefore := readFileString(t, lp.NginxMainConf)
	fake.fail = append(fake.fail, "nginx -t")
	if _, err := enableSelfSteal("drive.example.com", selfStealSpeedtest); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); panel != selfStealPanelSite {
		t.Fatalf("面板站应回滚原样:\n%s", panel)
	}
	if sub := readFileString(t, lp.NginxSubConf); sub != selfStealSubSite {
		t.Fatalf("订阅站应回滚原样:\n%s", sub)
	}
	if main := readFileString(t, lp.NginxMainConf); main != mainBefore {
		t.Fatalf("主配置应回滚原样:\n%s", main)
	}
	if pathExists(lp.NginxStreamConf) {
		t.Fatal("回滚后不应留 stream 文件")
	}
	if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("回滚后不应留伪装站配置")
	}
	if st := loadSelfStealState(); st.Enabled || st.StreamInstalled {
		t.Fatalf("失败后状态不应开启: %+v", st)
	}
}

// 443 被其他程序占 / nginx 缺 stream 模块且自动安装没装上：明确报错，不动配置。
func TestEnableSelfSteal443Blocked(t *testing.T) {
	t.Run("other-process", func(t *testing.T) {
		lp, fake := setupPanel(t)
		writeSelfStealCert(t, lp, "drive.example.com")
		fake.out["ss -lntup"] = "tcp LISTEN 0 4096 *:443 *:* users:((\"caddy\",pid=200,fd=3))\n"
		_, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
		if err == nil || !strings.Contains(err.Error(), "caddy") {
			t.Fatalf("应报被 caddy 占用: %v", err)
		}
	})
	t.Run("no-stream-module", func(t *testing.T) {
		lp, fake := setupSelfStealSNIPanel(t)
		fake.out["nginx -V"] = "nginx version: nginx/1.27.0\nconfigure arguments: --prefix=/etc/nginx\n"
		_, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
		if err == nil || !strings.Contains(err.Error(), "stream 模块，自动安装失败") {
			t.Fatalf("应报 stream 模块自动安装失败: %v", err)
		}
		if panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); panel != selfStealPanelSite {
			t.Fatalf("报错时不应动站点:\n%s", panel)
		}
	})
}

// 直连模式不变：443 空闲开偷自己不装分流，节点直接听 443。
func TestEnableSelfStealDirectUnchanged(t *testing.T) {
	lp, fake := setupPanel(t)
	writeSelfStealCert(t, lp, "drive.example.com")
	fake.out["ss -lntup"] = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	t.Cleanup(stopSpeedtestServer)
	st, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("直连开偷自己失败: %v", err)
	}
	if st.Mode != selfStealModeDirect || st.StreamInstalled {
		t.Fatalf("443 空闲应直连: %+v", st)
	}
	if pathExists(lp.NginxStreamConf) {
		t.Fatal("直连不应写 stream 文件")
	}
}

// 默认开启 SNI 443 分流：没有伪装站、没有 Reality 节点时，只要装了
// nginx 也自动把 443 站点挪到回环后端、stream 在 443 走默认分流。
func TestDefaultNginxSNIEnabledWithoutSelfSteal(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	if err := ensureDefaultNginxSNI(); err != nil {
		t.Fatalf("默认开启 SNI 分流失败: %v", err)
	}
	st := loadSelfStealState()
	if st.Enabled || !st.StreamInstalled || st.Mode != "" {
		t.Fatalf("无伪装站时应是默认分流状态: %+v", st)
	}
	if st.HTTPSPort == 0 || st.HTTPSPort == 443 || st.HTTPSPort == st.NginxPort {
		t.Fatalf("回环 https 后端端口不对: %+v", st)
	}
	hp := itoa(st.HTTPSPort)
	for name, path := range map[string]string{
		"fanout-panel.conf": filepath.Join(lp.NginxConfDir, "fanout-panel.conf"),
		"singbox_sub.conf":  lp.NginxSubConf,
	} {
		blob := readFileString(t, path)
		for _, want := range []string{
			"listen 127.0.0.1:" + hp + " ssl http2 proxy_protocol;",
			"listen [::1]:" + hp + " ssl http2 proxy_protocol;",
			"set_real_ip_from 127.0.0.1; # " + selfStealStreamMarker,
			"real_ip_header proxy_protocol; # " + selfStealStreamMarker,
			"port_in_redirect off; # " + selfStealStreamMarker,
		} {
			if !strings.Contains(blob, want) {
				t.Fatalf("%s 缺 %q:\n%s", name, want, blob)
			}
		}
		if strings.Contains(blob, "listen 443 ssl") {
			t.Fatalf("%s 不应还监听 443:\n%s", name, blob)
		}
	}
	main := readFileString(t, lp.NginxMainConf)
	if !strings.Contains(main, filepath.Base(lp.NginxStreamConf)) {
		t.Fatalf("主配置应 include stream 文件:\n%s", main)
	}
	stream := readFileString(t, lp.NginxStreamConf)
	for _, want := range []string{
		"stream {",
		"map $ssl_preread_server_name $fanout_selfsteal_backend",
		"default 127.0.0.1:" + hp + ";",
		"listen 443;",
		"listen [::]:443;",
		"proxy_protocol on;",
		"ssl_preread on;",
	} {
		if !strings.Contains(stream, want) {
			t.Fatalf("默认 stream 配置缺 %q:\n%s", want, stream)
		}
	}
	if strings.Contains(stream, `""`) || strings.Contains(stream, "~*^") || strings.Contains(stream, "drive") {
		t.Fatalf("默认分流 map 不应带伪装站规则:\n%s", stream)
	}
	if host, port := nginxSubDomain(); host != "sub.example.com" || port != "443" {
		t.Fatalf("订阅站对外应仍是 sub.example.com:443，实际 %s:%s", host, port)
	}
	// 已经就绪后再次调用应幂等：不再改文件、不跑 nginx -t/reload。
	mark := fake.snapshot()
	if err := ensureDefaultNginxSNI(); err != nil {
		t.Fatalf("再次确保分流失败: %v", err)
	}
	if fake.hasSince(mark, "nginx -t") || fake.hasSince(mark, "nginx -s reload") {
		t.Fatalf("分流已就绪时不该再改配置: %v", fake.calls[mark:])
	}
}

// 默认分流就绪后开启伪装站/建 Reality 节点：规则无缝接进同一个 map，
// 关闭/删除后分流仍保留，只把 map 恢复纯默认分流。
func TestDefaultNginxSNIThenSelfStealJoinsMap(t *testing.T) {
	t.Run("enable-disable", func(t *testing.T) {
		lp, _ := setupSelfStealSNIPanel(t)
		if err := ensureDefaultNginxSNI(); err != nil {
			t.Fatalf("默认开启 SNI 分流失败: %v", err)
		}
		base := loadSelfStealState()
		basePort := base.HTTPSPort
		st, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
		if err != nil {
			t.Fatalf("默认分流后开伪装站失败: %v", err)
		}
		if !st.Enabled || st.Mode != selfStealModeSNI || !st.StreamInstalled || st.HTTPSPort != basePort {
			t.Fatalf("应无缝接入 SNI 模式且沿用后端端口 %d: %+v", basePort, st)
		}
		if st.StripNginxPort <= 0 || st.StripRealityPort <= 0 || st.RealityPort <= 0 {
			t.Fatalf("应分配 Reality 与剥头端口: %+v", st)
		}
		stream := readFileString(t, lp.NginxStreamConf)
		for _, want := range []string{
			`"" 127.0.0.1:` + itoa(st.StripNginxPort) + `;`,
			`~*^drive\.example\.com\.?$ 127.0.0.1:` + itoa(st.StripRealityPort) + `;`,
			"default 127.0.0.1:" + itoa(basePort) + ";",
			"listen 127.0.0.1:" + itoa(st.StripRealityPort) + " proxy_protocol;",
			"proxy_pass 127.0.0.1:" + itoa(st.RealityPort) + ";",
			"listen 127.0.0.1:" + itoa(st.StripNginxPort) + " proxy_protocol;",
			"proxy_pass 127.0.0.1:" + itoa(st.NginxPort) + ";",
		} {
			if !strings.Contains(stream, want) {
				t.Fatalf("接入伪装站后 stream 缺 %q:\n%s", want, stream)
			}
		}
		panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf"))
		if strings.Count(panel, "listen 127.0.0.1:"+itoa(basePort)+" ssl") != 1 ||
			strings.Contains(panel, "listen 443 ssl") {
			t.Fatalf("开启伪装站不应再折腾原有站点:\n%s", panel)
		}
		if !pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
			t.Fatal("伪装站配置应写好")
		}

		st, err = disableSelfSteal()
		if err != nil {
			t.Fatalf("关伪装站失败: %v", err)
		}
		if st.Enabled || st.Mode != "" || !st.StreamInstalled || st.HTTPSPort != basePort {
			t.Fatalf("关伪装站后应保留默认分流: %+v", st)
		}
		if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
			t.Fatal("伪装站配置应删掉")
		}
		stream = readFileString(t, lp.NginxStreamConf)
		if !strings.Contains(stream, "default 127.0.0.1:"+itoa(basePort)+";") ||
			strings.Contains(stream, "drive") || strings.Contains(stream, `""`) ||
			strings.Contains(stream, "proxy_pass 127.0.0.1:"+itoa(st.RealityPort)+";") {
			t.Fatalf("关伪装站后 map 应恢复纯默认分流:\n%s", stream)
		}
	})

	t.Run("create-delete-node", func(t *testing.T) {
		lp, _ := setupSelfStealSNIPanel(t)
		if err := ensureDefaultNginxSNI(); err != nil {
			t.Fatalf("默认开启 SNI 分流失败: %v", err)
		}
		base := loadSelfStealState()
		basePort := base.HTTPSPort
		n, err := createNode(nodeCreateSpec{
			Kind: "vless-reality", SelfSteal: true,
			Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
		})
		if err != nil {
			t.Fatalf("默认分流后建偷自己节点失败: %v", err)
		}
		st := loadSelfStealState()
		if !st.Enabled || st.Mode != selfStealModeSNI || st.HTTPSPort != basePort {
			t.Fatalf("建节点后状态不对: %+v", st)
		}
		if n.Listen != "127.0.0.1" || n.Port != st.RealityPort || n.PublicPort != 443 ||
			n.SelfStealMode != selfStealModeSNI {
			t.Fatalf("偷自己节点应只听回环并对外 443: %+v state=%+v", n, st)
		}
		links := buildNodeLinks(n, n.Users[0], nil)
		if len(links) == 0 || !strings.Contains(links[0], "@drive.example.com:443?") {
			t.Fatalf("链接应是域名:443: %v", links)
		}
		stream := readFileString(t, lp.NginxStreamConf)
		if !strings.Contains(stream, `~*^drive\.example\.com\.?$ 127.0.0.1:`+itoa(st.StripRealityPort)+`;`) ||
			!strings.Contains(stream, "proxy_pass 127.0.0.1:"+itoa(st.RealityPort)+";") {
			t.Fatalf("map 应把偷自己域名转给 Reality 入站:\n%s", stream)
		}
		if panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); strings.Contains(panel, "listen 443 ssl") ||
			!strings.Contains(panel, "listen 127.0.0.1:"+itoa(basePort)+" ssl") {
			t.Fatalf("原站点应保持在回环后端:\n%s", panel)
		}

		if err := deleteNode(n.File, false); err != nil {
			t.Fatalf("删节点失败: %v", err)
		}
		st = loadSelfStealState()
		if st.Enabled || st.Mode != "" || !st.StreamInstalled {
			t.Fatalf("删最后一个节点后应保留默认分流: %+v", st)
		}
		stream = readFileString(t, lp.NginxStreamConf)
		if !strings.Contains(stream, "default 127.0.0.1:"+itoa(basePort)+";") ||
			strings.Contains(stream, "drive") || strings.Contains(stream, `""`) {
			t.Fatalf("删节点后 map 应恢复纯默认分流:\n%s", stream)
		}
		if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
			t.Fatal("伪装站配置应删掉")
		}
	})
}

// 写订阅域名、新建/保存站点时自动确保默认 SNI 分流就绪，且都写回环
// 后端 + proxy_protocol。
func TestDefaultNginxSNIWriteSubSiteAndSaveSite(t *testing.T) {
	lp, fake := setupPanel(t)
	fake.out["nginx -V"] = "nginx version: nginx/1.27.0\nconfigure arguments: --prefix=/etc/nginx --with-stream --with-stream_ssl_preread_module\n"
	fake.out["ss -lntup"] = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=100,fd=6))\n"
	t.Cleanup(stopSpeedtestServer)
	writeSelfStealCert(t, lp, "sub.example.com")
	writeSelfStealCert(t, lp, "app.example.com")

	if err := writeSubSite("sub.example.com", "", 443); err != nil {
		t.Fatalf("写订阅站失败: %v", err)
	}
	st := loadSelfStealState()
	if !st.StreamInstalled || st.HTTPSPort == 0 {
		t.Fatalf("writeSubSite 应自动开启默认 SNI 分流: %+v", st)
	}
	hp := itoa(st.HTTPSPort)
	sub := readFileString(t, lp.NginxSubConf)
	for _, want := range []string{
		"listen 127.0.0.1:" + hp + " ssl http2 proxy_protocol;",
		"listen [::1]:" + hp + " ssl http2 proxy_protocol;",
		"real_ip_header proxy_protocol;",
		"port_in_redirect off;",
	} {
		if !strings.Contains(sub, want) {
			t.Fatalf("订阅站缺 %q:\n%s", want, sub)
		}
	}
	if host, port := nginxSubDomain(); host != "sub.example.com" || port != "443" {
		t.Fatalf("订阅对外应仍是 443，实际 %s:%s", host, port)
	}

	conf, err := buildProxyConf(proxySpec{Domain: "app.example.com", ListenPort: 443,
		Target: "127.0.0.1:9393", TLS: true})
	if err != nil {
		t.Fatalf("生成反代站点失败: %v", err)
	}
	for _, want := range []string{
		"listen 127.0.0.1:" + hp + " ssl proxy_protocol;",
		"listen [::1]:" + hp + " ssl proxy_protocol;",
		"real_ip_header proxy_protocol;",
		"port_in_redirect off;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("反代站点缺 %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "listen 443") {
		t.Fatalf("分流期间反代站点不能写 listen 443:\n%s", conf)
	}

	if err := saveNginxSite("manual.conf",
		"server {\n    listen 443 ssl;\n    server_name m.example.com;\n}\n", false); err != nil {
		t.Fatalf("保存手写站点失败: %v", err)
	}
	manual := readFileString(t, filepath.Join(lp.NginxConfDir, "manual.conf"))
	if !strings.Contains(manual, "listen 127.0.0.1:"+hp+" ssl proxy_protocol;") ||
		!strings.Contains(manual, "port_in_redirect off;") {
		t.Fatalf("手写 443 站点应自动挪到回环后端:\n%s", manual)
	}
	if stream := readFileString(t, lp.NginxStreamConf); !strings.Contains(stream, "default 127.0.0.1:"+hp+";") {
		t.Fatalf("stream 应默认转给回环后端:\n%s", stream)
	}
}

// 443 被别的程序占着时默认分流不硬抢；状态文件丢了也能认回已挪好的
// 回环后端端口，不另挑新端口把站点晾着。
func TestDefaultNginxSNIBusy443AndStateLoss(t *testing.T) {
	t.Run("busy-other", func(t *testing.T) {
		lp, fake := setupSelfStealSNIPanel(t)
		fake.out["ss -lntup"] = "tcp LISTEN 0 4096 *:443 *:* users:((\"caddy\",pid=200,fd=3))\n"
		if err := ensureDefaultNginxSNI(); err == nil || !strings.Contains(err.Error(), "caddy") {
			t.Fatalf("443 被 caddy 占用应跳过并报原因: %v", err)
		}
		if pathExists(lp.NginxStreamConf) {
			t.Fatal("443 被占用时不该写 stream 配置")
		}
		if got := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); got != selfStealPanelSite {
			t.Fatalf("443 被占用时不该动站点:\n%s", got)
		}
		if st := loadSelfStealState(); st.StreamInstalled {
			t.Fatalf("不该记为已开启分流: %+v", st)
		}
	})
	t.Run("state-lost", func(t *testing.T) {
		lp, _ := setupSelfStealSNIPanel(t)
		if err := ensureDefaultNginxSNI(); err != nil {
			t.Fatalf("默认开启 SNI 分流失败: %v", err)
		}
		port := loadSelfStealState().HTTPSPort
		// 状态和 stream 文件都丢了，只剩站点还在回环后端：
		if err := os.Remove(lp.SelfStealFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(lp.NginxStreamConf); err != nil {
			t.Fatal(err)
		}
		if err := ensureDefaultNginxSNI(); err != nil {
			t.Fatalf("状态丢失后恢复默认分流失败: %v", err)
		}
		st := loadSelfStealState()
		if !st.StreamInstalled || st.HTTPSPort != port {
			t.Fatalf("应沿用已挪好的回环端口 %d: %+v", port, st)
		}
		if !strings.Contains(readFileString(t, lp.NginxStreamConf), "default 127.0.0.1:"+itoa(port)+";") {
			t.Fatal("应重建默认分流指向已挪好的端口")
		}
	})
}

// stream 两种形态渲染与端口读回：直连形态（新内核）域名直指
// RealityPort、无 Reality 剥头 pair、伪装站 pair 保留；剥头
// 形态照旧。parseSelfStealStreamPorts 两种都认得回。
func TestSelfStealStreamProxyForms(t *testing.T) {
	st := selfStealState{Enabled: true, Domain: "drive.example.com", NginxPort: 8443,
		RealityPort: 18443, HTTPSPort: 18444, StripNginxPort: 18448, StripRealityPort: 18449}
	direct := buildNginxStreamConf(st, true, true, true, true, nil)
	for _, want := range []string{
		`~*^drive\.example\.com\.?$ 127.0.0.1:18443;`,
		`"" 127.0.0.1:18448;`,
		"listen 127.0.0.1:18448 proxy_protocol;",
		"proxy_pass 127.0.0.1:8443;",
		"default 127.0.0.1:18444;",
	} {
		if !strings.Contains(direct, want) {
			t.Fatalf("直连形态缺 %q:\n%s", want, direct)
		}
	}
	if strings.Contains(direct, "18449") {
		t.Fatalf("直连形态不应出现 Reality 剥头端口:\n%s", direct)
	}
	strip := buildNginxStreamConf(st, true, true, false, true, nil)
	if !strings.Contains(strip, `~*^drive\.example\.com\.?$ 127.0.0.1:18449;`) ||
		!strings.Contains(strip, "listen 127.0.0.1:18449 proxy_protocol;") ||
		!strings.Contains(strip, "proxy_pass 127.0.0.1:18443;") {
		t.Fatalf("剥头形态不对:\n%s", strip)
	}
	lp, _ := setupPanel(t)
	for name, conf := range map[string]string{"direct": direct, "strip": strip} {
		if err := os.WriteFile(lp.NginxStreamConf, []byte(conf), 0644); err != nil {
			t.Fatal(err)
		}
		got := selfStealState{}
		parseSelfStealStreamPorts(&got)
		if got.NginxPort != 8443 || got.HTTPSPort != 18444 || got.RealityPort != 18443 ||
			got.StripNginxPort != 18448 {
			t.Fatalf("%s 形态端口读回不对: %+v", name, got)
		}
		wantStrip := 0
		if name == "strip" {
			wantStrip = 18449
		}
		if got.StripRealityPort != wantStrip {
			t.Fatalf("%s 形态 StripRealityPort 应 %d: %+v", name, wantStrip, got)
		}
		// 形态检测与渲染一致。
		d, ok := selfStealStreamRealityForm(selfStealState{RealityPort: 18443})
		if !ok || d != (name == "direct") {
			t.Fatalf("%s 形态检测不对: direct=%v ok=%v", name, d, ok)
		}
	}
}

// 形态对账集成：旧内核建 SNI 节点是剥头形态且 IP 限制禁用；
// 换新内核对账切直连（stream 直指 + 入站 proxy_protocol:true）
// 后解禁；降级切回剥头；nginx 事务失败双回滚停在旧形态；
// 形态已对时对账不动 nginx。
func TestSyncSelfStealProxyForm(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	n, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	})
	if err != nil {
		t.Fatalf("建偷自己节点失败: %v", err)
	}
	st := loadSelfStealState()
	stream := readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "listen 127.0.0.1:"+itoa(st.StripRealityPort)+" proxy_protocol;") {
		t.Fatalf("旧内核应是剥头形态:\n%s", stream)
	}
	if selfStealInboundProxyProtocol(n.File) {
		t.Fatal("旧内核入站不应下发 proxy_protocol")
	}
	if got := nodeIPLimitBlockReason(n); got == "" {
		t.Fatal("旧内核 SNI 节点 IP 限制应禁用")
	}

	// 升级新内核：对账切直连。
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	syncTrustedSource()
	syncSelfStealProxyForm()
	st = loadSelfStealState()
	stream = readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "127.0.0.1:"+itoa(st.RealityPort)+";") ||
		strings.Contains(stream, "proxy_pass 127.0.0.1:"+itoa(st.RealityPort)+";") {
		t.Fatalf("新内核应切直连形态（域名直指 Reality、无剥头 pair）:\n%s", stream)
	}
	if !strings.Contains(stream, "proxy_pass 127.0.0.1:"+itoa(st.NginxPort)+";") {
		t.Fatalf("伪装站剥头 pair 应保留:\n%s", stream)
	}
	if !selfStealInboundProxyProtocol(n.File) {
		t.Fatal("新内核入站应下发 proxy_protocol:true")
	}
	loaded, _, err := loadNode(n.File)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.IPLimitBlock != "" {
		t.Fatalf("新内核 SNI 节点 IP 限制应解禁，实际 %q", loaded.IPLimitBlock)
	}
	// 形态已对：再对账不动 nginx（不跑 nginx -t）。
	calls := len(fake.calls)
	syncSelfStealProxyForm()
	if len(fake.calls) != calls {
		t.Fatalf("形态已对时对账不应动 nginx，calls %d -> %d", calls, len(fake.calls))
	}
	// 对账的 trusted 同步不能把受保护的 proxy_protocol 摘掉。
	syncTrustedSource()
	if !selfStealInboundProxyProtocol(n.File) {
		t.Fatal("syncTrustedSource 不应摘 SNI 节点的 proxy_protocol")
	}

	// 降级中间版：切回剥头，字段摘掉。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	syncTrustedSource()
	syncSelfStealProxyForm()
	st = loadSelfStealState()
	stream = readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "listen 127.0.0.1:"+itoa(st.StripRealityPort)+" proxy_protocol;") ||
		!strings.Contains(stream, "proxy_pass 127.0.0.1:"+itoa(st.RealityPort)+";") {
		t.Fatalf("降级应切回剥头形态:\n%s", stream)
	}
	if selfStealInboundProxyProtocol(n.File) {
		t.Fatal("降级后入站 proxy_protocol 应摘掉")
	}

	// 再升级但 nginx -t 失败：stream 与入站字段都停在旧形态。
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	fake.fail = append(fake.fail, "nginx -t")
	syncSelfStealProxyForm()
	streamAfter := readFileString(t, lp.NginxStreamConf)
	if streamAfter != stream {
		t.Fatalf("nginx 事务失败 stream 应回滚原样:\n%s", streamAfter)
	}
	if selfStealInboundProxyProtocol(n.File) {
		t.Fatal("nginx 事务失败入站字段应改回（无 proxy_protocol）")
	}
	// 故障解除后下一轮对账切成功。
	fake.fail = nil
	syncSelfStealProxyForm()
	if !selfStealInboundProxyProtocol(n.File) {
		t.Fatal("故障解除后应对账切直连")
	}
	stream = readFileString(t, lp.NginxStreamConf)
	if strings.Contains(stream, "proxy_pass 127.0.0.1:"+itoa(st.RealityPort)+";") {
		t.Fatalf("故障解除后 stream 应直连:\n%s", stream)
	}
}

// 新内核直接建 SNI 节点：建出来就是直连形态 + 入站字段，不等对账。
func TestCreateSelfStealNodeSNIProxyProtocol(t *testing.T) {
	lp, _ := setupSelfStealSNIPanel(t)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	n, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	})
	if err != nil {
		t.Fatalf("建偷自己节点失败: %v", err)
	}
	st := loadSelfStealState()
	stream := readFileString(t, lp.NginxStreamConf)
	if strings.Contains(stream, "proxy_pass 127.0.0.1:"+itoa(st.RealityPort)+";") ||
		!strings.Contains(stream, "127.0.0.1:"+itoa(st.RealityPort)+";") {
		t.Fatalf("新内核建节点应直连形态:\n%s", stream)
	}
	if !selfStealInboundProxyProtocol(n.File) {
		t.Fatal("新内核建节点入站应带 proxy_protocol:true")
	}
	if n.IPLimitBlock != "" {
		// createNode 返回的节点没走 fillNodeRuntime 的限制判定，
		// 以 loadNode 为准。
		loaded, _, err := loadNode(n.File)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.IPLimitBlock != "" {
			t.Fatalf("新内核 SNI 节点应解禁: %q", loaded.IPLimitBlock)
		}
	}
}

// v1.8.9：形态切换时 sing-box 重载与 nginx reload 背靠背执行（中间没有
// 别的命令），且同步重载 sing-box、不走 5 秒兜底队列：
//   - 打开 proxy_protocol（升级新内核）：先 sing-box、紧接着 nginx；
//   - 关掉（降级）：先 nginx、紧接着 sing-box。
//
// sing-box 重载失败时 nginx 与入站字段都回滚。
func TestSyncSelfStealProxyFormReloadOrder(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	n, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	})
	if err != nil {
		t.Fatalf("建偷自己节点失败: %v", err)
	}
	old := singboxReloadNowFn
	t.Cleanup(func() { singboxReloadNowFn = old })
	var sbFail bool
	singboxReloadNowFn = func() error {
		fake.mu.Lock()
		fake.calls = append(fake.calls, "SINGBOX-RELOAD")
		fake.mu.Unlock()
		if sbFail {
			return fmt.Errorf("fake sing-box reload 失败")
		}
		return nil
	}
	isNginxReload := func(c string) bool {
		return c == "nginx -s reload" || c == "systemctl reload nginx" || c == "systemctl start nginx" ||
			c == "rc-service nginx reload" || c == "rc-service nginx start"
	}
	// 返回 sing-box 重载与 nginx reload 在本轮调用里的下标（之间只允许
	// nginx 服务状态探测类命令）。
	check := func(from int, sbFirst bool) {
		t.Helper()
		fake.mu.Lock()
		calls := append([]string(nil), fake.calls[from:]...)
		fake.mu.Unlock()
		sb, ng := -1, -1
		for i, c := range calls {
			if c == "SINGBOX-RELOAD" && sb < 0 {
				sb = i
			}
			if isNginxReload(c) {
				ng = i
			}
		}
		if sb < 0 || ng < 0 {
			t.Fatalf("应同步重载 sing-box 并 reload nginx: %v", calls)
		}
		if sbFirst != (sb < ng) {
			t.Fatalf("重载顺序不对（sbFirst=%v）: %v", sbFirst, calls)
		}
		lo, hi := sb, ng
		if lo > hi {
			lo, hi = hi, lo
		}
		for _, c := range calls[lo+1 : hi] {
			if strings.HasPrefix(c, "nginx -t") || strings.Contains(c, "sing-box") || strings.HasPrefix(c, "nft") {
				t.Fatalf("两次重载之间不应夹别的工作 %q: %v", c, calls)
			}
		}
	}
	// 升级：打开 proxy_protocol，先 sing-box 后 nginx。
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	syncTrustedSource()
	from := len(fake.calls)
	syncSelfStealProxyForm()
	if !selfStealInboundProxyProtocol(n.File) {
		t.Fatal("新内核入站应下发 proxy_protocol")
	}
	check(from, true)
	// 降级：关掉，先 nginx 后 sing-box。（不先跑 syncTrustedSource：它在不支持
	// 的内核上会先把字段摘掉，这里要验证本函数自己摘字段时的顺序。）
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	from = len(fake.calls)
	syncSelfStealProxyForm()
	if selfStealInboundProxyProtocol(n.File) {
		t.Fatal("降级后入站 proxy_protocol 应摘掉")
	}
	check(from, false)
	// 再升级但 sing-box 重载失败：stream 与入站字段都回到剥头形态。
	stream := readFileString(t, lp.NginxStreamConf)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	syncTrustedSource()
	sbFail = true
	syncSelfStealProxyForm()
	if selfStealInboundProxyProtocol(n.File) {
		t.Fatal("sing-box 重载失败入站字段应改回")
	}
	if got := readFileString(t, lp.NginxStreamConf); got != stream {
		t.Fatalf("sing-box 重载失败 stream 应回滚原样:\n%s", got)
	}
	sbFail = false
	syncSelfStealProxyForm()
	if !selfStealInboundProxyProtocol(n.File) {
		t.Fatal("故障解除后应对账切直连")
	}
}

// 形态已切完、最后存状态失败时的回滚也要按反方向背靠背：刚打开
// proxy_protocol 的回滚先让 nginx 停发头（reload nginx），再让入站不收头
// （重载 sing-box），不能反过来留几秒「nginx 发头、入站不收」的窗口。
func TestSyncSelfStealProxyFormStateSaveFailRollbackOrder(t *testing.T) {
	lp, fake := setupSelfStealSNIPanel(t)
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	n, err := createNode(nodeCreateSpec{
		Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest,
	})
	if err != nil {
		t.Fatalf("建偷自己节点失败: %v", err)
	}
	oldReload, oldSave := singboxReloadNowFn, selfStealFormSaveState
	t.Cleanup(func() { singboxReloadNowFn, selfStealFormSaveState = oldReload, oldSave })
	singboxReloadNowFn = func() error {
		fake.mu.Lock()
		fake.calls = append(fake.calls, "SINGBOX-RELOAD")
		fake.mu.Unlock()
		return nil
	}
	selfStealFormSaveState = func(selfStealState) error { return fmt.Errorf("fake 存状态失败") }
	isNginxReload := func(c string) bool {
		return c == "nginx -s reload" || c == "systemctl reload nginx" || c == "systemctl start nginx" ||
			c == "rc-service nginx reload" || c == "rc-service nginx start"
	}
	stream := readFileString(t, lp.NginxStreamConf)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	syncTrustedSource()
	from := len(fake.calls)
	syncSelfStealProxyForm()
	if selfStealInboundProxyProtocol(n.File) {
		t.Fatal("存状态失败：入站字段应改回")
	}
	if got := readFileString(t, lp.NginxStreamConf); got != stream {
		t.Fatalf("存状态失败：stream 应回滚原样:\n%s", got)
	}
	fake.mu.Lock()
	calls := append([]string(nil), fake.calls[from:]...)
	fake.mu.Unlock()
	var seq []string
	for _, c := range calls {
		if c == "SINGBOX-RELOAD" {
			seq = append(seq, "sb")
		} else if isNginxReload(c) {
			seq = append(seq, "ng")
		}
	}
	// 前进：sb → ng；回滚：ng → sb。
	if strings.Join(seq, ",") != "sb,ng,ng,sb" {
		t.Fatalf("前进 sing-box→nginx，回滚应 nginx→sing-box，实际 %v（%v）", seq, calls)
	}
}
