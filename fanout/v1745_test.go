package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.45：SNI 分流真实 IP 透传、回环后端不算未放行端口、伪装站重开沿用
// 端口、非 443 偷自己节点还在时撤分流但不关伪装站。

// sniLoopbackNodeJSON 是 SNI 分流的偷自己入站：只听回环后端端口，
// handshake 指伪装站。
func sniLoopbackNodeJSON(port int, domain string) string {
	return `{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-reality-sni",
      "listen": "127.0.0.1",
      "listen_port": ` + itoa(port) + `,
      "users": [{"name": "u1", "uuid": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision"}],
      "tls": {
        "enabled": true,
        "server_name": "` + domain + `",
        "reality": {
          "enabled": true,
          "handshake": {"server": "127.0.0.1", "server_port": 8443},
          "private_key": "UOFD5arX0B1qhbb9s1g7zdkp0TZ0FQ2GJ6zS9YI4X3A",
          "short_id": ["abcd1234"]
        }
      }
    }
  ]
}`
}

// stream 配置：443 上游带 PROXY protocol 头，Reality 与伪装站各走一个
// 剥头中转端口（它们收不了 PROXY 头）。
func TestV1745StreamProxyBridge(t *testing.T) {
	st := selfStealState{Enabled: true, Domain: "drive.example.com", NginxPort: 8443,
		RealityPort: 18443, HTTPSPort: 18444, StripNginxPort: 18448, StripRealityPort: 18449}
	conf := buildSelfStealStreamConf(st, true, nil)
	for _, want := range []string{
		`"" 127.0.0.1:18448;`,
		`~*^drive\.example\.com\.?$ 127.0.0.1:18449;`,
		"default 127.0.0.1:18444;",
		"proxy_protocol on;",
		"listen 127.0.0.1:18449 proxy_protocol;",
		"proxy_pass 127.0.0.1:18443;",
		"listen 127.0.0.1:18448 proxy_protocol;",
		"proxy_pass 127.0.0.1:8443;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("stream 配置缺 %q：\n%s", want, conf)
		}
	}
	// 默认分流始终带 PROXY protocol（原有 https 站点 listen 了 proxy_protocol）；
	// 没有剥头中转端口时伪装站域名直接指 Reality 端口、不写中转 server。
	plain := buildSelfStealStreamConf(selfStealState{Enabled: true, Domain: "d.example.com",
		NginxPort: 8443, RealityPort: 18443, HTTPSPort: 18444}, true, nil)
	if !strings.Contains(plain, "proxy_protocol on;") ||
		!strings.Contains(plain, `~*^d\.example\.com\.?$ 127.0.0.1:18443;`) {
		t.Fatalf("无中转端口时应直接指后端且仍带 PROXY protocol：\n%s", plain)
	}
	if strings.Contains(plain, "listen 127.0.0.1:18448") {
		t.Fatalf("无中转端口时不应写中转 server：\n%s", plain)
	}
	// 默认分流（没有伪装站）map 只有 default，不带任何伪装站规则。
	def := buildNginxStreamConf(selfStealState{HTTPSPort: 18444}, false, false, false, true, nil)
	if !strings.Contains(def, "default 127.0.0.1:18444;") || strings.Contains(def, `""`) ||
		strings.Contains(def, "~*^") || strings.Contains(def, "listen 127.0.0.1:") {
		t.Fatalf("默认分流映射不对：\n%s", def)
	}

	// 端口读回：中转端口也要认回来（状态丢了靠它撤分流）。
	lp, _ := setupPanel(t)
	if err := os.WriteFile(lp.NginxStreamConf, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	got := selfStealState{}
	parseSelfStealStreamPorts(&got)
	if got.NginxPort != 8443 || got.HTTPSPort != 18444 || got.RealityPort != 18443 ||
		got.StripNginxPort != 18448 || got.StripRealityPort != 18449 {
		t.Fatalf("端口读回不对: %+v", got)
	}
}

// 开 SNI 分流时给站点补上 PROXY/真实 IP 规则，关掉时全部还原。
func TestV1745EnableSNIPassesRealIP(t *testing.T) {
	lp, _ := setupSelfStealSNIPanel(t)
	st, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("开偷自己失败: %v", err)
	}
	if st.StripNginxPort <= 0 || st.StripRealityPort <= 0 ||
		st.StripNginxPort == st.StripRealityPort || st.StripNginxPort == st.NginxPort ||
		st.StripRealityPort == st.RealityPort {
		t.Fatalf("剥头中转端口不对: %+v", st)
	}
	stream := readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "proxy_protocol on;") ||
		!strings.Contains(stream, "listen 127.0.0.1:"+itoa(st.StripRealityPort)+" proxy_protocol;") {
		t.Fatalf("stream 应带 PROXY 头与剥头中转：\n%s", stream)
	}
	for _, name := range []string{"fanout-panel.conf", "singbox_sub.conf"} {
		blob := readFileString(t, filepath.Join(lp.NginxConfDir, name))
		for _, want := range []string{
			"listen 127.0.0.1:" + itoa(st.HTTPSPort) + " ssl",
			"proxy_protocol;",
			"set_real_ip_from 127.0.0.1;",
			"real_ip_header proxy_protocol;",
			"port_in_redirect off;",
		} {
			if !strings.Contains(blob, want) {
				t.Fatalf("%s 缺 %q：\n%s", name, want, blob)
			}
		}
	}
	// 伪装站自己不收 PROXY 头（Reality 会直连它做握手），模块化检查。
	if conf := readFileString(t, filepath.Join(lp.NginxConfDir, selfStealNginxConf)); strings.Contains(conf, "proxy_protocol") {
		t.Fatalf("伪装站不能要求 PROXY 头（Reality 握手是直连）：\n%s", conf)
	}

	beforeDisable := map[string]string{
		"fanout-panel.conf": readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")),
		"singbox_sub.conf":  readFileString(t, lp.NginxSubConf),
	}
	if _, err := disableSelfSteal(); err != nil {
		t.Fatalf("关偷自己失败: %v", err)
	}
	// 关伪装站不再撤分流：站点继续留在回环后端，map 恢复纯默认分流。
	for name, want := range beforeDisable {
		if got := readFileString(t, filepath.Join(lp.NginxConfDir, name)); got != want {
			t.Fatalf("%s 关伪装站后应保留分流配置不变：\n%s", name, got)
		}
	}
	st2 := loadSelfStealState()
	if st2.Enabled || !st2.StreamInstalled || st2.Mode != "" {
		t.Fatalf("关伪装站后应保留分流: %+v", st2)
	}
	if pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("伪装站 nginx 配置应删掉")
	}
	stream = readFileString(t, lp.NginxStreamConf)
	if !strings.Contains(stream, "default 127.0.0.1:"+itoa(st2.HTTPSPort)+";") ||
		strings.Contains(stream, "drive") || strings.Contains(stream, `""`) {
		t.Fatalf("stream map 应恢复纯默认分流：\n%s", stream)
	}
}

// 分流期间新增/手写 443 站点：自动挪到回环后端并带 PROXY，不跟 stream 抢端口。
func TestV1745NginxSitesInSNIMode(t *testing.T) {
	lp, _ := setupPanel(t)
	st := selfStealState{Enabled: true, Domain: "d.example.com", Service: selfStealSpeedtest,
		NginxPort: 8443, HTTPSPort: 18444, StreamInstalled: true, Mode: selfStealModeSNI}
	if err := saveSelfStealState(st); err != nil {
		t.Fatal(err)
	}
	writeSelfStealCert(t, lp, "app.example.com")

	conf, err := buildProxyConf(proxySpec{Domain: "app.example.com", ListenPort: 443,
		Target: "127.0.0.1:9393", TLS: true})
	if err != nil {
		t.Fatalf("生成反代站点失败: %v", err)
	}
	for _, want := range []string{
		"listen 127.0.0.1:18444 ssl proxy_protocol;",
		"listen [::1]:18444 ssl proxy_protocol;",
		"real_ip_header proxy_protocol;",
		"port_in_redirect off;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("反代站点缺 %q：\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "listen 443") {
		t.Fatalf("分流期间不能写 listen 443：\n%s", conf)
	}
	// 非 443 端口照旧。
	other, err := buildProxyConf(proxySpec{Domain: "app.example.com", ListenPort: 9443,
		Target: "127.0.0.1:9393", TLS: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(other, "listen 9443 ssl;") || strings.Contains(other, "proxy_protocol") {
		t.Fatalf("非 443 站点不该被改：\n%s", other)
	}

	// 手写保存的 443 站点同样改写，否则 nginx -t 会撞 443。
	if err := saveNginxSite("manual.conf",
		"server {\n    listen 443 ssl;\n    server_name m.example.com;\n}\n", false); err != nil {
		t.Fatalf("保存站点失败: %v", err)
	}
	blob := readFileString(t, filepath.Join(lp.NginxConfDir, "manual.conf"))
	if !strings.Contains(blob, "listen 127.0.0.1:18444 ssl proxy_protocol;") ||
		!strings.Contains(blob, "port_in_redirect off;") {
		t.Fatalf("手写站点应改写：\n%s", blob)
	}
	// 非 TLS 的 443 明确拒绝，不写坏配置。
	if err := saveNginxSite("bad.conf", "server {\n    listen 443;\n}\n", false); err == nil {
		t.Fatal("非 TLS 443 应拒绝")
	}
	if pathExists(filepath.Join(lp.NginxConfDir, "bad.conf")) {
		t.Fatal("拒绝时不该落盘")
	}
}

// 订阅主站写到回环后端时也要声明收 PROXY 头。
func TestV1745SubSiteProxyProtocol(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "sub.example.com")
	if err := saveSelfStealState(selfStealState{Enabled: true, Domain: "sub.example.com",
		Service: selfStealSpeedtest, NginxPort: 8443, HTTPSPort: 18444,
		StreamInstalled: true, Mode: selfStealModeSNI}); err != nil {
		t.Fatal(err)
	}
	if err := writeSubSite("sub.example.com", "", 443); err != nil {
		t.Fatalf("写订阅站失败: %v", err)
	}
	blob := readFileString(t, lp.NginxSubConf)
	for _, want := range []string{
		"listen 127.0.0.1:18444 ssl http2 proxy_protocol;",
		"listen [::1]:18444 ssl http2 proxy_protocol;",
		"real_ip_header proxy_protocol;",
		"port_in_redirect off;",
	} {
		if !strings.Contains(blob, want) {
			t.Fatalf("订阅站缺 %q：\n%s", want, blob)
		}
	}
	// 关掉分流后重写回 443，不带 proxy_protocol。
	if err := saveSelfStealState(selfStealState{Domain: "sub.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := writeSubSite("sub.example.com", "", 443); err != nil {
		t.Fatal(err)
	}
	blob = readFileString(t, lp.NginxSubConf)
	if !strings.Contains(blob, "listen 443 ssl http2;") || strings.Contains(blob, "proxy_protocol") {
		t.Fatalf("非分流时应写 443 且不带 proxy_protocol：\n%s", blob)
	}
}

// 被 SNI 路由的 443 节点删掉、但还有非 443 偷自己节点：只撤分流，
// 伪装站留着（那些节点握手还指着它）。
func TestV1745PruneStreamKeepsSiteWithOtherNodes(t *testing.T) {
	lp, _ := setupSelfStealSNIPanel(t)
	n443, err := createNode(nodeCreateSpec{Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest})
	if err != nil {
		t.Fatalf("建 443 偷自己节点失败: %v", err)
	}
	nOther, err := createNode(nodeCreateSpec{Kind: "vless-reality", SelfSteal: true,
		Domain: "drive.example.com", SelfStealService: selfStealSpeedtest, Port: 24443})
	if err != nil {
		t.Fatalf("建非 443 偷自己节点失败: %v", err)
	}
	if nOther.Port != 24443 || nOther.PublicPort != 0 {
		t.Fatalf("非 443 节点不该被当成分流节点: %+v", nOther)
	}
	if err := deleteNode(n443.File, false); err != nil {
		t.Fatalf("删 443 节点失败: %v", err)
	}
	st := loadSelfStealState()
	// 分流保留；被路由的 443 节点没了，map 里伪装站域名不再指死掉的 Reality 端口。
	if !st.StreamInstalled || !st.Enabled {
		t.Fatalf("分流应保留、伪装站仍开着（还有非 443 节点）: %+v", st)
	}
	if !pathExists(lp.NginxStreamConf) {
		t.Fatal("stream 文件应保留")
	}
	stream := readFileString(t, lp.NginxStreamConf)
	if strings.Contains(stream, "127.0.0.1:"+itoa(st.RealityPort)+";") {
		t.Fatalf("map 不应再指向已删的 Reality 端口 %d：\n%s", st.RealityPort, stream)
	}
	if !strings.Contains(stream, "default 127.0.0.1:"+itoa(st.HTTPSPort)+";") ||
		!strings.Contains(stream, "\"\" 127.0.0.1:"+itoa(st.StripNginxPort)+";") {
		t.Fatalf("map 应保留伪装站规则并默认转回环站点：\n%s", stream)
	}
	panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf"))
	if !strings.Contains(panel, "listen 127.0.0.1:"+itoa(st.HTTPSPort)+" ssl http2 proxy_protocol;") ||
		strings.Contains(panel, "listen 443 ssl") {
		t.Fatalf("面板站应继续留在回环后端：\n%s", panel)
	}
	if !pathExists(filepath.Join(lp.ConfDir, nOther.File)) {
		t.Fatal("非 443 偷自己节点应保留")
	}
	if !pathExists(filepath.Join(lp.NginxConfDir, selfStealNginxConf)) {
		t.Fatal("伪装站 nginx 配置应保留")
	}
}

// 重开伪装站沿用上次的回环端口（老节点/分流才对得上）。
func TestV1745ReopenKeepsNginxPort(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)
	if err := saveSelfStealState(selfStealState{NginxPort: 9051}); err != nil {
		t.Fatal(err)
	}
	st, err := enableSelfSteal("speed.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("开偷自己失败: %v", err)
	}
	if st.NginxPort != 9051 {
		t.Fatalf("重开应沿用 9051，实际 %d", st.NginxPort)
	}
	if conf := readFileString(t, filepath.Join(lp.NginxConfDir, selfStealNginxConf)); !strings.Contains(conf, "listen 127.0.0.1:9051 ssl") {
		t.Fatalf("伪装站应听回环 9051：\n%s", conf)
	}
	// 新建的偷自己入站握手指同一个端口。
	doc, _, err := buildInboundDoc(nodeCreateSpec{Kind: "vless-reality", SelfSteal: true,
		Domain: "speed.example.com"}, 1, 24443)
	if err != nil {
		t.Fatal(err)
	}
	if _, hs, port := realityHandshakeOf(t, doc); hs != "127.0.0.1" || port != 9051 {
		t.Fatalf("入站握手应指 127.0.0.1:9051，实际 %s:%d", hs, port)
	}
}

// 直连模式已有偷自己节点时换域名会断连，必须明确拒绝并说清原因。
func TestV1745DirectDomainSwitchRefused(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "a.example.com")
	writeSelfStealCert(t, lp, "b.example.com")
	t.Cleanup(stopSpeedtestServer)
	n, err := createNode(nodeCreateSpec{Kind: "vless-reality", SelfSteal: true,
		Domain: "a.example.com", SelfStealService: selfStealSpeedtest})
	if err != nil {
		t.Fatalf("建直连偷自己节点失败: %v", err)
	}
	if st := loadSelfStealState(); st.Mode != selfStealModeDirect || st.StreamInstalled {
		t.Fatalf("443 空闲应直连: %+v", st)
	}
	_ = n
	_, err = enableSelfSteal("b.example.com", selfStealSpeedtest)
	if err == nil || !strings.Contains(err.Error(), "断连") {
		t.Fatalf("直连有节点时换域名应拒绝: %v", err)
	}
	if st := loadSelfStealState(); st.Domain != "a.example.com" {
		t.Fatalf("拒绝后域名不能变: %+v", st)
	}
}

// 测速端点：采信 nginx 写的 X-Real-IP，客户端自带 XFF 绕不过并发桶。
func TestV1745SpeedIPTrustsNginxHeader(t *testing.T) {
	mux := speedtestMux()
	get := func(remote, realIP, xff string) string {
		req := httptest.NewRequest(http.MethodGet, "/ip", nil)
		req.RemoteAddr = remote
		if realIP != "" {
			req.Header.Set("X-Real-IP", realIP)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("/ip 返回不是 JSON: %s", rec.Body.String())
		}
		return out["ip"]
	}
	if ip := get("127.0.0.1:1234", "203.0.113.8", "1.2.3.4"); ip != "203.0.113.8" {
		t.Fatalf("应优先采信本机 nginx 的 X-Real-IP，拿到 %s", ip)
	}
	if ip := get("198.51.100.9:1234", "203.0.113.8", "1.2.3.4"); ip != "198.51.100.9" {
		t.Fatalf("非回环来源伪造头都不采信，拿到 %s", ip)
	}
	// nginx 侧不再把客户端自带的 XFF 拼进来。
	st := selfStealState{Domain: "s.example.com", Service: selfStealSpeedtest, NginxPort: 8443, SpeedPort: 18081}
	conf := buildSelfStealNginxConf(st, "/c.pem", "/k.pem")
	if strings.Contains(conf, "X-Forwarded-For $proxy_add_x_forwarded_for;") ||
		!strings.Contains(conf, "proxy_set_header X-Forwarded-For $remote_addr;") {
		t.Fatalf("XFF 应只传 nginx 看到的地址：\n%s", conf)
	}
}

// 防火墙：SNI 节点按对外 443 报，回环后端端口不算未放行。
func TestV1745FirewallUsesPublicPort(t *testing.T) {
	lp, fake := setupFwTest(t, "", "")
	writeTestNode(t, lp, "vless-reality-9.json", sniLoopbackNodeJSON(18443, "drive.example.com"))
	if err := saveSelfStealState(selfStealState{Enabled: true, Domain: "drive.example.com",
		Service: selfStealSpeedtest, NginxPort: 8443, RealityPort: 18443, HTTPSPort: 18444,
		StripNginxPort: 18448, StripRealityPort: 18449,
		StreamInstalled: true, Mode: selfStealModeSNI}); err != nil {
		t.Fatal(err)
	}
	fake.out["ss -lntu"] = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n" +
		"tcp LISTEN 0 4096 127.0.0.1:18443 0.0.0.0:*\n" +
		"tcp LISTEN 0 4096 127.0.0.1:18444 0.0.0.0:*\n" +
		"tcp LISTEN 0 4096 127.0.0.1:18448 0.0.0.0:*\n"
	list, _ := listeningUnallowed()
	byPort := map[int]listeningPort{}
	for _, p := range list {
		byPort[p.Port] = p
	}
	for _, loop := range []int{18443, 18444, 18448} {
		if _, ok := byPort[loop]; ok {
			t.Fatalf("回环后端端口 %d 不该算未放行: %+v", loop, byPort[loop])
		}
	}
	if p, ok := byPort[443]; !ok || !p.TCP {
		t.Fatalf("应按对外 443 报未放行: %+v", list)
	}

	// 一键放行也放 443，不放回环后端端口。
	req := httptest.NewRequest(http.MethodPost, "/api/firewall",
		strings.NewReader(`{"action":"allow","file":"vless-reality-9.json"}`))
	rec := httptest.NewRecorder()
	handleFirewall(rec, req)
	if !fake.has("nft add rule inet filter script_input tcp dport 443 accept") {
		t.Fatalf("应放行 443，calls=%v", fake.calls)
	}
	if fake.has("tcp dport 18443") {
		t.Fatalf("不该放行回环后端端口，calls=%v", fake.calls)
	}
}

// 装模块失败回滚：只 reload 不重启，别打断现有站点。
func TestV1745StreamInstallRollbackReloads(t *testing.T) {
	lp, fake, _ := setupStreamInstall(t, "debian")
	base := filepath.Dir(lp.NginxConfDir)
	fake.fail = append(fake.fail, "nginx -t", "dpkg-query")
	oldEnv := adminExecEnv
	adminExecEnv = func(env []string, name string, args ...string) (string, error) {
		out, err := oldEnv(env, name, args...)
		if name == "apt-get" && len(args) > 0 && args[0] == "install" {
			_ = os.MkdirAll(filepath.Join(base, "modmods"), 0755)
			_ = os.WriteFile(filepath.Join(base, "modmods", "ngx_stream_module.so"), []byte("x"), 0644)
		}
		return out, err
	}
	t.Cleanup(func() { adminExecEnv = oldEnv })
	if err := installNginxStreamModule(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if fake.has("systemctl restart nginx") {
		t.Fatalf("回滚不该重启 nginx: %v", fake.calls)
	}
	if !fake.has("systemctl reload nginx") && !fake.has("nginx -s reload") {
		t.Fatalf("回滚应 reload 让 nginx 读回旧配置: %v", fake.calls)
	}
}

// 升级老版本分流（站点已在回环但没带 proxy_protocol）：更新/再开一次补上
// PROXY 参数与真实 IP 规则；撤分流时兜底也要还原成对外 443。
func TestV1745UpgradeOldSNIAddsProxyProtocol(t *testing.T) {
	lp, _ := setupSelfStealSNIPanel(t)
	if _, err := enableSelfSteal("drive.example.com", selfStealSpeedtest); err != nil {
		t.Fatalf("开偷自己失败: %v", err)
	}
	panelPath := filepath.Join(lp.NginxConfDir, "fanout-panel.conf")
	old := readFileString(t, panelPath)
	var lines []string
	for _, ln := range strings.Split(old, "\n") {
		if strings.Contains(ln, selfStealStreamMarker) {
			continue
		}
		lines = append(lines, strings.ReplaceAll(ln, " proxy_protocol;", ";"))
	}
	if err := os.WriteFile(panelPath, []byte(strings.Join(lines, "\n")), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := enableSelfSteal("drive.example.com", selfStealSpeedtest); err != nil {
		t.Fatalf("更新分流失败: %v", err)
	}
	got := readFileString(t, panelPath)
	for _, want := range []string{
		"proxy_protocol;", "set_real_ip_from 127.0.0.1;", "real_ip_header proxy_protocol;", "port_in_redirect off;",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("升级后站点缺 %q：\n%s", want, got)
		}
	}
	if strings.Contains(got, "listen 443") {
		t.Fatalf("升级不该把站点挪回 443：\n%s", got)
	}
	// 分流期间文件被改过：关伪装站仍保留分流（不还原成 443），用户改动也留着。
	if err := os.WriteFile(panelPath, []byte(got+"\n# user tweak\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := disableSelfSteal(); err != nil {
		t.Fatalf("关偷自己失败: %v", err)
	}
	back := readFileString(t, panelPath)
	if !strings.Contains(back, "listen 127.0.0.1:18444 ssl http2 proxy_protocol;") ||
		!strings.Contains(back, "real_ip_header proxy_protocol;") ||
		!strings.Contains(back, "port_in_redirect off;") ||
		strings.Contains(back, "listen 443 ssl") || !strings.Contains(back, "# user tweak") {
		t.Fatalf("关伪装站后站点应继续留在回环后端：\n%s", back)
	}
	stream := readFileString(t, lp.NginxStreamConf)
	if strings.Contains(stream, "drive") || strings.Contains(stream, `""`) ||
		!strings.Contains(stream, "default 127.0.0.1:18444;") {
		t.Fatalf("关伪装站后 stream 应恢复纯默认分流：\n%s", stream)
	}
}
