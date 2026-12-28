package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.10.3 审计修复回归：面板链式信任、Gcore XFF、缺头/私网头拒绝、
// 隧道端口缺头拒绝、cloudfront IPv6 无方括号、XFF 兜底、access_log
// 继承、CDN 集合刷新、255.255.255.255/32 校验、拒绝日志开关快照等。

// 面板反代（新配置含 X-Fanout-Peer）SNI 443 后端形态：$realip_remote_addr
// 是本地 stream(127.0.0.1)，原始客户端在 X-Real-IP（PROXY protocol 还原）。
// 此时应按 X-Real-IP（CF 边缘）判厂商并还原 CF-Connecting-IP。
func TestPanelRealIPSNIBackendPeerFallback(t *testing.T) {
	a := setupPanelRegionTest(t)
	savePanelThreeCDNRanges(t)
	withPanelOrigRealIPSite(t, true)
	mk := func(xri, cf string) *http.Request {
		httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
		httpReq.RemoteAddr = "127.0.0.1:1000"
		httpReq.Header.Set("X-Fanout-Proxy", "test-proxy-key")
		httpReq.Header.Set("X-Fanout-Peer", "127.0.0.1")
		httpReq.Header.Set("X-Real-IP", xri)
		if cf != "" {
			httpReq.Header.Set("CF-Connecting-IP", cf)
		}
		return httpReq
	}
	if got := panelRealIP(a, mk("104.16.0.1", "1.0.0.5")); got != "1.0.0.5" {
		t.Errorf("SNI 后端 CF 回源应取 CF-Connecting-IP，得到 %q", got)
	}
	if got := panelRealIP(a, mk("104.16.0.1", "2.0.0.5")); got != "2.0.0.5" {
		t.Errorf("SNI 后端 CF 回源北京应得到 2.0.0.5，得到 %q", got)
	}
	if got := panelRealIP(a, mk("8.8.8.8", "1.0.0.5")); got != "8.8.8.8" {
		t.Errorf("SNI 后端直连对端不认伪造 CF 头，得到 %q", got)
	}
	if got := panelRealIP(a, mk("52.84.0.1", "1.0.0.5")); got != cdnInvalidClientIP {
		t.Errorf("SNI 后端 AWS 边缘缺 Viewer-Address 应判无效，得到 %q", got)
	}
}

// ensurePanelProxyKey 给面板反代补 X-Fanout-Peer $realip_remote_addr（原始
// TCP 对端），且幂等不重复。
func TestEnsurePanelProxyKeyAddsPeerHeader(t *testing.T) {
	_, _ = setupPanel(t)
	if _, _, err := NewAuth(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	confPath := filepath.Join(dir, "fanout-panel.conf")
	old := panelNginxConf
	panelNginxConf = confPath
	t.Cleanup(func() { panelNginxConf = old })
	if err := os.WriteFile(confPath, []byte("server {\n    listen 443 ssl;\n    location / {\n        proxy_pass http://127.0.0.1:18081;\n    }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensurePanelProxyKey(); err != nil {
		t.Fatalf("写反代头失败: %v", err)
	}
	blob, _ := os.ReadFile(confPath)
	conf := string(blob)
	if !strings.Contains(conf, "proxy_set_header X-Fanout-Peer $realip_remote_addr;") {
		t.Fatalf("配置应含 X-Fanout-Peer 头:\n%s", conf)
	}
	if strings.Count(conf, "X-Fanout-Peer") != 1 {
		t.Fatalf("X-Fanout-Peer 只应一条:\n%s", conf)
	}
	before := conf
	if err := ensurePanelProxyKey(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(confPath)
	if string(after) != before {
		t.Fatal("再调用不应重写配置")
	}
}

// 隧道端口：回环对端缺 CF-Connecting-IP / 头值私网 / 重复行都不能按回环豁免，
// 返回哨兵 0.0.0.0 且门变量 0；豁免路径照旧放行；非隧道端口本机回环管理不受影响。
func TestNginxGeoTunnelMissingCFHeaderDenied(t *testing.T) {
	_, _ = setupPanel(t)
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	// tunnel 只包含 8443；443 不是隧道端口。
	geo, _, err := renderNginxProvinceGeoT(nil, nil, nil,
		map[int][]string{443: {"9.9.9.9"}, 8443: {"9.9.9.9"}}, nil, map[int]bool{8443: true})
	if err != nil {
		t.Fatal(err)
	}
	sim := parseNginxMapSim(t, geo)
	cases := []struct {
		name     string
		req      nginxGeoReq
		varName  string
		wantIP   string
		wantGate string
		gateName string
	}{
		{
			name:     "隧道回环缺CF头_哨兵且拒绝",
			req:      nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1"},
			varName:  "fanout_client_ip_tun",
			wantIP:   "0.0.0.0",
			wantGate: "0", gateName: "fanout_gate_8443",
		},
		{
			name:     "隧道回环CF头私网_哨兵且拒绝",
			req:      nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1", cfIP: "10.0.0.1"},
			varName:  "fanout_client_ip_tun",
			wantIP:   "0.0.0.0",
			wantGate: "0", gateName: "fanout_gate_8443",
		},
		{
			name:     "隧道回环CF头重复行_哨兵且拒绝",
			req:      nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1", cfIP: "9.9.9.9, 8.8.8.8"},
			varName:  "fanout_client_ip_tun",
			wantIP:   "0.0.0.0",
			wantGate: "0", gateName: "fanout_gate_8443",
		},
		{
			name:     "隧道回环合法CF头_放行",
			req:      nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1", cfIP: "9.9.9.9"},
			varName:  "fanout_client_ip_tun",
			wantIP:   "9.9.9.9",
			wantGate: "1", gateName: "fanout_gate_8443",
		},
		{
			name:     "隧道回环缺头_豁免路径仍放行",
			req:      nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1", uri: "/sub-json/u1"},
			varName:  "fanout_client_ip_tun",
			wantIP:   "0.0.0.0",
			wantGate: "1", gateName: "fanout_gate_8443",
		},
		{
			name:     "隧道回环缺头_acme豁免路径放行",
			req:      nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1", uri: "/.well-known/acme-challenge/t"},
			varName:  "fanout_client_ip_tun",
			wantIP:   "0.0.0.0",
			wantGate: "1", gateName: "fanout_gate_8443",
		},
		{
			name:     "非隧道端口本机回环管理_照常放行",
			req:      nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1"},
			varName:  "fanout_client_ip",
			wantIP:   "127.0.0.1",
			wantGate: "1", gateName: "fanout_gate_443",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := evalGeoVar(t, sim, c.req, c.varName); got != c.wantIP {
				t.Errorf("$%s = %q，期望 %q", c.varName, got, c.wantIP)
			}
			if c.gateName != "" {
				if got := evalGeoVar(t, sim, c.req, c.gateName); got != c.wantGate {
					t.Errorf("$%s = %q，期望 %q", c.gateName, got, c.wantGate)
				}
			}
		})
	}
}

// Gcore 显式打开 FANOUT_GCORE_TRUST_X_REAL_IP 时 nginx 配置才生成 X-Real-IP
// 候选；默认不生成，只走 XFF。
func TestNginxGcoreTrustEnvSwitch(t *testing.T) {
	_, _ = setupPanel(t)
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	render := func() string {
		geo, _, err := renderNginxProvinceGeo(nil, nil, nil, map[int][]string{443: {"1.2.3.4"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return geo
	}
	if geo := render(); strings.Contains(geo, "fanout_gcore_xri_ip") {
		t.Fatalf("默认配置不应含 X-Real-IP 候选:\n%s", geo)
	}
	t.Setenv("FANOUT_GCORE_TRUST_X_REAL_IP", "1")
	geo := render()
	if !strings.Contains(geo, "map $http_x_real_ip $fanout_gcore_xri_ip {") {
		t.Fatalf("开关打开后应生成 X-Real-IP 候选:\n%s", geo)
	}
	sim := parseNginxMapSim(t, geo)
	req := nginxGeoReq{remote: "92.223.84.5", xRealIP: "1.0.0.5"}
	if got := evalGeoVar(t, sim, req, "fanout_client_ip"); got != "1.0.0.5" {
		t.Errorf("开关打开后 Gcore 应按 X-Real-IP 还原，得到 %q", got)
	}
}

// stream 或模式：来源限制是「仅 CDN IP」时不参与 stream 放的或放行
// （CDN 回源走默认 SNI 分支交 http 层；Reality/无 SNI 分支只按省份判）。
func TestStreamOrModeCDNSourceIgnored(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	db := provinceDBCurrent()
	cdnSrc := ipRestrict{Mode: ipModeCDN, Detail: "Cloudflare"}
	out, err := renderNginxStreamLimit(streamLimitInputs{
		provs: []string{"广东"}, or: true, orSrc: &cdnSrc,
	}, db)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "fanout_stream_src_443") || strings.Contains(out, "fanout_stream_or_443") {
		t.Fatalf("CDN 来源不应进入 stream 或放行:\n%s", out)
	}
	if !strings.Contains(out, `map "$fanout_stream_prov_443:1" $fanout_stream_allow_443 {`) {
		t.Fatalf("stream 判定应退回只看省份:\n%s", out)
	}
	// 保留来源限制：IPv4 或模式照旧生成来源变量（不误伤正常 or 用法）。
	ipv4Src := ipRestrict{Mode: ipModeIPv4}
	out4, err := renderNginxStreamLimit(streamLimitInputs{
		provs: []string{"广东"}, or: true, orSrc: &ipv4Src,
	}, db)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out4, "fanout_stream_src_443") || !strings.Contains(out4, "fanout_stream_or_443") {
		t.Fatalf("IPv4 来源或模式应照旧生成:\n%s", out4)
	}
}

// currentStreamLimitInputs：防火墙来源限制是「仅 CDN IP」时 orSrc 置空
// （不把 CDN 段当 stream 或放行来源）。
func TestCurrentStreamInputsSkipCDNSource(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	chain := "\t\tip saddr @cf_ipv4 tcp dport 443 accept comment \"ScriptManaged\"\n"
	chainA := "\t\tip saddr @cf_ipv4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n"
	_, _ = setupFwTest(t, chain, chainA)
	st := loadUserLimits()
	if st.PortProvinces == nil {
		st.PortProvinces = map[string][]string{}
	}
	if st.PortProvinceModes == nil {
		st.PortProvinceModes = map[string]string{}
	}
	if st.PortLimitOr == nil {
		st.PortLimitOr = map[string]bool{}
	}
	st.PortProvinces["443"] = []string{"广东"}
	st.PortProvinceModes["443"] = "nginx"
	st.PortLimitOr["443"] = true
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	tcp, _, _, _ := portSourceRestricts(443)
	if tcp.Mode != ipModeCDN {
		t.Fatalf("夹具应识别为 CDN 来源限制，实际 %+v", tcp)
	}
	in := currentStreamLimitInputs()
	if !in.or || in.orSrc != nil {
		t.Fatalf("CDN 来源不应进入 stream orSrc: %+v", in)
	}
}

// 注入条件拒绝日志时若 server 块没有同级 access_log：
// 保留 http 级继承的访问日志；显式 server 级日志原样保留；清除可完整还原。
func TestInjectAccessLogPreservesInheritedHTTPLog(t *testing.T) {
	lp, _ := setupPanel(t)
	enablePortConnLogForTest(t, 8443)
	main := "events {}\nhttp {\n    access_log /var/log/nginx/access.log main;\n    include " + lp.NginxConfDir + "/*.conf;\n}\n"
	if err := os.WriteFile(lp.NginxMainConf, []byte(main), 0644); err != nil {
		t.Fatal(err)
	}
	ports := map[int][]string{8443: {"广东"}}
	site := "server {\n    listen 8443 ssl;\n    server_name x;\n    location / { return 200; }\n}\n"
	out := string(injectProvinceChecksBytes([]byte(site), ports, nil, nil))
	if got := strings.Count(out, "    access_log /var/log/nginx/access.log main;"); got != 1 {
		t.Errorf("应照抄一份 http 级继承日志，实际 %d 条:\n%s", got, out)
	}
	// 顺序：继承日志在拒绝日志之前。
	posInherit := strings.Index(out, "access_log /var/log/nginx/access.log main;")
	posReject := strings.Index(out, "access_log "+nginxRejectLogPath())
	if posInherit < 0 || posReject < 0 || posInherit > posReject {
		t.Errorf("继承日志应在拒绝日志之前:\n%s", out)
	}
	// 清除后完全还原（继承日志行也随注入块一起消失）。
	clean := string(injectProvinceChecksBytes([]byte(out), nil, nil, nil))
	if clean != site {
		t.Errorf("清除后应还原原站点:\n got %q\nwant %q", clean, site)
	}
	// 幂等。
	if out2 := string(injectProvinceChecksBytes([]byte(out), ports, nil, nil)); out2 != out {
		t.Errorf("重复注入应幂等:\n%s\n---\n%s", out, out2)
	}
	// server 块已有显式日志：保留原日志，不照抄 http 级默认日志。
	siteExplicit := "server {\n    listen 8443 ssl;\n    access_log /var/log/nginx/custom.log;\n}\n"
	outExplicit := string(injectProvinceChecksBytes([]byte(siteExplicit), ports, nil, nil))
	if !strings.Contains(outExplicit, "access_log /var/log/nginx/custom.log;") {
		t.Errorf("显式服务器日志应保留:\n%s", outExplicit)
	}
	if strings.Contains(outExplicit, "/var/log/nginx/access.log") {
		t.Errorf("已有显式日志不应再照抄 http 默认日志:\n%s", outExplicit)
	}
	if !strings.Contains(outExplicit, "access_log "+nginxRejectLogPath()) {
		t.Errorf("应附带注入拒绝日志:\n%s", outExplicit)
	}
}

// 拒绝日志开关在一次同步内只快照一次：显式传入的 logEnabled 决定渲染/注入，
// 不受中途全局状态变化影响。
func TestRejectLogEnabledSnapshotPassed(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	enablePortConnLogForTest(t, 8443)
	ports := map[int][]string{8443: {"广东"}}
	db := provinceDBCurrent()
	// 全局开着（8443），但传空快照：不生成任何拒绝日志相关配置。
	geo, _, err := renderNginxProvinceGeoTLog(ports, db, nil, nil, nil, nil, map[int]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(geo, "fanout_reject_log_8443") {
		t.Errorf("空快照不应生成拒绝日志 map:\n%s", geo)
	}
	if got := renderNginxRejectLogFmtPorts(ports, nil, map[int]bool{}, nil); got != "" {
		t.Errorf("空快照不应生成 log_format:\n%s", got)
	}
	site := "server {\n    listen 8443 ssl;\n}\n"
	if out, _ := injectProvinceChecksWithLog([]byte(site), ports, nil, nil, map[int]bool{}); strings.Contains(string(out), "fanout_reject") {
		t.Errorf("空快照不应注入拒绝日志:\n%s", out)
	}
	// 全局关掉后，传快照 {8443:true}：照常生成并注入。
	connLogSetMu.Lock()
	st := loadConnLogSettings()
	delete(st.Ports, "8443")
	if err := saveConnLogSettings(st); err != nil {
		connLogSetMu.Unlock()
		t.Fatal(err)
	}
	connLogSetMu.Unlock()
	snap := map[int]bool{8443: true}
	geo2, _, err := renderNginxProvinceGeoTLog(ports, db, nil, nil, nil, nil, snap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geo2, "fanout_reject_log_8443") {
		t.Errorf("快照开着应生成拒绝日志 map:\n%s", geo2)
	}
	if got := renderNginxRejectLogFmtPorts(ports, nil, snap, nil); !strings.Contains(got, "fanout_reject_8443") {
		t.Errorf("快照开着应生成 log_format:\n%s", got)
	}
	out, _ := injectProvinceChecksWithLog([]byte(site), ports, nil, nil, snap)
	if !strings.Contains(string(out), "access_log "+nginxRejectLogPath()+" fanout_reject_8443") {
		t.Errorf("快照开着应注入拒绝日志:\n%s", out)
	}
}

// ensureNginxCustomCDNSets：集合与当前段一致时跳过（不写 nft）；
// 段文件刷新后自动 flush+add 更新（不再非空就永远跳过）。
func TestEnsureNginxCustomCDNSetsRefreshOnRangeChange(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	if err := saveCDNVendorRanges("cloudflare", []string{"104.16.0.0/13"}, []string{"2400:cb00::/32"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	setOut := func(elems map[string]string) {
		fake.out = map[string]string{}
		for set, body := range elems {
			fake.out["nft list set inet filter "+set] = "table inet filter {\n\tset " + set + " {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { " + body + " }\n\t}\n}\n"
		}
	}
	setOut(map[string]string{
		"cf_ipv4": "104.16.0.0/13", "cf_ipv6": "2400:cb00::/32",
		"aws_ipv4": "52.84.0.0/15", "aws_ipv6": "2600:9000::/28",
		"gcore_ipv4": "92.223.84.0/24", "gcore_ipv6": "2a03:90c0:62::72/128",
	})
	scripts, restore := captureNftApply(t, fake)
	defer restore()
	if err := ensureNginxCustomCDNSets(); err != nil {
		t.Fatal(err)
	}
	if len(*scripts) != 0 {
		t.Fatalf("集合已一致不应写 nft: %v", *scripts)
	}
	// 段文件刷新（AWS IPv4 加一段）：集合过时，应 re-apply。
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15", "64.252.0.0/24"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := ensureNginxCustomCDNSets(); err != nil {
		t.Fatal(err)
	}
	if len(*scripts) != 1 {
		t.Fatalf("段刷新后应写一次 nft 事务，实际 %d", len(*scripts))
	}
	sc := (*scripts)[0]
	if !strings.Contains(sc, "flush set inet filter aws_ipv4") || !strings.Contains(sc, "64.252.0.0/24") {
		t.Fatalf("刷新脚本应更新 aws_ipv4:\n%s", sc)
	}
	if strings.Contains(sc, "flush set inet filter cf_ipv4") {
		t.Fatalf("未变化的厂商不应重写:\n%s", sc)
	}
}

// 自定义 IP 填 255.255.255.255/32（或纯 255.255.255.255）在保存校验入口
// 直接拦截并给清晰中文提示，不下发到 nginx -t 再回滚。
func TestCustomIPBroadcastRejected(t *testing.T) {
	for _, bad := range []string{"255.255.255.255/32", "255.255.255.255"} {
		err := validateIPMode(ipModeCustom, []string{bad}, nil)
		if err == nil || !strings.Contains(err.Error(), "255.255.255.255") || !strings.Contains(err.Error(), "nginx") {
			t.Errorf("%s 应被拒绝并给中文提示，实际 %v", bad, err)
		}
	}
	if err := validateIPMode(ipModeCustom, []string{"1.2.3.4", "2001:db8::/32"}, nil); err != nil {
		t.Errorf("正常地址不应被拒: %v", err)
	}
}
