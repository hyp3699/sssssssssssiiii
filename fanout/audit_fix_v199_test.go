package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v1.9.2–v1.9.8 外部审查 12 条修复回归（v1.9.9）。

// 1：SNI 分流开了伪装站/偷自己时，stream 配置 include 判定文件，只对
// 无 SNI / 偷自己域名两条分支看判定结果，不允许转全 down 的 upstream；
// 默认分支（http 站点含 CDN 回源）直接走 backend，交 http 层判。
func TestStreamConfJudgesNonHTTPBranches(t *testing.T) {
	setupPanel(t)
	st := selfStealState{Enabled: true, Domain: "drive.example.com", NginxPort: 8443,
		RealityPort: 18443, HTTPSPort: 18444, StripNginxPort: 18448, StripRealityPort: 18449}
	conf := buildNginxStreamConf(st, true, true, true, true, nil)
	for _, want := range []string{
		"include " + nginxStreamLimitConfPath() + ";",
		"map $ssl_preread_server_name $fanout_selfsteal_judged {",
		`    "" 1;`,
		`~*^drive\.example\.com\.?$ 1;`,
		"default 0;",
		`map "$fanout_selfsteal_judged:$fanout_stream_allow_443" $fanout_selfsteal_upstream {`,
		`"1:0" fanout_stream_deny;`,
		"default $fanout_selfsteal_backend;",
		"upstream fanout_stream_deny {",
		"server 127.0.0.1:1 down;",
		"proxy_pass $fanout_selfsteal_upstream;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("stream 配置缺 %q:\n%s", want, conf)
		}
	}
	if !streamJudgeInstalled(conf) || !streamConfHasJudgedBranches(conf) {
		t.Fatal("判定安装检测不对")
	}
	// 只有默认分支时不需要判定（全走 http 层）
	def := buildNginxStreamConf(selfStealState{HTTPSPort: 18444}, false, false, false, true, nil)
	if strings.Contains(def, "fanout_stream") || streamConfHasJudgedBranches(def) {
		t.Fatalf("默认分流不应带 stream 判定:\n%s", def)
	}
	// 新增的 map/upstream 不干扰端口读回
	lp := panelPaths()
	if err := os.WriteFile(lp.NginxStreamConf, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	got := selfStealState{}
	parseSelfStealStreamPorts(&got)
	if got.NginxPort != 8443 || got.HTTPSPort != 18444 || got.RealityPort != 18443 || got.StripNginxPort != 18448 {
		t.Fatalf("端口读回被判定 map 干扰: %+v", got)
	}
	if d, ok := selfStealStreamRealityForm(selfStealState{RealityPort: 18443}); !ok || !d {
		t.Fatalf("形态检测被判定 map 干扰: %v %v", d, ok)
	}
}

// 1：stream 判定文件与 http 层同口径（省份/特定 IP/与或/来源）。
func TestRenderNginxStreamLimit(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	db := provinceDBCurrent()
	none, err := renderNginxStreamLimit(streamLimitInputs{}, db)
	if err != nil || !strings.Contains(none, "geo $remote_addr $fanout_stream_allow_443 {\n    default 1;\n}") {
		t.Fatalf("无限制应全放行: %v\n%s", err, none)
	}
	and, err := renderNginxStreamLimit(streamLimitInputs{provs: []string{"广东"}, custom: []string{"9.9.9.9"}}, db)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"geo $remote_addr $fanout_stream_prov_443 {", "1.0.0.0/23 1;", "127.0.0.0/8 1;",
		"geo $remote_addr $fanout_stream_custom_443 {", "9.9.9.9 1;",
		`map "$fanout_stream_prov_443:$fanout_stream_custom_443" $fanout_stream_allow_443 {`, `"1:1" 1;`,
	} {
		if !strings.Contains(and, want) {
			t.Fatalf("与模式缺 %q:\n%s", want, and)
		}
	}
	or, err := renderNginxStreamLimit(streamLimitInputs{provs: []string{"广东"}, custom: []string{"9.9.9.9"}, or: true}, db)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(or, `map "$fanout_stream_prov_443:$fanout_stream_custom_443" $fanout_stream_or_443 {`) ||
		!strings.Contains(or, `map "$fanout_stream_or_443:1" $fanout_stream_allow_443 {`) {
		t.Fatalf("或模式应地区或特定 IP:\n%s", or)
	}
	src := ipRestrict{Mode: ipModeIPv4}
	or2, err := renderNginxStreamLimit(streamLimitInputs{provs: []string{"广东"}, or: true, orSrc: &src}, db)
	if err != nil || !strings.Contains(or2, "map $remote_addr $fanout_stream_src_443 {") ||
		!strings.Contains(or2, `map "$fanout_stream_prov_443:$fanout_stream_src_443" $fanout_stream_or_443`) {
		t.Fatalf("或模式来源变量不对: %v\n%s", err, or2)
	}
	onlyCustom, _ := renderNginxStreamLimit(streamLimitInputs{custom: []string{"9.9.9.9"}}, db)
	if !strings.Contains(onlyCustom, `map "1:$fanout_stream_custom_443" $fanout_stream_allow_443`) {
		t.Fatalf("只设特定 IP:\n%s", onlyCustom)
	}
}

// writeActiveStream 在测试目录里摆一份「生效中」的分流配置。
func writeActiveStream(t *testing.T, lp panelLayout, conf string) {
	t.Helper()
	if err := os.WriteFile(lp.NginxStreamConf, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	main := "events {}\ninclude " + lp.NginxStreamConf + "; # fanout-selfsteal-sni\nhttp {\n    include " + lp.NginxConfDir + "/*.conf;\n}\n"
	if err := os.WriteFile(lp.NginxMainConf, []byte(main), 0644); err != nil {
		t.Fatal(err)
	}
}

// 1：443 设限制时 syncNginxProvince 同时写 stream 判定文件（清除时
// 改回不限）；分流有不经 http 的分支却没装判定时拒绝（不放任 Reality
// 不受限），旧规则迁移也不迁 443。
func TestSyncWritesStreamLimitAndRefusesWithoutJudge(t *testing.T) {
	lp, _ := setupPortProvTest(t)
	installSampleDB(t)
	site := filepath.Join(lp.NginxConfDir, "panel.conf")
	if err := os.WriteFile(site, []byte(sniBackendSite), 0644); err != nil {
		t.Fatal(err)
	}
	st := selfStealState{Enabled: true, Domain: "drive.example.com", NginxPort: 8443,
		RealityPort: 18443, HTTPSPort: 18444, StripNginxPort: 18448}
	// 旧分流配置（v1.9.8 及以前）：没有 stream 判定
	old := buildNginxStreamConf(st, true, true, true, true, nil)
	old = strings.Replace(old, "    include "+nginxStreamLimitConfPath()+";\n", "", 1)
	old = old[:strings.Index(old, "    map $ssl_preread_server_name $fanout_selfsteal_judged")] +
		"    server {\n        listen 443;\n        proxy_pass $fanout_selfsteal_backend;\n    }\n}\n"
	writeActiveStream(t, lp, old)
	if streamJudgeReady() {
		t.Fatal("旧分流配置不应算 stream 判定就绪")
	}
	if _, err := setPortProvinces(443, []string{"广东"}); err == nil || !strings.Contains(err.Error(), "stream") {
		t.Fatalf("stream 判定未装时 443 限制应拒绝: %v", err)
	}
	if len(portAllowedProvincesOf(443)) != 0 {
		t.Fatal("拒绝后状态应回滚")
	}
	// 装上判定（新分流配置）后正常保存，stream 判定文件同步写出
	writeActiveStream(t, lp, buildNginxStreamConf(st, true, true, true, true, nil))
	if !streamJudgeReady() {
		t.Fatal("新分流配置应就绪")
	}
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(nginxStreamLimitConfPath())
	if err != nil || !strings.Contains(string(blob), "$fanout_stream_prov_443") {
		t.Fatalf("应写 stream 判定文件: %v\n%s", err, blob)
	}
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(nginxStreamLimitConfPath())
	if !strings.Contains(string(blob), "default 1;") || strings.Contains(string(blob), "fanout_stream_prov_443") {
		t.Fatalf("清除后 stream 判定应改回不限:\n%s", blob)
	}
}

// 1：prepareNginxSNIForm 写分流配置时同一事务带上判定文件（include 不落空）。
func TestSNIPlanCarriesStreamLimit(t *testing.T) {
	setupPanel(t)
	_ = os.Remove(nginxStreamLimitConfPath())
	want, changed := streamLimitForSNIPlan()
	if !changed || !strings.Contains(want, "$fanout_stream_allow_443") {
		t.Fatalf("没有判定文件时应带上: %v\n%s", changed, want)
	}
	if err := os.WriteFile(nginxStreamLimitConfPath(), []byte(want), 0644); err != nil {
		t.Fatal(err)
	}
	if _, changed := streamLimitForSNIPlan(); changed {
		t.Fatal("内容没变不应重写")
	}
}

// 2：回环对端只在隧道回源该端口时采信 CF 头；$fanout_peer_trusted 不含回环。
func TestGeoTunnelLoopbackTrust(t *testing.T) {
	geo, _, err := renderNginxProvinceGeoT(nil, nil, nil,
		map[int][]string{443: {"1.2.3.4"}, 8443: {"1.2.3.4"}}, nil, map[int]bool{8443: true})
	if err != nil {
		t.Fatal(err)
	}
	trusted := geo[strings.Index(geo, "geo $remote_addr $fanout_peer_trusted {"):]
	trusted = trusted[:strings.Index(trusted, "}")]
	if strings.Contains(trusted, "127.0.0.0/8") || strings.Contains(trusted, "::1/128") {
		t.Fatalf("可信对端不应含回环:\n%s", trusted)
	}
	for _, want := range []string{
		"geo $remote_addr $fanout_peer_lo {",
		`map "$fanout_peer_trusted$fanout_peer_lo:$http_cf_connecting_ip" $fanout_client_ip_tun {`,
		`"~^(10|01):(.+)$" $2;`,
		"geo $fanout_client_ip $fanout_custom_443 {",
		"geo $fanout_client_ip_tun $fanout_custom_8443 {",
	} {
		if !strings.Contains(geo, want) {
			t.Fatalf("geo 缺 %q:\n%s", want, geo)
		}
	}
	// 没有隧道端口时不生成回环采信变量
	geo2, _, _ := renderNginxProvinceGeo(nil, nil, nil, map[int][]string{443: {"1.2.3.4"}}, nil)
	if strings.Contains(geo2, "fanout_peer_lo") || strings.Contains(geo2, "fanout_client_ip_tun") {
		t.Fatalf("无隧道不应采信回环:\n%s", geo2)
	}
}

// 2：隧道回源端口从本机 Quick 单元与记录的固定隧道 ingress 读。
func TestTunnelTargetPortsScan(t *testing.T) {
	lp, _ := setupPanel(t)
	t.Cleanup(invalidateTunnelPorts)
	invalidateTunnelPorts()
	if tunnelTargetsAny(8443) {
		t.Fatal("没有隧道时不应有回源端口")
	}
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, "cf-quick-x.service"),
		[]byte("ExecStart=/x/cloudflared tunnel --url http://localhost:8443\n"), 0644)
	invalidateTunnelPorts()
	if !tunnelTargetsAny(8443) {
		t.Fatal("应认出 Quick 单元回源端口")
	}
	// 固定隧道 ingress 记录只认当前本机隧道 id
	_ = os.WriteFile(tunnelIngressPortsPath(), []byte(`{"tunnel_id":"other","ports":[2053]}`), 0600)
	invalidateTunnelPorts()
	if tunnelTargetsAny(2053) {
		t.Fatal("别的隧道的 ingress 不应算")
	}
}

// 2：特定 IP 迁移只迁确有 CDN 回源的端口；没有 CDN 的保持防火墙判定；
// 做完一次后脚本再写的白名单不再被迁移。
func TestMigrateCustomOnlyWithCDNAndOnce(t *testing.T) {
	chain := "\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\"\n"
	chainA := "\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n"
	lp, fake := setupFwTest(t, chain, chainA)
	site := filepath.Join(lp.NginxConfDir, "panel.conf")
	if err := os.WriteFile(site, []byte(strings.Replace(sniBackendSite, "    location", "    server_name direct.example.com;\n    location", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	oldLookup := lookupHostIPs
	lookupHostIPs = func(string) []string { return []string{"203.0.113.9"} } // 不是 CF
	t.Cleanup(func() { lookupHostIPs = oldLookup })
	migrateNginxPortLimits()
	if len(portCustomIPsOf(443)) != 0 {
		t.Fatal("没有 CDN 回源不应迁移")
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "nft delete rule") {
			t.Fatalf("不迁移时不应动防火墙: %v", fake.calls)
		}
	}
	if !pathExists(nginxCustomMigratedMarker()) {
		t.Fatal("一次性迁移结束应写标记")
	}
	// 之后即使有 CDN 也不再迁移（脚本白名单尊重用户选择）
	lookupHostIPs = func(string) []string { return []string{"104.16.1.1"} }
	migrateNginxPortLimits()
	if len(portCustomIPsOf(443)) != 0 {
		t.Fatal("标记后脚本白名单不应再被迁移")
	}
}

// 2：nginx 特定 IP 端口的防火墙对成「特定 IP ∪ CF 段」，已对时不动。
func TestNginxCustomFirewallInSync(t *testing.T) {
	var rules strings.Builder
	for _, ip := range nginxCustomFirewallIPs([]string{"1.2.3.4"}) {
		fam := "ip"
		if strings.Contains(ip, ":") {
			fam = "ip6"
		}
		shown := ip
		if fam == "ip" {
			shown = strings.TrimSuffix(ip, "/32") // nft 只把 IPv4 的 /32 显示成单 IP
		}
		rules.WriteString("\t\t" + fam + " saddr " + shown + " tcp dport 443 accept comment \"ScriptManaged\"\n")
	}
	_, fake := setupFwTest(t, rules.String(), rules.String())
	if !nginxCustomFirewallInSync(443, []string{"1.2.3.4"}) {
		t.Fatal("规则已是特定 IP ∪ CF 段应判同步")
	}
	if nginxCustomFirewallInSync(443, []string{"5.6.7.8"}) {
		t.Fatal("特定 IP 变了应判不同步")
	}
	n := len(fake.calls)
	if err := ensureNginxCustomFirewall(443, []string{"1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range fake.calls[n:] {
		if strings.Contains(c, "add rule") || strings.Contains(c, "delete rule") {
			t.Fatalf("已同步不应改规则: %v", fake.calls[n:])
		}
	}
}

// 4：真实 IP 刷新失败只记警告，不挡判定同步。
func TestSyncNginxProvinceRealIPFailureIsWarning(t *testing.T) {
	lp, _ := setupPanel(t)
	site := filepath.Join(lp.NginxConfDir, "web.conf")
	if err := os.WriteFile(site, []byte("server {\n    listen 8443 ssl;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// 片段路径被一个目录占着：写片段必失败
	if err := os.MkdirAll(nginxRealIPSnippetPath(), 0755); err != nil {
		t.Fatal(err)
	}
	if err := setPortCustomIPsState(8443, []string{"1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	warnings, err := syncNginxProvinceWarn()
	if err != nil {
		t.Fatalf("真实 IP 刷新失败不应挡判定: %v", err)
	}
	if !strings.Contains(strings.Join(warnings, "；"), "真实 IP 还原未刷新") {
		t.Fatalf("应给警告: %v", warnings)
	}
	blob, _ := os.ReadFile(site)
	if !strings.Contains(string(blob), "fanout_gate_8443") {
		t.Fatalf("判定应照常注入:\n%s", blob)
	}
}

// 5：离线库缺 IPv6 表算不完整：先更新；更新失败但有旧库照常保存并警告。
func TestEnsureProvinceDBForSaveIncomplete(t *testing.T) {
	setupProvinceTest(t)
	sample := sampleProvinceFetch(t)
	// 装一份没有 IPv6 表的库（IPv6 源失败）
	provinceFetch = func(c context.Context, src string) ([]byte, error) {
		if strings.Contains(src, "_v6") {
			return nil, errors.New("v6 源不可用")
		}
		return sample(c, src)
	}
	if _, err := refreshProvinceDB(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := provinceDBStatusNow(); !st.Loaded || st.CountV6 != 0 {
		t.Fatalf("应是缺 IPv6 表的库: %+v", st)
	}
	if provinceDBUsableForSave() {
		t.Fatal("缺 IPv6 表不算完整可用")
	}
	// 更新全失败：有旧库，照常保存 + 警告
	fetches := 0
	provinceFetch = func(c context.Context, src string) ([]byte, error) {
		fetches++
		return nil, errors.New("下载失败")
	}
	warn, err := ensureProvinceDBForSave(context.Background())
	if err != nil {
		t.Fatalf("有旧库时更新失败应照常保存: %v", err)
	}
	if fetches == 0 || !strings.Contains(warn, "IPv6") {
		t.Fatalf("应先尝试更新并警告缺 IPv6: fetches=%d warn=%q", fetches, warn)
	}
	// 更新成功：完整可用，无警告
	provinceFetch = sample
	warn, err = ensureProvinceDBForSave(context.Background())
	if err != nil || warn != "" || !provinceDBUsableForSave() {
		t.Fatalf("更新成功应完整可用: warn=%q err=%v", warn, err)
	}
}

// 7：只开面板访问地区时也算离线库在用（自动刷新要看它）。
func TestProvinceDBInUsePanelOnly(t *testing.T) {
	setupProvinceTest(t)
	if provinceDBInUse() {
		t.Fatal("什么都没开不应算在用")
	}
	st := loadUserLimits()
	st.PanelProvinces = []string{"广东"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if !provinceDBInUse() {
		t.Fatal("只开面板地区也应算在用")
	}
}

// 10：nginx 层判定豁免子机反向连接、订阅与证书续期路径（门变量）。
func TestNginxJudgeExemptURIs(t *testing.T) {
	geo, _, err := renderNginxProvinceGeo(nil, nil, nil, map[int][]string{443: {"1.2.3.4"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"map $uri $fanout_exempt_uri {",
		`"~^/_fo/rev(/|$)" 1;`,
		`"~^/sub-json/" 1;`,
		`"~^/sub-warp/" 1;`,
		`"~^/\.well-known/acme-challenge/" 1;`,
		`map "$fanout_exempt_uri:1:$fanout_custom_443" $fanout_gate_443 {`,
		`"~^1:" 1;`,
		`"0:1:1" 1;`,
	} {
		if !strings.Contains(geo, want) {
			t.Fatalf("geo 缺 %q:\n%s", want, geo)
		}
	}
}

// 11：反向配对敲门宽松节流：超桶静默丢弃不锁定；有效令牌不受影响。
func TestRevThrottleLoose(t *testing.T) {
	var thr revThrottle
	now := time.Now()
	for i := 0; i < revThrottlePerIP; i++ {
		if !thr.allow("198.51.100.1", now) {
			t.Fatalf("第 %d 次不应被节流", i+1)
		}
	}
	if thr.allow("198.51.100.1", now) {
		t.Fatal("同 IP 超桶应节流")
	}
	if !thr.allow("198.51.100.2", now) {
		t.Fatal("别的 IP 不受影响")
	}
	if !thr.allow("198.51.100.1", now.Add(61*time.Second)) {
		t.Fatal("下一分钟窗口应恢复（只节流不锁定）")
	}

	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	// 新身份不停敲（每次换证书），超桶后静默丢弃、不算锁定
	throttled := false
	for i := 0; i < revThrottlePerIP+5; i++ {
		h, _ := signRevGate(mustSelfCert(t), mfp, "", time.Now())
		h.Set(revHdrHost, "stranger")
		if _, err := store.revAdmit(h, "198.51.100.77"); err == errRevThrottled {
			throttled = true
		} else if err == errRevLocked {
			t.Fatal("节流不应变成锁定")
		}
	}
	if !throttled {
		t.Fatal("同 IP 刷新身份敲门应被节流")
	}
	// 同 IP 带有效令牌加入照常
	join, _, _ := store.newJoin([]string{"https://p.example.com"})
	j, _ := decodeJoin(join)
	h, _ := signRevGate(mustSelfCert(t), mfp, j.Token, time.Now())
	if _, err := store.revAdmit(h, "198.51.100.77"); err != nil {
		t.Fatalf("有效令牌不应被节流挡住: %v", err)
	}
}

// 真 nginx 校验渲染出的配置（http geo + 门判定注入 + server 级真实 IP +
// stream 分流判定）。只在设了 FANOUT_REAL_NGINX（nginx 二进制路径）时跑；
// FANOUT_REAL_NGINX_STREAM_SO 是动态 stream 模块（可选）。
func TestRenderedConfigsRealNginx(t *testing.T) {
	bin := os.Getenv("FANOUT_REAL_NGINX")
	if bin == "" {
		t.Skip("未设 FANOUT_REAL_NGINX")
	}
	setupProvinceTest(t)
	installSampleDB(t)
	dir := t.TempDir()
	if keep := os.Getenv("FANOUT_REAL_NGINX_KEEP"); keep != "" {
		dir = keep // 手动起 nginx 做行为验证用
		_ = os.MkdirAll(dir, 0755)
	}
	db := provinceDBCurrent()
	ports := map[int][]string{8443: {"广东"}, 443: {"广东"}}
	custom := map[int][]string{8443: {"1.2.3.4", "2001:db8::/32"}, 9443: {"5.6.7.8"}}
	orSrc := map[int]ipRestrict{443: {Mode: ipModeCustom, Detail: "9.9.9.9"}}
	geo, _, err := renderNginxProvinceGeoT(ports, db, orSrc, custom, map[int]bool{443: true}, map[int]bool{9443: true})
	if err != nil {
		t.Fatal(err)
	}
	snippet := filepath.Join(dir, "fanout-real-ip-cf.conf")
	certPEM, keyPEM := makeCertExpiring(t, "a.example.com", time.Now().Add(24*time.Hour), true, "", "")
	certPath := filepath.Join(dir, "c.pem")
	keyPath := filepath.Join(dir, "k.pem")
	_ = os.WriteFile(certPath, certPEM, 0600)
	_ = os.WriteFile(keyPath, keyPEM, 0600)
	site := "# fanout x\nserver {\n    listen 127.0.0.1:18443;\n    server_name a;\n    location / { return 200; }\n}\n" +
		"server {\n    listen 127.0.0.1:18444 ssl proxy_protocol;\n    ssl_certificate " + certPath + ";\n    ssl_certificate_key " + keyPath + ";\n    real_ip_header proxy_protocol;\n    set_real_ip_from 127.0.0.1;\n    location / { return 200; }\n}\n" +
		"server {\n    listen 127.0.0.1:19443;\n    location / { return 200; }\n}\n"
	// 端口映射：18443 当 8443、18444 当 SNI 后端（443）、19443 当 9443
	injected := injectRealIPIncludes([]byte(site), snippet)
	injected = []byte(strings.NewReplacer("127.0.0.1:18443;", "127.0.0.1:8443;", "127.0.0.1:19443;", "127.0.0.1:9443;").Replace(string(injected)))
	injected, got := injectProvinceChecks(injected, ports, map[int]bool{443: true}, map[int]bool{8443: true, 9443: true})
	if !got[8443] || !got[443] || !got[9443] {
		t.Fatalf("注入不全: %v\n%s", got, injected)
	}
	st := selfStealState{Enabled: true, Domain: "drive.example.com", NginxPort: 18445,
		RealityPort: 18446, HTTPSPort: 18444, StripNginxPort: 18448}
	streamLimit, err := renderNginxStreamLimit(streamLimitInputs{provs: []string{"广东"}, custom: []string{"9.9.9.9"}, or: true}, db)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("fanout-real-ip-cf.conf", renderNginxRealIPConf(cloudflareTrustedPeers()))
	geoPath := write("geo.conf", geo)
	sitePath := write("site.conf", string(injected))
	limitPath := write(streamLimitConfName, streamLimit)
	stream := buildNginxStreamConf(st, true, true, true, false, nil)
	stream = strings.Replace(stream, nginxStreamLimitConfPath(), limitPath, 1)
	stream = strings.ReplaceAll(stream, "listen 443;", "listen 127.0.0.1:24443;")
	stream = strings.ReplaceAll(stream, "listen [::]:443;", "")
	streamPath := write("stream.conf", stream)
	load := ""
	if so := os.Getenv("FANOUT_REAL_NGINX_STREAM_SO"); so != "" {
		load = "load_module " + so + ";\n"
	}
	main := load + "pid " + filepath.Join(dir, "nginx.pid") + ";\nerror_log " + filepath.Join(dir, "err.log") + ";\n" +
		"events {}\nstream {\n    include " + streamPath + ";\n}\n" +
		"http {\n    access_log off;\n    include " + geoPath + ";\n    include " + sitePath + ";\n}\n"
	mainPath := write("nginx.conf", main)
	for _, d := range []string{"var/log/nginx", "var/tmp/nginx/client", "var/tmp/nginx/proxy", "var/tmp/nginx/fastcgi", "var/tmp/nginx/uwsgi", "var/tmp/nginx/scgi"} {
		_ = os.MkdirAll(filepath.Join(dir, d), 0755)
	}
	out, err := runCmdOutput(bin, "-t", "-p", dir, "-c", mainPath)
	if err != nil {
		t.Fatalf("nginx -t 不过: %v\n%s\n--- geo ---\n%s\n--- site ---\n%s\n--- stream ---\n%s\n%s", err, out, geo, injected, stream, streamLimit)
	}
	t.Logf("nginx -t: %s", out)
}

func runCmdOutput(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}
