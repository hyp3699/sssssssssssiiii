package main

// v1.9.3 审查修复回归测试（#1–#10）：
//   #1 同步重载（reconcileUserLimits / ensureClashAPI / quickSwitch / Remark 调用点）
//   #2 connLogTailFile 超长行丢弃直到换行（防伪造 [拒绝]）
//   #3 关端口清理端口连接日志开关/nft 规则/读取器，孤儿链分钟对账自愈
//   #4 disableCDN / enableCDN 与 nodeCDNDomains 同一套链接解析匹配
//   #5 端口地区限制与 CDN 反向互斥（enableCDN / setNodePort）
//   #6 vmess 固定隧道备注（base64 ps）识别
//   #7 设节点限制前主动刷新边缘来源证据
//   #8 connLogStopFollowers 幂等
//   #10 stdio 日志路径 / 代数戳 / [踢出] 仅在 DELETE 成功后写 / tcpOK 保护

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApplySingboxReloadSyncImmediateAndClearsPending(t *testing.T) {
	var calls int
	resetReloadMgr(t, time.Hour, func() error { calls++; return nil })

	scheduleSingboxReload()
	if st := singboxReloadState(); !st.Pending {
		t.Fatalf("排队后应 pending: %+v", st)
	}
	if err := applySingboxReloadSync(); err != nil {
		t.Fatalf("applySingboxReloadSync: %v", err)
	}
	if calls != 1 {
		t.Fatalf("同步重载应立即执行一次，calls=%d", calls)
	}
	if st := singboxReloadState(); st.Pending || st.Running || st.Error != "" {
		t.Fatalf("同步重载成功后排队状态应清掉: %+v", st)
	}
	// 之后面板发来的 ack 不该再触发一次重载
	ackSingboxReload()
	time.Sleep(60 * time.Millisecond)
	if calls != 1 {
		t.Fatalf("ack 不应重复重载，calls=%d", calls)
	}
}

func TestApplySingboxReloadSyncErrorPropagates(t *testing.T) {
	resetReloadMgr(t, time.Hour, func() error { return errors.New("reload boom") })
	scheduleSingboxReload()
	err := applySingboxReloadSync()
	if err == nil || !strings.Contains(err.Error(), "reload boom") {
		t.Fatalf("同步重载失败应返回真实错误: %v", err)
	}
	if st := singboxReloadState(); !st.Pending || !strings.Contains(st.Error, "reload boom") {
		t.Fatalf("失败应记进状态并保留 pending: %+v", st)
	}
}

func TestEnsureClashAPIUsesSyncReload(t *testing.T) {
	lp, _ := setupPanel(t)
	writeCfg := func() {
		if err := os.WriteFile(lp.MainConfig, []byte(`{"log":{"level":"info"}}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var calls int
	resetReloadMgr(t, time.Hour, func() error { calls++; return errors.New("reload nope") })
	writeCfg()
	if err := ensureClashAPI(); err == nil || !strings.Contains(err.Error(), "reload nope") {
		t.Fatalf("ensureClashAPI 应同步重载并返回失败: %v", err)
	}
	if calls != 1 {
		t.Fatalf("ensureClashAPI 应已执行一次同步重载，calls=%d", calls)
	}
	cfg, _ := os.ReadFile(lp.MainConfig)
	if !strings.Contains(string(cfg), "clash_api") {
		t.Fatal("clash_api 应已写入 config.json")
	}
	// 成功后同步完成才返回
	writeCfg()
	resetReloadMgr(t, time.Hour, func() error { calls++; return nil })
	calls = 0
	if err := ensureClashAPI(); err != nil {
		t.Fatalf("ensureClashAPI 成功路径: %v", err)
	}
	if calls != 1 {
		t.Fatalf("ensureClashAPI 成功路径应同步重载一次，calls=%d", calls)
	}
}

func TestReconcileExpireSyncReloadBeforeKick(t *testing.T) {
	lp := setupExpiryUser(t)
	var events []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		events = append(events, r.Method+" "+r.URL.Path)
		_, _ = w.Write([]byte(`{"connections":[]}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := os.WriteFile(lp.MainConfig, []byte(`{"experimental":{"clash_api":{"external_controller":"`+addr+`","secret":"s"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	st := loadUserLimits()
	st.Users["alice"] = &userLimitEntry{ExpireAt: yesterday}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	resetReloadMgr(t, time.Hour, func() error {
		events = append(events, "reload")
		return errors.New("reload boom")
	})
	err := reconcileUserLimits(time.Now())
	if err == nil || !strings.Contains(err.Error(), "reload boom") {
		t.Fatalf("reconcileUserLimits 应返回同步重载的真实错误: %v", err)
	}
	if len(events) < 2 || events[0] != "reload" || events[1] != "GET /connections" {
		t.Fatalf("必须先同步重载完再踢连接，事件顺序: %v", events)
	}
	if nodeHasUser(t, lp, "vless-1.json", "alice") {
		t.Fatal("到期用户仍留在入站里")
	}
}

func TestQuickSwitchSyncReloadFailureRollsBack(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.MkdirAll(lp.QuickDir, 0755)
	_ = writeFileAtomic(filepath.Join(lp.QuickDir, "vless-ws-1.dedicated"), nil, 0644)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"), []byte(""), 0644)

	calls := 0
	resetReloadMgr(t, time.Hour, func() error { calls++; return errors.New("reload boom") })
	_, err := quickSwitchProtocol("vless-ws-1.json", "vmess-ws")
	if err == nil || !strings.Contains(err.Error(), "重载 sing-box 失败") || !strings.Contains(err.Error(), "reload boom") {
		t.Fatalf("quickSwitch 应走同步重载并因重载失败回滚: %v", err)
	}
	if calls != 1 {
		t.Fatalf("quickSwitch 同步重载应调用一次，calls=%d", calls)
	}
	if !pathExists(filepath.Join(lp.ConfDir, "vless-ws-1.json")) {
		t.Fatal("回滚应恢复旧入站文件")
	}
	if pathExists(filepath.Join(lp.ConfDir, "vmess-ws-1.json")) {
		t.Fatal("回滚应删掉新入站文件")
	}
}

func TestConnLogTailFileOversizedLineNoSpoof(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sb.log")
	if err := os.WriteFile(path, []byte("start\n"), 0644); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go connLogTailFile(ctx, path, func(l string) { got <- l })
	time.Sleep(200 * time.Millisecond)

	// >32 KiB 的超长行，伪造拒绝片段排在 32 KiB 之后、前 4096 字节之外
	huge := strings.Repeat("A", 32768) + " province gate rejected foreign source 104.16.0.1 on inbound reality-1" + strings.Repeat("B", 5000)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(huge + "\nafter line\n")
	f.Close()

	sawAfter := false
	deadline := time.After(5 * time.Second)
	for !sawAfter {
		select {
		case l := <-got:
			if _, ok := parseKernelReject(l); ok {
				t.Fatalf("超长残段被当成内核拒绝行: %q", l)
			}
			if strings.Contains(l, "province gate rejected") {
				t.Fatalf("超长行后半段不该出现在任何输出行里: %q", l)
			}
			if len(l) > connLogMaxLine {
				t.Fatalf("单行应截断到 %d，实际 %d", connLogMaxLine, len(l))
			}
			if l == "after line" {
				sawAfter = true
			}
		case <-deadline:
			t.Fatal("等不到超长行之后的新行")
		}
	}
}

func TestCleanupPortConnLogIfClosed(t *testing.T) {
	_, fake := setupConnLogTest(t)
	oldPath := nftablesConfPath
	nftablesConfPath = filepath.Join(t.TempDir(), "nftables.conf")
	t.Cleanup(func() { nftablesConfPath = oldPath })
	fake.out["nft list chain inet filter script_input"] = "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft list ruleset"] = "table inet filter {\n}\n"
	scripts, restore := captureNftApply(t, fake)
	defer restore()

	if _, err := setPortConnLog(443, true); err != nil {
		t.Fatal(err)
	}
	if !loadConnLogSettings().Ports["443"] {
		t.Fatal("开启后应有开关")
	}
	logPath := connLogPortPath(443)
	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte("old port log\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 端口还放行着：不清理
	if err := cleanupPortConnLogIfClosed(443); err != nil {
		t.Fatal(err)
	}
	if !loadConnLogSettings().Ports["443"] {
		t.Fatal("端口仍放行时不应清开关")
	}

	// 关闭端口放行（script_input 已无 accept）
	fake.out["nft list chain inet filter script_input"] = ""
	*scripts = nil
	if err := cleanupPortConnLogIfClosed(443); err != nil {
		t.Fatalf("cleanupPortConnLogIfClosed: %v", err)
	}
	if loadConnLogSettings().Ports["443"] {
		t.Fatal("端口关闭后应移除端口连接日志开关")
	}
	if len(connLogEnabledPorts()) != 0 {
		t.Fatalf("开关应清空: %v", connLogEnabledPorts())
	}
	if !strings.Contains(strings.Join(*scripts, "\n"), "delete chain inet filter fanout_connlog_input") {
		t.Fatalf("应调 reconcileConnLogNft 删孤儿链:\n%s", strings.Join(*scripts, "\n---\n"))
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("旧日志文件应保留: %v", err)
	}
	if connLogPortFollower.running() {
		t.Fatal("关端口后端口内核日志读取器应停")
	}
}

func TestConnLogMinuteReconcileOrphanChain(t *testing.T) {
	_, fake := setupConnLogTest(t)
	oldPath := nftablesConfPath
	nftablesConfPath = filepath.Join(t.TempDir(), "nftables.conf")
	t.Cleanup(func() { nftablesConfPath = oldPath })
	fake.out["nft list chain inet filter script_input"] = ""
	fake.out["nft list ruleset"] = "table inet filter {\n}\n"
	scripts, restore := captureNftApply(t, fake)
	defer restore()

	// 没有端口开关、但内核里还有链（上次清理失败）：分钟对账应重试删链
	if len(connLogEnabledPorts()) != 0 {
		t.Fatal("前提：没有端口开日志")
	}
	if !connLogNftChainExists() {
		t.Fatal("前提：假 nft 下链应算存在")
	}
	connLogMinuteReconcile(time.Now())
	if !strings.Contains(strings.Join(*scripts, "\n"), "delete chain inet filter fanout_connlog_input") {
		t.Fatalf("孤儿链应被分钟对账删掉:\n%s", strings.Join(*scripts, "\n---\n"))
	}
}

func TestCDNDisableAndEnableDedupeParsedLinks(t *testing.T) {
	setupCF(t)
	lp, _ := setupPanel(t)
	cr := setupNamedCredForCF(t)

	// 节点 2：HK-cdn / 东京 CDN / base64 vmess CDN 三种写法各一个域名
	writeTestNode(t, lp, "vless-ws-2.json", strings.Replace(vlessWSSample, "vless-ws-1", "vless-ws-2", -1))
	direct := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@1.2.3.4:23457?security=none&type=ws&path=/abcd-ws#vless-ws-2"
	hk := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cf.877774.xyz:443?security=tls&sni=hk.example.com&type=ws&host=hk.example.com&path=/abcd-ws#HK-cdn"
	jp := "trojan://pw@cf.877774.333:443?security=tls&sni=jp.example.com&type=ws&host=jp.example.com&path=/p#%E4%B8%9C%E4%BA%AC%20CDN"
	vm := vmessLink(map[string]any{
		"v": "2", "ps": "HK-cdn", "add": "cf.877774.xyz", "port": "443",
		"id": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", "aid": "0", "net": "ws", "type": "none",
		"host": "vm.example.com", "path": "/vm", "tls": "tls", "sni": "vm.example.com",
	})
	urlFile := filepath.Join(lp.URLDir, "vless-ws-2.txt")
	if err := os.WriteFile(urlFile, []byte(strings.Join([]string{direct, hk, jp, vm}, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	nodes, err := listNodes()
	if err != nil {
		t.Fatal(err)
	}
	n2 := findTestNode(t, nodes, "vless-ws-2.json")
	if got := strings.Join(n2.CDNDomains, ","); got != "hk.example.com,jp.example.com,vm.example.com" {
		t.Fatalf("CDN 域名识别不对: %s", got)
	}
	for _, dom := range []string{"hk.example.com", "jp.example.com", "vm.example.com"} {
		if err := disableCDN(cr, "vless-ws-2.json", dom); err != nil {
			t.Fatalf("disableCDN %s: %v", dom, err)
		}
	}
	blob, _ := os.ReadFile(urlFile)
	left := strings.TrimSpace(string(blob))
	if left != direct {
		t.Fatalf("三种 CDN 写法都应删掉、只留直连行，实际:\n%s", left)
	}
	nodes, _ = listNodes()
	if n2 = findTestNode(t, nodes, "vless-ws-2.json"); len(n2.CDNDomains) != 0 {
		t.Fatalf("关闭后 CDN 域名应为空: %v", n2.CDNDomains)
	}

	// 节点 1：enableCDN 去重：旧 HK-cdn 行与 vmess CDN 行（同域名）都要被替换掉
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	oldHK := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cf.877774.xyz:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/abcd-ws#HK-cdn"
	oldVM := vmessLink(map[string]any{
		"v": "2", "ps": "东京 CDN", "add": "cf.877774.xyz", "port": "443",
		"id": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", "aid": "0", "net": "ws", "type": "none",
		"host": "cdn.example.com", "path": "/vm", "tls": "tls", "sni": "cdn.example.com",
	})
	other := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cf.877774.xyz:443?security=tls&sni=other.example.com&type=ws&host=other.example.com&path=/abcd-ws#other-cdn"
	urlFile1 := filepath.Join(lp.URLDir, "vless-ws-1.txt")
	if err := os.WriteFile(urlFile1, []byte(strings.Join([]string{direct, oldHK, oldVM, other}, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := enableCDN(cr, "vless-ws-1.json", "example.com", "cdn"); err != nil {
		t.Fatalf("enableCDN: %v", err)
	}
	blob, _ = os.ReadFile(urlFile1)
	lines := strings.Split(strings.TrimSpace(string(blob)), "\n")
	cntSame := 0
	hasOther := false
	hasVMess := false
	for _, l := range lines {
		if strings.EqualFold(cdnLinkDomain(l), "cdn.example.com") {
			cntSame++
		}
		if strings.EqualFold(cdnLinkDomain(l), "other.example.com") {
			hasOther = true
		}
		if strings.HasPrefix(l, "vmess://") {
			hasVMess = true
		}
	}
	if cntSame != 1 {
		t.Fatalf("同域名的旧 CDN 行应只留新生成的一条，实际 %d 条:\n%s", cntSame, string(blob))
	}
	if !hasOther {
		t.Fatalf("别的域名 CDN 行不该被删:\n%s", string(blob))
	}
	if hasVMess {
		t.Fatalf("旧的 vmess CDN 行应被去重删掉:\n%s", string(blob))
	}
}

func TestEnableCDNBlockedByPortProvince(t *testing.T) {
	setupCF(t)
	lp, _ := setupPanel(t)
	cr := setupNamedCredForCF(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	if err := setPortProvinceState(23457, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setPortProvinceState(23457, nil) })
	if _, _, err := enableCDN(cr, "vless-ws-1.json", "example.com", "cdn"); err == nil || !strings.Contains(err.Error(), "已设置连接地区限制") {
		t.Fatalf("端口有地区限制时应拒绝开 CDN: %v", err)
	}
}

func TestSetNodePortCDNBlockedByPortProvince(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	cdnLine := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cf.877774.xyz:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/abcd-ws#HK-cdn"
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"), []byte(cdnLine+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := setPortProvinceState(24443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setPortProvinceState(24443, nil) })
	if _, err := setNodePort("vless-ws-1.json", 24443); err == nil || !strings.Contains(err.Error(), "已设置连接地区限制") {
		t.Fatalf("CDN 节点改到有地区限制的端口应拒绝: %v", err)
	}
	doc, _ := readNodeDoc("vless-ws-1.json")
	if got := num(firstInbound(doc)["listen_port"]); got != 23457 {
		t.Fatalf("被拒后端口不应改动，实际 %v", got)
	}
}

func TestVmessFixedTunnelRemarkRecognized(t *testing.T) {
	line := vmessLink(map[string]any{
		"v": "2", "ps": "Tunnel-vmess-ws", "add": "cdn.example.com", "port": "443",
		"id": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", "aid": "0", "net": "ws", "type": "none",
		"host": "cdn.example.com", "path": "/p", "tls": "tls", "sni": "cdn.example.com",
	})
	if got := linkRemark(line); got != "Tunnel-vmess-ws" {
		t.Fatalf("vmess 备注应解出 ps: %q", got)
	}
	n := &node{Kind: "vmess-ws", Protocol: "vmess", Transport: "ws", Links: []string{line}}
	if !nodeBehindProxy(n) {
		t.Fatal("vmess 固定隧道应识别为代理")
	}
	if kinds := strings.Join(nodeProxyKinds(n), ","); !strings.Contains(kinds, "固定隧道") {
		t.Fatalf("应报告固定隧道: %s", kinds)
	}
	peers := strings.Join(nodeTrustedPeers(n), ",")
	if !strings.Contains(peers, "127.0.0.1/32") || !strings.Contains(peers, "::1/128") {
		t.Fatalf("固定隧道节点应下发回环 trusted_peers: %s", peers)
	}
	if !strings.Contains(linkRemark(line), "Tunnel-") {
		t.Fatal("enableFixedTunnel 去重判定应命中 base64 vmess 备注")
	}
}

func TestNodeLimitBlockReasonRefreshesEdgeEvidence(t *testing.T) {
	lp, _ := setupPanel(t)
	resetProxyEdgeSeen()
	t.Cleanup(resetProxyEdgeSeen)
	// 旧内核：不支持 trusted_source_header
	writeFakeKernel(t, lp, "bandwidth-limiter")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"connections":[{"id":"c1","rule":"final","start":"2026-12-26T12:00:00Z","upload":1,"download":2,` +
			`"chains":["direct"],"metadata":{"sourceIP":"172.71.1.1","sourcePort":1234,"type":"vless/vless-tcp-1","network":"tcp","destinationIP":"","destinationPort":"443"}}]}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := os.WriteFile(lp.MainConfig, []byte(`{"experimental":{"clash_api":{"external_controller":"`+addr+`","secret":"s"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	n := &node{Kind: "vless-tcp", Protocol: "vless", Transport: "tcp", Tag: "vless-tcp-1", File: "vless-tcp-1.json"}
	// 展示路径（列表/详情）只读缓存，不拉 /connections（v1.9.9）
	if r := nodeLimitBlockReasonFor(n, "设备连接数量"); r != "" {
		t.Fatalf("展示路径不应主动拉连接表: %q", r)
	}
	// 写路径先刷新证据再判
	refreshNodeEdgeEvidence(n)
	if r := nodeLimitBlockReasonFor(n, "设备连接数量"); !strings.Contains(r, "Cloudflare 边缘") {
		t.Fatalf("写路径应主动刷新 /connections 并识别出边缘来源: %q", r)
	}
	// 没配置 clash_api 时快速跳过不报错
	_ = os.Remove(lp.MainConfig)
	resetProxyEdgeSeen()
	refreshNodeEdgeEvidence(n)
	if r := nodeLimitBlockReasonFor(n, "设备连接数量"); r != "" {
		t.Fatalf("没有 clash_api 时不应报错/拦截: %q", r)
	}
}

func TestConnLogStopFollowersIdempotent(t *testing.T) {
	old := connLogKernelFollowOff
	connLogKernelFollowOff = true
	t.Cleanup(func() { connLogKernelFollowOff = old })
	connLogStopFollowers()
	connLogStopFollowers()
	if connLogNodeFollower.running() || connLogPortFollower.running() {
		t.Fatal("停止后两个跟随器都应不在运行")
	}
}

func TestConnLogSingboxSourceStdioPaths(t *testing.T) {
	lp, _ := setupPanel(t)
	oldDetect := detectServiceForLog
	detectServiceForLog = func(string) string { return "systemd" }
	t.Cleanup(func() { detectServiceForLog = oldDetect })
	for _, out := range []string{"/dev/stdout", "/dev/stderr", "/proc/self/fd/1", "/proc/self/fd/2", "stdout", "stderr"} {
		if err := os.WriteFile(filepath.Join(lp.ConfDir, "00-log.json"),
			[]byte(fmt.Sprintf(`{"log":{"level":"error","output":%q}}`, out)), 0600); err != nil {
			t.Fatal(err)
		}
		if src := connLogSingboxSource(); src.mode != "journal" {
			t.Fatalf("log.output=%s 应视为 stdio 走 journal，实际 %+v", out, src)
		}
	}
	_ = os.WriteFile(filepath.Join(lp.ConfDir, "00-log.json"), []byte(`{"log":{"level":"error","output":"/var/log/sb.log"}}`), 0600)
	if src := connLogSingboxSource(); src.mode != "file" || src.path != "/var/log/sb.log" {
		t.Fatalf("真实文件路径仍按文件跟随: %+v", src)
	}
}

func TestConnLogEmitStampedDropsAfterClear(t *testing.T) {
	_, _ = setupConnLogTest(t) // connLogSync = true
	path := filepath.Join(connLogDir(), "node-stamp.json.log")
	_ = os.Remove(path)
	_ = os.Remove(connLogDenyPath(path))
	stamp := connLogStamp(path)
	// 生成行之后、入队之前被清空（代数 +1）
	if err := clearConnLog(path); err != nil {
		t.Fatal(err)
	}
	connLogEmitStamped(path, []string{"2026-12-27 10:00:00 [连接] old line"}, stamp)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("清空前的旧行不应把文件重新建出来: %v", err)
	}
	// 重新取代数后的行正常写入
	connLogEmitStamped(path, []string{"2026-12-27 10:00:01 [连接] new line"}, connLogStamp(path))
	lines, _, err := connLogTail(path, 10, "")
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "new line") {
		t.Fatalf("清空后的新行应写入: %v %v", lines, err)
	}
}

func TestConnLogPortLinesTCPReadFailKeepsSeen(t *testing.T) {
	_, _ = setupConnLogTest(t)
	ports := map[int]bool{443: true}
	now := time.Now()
	a := portConn{proto: "tcp", ip: "1.2.3.4", sport: "1000", port: 443}
	out := connLogPortLines([]portConn{a}, ports, portConnReadOK{tcp4: true, tcp6: true}, true, now)
	if len(out[443]) != 1 || !strings.Contains(out[443][0], "[在线]") {
		t.Fatalf("首轮应记在线: %v", out)
	}
	// /proc/net/tcp 本轮没读到：不能把已跟踪连接当断开
	out = connLogPortLines(nil, ports, portConnReadOK{tcp4: false, tcp6: true}, true, now.Add(5*time.Second))
	if len(out[443]) != 0 {
		t.Fatalf("tcp 读失败不应误标断开: %v", out)
	}
	out = connLogPortLines(nil, ports, portConnReadOK{tcp4: true, tcp6: true}, true, now.Add(10*time.Second))
	if len(out[443]) != 1 || !strings.Contains(out[443][0], "[断开]") {
		t.Fatalf("读到了之后的空列表才记断开: %v", out)
	}
}

func TestPollIPLimitsKickLogOnlyAfterDeleteSuccess(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	// 直接写节点连接日志开关（不经 setNodeConnLog，避免补开 clash_api）
	connLogSetMu.Lock()
	cs := loadConnLogSettings()
	cs.Nodes["vless-ws-1.json"] = true
	if err := saveConnLogSettings(cs); err != nil {
		connLogSetMu.Unlock()
		t.Fatal(err)
	}
	connLogSetMu.Unlock()
	defer func() {
		connLogSetMu.Lock()
		cs2 := loadConnLogSettings()
		delete(cs2.Nodes, "vless-ws-1.json")
		_ = saveConnLogSettings(cs2)
		connLogSetMu.Unlock()
	}()
	// 节点总 IP 上限 1：两个来源 IP，较晚的会被踢
	uls := loadUserLimits()
	uls.Nodes["vless-ws-1.json"] = 1
	if err := saveUserLimits(uls); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		u := loadUserLimits()
		delete(u.Nodes, "vless-ws-1.json")
		_ = saveUserLimits(u)
	})
	connsJSON := `{"connections":[` +
		`{"id":"c1","rule":"final","start":"2026-12-26T12:00:00Z","upload":1,"download":2,"chains":["direct"],"metadata":{"sourceIP":"198.51.100.9","sourcePort":1111,"type":"vless/vless-ws-1","network":"tcp","destinationIP":"","destinationPort":"443"}},` +
		`{"id":"c2","rule":"final","start":"2026-12-26T12:00:05Z","upload":1,"download":2,"chains":["direct"],"metadata":{"sourceIP":"198.51.100.10","sourcePort":2222,"type":"vless/vless-ws-1","network":"tcp","destinationIP":"","destinationPort":"443"}}]}`
	deleteStatus := 500
	deleted := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted++
			w.WriteHeader(deleteStatus)
			return
		}
		_, _ = w.Write([]byte(connsJSON))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := os.WriteFile(lp.MainConfig, []byte(`{"experimental":{"clash_api":{"external_controller":"`+addr+`","secret":"s"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	path, _ := connLogNodePath("vless-ws-1.json")
	denyPath := connLogDenyPath(path)

	if !pollIPLimits() || deleted == 0 {
		t.Fatalf("应尝试踢超限连接，deleted=%d", deleted)
	}
	deny, _, _ := connLogTail(denyPath, 20, "")
	if strings.Contains(strings.Join(deny, "\n"), "[踢出]") {
		t.Fatalf("DELETE 失败不应假记 [踢出]: %v", deny)
	}
	// 删除成功后再踢：才记 [踢出]
	deleteStatus = 204
	if !pollIPLimits() {
		t.Fatal("第二轮 pollIPLimits")
	}
	deny, _, _ = connLogTail(denyPath, 20, "")
	all := strings.Join(deny, "\n")
	if !strings.Contains(all, "[踢出]") || !strings.Contains(all, "198.51.100.10") {
		t.Fatalf("DELETE 成功后应记 [踢出]: %v", deny)
	}
}
