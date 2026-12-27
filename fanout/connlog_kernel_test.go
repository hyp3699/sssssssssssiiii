package main

// 连接日志 v1.8.9（三）：内核侧事件。sing-box 拒绝行解析（境外 / 省份 /
// 设备名额，带 ANSI 颜色与 journal short-iso 前缀）、入站 tag → 节点映射、
// 内核 nft log 行解析（IPv4/IPv6、TCP/UDP）、nft 规则生成（限速 log +
// counter、开关去除）、丢弃计数增量、文件跟随的截断/轮转、只看拒绝筛选。

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseKernelReject(t *testing.T) {
	cases := []struct {
		line string
		want kernelReject
	}{
		{ // journal short-iso 前缀 + ANSI 颜色
			"2026-12-26T20:44:01+0800 vps sing-box[812]: \x1b[31mERROR\x1b[0m [3456789012 0ms] outbound/bandwidth-limiter[limiter]: province gate rejected foreign source 8.8.8.8 on inbound vless-ws-7",
			kernelReject{kind: "foreign", ip: "8.8.8.8", inbound: "vless-ws-7"},
		},
		{
			"+0800 2026-12-26 20:44:02 \x1b[31mERROR\x1b[0m [1 0ms] outbound/bandwidth-limiter[x]: province gate rejected source 1.2.3.4 from 江苏 on inbound vmess-cdn (province not allowed)",
			kernelReject{kind: "province", ip: "1.2.3.4", province: "江苏", inbound: "vmess-cdn"},
		},
		{
			"2026-12-26T20:44:03+0800 vps sing-box[812]: ERROR [9 0ms] outbound/bandwidth-limiter[x]: province gate rejected source 2001:db8::5 from 广东 on inbound sni-443 (province not allowed)",
			kernelReject{kind: "province", ip: "2001:db8::5", province: "广东", inbound: "sni-443"},
		},
		{
			"ERROR ip limit exceeded on inbound vless-ws-7 (node total): source 5.6.7.8 would exceed 2 IPs",
			kernelReject{kind: "iplimit", scope: "node", inbound: "vless-ws-7", ip: "5.6.7.8", limit: 2},
		},
		{
			"ERROR ip limit exceeded on inbound vless-ws-7 (node total, user alice): source 5.6.7.9 would exceed 3 IPs",
			kernelReject{kind: "iplimit", scope: "node", inbound: "vless-ws-7", user: "alice", ip: "5.6.7.9", limit: 3},
		},
		{
			"\x1b[31mERROR\x1b[0m ip limit exceeded for user bob: source 9.9.9.9 would exceed 1 IPs",
			kernelReject{kind: "iplimit", scope: "user", user: "bob", ip: "9.9.9.9", limit: 1},
		},
	}
	for _, c := range cases {
		got, ok := parseKernelReject(c.line)
		if !ok || got != c.want {
			t.Fatalf("解析 %q\n得到 %+v ok=%v\n想要 %+v", c.line, got, ok, c.want)
		}
	}
	for _, l := range []string{
		"INFO [1 0ms] inbound/vless[vless-ws-7]: inbound connection from 1.2.3.4:5555",
		"ERROR province gate something else",
		"",
	} {
		if _, ok := parseKernelReject(l); ok {
			t.Fatalf("不该认成拒绝行: %q", l)
		}
	}
	if s := stripANSI("\x1b[1;31mERROR\x1b[0m x"); s != "ERROR x" {
		t.Fatalf("ANSI 未去干净: %q", s)
	}
	// 拼出来的行
	if l := kernelRejectLine(kernelReject{kind: "foreign", ip: "8.8.8.8", inbound: "a"}); !strings.Contains(l, "[拒绝] 来源 8.8.8.8（境外）") || !strings.Contains(l, "境外来源") {
		t.Fatalf("境外拒绝行: %s", l)
	}
	if l := kernelRejectLine(kernelReject{kind: "province", ip: "1.2.3.4", province: "江苏", inbound: "a"}); !strings.Contains(l, "（江苏）") || !strings.Contains(l, "省份不允许") {
		t.Fatalf("省份拒绝行: %s", l)
	}
	if l := kernelRejectLine(kernelReject{kind: "iplimit", scope: "node", ip: "1.2.3.4", limit: 2}); !strings.Contains(l, "设备/IP 名额已满（节点总上限 2 个 IP）") {
		t.Fatalf("名额拒绝行: %s", l)
	}
}

func TestKernelRejectFilesMapping(t *testing.T) {
	tags := map[string]string{"vless-ws-7": "vless-ws-7.json", "vless-ws-7-v6": "vless-ws-7.json", "trojan": "trojan-1.json"}
	if got := kernelRejectFiles(kernelReject{inbound: "vless-ws-7-v6"}, tags); len(got) != 1 || got[0] != "vless-ws-7.json" {
		t.Fatalf("tag → 文件: %v", got)
	}
	if got := kernelRejectFiles(kernelReject{inbound: "not-logged"}, tags); got != nil {
		t.Fatalf("没开日志的入站不记: %v", got)
	}
	if got := kernelRejectFiles(kernelReject{inbound: "trojan"}, nil); got != nil {
		t.Fatalf("没有节点开日志时不记: %v", got)
	}
	old := connLogUserFiles
	defer func() { connLogUserFiles = old }()
	connLogUserFiles = func(name string) []string {
		if name == "bob" {
			return []string{"trojan-1.json", "other.json", "vless-ws-7.json"}
		}
		return nil
	}
	got := kernelRejectFiles(kernelReject{kind: "iplimit", scope: "user", user: "bob"}, tags)
	if strings.Join(got, ",") != "trojan-1.json,vless-ws-7.json" {
		t.Fatalf("用户级名额拒绝记到该用户所在且开了日志的节点: %v", got)
	}
}

func TestHandleSingboxLogLineWritesAndThrottles(t *testing.T) {
	_, _ = setupConnLogTest(t)
	connLogRejectSeen = connLogDedupeMap{}
	setConnLogNodeTags(map[string]string{"vless-ws-7": "vless-ws-7.json"})
	defer setConnLogNodeTags(nil)
	now := time.Now()
	line := "2026-12-26T20:44:01+0800 vps sing-box[812]: \x1b[31mERROR\x1b[0m [1 0ms] outbound/bandwidth-limiter[l]: province gate rejected foreign source 8.8.4.4 on inbound vless-ws-7"
	handleSingboxLogLine(line, now)
	handleSingboxLogLine(line, now.Add(30*time.Second)) // 1 分钟内同一 IP：只记一次
	handleSingboxLogLine(line, now.Add(61*time.Second))
	handleSingboxLogLine("INFO something unrelated", now)
	path, _ := connLogNodePath("vless-ws-7.json")
	lines, _, err := connLogTail(connLogDenyPath(path), 50, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "[拒绝] 来源 8.8.4.4（境外）") {
		t.Fatalf("拒绝行应记 2 条（1 分钟节流）: %v", lines)
	}
	// 拒绝行单独存 .deny.log，正常日志里没有
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("拒绝行不该写进正常连接日志: %v", err)
	}
}

func TestSingboxLogConfWarn(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	if w := singboxLogLevelWarn(readSingboxLogConf(lp.ConfDir)); w != "" {
		t.Fatalf("没有 log 段不该警告: %s", w)
	}
	_ = os.WriteFile(filepath.Join(lp.ConfDir, "00-log.json"), []byte(`{"log":{"level":"panic","timestamp":true}}`), 0600)
	if w := singboxLogLevelWarn(readSingboxLogConf(lp.ConfDir)); !strings.Contains(w, "panic") {
		t.Fatalf("panic 级别应警告: %q", w)
	}
	_ = os.WriteFile(filepath.Join(lp.ConfDir, "01-log.json"), []byte(`{"log":{"level":"info","disabled":true,"output":"/var/log/sb.log"}}`), 0600)
	c := readSingboxLogConf(lp.ConfDir)
	if !c.Disabled || c.Level != "info" || c.Output != "/var/log/sb.log" {
		t.Fatalf("log 段合并: %+v", c)
	}
	if w := singboxLogLevelWarn(c); !strings.Contains(w, "disabled") {
		t.Fatalf("disabled 应警告: %q", w)
	}
	if src := connLogSingboxSource(); src.mode != "none" || src.warn == "" {
		t.Fatalf("日志关闭时不跟随且警告: %+v", src)
	}
	_ = os.WriteFile(filepath.Join(lp.ConfDir, "01-log.json"), []byte(`{"log":{"level":"error","output":"/var/log/sb.log"}}`), 0600)
	if src := connLogSingboxSource(); src.mode != "file" || src.path != "/var/log/sb.log" || src.warn != "" {
		t.Fatalf("log.output 文件优先: %+v", src)
	}
	_ = os.Remove(filepath.Join(lp.ConfDir, "01-log.json"))
	_ = os.Remove(filepath.Join(lp.ConfDir, "00-log.json"))
	old := detectServiceForLog
	defer func() { detectServiceForLog = old }()
	detectServiceForLog = func(string) string { return "systemd" }
	if src := connLogSingboxSource(); src.mode != "journal" || src.unit != singbox.Service {
		t.Fatalf("systemd 跟 journal: %+v", src)
	}
	detectServiceForLog = func(string) string { return "openrc" }
	if src := connLogSingboxSource(); src.mode != "none" || !strings.Contains(src.note, "OpenRC") {
		t.Fatalf("OpenRC 无日志文件明说不支持: %+v", src)
	}
}

func TestParseKmsgLine(t *testing.T) {
	ev, ok := parseKmsgLine("4,1234,98765432,-;fanout-pc-443 IN=eth0 OUT= MAC=00:16:3e:aa:bb:cc SRC=1.2.3.4 DST=10.0.0.5 LEN=60 TOS=0x00 PREC=0x00 TTL=50 ID=1 DF PROTO=TCP SPT=51234 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0")
	if !ok || ev.kind != "new" || ev.port != 443 || ev.src != "1.2.3.4" || ev.proto != "tcp" || ev.sport != "51234" || ev.dst != "10.0.0.5" {
		t.Fatalf("IPv4 TCP 新连接: %+v %v", ev, ok)
	}
	ev, ok = parseKmsgLine("fanout-pd-8443 IN=eth0 OUT= MAC=00 SRC=2001:0db8:0000:0000:0000:0000:0000:0009 DST=2001:db8::1 LEN=80 TC=0 HOPLIMIT=55 FLOWLBL=0 PROTO=UDP SPT=40000 DPT=8443 LEN=40")
	if !ok || ev.kind != "drop" || ev.port != 8443 || ev.src != "2001:db8::9" || ev.proto != "udp" || ev.sport != "40000" {
		t.Fatalf("IPv6 UDP 丢弃（journalctl -k 格式）: %+v %v", ev, ok)
	}
	for _, l := range []string{
		"6,1,2,-;some other kernel message",
		"fanout-px-443 SRC=1.2.3.4",
		"fanout-pc-443 SRC=bad PROTO=TCP",
		"fanout-pc-443 SRC=1.2.3.4 PROTO=TCP SPT=1 DPT=444",
		"fanout-pc-99999 SRC=1.2.3.4",
	} {
		if _, ok := parseKmsgLine(l); ok {
			t.Fatalf("不该认: %q", l)
		}
	}
	if l := kmsgEventLine(kmsgEvent{kind: "drop", src: "8.8.8.8", sport: "5", proto: "tcp", port: 443}); l != "[丢弃-地区] TCP 来源 8.8.8.8:5（境外）" && !strings.HasPrefix(l, "[丢弃-地区] TCP 来源 8.8.8.8:5（") {
		t.Fatalf("丢弃行: %s", l)
	}
	if l := kmsgEventLine(kmsgEvent{kind: "new", src: "2001:db8::9", sport: "40000", proto: "udp", port: 443}); !strings.HasPrefix(l, "[新连接] UDP 来源 [2001:db8::9]:40000（") {
		t.Fatalf("新连接行: %s", l)
	}
}

func TestHandleKmsgLineWritesPortLog(t *testing.T) {
	_, _ = setupConnLogTest(t)
	connLogPortKernelSeen = connLogDedupeMap{}
	connLogPortsOn.Store(map[int]bool{443: true})
	defer connLogPortsOn.Store(map[int]bool{})
	now := time.Now()
	drop := "4,1,2,-;fanout-pd-443 IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 PROTO=TCP SPT=40001 DPT=443 SYN"
	handleKmsgLine(drop, now)
	handleKmsgLine(drop, now.Add(time.Second)) // SYN 重传：30 秒内同一来源端口只记一次
	handleKmsgLine("4,1,2,-;fanout-pc-443 IN=eth0 OUT= SRC=192.168.1.7 DST=10.0.0.5 PROTO=UDP SPT=5353 DPT=443", now)
	handleKmsgLine("4,1,2,-;fanout-pc-80 IN=eth0 OUT= SRC=192.168.1.7 DST=10.0.0.5 PROTO=TCP SPT=1 DPT=80", now) // 没开日志
	lines, _, _ := connLogTail(connLogPortPath(443), 50, "")
	deny, _, _ := connLogTail(connLogDenyPath(connLogPortPath(443)), 50, "")
	if len(lines) != 1 || len(deny) != 1 || !strings.Contains(lines[0], "[新连接]") || !strings.Contains(deny[0], "[丢弃-地区]") {
		t.Fatalf("新连接进正常日志、丢弃进 .deny.log: %v / %v", lines, deny)
	}
	lines = append(lines, deny...)
	all := strings.Join(lines, "\n")
	if len(lines) != 2 || !strings.Contains(all, "[丢弃-地区] TCP 来源 203.0.113.9:40001") || !strings.Contains(all, "[新连接] UDP 来源 192.168.1.7:5353（内网/回环）") {
		t.Fatalf("端口内核日志行: %v", lines)
	}
	if _, err := os.Stat(connLogPortPath(80)); err == nil {
		t.Fatal("没开日志的端口不该写")
	}
}

func TestPortProvNftLogRules(t *testing.T) {
	base := portProvNFTEnablePlan{port: 443, v4: []string{"1.0.0.0/24"}, v6: []string{"240e::/20"}, set4Exists: true, set6Exists: true, chainExists: true,
		deleteHandles: []string{"7"}}
	off := buildPortProvNFTEnableScript(base)
	if strings.Contains(off, "log prefix") || strings.Contains(off, "counter") || strings.Count(off, "add rule ") != 4 {
		t.Fatalf("没开日志：4 条纯 drop:\n%s", off)
	}
	on := base
	on.logOn = true
	sc := buildPortProvNFTEnableScript(on)
	if strings.Count(sc, "add rule ") != 8 || strings.Count(sc, `log prefix "fanout-pd-443 " level info`) != 4 ||
		strings.Count(sc, "counter drop") != 4 || strings.Count(sc, "limit rate 20/second burst 40 packets") != 4 {
		t.Fatalf("开日志：4 条限速 log + 4 条 counter drop:\n%s", sc)
	}
	logRule := `add rule inet filter fanout_prov_input iifname != "lo" ip saddr != @prov_v4_443 tcp dport 443 limit rate 20/second burst 40 packets log prefix "fanout-pd-443 " level info comment "fanout_prov_443"`
	dropRule := `add rule inet filter fanout_prov_input iifname != "lo" ip saddr != @prov_v4_443 tcp dport 443 counter drop comment "fanout_prov_443"`
	if i, j := strings.Index(sc, logRule), strings.Index(sc, dropRule); i < 0 || j < 0 || i > j {
		t.Fatalf("log 规则必须紧挨在 drop 之前:\n%s", sc)
	}
	if !strings.Contains(sc, "delete rule inet filter fanout_prov_input handle 7") || !strings.Contains(sc, "flush set inet filter prov_v4_443") {
		t.Fatalf("完整重建要删旧规则、重填集合:\n%s", sc)
	}
	ro := on
	ro.rulesOnly = true
	rsc := buildPortProvNFTEnableScript(ro)
	if strings.Contains(rsc, "flush set") || strings.Contains(rsc, "add element") || strings.Count(rsc, "add rule ") != 8 {
		t.Fatalf("只重建规则不碰集合:\n%s", rsc)
	}
	// 关日志：rulesOnly 去掉 log/counter
	ro.logOn = false
	if s := buildPortProvNFTEnableScript(ro); strings.Contains(s, "log prefix") || strings.Count(s, "add rule ") != 4 {
		t.Fatalf("关日志后去掉 log 规则:\n%s", s)
	}
	// 内核核对
	listOn := strings.Join([]string{
		`iifname != "lo" ip saddr != @prov_v4_443 tcp dport 443 limit rate 20/second burst 40 packets log prefix "fanout-pd-443 " level info comment "fanout_prov_443" # handle 1`,
		`iifname != "lo" ip saddr != @prov_v4_443 tcp dport 443 counter packets 10 bytes 600 drop comment "fanout_prov_443" # handle 2`,
		`iifname != "lo" ip saddr != @prov_v4_443 udp dport 443 limit rate 20/second burst 40 packets log prefix "fanout-pd-443 " level info comment "fanout_prov_443" # handle 3`,
		`iifname != "lo" ip saddr != @prov_v4_443 udp dport 443 counter packets 5 bytes 300 drop comment "fanout_prov_443" # handle 4`,
		`iifname != "lo" ip6 saddr != @prov_v6_443 tcp dport 443 limit rate 20/second burst 40 packets log prefix "fanout-pd-443 " level info comment "fanout_prov_443" # handle 5`,
		`iifname != "lo" ip6 saddr != @prov_v6_443 tcp dport 443 counter packets 1 bytes 80 drop comment "fanout_prov_443" # handle 6`,
		`iifname != "lo" ip6 saddr != @prov_v6_443 udp dport 443 limit rate 20/second burst 40 packets log prefix "fanout-pd-443 " level info comment "fanout_prov_443" # handle 7`,
		`iifname != "lo" ip6 saddr != @prov_v6_443 udp dport 443 counter packets 0 bytes 0 drop comment "fanout_prov_443" # handle 8`,
		`iifname != "lo" ip saddr != @prov_v4_4431 tcp dport 4431 counter packets 99 bytes 1 drop comment "fanout_prov_4431" # handle 9`,
	}, "\n")
	lines := portProvLinesOf(listOn, 443)
	if !portProvRulesMatch(lines, true) || portProvRulesMatch(lines, false) {
		t.Fatal("8 条（log+counter）应与开日志一致、与关日志不一致")
	}
	if c := parsePortProvDropCounters(listOn, []int{443, 4431}); c[443] != 16 || c[4431] != 99 {
		t.Fatalf("drop 计数: %v", c)
	}
	offLines := []string{
		`iifname != "lo" ip saddr != @prov_v4_443 tcp dport 443 drop comment "fanout_prov_443" # handle 1`,
		`iifname != "lo" ip saddr != @prov_v4_443 udp dport 443 drop comment "fanout_prov_443" # handle 2`,
		`iifname != "lo" ip6 saddr != @prov_v6_443 tcp dport 443 drop comment "fanout_prov_443" # handle 3`,
		`iifname != "lo" ip6 saddr != @prov_v6_443 udp dport 443 drop comment "fanout_prov_443" # handle 4`,
	}
	if !portProvRulesMatch(offLines, false) || portProvRulesMatch(offLines, true) {
		t.Fatal("4 条纯 drop 应与关日志一致")
	}
}

func TestConnLogNftChainScript(t *testing.T) {
	sc := buildConnLogNftScript([]int{443, 8443}, false)
	for _, want := range []string{
		"add chain inet filter fanout_connlog_input { type filter hook input priority 10; policy accept; }\n",
		"flush chain inet filter fanout_connlog_input\n",
		`add rule inet filter fanout_connlog_input iifname != "lo" ct state new tcp dport 443 limit rate 20/second burst 40 packets log prefix "fanout-pc-443 " level info comment "fanout_pc_443"`,
		`add rule inet filter fanout_connlog_input iifname != "lo" ct state new udp dport 8443 limit rate 20/second burst 40 packets log prefix "fanout-pc-8443 " level info comment "fanout_pc_8443"`,
	} {
		if !strings.Contains(sc, want) {
			t.Fatalf("新连接日志链脚本缺 %q:\n%s", want, sc)
		}
	}
	if strings.Contains(sc, "accept") && !strings.Contains(sc, "policy accept") || strings.Contains(sc, " drop") {
		t.Fatalf("新连接日志链只 log，不改放行/拦截:\n%s", sc)
	}
	if s := buildConnLogNftScript([]int{443}, true); strings.Contains(s, "add chain") {
		t.Fatalf("链已在不重建:\n%s", s)
	}
	if s := buildConnLogNftScript(nil, true); s != "flush chain inet filter fanout_connlog_input\ndelete chain inet filter fanout_connlog_input\n" {
		t.Fatalf("没有端口开日志删整条链:\n%s", s)
	}
	if s := buildConnLogNftScript(nil, false); s != "" {
		t.Fatalf("链不在也没端口：什么都不做: %q", s)
	}
	listing := "table inet filter {\n\tchain fanout_connlog_input {\n" +
		"\t\tiifname != \"lo\" ct state new tcp dport 443 limit rate 20/second burst 40 packets log prefix \"fanout-pc-443 \" level info comment \"fanout_pc_443\" # handle 3\n" +
		"\t\tiifname != \"lo\" ct state new udp dport 443 limit rate 20/second burst 40 packets log prefix \"fanout-pc-443 \" level info comment \"fanout_pc_443\" # handle 4\n\t}\n}\n"
	if !connLogNftMatches(listing, []int{443}) {
		t.Fatal("一致时不重建")
	}
	if connLogNftMatches(listing, []int{443, 80}) || connLogNftMatches(listing, nil) {
		t.Fatal("端口集合变了要重建")
	}
}

func TestPortConnLogToggleNft(t *testing.T) {
	lp, fake := setupConnLogTest(t)
	_ = lp
	fake.out["nft list chain inet filter script_input"] = "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft list ruleset"] = "table inet filter {\n}\n"
	if err := setPortProvinceState(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	scripts, restore := captureNftApply(t, fake)
	defer restore()
	warn, err := setPortConnLog(443, true)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*scripts, "\n---\n")
	if !strings.Contains(joined, `ct state new tcp dport 443`) || !strings.Contains(joined, `log prefix "fanout-pc-443 "`) {
		t.Fatalf("开日志应加新连接 log 规则（warn=%q）:\n%s", warn, joined)
	}
	if !strings.Contains(joined, `log prefix "fanout-pd-443 "`) || !strings.Contains(joined, "counter drop") || strings.Contains(joined, "add element") {
		t.Fatalf("有地区限制：只重建规则加限速 log 与 counter:\n%s", joined)
	}
	*scripts = nil
	if _, err := setPortConnLog(443, false); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(*scripts, "\n---\n")
	if !strings.Contains(joined, "delete chain inet filter fanout_connlog_input") {
		t.Fatalf("没有端口开日志时删新连接日志链:\n%s", joined)
	}
	if strings.Contains(joined, "log prefix") || !strings.Contains(joined, `tcp dport 443 drop comment "fanout_prov_443"`) {
		t.Fatalf("关日志后地区限制回到纯 drop:\n%s", joined)
	}
	// 关掉地区限制、日志开着：新连接规则还在（只是没有 drop/log 规则）
	_ = setPortProvinceState(443, nil)
	*scripts = nil
	if _, err := setPortConnLog(443, true); err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(*scripts, "\n---\n")
	if !strings.Contains(joined, `log prefix "fanout-pc-443 "`) || strings.Contains(joined, "fanout-pd-443") {
		t.Fatalf("无地区限制只加新连接规则:\n%s", joined)
	}
}

func TestPortConnLogNoNftDegrades(t *testing.T) {
	_, fake := setupConnLogTest(t)
	fake.out["nft list chain inet filter script_input"] = "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	if _, err := setPortConnLog(443, true); err != nil {
		t.Fatal(err)
	}
	old := cmdAvailable
	defer func() { cmdAvailable = old }()
	cmdAvailable = func(n string) bool { return n != "nft" }
	if err := reconcileConnLogNft(); err == nil {
		t.Fatal("有端口开日志但没有 nft：对账要报错")
	}
	st := connLogPortKernelStatus(443)
	if n, _ := st["note"].(string); !strings.Contains(n, "没有 nft") || st["nft"] != false {
		t.Fatalf("接口说明没有 nft: %v", st)
	}
	if connLogPortNftActive() {
		t.Fatal("没有 nft 时新连接日志不算生效（轮询照常记连接）")
	}
	// 没有 nft 也能关
	if _, err := setPortConnLog(443, false); err != nil {
		t.Fatal(err)
	}
	if err := reconcileConnLogNft(); err != nil {
		t.Fatalf("没有端口开日志、没有 nft：什么都不做: %v", err)
	}
}

func TestConnLogDropDeltaLines(t *testing.T) {
	connLogDropCounters.last = nil
	if l := connLogDropDeltaLines(map[int]uint64{443: 10}, time.Minute); len(l) != 0 {
		t.Fatalf("首轮只记基线: %v", l)
	}
	l := connLogDropDeltaLines(map[int]uint64{443: 25}, time.Minute)
	if !strings.Contains(l[443], "[丢弃统计] 近 60 秒地区限制丢弃 15 个包") {
		t.Fatalf("增量行: %v", l)
	}
	if l := connLogDropDeltaLines(map[int]uint64{443: 25}, time.Minute); len(l) != 0 {
		t.Fatalf("无增量不记: %v", l)
	}
	if l := connLogDropDeltaLines(map[int]uint64{443: 4}, time.Minute); !strings.Contains(l[443], "丢弃 4 个包") {
		t.Fatalf("计数器重置按本轮值: %v", l)
	}
	connLogDropCounters.last = nil
}

func TestConnLogPortQuietNew(t *testing.T) {
	_, _ = setupConnLogTest(t)
	ports := map[int]bool{443: true}
	now := time.Now()
	a := portConn{proto: "tcp", ip: "1.2.3.4", sport: "1000", port: 443}
	b := portConn{proto: "tcp", ip: "1.2.3.5", sport: "1001", port: 443}
	out := connLogPortLines([]portConn{a}, ports, portConnReadOK{true, true, true}, true, now)
	if len(out[443]) != 1 || !strings.Contains(out[443][0], "[在线]") {
		t.Fatalf("刚开启仍记在线快照: %v", out)
	}
	out = connLogPortLines([]portConn{a, b}, ports, portConnReadOK{true, true, true}, true, now.Add(5*time.Second))
	if len(out[443]) != 0 {
		t.Fatalf("nft 新连接日志生效时轮询不再重复记连接: %v", out)
	}
	out = connLogPortLines(nil, ports, portConnReadOK{true, true, true}, true, now.Add(10*time.Second))
	if len(out[443]) != 2 || !strings.Contains(strings.Join(out[443], "\n"), "[断开]") {
		t.Fatalf("断开照记: %v", out)
	}
}

func TestReadBoundedLine(t *testing.T) {
	long := strings.Repeat("a", 10000)
	r := bufio.NewReaderSize(strings.NewReader(long+"\nshort\nlast"), 16)
	l, err := readBoundedLine(r, 100)
	if err != nil || len(l) != 100 {
		t.Fatalf("超长行截断: %d %v", len(l), err)
	}
	if l, _ := readBoundedLine(r, 100); l != "short" {
		t.Fatalf("下一行: %q", l)
	}
	if l, err := readBoundedLine(r, 100); l != "last" || err != nil {
		t.Fatalf("末行无换行: %q %v", l, err)
	}
}

func TestConnLogTailFileRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sb.log")
	_ = os.WriteFile(path, []byte("old line before start\n"), 0644)
	got := make(chan string, 16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go connLogTailFile(ctx, path, func(l string) { got <- l })
	time.Sleep(200 * time.Millisecond)
	wait := func(want string) {
		t.Helper()
		select {
		case l := <-got:
			if l != want {
				t.Fatalf("想要 %q 得到 %q", want, l)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("等不到 %q", want)
		}
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	_, _ = f.WriteString("\x1b[31mERROR\x1b[0m line1\n")
	f.Close()
	wait("\x1b[31mERROR\x1b[0m line1")
	// 截断
	_ = os.WriteFile(path, []byte("after truncate\n"), 0644)
	wait("after truncate")
	// 轮转：改名后新建
	_ = os.Rename(path, path+".1")
	_ = os.WriteFile(path, []byte("rotated new\n"), 0644)
	wait("rotated new")
}

func TestConnLogReadKmsgFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kmsg")
	_ = os.WriteFile(path, []byte("6,1,1,-;fanout-pc-443 SRC=1.1.1.1 PROTO=TCP SPT=1 DPT=443\n"), 0644)
	got := make(chan string, 4)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- connLogReadKmsg(ctx, path, func(l string) { got <- l }) }()
	select {
	case l := <-got:
		t.Fatalf("SEEK_END 后不该读到旧消息: %q", l)
	case <-time.After(400 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("取消后正常退出: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("取消后读取协程没退出")
	}
	if err := connLogReadKmsg(context.Background(), filepath.Join(t.TempDir(), "nope"), func(string) {}); err == nil || !strings.Contains(err.Error(), "kmsg") {
		t.Fatalf("打不开要报 errKmsgOpen: %v", err)
	}
}
