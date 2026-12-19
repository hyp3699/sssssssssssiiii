package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 防火墙改版的回归测试：解析、放行/关闭、IP 模式切换、非法输入、监听端口。

// fakeNftChains 给假执行器装一套 nft 输出。
// scriptInput：不带 handle 的链输出；scriptInputA：带 handle 的同一条链；
// inputChain：input 链输出；ruleset：nft list ruleset 输出。
func fakeNftChains(t *testing.T, fake *fakeExec, scriptInput, scriptInputA, inputChain, ruleset string) {
	t.Helper()
	fake.out["nft list chain inet filter script_input"] = scriptInput
	fake.out["nft -a list chain inet filter script_input"] = scriptInputA
	fake.out["nft list chain inet filter input"] = inputChain
	fake.out["nft -a list chain inet filter input"] = inputChain
	fake.out["nft list ruleset"] = ruleset
}

const fwTestInputChain = "chain input {\n\ttype filter hook input priority filter; policy accept; \n\tjump script_input\n}\n"

const fwTestRuleset = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump script_input\n\t}\n\tchain script_input {\n\t}\n}\n"

func TestParseAllowedPortsAllModes(t *testing.T) {
	chain := "table inet filter {\n" +
		"\tchain script_input {\n" +
		"\t\ttcp dport 443 accept comment \"ScriptManaged\"\n" +
		"\t\tudp dport 443 accept comment \"ScriptManaged\"\n" +
		"\t\tip saddr 1.2.3.4 tcp dport 8443 accept comment \"ScriptManaged\"\n" +
		"\t\tip saddr 5.6.7.8 tcp dport 8443 accept comment \"ScriptManaged\"\n" +
		"\t\tip6 saddr 2001:db8::1 tcp dport 8443 accept comment \"ScriptManaged\"\n" +
		"\t\tip saddr @cf_ipv4 tcp dport 8444 accept comment \"ScriptManaged\"\n" +
		"\t\tip6 saddr @cf_ipv6 tcp dport 8444 accept comment \"ScriptManaged\"\n" +
		"\t\tip saddr @gcore_ipv4 udp dport 8444 accept comment \"ScriptManaged\"\n" +
		"\t\tmeta nfproto ipv4 tcp dport 8445 accept comment \"ScriptManaged\"\n" +
		"\t\tmeta nfproto ipv6 udp dport 8446 accept comment \"ScriptManaged\"\n" +
		"\t\ttcp dport 8447 drop\n" + // drop 规则不算放行
		"\t}\n}\n"
	got := parseAllowedPorts(chain)
	if len(got) != 5 {
		t.Fatalf("应该解析出 5 个端口，实际 %d: %+v", len(got), got)
	}
	byPort := map[int]allowedPort{}
	for _, p := range got {
		byPort[p.Port] = p
	}
	// 443：TCP+UDP 都不限制
	if p := byPort[443]; !p.TCP || !p.UDP || p.TCPIP.Mode != "none" || p.UDPIP.Mode != "none" {
		t.Errorf("443 应该 TCP+UDP 不限制: %+v", p)
	}
	// 8443：TCP 特定 IP（多个 IP 合并）
	if p := byPort[8443]; !p.TCP || p.UDP || p.TCPIP.Mode != "custom" {
		t.Errorf("8443 应该只有 TCP 特定 IP: %+v", p)
	} else {
		for _, ip := range []string{"1.2.3.4", "5.6.7.8", "2001:db8::1"} {
			if !strings.Contains(p.TCPIP.Detail, ip) {
				t.Errorf("8443 的 IP 列表缺 %s: %q", ip, p.TCPIP.Detail)
			}
		}
	}
	// 8444：TCP 是 Cloudflare（v4+v6 合并），UDP 是 Gcore IPv4
	if p := byPort[8444]; !p.TCP || !p.UDP {
		t.Errorf("8444 应该 TCP+UDP 都有: %+v", p)
	} else {
		if p.TCPIP.Mode != "cdn" || p.TCPIP.Detail != "Cloudflare" {
			t.Errorf("8444 TCP 应该是 Cloudflare: %+v", p.TCPIP)
		}
		if p.UDPIP.Mode != "cdn" || p.UDPIP.Detail != "Gcore IPv4" {
			t.Errorf("8444 UDP 应该是 Gcore IPv4: %+v", p.UDPIP)
		}
	}
	// 8445：仅 IPv4；8446：仅 IPv6
	if p := byPort[8445]; p.TCPIP.Mode != "ipv4" {
		t.Errorf("8445 应该仅 IPv4: %+v", p.TCPIP)
	}
	if p := byPort[8446]; p.UDPIP.Mode != "ipv6" {
		t.Errorf("8446 应该仅 IPv6: %+v", p.UDPIP)
	}
}

func TestParseAcceptRuleEdgeCases(t *testing.T) {
	// 不是 accept 的规则不要
	if _, _, _, _, ok := parseAcceptRule("\t\ttcp dport 80 drop"); ok {
		t.Error("drop 规则不该被解析成放行")
	}
	// 没有 dport 的行不要
	if _, _, _, _, ok := parseAcceptRule("\t\tct state established,related accept"); ok {
		t.Error("没有 dport 的行不该被解析")
	}
	// 删 80 不能误中 8080：解析要按词界取端口
	if port, _, _, _, ok := parseAcceptRule("\t\ttcp dport 8080 accept"); !ok || port != 8080 {
		t.Errorf("8080 解析不对: %d %v", port, ok)
	}
	// saddr 0.0.0.0/0 与 ::/0
	if _, _, mode, _, ok := parseAcceptRule("\t\tip saddr 0.0.0.0/0 tcp dport 80 accept"); !ok || mode.Mode != "ipv4" {
		t.Errorf("0.0.0.0/0 应该识别为仅 IPv4: %+v %v", mode, ok)
	}
	if _, _, mode, _, ok := parseAcceptRule("\t\tip6 saddr ::/0 udp dport 80 accept"); !ok || mode.Mode != "ipv6" {
		t.Errorf("::/0 应该识别为仅 IPv6: %+v %v", mode, ok)
	}
}

func TestBuildAllowSpecs(t *testing.T) {
	// 不限制
	specs, err := buildAllowSpecs(443, "tcp", "none", nil, nil)
	if err != nil || len(specs) != 1 || specs[0] != "tcp dport 443" {
		t.Errorf("不限制应该是一条规则: %v %v", specs, err)
	}
	// 特定 IP：v4 用 ip saddr，v6 用 ip6 saddr
	specs, err = buildAllowSpecs(443, "tcp", "custom", []string{"1.2.3.4", "2001:db8::1"}, nil)
	if err != nil || len(specs) != 2 {
		t.Fatalf("特定 IP 应该两条规则: %v %v", specs, err)
	}
	if specs[0] != "ip saddr 1.2.3.4 tcp dport 443" || specs[1] != "ip6 saddr 2001:db8::1 tcp dport 443" {
		t.Errorf("特定 IP 规则不对: %v", specs)
	}
	// 仅 IPv4 / 仅 IPv6
	specs, _ = buildAllowSpecs(443, "udp", "ipv4", nil, nil)
	if len(specs) != 1 || specs[0] != "meta nfproto ipv4 udp dport 443" {
		t.Errorf("仅 IPv4 规则不对: %v", specs)
	}
	// CDN：默认三家都选，每家两条（v4+v6）
	specs, err = buildAllowSpecs(443, "tcp", "cdn", nil, nil)
	if err != nil || len(specs) != 6 {
		t.Fatalf("CDN 默认应该 6 条规则: %v %v", specs, err)
	}
	if specs[0] != "ip saddr @cf_ipv4 tcp dport 443" || specs[1] != "ip6 saddr @cf_ipv6 tcp dport 443" {
		t.Errorf("CDN 规则不对: %v", specs)
	}
	// CDN 只选一家
	specs, _ = buildAllowSpecs(443, "tcp", "cdn", nil, []string{"gcore"})
	if len(specs) != 2 || specs[0] != "ip saddr @gcore_ipv4 tcp dport 443" {
		t.Errorf("CDN 只选 Gcore 应该两条: %v", specs)
	}
}

func TestValidateIPMode(t *testing.T) {
	if err := validateIPMode("custom", []string{"1.2.3.4", "10.0.0.0/8", "2001:db8::/32"}, nil); err != nil {
		t.Errorf("合法 IP 不该报错: %v", err)
	}
	if err := validateIPMode("custom", []string{"999.1.1.1"}, nil); err == nil {
		t.Error("非法 IP 应该报错")
	}
	if err := validateIPMode("custom", []string{"1.2.3.4/33"}, nil); err == nil {
		t.Error("前缀超限的 CIDR 应该报错")
	}
	if err := validateIPMode("cdn", nil, []string{"cloudflare", "aws"}); err != nil {
		t.Errorf("合法厂商不该报错: %v", err)
	}
	if err := validateIPMode("cdn", nil, []string{"nope"}); err == nil {
		t.Error("非法厂商应该报错")
	}
	if err := validateIPMode("bogus", nil, nil); err == nil {
		t.Error("非法模式应该报错")
	}
	if _, err := parseProtoList("bogus"); err == nil {
		t.Error("非法协议应该报错")
	}
}

// setupFwTest 准备防火墙测试：假 nft 输出 + nftables.conf 写到临时目录。
func setupFwTest(t *testing.T, scriptInput, scriptInputA string) (panelLayout, *fakeExec) {
	t.Helper()
	lp, fake := setupPanel(t)
	fakeNftChains(t, fake, scriptInput, scriptInputA, fwTestInputChain, fwTestRuleset)
	old := nftablesConfPath
	nftablesConfPath = filepath.Join(t.TempDir(), "nftables.conf")
	t.Cleanup(func() { nftablesConfPath = old })
	return lp, fake
}

func TestAllowPortIPAddsRules(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	if err := allowPortIP(8443, "both", "none", nil, nil); err != nil {
		t.Fatalf("放行失败: %v", err)
	}
	if !fake.has("nft add rule inet filter script_input tcp dport 8443 accept") {
		t.Error("应该放行 TCP 8443")
	}
	if !fake.has("nft add rule inet filter script_input udp dport 8443 accept") {
		t.Error("both 应该同时放行 UDP 8443")
	}
	// 持久化文件应该写出来：只有 inet filter 表，不写 flush ruleset
	blob, err := os.ReadFile(nftablesConfPath)
	if err != nil || !strings.Contains(string(blob), "table inet filter {") {
		t.Errorf("nftables.conf 没写好: %v %q", err, blob)
	}
	if strings.Contains(string(blob), "flush ruleset") {
		t.Errorf("nftables.conf 不该写 flush ruleset: %q", blob)
	}
}

func TestAllowPortIPSwitchModeNoDuplicate(t *testing.T) {
	// 原来 8443 TCP 是不限制的，现在改成特定 IP：旧规则要先删，新规则只写一条
	chain := "\t\ttcp dport 8443 accept comment \"ScriptManaged\"\n"
	chainA := "\t\ttcp dport 8443 accept comment \"ScriptManaged\" # handle 7\n"
	_, fake := setupFwTest(t, chain, chainA)
	if err := allowPortIP(8443, "tcp", "custom", []string{"1.2.3.4"}, nil); err != nil {
		t.Fatalf("改 IP 模式失败: %v", err)
	}
	if !fake.has("nft delete rule inet filter script_input handle 7") {
		t.Error("改模式前应该删掉旧规则 handle 7")
	}
	// 新规则只加一次
	n := 0
	for _, c := range fake.calls {
		if strings.HasPrefix(c, "nft add rule inet filter script_input ip saddr 1.2.3.4 tcp dport 8443 accept") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("特定 IP 规则应该只加一次，实际 %d 次: %v", n, fake.calls)
	}
	// 不限制的旧规则不能残留（删 handle 已覆盖）
	if fake.has("nft add rule inet filter script_input tcp dport 8443 accept comment") {
		t.Error("不应该再加一条不限制的规则")
	}
}

func TestClosePortProto(t *testing.T) {
	chain := "\t\ttcp dport 8443 accept comment \"ScriptManaged\"\n" +
		"\t\tudp dport 8443 accept comment \"ScriptManaged\"\n"
	chainA := "\t\ttcp dport 8443 accept comment \"ScriptManaged\" # handle 7\n" +
		"\t\tudp dport 8443 accept comment \"ScriptManaged\" # handle 8\n"
	_, fake := setupFwTest(t, chain, chainA)
	// 只关 TCP
	if err := closePortProto(8443, "tcp"); err != nil {
		t.Fatalf("关闭 TCP 失败: %v", err)
	}
	if !fake.has("nft delete rule inet filter script_input handle 7") {
		t.Error("应该删掉 TCP 规则 handle 7")
	}
	if fake.has("nft delete rule inet filter script_input handle 8") {
		t.Error("不应该删掉 UDP 规则 handle 8")
	}
}

// v1.5.23：端口管理“关闭放行”按钮一次关 TCP+UDP（proto both）。
func TestClosePortProtoBoth(t *testing.T) {
	chain := "\t\ttcp dport 8443 accept comment \"ScriptManaged\"\n" +
		"\t\tudp dport 8443 accept comment \"ScriptManaged\"\n"
	chainA := "\t\ttcp dport 8443 accept comment \"ScriptManaged\" # handle 7\n" +
		"\t\tudp dport 8443 accept comment \"ScriptManaged\" # handle 8\n"
	_, fake := setupFwTest(t, chain, chainA)
	if err := closePortProto(8443, "both"); err != nil {
		t.Fatalf("关闭 TCP+UDP 失败: %v", err)
	}
	if !fake.has("nft delete rule inet filter script_input handle 7") {
		t.Error("both 应该删掉 TCP 规则 handle 7")
	}
	if !fake.has("nft delete rule inet filter script_input handle 8") {
		t.Error("both 应该删掉 UDP 规则 handle 8")
	}
}

func TestAllowPortIPInvalidInput(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	if err := allowPortIP(0, "both", "none", nil, nil); err == nil {
		t.Error("端口 0 应该拒绝")
	}
	if err := allowPortIP(70000, "both", "none", nil, nil); err == nil {
		t.Error("端口 70000 应该拒绝")
	}
	if err := allowPortIP(443, "bogus", "none", nil, nil); err == nil {
		t.Error("非法协议应该拒绝")
	}
	if err := allowPortIP(443, "tcp", "custom", []string{"999.1.1.1"}, nil); err == nil {
		t.Error("非法 IP 应该拒绝")
	}
	if err := allowPortIP(443, "tcp", "bogus", nil, nil); err == nil {
		t.Error("非法 IP 模式应该拒绝")
	}
	// 非法输入不该动 nft
	for _, c := range fake.calls {
		if strings.HasPrefix(c, "nft add rule") || strings.HasPrefix(c, "nft delete rule") {
			t.Errorf("非法输入不该写规则，却执行了: %s", c)
		}
	}
}

func TestAllowPortIPCDNEmptySetRejected(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	// 6 个集合都在但是空的
	for _, set := range []string{"cf_ipv4", "cf_ipv6", "gcore_ipv4", "gcore_ipv6", "aws_ipv4", "aws_ipv6"} {
		fake.out["nft list set inet filter "+set] = "table inet filter {\n\tset " + set + " {\n\t\ttype ipv4_addr\n\t\telements = { }\n\t}\n}\n"
	}
	err := allowPortIP(8443, "tcp", "cdn", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "CDN IP") {
		t.Errorf("CDN 集合为空时应该明确拒绝，实际: %v", err)
	}
	for _, c := range fake.calls {
		if strings.HasPrefix(c, "nft add rule") {
			t.Errorf("CDN 为空时不该写规则，却执行了: %s", c)
		}
	}
}

func TestCDNSetsStatus(t *testing.T) {
	_, fake := setupPanel(t)
	fake.out["nft list set inet filter cf_ipv4"] = "table inet filter {\n\tset cf_ipv4 {\n\t\ttype ipv4_addr\n\t\telements = { 1.1.1.0/24, 2.2.2.0/24 }\n\t}\n}\n"
	fake.out["nft list set inet filter cf_ipv6"] = "table inet filter {\n\tset cf_ipv6 {\n\t\ttype ipv6_addr\n\t\telements = { 2001:db8::/32 }\n\t}\n}\n"
	for _, set := range []string{"gcore_ipv4", "gcore_ipv6", "aws_ipv4", "aws_ipv6"} {
		fake.out["nft list set inet filter "+set] = "table inet filter {\n\tset " + set + " {\n\t\telements = { 9.9.9.9 }\n\t}\n}\n"
	}
	st := cdnSetsStatus()
	if !st.Ready || st.Total != 7 {
		t.Errorf("CDN 状态不对: %+v", st)
	}
	if st.Sets["cf_ipv4"] != 2 || st.Sets["cf_ipv6"] != 1 {
		t.Errorf("集合计数不对: %+v", st.Sets)
	}
}

func TestListeningUnallowed(t *testing.T) {
	lp, fake := setupFwTest(t,
		"\t\ttcp dport 443 accept comment \"ScriptManaged\"\n",
		"\t\ttcp dport 443 accept comment \"ScriptManaged\" # handle 5\n")
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	// ss：443 TCP 已监听（已放行，不该出现）、8443 TCP+UDP 监听、53 UDP 监听；
	// sing-box 入站 vless-ws 端口 23457 TCP（不在 ss 里，也要列出）。
	fake.out["ss -lntu"] = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n" +
		"tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n" +
		"tcp LISTEN 0 4096 [::]:8443 [::]:*\n" +
		"udp UNCONN 0 0 0.0.0.0:8443 0.0.0.0:*\n" +
		"udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n"
	list, ssOK := listeningUnallowed()
	if !ssOK {
		t.Error("ss 应该可用")
	}
	byPort := map[int]listeningPort{}
	for _, p := range list {
		byPort[p.Port] = p
	}
	if _, ok := byPort[443]; ok {
		t.Error("443 已放行，不该出现在未放行列表")
	}
	if p, ok := byPort[8443]; !ok || !p.TCP || !p.UDP {
		t.Errorf("8443 应该 TCP+UDP 都未放行: %+v", p)
	}
	if p, ok := byPort[53]; !ok || !p.UDP || p.TCP {
		t.Errorf("53 应该只有 UDP: %+v", p)
	}
	if p, ok := byPort[23457]; !ok || !p.TCP || p.Source != "sing-box" || p.Tag != "vless-ws-1" {
		t.Errorf("sing-box 入站 23457 应该列出: %+v", p)
	}
}

// TestSSHPortExcluded：SSH 端口不出现在已放行列表与未放行列表里。
// sshd 在 ss 里监听 22，sshd_config 里写了 Port 2222（注释掉的 #Port 22 不算）。
func TestSSHPortExcluded(t *testing.T) {
	lp, fake := setupFwTest(t,
		"\t\ttcp dport 22 accept comment \"ScriptManaged\"\n"+
			"\t\ttcp dport 2222 accept comment \"ScriptManaged\"\n"+
			"\t\ttcp dport 443 accept comment \"ScriptManaged\"\n",
		"\t\ttcp dport 22 accept comment \"ScriptManaged\" # handle 5\n")
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	oldConf := sshdConfigPath
	sshdConfigPath = filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(sshdConfigPath, []byte("#Port 22\nPort 2222\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sshdConfigPath = oldConf })
	fake.out["ss -lntup"] = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\n" +
		"tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:((\"sing-box\",pid=200,fd=5))\n" +
		"tcp LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=100,fd=4))\n"
	allowed := listAllowedPorts()
	byPort := map[int]allowedPort{}
	for _, p := range allowed {
		byPort[p.Port] = p
	}
	if _, ok := byPort[22]; ok {
		t.Error("SSH 端口 22 不该出现在已放行列表")
	}
	if _, ok := byPort[2222]; ok {
		t.Error("sshd_config 里的 SSH 端口 2222 不该出现在已放行列表")
	}
	if p, ok := byPort[443]; !ok {
		t.Error("443 应该在已放行列表")
	} else if p.Process != "sing-box" {
		t.Errorf("443 的监听程序应该是 sing-box，实际 %q", p.Process)
	}
	list, _ := listeningUnallowed()
	for _, p := range list {
		if p.Port == 22 || p.Port == 2222 {
			t.Errorf("SSH 端口 %d 不该出现在未放行列表", p.Port)
		}
	}
}

// TestListeningProcess：每行端口带上监听程序名；只在 sing-box 入站里出现时填 sing-box；
// ss 没给进程信息时填空，不报错。
func TestListeningProcess(t *testing.T) {
	lp, fake := setupFwTest(t,
		"\t\ttcp dport 443 accept comment \"ScriptManaged\"\n",
		"\t\ttcp dport 443 accept comment \"ScriptManaged\" # handle 5\n")
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	oldConf := sshdConfigPath
	sshdConfigPath = filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(sshdConfigPath, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sshdConfigPath = oldConf })
	fake.out["ss -lntup"] = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:((\"sing-box\",pid=100,fd=5))\n" +
		"udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"systemd-resolve\",pid=200,fd=6))\n" +
		"tcp LISTEN 0 4096 0.0.0.0:9999 0.0.0.0:*\n"
	list, _ := listeningUnallowed()
	byPort := map[int]listeningPort{}
	for _, p := range list {
		byPort[p.Port] = p
	}
	if p, ok := byPort[8443]; !ok || p.Process != "sing-box" {
		t.Errorf("8443 的监听程序应该是 sing-box，实际 %+v", p)
	}
	if p, ok := byPort[53]; !ok || p.Process != "systemd-resolve" {
		t.Errorf("53 的监听程序应该是 systemd-resolve，实际 %+v", p)
	}
	if p, ok := byPort[9999]; !ok || p.Process != "" {
		t.Errorf("ss 没给进程信息时 Process 应该为空，实际 %+v", p)
	}
	if p, ok := byPort[23457]; !ok || p.Process != "sing-box" || p.Source != "sing-box" {
		t.Errorf("只在 sing-box 入站里出现的 23457 监听程序应该是 sing-box，实际 %+v", p)
	}
}

// TestCloseSSHRejected：关闭 SSH 端口直接拒绝，不动规则。
func TestCloseSSHRejected(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	oldConf := sshdConfigPath
	sshdConfigPath = filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(sshdConfigPath, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sshdConfigPath = oldConf })
	fake.out["ss -lntup"] = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
		"tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=100,fd=3))\n"
	if err := closePortProto(22, "both"); err == nil || !strings.Contains(err.Error(), "SSH") {
		t.Errorf("关闭 SSH 端口应该明确拒绝，实际: %v", err)
	}
	if fake.has("nft delete rule") {
		t.Error("拒绝关闭 SSH 端口时不该删任何规则")
	}
	if err := closePortProto(443, "both"); err != nil {
		t.Errorf("关闭普通端口不该被 SSH 保护拦住，实际: %v", err)
	}
}

// TestExtractFilterTableOnlyKeepsFilter：持久化只写 inet filter 表，
// 不写 flush ruleset、不带 Docker / fail2ban 的表。
func TestExtractFilterTableOnlyKeepsFilter(t *testing.T) {
	ruleset := "table inet filter {\n" +
		"\tset cf_ipv4 {\n" +
		"\t\ttype ipv4_addr\n" +
		"\t\tflags interval\n" +
		"\t\telements = { 1.2.3.0/24, 5.6.7.8 }\n" +
		"\t}\n" +
		"\tchain input {\n" +
		"\t\ttype filter hook input priority filter; policy accept;\n" +
		"\t\tjump script_input\n" +
		"\t}\n" +
		"\tchain script_input {\n" +
		"\t\ttcp dport 443 accept comment \"ScriptManaged\"\n" +
		"\t}\n" +
		"}\n" +
		"table ip filter {\n" +
		"\tchain DOCKER {\n" +
		"\t}\n" +
		"}\n" +
		"table ip nat {\n" +
		"\tchain DOCKER {\n" +
		"\t}\n" +
		"}\n" +
		"table inet f2b-table {\n" +
		"\tchain f2b {\n" +
		"\t}\n" +
		"}\n"
	got := extractFilterTable(ruleset)
	if strings.Contains(got, "flush ruleset") {
		t.Errorf("不该写 flush ruleset: %s", got)
	}
	if strings.Contains(got, "table ip") || strings.Contains(got, "f2b-table") || strings.Contains(got, "DOCKER") {
		t.Errorf("Docker / fail2ban 的表不该写进去: %s", got)
	}
	for _, want := range []string{"table inet filter {", "set cf_ipv4 {", "elements = { 1.2.3.0/24, 5.6.7.8 }",
		"chain script_input {", `tcp dport 443 accept comment "ScriptManaged"`} {
		if !strings.Contains(got, want) {
			t.Errorf("filter 表内容缺 %q: %s", want, got)
		}
	}
	if strings.Count(got, "{") != strings.Count(got, "}") {
		t.Errorf("花括号不平衡: %s", got)
	}
	// filter 表在别的表前面时也能取到
	got2 := extractFilterTable("table ip nat {\n}\n" + ruleset)
	if got2 != got {
		t.Errorf("filter 表在后面时取到的内容不对:\n%s\nvs\n%s", got2, got)
	}
	// 没有 filter 表时返回空
	if got3 := extractFilterTable("table ip nat {\n}\n"); got3 != "" {
		t.Errorf("没有 filter 表时应当返回空，实际 %q", got3)
	}
}

// TestSaveNftRulesWritesOnlyFilterTable：saveNftRules 写出的文件只有
// inet filter 表，没有 flush ruleset，Docker 的表不在里面。
func TestSaveNftRulesWritesOnlyFilterTable(t *testing.T) {
	_, fake := setupPanel(t)
	old := nftablesConfPath
	nftablesConfPath = filepath.Join(t.TempDir(), "nftables.conf")
	t.Cleanup(func() { nftablesConfPath = old })
	fake.out["nft list ruleset"] = "table ip filter {\n\tchain DOCKER {\n\t}\n}\n" +
		"table inet filter {\n\tchain script_input {\n\t\ttcp dport 443 accept comment \"ScriptManaged\"\n\t}\n}\n" +
		"table inet f2b-table {\n}\n"
	if err := saveNftRules(); err != nil {
		t.Fatalf("saveNftRules: %v", err)
	}
	blob, err := os.ReadFile(nftablesConfPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	if strings.Contains(text, "flush ruleset") {
		t.Errorf("不该写 flush ruleset: %s", text)
	}
	if strings.Contains(text, "table ip") || strings.Contains(text, "f2b-table") || strings.Contains(text, "DOCKER") {
		t.Errorf("Docker / fail2ban 的表不该写进去: %s", text)
	}
	if !strings.Contains(text, "table inet filter {") || !strings.Contains(text, "tcp dport 443 accept") {
		t.Errorf("filter 表内容不对: %s", text)
	}
}
