package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.9.9 复查补修回归。

// 特定 IP 状态写法与 nft 列出的规范写法不同（大写 IPv6、/32、带主机位的
// CIDR）时仍判已同步：否则分钟对账每次都删加整组放行规则。
func TestNginxCustomFirewallInSyncNormalizes(t *testing.T) {
	state := []string{"2001:DB8::1", "1.2.3.4/32", "10.0.0.5/24", "2001:0db8:0:1::/64"}
	shown := []string{"2001:db8::1", "1.2.3.4", "10.0.0.0/24", "2001:db8:0:1::/64"}
	var rules strings.Builder
	write := func(ip string) {
		fam := "ip"
		if strings.Contains(ip, ":") {
			fam = "ip6"
		}
		rules.WriteString("\t\t" + fam + " saddr " + ip + " tcp dport 443 accept comment \"ScriptManaged\"\n")
	}
	for _, ip := range shown {
		write(ip)
	}
	for _, ip := range cloudflareTrustedPeers() {
		write(nftAddrKey(ip))
	}
	_, fake := setupFwTest(t, rules.String(), rules.String())
	if !nginxCustomFirewallInSync(443, state) {
		t.Fatal("规范化后相同的特定 IP 应判同步")
	}
	if err := setPortCustomIPsState(443, state); err != nil {
		t.Fatal(err)
	}
	n := len(fake.calls)
	if err := ensureNginxCustomFirewall(443, state); err != nil {
		t.Fatal(err)
	}
	for _, c := range fake.calls[n:] {
		if strings.Contains(c, "add rule") || strings.Contains(c, "delete rule") {
			t.Fatalf("已同步不应删加规则: %v", fake.calls[n:])
		}
	}
}

// 对账拿到的特定 IP 列表已过时（用户刚清除/改了）时不覆盖防火墙。
func TestEnsureNginxCustomFirewallSkipsStaleList(t *testing.T) {
	_, fake := setupFwTest(t, "\t\ttcp dport 443 accept\n", "\t\ttcp dport 443 accept\n")
	// 状态里已没有该端口特定 IP（用户刚清除），对账手里还是旧列表
	n := len(fake.calls)
	if err := ensureNginxCustomFirewall(443, []string{"5.6.7.8"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range fake.calls[n:] {
		if strings.Contains(c, "add rule") || strings.Contains(c, "delete rule") {
			t.Fatalf("状态已变不应按旧列表改防火墙: %v", fake.calls[n:])
		}
	}
	// 状态与列表一致时照常对齐
	if err := setPortCustomIPsState(443, []string{"5.6.7.8"}); err != nil {
		t.Fatal(err)
	}
	if err := ensureNginxCustomFirewall(443, []string{"5.6.7.8"}); err != nil {
		t.Fatal(err)
	}
	if !fake.has("nft add rule inet filter script_input ip saddr 5.6.7.8 tcp dport 443 accept") {
		t.Fatalf("状态一致时应对齐防火墙: %v", fake.calls[n:])
	}
}

// 本地 cloudflared 配置不写端口的回源按协议默认端口算；127.0.0.10 之类
// 不是回环 127.0.0.1 的前缀误匹配。
func TestScanTunnelTargetPortsDefaultPorts(t *testing.T) {
	setupPanel(t)
	dir := t.TempDir()
	old := tunnelConfigGlobs
	tunnelConfigGlobs = []string{filepath.Join(dir, "*.yml")}
	t.Cleanup(func() { tunnelConfigGlobs = old; invalidateTunnelPorts() })
	cfg := "ingress:\n" +
		"  - hostname: a.example.com\n    service: http://localhost\n" +
		"  - hostname: b.example.com\n    service: \"https://127.0.0.1\"\n" +
		"  - hostname: c.example.com\n    service: http://127.0.0.1:8080/\n" +
		"  - hostname: d.example.com\n    service: http://127.0.0.10:9090\n" +
		"  - service: http_status:404\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte(cfg), 0644); err != nil {
		t.Fatal(err)
	}
	got := scanTunnelTargetPorts()
	for _, p := range []int{80, 443, 8080} {
		if !got[p] {
			t.Fatalf("应识别隧道回源端口 %d: %v", p, got)
		}
	}
	if got[9090] || len(got) != 3 {
		t.Fatalf("不应识别非回环地址的端口: %v", got)
	}
}
