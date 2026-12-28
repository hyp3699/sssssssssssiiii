package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 外部审查 15 条（v1.9.6 核查属实）修复回归。

const sniBackendSite = "server {\n    listen 127.0.0.1:18444 ssl proxy_protocol;\n    listen [::1]:18444 ssl proxy_protocol;\n    real_ip_header proxy_protocol;\n    set_real_ip_from 127.0.0.1;\n    location / { return 200; }\n}\n"

// P1-1：SNI 分流后端块对外是 443，必须被识别为 nginx 端口并注入判定。
func TestSNIBackendRecognizedAs443(t *testing.T) {
	lp, _ := setupPanel(t)
	site := filepath.Join(lp.NginxConfDir, "panel.conf")
	if err := os.WriteFile(site, []byte(sniBackendSite), 0644); err != nil {
		t.Fatal(err)
	}
	if !nginxListensOnPort(443) {
		t.Fatal("SNI 后端块应识别为 443 nginx 端口")
	}
	out, injected := injectProvinceChecks([]byte(sniBackendSite),
		map[int][]string{443: {"上海"}}, nil, map[int]bool{443: true})
	if !injected[443] || !strings.Contains(string(out), "if ($fanout_gate_443 = 0) { return 403; }") {
		t.Fatalf("判定应注入 SNI 后端块:\n%s", out)
	}
}

// P1-1/P2-6：判定变量设计——按对端所属厂商（CF / AWS CloudFront / Gcore）
// 选可信头，直连伪造不认；来源判定按原始对端。
func TestGeoClientIPTrustDesign(t *testing.T) {
	geo, _, err := renderNginxProvinceGeo(nil, nil, nil,
		map[int][]string{443: {"1.2.3.4"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"geo $remote_addr $fanout_peer_trusted {",
		"127.0.0.0/8 1;",
		"104.16.0.0/13 1;", // CF 官方段
		`map $http_cf_connecting_ip $fanout_cf_hdr_ip {`,
		`map "$fanout_peer_trusted|$fanout_cf_hdr_ok" $fanout_cf_ok {`,
		`"~^1\|([^|]+)$" $1;`,
		"map $realip_remote_addr $fanout_peer_ip {",
		"geo $fanout_peer_ip $fanout_peer_aws {",
		"geo $fanout_peer_ip $fanout_peer_gcore {",
		`map $http_cloudfront_viewer_address $fanout_cfva_ip {`,
		`map $http_x_forwarded_for $fanout_xff_last_raw {`,
		`map "$fanout_peer_aws|$fanout_cfva_ok|$fanout_xff_ip" $fanout_aws_ip {`,
		`map "$fanout_peer_gcore|$fanout_xff_ip" $fanout_gcore_ip {`,
		`map "$fanout_cf_ok|$fanout_cdn_after_aws" $fanout_client_ip_chain {`,
		`map "$fanout_peer_any_cdn|$fanout_client_ip_chain_nonpub" $fanout_client_ip {`,
		`"" $remote_addr;`,
		"geo $fanout_client_ip $fanout_custom_443 {",
	} {
		if !strings.Contains(geo, want) {
			t.Errorf("geo 缺 %q:\n%s", want, geo)
		}
	}
}

// P2-4：.bak 残留不算站点。
func TestNginxSiteFilesOnlyConf(t *testing.T) {
	lp, _ := setupPanel(t)
	bak := filepath.Join(lp.NginxConfDir, "web.conf.bak")
	if err := os.WriteFile(bak, []byte("server {\n    listen 8443 ssl;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if nginxListensOnPort(8443) {
		t.Fatal(".bak 残留不应被认成 nginx 端口")
	}
}

// P3：多空格 server  { 与单行 server { ... } 都能识别并注入块内。
func TestNginxServerBlocksSpacingForms(t *testing.T) {
	multi := "server  {\n    listen 8443 ssl;\n    location / { return 200; }\n}\n"
	out, injected := injectProvinceChecks([]byte(multi), map[int][]string{8443: {"上海"}}, nil, nil)
	if !injected[8443] || !strings.Contains(string(out), "fanout_gate_8443") {
		t.Fatalf("多空格 server 块应注入:\n%s", out)
	}
	single := "server { listen 8443 ssl; location / { return 200; } }\n"
	out, injected = injectProvinceChecks([]byte(single), map[int][]string{8443: {"上海"}}, nil, nil)
	if !injected[8443] {
		t.Fatalf("单行 server 块应注入:\n%s", out)
	}
	// 判定行必须在块内（server { 之后、listen 之前或同块），不能落到块外
	s := string(out)
	if strings.Index(s, "fanout-province-8443 begin") < strings.Index(s, "server {") {
		t.Fatalf("注入落到块外:\n%s", s)
	}
	// 幂等 + 清除
	out2, _ := injectProvinceChecks(out, map[int][]string{8443: {"上海"}}, nil, nil)
	if string(out2) != s {
		t.Fatalf("单行注入应幂等:\n%s\n---\n%s", s, out2)
	}
}

// P2-4：注入落空（站点不存在）sync 报错，不静默失效。
func TestSyncNginxProvinceMissingSiteErrors(t *testing.T) {
	setupPanel(t)
	if err := setPortCustomIPsState(8443, []string{"1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	if err := syncNginxProvince(); err == nil || !strings.Contains(err.Error(), "未生效") {
		t.Fatalf("站点不存在应报错，实际 %v", err)
	}
}

// P2-3：nginx 模式 UDP-only drop 脚本只含 udp。
func TestUDPRetainedDropScript(t *testing.T) {
	plan := portProvNFTEnablePlan{port: 443, protos: []string{"udp"},
		v4: []string{"1.0.0.0/8"}, v6: []string{"2001:db8::/32"},
		set4Exists: true, set6Exists: true, chainExists: true}
	script := buildPortProvNFTEnableScript(plan)
	if !strings.Contains(script, "udp dport 443") || strings.Contains(script, "tcp dport 443") {
		t.Fatalf("应只有 UDP drop:\n%s", script)
	}
	if !portProvRulesMatchProtos([]string{
		"iifname != \"lo\" ip saddr != @prov_v4_443 udp dport 443 drop comment \"fanout_prov_443\"",
		"iifname != \"lo\" ip6 saddr != @prov_v6_443 udp dport 443 drop comment \"fanout_prov_443\"",
	}, false, 0, 1) {
		t.Fatal("UDP-only 两条 drop 应判定同步")
	}
}

// P1-2：旧 nft 特定 IP 规则（ScriptManaged）迁移为 nginx 判定——v1.9.9
// 起只迁确有 CDN 回源的端口、只迁一次，防火墙保留「特定 IP ∪ CF 段」。
func TestMigrateOldCustomIPRule(t *testing.T) {
	chain := "\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\"\n"
	chainA := "\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n"
	lp, fake := setupFwTest(t, chain, chainA)
	site := filepath.Join(lp.NginxConfDir, "panel.conf")
	if err := os.WriteFile(site, []byte(strings.Replace(sniBackendSite, "    location", "    server_name panel.example.com;\n    location", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	oldLookup := lookupHostIPs
	lookupHostIPs = func(name string) []string {
		if name == "panel.example.com" {
			return []string{"104.16.1.1"} // 小黄云
		}
		return nil
	}
	t.Cleanup(func() { lookupHostIPs = oldLookup })
	migrateNginxPortLimits()
	if ips := portCustomIPsOf(443); len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("应迁移到 port_custom_ips，实际 %v", ips)
	}
	if fake.has("nft add rule inet filter script_input tcp dport 443 accept") {
		t.Errorf("防火墙不应改成不限制放行: %v", fake.calls)
	}
	if !fake.has("nft add rule inet filter script_input ip saddr 1.2.3.4 tcp dport 443 accept") ||
		!fake.has("nft add rule inet filter script_input ip saddr @cf_ipv4 tcp dport 443 accept") ||
		!fake.has("nft add rule inet filter script_input ip saddr @gcore_ipv4 tcp dport 443 accept") ||
		!fake.has("nft add rule inet filter script_input ip saddr @aws_ipv4 tcp dport 443 accept") {
		t.Errorf("防火墙应保留特定 IP ∪ 三家 CDN 集合: %v", fake.calls)
	}
	blob, _ := os.ReadFile(site)
	if !strings.Contains(string(blob), "fanout_gate_443") {
		t.Errorf("判定应注入 SNI 后端块:\n%s", blob)
	}
	if !pathExists(nginxCustomMigratedMarker()) {
		t.Fatal("一次性迁移做完应写标记")
	}
	// 幂等：再跑不重复迁移
	migrateNginxPortLimits()
	if ips := portCustomIPsOf(443); len(ips) != 1 {
		t.Fatalf("迁移应幂等: %v", ips)
	}
}

// P1-2：手工规则（无 ScriptManaged）不迁移。
func TestMigrateSkipsManualRule(t *testing.T) {
	chain := "\t\tip saddr 1.2.3.4 tcp dport 443 accept\n"
	chainA := "\t\tip saddr 1.2.3.4 tcp dport 443 accept # handle 7\n"
	lp, _ := setupFwTest(t, chain, chainA)
	site := filepath.Join(lp.NginxConfDir, "panel.conf")
	if err := os.WriteFile(site, []byte(sniBackendSite), 0644); err != nil {
		t.Fatal(err)
	}
	migrateNginxPortLimits()
	if len(portCustomIPsOf(443)) != 0 {
		t.Fatal("手工规则不应迁移")
	}
}

// P2-7：foreign real_ip_header 时保存路径给警告。
func TestForeignRealIPWarningOnSync(t *testing.T) {
	lp, _ := setupPanel(t)
	site := filepath.Join(lp.NginxConfDir, "web.conf")
	conf := "server {\n    listen 8443 ssl;\n    real_ip_header X-Forwarded-For;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	if err := setPortCustomIPsState(8443, []string{"1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	warnings, err := syncNginxProvinceWarn()
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(warnings, "；")
	if !strings.Contains(joined, "real_ip_header") {
		t.Fatalf("应警告 foreign real_ip_header: %v", warnings)
	}
}
