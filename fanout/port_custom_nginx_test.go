package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 复现（2026-12-27 huang 报告）：443 面板端口套 CDN，只设「特定 IP」
// 没设地区限制，面板打不开。根因：特定 IP 只写防火墙 saddr 规则，
// CDN 回源来源是边缘 IP、不是填的真实 IP，合法访问被防火墙丢弃。
// 修复口径：nginx 网页端口的特定 IP 走 nginx 层判定，按还原的真实
// IP（$remote_addr）判，套 CDN 与直连都认；防火墙只留不限制放行。

func TestRenderCustomIPGeoUsesRealIP(t *testing.T) {
	geo, _, err := renderNginxProvinceGeo(nil, nil, nil,
		map[int][]string{443: {"1.2.3.4", "2001:db8::/32"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geo, "geo $fanout_client_ip $fanout_custom_443") {
		t.Errorf("特定 IP 应按还原真实 IP 判定:\n%s", geo)
	}
	for _, want := range []string{"1.2.3.4 1;", "2001:db8::/32 1;", "127.0.0.0/8 1;"} {
		if !strings.Contains(geo, want) {
			t.Errorf("geo 缺 %q:\n%s", want, geo)
		}
	}
}

func TestInjectCustomIPCheckOnly(t *testing.T) {
	site := "server {\n    listen 443 ssl;\n    server_name x;\n}\n"
	out := string(injectProvinceChecksBytes([]byte(site), nil, nil, map[int]bool{443: true}))
	if !strings.Contains(out, "if ($fanout_gate_443 = 0) { return 403; }") {
		t.Errorf("只设特定 IP 应注入判定行:\n%s", out)
	}
	// 清除后注入剥干净
	out2 := string(injectProvinceChecksBytes([]byte(out), nil, nil, nil))
	if strings.Contains(out2, "fanout_gate_443") || strings.Contains(out2, "fanout-province-") {
		t.Errorf("清除后不应残留注入:\n%s", out2)
	}
}

// 保存特定 IP 到 nginx 端口：状态落盘、防火墙 TCP 改不限制放行、
// nginx geo+注入生效；改回不限制后全部清掉。
func TestSetCustomIPNginxPort(t *testing.T) {
	lp, fake := setupFwTest(t, "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n",
		"\t\ttcp dport 443 accept comment \"ScriptManaged\" # handle 7\n")
	site := filepath.Join(lp.NginxConfDir, "panel.conf")
	if err := os.WriteFile(site, []byte("server {\n    listen 443 ssl;\n    server_name x;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fake.out["ss -tlnp"] = "LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=1,fd=6))\n"
	if !nginxListensOnPort(443) {
		t.Skip("测试环境无法识别 nginx 监听 443")
	}
	warning, _, err := setPortIPRestriction(443, "tcp", ipModeCustom, []string{"1.2.3.4"}, nil)
	if err != nil {
		t.Fatalf("保存特定 IP 失败: %v", err)
	}
	if !strings.Contains(warning, "真实 IP") {
		t.Errorf("应提示按真实 IP 判定: %q", warning)
	}
	if got := portCustomIPsOf(443); len(got) != 1 || got[0] != "1.2.3.4" {
		t.Errorf("状态未落盘: %v", got)
	}
	// v1.9.9：防火墙只放「特定 IP ∪ CDN 回源段」（v1.10.0 起三家用 nft 集合），不再改成不限制放行
	if !fake.has("nft add rule inet filter script_input ip saddr 1.2.3.4 tcp dport 443 accept") ||
		!fake.has("nft add rule inet filter script_input ip saddr @cf_ipv4 tcp dport 443 accept") ||
		!fake.has("nft add rule inet filter script_input ip saddr @aws_ipv4 tcp dport 443 accept") ||
		!fake.has("nft add rule inet filter script_input ip saddr @gcore_ipv4 tcp dport 443 accept") {
		t.Errorf("nginx 端口防火墙应写特定 IP ∪ 三家 CDN 集合: %v", fake.calls)
	}
	if fake.has("nft add rule inet filter script_input tcp dport 443 accept") {
		t.Errorf("nginx 端口防火墙不应改成不限制放行: %v", fake.calls)
	}
	blob, _ := os.ReadFile(site)
	if !strings.Contains(string(blob), "fanout_gate_443") {
		t.Errorf("站点未注入特定 IP 判定:\n%s", blob)
	}
	// 列表显示仍是特定 IP
	found := false
	for _, ap := range listAllowedPorts() {
		if ap.Port == 443 && ap.TCPIP.Mode == ipModeCustom && ap.TCPIP.Detail == "1.2.3.4" {
			found = true
		}
	}
	if !found {
		t.Error("已放行端口列表应显示特定 IP")
	}
	// 改回不限制：状态与注入清掉
	if _, _, err := setPortIPRestriction(443, "tcp", ipModeNone, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(portCustomIPsOf(443)) != 0 {
		t.Error("改回不限制后状态应清掉")
	}
	blob, _ = os.ReadFile(site)
	if strings.Contains(string(blob), "fanout_gate_443") {
		t.Errorf("改回不限制后注入应清掉:\n%s", blob)
	}
}

// 其余来源类型单设行为不变：仅 IPv4/IPv6 走防火墙；非 nginx 端口
// 特定 IP 走防火墙 saddr。
func TestSourceOnlyOtherModesUnchanged(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	if _, _, err := setPortIPRestriction(8443, "tcp", ipModeIPv4, nil, nil); err != nil {
		t.Fatal(err)
	}
	if !fake.has("nft add rule inet filter script_input meta nfproto ipv4 tcp dport 8443 accept") {
		t.Errorf("仅 IPv4 应写防火墙规则: %v", fake.calls)
	}
	if _, _, err := setPortIPRestriction(8444, "tcp", ipModeCustom, []string{"1.2.3.4"}, nil); err != nil {
		t.Fatal(err)
	}
	if !fake.has("nft add rule inet filter script_input ip saddr 1.2.3.4 tcp dport 8444 accept") {
		t.Errorf("非 nginx 端口特定 IP 应写防火墙 saddr: %v", fake.calls)
	}
	if len(portCustomIPsOf(8444)) != 0 {
		t.Error("非 nginx 端口不应进 port_custom_ips")
	}
}

// 特定 IP + 地区双设：或模式合并变量看 custom，与模式两条判定行。
func TestCustomPlusProvinceCombine(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	ports := map[int][]string{443: {"广东"}}
	custom := map[int][]string{443: {"1.2.3.4"}}
	geo, _, err := renderNginxProvinceGeo(ports, provinceDBCurrent(), nil, custom, map[int]bool{443: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geo, "map \"$fanout_prov_443:$fanout_custom_443\" $fanout_allow_443") {
		t.Errorf("或模式应合并地区与特定 IP:\n%s", geo)
	}
	// 门变量：或模式只看合并变量，与模式地区与特定 IP 都要过
	if !strings.Contains(geo, `map "$fanout_exempt_uri:$fanout_allow_443:1" $fanout_gate_443`) {
		t.Errorf("或模式门变量应只看合并变量:\n%s", geo)
	}
	geo, _, err = renderNginxProvinceGeo(ports, provinceDBCurrent(), nil, custom, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geo, `map "$fanout_exempt_uri:$fanout_prov_443:$fanout_custom_443" $fanout_gate_443`) {
		t.Errorf("与模式门变量应两条都看:\n%s", geo)
	}
	conf := "server {\n    listen 443 ssl;\n}\n"
	out := string(injectProvinceChecksBytes([]byte(conf), ports, map[int]bool{443: true}, map[int]bool{443: true}))
	if strings.Count(out, "if ($fanout_gate_443 = 0) { return 403; }") != 1 {
		t.Errorf("注入只判门变量一条:\n%s", out)
	}
}
