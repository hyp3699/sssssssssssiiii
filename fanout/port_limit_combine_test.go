package main

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// 端口限制组合开关（两个都满足=与 / 满足一个=或）的回归测试。

func TestSourceMatchExprs(t *testing.T) {
	cases := []struct {
		r    ipRestrict
		want []string
	}{
		{ipRestrict{Mode: ipModeCustom, Detail: "1.2.3.4 5.6.0.0/16 2001:db8::1"},
			[]string{"ip saddr { 1.2.3.4, 5.6.0.0/16 }", "ip6 saddr { 2001:db8::1 }"}},
		{ipRestrict{Mode: ipModeCustom, Detail: "1.2.3.4"},
			[]string{"ip saddr { 1.2.3.4 }"}},
		{ipRestrict{Mode: ipModeCDN, Detail: "Cloudflare"},
			[]string{"ip saddr @cf_ipv4", "ip6 saddr @cf_ipv6"}},
		{ipRestrict{Mode: ipModeCDN, Detail: "Gcore IPv4 + AWS IPv6"},
			[]string{"ip6 saddr @aws_ipv6", "ip saddr @gcore_ipv4"}},
		{ipRestrict{Mode: ipModeIPv4}, []string{"meta nfproto ipv4"}},
		{ipRestrict{Mode: ipModeIPv6}, []string{"meta nfproto ipv6"}},
		{ipRestrict{Mode: ipModeNone}, nil},
	}
	for _, c := range cases {
		got := sourceMatchExprs(c.r)
		if len(got) != len(c.want) {
			t.Fatalf("%+v 应生成 %v，实际 %v", c.r, c.want, got)
		}
		for _, w := range c.want {
			found := false
			for _, g := range got {
				if g == w {
					found = true
				}
			}
			if !found {
				t.Errorf("%+v 缺表达式 %q，实际 %v", c.r, w, got)
			}
		}
	}
}

func TestParseAcceptRuleIgnoresOrRegionAccept(t *testing.T) {
	chain := "\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\"\n" +
		"\t\tip saddr @prov_v4_443 tcp dport 443 accept comment \"fanout_prov_or_443\"\n" +
		"\t\tip6 saddr @prov_v6_443 tcp dport 443 accept comment \"fanout_prov_or_443\"\n"
	got := parseAllowedPorts(chain)
	if len(got) != 1 || got[0].TCPIP.Mode != ipModeCustom || got[0].TCPIP.Detail != "1.2.3.4" {
		t.Fatalf("地区 accept 不该污染来源限制解析: %+v", got)
	}
	if nftPortOpen("\t\tip saddr @prov_v4_443 tcp dport 443 accept comment \"fanout_prov_or_443\"\n", 443, "tcp") {
		t.Error("只有地区 accept 时不算端口已放行")
	}
}

func TestPortLimitCombineNftOrAndToggle(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	scripts, restoreExec := captureNftApply(t, fake)
	defer restoreExec()
	// 443 TCP 特定 IP + UDP 不限制
	fake.out["nft list chain inet filter script_input"] =
		"\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\"\n" +
			"\t\tudp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft -a list chain inet filter script_input"] =
		"\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n" +
			"\t\tudp dport 443 accept comment \"ScriptManaged\" # handle 8\n"

	// 老数据缺省 = 与（开关开启）
	if portLimitOr(443) {
		t.Fatal("缺省应为与模式")
	}
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	sc := (*scripts)[len(*scripts)-1]
	if strings.Contains(sc, "fanout_prov_or_443") || strings.Contains(sc, "accept comment \"fanout_prov_443\"") {
		t.Fatalf("与模式不该有或规则:\n%s", sc)
	}
	if !strings.Contains(sc, "ip saddr != @prov_v4_443 tcp dport 443 drop") {
		t.Fatalf("与模式应有地区 drop:\n%s", sc)
	}

	// 关开关 = 或：来源命中 accept 在 drop 前，script_input 补地区 accept；
	// UDP 来源不限制，只按地区判，不生成 UDP 或规则。
	if _, err := setPortLimitCombine(443, false); err != nil {
		t.Fatal(err)
	}
	if !portLimitOr(443) {
		t.Fatal("开关关闭后应落盘或模式")
	}
	sc = (*scripts)[len(*scripts)-1]
	for _, want := range []string{
		`add rule inet filter fanout_prov_input iifname != "lo" ip saddr { 1.2.3.4 } tcp dport 443 accept comment "fanout_prov_443"`,
		`add rule inet filter script_input ip saddr @prov_v4_443 tcp dport 443 accept comment "fanout_prov_or_443"`,
		`add rule inet filter script_input ip6 saddr @prov_v6_443 tcp dport 443 accept comment "fanout_prov_or_443"`,
		"ip saddr != @prov_v4_443 tcp dport 443 drop",
		"ip saddr != @prov_v4_443 udp dport 443 drop",
	} {
		if !strings.Contains(sc, want) {
			t.Errorf("或模式脚本缺 %q\n%s", want, sc)
		}
	}
	if strings.Contains(sc, "udp dport 443 accept comment \"fanout_prov_or_443\"") ||
		strings.Contains(sc, "udp dport 443 accept comment \"fanout_prov_443\"") {
		t.Errorf("UDP 单设不该有或规则:\n%s", sc)
	}
	if strings.Index(sc, "accept comment \"fanout_prov_443\"") > strings.Index(sc, "tcp dport 443 drop") {
		t.Errorf("来源命中 accept 应在 drop 之前:\n%s", sc)
	}

	// 开回开关 = 与：地区 accept 被删、来源 accept 不再生成
	fake.out["nft -a list chain inet filter script_input"] =
		"\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n" +
			"\t\tudp dport 443 accept comment \"ScriptManaged\" # handle 8\n" +
			"\t\tip saddr @prov_v4_443 tcp dport 443 accept comment \"fanout_prov_or_443\" # handle 21\n" +
			"\t\tip6 saddr @prov_v6_443 tcp dport 443 accept comment \"fanout_prov_or_443\" # handle 22\n"
	if _, err := setPortLimitCombine(443, true); err != nil {
		t.Fatal(err)
	}
	if portLimitOr(443) {
		t.Fatal("开关开启后应恢复与模式")
	}
	sc = (*scripts)[len(*scripts)-1]
	for _, want := range []string{
		"delete rule inet filter script_input handle 21",
		"delete rule inet filter script_input handle 22",
	} {
		if !strings.Contains(sc, want) {
			t.Errorf("切回与应删地区 accept %q\n%s", want, sc)
		}
	}
	if strings.Contains(sc, "accept comment \"fanout_prov_443\"") {
		t.Errorf("与模式不该再生成来源 accept:\n%s", sc)
	}
}

func TestPortLimitCombineCDNOrAllowedAndBlocked(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	_, restoreExec := captureNftApply(t, fake)
	defer restoreExec()
	fake.out["nft list chain inet filter script_input"] =
		"\t\tip saddr @cf_ipv4 tcp dport 443 accept comment \"ScriptManaged\"\n" +
			"\t\tip6 saddr @cf_ipv6 tcp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft -a list chain inet filter script_input"] = fake.out["nft list chain inet filter script_input"]

	// 与模式：仅 CDN + 地区互斥（v1.9.4 行为不变）
	if _, err := setPortProvinces(443, []string{"广东"}); err == nil {
		t.Fatal("与模式仅 CDN 应拒绝开地区限制")
	}
	// 或模式：可以开，CDN 回源靠来源命中
	if _, err := setPortLimitCombine(443, false); err != nil {
		t.Fatal(err)
	}
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatalf("或模式仅 CDN 应能开地区限制: %v", err)
	}
	// 切回与给出警告
	warn, err := setPortLimitCombine(443, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warn, "CDN") {
		t.Errorf("切回与应警告 CDN 回源被丢，实际 %q", warn)
	}
}

func TestPortLimitCombineSingleRestrictionUnaffected(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	scripts, restoreExec := captureNftApply(t, fake)
	defer restoreExec()
	// 来源不限制 + 地区 + 或开关：单设，开关不影响
	if _, err := setPortLimitCombine(443, false); err != nil {
		t.Fatal(err)
	}
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	sc := (*scripts)[len(*scripts)-1]
	if strings.Contains(sc, "fanout_prov_or_443") || strings.Contains(sc, "accept comment \"fanout_prov_443\"") {
		t.Fatalf("单设地区时或开关不该生成或规则:\n%s", sc)
	}
	if got := orActiveProtos(443); len(got) != 0 {
		t.Fatalf("单设不应有或协议: %v", got)
	}
}

func TestPortLimitCombineClearNoResidue(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	scripts, restoreExec := captureNftApply(t, fake)
	defer restoreExec()
	fake.out["nft list chain inet filter script_input"] =
		"\t\tmeta nfproto ipv4 tcp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft -a list chain inet filter script_input"] =
		"\t\tmeta nfproto ipv4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n" +
			"\t\tip saddr @prov_v4_443 tcp dport 443 accept comment \"fanout_prov_or_443\" # handle 21\n" +
			"\t\tip6 saddr @prov_v6_443 tcp dport 443 accept comment \"fanout_prov_or_443\" # handle 22\n"
	if _, err := setPortLimitCombine(443, false); err != nil {
		t.Fatal(err)
	}
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	sc := (*scripts)[len(*scripts)-1]
	if !strings.Contains(sc, "meta nfproto ipv4 tcp dport 443 accept") {
		t.Fatalf("仅 IPv4 或模式应有 nfproto 来源 accept:\n%s", sc)
	}
	// 关地区限制：地区 accept 一并删
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*scripts, "\n")
	if !strings.Contains(joined, "delete rule inet filter script_input handle 21") {
		t.Errorf("关地区限制应删地区 accept:\n%s", joined)
	}
	// 端口关闭清理：开关状态清掉
	fake.out["nft list chain inet filter script_input"] = ""
	if err := cleanupPortProvincesIfClosed(443); err != nil {
		t.Fatal(err)
	}
	if portLimitOr(443) {
		t.Error("端口关闭后开关状态应清除")
	}
}

func TestNginxOrGeoRenderAndInject(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	ports := map[int][]string{443: {"广东"}}
	orSrc := map[int]ipRestrict{443: {Mode: ipModeCustom, Detail: "1.2.3.4 2001:db8::/32"}}
	geo, _, err := renderNginxProvinceGeo(ports, provinceDBCurrent(), orSrc, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"geo $fanout_client_ip $fanout_prov_443 {",
		"geo $fanout_peer_ip $fanout_src_443 {",
		"    1.2.3.4 1;",
		"    2001:db8::/32 1;",
		"map \"$fanout_prov_443:$fanout_src_443\" $fanout_allow_443 {",
		"    \"0:0\" 0;",
	} {
		if !strings.Contains(geo, want) {
			t.Errorf("geo 缺 %q\n%s", want, geo)
		}
	}
	conf := "server {\n    listen 443 ssl;\n    location / { return 200; }\n}\n"
	out := string(injectProvinceChecksBytes([]byte(conf), ports, map[int]bool{443: true}, nil))
	if !strings.Contains(out, "if ($fanout_gate_443 = 0) { return 403; }") {
		t.Errorf("注入应判门变量:\n%s", out)
	}
	geoOr, _, err := renderNginxProvinceGeo(ports, provinceDBCurrent(), orSrc, nil, map[int]bool{443: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geoOr, `map "$fanout_exempt_uri:$fanout_allow_443:1" $fanout_gate_443`) {
		t.Errorf("或模式门变量应看合并变量:\n%s", geoOr)
	}
	geoAnd, _, err := renderNginxProvinceGeo(ports, provinceDBCurrent(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geoAnd, `map "$fanout_exempt_uri:$fanout_prov_443:1" $fanout_gate_443`) {
		t.Errorf("与模式门变量应看地区变量:\n%s", geoAnd)
	}
	// 仅 IPv4 / 仅 CDN 来源变量
	geo, _, err = renderNginxProvinceGeo(ports, provinceDBCurrent(),
		map[int]ipRestrict{443: {Mode: ipModeIPv4}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geo, "map $fanout_peer_ip $fanout_src_443 {") {
		t.Errorf("仅 IPv4 应生成 map 来源变量:\n%s", geo)
	}
	geo, _, err = renderNginxProvinceGeo(ports, provinceDBCurrent(),
		map[int]ipRestrict{443: {Mode: ipModeCDN, Detail: "Cloudflare"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geo, "geo $fanout_peer_ip $fanout_src_443 {") ||
		!strings.Contains(geo, "104.16.0.0/13 1;") {
		t.Errorf("仅 CDN 应生成 CF 段来源 geo:\n%s", geo)
	}
}

func TestPortLimitCombineAPI(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	_, restoreExec := captureNftApply(t, fake)
	defer restoreExec()
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodPost, "/api/firewall",
		`{"action":"setcombine","port":443,"both":false}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("setcombine 失败: %d %+v", code, out)
	}
	if out["limit_or"] != true || !portLimitOr(443) {
		t.Fatalf("应落盘或模式: %+v", out)
	}
	code, out = callAPI(t, mux, http.MethodPost, "/api/firewall",
		`{"action":"setcombine","port":443,"both":true}`)
	if code != 200 || out["limit_or"] != false || portLimitOr(443) {
		t.Fatalf("应恢复与模式: %d %+v", code, out)
	}
	// 状态文件权限 0600
	fi, err := os.Stat(userLimitsPath())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("user_limits.json 应 0600，实际 %v", fi.Mode().Perm())
	}
}
