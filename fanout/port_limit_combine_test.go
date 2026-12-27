package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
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
	// 443 TCP 仅 IPv4 + UDP 不限制（单开来源限制，不受新增禁止规则影响）
	fake.out["nft list chain inet filter script_input"] =
		"\t\tmeta nfproto ipv4 tcp dport 443 accept comment \"ScriptManaged\"\n" +
			"\t\tudp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft -a list chain inet filter script_input"] =
		"\t\tmeta nfproto ipv4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n" +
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
		`add rule inet filter fanout_prov_input iifname != "lo" meta nfproto ipv4 tcp dport 443 accept comment "fanout_prov_443"`,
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
		"\t\tmeta nfproto ipv4 tcp dport 443 accept comment \"ScriptManaged\" # handle 7\n" +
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

// ---- v1.10.0：同时启用特定 IP 与地区限制 → 禁止「两个都满足」，强制满足其一 ----

// 先开地区限制 + 已有特定 IP 来源（nft 模式）：保存地区限制时自动切或模式、
// 响应带提示；渲染不误走与模式；切「两个都满足」被拒；关闭地区后单设不受影响。
func TestPortLimitCombineCustomProvinceForcedOr(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	scripts, restoreExec := captureNftApply(t, fake)
	defer restoreExec()
	fake.out["nft list chain inet filter script_input"] =
		"\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft -a list chain inet filter script_input"] = fake.out["nft list chain inet filter script_input"]
	if portLimitOrStored(443) || portLimitOr(443) {
		t.Fatal("开始前不应是或模式")
	}
	warnings, err := setPortProvinces(443, []string{"广东"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(warnings, "；"), "满足其一") {
		t.Fatalf("应提示已自动改为满足其一放行: %v", warnings)
	}
	if !portLimitOrStored(443) || !portLimitOr(443) {
		t.Fatal("特定 IP + 地区限制应自动落盘为或模式")
	}
	sc := (*scripts)[len(*scripts)-1]
	for _, want := range []string{
		`fanout_prov_or_443`,
		`ip saddr { 1.2.3.4 } tcp dport 443 accept comment "fanout_prov_443"`,
	} {
		if !strings.Contains(sc, want) {
			t.Errorf("双设应走或模式规则，缺 %q:\n%s", want, sc)
		}
	}
	// 试图切回「两个都满足」：直接报错，状态不变。
	if _, err := setPortLimitCombine(443, true); !errors.Is(err, errCombineBothForbidden) {
		t.Fatalf("双设时切两个都满足应报 errCombineBothForbidden，实际 %v", err)
	}
	if !portLimitOrStored(443) || !portLimitOr(443) {
		t.Fatal("被拒后应保持或模式")
	}
	// 关闭地区限制后只剩特定 IP：可以正常切回两个都满足。
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	if portCombineForcedOr(443) {
		t.Fatal("关闭地区限制后不再强制或模式")
	}
	fake.out["nft -a list chain inet filter script_input"] = fake.out["nft list chain inet filter script_input"]
	if _, err := setPortLimitCombine(443, true); err != nil {
		t.Fatalf("单开特定 IP 切回两个都满足应允许: %v", err)
	}
	if portLimitOrStored(443) || portLimitOr(443) {
		t.Fatal("单开特定 IP 切回后应为与模式")
	}
}

// 先开地区限制（nginx 网页端口）再通过 API 保存特定 IP：自动切 OR 并提示，
// nginx geo 按或模式渲染；API 切「两个都满足」返回 400；只开一项不受影响。
func TestPortLimitCombineCustomProvinceNginxAPI(t *testing.T) {
	lp, fake := setupFwTest(t, "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n",
		"\t\ttcp dport 443 accept comment \"ScriptManaged\" # handle 7\n")
	oldMinR, oldMinP, oldShrink := provinceDBMinRanges, provinceDBMinProvinces, provinceDBMaxShrinkPct
	oldMinF := provinceDBMinForeignRanges
	oldMinR6, oldMinF6 := provinceDBMinRangesV6, provinceDBMinForeignRangesV6
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces, provinceDBMaxShrinkPct = oldMinR, oldMinP, oldShrink
		provinceDBMinForeignRanges = oldMinF
		provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = oldMinR6, oldMinF6
		invalidateProvinceDBCache()
	})
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = 1, 1
	installSampleDB(t)
	site := filepath.Join(lp.NginxConfDir, "panel.conf")
	if err := os.WriteFile(site, []byte("server {\n    listen 443 ssl;\n    server_name x;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fake.out["ss -tlnp"] = "LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=1,fd=6))\n"
	if !nginxListensOnPort(443) {
		t.Skip("测试环境无法识别 nginx 监听 443")
	}
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	if portLimitOrStored(443) {
		t.Fatal("单开地区限制不该是或模式")
	}
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodPost, "/api/firewall",
		`{"action":"setip","port":443,"proto":"tcp","ip_mode":"custom","ips":"1.2.3.4"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("setip 失败: %d %+v", code, out)
	}
	warn, _ := out["warning"].(string)
	if !strings.Contains(warn, "满足其一") {
		t.Fatalf("后开第二项应提示已自动改为满足其一: %q", warn)
	}
	if !portLimitOrStored(443) || !portLimitOr(443) {
		t.Fatal("特定 IP + 地区限制应自动切为或模式")
	}
	geo, err := os.ReadFile(nginxProvinceGeoConfPath())
	if err != nil {
		t.Fatal(err)
	}
	gs := string(geo)
	for _, want := range []string{
		`map "$fanout_prov_443:$fanout_custom_443" $fanout_allow_443 {`,
		`map "$fanout_exempt_uri:$fanout_allow_443:1" $fanout_gate_443 {`,
	} {
		if !strings.Contains(gs, want) {
			t.Errorf("双设 nginx geo 应按或模式渲染，缺 %q:\n%s", want, gs)
		}
	}
	if strings.Contains(gs, `map "$fanout_exempt_uri:$fanout_prov_443:$fanout_custom_443" $fanout_gate_443`) {
		t.Errorf("双设不应出现与模式门变量:\n%s", gs)
	}
	// API 再试图切「两个都满足」：400 + 中文提示，状态不变。
	code, out = callAPI(t, mux, http.MethodPost, "/api/firewall",
		`{"action":"setcombine","port":443,"both":true}`)
	if code != http.StatusBadRequest {
		t.Fatalf("双设切两个都满足应返回 400，实际 %d %+v", code, out)
	}
	if msg, _ := out["error"].(string); !strings.Contains(msg, "两个都满足") || !strings.Contains(msg, "满足其一") {
		t.Fatalf("应给清晰中文提示: %q", msg)
	}
	if !portLimitOrStored(443) {
		t.Fatal("被拒后应保持或模式")
	}
	// 关闭地区限制后只剩特定 IP：允许切回两个都满足。
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	code, out = callAPI(t, mux, http.MethodPost, "/api/firewall",
		`{"action":"setcombine","port":443,"both":true}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("单开特定 IP 切两个都满足应允许: %d %+v", code, out)
	}
	if portLimitOrStored(443) || portLimitOr(443) {
		t.Fatal("单开特定 IP 切回后应为与模式")
	}
}

// 存量旧数据（两项都开但 or=false）按有效或口径渲染；对账补写为 true。
func TestPortLimitCombineLegacyForcedOrNormalize(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	fake.out["nft list chain inet filter script_input"] =
		"\t\tip saddr 1.2.3.4 tcp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft -a list chain inet filter script_input"] = fake.out["nft list chain inet filter script_input"]
	st := loadUserLimits()
	st.PortProvinces = map[string][]string{"443": {"广东"}}
	st.PortLimitOr = nil // 旧数据缺省 = 与
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if portLimitOrStored(443) {
		t.Fatal("准备状态应无 port_limit_or")
	}
	if !portCombineForcedOr(443) || !portLimitOr(443) {
		t.Fatal("存量双设应直接按有效或口径")
	}
	if got := orActiveProtos(443); len(got) != 1 || got[0] != "tcp" {
		t.Fatalf("存量双设应按或协议渲染: %v", got)
	}
	normalizeForcedPortLimitOr()
	if !portLimitOrStored(443) {
		t.Fatal("对账应把存量双设补写为或模式")
	}
}
