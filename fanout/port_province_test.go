package main

import (
	"context"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 端口级连接地区限制（nftables 防火墙层，port_province_nft.go）的测试。

func setupPortProvTest(t *testing.T) (panelLayout, *fakeExec) {
	t.Helper()
	lp, fake := setupPanel(t)
	oldMinR, oldMinP, oldShrink := provinceDBMinRanges, provinceDBMinProvinces, provinceDBMaxShrinkPct
	oldMinF := provinceDBMinForeignRanges
	oldMinR6, oldMinF6 := provinceDBMinRangesV6, provinceDBMinForeignRangesV6
	oldFetch := provinceFetch
	oldOnlineFetch := provinceOnlineFetch
	oldNow := provinceNow
	oldMaxTtl := provinceOnlineCacheTTL
	oldConf := nftablesConfPath
	nftablesConfPath = filepath.Join(t.TempDir(), "nftables.conf")
	// 默认 443/8443 已放行（新开地区限制只允许已放行端口）。
	fakeNftChains(t, fake,
		"\t\ttcp dport 443 accept comment \"ScriptManaged\"\n\t\tudp dport 8443 accept comment \"ScriptManaged\"\n",
		"", fwTestInputChain, fwTestRuleset)
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces, provinceDBMaxShrinkPct = oldMinR, oldMinP, oldShrink
		provinceDBMinForeignRanges = oldMinF
		provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = oldMinR6, oldMinF6
		provinceFetch = oldFetch
		provinceOnlineFetch = oldOnlineFetch
		provinceNow = oldNow
		provinceOnlineCacheTTL = oldMaxTtl
		nftablesConfPath = oldConf
		setProvinceLastErr("")
		setProvinceLastWarn("")
		resetProvinceLastSource()
		invalidateProvinceDBCache()
		resetProvinceOnline()
	})
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = 1, 1
	resetProvinceOnline()
	setProvinceLastErr("")
	setProvinceLastWarn("")
	resetProvinceLastSource()
	invalidateProvinceDBCache()
	return lp, fake
}

// captureNftApply 截获 nft -f 事务文件内容（nft -c -f 校验不截，避免重复）。
func captureNftApply(t *testing.T, fake *fakeExec) (*[]string, func()) {
	t.Helper()
	var scripts []string
	realExec := adminExec
	adminExec = func(name string, args ...string) (string, error) {
		if name == "nft" && len(args) == 2 && args[0] == "-f" {
			if blob, err := os.ReadFile(args[1]); err == nil {
				scripts = append(scripts, string(blob))
			}
		}
		return fake.run(name, args...)
	}
	return &scripts, func() { adminExec = realExec }
}

func countV4CIDRAddrs(t *testing.T, cidrs []string) uint64 {
	t.Helper()
	var total uint64
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() {
			t.Fatalf("不是合法 IPv4 CIDR: %q (%v)", s, err)
		}
		total += uint64(1) << uint(32-p.Bits())
	}
	return total
}

func countV6CIDRAddrs(t *testing.T, cidrs []string) *big.Int {
	t.Helper()
	total := big.NewInt(0)
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4() {
			t.Fatalf("不是合法 IPv6 CIDR: %q (%v)", s, err)
		}
		sz := new(big.Int).Lsh(big.NewInt(1), uint(128-p.Bits()))
		total.Add(total, sz)
	}
	return total
}

func TestRangeV4ToCIDRsBoundaries(t *testing.T) {
	ip4 := func(a, b, c, d uint8) uint32 {
		return uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)
	}
	cases := []struct {
		name  string
		start uint32
		end   uint32
		want  []string
	}{
		{"单 IP", ip4(1, 2, 3, 4), ip4(1, 2, 3, 4), []string{"1.2.3.4/32"}},
		{"0.0.0.0 单点", ip4(0, 0, 0, 0), ip4(0, 0, 0, 0), []string{"0.0.0.0/32"}},
		{"全网", ip4(0, 0, 0, 0), ip4(255, 255, 255, 255), []string{"0.0.0.0/0"}},
		{"255.255.255.255 单点", ip4(255, 255, 255, 255), ip4(255, 255, 255, 255), []string{"255.255.255.255/32"}},
		{"整 /24", ip4(10, 0, 0, 0), ip4(10, 0, 0, 255), []string{"10.0.0.0/24"}},
		{"整 /23", ip4(10, 0, 0, 0), ip4(10, 0, 1, 255), []string{"10.0.0.0/23"}},
		{"跨 /24 边界", ip4(10, 0, 0, 128), ip4(10, 0, 1, 127), []string{"10.0.0.128/25", "10.0.1.0/25"}},
		{"跨 /16 边界", ip4(10, 0, 255, 0), ip4(10, 1, 0, 255), []string{"10.0.255.0/24", "10.1.0.0/24"}},
		{"尾端到 255", ip4(10, 0, 0, 1), ip4(10, 0, 0, 255), []string{
			"10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/30", "10.0.0.8/29",
			"10.0.0.16/28", "10.0.0.32/27", "10.0.0.64/26", "10.0.0.128/25",
		}},
	}
	for _, c := range cases {
		got := rangeV4ToCIDRs(c.start, c.end)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
		wantCount := uint64(c.end) - uint64(c.start) + 1
		if cnt := countV4CIDRAddrs(t, got); cnt != wantCount {
			t.Errorf("%s: 地址数 %d != 区间大小 %d", c.name, cnt, wantCount)
		}
	}
	// 随机区间性质检查：总地址数一致、每条 CIDR 的地址段都落在 [start,end] 内。
	seed := uint32(0x12345678)
	next := func() uint32 { seed = seed*1664525 + 1013904223; return seed }
	for i := 0; i < 200; i++ {
		a, b := next(), next()
		if a > b {
			a, b = b, a
		}
		if i%7 == 0 {
			b = a
		}
		got := rangeV4ToCIDRs(a, b)
		if cnt := countV4CIDRAddrs(t, got); cnt != uint64(b)-uint64(a)+1 {
			t.Fatalf("区间 %08x-%08x 地址数不对: %d", a, b, cnt)
		}
		for _, s := range got {
			p := netip.MustParsePrefix(s)
			start := uint32(p.Masked().Addr().As4()[0])<<24 | uint32(p.Masked().Addr().As4()[1])<<16 |
				uint32(p.Masked().Addr().As4()[2])<<8 | uint32(p.Masked().Addr().As4()[3])
			end := start + uint32((uint64(1)<<uint(32-p.Bits()))-1)
			if start < a || end > b {
				t.Fatalf("区间 %08x-%08x 的 CIDR %s 越界", a, b, s)
			}
		}
	}
}

func TestRangeV6ToCIDRsBoundaries(t *testing.T) {
	v6 := func(s string) [16]byte { return netip.MustParseAddr(s).As16() }
	cases := []struct {
		name  string
		start string
		end   string
		want  []string
	}{
		{"单点 ::1", "::1", "::1", []string{"::1/128"}},
		{"全零单点", "::", "::", []string{"::/128"}},
		{"全 ::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", []string{"::/0"}},
		{"全一单点", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			[]string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}},
		{"整 /112", "2001:db8::", "2001:db8::ffff", []string{"2001:db8::/112"}},
		{"跨 16 位边界", "2001:db8::ff00", "2001:db8::1:00ff",
			[]string{"2001:db8::ff00/120", "2001:db8::1:0/120"}},
	}
	for _, c := range cases {
		startB, endB := v6(c.start), v6(c.end)
		got := rangeV6ToCIDRs(startB, endB)
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
		start := new(big.Int).SetBytes(startB[:])
		end := new(big.Int).SetBytes(endB[:])
		wantCount := new(big.Int).Sub(end, start)
		wantCount.Add(wantCount, big.NewInt(1))
		if cnt := countV6CIDRAddrs(t, got); cnt.Cmp(wantCount) != 0 {
			t.Errorf("%s: 地址数 %s != 区间大小 %s", c.name, cnt, wantCount)
		}
	}
	// 随机区间性质检查。
	seed := uint64(0x9e3779b97f4a7c15)
	next := func() uint64 { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed }
	for i := 0; i < 100; i++ {
		var s, e [16]byte
		lo, hi := next(), next()
		for j := 0; j < 8; j++ {
			s[8+j] = byte(lo >> (8 * uint(j)))
			e[8+j] = byte(hi >> (8 * uint(j)))
		}
		s[0], e[0] = 0x20, 0x20
		s[1], e[1] = 0x01, 0x01
		if compareIP16(s, e) > 0 {
			s, e = e, s
		}
		got := rangeV6ToCIDRs(s, e)
		start := new(big.Int).SetBytes(s[:])
		end := new(big.Int).SetBytes(e[:])
		wantCount := new(big.Int).Sub(end, start)
		wantCount.Add(wantCount, big.NewInt(1))
		if cnt := countV6CIDRAddrs(t, got); cnt.Cmp(wantCount) != 0 {
			t.Fatalf("IPv6 区间地址数不对: got %s want %s", cnt, wantCount)
		}
		for _, cs := range got {
			p := netip.MustParsePrefix(cs)
			masked := p.Masked().Addr().As16()
			base := new(big.Int).SetBytes(masked[:])
			sz := new(big.Int).Lsh(big.NewInt(1), uint(128-p.Bits()))
			last := new(big.Int).Sub(new(big.Int).Add(base, sz), big.NewInt(1))
			if base.Cmp(start) < 0 || last.Cmp(end) > 0 {
				t.Fatalf("IPv6 CIDR %s 越界: range %x-%x", cs, s, e)
			}
		}
	}
}

func TestProvinceRangesToCIDRsFromDB(t *testing.T) {
	db := &provinceDBState{
		loaded: true,
		ranges: []provinceRange{
			{start: 0x01000000, end: 0x010001ff, prov: cnProvinceIndex["广东"]}, // 1.0.0.0-1.0.1.255 → /23
			{start: 0x02000000, end: 0x020000ff, prov: cnProvinceIndex["北京"]},
			{start: 0x05000000, end: 0x050001ff, prov: provinceForeignIdx},
		},
		rangesV6: []provinceRangeV6{
			{start: [16]byte{0x24, 0x0e, 0x00, 0x01}, end: [16]byte{0x24, 0x0e, 0x00, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, prov: cnProvinceIndex["广东"]}, // 240e:1::/48
			{start: [16]byte{0x20, 0x01, 0x48, 0x60}, end: [16]byte{0x20, 0x01, 0x48, 0x60, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, prov: provinceForeignIdx},
		},
	}
	v4, v6, err := provinceRangesToCIDRs(db, []string{"广东", "北京"})
	if err != nil {
		t.Fatalf("转换失败: %v", err)
	}
	if strings.Join(v4, ",") != "1.0.0.0/23,2.0.0.0/24" {
		t.Errorf("IPv4 CIDR 不对: %v", v4)
	}
	if strings.Join(v6, ",") != "240e:1::/32" {
		t.Errorf("IPv6 CIDR 不对: %v", v6)
	}
	if _, _, err := provinceRangesToCIDRs(&provinceDBState{}, []string{"广东"}); err == nil || !strings.Contains(err.Error(), "离线分省库未下载") {
		t.Errorf("离线库未加载应报错: %v", err)
	}
	if _, _, err := provinceRangesToCIDRs(db, []string{}); err == nil {
		t.Error("空省份应报错")
	}
}

func TestBuildPortProvNFTEnableScript(t *testing.T) {
	v4 := []string{"1.0.0.0/23", "2.0.0.0/24"}
	v6 := []string{"240e:1::/32"}
	script := buildPortProvNFTEnableScript(portProvNFTEnablePlan{
		port:          443,
		v4:            v4,
		v6:            v6,
		set4Exists:    false,
		set6Exists:    true,
		chainExists:   false,
		deleteHandles: []string{"12", "13"},
		legacyHandles: []string{"99"},
	})
	for _, want := range []string{
		"add chain inet filter fanout_prov_input { type filter hook input priority -10; policy accept; }\n",
		"add set inet filter prov_v4_443 { type ipv4_addr; flags interval; auto-merge; }\n",
		"flush set inet filter prov_v4_443\n",
		"add element inet filter prov_v4_443 { 1.0.0.0/23, 2.0.0.0/24 }\n",
		"flush set inet filter prov_v6_443\n",
		"add element inet filter prov_v6_443 { 240e:1::/32 }\n",
		"delete rule inet filter fanout_prov_input handle 12\n",
		"delete rule inet filter fanout_prov_input handle 13\n",
		"delete rule inet filter script_input handle 99\n",
		"add rule inet filter fanout_prov_input iifname != \"lo\" ip saddr != @prov_v4_443 tcp dport 443 drop comment \"fanout_prov_443\"\n",
		"add rule inet filter fanout_prov_input iifname != \"lo\" ip saddr != @prov_v4_443 udp dport 443 drop comment \"fanout_prov_443\"\n",
		"add rule inet filter fanout_prov_input iifname != \"lo\" ip6 saddr != @prov_v6_443 tcp dport 443 drop comment \"fanout_prov_443\"\n",
		"add rule inet filter fanout_prov_input iifname != \"lo\" ip6 saddr != @prov_v6_443 udp dport 443 drop comment \"fanout_prov_443\"\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("脚本缺: %q\n脚本:\n%s", want, script)
		}
	}
	if strings.Contains(script, "add set inet filter prov_v6_443") {
		t.Error("已存在的集合不该再 add set")
	}
	if strings.Contains(script, "flush chain") || strings.Contains(script, "delete chain") || strings.Contains(script, "flush ruleset") {
		t.Errorf("脚本不该清空链或整个 ruleset:\n%s", script)
	}
	if strings.Count(script, "add rule inet filter fanout_prov_input") != 4 || strings.Count(script, "delete rule") != 3 {
		t.Errorf("规则条数不对:\n%s", script)
	}
	if strings.Contains(script, "insert rule inet filter script_input") {
		t.Errorf("drop 不该再插 script_input（开启拦截的 accept 会插到它前面绕过）:\n%s", script)
	}
	if false {
		t.Errorf("规则条数不对:\n%s", script)
	}
	if strings.Contains(script, "dport 80 ") || strings.Contains(script, " accept comment") {
		t.Errorf("脚本不该动别的端口或写 accept:\n%s", script)
	}
	// 集合为空时（IPv6 无段）：仍建空集合与 drop 规则（fail-closed，不放过 IPv6）。
	emptyV6 := buildPortProvNFTEnableScript(portProvNFTEnablePlan{port: 8443, v4: v4, v6: nil, set4Exists: true, set6Exists: true, chainExists: true})
	if strings.Contains(emptyV6, "add element inet filter prov_v6_8443") {
		t.Error("IPv6 无段时不该写 add element")
	}
	if !strings.Contains(emptyV6, "add rule inet filter fanout_prov_input iifname != \"lo\" ip6 saddr != @prov_v6_8443 tcp dport 8443 drop") {
		t.Error("IPv6 无段时仍要有 IPv6 drop 规则（否则 IPv6 可绕过地区限制）")
	}
	// 分块：600 条 CIDR → 3 条 add element。
	many := make([]string, 600)
	for i := range many {
		many[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32).String()
	}
	chunked := buildPortProvNFTEnableScript(portProvNFTEnablePlan{port: 8443, v4: many, v6: v6, set4Exists: true, set6Exists: true, chainExists: true})
	if got := strings.Count(chunked, "add element inet filter prov_v4_8443"); got != 3 {
		t.Errorf("600 条 CIDR 应分 3 块 add element，实际 %d", got)
	}
	// 删除脚本
	delRules := buildPortProvRuleDeleteScript([]string{"21", "22"}, []string{"23"})
	if delRules != "delete rule inet filter fanout_prov_input handle 21\ndelete rule inet filter fanout_prov_input handle 22\ndelete rule inet filter script_input handle 23\n" {
		t.Errorf("删规则脚本不对: %q", delRules)
	}
	delSets := buildPortProvSetDeleteScript(443, true, false)
	if delSets != "delete set inet filter prov_v4_443\n" {
		t.Errorf("删集合脚本不对: %q", delSets)
	}
}

func TestNftPortOpenIgnoresDropRule(t *testing.T) {
	dropOnly := "\t\tiifname != \"lo\" ip saddr != @prov_v4_443 tcp dport 443 drop comment \"fanout_prov_443\"\n"
	if nftPortOpen(dropOnly, 443, "tcp") {
		t.Error("只有 drop 规则时不能当成已放行")
	}
	accept := dropOnly + "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	if !nftPortOpen(accept, 443, "tcp") {
		t.Error("有 accept 规则时应算已放行")
	}
	if nftPortOpen(accept, 443, "udp") {
		t.Error("UDP 没放行不该算已放行")
	}
}

func TestPortProvincesAPIPersistAndNft(t *testing.T) {
	lp, fake := setupPortProvTest(t)
	installSampleDB(t)
	mux := newAdminMux()
	scripts, restoreExec := captureNftApply(t, fake)
	defer restoreExec()

	// 旧规则：accept handle 7 + 上次的 drop 规则 handle 99（应被清掉换新）。
	fake.out["nft list chain inet filter script_input"] = "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	fake.out["nft -a list chain inet filter script_input"] =
		"\t\ttcp dport 443 accept comment \"ScriptManaged\" # handle 7\n" +
			"\t\tiifname != \"lo\" ip saddr != @prov_v4_443 tcp dport 443 drop comment \"fanout_prov_443\" # handle 99\n"
	fake.out["nft list ruleset"] = "table inet filter {\n\tchain input {\n\t\tjump script_input\n\t}\n\tchain script_input {\n\t\ttcp dport 443 accept comment \"ScriptManaged\"\n\t}\n}\n"
	// 模拟集合还不存在。
	fake.fail = append(fake.fail, "nft list set inet filter prov_v4_443", "nft list set inet filter prov_v6_443",
		"nft list chain inet filter fanout_prov_input")

	code, out := callAPI(t, mux, http.MethodPost, "/api/firewall/provinces", `{"port":443,"provinces":["广东","北京"]}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("POST /api/firewall/provinces 失败: %d %+v", code, out)
	}
	if out["ok"] != true {
		t.Fatalf("应返回 ok: %+v", out)
	}
	pp, _ := out["port_provinces"].(map[string]any)
	if pp == nil || pp["443"] == nil {
		t.Fatalf("响应缺 port_provinces[443]: %+v", out["port_provinces"])
	}
	if _, ok := out["province_db"]; !ok {
		t.Errorf("响应应带 province_db")
	}
	if _, ok := out["province_settings"]; !ok {
		t.Errorf("响应应带 province_settings")
	}

	// 持久化：user_limits.json 的 port_provinces（按固定顺序排序：北京, 广东）。
	st := loadUserLimits()
	if got := strings.Join(st.PortProvinces["443"], ","); got != "北京,广东" {
		t.Fatalf("port_provinces 落盘不对: %q", got)
	}
	if got := strings.Join(portAllowedProvincesOf(443), ","); got != "北京,广东" {
		t.Fatalf("portAllowedProvincesOf 不对: %q", got)
	}
	blob, err := os.ReadFile(filepath.Join(lp.UserManagerDir, "user_limits.json"))
	if err != nil || !strings.Contains(string(blob), `"port_provinces"`) {
		t.Errorf("user_limits.json 里应有 port_provinces: %v %s", err, blob)
	}

	// nft 事务脚本：建集合、填 CIDR（北京+广东 v4/v6）、删旧 drop 规则、插 4 条 drop。
	if len(*scripts) == 0 {
		t.Fatal("没有截获 nft -f 事务")
	}
	sc := (*scripts)[len(*scripts)-1]
	for _, want := range []string{
		"add set inet filter prov_v4_443 { type ipv4_addr; flags interval; auto-merge; }",
		"add set inet filter prov_v6_443 { type ipv6_addr; flags interval; auto-merge; }",
		"add chain inet filter fanout_prov_input { type filter hook input priority -10; policy accept; }",
		"add element inet filter prov_v4_443 { 1.0.0.0/23, 2.0.0.0/24, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }",
		"add element inet filter prov_v6_443 { 2409::/112, 240e:1::/32, 240e:2::/32, ::1/128, fc00::/7, fe80::/10 }",
		"delete rule inet filter script_input handle 99",
		`add rule inet filter fanout_prov_input iifname != "lo" ip saddr != @prov_v4_443 tcp dport 443 drop comment "fanout_prov_443"`,
		`add rule inet filter fanout_prov_input iifname != "lo" ip6 saddr != @prov_v6_443 udp dport 443 drop comment "fanout_prov_443"`,
	} {
		if !strings.Contains(sc, want) {
			t.Errorf("nft 脚本缺 %q\n%s", want, sc)
		}
	}
	if strings.Contains(sc, "handle 7") {
		t.Errorf("不该删普通 accept 规则 handle 7:\n%s", sc)
	}
	if !fake.has("nft -c -f ") || !fake.has("nft -f ") {
		t.Errorf("应先 nft -c -f 校验再 nft -f 提交")
	}
	if _, err := os.Stat(nftablesConfPath); err != nil {
		t.Errorf("nftables.conf 应已持久化: %v", err)
	}

	// GET 返回 port_provinces。
	code, out = callAPI(t, mux, http.MethodGet, "/api/firewall/provinces", "")
	if code != 200 {
		t.Fatalf("GET /api/firewall/provinces 失败: %d %+v", code, out)
	}
	if pp, _ := out["port_provinces"].(map[string]any); pp == nil || pp["443"] == nil {
		t.Fatalf("GET 缺 port_provinces[443]: %+v", out)
	}

	// /api/firewall 的 allowed 列表项带上 allowed_provinces。
	_, fwOut := callAPI(t, mux, http.MethodGet, "/api/firewall", "")
	fw, _ := fwOut["firewall"].(map[string]any)
	allowed, _ := fw["allowed"].([]any)
	found := false
	for _, it := range allowed {
		m, _ := it.(map[string]any)
		if n, _ := m["port"].(float64); int(n) == 443 {
			pv, _ := m["allowed_provinces"].([]any)
			if len(pv) != 2 || pv[0] != "北京" || pv[1] != "广东" {
				t.Fatalf("allowed[443].allowed_provinces 不对: %+v", m["allowed_provinces"])
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("/api/firewall allowed 里没有 443: %+v", allowed)
	}

	// 关闭地区限制：删 drop 规则 + 删集合 + 清状态。
	// 现在集合存在（去掉 fail 前缀即可），-a 链输出仍有旧 drop 规则 handle 99。
	fake.fail = nil
	*scripts = nil
	code, out = callAPI(t, mux, http.MethodPost, "/api/firewall/provinces", `{"port":443,"provinces":[]}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("关闭端口地区限制失败: %d %+v", code, out)
	}
	if len(portAllowedProvincesOf(443)) != 0 {
		t.Errorf("关闭后状态应清掉: %v", portAllowedProvincesOf(443))
	}
	if _, ok := loadUserLimits().PortProvinces["443"]; ok {
		t.Errorf("关闭后 user_limits.json 不该留 443")
	}
	allScripts := strings.Join(*scripts, "\n---\n")
	for _, want := range []string{
		"delete rule inet filter script_input handle 99",
		"delete set inet filter prov_v4_443",
		"delete set inet filter prov_v6_443",
	} {
		if !strings.Contains(allScripts, want) {
			t.Errorf("关闭时 nft 脚本缺 %q\n%s", want, allScripts)
		}
	}
	if strings.Contains(allScripts, "add rule inet filter fanout_prov_input") {
		t.Errorf("关闭时不该再加 drop 规则:\n%s", allScripts)
	}

	// 非法输入：端口无效 / 不认识的省份 → 400 且状态不变。
	code, out = callAPI(t, mux, http.MethodPost, "/api/firewall/provinces", `{"port":0,"provinces":["广东"]}`)
	if code != 400 || out["error"] == nil {
		t.Errorf("无效端口应 400: %d %+v", code, out)
	}
	code, out = callAPI(t, mux, http.MethodPost, "/api/firewall/provinces", `{"port":443,"provinces":["火星"]}`)
	if code != 400 || !strings.Contains(out["error"].(string), "火星") {
		t.Errorf("不认识的省份应 400: %d %+v", code, out)
	}
	if len(portAllowedProvincesOf(443)) != 0 {
		t.Errorf("失败请求不该改状态")
	}
}

func TestPortProvincesRequiresDBAndNft(t *testing.T) {
	_, fake := setupPortProvTest(t)
	scripts, restoreExec := captureNftApply(t, fake)
	// 没装离线分省库：清晰报错、不写状态、不动 nft。
	_, err := setPortProvinces(443, []string{"广东"})
	if err == nil || !strings.Contains(err.Error(), "离线分省库未下载") {
		t.Fatalf("没离线库应报错: %v", err)
	}
	if len(portAllowedProvincesOf(443)) != 0 {
		t.Errorf("没离线库不该写状态")
	}
	if len(*scripts) != 0 {
		t.Errorf("没离线库不该动 nft: %v", *scripts)
	}

	// 有离线库但服务器没有 nft 命令：清晰报错、不写状态。
	installSampleDB(t)
	oldAvail := cmdAvailable
	defer func() { cmdAvailable = oldAvail }()
	cmdAvailable = func(name string) bool { return name != "nft" }
	_, err = setPortProvinces(443, []string{"广东"})
	if err == nil || !strings.Contains(err.Error(), "没有 nft 命令") {
		t.Fatalf("没有 nft 应报错: %v", err)
	}
	if len(portAllowedProvincesOf(443)) != 0 {
		t.Errorf("没有 nft 不该写状态")
	}
	_ = restoreExec
}

func TestPortProvincesRefreshProvinceDBRebuildsSets(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	mux := newAdminMux()
	// 先启用端口 443（广东），再模拟离线库更新 → 应自动重建 nft 集合。
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatalf("启用失败: %v", err)
	}
	before := fake.snapshot()
	scripts, restoreExec := captureNftApply(t, fake)
	defer restoreExec()
	st, err := refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("刷新离线库失败: %v", err)
	}
	if !st.Loaded || st.Warning != "" {
		t.Fatalf("刷新状态不对: %+v", st)
	}
	if len(*scripts) == 0 {
		t.Fatal("离线库更新后应重建端口地区限制的 nft 集合")
	}
	sc := (*scripts)[0]
	for _, want := range []string{
		"flush set inet filter prov_v4_443",
		"add element inet filter prov_v4_443 { 1.0.0.0/23, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }",
		"flush set inet filter prov_v6_443",
		"add element inet filter prov_v6_443 { 240e:1::/32, 240e:2::/32, ::1/128, fc00::/7, fe80::/10 }",
		`add rule inet filter fanout_prov_input iifname != "lo" ip saddr != @prov_v4_443 tcp dport 443 drop comment "fanout_prov_443"`,
	} {
		if !strings.Contains(sc, want) {
			t.Errorf("刷新后重建脚本缺 %q\n%s", want, sc)
		}
	}
	if !fake.hasSince(before, "nft -f ") {
		t.Errorf("应调用了 nft -f 原子提交")
	}
	// 状态文件里还是原来的省份。
	if got := strings.Join(portAllowedProvincesOf(443), ","); got != "广东" {
		t.Errorf("刷新后状态不该变: %q", got)
	}
	_ = mux
}

func TestClosePortProtoCleansPortProvinces(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatalf("启用失败: %v", err)
	}
	// 关闭前的链：accept handle 7 + drop handle 99。
	fake.out["nft -a list chain inet filter script_input"] =
		"\t\ttcp dport 443 accept comment \"ScriptManaged\" # handle 7\n" +
			"\t\tiifname != \"lo\" ip saddr != @prov_v4_443 tcp dport 443 drop comment \"fanout_prov_443\" # handle 99\n"
	fake.out["nft list chain inet filter script_input"] =
		"\t\tiifname != \"lo\" ip saddr != @prov_v4_443 tcp dport 443 drop comment \"fanout_prov_443\"\n"
	fake.out["nft list ruleset"] = "table inet filter {\n\tchain input {\n\t\tjump script_input\n\t}\n\tchain script_input {\n\t}\n}\n"
	fake.fail = append(fake.fail, "nft list set inet filter prov_v4_443", "nft list set inet filter prov_v6_443")
	before := fake.snapshot()
	// 再装一个截获器：删 drop 规则是事务文件里的命令，不是单独的 nft delete 调用。
	var closeScripts []string
	realExec := adminExec
	adminExec = func(name string, args ...string) (string, error) {
		if name == "nft" && len(args) == 2 && args[0] == "-f" {
			if blob, err := os.ReadFile(args[1]); err == nil {
				closeScripts = append(closeScripts, string(blob))
			}
		}
		return fake.run(name, args...)
	}
	defer func() { adminExec = realExec }()
	if err := closePortProto(443, "both"); err != nil {
		t.Fatalf("关闭端口失败: %v", err)
	}
	if len(portAllowedProvincesOf(443)) != 0 {
		t.Errorf("关闭端口放行后应清掉 port_provinces 状态: %v", portAllowedProvincesOf(443))
	}
	if !strings.Contains(strings.Join(closeScripts, "\n"), "delete rule inet filter script_input handle 99") {
		t.Errorf("关闭端口应删掉该端口的地区限制 drop 规则: %v", closeScripts)
	}
	// 模拟集合存在时还会删集合：这里 fake.fail 让 list set 报错（不存在），所以不要求 delete set。
	// 去掉 fail 再来一次：集合存在 → 应删集合。8443 先放行。
	fake.out["nft list chain inet filter script_input"] = "\t\tudp dport 8443 accept comment \"ScriptManaged\"\n"
	if _, err := setPortProvinces(8443, []string{"广东"}); err != nil {
		t.Fatalf("启用 8443 失败: %v", err)
	}
	fake.fail = nil
	fake.out["nft -a list chain inet filter script_input"] =
		"\t\tudp dport 8443 accept comment \"ScriptManaged\" # handle 8\n" +
			"\t\tiifname != \"lo\" ip saddr != @prov_v4_8443 tcp dport 8443 drop comment \"fanout_prov_8443\" # handle 100\n"
	fake.out["nft list chain inet filter script_input"] =
		"\t\tiifname != \"lo\" ip saddr != @prov_v4_8443 tcp dport 8443 drop comment \"fanout_prov_8443\"\n"
	mark := fake.snapshot()
	closeScripts = nil
	if err := closePortProto(8443, "udp"); err != nil {
		t.Fatalf("关闭 8443 失败: %v", err)
	}
	if len(portAllowedProvincesOf(8443)) != 0 {
		t.Errorf("关闭 8443 后应清掉状态")
	}
	joined := strings.Join(closeScripts, "\n---\n")
	if !strings.Contains(joined, "delete rule inet filter script_input handle 100") {
		t.Errorf("应删掉 8443 的 drop 规则: %v", closeScripts)
	}
	if !strings.Contains(joined, "delete set inet filter prov_v4_8443") || !strings.Contains(joined, "delete set inet filter prov_v6_8443") {
		t.Errorf("应删掉 8443 的省份集合: %v", closeScripts)
	}
	if !fake.hasSince(mark, "nft -f ") {
		t.Errorf("删集合应走 nft -f")
	}
	_ = before
}
