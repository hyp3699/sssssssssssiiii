package main

// 端口地区限制审计全修（v1.8.3）的回归测试：drop 位置钉死、同值自愈、
// 孤儿清理、并发保存、未放行拦截、IPv6 空集合警告、状态对账、轮询
// 省份踢不占名额、下载重定向/未来 built/官方优先、存量警告文案。

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// 开启拦截往 script_input 链首 insert Fanout_Keep accept 也绕不过：
// drop 在 priority -10 的独立 base chain，先于 script_input 判定。
func TestPortProvDropChainBeatsKeepAccept(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	// 模拟开启拦截后的链：Fanout_Keep accept 在 script_input 最前面。
	fake.out["nft list chain inet filter script_input"] =
		"\t\ttcp dport 443 accept comment \"Fanout_Keep\"\n" +
			"\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	scripts, restore := captureNftApply(t, fake)
	defer restore()
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatalf("启用失败: %v", err)
	}
	sc := strings.Join(*scripts, "\n")
	if !strings.Contains(sc, "add chain inet filter fanout_prov_input { type filter hook input priority -10; policy accept; }") &&
		!strings.Contains(sc, "add rule inet filter fanout_prov_input") {
		t.Fatalf("drop 应在独立链 fanout_prov_input:\n%s", sc)
	}
	if strings.Contains(sc, "rule inet filter script_input iifname") {
		t.Fatalf("drop 不该写进 script_input（Keep accept 插链首会绕过）:\n%s", sc)
	}
}

// 同值重存自愈重建；状态空时关闭也能清内核孤儿 drop。
func TestPortProvSameValueHealsAndOrphanClose(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	scripts, restore := captureNftApply(t, fake)
	defer restore()
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	n := len(*scripts)
	// 模拟 flush 后同值保存：必须再下发一遍事务，不能同值直接 return。
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	if len(*scripts) <= n {
		t.Fatal("同值重存应重建内核规则自愈")
	}
	// 关闭后状态空，但内核留孤儿 handle：再关闭一次应清掉孤儿。
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	fake.out["nft -a list chain inet filter fanout_prov_input"] =
		"\t\tiifname != \"lo\" ip saddr != @prov_v4_443 tcp dport 443 drop comment \"fanout_prov_443\" # handle 55\n"
	*scripts = nil
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(*scripts, "\n"), "delete rule inet filter fanout_prov_input handle 55") {
		t.Fatalf("孤儿 drop 应能关闭清理: %v", *scripts)
	}
}

// 并发保存串行化：最终状态必须与最后下发的内核脚本一致，不被回滚互盖。
func TestPortProvConcurrentSavesConsistent(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _, err := setPortProvinces(443, []string{"广东"}); errs <- err }()
		go func() { defer wg.Done(); _, err := setPortProvinces(443, []string{"北京"}); errs <- err }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发保存报错: %v", err)
		}
	}
	got := portAllowedProvincesOf(443)
	if len(got) != 1 || (got[0] != "广东" && got[0] != "北京") {
		t.Fatalf("并发保存后状态应是完整单值: %v", got)
	}
}

// 未放行端口 API 拦截；关闭不受限。
func TestPortProvUnallowedPortRejected(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	if _, err := setPortProvinces(9999, []string{"广东"}); err == nil || !strings.Contains(err.Error(), "还没放行") {
		t.Fatalf("未放行端口应拦截: %v", err)
	}
	if len(portAllowedProvincesOf(9999)) != 0 {
		t.Fatal("拦截后不该写状态")
	}
	if _, err := setPortProvinces(9999, nil); err != nil {
		t.Fatalf("关闭未放行端口不应拦截: %v", err)
	}
}

// IPv6 无段警告不静默：样本库里台湾只有 IPv4 段（4.0.0.0/24），
// 保存应返回 IPv6 全拒警告。
func TestPortProvEmptyV6Warns(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	warnings, err := setPortProvinces(443, []string{"台湾"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(warnings, "；")
	if !strings.Contains(joined, "IPv6") || !strings.Contains(joined, "全部拒绝") {
		t.Fatalf("IPv6 无段应警告全拒: %v", warnings)
	}
}

// 对账：状态有、内核规则被 flush（链里无 handle）时重建；
// 状态无、内核有孤儿时清孤儿。
func TestReconcilePortProvinceNft(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatal(err)
	}
	scripts, restore := captureNftApply(t, fake)
	defer restore()
	// 内核里 443 规则没了（flush），另有 8443 孤儿。
	fake.out["nft -a list chain inet filter fanout_prov_input"] =
		"\t\tiifname != \"lo\" ip saddr != @prov_v4_8443 tcp dport 8443 drop comment \"fanout_prov_8443\" # handle 77\n"
	fake.out["nft -a list chain inet filter script_input"] = ""
	if portProvinceKernelInSync() {
		t.Fatal("规则被 flush 时不应判为同步")
	}
	if err := reconcilePortProvinceNft(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*scripts, "\n---\n")
	if !strings.Contains(joined, "add rule inet filter fanout_prov_input iifname != \"lo\" ip saddr != @prov_v4_443 tcp dport 443 drop") {
		t.Errorf("对账应重建 443 drop 规则:\n%s", joined)
	}
	if !strings.Contains(joined, "delete rule inet filter fanout_prov_input handle 77") {
		t.Errorf("对账应清 8443 孤儿:\n%s", joined)
	}
}

// 轮询省份踢不占设备名额：非允许省份 IP 先到占名额，合法 IP 后到
// 不应被挤掉；省份踢的连接不进名额登记且旧名额条目被清。
func TestPollProvinceKickDoesNotTakeSlot(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	// 样本库：1.0.0.1 广东，2.0.0.1 北京。只允许广东，节点上限 1。
	provAllowed := map[string][]string{"vless-1": {"广东"}}
	nodeLimits := map[string]int{"vless-1": 1}
	tracker := &ipSlotTracker{groups: map[string][]ipSlotEntry{}}
	now := time.Now()
	// 第一轮：北京 IP 先连上（省份踢），广东 IP 同时在。
	conns := []clashConn{
		{ID: "bj", Node: "vless-1", SourceIP: "2.0.0.1", Start: now.Add(-time.Minute)},
		{ID: "gd", Node: "vless-1", SourceIP: "1.0.0.1", Start: now},
	}
	kick, _ := pollLimitKicks(conns, nil, nodeLimits, provAllowed, tracker, now)
	if len(kick) != 1 || kick[0] != "bj" {
		t.Fatalf("只应踢北京连接，广东不该被名额挤掉: %v", kick)
	}
	// 第二轮同上：广东仍不该被踢（北京没占名额条目）。
	kick, _ = pollLimitKicks(conns, nil, nodeLimits, provAllowed, tracker, now.Add(3*time.Second))
	if len(kick) != 1 || kick[0] != "bj" {
		t.Fatalf("第二轮仍只应踢北京: %v", kick)
	}
}

// 下载重定向限制：官方源只能跳官方域，镜像只能同域/官方，在线只同域。
func TestProvinceRedirectGuards(t *testing.T) {
	mk := func(raw string) *http.Request {
		u, _ := url.Parse(raw)
		return &http.Request{URL: u}
	}
	official := []*http.Request{mk("https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb")}
	if err := provinceDBCheckRedirect(mk("https://objects.githubusercontent.com/x"), official); err != nil {
		t.Errorf("官方跳官方资产域应放行: %v", err)
	}
	if err := provinceDBCheckRedirect(mk("https://evil.example.com/x"), official); err == nil {
		t.Error("官方源跳第三方应拒绝")
	}
	if err := provinceDBCheckRedirect(mk("http://raw.githubusercontent.com/x"), official); err == nil {
		t.Error("降级 http 应拒绝")
	}
	mirror := []*http.Request{mk("https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb")}
	if err := provinceDBCheckRedirect(mk("https://cdn.jsdelivr.net/other"), mirror); err != nil {
		t.Errorf("镜像同域跳转应放行: %v", err)
	}
	if err := provinceDBCheckRedirect(mk("https://evil.example.com/x"), mirror); err == nil {
		t.Error("镜像跳任意第三方应拒绝")
	}
	online := []*http.Request{mk("https://ipwho.is/1.2.3.4")}
	if err := provinceOnlineCheckRedirect(mk("https://evil.example.com/"), online); err == nil {
		t.Error("在线查询跳第三方应拒绝")
	}
	if err := provinceOnlineCheckRedirect(mk("https://ipwho.is/1.2.3.4"), online); err != nil {
		t.Errorf("在线查询同域应放行: %v", err)
	}
}

// built 未来时间拒绝；官方源排在镜像前面。
func TestProvinceBuiltFutureAndOfficialFirst(t *testing.T) {
	future := time.Now().Add(72 * time.Hour)
	if err := checkProvinceDBRollback(nil, future, false); err == nil || !strings.Contains(err.Error(), "未来") {
		t.Fatalf("未来 built 应拒绝: %v", err)
	}
	if err := checkProvinceDBRollback(nil, time.Now().Add(-time.Hour), false); err != nil {
		t.Fatalf("正常 built 不应拒绝: %v", err)
	}
	if !provinceOfficialSource(provinceDBSources[0]) || !provinceOfficialSource(provinceDBSources[1]) {
		t.Fatalf("IPv4 源应官方优先: %v", provinceDBSources[:2])
	}
	if !provinceOfficialSource(provinceDBSourcesV6[0]) {
		t.Fatalf("IPv6 源应官方优先: %v", provinceDBSourcesV6[0])
	}
}

// 存量警告与 block 文案提省份；CDN 端口 risk hint。
func TestProvinceWarnAndBlockWording(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	wg := &node{Kind: wgKind, AllowedProvinces: []string{"广东"}}
	if w := nodeProvinceLimitWarn(wg); !strings.Contains(w, "省份") {
		t.Errorf("存量警告应提省份: %q", w)
	}
	if b := nodeProvinceLimitBlockReason(wg); !strings.Contains(b, "省份") {
		t.Errorf("block 文案应提省份: %q", b)
	}
	hint := portProvinceRiskHint(443, "nginx", ipRestrict{Mode: ipModeCDN, Detail: "Cloudflare"}, ipRestrict{})
	if !strings.Contains(hint, "CDN") || !strings.Contains(hint, "边缘") {
		t.Errorf("CDN 端口应警告回源被丢弃: %q", hint)
	}
	hint = portProvinceRiskHint(8443, "cloudflared", ipRestrict{}, ipRestrict{})
	if !strings.Contains(hint, "隧道") {
		t.Errorf("cloudflared 端口应警告限制不起作用: %q", hint)
	}
	if hint := portProvinceRiskHint(22, "sshd", ipRestrict{}, ipRestrict{}); strings.Contains(hint, "SSH") {
		t.Errorf("SSH 死代码 hint 应已清理: %q", hint)
	}
}

// v1.8.9：端口地区限制 × CDN —— 端口上挂着开 CDN 的节点、或端口本身是
// 「仅 CDN IP」放行时，开启（非空省份）一律拒绝并引导用节点级连接限制；
// 关闭永远可以；风险提示点名 CDN 节点。
func TestPortProvRefusesCDNNodeAndCDNMode(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	old := listNodesForPortProv
	t.Cleanup(func() { listNodesForPortProv = old })
	nodes := []*node{
		{File: "vless-ws-1.json", Tag: "vless-ws-1", Port: 443, CDNDomains: []string{"a.example.com"}},
		{File: "vless-reality-2.json", Tag: "vless-reality-2", Port: 8443},
		{File: "vmess-ws-3.json", Tag: "vmess-ws-3", Port: 20001, PublicPort: 443},
	}
	listNodesForPortProv = func() ([]*node, error) { return nodes, nil }
	_, err := setPortProvinces(443, []string{"广东"})
	if err == nil || !strings.Contains(err.Error(), "vless-ws-1") || !strings.Contains(err.Error(), "连接限制") ||
		!strings.Contains(err.Error(), "CF-Connecting-IP") {
		t.Fatalf("挂 CDN 节点的端口开地区限制应拒绝并引导用节点连接限制: %v", err)
	}
	if len(portAllowedProvincesOf(443)) != 0 {
		t.Fatal("被拒时不应写入状态")
	}
	// 风险提示点名 CDN 节点
	hint := portProvinceRiskHint(443, "sing-box", ipRestrict{}, ipRestrict{})
	if !strings.Contains(hint, "vless-ws-1") || !strings.Contains(hint, "连接限制") {
		t.Fatalf("风险提示应点名 CDN 节点: %q", hint)
	}
	// 经 PublicPort 匹配到的 CDN 节点同样拦截
	nodes[0].CDNDomains = nil
	nodes[2].CDNDomains = []string{"b.example.com"}
	if _, err := setPortProvinces(443, []string{"广东"}); err == nil || !strings.Contains(err.Error(), "vmess-ws-3") {
		t.Fatalf("对外端口 443 上的 CDN 节点也应拦截: %v", err)
	}
	// 没 CDN 节点的端口照常可开
	nodes[2].CDNDomains = nil
	if _, err := setPortProvinces(443, []string{"广东"}); err != nil {
		t.Fatalf("无 CDN 节点应可开启: %v", err)
	}
	// 关闭（空省份）不受 CDN 拦截影响
	nodes[0].CDNDomains = []string{"a.example.com"}
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatalf("关闭永远可以: %v", err)
	}
	// 端口是「仅 CDN IP」放行：也拒绝
	nodes[0].CDNDomains = nil
	fake.out["nft list chain inet filter script_input"] =
		"\t\tip saddr @cf_ipv4 tcp dport 8444 accept comment \"ScriptManaged\"\n" +
			"\t\tip6 saddr @cf_ipv6 tcp dport 8444 accept comment \"ScriptManaged\"\n"
	if _, err := setPortProvinces(8444, []string{"广东"}); err == nil || !strings.Contains(err.Error(), "仅 CDN IP") {
		t.Fatalf("仅 CDN IP 放行的端口应拒绝开地区限制: %v", err)
	}
	// 列节点失败：保守拒绝（不确定有没有 CDN 节点）
	fake.out["nft list chain inet filter script_input"] = "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	listNodesForPortProv = func() ([]*node, error) { return nil, errTestListNodes }
	if _, err := setPortProvinces(443, []string{"广东"}); err == nil || !strings.Contains(err.Error(), "读取节点列表失败") {
		t.Fatalf("列节点失败应拒绝: %v", err)
	}
}

var errTestListNodes = &testErr{"boom"}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }
