package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// v1539LimiterFixture 建一个最小配置目录：direct 出站 + 一个 tuic 入站（用户 tuic-user1），
// 并给 tuic-user1 设限速。返回配置目录。
func v1539LimiterFixture(t *testing.T) string {
	t.Helper()
	conf := t.TempDir()
	cert, key := testSelfSignedCert(t, "bing.com")
	files := map[string]string{
		"config.json":    `{"log": {"level": "warn"}}`,
		"outbounds.json": `{"outbounds": [{"type": "direct", "tag": "direct"}]}`,
		"route.json":     `{"route": {"rules": [], "final": "direct"}}`,
		"tuic-1.json": `{"inbounds": [{
  "type": "tuic", "tag": "tuic-1", "listen": "127.0.0.1", "listen_port": ` + itoa(v1523FreePort(t)) + `,
  "users": [{"name": "tuic-user1", "uuid": "11111111-1111-4111-8111-111111111111", "password": "pt1"}],
  "congestion_control": "bbr",
  "tls": {"enabled": true, "alpn": ["h3"], "certificate_path": "` + cert + `", "key_path": "` + key + `"}
}]}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(conf, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store := filepath.Join(t.TempDir(), "speed_limits.json")
	blob, _ := json.Marshal(map[string]any{"users": map[string]any{
		"tuic-user1": map[string]any{"speed": "10MB", "mode": "bidirectional"},
	}})
	if err := os.WriteFile(store, blob, 0600); err != nil {
		t.Fatal(err)
	}
	prev := limiterSpeedStore
	limiterSpeedStore = store
	t.Cleanup(func() { limiterSpeedStore = prev })
	return conf
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// limiterOutboundRefs 读 00-limiter.json 内部路由引用的全部出站（含 final）。
func limiterOutboundRefs(t *testing.T, conf string) []string {
	t.Helper()
	var doc map[string]any
	if err := readJSONFile(filepath.Join(conf, limiterFile), &doc); err != nil {
		t.Fatalf("读 00-limiter.json 失败: %v", err)
	}
	obs, _ := doc["outbounds"].([]any)
	if len(obs) != 1 {
		t.Fatalf("limiter outbounds = %v", obs)
	}
	route := obj(obj(obs[0])["route"])
	var out []string
	rules, _ := route["rules"].([]any)
	for _, r := range rules {
		if ob := str(obj(r)["outbound"]); ob != "" {
			out = append(out, ob)
		}
	}
	return append(out, "final:"+str(route["final"]))
}

// 所有 00-limiter.json 的引用都要在目录里真实存在。
func assertLimiterNoDangling(t *testing.T, conf string) {
	t.Helper()
	known := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(conf, "*.json"))
	for _, fn := range files {
		if filepath.Base(fn) == limiterFile {
			continue
		}
		var doc map[string]any
		_ = readJSONFile(fn, &doc)
		for _, k := range []string{"outbounds", "endpoints"} {
			l, _ := doc[k].([]any)
			for _, o := range l {
				known[str(obj(o)["tag"])] = true
			}
		}
	}
	for _, ref := range limiterOutboundRefs(t, conf) {
		if !known[strings.TrimPrefix(ref, "final:")] {
			t.Fatalf("00-limiter.json 引用了不存在的出站 %s", ref)
		}
	}
}

// TestV1539DeleteRuleWithLimiter 复现 v1.5.38 的问题：限速用户的分流规则指向某个出口，
// 删规则 / 停出口后 00-limiter.json 还引用 fanout-exit-*，check 报 dependency not found。
func TestV1539DeleteRuleWithLimiter(t *testing.T) {
	conf := v1539LimiterFixture(t)
	if bin := os.Getenv("FANOUT_SINGBOX_BIN"); bin != "" {
		useFakeSingBox(t, conf) // 规则集下载等桩
		prev := singbox
		configureSingBox(bin, conf, "none")
		t.Cleanup(func() { singbox = prev })
	} else {
		useFakeSingBox(t, conf)
	}
	n, err := openNative(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()

	up := &Tunnel{Port: 23456, Status: "up", Node: Node{HostName: "vpn300065743"}}
	tunnels := []*Tunnel{up}
	r, err := n.SaveRule(RuleInput{Users: []string{"tuic-user1"}, Exit: "vpn300065743", Domains: "ping0.cc"}, tunnels)
	if err != nil {
		t.Fatalf("保存规则失败: %v", err)
	}
	refs := strings.Join(limiterOutboundRefs(t, conf), ",")
	if !strings.Contains(refs, "fanout-exit-vpn300065743") {
		t.Fatalf("限速内部路由应当跟上新规则: %s", refs)
	}
	assertLimiterNoDangling(t, conf)

	// 出口停了：出站没了，限速里也不能再引用
	stopped := &Tunnel{Port: 23456, Status: "stopped", Node: Node{HostName: "vpn300065743"}}
	if err := n.OnTunnelsChanged([]*Tunnel{stopped}); err != nil {
		t.Fatalf("停出口后重建失败: %v", err)
	}
	assertLimiterNoDangling(t, conf)

	// 制造 v1.5.38 现场：旧 00-limiter.json 还引用已停出口
	stale := map[string]any{"outbounds": []any{map[string]any{
		"type": "bandwidth-limiter", "tag": limiterTag, "strategy": "users",
		"users": []any{map[string]any{"name": "tuic-user1", "strategy": "global", "mode": "bidirectional", "speed": "10MB"}},
		"route": map[string]any{"rules": []any{map[string]any{
			"auth_user": []any{"tuic-user1"}, "domain_suffix": []any{"ping0.cc"},
			"action": "route", "outbound": "fanout-exit-vpn300065743"}}, "final": "direct"},
	}}, "route": map[string]any{"rules": []any{
		map[string]any{"auth_user": []any{"tuic-user1"}, "action": "sniff"},
		map[string]any{"auth_user": []any{"tuic-user1"}, "outbound": limiterTag},
	}}}
	if err := writeJSONFileAtomic(filepath.Join(conf, limiterFile), stale); err != nil {
		t.Fatal(err)
	}
	// 删规则必须成功，且限速文件不留悬空依赖
	if err := n.DeleteRule(r.ID, []*Tunnel{stopped}); err != nil {
		t.Fatalf("删规则失败（v1.5.38 的 bug）: %v", err)
	}
	assertLimiterNoDangling(t, conf)
	if refs := strings.Join(limiterOutboundRefs(t, conf), ","); strings.Contains(refs, "vpn300065743") {
		t.Fatalf("删规则后限速里还有已删出口: %s", refs)
	}
	if bin := os.Getenv("FANOUT_SINGBOX_BIN"); bin != "" {
		if out, err := exec.Command(bin, "check", "-C", conf).CombinedOutput(); err != nil {
			t.Fatalf("真实 sing-box check 失败: %s", out)
		}
	}
}

// TestV1539LimiterRemovedWhenNoSpeedUsers：没有限速用户了就删掉 00-limiter.json。
func TestV1539LimiterRemovedWhenNoSpeedUsers(t *testing.T) {
	conf := v1539LimiterFixture(t)
	if _, changed, err := syncLimiterFile(conf); err != nil || !changed {
		t.Fatalf("首次生成应当写文件: changed=%v err=%v", changed, err)
	}
	if _, changed, _ := syncLimiterFile(conf); changed {
		t.Error("内容没变不该重写")
	}
	_ = os.WriteFile(limiterSpeedStore, []byte(`{"users":{}}`), 0600)
	if _, changed, err := syncLimiterFile(conf); err != nil || !changed {
		t.Fatalf("没限速用户应当删文件: %v %v", changed, err)
	}
	if fileExists(filepath.Join(conf, limiterFile)) {
		t.Error("00-limiter.json 应当被删掉")
	}
}

// TestV1539LimiterRestore：check 不过时恢复成原来的限速文件。
func TestV1539LimiterRestore(t *testing.T) {
	conf := v1539LimiterFixture(t)
	p := filepath.Join(conf, limiterFile)
	_ = os.WriteFile(p, []byte("OLD"), 0600)
	restore, _, err := syncLimiterFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	restore()
	if b, _ := os.ReadFile(p); string(b) != "OLD" {
		t.Errorf("restore 没恢复原文件: %q", b)
	}
}

// TestV1539PythonSyncPrunesDangling：speed_limit_sync.py 与 Go 同口径，不复制指向不存在出站的规则。
func TestV1539PythonSyncPrunesDangling(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("没有 python3")
	}
	conf := v1539LimiterFixture(t)
	// 别的文件里有一条指向不存在出站的规则，final 也指向不存在的出站
	_ = os.WriteFile(filepath.Join(conf, "route.json"), []byte(`{"route": {"rules": [
	  {"auth_user": ["tuic-user1"], "domain_suffix": ["a.com"], "outbound": "fanout-exit-gone"},
	  {"auth_user": ["tuic-user1"], "domain_suffix": ["b.com"], "outbound": "direct"}
	], "final": "fanout-exit-gone"}}`), 0600)
	cmd := exec.Command("python3", "speed_limit_sync.py", "--no-check")
	cmd.Env = append(os.Environ(), "SB_CONF_DIR="+conf, "SB_SPEED_STORE="+limiterSpeedStore, "SB_BIN=/nonexistent")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("python 同步失败: %s", out)
	}
	refs := strings.Join(limiterOutboundRefs(t, conf), ",")
	if refs != "direct,final:direct" {
		t.Errorf("python 同步结果 = %s", refs)
	}
	// Go 版本结果一致
	doc := buildLimiterDoc(conf, loadSpeedUsersForTest(t))
	blob, _ := json.Marshal(doc)
	_ = os.WriteFile(filepath.Join(conf, limiterFile), blob, 0600)
	if got := strings.Join(limiterOutboundRefs(t, conf), ","); got != refs {
		t.Errorf("Go 与 python 结果不一致: %s vs %s", got, refs)
	}
}

func loadSpeedUsersForTest(t *testing.T) map[string]map[string]any {
	u, ok := loadLimiterUsers()
	if !ok {
		t.Fatal("读限速数据失败")
	}
	return u
}

// ---- v1.5.39：Hysteria2 添加时开端口跳跃 / 混淆，管理里切换混淆类型 ----

// 脚本 hy2_obfs_link_param 识别 Gecko 混淆用的正则（新参数名，Throne 认的写法）。
var scriptGeckoRe = regexp.MustCompile(`obfs=gecko&obfs-password=[^&#]+&min_packet_size=[^&#]+&max_packet_size=[^&#]+`)

func TestV1539Hy2ObfsConfigRealCheck(t *testing.T) {
	setupPanel(t)
	for _, typ := range []string{"salamander", "gecko"} {
		typ := typ
		t.Run(typ, func(t *testing.T) {
			doc, _, err := buildInboundDoc(nodeCreateSpec{Kind: "hysteria2", Obfs: typ}, 1, 20001)
			if err != nil {
				t.Fatal(err)
			}
			ib := firstInbound(doc)
			o := obj(ib["obfs"])
			if str(o["type"]) != typ || len(str(o["password"])) != 20 {
				t.Fatalf("obfs = %v", o)
			}
			if typ == "gecko" && (num(o["min_packet_size"]) != 512 || num(o["max_packet_size"]) != 1200) {
				t.Fatalf("gecko 包长参数不对: %v", o)
			}
			if typ == "salamander" && (o["min_packet_size"] != nil || o["max_packet_size"] != nil) {
				t.Fatalf("salamander 不该有包长参数: %v", o)
			}
			cert, key := testSelfSignedCert(t, "www.bing.com")
			tls := obj(ib["tls"])
			tls["certificate_path"], tls["key_path"] = cert, key
			checkInboundWithRealBin(t, ib)
		})
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Kind: "hysteria2", Obfs: "xor"}, 1, 20001); err == nil {
		t.Error("不支持的混淆类型应当报错")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Kind: "tuic", Obfs: "salamander"}, 1, 20001); err == nil {
		t.Error("非 Hysteria2 开混淆应当报错")
	}
}

func TestV1539CreateHy2WithHopAndObfs(t *testing.T) {
	lp, fake := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23456, HopMin: 20000, HopMax: 20100, Obfs: "gecko"})
	if err != nil {
		t.Fatalf("建 hy2 失败: %v", err)
	}
	if !n.HopOn || n.HopRange != "20000-20100" || !n.ObfsOn || n.ObfsType != "gecko" {
		t.Fatalf("返回的节点状态不对: hop=%v %q obfs=%v %q", n.HopOn, n.HopRange, n.ObfsOn, n.ObfsType)
	}
	if !fake.has("nft add rule ip hysteria_nat prerouting udp dport 20000-20100 dnat to :23456 comment Hysteria2_Hop_1") {
		t.Errorf("没写跳跃规则: %v", fake.calls)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	link := string(blob)
	if !scriptGeckoRe.MatchString(link) {
		t.Errorf("链接里的 gecko 参数脚本认不出: %s", link)
	}
	if !strings.Contains(link, "&alpn=h3&obfs=gecko") || !strings.Contains(link, "&mport=23456,20000-20100#") {
		t.Errorf("链接参数顺序应与脚本一致（…&alpn=h3&obfs…&mport=…）: %s", link)
	}
	doc, _ := readNodeDoc("hysteria2-1.json")
	pw := str(obj(firstInbound(doc)["obfs"])["password"])
	if !strings.Contains(link, "obfs-password="+pw) {
		t.Errorf("链接密码与配置不一致: %s vs %s", link, pw)
	}

	// 切到 salamander：gecko 参数去掉，mport 保留在最后
	pw2, err := setHy2Obfs("hysteria2-1.json", "salamander", "", hy2PktSizes{})
	if err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	link = string(blob)
	if strings.Contains(link, "obfs-min") || strings.Contains(link, "min_packet_size") || !strings.Contains(link, "obfs=salamander&obfs-password="+pw2+"&mport=23456,20000-20100") {
		t.Errorf("切到 salamander 后链接不对: %s", link)
	}
	doc, _ = readNodeDoc("hysteria2-1.json")
	if o := obj(firstInbound(doc)["obfs"]); str(o["type"]) != "salamander" || o["min_packet_size"] != nil {
		t.Errorf("切到 salamander 后配置不对: %v", o)
	}
	n2, _, _ := loadNode("hysteria2-1.json")
	if !n2.ObfsOn || n2.ObfsType != "salamander" || hy2ObfsPassword(n2) != pw2 {
		t.Errorf("读回的混淆状态不对: %v %q", n2.ObfsOn, n2.ObfsType)
	}
	// 关混淆：mport 不受影响
	if _, err := setHy2Obfs("hysteria2-1.json", "", "", hy2PktSizes{}); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if strings.Contains(string(blob), "obfs") || !strings.Contains(string(blob), "mport=23456,20000-20100") {
		t.Errorf("关混淆后链接不对: %s", blob)
	}
}

func TestV1539CreateHy2SalamanderNoHop(t *testing.T) {
	lp, fake := setupPanel(t)
	if _, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23457, Obfs: "salamander"}); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "&alpn=h3&obfs=salamander&obfs-password=") || strings.Contains(string(blob), "mport") {
		t.Errorf("salamander 链接不对: %s", blob)
	}
	if fake.has("nft add rule ip hysteria_nat") {
		t.Error("没开跳跃不该写 nft 规则")
	}
}

func TestV1539CreateHy2BadHopRange(t *testing.T) {
	lp, _ := setupPanel(t)
	for _, c := range [][2]int{{20100, 20000}, {20000, 0}, {1000, 3000}} {
		if _, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23458, HopMin: c[0], HopMax: c[1]}); err == nil {
			t.Errorf("区间 %v 应当被拒绝", c)
		}
	}
	if fileExists(filepath.Join(lp.ConfDir, "hysteria2-1.json")) {
		t.Error("区间不对时不该留下入站文件")
	}
	if _, err := createNode(nodeCreateSpec{Kind: "tuic", Port: 23459, HopMin: 20000, HopMax: 20100}); err == nil {
		t.Error("非 Hysteria2 开跳跃应当被拒绝")
	}
}

func TestV1539ParseHy2HopRange(t *testing.T) {
	out := `table ip hysteria_nat {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		udp dport 30000-30100 dnat to :1234 comment "Hysteria2_Hop_10"
		udp dport 20000-20100 dnat to :23456 comment "Hysteria2_Hop_1"
	}
}`
	if lo, hi, ok := parseHy2HopRange(out, 1); !ok || lo != 20000 || hi != 20100 {
		t.Errorf("编号 1 区间 = %d-%d %v", lo, hi, ok)
	}
	if lo, hi, ok := parseHy2HopRange(out, 10); !ok || lo != 30000 || hi != 30100 {
		t.Errorf("编号 10 区间 = %d-%d %v", lo, hi, ok)
	}
	if _, _, ok := parseHy2HopRange(out, 2); ok {
		t.Error("编号 2 没有跳跃")
	}
}

// 改端口时跳跃规则的 dnat 目标和链接里的 mport 都要跟着换。
func TestV1539SetPortKeepsHop(t *testing.T) {
	lp, fake := setupPanel(t)
	if _, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23456, HopMin: 20000, HopMax: 20100}); err != nil {
		t.Fatal(err)
	}
	fake.out["nft list chain ip hysteria_nat prerouting"] = `udp dport 20000-20100 dnat to :23456 comment "Hysteria2_Hop_1"`
	mark := fake.snapshot()
	if _, err := setNodePort("hysteria2-1.json", 23999); err != nil {
		t.Fatal(err)
	}
	if !fake.hasSince(mark, "nft add rule ip hysteria_nat prerouting udp dport 20000-20100 dnat to :23999") {
		t.Errorf("改端口后跳跃规则没跟上: %v", fake.calls[mark:])
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), ":23999/") || !strings.Contains(string(blob), "mport=23999,20000-20100") {
		t.Errorf("改端口后链接不对: %s", blob)
	}
	n, _, _ := loadNode("hysteria2-1.json")
	if !n.HopOn || n.HopRange != "20000-20100" {
		t.Errorf("跳跃状态读回不对: %v %q", n.HopOn, n.HopRange)
	}
}
