package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// warpOutboundFixture 把状态文件指到临时目录，探针/注册换成桩。
func warpOutboundFixture(t *testing.T) (dir string, probe *struct{ listening, socks bool }, regCount *int) {
	t.Helper()
	dir = t.TempDir()
	oldLayout, oldProbe, oldReg := layoutOverride, warpBackendProbe, warpOutboundRegister
	layoutOverride = &panelLayout{WarpFile: filepath.Join(dir, "warp-nodes.json")}
	p := &struct{ listening, socks bool }{}
	warpBackendProbe = func() (bool, bool) { return p.listening, p.socks }
	count := 0
	warpOutboundRegister = func(ctx context.Context) (*warpIdentity, error) {
		count++
		priv, pub, err := warpGenKeyPair()
		if err != nil {
			return nil, err
		}
		_, peerPub, err := warpGenKeyPair()
		if err != nil {
			return nil, err
		}
		_ = pub
		return &warpIdentity{
			Name: "fanout-warp-outbound", Type: "wireguard",
			PrivateKey: priv, PeerPublicKey: peerPub,
			IPv4: "172.16.0.2", IPv6: "2606:4700:110:8f00::2",
			Endpoint: "162.159.192.1:2408", Reserved: [3]int{1, 2, 3},
		}, nil
	}
	warpHealState.Lock()
	warpHealState.running, warpHealState.last = false, time.Time{}
	warpHealState.Unlock()
	t.Cleanup(func() {
		layoutOverride, warpBackendProbe, warpOutboundRegister = oldLayout, oldProbe, oldReg
	})
	return dir, p, &count
}

func TestEnsureWarpBackendRegistersOnce(t *testing.T) {
	dir, probe, regCount := warpOutboundFixture(t)
	// 没人听：注册补装
	msg, err := ensureWarpBackend(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "已自动安装 WARP 后端") {
		t.Errorf("补装说明不对: %q", msg)
	}
	if *regCount != 1 {
		t.Fatalf("注册次数 = %d, want 1", *regCount)
	}
	st, err := os.Stat(filepath.Join(dir, "warp-outbound.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("状态文件权限 = %o, want 600（含私钥）", st.Mode().Perm())
	}
	if warpBackendIdentity() == nil {
		t.Fatal("补装后应当能读到身份")
	}
	// 已装：不重复注册，即使此刻端口没在听（sing-box 还没起）
	probe.listening, probe.socks = false, false
	msg, err = ensureWarpBackend(context.Background())
	if err != nil || msg != "" {
		t.Errorf("已装时应当直接就绪: msg=%q err=%v", msg, err)
	}
	if *regCount != 1 {
		t.Errorf("已装不该重复注册，注册次数 = %d", *regCount)
	}
}

func TestEnsureWarpBackendExternalSocks(t *testing.T) {
	_, probe, regCount := warpOutboundFixture(t)
	probe.listening, probe.socks = true, true
	msg, err := ensureWarpBackend(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "已有 socks5") {
		t.Errorf("外部 socks 说明不对: %q", msg)
	}
	if *regCount != 0 {
		t.Error("外部已有 socks5 时不该注册身份")
	}
	if warpBackendIdentity() != nil {
		t.Error("external 模式不该生成面板后端配置")
	}
}

func TestEnsureWarpBackendPortOccupied(t *testing.T) {
	_, probe, regCount := warpOutboundFixture(t)
	probe.listening, probe.socks = true, false
	if _, err := ensureWarpBackend(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "已被其他程序占用") {
		t.Errorf("端口被非 socks 程序占用应当明确报错: %v", err)
	}
	if *regCount != 0 {
		t.Error("端口被占时不该注册身份抢端口")
	}
}

func TestEnsureWarpBackendRegisterFails(t *testing.T) {
	warpOutboundFixture(t)
	warpOutboundRegister = func(ctx context.Context) (*warpIdentity, error) {
		return nil, fmt.Errorf("429 too many requests")
	}
	if _, err := ensureWarpBackend(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "自动安装 WARP 后端失败") {
		t.Errorf("注册失败应当报错: %v", err)
	}
	if warpBackendIdentity() != nil {
		t.Error("注册失败不该留下 managed 身份")
	}
}

func testWarpIdentity(t *testing.T) *warpIdentity {
	t.Helper()
	priv, _, err := warpGenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerPub, err := warpGenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &warpIdentity{
		Type: "wireguard", PrivateKey: priv, PeerPublicKey: peerPub,
		IPv4: "172.16.0.2", Endpoint: "162.159.192.1:2408", Reserved: [3]int{1, 2, 3},
	}
}

func TestBuildFanoutFilesWarpBackend(t *testing.T) {
	id := testWarpIdentity(t)
	rule := &RouteRule{ID: 1, Enabled: true, Users: []string{"u1"}, Outbound: warpOutboundTag, Domains: []string{"ip.sb"}}
	existing := []*adoptedInbound{{Tag: "anytls-1", Users: []string{"u1"}}}
	f := buildFanoutFiles([]*RouteRule{rule}, existing, nil,
		buildOptions{Foreign: testForeign(), WarpBackend: id})
	outDoc := f[fanoutOutboundsFile].(map[string]any)
	eps, _ := outDoc["endpoints"].([]any)
	ibs, _ := outDoc["inbounds"].([]any)
	if len(eps) != 1 || eps[0].(map[string]any)["tag"] != warpBackendOutTag {
		t.Errorf("应当生成 fanout-warp-out endpoint: %v", outDoc)
	}
	if len(ibs) != 1 || ibs[0].(map[string]any)["listen_port"] != warpBackendPort ||
		ibs[0].(map[string]any)["listen"] != "127.0.0.1" {
		t.Errorf("应当生成只听本机 40000 的 socks 入站: %v", outDoc)
	}
	rules := f[fanoutRouteFile].(map[string]any)["route"].(map[string]any)["rules"].([]any)
	if len(rules) == 0 || rules[0].(map[string]any)["outbound"] != warpBackendOutTag {
		t.Errorf("路由第一条应当是补装入站 → WARP endpoint: %v", rules)
	}

	// 规则停用：后端配置回收
	rule.Enabled = false
	f = buildFanoutFiles([]*RouteRule{rule}, existing, nil,
		buildOptions{Foreign: testForeign(), WarpBackend: id})
	outDoc = f[fanoutOutboundsFile].(map[string]any)
	if _, ok := outDoc["endpoints"]; ok {
		t.Error("没有启用规则指向 warp-40000 时不该生成后端配置")
	}
	// 没注册身份：不生成（外部 socks 场景）
	rule.Enabled = true
	f = buildFanoutFiles([]*RouteRule{rule}, existing, nil, buildOptions{Foreign: testForeign()})
	outDoc = f[fanoutOutboundsFile].(map[string]any)
	if _, ok := outDoc["endpoints"]; ok {
		t.Error("没有身份时不该生成后端配置")
	}
}

// 保存指向 warp-40000 的规则：自动补装、配置落地、删规则回收、再存不重复注册。
func TestSaveRuleWarpOutboundAutoInstall(t *testing.T) {
	conf, _, _, _ := sbFixture(t)
	useFakeSingBox(t, conf)
	_, _, regCount := warpOutboundFixture(t)
	n, err := openNative(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()

	saved, err := n.SaveRule(RuleInput{Users: []string{"u1"}, Outbound: warpOutboundTag, Domains: "ip.sb"}, nil)
	if err != nil {
		t.Fatalf("选 warp 出站保存应当自动补装成功: %v", err)
	}
	if !strings.Contains(saved.Notice, "已自动安装 WARP 后端") {
		t.Errorf("保存结果应当带补装说明: %q", saved.Notice)
	}
	if *regCount != 1 {
		t.Fatalf("注册次数 = %d, want 1", *regCount)
	}
	blob, _ := os.ReadFile(filepath.Join(conf, fanoutOutboundsFile))
	for _, want := range []string{warpBackendOutTag, warpBackendInTag, `"listen_port": 40000`} {
		if !strings.Contains(string(blob), want) {
			t.Errorf("fanout-outbounds.json 缺少 %s: %s", want, blob)
		}
	}
	rules, _, raw := readRoute(t, conf)
	if len(rules) == 0 || rules[0]["outbound"] != warpBackendOutTag {
		t.Errorf("路由第一条应当是补装入站 → endpoint: %s", raw)
	}
	// notice 不落盘
	if stored := n.Rules(); len(stored) != 1 || stored[0].Notice != "" {
		t.Errorf("notice 不该存进规则: %+v", stored)
	}

	// 删规则：后端配置回收，身份保留
	if err := n.DeleteRule(saved.ID, nil); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(filepath.Join(conf, fanoutOutboundsFile))
	if strings.Contains(string(blob), warpBackendOutTag) {
		t.Errorf("删规则后后端配置应当回收: %s", blob)
	}
	// 再存一条：复用身份，不重复注册
	if _, err := n.SaveRule(RuleInput{Users: []string{"u1"}, Outbound: warpOutboundTag, Domains: "ip.sb"}, nil); err != nil {
		t.Fatal(err)
	}
	if *regCount != 1 {
		t.Errorf("再选 warp 出站不该重复注册，注册次数 = %d", *regCount)
	}
}

// 端口被占：保存明确报错，规则不落盘。
func TestSaveRuleWarpOutboundPortOccupied(t *testing.T) {
	conf, _, _, _ := sbFixture(t)
	useFakeSingBox(t, conf)
	_, probe, _ := warpOutboundFixture(t)
	probe.listening, probe.socks = true, false
	n, err := openNative(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if _, err := n.SaveRule(RuleInput{Users: []string{"u1"}, Outbound: warpOutboundTag, Domains: "ip.sb"}, nil); err == nil ||
		!strings.Contains(err.Error(), "已被其他程序占用") {
		t.Fatalf("端口被占保存应当报错: %v", err)
	}
	if len(n.Rules()) != 0 {
		t.Error("补装失败时规则不该保存")
	}
}

// 存量自愈：规则先存在、后端没装，HealWarpOutbound 后台补装并写配置。
func TestHealWarpOutboundExistingRule(t *testing.T) {
	conf, _, _, _ := sbFixture(t)
	useFakeSingBox(t, conf)
	_, _, regCount := warpOutboundFixture(t)
	n, err := openNative(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	// 模拟存量规则：直接塞进 store（绕过 SaveRule 的补装）
	n.mu.Lock()
	n.store.Rules = append(n.store.Rules, &RouteRule{
		ID: 1, Enabled: true, Users: []string{"u1"}, Outbound: warpOutboundTag, Domains: []string{"ip.sb"},
	})
	n.mu.Unlock()

	n.HealWarpOutbound(nil)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		blob, _ := os.ReadFile(filepath.Join(conf, fanoutOutboundsFile))
		if strings.Contains(string(blob), warpBackendOutTag) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	blob, _ := os.ReadFile(filepath.Join(conf, fanoutOutboundsFile))
	if !strings.Contains(string(blob), warpBackendOutTag) {
		t.Fatalf("自愈后应当写出后端配置: %s", blob)
	}
	if *regCount != 1 {
		t.Errorf("自愈注册次数 = %d, want 1", *regCount)
	}
}

// 真实 sing-box check：补装生成的 endpoint + 入站 + 路由与 warp-40000 出站共存。
func TestWarpBackendRealSingBoxCheck(t *testing.T) {
	bin := filepath.Join(os.Getenv("HOME"), "workspace", "sb-check", "sing-box")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("没有本地 sing-box 二进制")
	}
	dir := t.TempDir()
	id := testWarpIdentity(t)
	rule := &RouteRule{ID: 1, Enabled: true, Users: []string{"u1"}, Outbound: warpOutboundTag, Domains: []string{"ip.sb"}}
	existing := []*adoptedInbound{{Tag: "socks-in", Users: []string{"u1"}}}
	built := buildFanoutFiles([]*RouteRule{rule}, existing, nil,
		buildOptions{Foreign: testForeign(), WarpBackend: id})
	files, err := encodeFiles(built)
	if err != nil {
		t.Fatal(err)
	}
	extra := map[string]string{
		"config.json":    `{"log":{"level":"warn"}}`,
		"outbounds.json": `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"socks","tag":"warp-40000","server":"127.0.0.1","server_port":40000}]}`,
		"inbound.json":   `{"inbounds":[{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":41080,"users":[{"username":"u1","password":"p"}]}]}`,
		"route.json":     `{"route":{"final":"direct"}}`,
	}
	for name, body := range extra {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, blob := range files {
		if err := os.WriteFile(filepath.Join(dir, name), blob, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(bin, "check", "-C", dir).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check 失败: %v\n%s", err, out)
	}
	// 配置里不能出现脚本写死的共享身份 endpoint
	blob, _ := json.Marshal(built)
	if strings.Contains(string(blob), "wireguard-out") {
		t.Error("不该依赖 sb.sh 预写的 wireguard-out 共享身份")
	}
}
