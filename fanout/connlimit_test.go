package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeFakeKernel 在 lp.Bin 放一个假内核：带标记字符串的 shell
// 脚本（check 直接成功），探针按字符串命中与否判定新旧内核。
func writeFakeKernel(t *testing.T, lp panelLayout, markers ...string) {
	t.Helper()
	body := "#!/bin/sh\n# " + strings.Join(markers, " ") + "\nexit 0\n"
	if err := os.WriteFile(lp.Bin, []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
}

// newKernelMarkers 是带真实 IP 还原（trusted_source_header +
// PROXY protocol）与连接时省份门控的新内核；midKernelMarkers 是只有旧
// trusted_x_forwarded_for 布尔的中间版。
const newKernelMarkers = "bandwidth-limiter inbound_ip_limits inbound_allowed_provinces trusted_x_forwarded_for trusted_source_header fanout_proxy_protocol_v1"
const midKernelMarkers = "bandwidth-limiter inbound_ip_limits trusted_x_forwarded_for"

// 内核探针：标记在才算支持；换内核（大小变）缓存失效重探。
func TestKernelProbeMarkers(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, "bandwidth-limiter")
	if !speedReady() || connIPLimitReady() || provinceLimitReady() || trustedXFFReady() ||
		trustedSourceReady() || proxyProtocolReady() {
		t.Fatalf("旧内核应只有 speedReady: %v %v %v %v %v %v",
			speedReady(), connIPLimitReady(), provinceLimitReady(), trustedXFFReady(),
			trustedSourceReady(), proxyProtocolReady())
	}
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	if provinceLimitReady() || !trustedXFFReady() || trustedSourceReady() || proxyProtocolReady() {
		t.Fatalf("中间版应只有旧布尔: prov=%v xff=%v source=%v proxy=%v",
			provinceLimitReady(), trustedXFFReady(), trustedSourceReady(), proxyProtocolReady())
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	if !speedReady() || !connIPLimitReady() || !provinceLimitReady() || !trustedXFFReady() ||
		!trustedSourceReady() || !proxyProtocolReady() {
		t.Fatalf("新内核标记都应命中: %v %v %v %v %v %v",
			speedReady(), connIPLimitReady(), provinceLimitReady(), trustedXFFReady(),
			trustedSourceReady(), proxyProtocolReady())
	}
	_ = os.Remove(lp.Bin)
	if speedReady() || connIPLimitReady() || provinceLimitReady() || trustedXFFReady() ||
		trustedSourceReady() || proxyProtocolReady() {
		t.Fatal("内核文件不存在时探针应全 false")
	}
}

// 连接时 IP 限制字段生成：新内核下发 users[].ip_limit（用户级）
// 与 inbound_ip_limits（节点总量，按入站 tag 不是文件名）；
// 旧内核一律不下发（unknown field 会 FATAL），inbound 规则与
// 占位名单照常（轮询踢兜底）。
func TestLimiterDocConnIPLimitFields(t *testing.T) {
	lp := setupExpiryUser(t)
	st := &userLimitStore{
		Users: map[string]*userLimitEntry{"alice": {IPLimit: 2}},
		Nodes: map[string]int{"vless-1.json": 3},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}

	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	doc := buildLimiterDoc(lp.ConfDir, nil)
	blob, _ := json.Marshal(doc)
	s := string(blob)
	for _, want := range []string{`"name":"alice"`, `"ip_limit":2`, `"inbound_ip_limits":{"vless-1":3}`,
		`"inbound":["vless-1"],"outbound":"limit-users"`, `"name":""`} {
		if !strings.Contains(s, want) {
			t.Errorf("新内核 limiter 文档缺 %s: %s", want, s)
		}
	}
	// bob 没设用户级限制：不带 ip_limit（只占位认连接）
	var parsed struct {
		Outbounds []struct {
			Users []map[string]any `json:"users"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(blob, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, u := range parsed.Outbounds[0].Users {
		if u["name"] == "bob" {
			if _, ok := u["ip_limit"]; ok {
				t.Errorf("bob 不应带 ip_limit: %v", u)
			}
		}
	}

	writeFakeKernel(t, lp, "bandwidth-limiter")
	doc = buildLimiterDoc(lp.ConfDir, nil)
	blob, _ = json.Marshal(doc)
	s = string(blob)
	if strings.Contains(s, "ip_limit") || strings.Contains(s, "inbound_ip_limits") {
		t.Errorf("旧内核不应下发连接时限制字段: %s", s)
	}
	if !strings.Contains(s, `"name":"alice"`) || !strings.Contains(s, `"name":"bob"`) ||
		!strings.Contains(s, `"inbound":["vless-1"],"outbound":"limit-users"`) {
		t.Errorf("旧内核占位名单与 inbound 规则应照常生成（轮询踢兜底）: %s", s)
	}
}

// Python 同步脚本同口径：新内核生成两字段，旧内核不生成。
func TestPythonSyncConnIPLimitFields(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("没有 python3")
	}
	lp := setupExpiryUser(t)
	st := &userLimitStore{
		Users: map[string]*userLimitEntry{"alice": {IPLimit: 2}},
		Nodes: map[string]int{"vless-1.json": 3},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	run := func() string {
		cmd := exec.Command("python3", "speed_limit_sync.py", "--no-check")
		cmd.Env = append(os.Environ(),
			"SB_CONF_DIR="+lp.ConfDir,
			"SB_SPEED_STORE="+filepath.Join(lp.UserManagerDir, "speed_limits.json"),
			"SB_USER_LIMITS="+userLimitsPath(),
			"SB_BIN="+lp.Bin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python 同步失败: %s", out)
		}
		blob, err := os.ReadFile(filepath.Join(lp.ConfDir, limiterFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(blob)
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	s := run()
	if !strings.Contains(s, `"ip_limit": 2`) || !strings.Contains(s, `"inbound_ip_limits"`) || !strings.Contains(s, `"vless-1": 3`) ||
		!strings.Contains(s, `"inbound": [`) || !strings.Contains(s, `"name": ""`) {
		t.Errorf("python 新内核应生成连接时限制字段与 inbound 规则: %s", s)
	}
	writeFakeKernel(t, lp, "bandwidth-limiter")
	s = run()
	if strings.Contains(s, "ip_limit") {
		t.Errorf("python 旧内核不应下发连接时限制字段: %s", s)
	}
	if !strings.Contains(s, `"name": "alice"`) || !strings.Contains(s, `"inbound": [`) {
		t.Errorf("python 旧内核占位名单与 inbound 规则应照常: %s", s)
	}
}

// 真实 IP 还原下发判定：新内核所有节点都给 CF 官方段（不看 CDN
// 识别），隧道再并上回环；非隧道节点绝不带回环；中间版只有识别
// 出的 CDN/隧道退旧布尔、直连不下；再旧什么都不下发。非专用
// Quick 靠链接备注「临时隧道-」认。
func TestNodeTrustedSourcePlan(t *testing.T) {
	lp, _ := setupPanel(t)
	cdn := &node{Kind: "vless-ws", Transport: "ws", CDNDomains: []string{"cdn.example.com"}}
	direct := &node{Kind: "vless-ws", Transport: "ws"}
	tunnel := &node{Kind: "vless-ws", Transport: "ws", Links: []string{"vless://x@h:443#🌐Tunnel-vless-ws"}}
	quick := &node{Kind: "vless-ws", Transport: "ws", Quick: true}
	quickLink := &node{Kind: "vless-ws", Transport: "ws",
		Links: []string{"vless://x@h:443?type=ws#" + urlEscape("🌐临时隧道-vless-ws-1")}}
	both := &node{Kind: "vless-ws", Transport: "ws", CDNDomains: []string{"cdn.example.com"},
		Links: []string{"vless://x@h:443#🌐Tunnel-vless-ws"}}

	if !nodeBehindProxy(quickLink) {
		t.Error("非专用 Quick 链接（备注临时隧道-）应算经代理")
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	plan := nodeTrustedSourcePlan(cdn)
	if plan.legacy || len(plan.peers) != len(cloudflareRangesBuiltinV4)+len(cloudflareRangesBuiltinV6) {
		t.Fatalf("CDN peers 应是 CF 官方 v4+v6: %v", plan.peers)
	}
	for _, want := range []string{"173.245.48.0/20", "104.16.0.0/13", "2400:cb00::/32", "2c0f:f248::/32"} {
		found := false
		for _, peer := range plan.peers {
			if peer == want {
				found = true
			}
		}
		if !found {
			t.Errorf("CDN peers 缺官方段 %s", want)
		}
	}
	cfJoined := strings.Join(cloudflareTrustedPeers(), ",")
	for name, n := range map[string]*node{"固定隧道": tunnel, "专用Quick": quick, "非专用Quick": quickLink} {
		plan = nodeTrustedSourcePlan(n)
		if strings.Join(plan.peers, ",") != cfJoined+",127.0.0.1/32,::1/128" || plan.legacy {
			t.Errorf("%s peers 应是 CF 段 + 回环: %+v", name, plan)
		}
	}
	plan = nodeTrustedSourcePlan(both)
	joined := strings.Join(plan.peers, ",")
	if !strings.Contains(joined, "173.245.48.0/20") || !strings.Contains(joined, "127.0.0.1/32") {
		t.Errorf("CDN+隧道 peers 应取并集: %v", plan.peers)
	}
	// 直连（没识别成 CDN）节点也给 CF 段、但不带回环：用户手动套
	// CF 或链接备注对不上时照样能还原，非隧道不采信回环转来的头。
	if plan = nodeTrustedSourcePlan(direct); strings.Join(plan.peers, ",") != cfJoined || plan.legacy {
		t.Errorf("直连节点新内核应只下发 CF 段: %+v", plan)
	}
	if plan = nodeTrustedSourcePlan(cdn); strings.Contains(strings.Join(plan.peers, ","), "127.0.0.1") {
		t.Errorf("CDN（非隧道）节点不应带回环: %v", plan.peers)
	}
	// 中间版（只有旧布尔）：退旧布尔，不下发新字段。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	for _, n := range []*node{cdn, tunnel, quick, quickLink} {
		if plan = nodeTrustedSourcePlan(n); !plan.legacy || len(plan.peers) != 0 {
			t.Errorf("中间版应退旧布尔: %+v", plan)
		}
	}
	if plan = nodeTrustedSourcePlan(direct); plan.legacy || len(plan.peers) != 0 {
		t.Errorf("中间版直连节点不应下旧布尔（无对端校验）: %+v", plan)
	}
	// 再旧（连布尔都没有）：什么都不下发。
	writeFakeKernel(t, lp, "bandwidth-limiter")
	if plan = nodeTrustedSourcePlan(cdn); plan.legacy || len(plan.peers) != 0 {
		t.Errorf("旧内核不应下发任何还原字段: %+v", plan)
	}
}

// applyTrustedSource：新字段 transport 类写 transport 层、naive
// 写入站顶层，旧布尔摘除；legacy 只留布尔；空 plan 摘干净；
// 无 transport / quic 里的手改字段摘掉；proxy_protocol 按
// stripProxy 摘或保留。
func TestApplyTrustedSource(t *testing.T) {
	doc := map[string]any{"inbounds": []any{
		map[string]any{"type": "vless", "tag": "a", "proxy_protocol": true,
			"transport": map[string]any{"type": "ws", "path": "/x", "trusted_x_forwarded_for": true}},
		map[string]any{"type": "naive", "tag": "b"},
		map[string]any{"type": "vless", "tag": "c", "trusted_source_header": "X-Real-IP"},
		map[string]any{"type": "vless", "tag": "d",
			"transport": map[string]any{"type": "quic", "trusted_source_peers": []any{"0.0.0.0/0"}}},
		map[string]any{"type": "trojan", "tag": "e",
			"transport": map[string]any{"type": "grpc", "trusted_x_forwarded_for": true}},
	}}
	peers := []string{"127.0.0.1/32", "::1/128"}
	if !applyTrustedSource(doc, trustedSourcePlan{peers: peers}, true) {
		t.Fatal("应有改动")
	}
	ibs := inboundsOf(doc)
	tr := obj(ibs[0]["transport"])
	if tr["trusted_source_header"] != "CF-Connecting-IP" ||
		!strListEqual(tr["trusted_source_peers"], peers) {
		t.Errorf("ws transport 应带新字段: %v", tr)
	}
	if _, ok := tr["trusted_x_forwarded_for"]; ok {
		t.Errorf("新字段下发时旧布尔应摘掉: %v", tr)
	}
	if _, ok := ibs[0]["proxy_protocol"]; ok {
		t.Errorf("手改 proxy_protocol 应摘掉: %v", ibs[0])
	}
	if ibs[1]["trusted_source_header"] != "CF-Connecting-IP" ||
		!strListEqual(ibs[1]["trusted_source_peers"], peers) {
		t.Errorf("naive 入站顶层应带新字段: %v", ibs[1])
	}
	if _, ok := ibs[2]["trusted_source_header"]; ok {
		t.Errorf("无 transport 入站顶层手改字段应摘掉: %v", ibs[2])
	}
	if _, ok := obj(ibs[3]["transport"])["trusted_source_peers"]; ok {
		t.Errorf("quic transport 手改字段应摘掉: %v", ibs[3])
	}
	if applyTrustedSource(doc, trustedSourcePlan{peers: peers}, true) {
		t.Error("幂等：第二次不应再改")
	}
	// stripProxy=false 保留 proxy_protocol（SNI 分流节点）。
	ibs[0]["proxy_protocol"] = true
	if applyTrustedSource(doc, trustedSourcePlan{peers: peers}, false) {
		t.Error("保护 proxy_protocol 时不应改动")
	}
	// legacy：只留旧布尔，新字段摘干净。
	if !applyTrustedSource(doc, trustedSourcePlan{legacy: true}, true) {
		t.Fatal("退 legacy 应有改动")
	}
	blob, _ := json.Marshal(doc)
	if strings.Contains(string(blob), "trusted_source_") ||
		!strings.Contains(string(blob), `"trusted_x_forwarded_for":true`) {
		t.Errorf("legacy 应只有旧布尔: %s", blob)
	}
	// 空 plan：全部摘干净。
	if !applyTrustedSource(doc, trustedSourcePlan{}, true) {
		t.Fatal("摘除应有改动")
	}
	blob, _ = json.Marshal(doc)
	if strings.Contains(string(blob), "trusted_") || strings.Contains(string(blob), "proxy_protocol") {
		t.Errorf("空 plan 应摘干净: %s", blob)
	}
	if applyTrustedSource(doc, trustedSourcePlan{}, true) {
		t.Error("幂等：摘干净后不应再改")
	}
}

// 对账集成：CDN 节点补新字段、非专用 Quick 补回环 peers、直连
// 节点手改字段摘掉、关 CDN 摘字段、内核降级退旧布尔再升级
// 回新字段；存量 IP 限制记录不动。
func TestSyncTrustedSourceReconcile(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	wsNode := `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23456,` +
		`"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}],` +
		`"transport":{"type":"ws","path":"/alicepath"}}]}`
	writeTestNode(t, lp, "vless-ws-1.json", wsNode)
	directNode := strings.Replace(wsNode, "vless-ws-1", "vless-ws-2", 1)
	directNode = strings.Replace(directNode, `"transport":{"type":"ws","path":"/alicepath"}`,
		`"proxy_protocol":true,"transport":{"type":"ws","path":"/alicepath","trusted_source_header":"CF-Connecting-IP","trusted_source_peers":["0.0.0.0/0"]}`, 1)
	writeTestNode(t, lp, "vless-ws-2.json", directNode)
	quickNode := strings.Replace(wsNode, "vless-ws-1", "vless-ws-3", 1)
	writeTestNode(t, lp, "vless-ws-3.json", quickNode)
	cdnLink := "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/alicepath#%F0%9F%8C%90_vless-ws_cdn\n"
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"), []byte(cdnLink), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-2.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@example.com:23456#vless-ws-2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	quickLink := "vless://11111111-2222-3333-4444-555555555555@h:443?type=ws#" +
		urlEscape("🌐临时隧道-vless-ws-3") + "\n"
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-3.txt"), []byte(quickLink), 0644); err != nil {
		t.Fatal(err)
	}
	// 存量已设限制后开 CDN：限制记录保留，对账补字段让它生效。
	st := &userLimitStore{Users: map[string]*userLimitEntry{},
		Nodes: map[string]int{"vless-ws-1.json": 2}}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	read := func(file string) string {
		blob, err := os.ReadFile(filepath.Join(lp.ConfDir, file))
		if err != nil {
			t.Fatal(err)
		}
		return string(blob)
	}
	syncTrustedSource()
	got := read("vless-ws-1.json")
	if !strings.Contains(got, `"trusted_source_header": "CF-Connecting-IP"`) ||
		!strings.Contains(got, `"173.245.48.0/20"`) ||
		strings.Contains(got, "trusted_x_forwarded_for") {
		t.Errorf("CDN 节点应补新字段（CF 段 peers、无旧布尔）: %s", got)
	}
	if got = read("vless-ws-3.json"); !strings.Contains(got, `"127.0.0.1/32"`) ||
		!strings.Contains(got, "173.245.48.0/20") {
		t.Errorf("非专用 Quick 应补 CF 段 + 回环 peers: %s", got)
	}
	if got = read("vless-ws-2.json"); strings.Contains(got, "0.0.0.0/0") ||
		strings.Contains(got, "proxy_protocol") || strings.Contains(got, "127.0.0.1") ||
		!strings.Contains(got, `"173.245.48.0/20"`) {
		t.Errorf("直连 ws 节点手改 peers/proxy_protocol 应改回面板口径（CF 段、无回环）: %s", got)
	}
	if nodeIPLimitOf("vless-ws-1.json") != 2 {
		t.Error("对账不应动存量 IP 限制记录")
	}
	// 内核降级到中间版：退旧布尔，新字段摘掉。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	syncTrustedSource()
	if got = read("vless-ws-1.json"); !strings.Contains(got, `"trusted_x_forwarded_for": true`) ||
		strings.Contains(got, "trusted_source_") {
		t.Errorf("降级后应退旧布尔: %s", got)
	}
	// 再升级回新内核：新字段回来，旧布尔摘掉。
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	syncTrustedSource()
	if got = read("vless-ws-1.json"); !strings.Contains(got, "trusted_source_header") ||
		strings.Contains(got, "trusted_x_forwarded_for") {
		t.Errorf("升级后应回新字段: %s", got)
	}
	// 中间版内核下直连节点不该有旧布尔（降级时摘干净）。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	syncTrustedSource()
	if got = read("vless-ws-2.json"); strings.Contains(got, "trusted_") {
		t.Errorf("中间版直连节点应摘干净: %s", got)
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	// 关 CDN 后新内核仍保留 CF 段（直连同口径），旧布尔不出现。
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@example.com:23456#vless-ws-1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	syncTrustedSource()
	if got = read("vless-ws-1.json"); !strings.Contains(got, "trusted_source_header") ||
		strings.Contains(got, "trusted_x_forwarded_for") || strings.Contains(got, "127.0.0.1") {
		t.Errorf("关 CDN 后新内核应保留 CF 段（无回环）: %s", got)
	}
}

// CF 段缓存：落盘后 peers 用缓存；坏缓存/比内置快照旧的缓存
// 回退内置；cdn_sync 拉到时落盘复用（saveCloudflareRanges）。
func TestCloudflareTrustedPeersCache(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	if peers := cloudflareTrustedPeers(); len(peers) !=
		len(cloudflareRangesBuiltinV4)+len(cloudflareRangesBuiltinV6) {
		t.Fatalf("无缓存应内置快照: %v", peers)
	}
	if err := saveCloudflareRanges([]string{"203.0.113.0/24"}, []string{"2001:db8::/32"}); err != nil {
		t.Fatal(err)
	}
	if peers := cloudflareTrustedPeers(); strings.Join(peers, ",") != "203.0.113.0/24,2001:db8::/32" {
		t.Fatalf("有缓存应优先用缓存: %v", peers)
	}
	if cloudflareRangesStale(time.Now()) {
		t.Error("刚落盘的缓存不该算过期")
	}
	// 垃圾段不落盘。
	if err := saveCloudflareRanges([]string{"not-a-cidr"}, []string{"2001:db8::/32"}); err == nil {
		t.Error("非法 CIDR 应拒绝落盘")
	}
	// 坏缓存回退内置。
	if err := os.WriteFile(cloudflareRangesPath(), []byte("{bad"), 0644); err != nil {
		t.Fatal(err)
	}
	if peers := cloudflareTrustedPeers(); len(peers) < 10 {
		t.Fatalf("坏缓存应回退内置: %v", peers)
	}
}

// 旧内核警告：HTTP 类传输可伪造 XFF；存量限制 + CDN/SNI +
// 旧内核警告不生效；新内核无警告。
func TestNodeIPLimitWarn(t *testing.T) {
	lp, _ := setupPanel(t)
	ws := &node{Kind: "vless-ws", Transport: "ws", Protocol: "vless"}
	grpc := &node{Kind: "vless-grpc", Transport: "grpc", Protocol: "vless"}
	naive := &node{Kind: "naiveproxy", Protocol: "naive"}
	reality := &node{Kind: "vless-reality", Protocol: "vless"}
	hy2 := &node{Kind: "hysteria2", Protocol: "hysteria2"}
	cdnWS := &node{Kind: "vless-ws", Transport: "ws", Protocol: "vless", CDNDomains: []string{"cdn.example.com"}}
	cdnLimited := &node{Kind: "vless-ws", Transport: "ws", Protocol: "vless",
		CDNDomains: []string{"cdn.example.com"}, IPLimit: 2}
	sniLimited := &node{Kind: "vless-reality", Protocol: "vless",
		SelfSteal: true, SelfStealMode: selfStealModeSNI, IPLimit: 2}

	writeFakeKernel(t, lp, "bandwidth-limiter")
	for _, n := range []*node{ws, grpc, naive} {
		w := nodeIPLimitWarn(n)
		if !strings.Contains(w, "X-Forwarded-For") || !strings.Contains(w, "伪造") || !strings.Contains(w, "绕过") {
			t.Errorf("旧内核 %s 应警告 XFF 可伪造，实际 %q", n.Kind, w)
		}
	}
	for _, n := range []*node{reality, hy2, cdnWS} {
		if w := nodeIPLimitWarn(n); w != "" {
			t.Errorf("旧内核 %s 不应警告，实际 %q", n.Kind, w)
		}
	}
	if w := nodeIPLimitWarn(cdnLimited); !strings.Contains(w, "不生效") ||
		!strings.Contains(w, "trusted_source_header") {
		t.Errorf("存量限制+CDN+旧内核应警告不生效，实际 %q", w)
	}
	if w := nodeIPLimitWarn(sniLimited); !strings.Contains(w, "不生效") ||
		!strings.Contains(w, "PROXY") {
		t.Errorf("存量限制+SNI+旧内核应警告不生效，实际 %q", w)
	}
	// 中间版直连 ws 不再警告伪造（缺省不采信 XFF），但 CDN
	// 存量限制仍不生效。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	if w := nodeIPLimitWarn(ws); w != "" {
		t.Errorf("中间版直连不应警告伪造，实际 %q", w)
	}
	if w := nodeIPLimitWarn(cdnLimited); !strings.Contains(w, "不生效") {
		t.Errorf("中间版 CDN 存量限制仍应警告，实际 %q", w)
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	for _, n := range []*node{ws, grpc, naive, cdnLimited, sniLimited} {
		if w := nodeIPLimitWarn(n); w != "" {
			t.Errorf("新内核 %s 不应警告，实际 %q", n.Kind, w)
		}
	}
}

// 用户级设备连接数量限制挂在 CDN / 隧道 / SNI 偷自己节点上的诚实警告：
// 旧内核认不回真实 IP 时给出警告；新内核支持还原后不警告也不阻断；
// 传输带不了还原字段的 CDN 节点新内核下仍警告。/api/users 只在有用户
// 启用用户级 ip_limit 时带上警告。
func TestUserIPLimitWarnOnProxyNodes(t *testing.T) {
	lp, _ := setupPanel(t)
	cdn := &node{Kind: "vless-ws", Transport: "ws", Protocol: "vless", CDNDomains: []string{"cdn.example.com"}}
	tunnel := &node{Kind: "vless-ws", Transport: "ws", Protocol: "vless", Quick: true}
	sni := &node{Kind: "vless-reality", Protocol: "vless", SelfSteal: true, SelfStealMode: selfStealModeSNI,
		Tag: "vless-reality-1", File: "vless-reality-1.json"}
	direct := &node{Kind: "vless-reality", Protocol: "vless"}
	tcpCDN := &node{Kind: "vless-tcp", Transport: "tcp", Protocol: "vless", CDNDomains: []string{"cdn.example.com"}}

	writeFakeKernel(t, lp, "bandwidth-limiter")
	if w := userIPLimitWarnFor([]*node{direct}); w != "" {
		t.Errorf("直连节点不应警告: %q", w)
	}
	if w := userIPLimitWarnFor([]*node{cdn, direct}); !strings.Contains(w, "CDN") ||
		!strings.Contains(w, "Cloudflare") || !strings.Contains(w, "127.0.0.1") ||
		!strings.Contains(w, "trusted_source_header") || !strings.Contains(w, "误拒") {
		t.Errorf("旧内核 CDN 节点应警告来源 IP 可能误拒/误并: %q", w)
	}
	if w := userIPLimitWarnFor([]*node{tunnel}); !strings.Contains(w, "cf 临时隧道") || !strings.Contains(w, "127.0.0.1") {
		t.Errorf("旧内核隧道节点应警告 127.0.0.1: %q", w)
	}
	if w := userIPLimitWarnFor([]*node{sni}); !strings.Contains(w, "SNI") ||
		!strings.Contains(w, "PROXY protocol") || !strings.Contains(w, "127.0.0.1") {
		t.Errorf("旧内核 SNI 偷自己节点应警告 127.0.0.1: %q", w)
	}
	if w := userIPLimitWarnFor([]*node{cdn, sni}); !strings.Contains(w, "CDN") || !strings.Contains(w, "SNI") {
		t.Errorf("CDN + SNI 应合并警告: %q", w)
	}

	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	if w := userIPLimitWarnFor([]*node{cdn}); !strings.Contains(w, "trusted_source_header") {
		t.Errorf("中间版 CDN 仍应警告: %q", w)
	}

	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	for _, n := range []*node{cdn, tunnel, sni, direct} {
		if w := userIPLimitWarnFor([]*node{n}); w != "" {
			t.Errorf("新内核已支持还原，%s 不应警告: %q", n.Kind, w)
		}
	}
	if w := userIPLimitWarnFor([]*node{tcpCDN}); !strings.Contains(w, "带不了") {
		t.Errorf("tcp 传输 CDN 节点新内核也应警告: %q", w)
	}

	// /api/users 集成：有用户启用 ip_limit + 旧内核 CDN 节点才带警告。
	writeFakeKernel(t, lp, "bandwidth-limiter")
	wsNode := `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23456,` +
		`"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}],` +
		`"transport":{"type":"ws","path":"/alicepath"}}]}`
	writeTestNode(t, lp, "vless-ws-1.json", wsNode)
	cdnLink := "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/alicepath#%F0%9F%8C%90_vless-ws_cdn\n"
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"), []byte(cdnLink), 0644); err != nil {
		t.Fatal(err)
	}
	st := &userLimitStore{Users: map[string]*userLimitEntry{"alice": {IPLimit: 2}},
		Nodes: map[string]int{}, NodeProvinces: map[string][]string{}}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	view := listUsers()
	if !strings.Contains(view.UserIPLimitWarn, "CDN") || !strings.Contains(view.UserIPLimitWarn, "trusted_source_header") {
		t.Fatalf("有用户级上限 + 旧内核 CDN 节点时 /api/users 应带警告: %+v", view)
	}
	st.Users = map[string]*userLimitEntry{}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if view := listUsers(); view.UserIPLimitWarn != "" {
		t.Fatalf("没有用户启用用户级上限时不应警告: %+v", view)
	}
}
