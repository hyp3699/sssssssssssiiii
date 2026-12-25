package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 节点 IP 限制判定：整个节点合计不同来源 IP（不分用户），
// 与用户级叠加取严。
func TestNodeIPLimitKicks(t *testing.T) {
	base := time.Date(2026, 12, 18, 10, 0, 0, 0, time.Local)
	conns := []clashConn{
		// alice 在 vless-1 上 3 个 IP
		{ID: "a1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base},
		{ID: "a2", User: "alice", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(time.Minute)},
		{ID: "a3", User: "alice", Node: "vless-1", SourceIP: "3.3.3.3", Start: base.Add(2 * time.Minute)},
		// alice 在 tuic-1 上同 3 个 IP，tuic-1 没设节点上限 → 不踢
		{ID: "t1", User: "alice", Node: "tuic-1", SourceIP: "1.1.1.1", Start: base},
		{ID: "t2", User: "alice", Node: "tuic-1", SourceIP: "2.2.2.2", Start: base},
		{ID: "t3", User: "alice", Node: "tuic-1", SourceIP: "3.3.3.3", Start: base},
		// bob 在 vless-1 上 2 个 IP：与 alice 合计 5 个不同 IP，
		// 节点总量上限 2 只留最早的两个（1.1.1.1、9.9.9.9）
		{ID: "b1", User: "bob", Node: "vless-1", SourceIP: "9.9.9.9", Start: base},
		{ID: "b2", User: "bob", Node: "vless-1", SourceIP: "8.8.8.8", Start: base.Add(time.Minute)},
	}
	kick, _ := ipLimitKicks(conns, nil, map[string]int{"vless-1": 2})
	if strings.Join(kick, ",") != "a2,a3,b2" {
		t.Fatalf("节点总量上限 2 应踢 a2,a3,b2（跨用户合计），实际 %v", kick)
	}
	// 叠加用户级上限 1：alice 全节点合计 3 个 IP，第 2、3 个 IP 的
	// 连接全踢；bob 仍被节点总量踢掉 b2
	kick, _ = ipLimitKicks(conns, map[string]int{"alice": 1}, map[string]int{"vless-1": 2})
	if strings.Join(kick, ",") != "a2,a3,b2,t2,t3" {
		t.Fatalf("叠加用户级上限应踢 a2,a3,b2,t2,t3，实际 %v", kick)
	}
	// 节点总量 1：vless-1 全节点只留最早 1 个 IP，其余用户全踢
	kick, _ = ipLimitKicks(conns, map[string]int{"alice": 3}, map[string]int{"vless-1": 1})
	if strings.Join(kick, ",") != "a2,a3,b1,b2" {
		t.Fatalf("节点总量 1 应踢 a2,a3,b1,b2，实际 %v", kick)
	}
	// 同一 IP 多个用户共用只算一个名额
	shared := []clashConn{
		{ID: "s1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base},
		{ID: "s2", User: "bob", Node: "vless-1", SourceIP: "1.1.1.1", Start: base.Add(time.Minute)},
	}
	if kick, _ := ipLimitKicks(shared, nil, map[string]int{"vless-1": 1}); len(kick) != 0 {
		t.Fatalf("同 IP 多用户只算一个名额，不应踢: %v", kick)
	}
}

// 无 auth_user 的连接（Snell / SS 单用户等共享密钥入站）也计入
// 节点总量：靠 metadata.type 的节点 tag 认，不需要用户名。
// 回环来源（真实 IP 被剥）不计入，与内核连接时判定同口径。
func TestNodeTotalKicksNoAuthUser(t *testing.T) {
	base := time.Date(2026, 12, 24, 19, 0, 0, 0, time.Local)
	conns := []clashConn{
		{ID: "n1", Node: "snell-1", SourceIP: "1.1.1.1", Start: base},
		{ID: "n2", Node: "snell-1", SourceIP: "2.2.2.2", Start: base.Add(time.Minute)},
		{ID: "n3", Node: "snell-1", SourceIP: "127.0.0.1", Start: base.Add(2 * time.Minute)},
		{ID: "n4", Node: "shadowsocks-1", SourceIP: "3.3.3.3", Start: base},
	}
	kick, online := ipLimitKicks(conns, nil, map[string]int{"snell-1": 1, "shadowsocks-1": 1})
	if strings.Join(kick, ",") != "n2" {
		t.Fatalf("无用户名连接应计入节点总量只踢 n2，实际 %v", kick)
	}
	if len(online) != 0 {
		t.Fatalf("无用户名连接不进每用户在线统计: %v", online)
	}
}

// parseClashConns 认节点 tag（metadata.type 后半段）。
func TestParseClashConnsNode(t *testing.T) {
	blob := []byte(`{"connections":[
		{"id":"id1","rule":"auth_user=alice => route(limit-users)","start":"2026-12-18T08:44:32Z",
		 "metadata":{"sourceIP":"203.0.113.7","type":"vless/vless-1"}},
		{"id":"id2","rule":"inbound=tuic-1 auth_user=alice => route(limit-users)","start":"2026-12-18T08:44:33Z",
		 "metadata":{"sourceIP":"203.0.113.8","type":"tuic/tuic-1"}}]}`)
	conns := parseClashConns(blob)
	if len(conns) != 2 || conns[0].Node != "vless-1" || conns[0].User != "alice" {
		t.Fatalf("节点/用户解析不对: %+v", conns)
	}
	if conns[1].Node != "tuic-1" || conns[1].User != "alice" {
		t.Fatalf("复合规则解析不对: %+v", conns[1])
	}
}

// 受限节点上的全部用户进 limiter 占位名单（users 策略名单），
// 另有 inbound sniff + inbound→limiter 规则送全部流量进 limiter、
// 空名占位接无 auth_user 流量；空名不进 auth_user 规则。
func TestLimiterDocIncludesNodeLimitedUsers(t *testing.T) {
	lp := setupExpiryUser(t)
	st := &userLimitStore{
		Users: map[string]*userLimitEntry{},
		Nodes: map[string]int{"vless-1.json": 2},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	doc := buildLimiterDoc(lp.ConfDir, nil)
	if doc == nil {
		t.Fatal("有节点 IP 限制时 limiter 文档不应为空")
	}
	blob, _ := json.Marshal(doc)
	s := string(blob)
	// vless-1 上的 alice、bob 都要进；tuic-1 只有 alice（已在）
	for _, want := range []string{`"name":"alice"`, `"name":"bob"`, `"auth_user":["alice"]`, `"auth_user":["bob"]`,
		`"name":""`, `"action":"sniff","inbound":["vless-1"]`, `"inbound":["vless-1"],"outbound":"limit-users"`} {
		if !strings.Contains(s, want) {
			t.Errorf("limiter 文档缺 %s: %s", want, s)
		}
	}
	if strings.Contains(s, `"auth_user":[""]`) || strings.Contains(s, `"auth_user":["alice","bob",""]`) {
		t.Errorf("空名占位不应进 auth_user 规则: %s", s)
	}
	if got := nodeIPLimitOf("vless-1.json"); got != 2 {
		t.Fatalf("节点上限读回不对: %d", got)
	}
	if got := nodeLimitsByTag()["vless-1"]; got != 2 {
		t.Fatalf("按 tag 换算不对: %v", nodeLimitsByTag())
	}
	// 关闭后文档回到 nil（存量行为不变）
	_ = os.Remove(userLimitsPath())
	if doc := buildLimiterDoc(lp.ConfDir, nil); doc != nil {
		t.Fatalf("无限制时应返回 nil: %v", doc)
	}
}

// 只有无用户节点（Snell / SS 单用户）设节点总量、没有任何限速/
// 用户级限制时，limiter 文档也要生成：空名占位 + inbound 规则把
// 流量送进 limiter；新内核下发 inbound_ip_limits，旧内核不下发
// 字段但规则与占位照常（轮询踢兜底）。无节点限制时回到 nil。
func TestLimiterDocNodeTotalNoAuthNodes(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "snell-1.json",
		`{"inbounds":[{"type":"snell","tag":"snell-1","listen":"::","listen_port":23458,"psk":"test-psk","version":6}]}`)
	writeTestNode(t, lp, "shadowsocks-1.json",
		`{"inbounds":[{"type":"shadowsocks","tag":"shadowsocks-1","listen":"::","listen_port":23459,"method":"none"}]}`)
	// 分流规则：inbound 规则进 limiter 后，内部 route 复制应保留
	// 域名分流与 final，不被 inbound→limiter 规则吞掉。
	writeTestNode(t, lp, "route-test.json",
		`{"outbounds":[{"type":"direct","tag":"direct"}],`+
			`"route":{"rules":[{"inbound":["snell-1"],"domain_suffix":["example.com"],"outbound":"direct"}],"final":"direct"}}`)
	st := &userLimitStore{
		Users: map[string]*userLimitEntry{},
		Nodes: map[string]int{"snell-1.json": 2, "shadowsocks-1.json": 3},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	doc := buildLimiterDoc(lp.ConfDir, nil)
	if doc == nil {
		t.Fatal("只有无用户节点总量限制时 limiter 文档不应为空")
	}
	blob, _ := json.Marshal(doc)
	s := string(blob)
	for _, want := range []string{`"name":""`, `"inbound_ip_limits":{"shadowsocks-1":3,"snell-1":2}`,
		`"inbound":["shadowsocks-1","snell-1"],"outbound":"limit-users"`,
		`"domain_suffix":["example.com"]`, `"final":"direct"`} {
		if !strings.Contains(s, want) {
			t.Errorf("新内核 limiter 文档缺 %s: %s", want, s)
		}
	}
	if strings.Contains(s, "auth_user") {
		t.Errorf("无用户时不应生成 auth_user 规则: %s", s)
	}
	writeFakeKernel(t, lp, "bandwidth-limiter")
	doc = buildLimiterDoc(lp.ConfDir, nil)
	blob, _ = json.Marshal(doc)
	s = string(blob)
	if strings.Contains(s, "inbound_ip_limits") {
		t.Errorf("旧内核不应下发 inbound_ip_limits: %s", s)
	}
	if !strings.Contains(s, `"name":""`) || !strings.Contains(s, `"inbound":["shadowsocks-1","snell-1"]`) {
		t.Errorf("旧内核 inbound 规则与空名占位应照常（轮询踢兜底）: %s", s)
	}
	_ = os.Remove(userLimitsPath())
	if doc := buildLimiterDoc(lp.ConfDir, nil); doc != nil {
		t.Fatalf("无限制时应返回 nil: %v", doc)
	}
}

// 设置拦截：WG 永远不存假限制；CDN / 隧道 / SNI 分流新内核
// （真实 IP 还原探针命中）解禁、旧内核禁用并说明需更新；
// Snell / SS 单用户已解禁；无 limiter 内核明确报错；范围校验。
func TestSetNodeIPLimitGuards(t *testing.T) {
	lp := setupExpiryUser(t)
	if err := setNodeIPLimit("vless-1.json", 101); err == nil {
		t.Fatal("上限超范围应报错")
	}
	if err := setNodeIPLimit("nope-1.json", 2); err == nil {
		t.Fatal("节点不存在应报错")
	}
	// 测试环境无 bandwidth-limiter 内核：普通节点设上限应明确报错且不落盘
	if err := setNodeIPLimit("vless-1.json", 2); err == nil || !strings.Contains(err.Error(), "bandwidth-limiter") {
		t.Fatalf("无 limiter 内核应报错，实际 %v", err)
	}
	if got := nodeIPLimitOf("vless-1.json"); got != 0 {
		t.Fatalf("报错后不应落盘，实际 %d", got)
	}
	// 关闭（0）永远允许
	if err := setNodeIPLimit("vless-1.json", 0); err != nil {
		t.Fatalf("关闭限制应允许: %v", err)
	}
	quickLinkNode := &node{Kind: "vless-ws", Transport: "ws",
		Links: []string{"vless://x@h:443?type=ws#" + urlEscape("🌐临时隧道-vless-ws-1")}}
	proxyCases := []*node{
		{Kind: "vless-ws", Transport: "ws", Quick: true},
		{Kind: "vless-ws", Transport: "ws", CDNDomains: []string{"cdn.example.com"}},
		{Kind: "vless-ws", Transport: "ws", Links: []string{"vless://x@h:443#🌐Tunnel-vless-ws"}},
		quickLinkNode,
	}
	sniNode := &node{Kind: "vless-reality", SelfSteal: true, SelfStealMode: selfStealModeSNI}
	// 无新内核：CDN/隧道/SNI 全禁用，文案说明需更新内核；WG 禁用。
	for _, n := range proxyCases {
		got := nodeIPLimitBlockReason(n)
		if !strings.Contains(got, "trusted_source_header") || !strings.Contains(got, "更新") {
			t.Errorf("旧内核 %v 应禁用并说明需更新，实际 %q", nodeProxyKinds(n), got)
		}
	}
	if got := nodeIPLimitBlockReason(sniNode); !strings.Contains(got, "PROXY") ||
		!strings.Contains(got, "更新") {
		t.Errorf("旧内核 SNI 应禁用并说明需更新，实际 %q", got)
	}
	if got := nodeIPLimitBlockReason(&node{Kind: wgKind}); !strings.Contains(got, "隧道内地址") {
		t.Errorf("WG 应禁用，实际 %q", got)
	}
	for _, n := range []*node{
		{Kind: "snell"},
		{Kind: "shadowsocks", Method: "none"},
		{Kind: "shadowsocks", Method: "2022-blake3-chacha20-poly1305"},
		{Kind: "vless-reality"},
		{Kind: "hysteria2"},
		{Kind: "shadowsocks", Method: "aes-256-gcm"},
	} {
		if got := nodeIPLimitBlockReason(n); got != "" {
			t.Errorf("%s 不应被拦: %s", n.Kind, got)
		}
	}
	// 中间版（只有旧布尔）：CDN/隧道/SNI 仍禁用。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	for _, n := range append(proxyCases, sniNode) {
		if got := nodeIPLimitBlockReason(n); got == "" {
			t.Errorf("中间版 %s 应仍禁用", n.Kind)
		}
	}
	// 新内核：CDN/隧道/非专用 Quick/SNI 全解禁，WG 仍禁用，
	// 传输带不了还原字段的 CDN 节点仍禁用。
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	for _, n := range append(proxyCases, sniNode) {
		if got := nodeIPLimitBlockReason(n); got != "" {
			t.Errorf("新内核 %s 应解禁，实际 %q", n.Kind, got)
		}
	}
	if got := nodeIPLimitBlockReason(&node{Kind: wgKind}); got == "" {
		t.Error("新内核 WG 仍应禁用")
	}
	tcpCDN := &node{Kind: "vless-tcp", Transport: "tcp", CDNDomains: []string{"cdn.example.com"}}
	if got := nodeIPLimitBlockReason(tcpCDN); !strings.Contains(got, "带不了") {
		t.Errorf("tcp 传输 CDN 节点应禁用，实际 %q", got)
	}
	// WG 节点走完整设置路径也拦（不依赖内核检查顺序）
	writeTestNode(t, lp, "wireguard-1.json",
		`{"endpoints":[{"type":"wireguard","tag":"wireguard-1","listen_port":51820,"address":["10.66.66.1/24"],"private_key":"x","peers":[]}]}`)
	if err := setNodeIPLimit("wireguard-1.json", 2); err == nil || !strings.Contains(err.Error(), "WireGuard") {
		t.Fatalf("WG 节点设上限应报错，实际 %v", err)
	}
	// CDN 节点走完整设置路径：新内核可设且入站补上还原字段；
	// 降级中间版后新设被拦（存量记录保留、警告见 warn 测试）。
	writeTestNode(t, lp, "vless-ws-1.json",
		`{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23456,`+
			`"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}],`+
			`"transport":{"type":"ws","path":"/alicepath"}}]}`)
	cdnLink := "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/alicepath#%F0%9F%8C%90_vless-ws_cdn\n"
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"), []byte(cdnLink), 0644); err != nil {
		t.Fatal(err)
	}
	if err := setNodeIPLimit("vless-ws-1.json", 2); err != nil {
		t.Fatalf("新内核 CDN 节点应可设上限: %v", err)
	}
	if got := nodeIPLimitOf("vless-ws-1.json"); got != 2 {
		t.Fatalf("CDN 节点上限应落盘，实际 %d", got)
	}
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, "vless-ws-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "trusted_source_header") {
		t.Errorf("设上限时应先对账补还原字段: %s", blob)
	}
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	if err := setNodeIPLimit("vless-ws-1.json", 3); err == nil ||
		!strings.Contains(err.Error(), "更新") {
		t.Fatalf("中间版 CDN 节点新设上限应被拦并说明更新，实际 %v", err)
	}
	if got := nodeIPLimitOf("vless-ws-1.json"); got != 2 {
		t.Fatalf("被拦后存量上限应保留，实际 %d", got)
	}
	// 关闭存量限制永远允许（旧内核下也能关）。
	if err := setNodeIPLimit("vless-ws-1.json", 0); err != nil {
		t.Fatalf("关闭存量限制应允许: %v", err)
	}
	// Snell / SS 单用户走完整设置路径不再被协议拦：无 limiter
	// 内核时报错应是内核不支持而不是协议不支持，且不落盘。
	_ = os.Remove(lp.Bin)
	writeTestNode(t, lp, "snell-1.json",
		`{"inbounds":[{"type":"snell","tag":"snell-1","listen":"::","listen_port":23458,"psk":"test-psk","version":6}]}`)
	writeTestNode(t, lp, "shadowsocks-1.json",
		`{"inbounds":[{"type":"shadowsocks","tag":"shadowsocks-1","listen":"::","listen_port":23459,"method":"2022-blake3-chacha20-poly1305","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}`)
	for _, file := range []string{"snell-1.json", "shadowsocks-1.json"} {
		if err := setNodeIPLimit(file, 2); err == nil || !strings.Contains(err.Error(), "bandwidth-limiter") {
			t.Fatalf("%s 解禁后应只因无 limiter 内核报错，实际 %v", file, err)
		}
		if got := nodeIPLimitOf(file); got != 0 {
			t.Fatalf("%s 报错后不应落盘，实际 %d", file, got)
		}
	}
}

// 名额粘性（节点总量口径，名额按整个节点记、不分用户）：先到
// IP 看视频连接不断换新，后来 IP（另一个用户）挂一条长连接，
// 不能因为长连接「当前连接更老」占走名额把先到者踢掉（2026-12-24
// 实测 bug：限制=1，先连的手机看视频，后连的长下载 40 秒没被踢）。
func TestIPLimitStickySlot(t *testing.T) {
	base := time.Date(2026, 12, 24, 16, 50, 0, 0, time.Local)
	tracker := &ipSlotTracker{groups: map[string][]ipSlotEntry{}}
	limits := map[string]int{"vless-1": 1}
	// 第一轮：只有先到 IP 1.1.1.1 在线，占名额
	conns := []clashConn{
		{ID: "p1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base},
	}
	kick, _ := ipLimitKicksTracked(conns, nil, limits, tracker, base)
	if len(kick) != 0 {
		t.Fatalf("单 IP 不应踢: %v", kick)
	}
	// 第二轮（30 秒后）：先到 IP 的连接已换新（Start 更新），后来
	// IP 2.2.2.2 的长连接 Start 更早——旧判定会踢先到者，粘性判定
	// 应踢后来者
	conns = []clashConn{
		{ID: "p2", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base.Add(30 * time.Second)},
		{ID: "x1", User: "bob", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(10 * time.Second)},
	}
	kick, _ = ipLimitKicksTracked(conns, nil, limits, tracker, base.Add(30*time.Second))
	if strings.Join(kick, ",") != "x1" {
		t.Fatalf("应踢后来 IP 的连接 x1，实际 %v", kick)
	}
	// 先到 IP 消失超过保留时长后名额释放，后来 IP 转正不踢
	conns = []clashConn{
		{ID: "x2", User: "bob", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(10 * time.Second)},
	}
	kick, _ = ipLimitKicksTracked(conns, nil, limits, tracker, base.Add(30*time.Second+ipSlotGrace+time.Second))
	if len(kick) != 0 {
		t.Fatalf("名额释放后不应踢: %v", kick)
	}
}

// 名额粘性按活动过期（2026-12-24 实测 bug 的面板侧）：旧 IP 切走后
// 留一条空闲半开连接挂在连接表里（字节不变、不关），旧判定只要它
// 出现就刷新 lastSeen，名额永不释放；内核按活动过期放行新 IP 后，
// 面板轮询又会把新 IP 踢掉。新判定：字节不变且无新连接不算活动，
// 90 秒后名额释放给新 IP，空闲连接转超限。
func TestIPLimitIdleHalfOpenReleasesPanelSlot(t *testing.T) {
	base := time.Date(2026, 12, 24, 20, 56, 0, 0, time.Local)
	tracker := &ipSlotTracker{groups: map[string][]ipSlotEntry{}}
	limits := map[string]int{"vless-1": 1}
	idle := clashConn{ID: "idle1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base, Upload: 100, Download: 900}
	// 第一轮：旧 IP 在线占名额。
	kick, _ := ipLimitKicksTracked([]clashConn{idle}, nil, limits, tracker, base)
	if len(kick) != 0 {
		t.Fatalf("单 IP 不应踢: %v", kick)
	}
	// 30 秒、80 秒后：旧 IP 只剩空闲半开连接（字节不变），新 IP
	// 尝试连接——宽限内仍踢新 IP。
	for _, at := range []time.Duration{30 * time.Second, 80 * time.Second} {
		conns := []clashConn{
			idle,
			{ID: "new1", User: "alice", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(at), Upload: 10, Download: 10},
		}
		kick, _ = ipLimitKicksTracked(conns, nil, limits, tracker, base.Add(at))
		if strings.Join(kick, ",") != "new1" {
			t.Fatalf("%v 时宽限内应踢新 IP，实际 %v", at, kick)
		}
	}
	// 91 秒后：旧 IP 最后活动已超宽限，新 IP 占名额，空闲半开
	// 连接转超限被踢，新 IP 不踢。
	conns := []clashConn{
		idle,
		{ID: "new2", User: "alice", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(91 * time.Second), Upload: 10, Download: 10},
	}
	kick, _ = ipLimitKicksTracked(conns, nil, limits, tracker, base.Add(91*time.Second))
	if strings.Join(kick, ",") != "idle1" {
		t.Fatalf("宽限后应踢空闲旧连接、放行新 IP，实际 %v", kick)
	}
	// 旧 IP 的空闲连接之后真有流量也不能反抢：排在新 IP 后面，
	// 仍超限（与内核口径一致，要等新 IP 过期）。
	idleBusy := idle
	idleBusy.Download = 5000
	conns = []clashConn{
		idleBusy,
		{ID: "new2", User: "alice", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(91 * time.Second), Upload: 20, Download: 20},
	}
	kick, _ = ipLimitKicksTracked(conns, nil, limits, tracker, base.Add(100*time.Second))
	if strings.Join(kick, ",") != "idle1" {
		t.Fatalf("旧 IP 恢复流量不应反抢名额，实际踢 %v", kick)
	}
}

// 过期进 expiredPresent 的旧空闲连接不能假续命：它的 latestStart
// 可能落在 (已过期的 lastSeen, now] 之间（时钟偏差 / 轮询间隔），
// 旧判定拿 latestStart.After(lastSeen) 比，会在下一轮把同一条旧
// 连接误判成「有新连接」又刷回 now 续命 90 秒。按 lastStart 比：
// 上次见过的最新连接时间没变就不算新连接，lastSeen 不刷新，
// 旧 IP 的名额按时释放给新 IP。
func TestIPLimitExpiredPresentOldIdleConnDoesNotRenew(t *testing.T) {
	base := time.Date(2026, 12, 24, 22, 0, 0, 0, time.Local)
	tracker := &ipSlotTracker{groups: map[string][]ipSlotEntry{}}
	limits := map[string]int{"vless-1": 1}
	// 第一条连接 Start 比首次登记的轮询时刻 base 晚 60 秒（模拟
	// 时钟偏差 / 连接时间戳晚于 lastSeen），字节固定不变。
	idle := clashConn{ID: "idle1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base.Add(60 * time.Second), Upload: 100, Download: 900}
	kick, _ := ipLimitKicksTracked([]clashConn{idle}, nil, limits, tracker, base)
	if len(kick) != 0 {
		t.Fatalf("单 IP 不应踢: %v", kick)
	}
	// 91 秒后，旧 IP 只剩同一条旧空闲连接（latestStart 仍在
	// (lastSeen=base, now=base+91s] 之间），新 IP 2.2.2.2 连入。
	// 旧连接不算新连接：不刷新 lastSeen，名额释放给新 IP，
	// 空闲旧连接转超限被踢。
	at := base.Add(91 * time.Second)
	conns := []clashConn{
		idle,
		{ID: "new1", User: "bob", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(88 * time.Second), Upload: 10, Download: 10},
	}
	kick, _ = ipLimitKicksTracked(conns, nil, limits, tracker, at)
	if strings.Join(kick, ",") != "idle1" {
		t.Fatalf("宽限后应踢空闲旧连接、放行新 IP，实际 %v", kick)
	}
	for _, e := range tracker.groups["n\x00vless-1"] {
		if e.ip == "1.1.1.1" && !e.lastSeen.Equal(base) {
			t.Fatalf("旧空闲连接误刷新 lastSeen=%v，应保持 %v", e.lastSeen, base)
		}
	}
	// 旧 IP 之后真开了新连接（Start 晚于见过的 lastStart），
	// 且新 IP 名额过期后，旧 IP 能正常重新占名额。
	kick, _ = ipLimitKicksTracked([]clashConn{
		{ID: "idle2", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base.Add(180 * time.Second), Upload: 100, Download: 900},
		{ID: "new2", User: "bob", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(88 * time.Second), Upload: 10, Download: 10},
	}, nil, limits, tracker, base.Add(182*time.Second))
	if strings.Join(kick, ",") != "new2" {
		t.Fatalf("旧 IP 真新连接、新 IP 过期后应放行旧 IP 踢 new2，实际 %v", kick)
	}
}

// 持续有流量的 IP 名额不释放：字节每轮变化就刷新，挂多久都占着；
// 流量停了之后 90 秒才释放给后来 IP。
func TestIPLimitActiveTrafficKeepsPanelSlot(t *testing.T) {
	base := time.Date(2026, 12, 24, 20, 0, 0, 0, time.Local)
	tracker := &ipSlotTracker{groups: map[string][]ipSlotEntry{}}
	limits := map[string]int{"vless-1": 1}
	for i := 0; i <= 10; i++ {
		at := base.Add(time.Duration(i) * 60 * time.Second)
		conns := []clashConn{
			{ID: "a1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base, Download: int64(1000 * (i + 1))},
			{ID: "b1", User: "bob", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(time.Minute), Download: 10},
		}
		kick, _ := ipLimitKicksTracked(conns, nil, limits, tracker, at)
		if strings.Join(kick, ",") != "b1" {
			t.Fatalf("第 %d 轮有流量应保名额踢后来者，实际 %v", i, kick)
		}
	}
	// 流量停在第 10 轮（base+600s，Download=11000）；89 秒后仍占，
	// 91 秒后释放，后来 IP（新连接）转正。
	for _, tc := range []struct {
		at   time.Duration
		want string
	}{
		{689 * time.Second, "b2"},
		{691 * time.Second, "a1"},
	} {
		conns := []clashConn{
			{ID: "a1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base, Download: 11000},
			{ID: "b2", User: "bob", Node: "vless-1", SourceIP: "2.2.2.2", Start: base.Add(tc.at), Download: 10},
		}
		kick, _ := ipLimitKicksTracked(conns, nil, limits, tracker, base.Add(tc.at))
		if strings.Join(kick, ",") != tc.want {
			t.Fatalf("%v 时应踢 %s，实际 %v", tc.at, tc.want, kick)
		}
	}
}

// 单独空闲不踢：没有竞争时，空闲超过宽限的存量连接仍补位放行，
// 名额释放只是不再挡新 IP，不主动断存量连接。
func TestIPLimitIdleOnlyNotKicked(t *testing.T) {
	base := time.Date(2026, 12, 24, 20, 0, 0, 0, time.Local)
	tracker := &ipSlotTracker{groups: map[string][]ipSlotEntry{}}
	limits := map[string]int{"vless-1": 1}
	idle := clashConn{ID: "idle1", User: "alice", Node: "vless-1", SourceIP: "1.1.1.1", Start: base, Download: 900}
	for _, at := range []time.Duration{0, 100 * time.Second, 200 * time.Second, 1000 * time.Second} {
		kick, _ := ipLimitKicksTracked([]clashConn{idle}, nil, limits, tracker, base.Add(at))
		if len(kick) != 0 {
			t.Fatalf("%v 时单独空闲连接不应被踢，实际 %v", at, kick)
		}
	}
}

// parseClashConns 解析 upload/download 字节（名额活动判定要用）。
func TestParseClashConnsBytes(t *testing.T) {
	blob := []byte(`{"connections":[{"id":"c1","rule":"auth_user=alice => route(limit-users)","start":"2026-12-24T20:56:00+08:00","upload":123,"download":4567,"metadata":{"sourceIP":"1.1.1.1","type":"vless/vless-1"}}]}`)
	conns := parseClashConns(blob)
	if len(conns) != 1 || conns[0].Upload != 123 || conns[0].Download != 4567 {
		t.Fatalf("upload/download 解析错: %+v", conns)
	}
}

// 删节点清掉节点 IP 限制记录。
func TestDeleteNodePurgesNodeIPLimit(t *testing.T) {
	lp := setupExpiryUser(t)
	st := &userLimitStore{
		Users: map[string]*userLimitEntry{},
		Nodes: map[string]int{"tuic-1.json": 3},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if err := deleteNode("tuic-1.json", false); err != nil {
		t.Fatalf("删节点失败: %v", err)
	}
	if got := nodeIPLimitOf("tuic-1.json"); got != 0 {
		t.Fatalf("删节点后限制记录应清掉，实际 %d", got)
	}
	_ = lp
}

// IP 轮询周期 3 秒；无任何 IP 限制时不拉 clash_api，运行时设了
// 限制后下一轮即拉（配置每轮重读，不需要重启循环）。
func TestIPLimitPollIntervalAndIdleSkip(t *testing.T) {
	if ipPollInterval != 3*time.Second {
		t.Fatalf("IP 轮询周期应为 3 秒，实际 %v", ipPollInterval)
	}
	if ipSlotGrace != 90*time.Second {
		t.Fatalf("粘性名额释放窗口应保持 90 秒，实际 %v", ipSlotGrace)
	}
	lp, _ := setupPanel(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"connections":[]}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	cfg := `{"experimental":{"clash_api":{"external_controller":"` + addr + `","secret":"s3cret"}}}`
	if err := os.WriteFile(lp.MainConfig, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	// 无限制：不拉，返回 false。
	if pollIPLimits() {
		t.Fatal("无 IP 限制时 pollIPLimits 应返回 false")
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("无 IP 限制时不应拉 clash_api，实际拉了 %d 次", got)
	}
	// 运行时设用户级限制：下一轮即拉。
	st := &userLimitStore{
		Users: map[string]*userLimitEntry{"alice": {IPLimit: 1}},
		Nodes: map[string]int{},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if !pollIPLimits() {
		t.Fatal("有用户级 IP 限制时 pollIPLimits 应返回 true")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("有 IP 限制时应拉一次 clash_api，实际 %d 次", got)
	}
	// 改成只有节点级限制（挂在不存在的节点文件上）：配置被感知，
	// 但没有可判定分组，不拉连接表。
	st.Users = map[string]*userLimitEntry{}
	st.Nodes = map[string]int{"gone.json": 2}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if !pollIPLimits() {
		t.Fatal("有节点级 IP 限制配置时 pollIPLimits 应返回 true")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("节点限制无可判定分组时不应拉 clash_api，实际共 %d 次", got)
	}
	// 清掉全部限制：回到不拉。
	st.Nodes = map[string]int{}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if pollIPLimits() {
		t.Fatal("清掉全部 IP 限制后 pollIPLimits 应返回 false")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("清掉限制后不应再拉 clash_api，实际共 %d 次", got)
	}
}

// ShadowTLS 节点：节点级设备连接数量上限与省份白名单都被拦并说明原因
// （detour 改写入站 tag，按该节点 tag 不生效；用户级上限仍可用）。
func TestShadowTLSNodeLimitsBlocked(t *testing.T) {
	lp := setupExpiryUser(t)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	writeTestShadowTLSNode(t, lp, 22411)

	for _, n := range []*node{
		{Kind: "shadowtls", Protocol: "shadowtls"},
		{Kind: "shadowtls"},
		{Protocol: "shadowtls"},
	} {
		got := nodeIPLimitBlockReason(n)
		if !strings.Contains(got, "ShadowTLS") || !strings.Contains(got, "detour") ||
			!strings.Contains(got, "用户级") || !strings.Contains(got, "省份") {
			t.Errorf("ShadowTLS 应被拦并说明原因，实际 %q", got)
		}
	}
	if err := setNodeIPLimit("shadowtls-1.json", 2); err == nil ||
		!strings.Contains(err.Error(), "ShadowTLS") || !strings.Contains(err.Error(), "用户级") {
		t.Fatalf("ShadowTLS 设节点上限应报错，实际 %v", err)
	}
	if got := nodeIPLimitOf("shadowtls-1.json"); got != 0 {
		t.Fatalf("被拦后不应落盘节点上限: %d", got)
	}
	if err := setNodeProvinces("shadowtls-1.json", []string{"广东"}); err == nil ||
		!strings.Contains(err.Error(), "ShadowTLS") {
		t.Fatalf("ShadowTLS 设省份白名单应报错，实际 %v", err)
	}
	if got := nodeAllowedProvincesOf("shadowtls-1.json"); len(got) != 0 {
		t.Fatalf("被拦后不应落盘省份白名单: %v", got)
	}
	// 关闭（0 / 空）永远允许，不产生假限制。
	if err := setNodeIPLimit("shadowtls-1.json", 0); err != nil {
		t.Fatalf("关闭节点上限应允许: %v", err)
	}
	if err := setNodeProvinces("shadowtls-1.json", nil); err != nil {
		t.Fatalf("关闭省份白名单应允许: %v", err)
	}
	// 节点列表/详情把阻止原因同时暴露在 ip_limit_block 与 province_limit_block。
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodGet, "/api/nodes", "")
	nodes, _ := out["nodes"].([]any)
	found := false
	for _, raw := range nodes {
		m, _ := raw.(map[string]any)
		if m["file"] == "shadowtls-1.json" {
			found = true
			if b, _ := m["ip_limit_block"].(string); !strings.Contains(b, "ShadowTLS") {
				t.Errorf("列表 ip_limit_block 应含 ShadowTLS 说明: %v", m["ip_limit_block"])
			}
			if b, _ := m["province_limit_block"].(string); !strings.Contains(b, "ShadowTLS") {
				t.Errorf("列表 province_limit_block 应含 ShadowTLS 说明: %v", m["province_limit_block"])
			}
		}
	}
	if !found {
		t.Fatal("节点列表应包含 shadowtls-1.json")
	}
}
