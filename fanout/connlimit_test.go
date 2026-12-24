package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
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

const newKernelMarkers = "bandwidth-limiter inbound_ip_limits trusted_x_forwarded_for"

// 内核探针：标记在才算支持；换内核（大小变）缓存失效重探。
func TestKernelProbeMarkers(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, "bandwidth-limiter")
	if !speedReady() || connIPLimitReady() || trustedXFFReady() {
		t.Fatalf("旧内核应只有 speedReady: %v %v %v", speedReady(), connIPLimitReady(), trustedXFFReady())
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	if !speedReady() || !connIPLimitReady() || !trustedXFFReady() {
		t.Fatalf("新内核三标记都应命中: %v %v %v", speedReady(), connIPLimitReady(), trustedXFFReady())
	}
	_ = os.Remove(lp.Bin)
	if speedReady() || connIPLimitReady() || trustedXFFReady() {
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

// XFF 开关下发判定：CDN / 固定隧道 / 临时隧道节点 + 新内核才下发，
// 直连不下发，旧内核不下发。
func TestNodeWantsTrustedXFF(t *testing.T) {
	lp, _ := setupPanel(t)
	cdn := &node{Kind: "vless-ws", Transport: "ws", CDNDomains: []string{"cdn.example.com"}}
	direct := &node{Kind: "vless-ws", Transport: "ws"}
	tunnel := &node{Kind: "vless-ws", Transport: "ws", Links: []string{"vless://x@h:443#🌐Tunnel-vless-ws"}}
	quick := &node{Kind: "vless-ws", Transport: "ws", Quick: true}

	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	if !nodeWantsTrustedXFF(cdn) || !nodeWantsTrustedXFF(tunnel) || !nodeWantsTrustedXFF(quick) {
		t.Error("新内核下 CDN/隧道节点应下发 XFF 开关")
	}
	if nodeWantsTrustedXFF(direct) {
		t.Error("直连节点不应下发 XFF 开关（默认不采信）")
	}
	writeFakeKernel(t, lp, "bandwidth-limiter")
	if nodeWantsTrustedXFF(cdn) {
		t.Error("旧内核不应下发 XFF 开关（unknown field FATAL）")
	}
}

// applyTrustedXFF：transport 类写 transport 层，naive 写入站顶层，
// 无 transport / quic 不碰；want=false 摘掉。
func TestApplyTrustedXFF(t *testing.T) {
	doc := map[string]any{"inbounds": []any{
		map[string]any{"type": "vless", "tag": "a", "transport": map[string]any{"type": "ws", "path": "/x"}},
		map[string]any{"type": "naive", "tag": "b"},
		map[string]any{"type": "vless", "tag": "c"},
		map[string]any{"type": "vless", "tag": "d", "transport": map[string]any{"type": "quic"}},
		map[string]any{"type": "trojan", "tag": "e", "transport": map[string]any{"type": "grpc", "trusted_x_forwarded_for": true}},
	}}
	if !applyTrustedXFF(doc, true) {
		t.Fatal("应有改动")
	}
	ibs := inboundsOf(doc)
	if obj(ibs[0]["transport"])["trusted_x_forwarded_for"] != true {
		t.Errorf("ws transport 应带开关: %v", ibs[0])
	}
	if ibs[1]["trusted_x_forwarded_for"] != true {
		t.Errorf("naive 入站顶层应带开关: %v", ibs[1])
	}
	if _, ok := ibs[2]["trusted_x_forwarded_for"]; ok {
		t.Errorf("无 transport 入站不应被碰: %v", ibs[2])
	}
	if _, ok := obj(ibs[3]["transport"])["trusted_x_forwarded_for"]; ok {
		t.Errorf("quic transport 不应带开关: %v", ibs[3])
	}
	if applyTrustedXFF(doc, true) {
		t.Error("幂等：第二次不应再改")
	}
	if !applyTrustedXFF(doc, false) {
		t.Fatal("摘除应有改动")
	}
	blob, _ := json.Marshal(doc)
	if strings.Contains(string(blob), "trusted_x_forwarded_for") {
		t.Errorf("want=false 应摘干净: %s", blob)
	}
	if applyTrustedXFF(doc, false) {
		t.Error("幂等：摘干净后不应再改")
	}
}

// 对账集成：CDN 节点补开关、关 CDN 摘开关、直连节点不下发。
func TestSyncTrustedXFFReconcile(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	wsNode := `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23456,` +
		`"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}],` +
		`"transport":{"type":"ws","path":"/alicepath"}}]}`
	writeTestNode(t, lp, "vless-ws-1.json", wsNode)
	directNode := strings.Replace(wsNode, "vless-ws-1", "vless-ws-2", 1)
	writeTestNode(t, lp, "vless-ws-2.json", directNode)
	// vless-ws-1 开了 CDN（链接带 _cdn），vless-ws-2 直连
	cdnLink := "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/alicepath#%F0%9F%8C%90_vless-ws_cdn\n"
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"), []byte(cdnLink), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-2.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@example.com:23456#vless-ws-2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	read := func(file string) string {
		blob, err := os.ReadFile(filepath.Join(lp.ConfDir, file))
		if err != nil {
			t.Fatal(err)
		}
		return string(blob)
	}
	syncTrustedXFF()
	if !strings.Contains(read("vless-ws-1.json"), `"trusted_x_forwarded_for": true`) {
		t.Errorf("CDN 节点应补上 XFF 开关: %s", read("vless-ws-1.json"))
	}
	if strings.Contains(read("vless-ws-2.json"), "trusted_x_forwarded_for") {
		t.Errorf("直连节点不应下发 XFF 开关: %s", read("vless-ws-2.json"))
	}
	// 关 CDN 后对账摘掉
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@example.com:23456#vless-ws-1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	syncTrustedXFF()
	if strings.Contains(read("vless-ws-1.json"), "trusted_x_forwarded_for") {
		t.Errorf("关 CDN 后应摘掉 XFF 开关: %s", read("vless-ws-1.json"))
	}
}

// 旧内核警告条件：HTTP 类传输 + 能设限制才警告；新内核无警告；
// 非 HTTP 传输无警告；已被禁用的（CDN）不重复警告。
func TestNodeIPLimitWarn(t *testing.T) {
	lp, _ := setupPanel(t)
	ws := &node{Kind: "vless-ws", Transport: "ws", Protocol: "vless"}
	grpc := &node{Kind: "vless-grpc", Transport: "grpc", Protocol: "vless"}
	naive := &node{Kind: "naiveproxy", Protocol: "naive"}
	reality := &node{Kind: "vless-reality", Protocol: "vless"}
	hy2 := &node{Kind: "hysteria2", Protocol: "hysteria2"}
	cdnWS := &node{Kind: "vless-ws", Transport: "ws", Protocol: "vless", CDNDomains: []string{"cdn.example.com"}}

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
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	for _, n := range []*node{ws, grpc, naive} {
		if w := nodeIPLimitWarn(n); w != "" {
			t.Errorf("新内核 %s 不应警告，实际 %q", n.Kind, w)
		}
	}
}
