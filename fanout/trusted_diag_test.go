package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 用户报告的场景：节点前面只套 Cloudflare（客户端地址是自己的 CDN
// 域名），但链接备注/参数让面板没识别成 CDN 节点，入站没有还原字段，
// 省份门控按 CF 边缘 IP 全拒。新口径：新内核下所有带得了字段的节点
// 都下发 CF 段（不带回环），tcp/reality 什么都不写，隧道 CF 段 + 回环。
func TestSyncTrustedSourceAllCapableNodes(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	user := `"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}]`
	writeTestNode(t, lp, "vless-ws-1.json", `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23456,`+
		user+`,"transport":{"type":"ws","path":"/p"}}]}`)
	writeTestNode(t, lp, "vless-xhttp-2.json", `{"inbounds":[{"type":"vless","tag":"vless-xhttp-2","listen":"::","listen_port":23457,`+
		user+`,"transport":{"type":"xhttp","path":"/x"}}]}`)
	writeTestNode(t, lp, "vless-reality-3.json", `{"inbounds":[{"type":"vless","tag":"vless-reality-3","listen":"::","listen_port":23458,`+
		user+`,"tls":{"enabled":true,"server_name":"www.example.com","reality":{"enabled":true,"private_key":"k","short_id":["ab"],"handshake":{"server":"www.example.com","server_port":443}}}}]}`)
	writeTestNode(t, lp, "vless-ws-4.json", `{"inbounds":[{"type":"vless","tag":"vless-ws-4","listen":"::","listen_port":23459,`+
		user+`,"transport":{"type":"ws","path":"/t"}}]}`)
	// 直连 ws 节点：链接备注没有 _cdn（用户手动套的 CF）。
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@my.example.com:443?security=tls&sni=my.example.com&type=ws&path=/p#vless-ws-1\n"), 0644)
	// 固定隧道节点。
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-4.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@t.example.com:443?security=tls&sni=t.example.com&type=ws&path=/t#%F0%9F%8C%90Tunnel-vless-ws\n"), 0644)
	read := func(file string) string {
		blob, err := os.ReadFile(filepath.Join(lp.ConfDir, file))
		if err != nil {
			t.Fatal(err)
		}
		return string(blob)
	}
	syncTrustedSource()
	for _, f := range []string{"vless-ws-1.json", "vless-xhttp-2.json"} {
		got := read(f)
		if !strings.Contains(got, `"trusted_source_header": "CF-Connecting-IP"`) ||
			!strings.Contains(got, `"173.245.48.0/20"`) || !strings.Contains(got, `"2400:cb00::/32"`) {
			t.Errorf("%s 直连 ws/xhttp 节点应补 CF 段: %s", f, got)
		}
		if strings.Contains(got, "127.0.0.1") || strings.Contains(got, "::1/128") {
			t.Errorf("%s 非隧道节点绝不能带回环 peers: %s", f, got)
		}
	}
	if got := read("vless-reality-3.json"); strings.Contains(got, "trusted_") {
		t.Errorf("tcp/reality 节点带不了还原字段，不应写任何东西: %s", got)
	}
	if got := read("vless-ws-4.json"); !strings.Contains(got, `"173.245.48.0/20"`) ||
		!strings.Contains(got, `"127.0.0.1/32"`) || !strings.Contains(got, `"::1/128"`) {
		t.Errorf("隧道节点应是 CF 段 + 回环: %s", got)
	}
	// 幂等：再对账一次文件不变。
	before := read("vless-ws-1.json")
	syncTrustedSource()
	if read("vless-ws-1.json") != before {
		t.Error("对账应幂等")
	}
	// 直连 ws 节点：传输带得了、新内核，省份/设备限制不禁用。
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if r := nodeProvinceLimitBlockReason(n); r != "" {
		t.Errorf("直连 ws 节点新内核不应禁用连接限制: %s", r)
	}
	doc, _ := readNodeDoc("vless-ws-1.json")
	if !docHasTrustedSource(doc) {
		t.Error("同步后文档应带还原字段")
	}
}

// CDN 识别放宽：备注含 -cdn / CDN / 单独一段 cdn 都认；sni 为空（CF 非 TLS
// 端口 security=none）退回 host；vmess 同理；隧道行与无关备注不认。
func TestNodeCDNDomainsBroadened(t *testing.T) {
	vm := func(ps, sni, host string) string {
		js := `{"v":"2","ps":"` + ps + `","add":"104.16.1.1","port":"8080","id":"u","net":"ws","host":"` + host + `","path":"/p","tls":"","sni":"` + sni + `"}`
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(js))
	}
	cases := []struct {
		link string
		want string
	}{
		// 脚本 enable_ws_cdn 格式（_cdn 结尾，备注 %xx 编码）
		{"vless://u@104.16.1.1:443?ed=2048&encryption=none&security=tls&sni=a.example.com&type=ws&host=a.example.com&path=/p#" + urlEscape("移动_vless-ws_cdn"), "a.example.com"},
		// 非 TLS CF 端口：security=none、只带 host
		{"vless://u@104.16.1.1:8080?encryption=none&security=none&type=ws&host=b.example.com&path=/p#vless-ws_cdn", "b.example.com"},
		{"vless://u@104.16.1.1:2052?security=none&type=xhttp&host=c.example.com&path=/x#HK-cdn", "c.example.com"},
		{"vless://u@104.16.1.1:2052?security=none&type=ws&host=d.example.com&path=/x#" + urlEscape("CDN 优选"), "d.example.com"},
		{"vless://u@104.16.1.1:443?security=tls&sni=&type=ws&host=e.example.com,f.example.com#cdn-hk", "e.example.com"},
		{vm("hk_vmess-ws_cdn", "", "g.example.com"), "g.example.com"},
		{vm("CDN-vmess", "h.example.com", "x.example.com"), "h.example.com"},
	}
	for _, c := range cases {
		got := nodeCDNDomains(&node{Links: []string{c.link}})
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s → %v，应为 %s", c.link, got, c.want)
		}
	}
	for _, l := range []string{
		"vless://u@h:443?security=tls&sni=t.example.com&type=ws#%F0%9F%8C%90Tunnel-vless-ws",
		"vless://u@h:443?security=tls&sni=s.example.com&type=ws#vless-ws-1",
		"vless://u@h:443?security=tls&sni=s.example.com&type=ws#abcdnx",
		"vless://u@h:443?type=ws#" + urlEscape("🌐临时隧道-cdn"),
		vm("vless-ws", "z.example.com", "z.example.com"),
	} {
		if got := nodeCDNDomains(&node{Links: []string{l}}); len(got) != 0 {
			t.Errorf("%s 不应认成 CDN: %v", l, got)
		}
	}
	if !isPreservedLinkLine("vless://u@104.16.1.1:8080?security=none&type=ws&host=b.example.com#HK-cdn") {
		t.Error("-cdn 备注的 CDN 行换证书/改端口时应原样保留")
	}
}

// 连接日志诊断：来源在 CF 官方段 → 行尾提示；非隧道节点回环 → 回环提示；
// 隧道节点回环、普通公网来源不提示。
func TestConnLogSourceHint(t *testing.T) {
	_, _ = setupConnLogTest(t)
	old := connLogFileIsTunnel
	t.Cleanup(func() {
		connLogFileIsTunnel = old
		connLogTunnelCache.Lock()
		connLogTunnelCache.m = nil
		connLogTunnelCache.Unlock()
	})
	connLogFileIsTunnel = func(file string) bool { return file == "tun.json" }
	now := time.Now()
	for _, ip := range []string{"104.23.172.50", "172.71.182.71", "141.101.76.183", "104.22.112.4", "2400:cb00::1", "::ffff:104.16.0.1"} {
		if h := connLogSourceHint(ip, "a.json", now); !strings.Contains(h, "Cloudflare 边缘 IP") {
			t.Errorf("%s 应提示 CF 边缘: %q", ip, h)
		}
	}
	if h := connLogSourceHint("127.0.0.1", "a.json", now); !strings.Contains(h, "回环") {
		t.Errorf("非隧道节点回环应提示: %q", h)
	}
	if h := connLogSourceHint("127.0.0.1", "tun.json", now); h != "" {
		t.Errorf("隧道节点回环是正常回源，不提示: %q", h)
	}
	if h := connLogSourceHint("8.8.8.8", "a.json", now); h != "" {
		t.Errorf("普通来源不提示: %q", h)
	}
	// [拒绝] 行与 [连接] 行带上提示。
	line := kernelRejectLine(kernelReject{kind: "province", ip: "104.23.172.50", province: "FOREIGN", inbound: "vless-ws-1"}) +
		connLogSourceHint("104.23.172.50", "a.json", now)
	if !strings.HasPrefix(line, "[拒绝] 来源 104.23.172.50") || !strings.HasSuffix(line, connLogCFEdgeHint) {
		t.Errorf("拒绝行应带 CF 边缘提示: %s", line)
	}
	tags := map[string]string{"vless-ws-1": "a.json"}
	t0 := time.Date(2026, 12, 26, 20, 0, 0, 0, time.Local)
	_ = connLogNodeLines(nil, tags, nil, t0) // 先登记 tag，下一轮的才算新连接
	out := connLogNodeLines([]clashConn{{ID: "c1", Node: "vless-ws-1", SourceIP: "172.71.182.71", SrcPort: "1"}}, tags, nil, t0.Add(3*time.Second))
	if got := out["a.json"]; len(got) != 1 || !strings.Contains(got[0], "[连接]") || !strings.HasSuffix(got[0], connLogCFEdgeHint) {
		t.Errorf("连接行应带 CF 边缘提示: %v", out)
	}
}

// 边缘来源证据：传输带不了还原字段的节点最近见过 CF 边缘来源 → 拒绝设
// 连接限制 / 设备连接数量；带得了且新内核 → 不挡。
func TestProxyEdgeEvidenceBlocksLimit(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	resetProxyEdgeSeen()
	t.Cleanup(resetProxyEdgeSeen)
	reality := &node{Kind: "vless-reality", Protocol: "vless", Tag: "vless-reality-9"}
	ws := &node{Kind: "vless-ws", Protocol: "vless", Transport: "ws", Tag: "vless-ws-9"}
	if nodeProvinceLimitBlockReason(reality) != "" {
		t.Fatal("没有证据时不应禁用")
	}
	now := time.Now()
	noteProxyEdgeSource("vless-reality-9", "8.8.8.8", now)
	if nodeProvinceLimitBlockReason(reality) != "" {
		t.Fatal("非 CF 来源不算证据")
	}
	noteProxyEdgeConns([]clashConn{{Node: "vless-reality-9", SourceIP: "104.23.172.50"}, {Node: "vless-ws-9", SourceIP: "104.23.172.50"}}, now)
	if r := nodeProvinceLimitBlockReason(reality); !strings.Contains(r, "Cloudflare 边缘") || !strings.Contains(r, "省份") {
		t.Errorf("tcp/reality 节点见过 CF 边缘来源应禁用连接限制: %q", r)
	}
	if r := nodeIPLimitBlockReason(reality); !strings.Contains(r, "设备连接数量") {
		t.Errorf("同样禁用设备连接数量: %q", r)
	}
	if r := nodeProvinceLimitBlockReason(ws); r != "" {
		t.Errorf("ws 节点新内核能还原，不应禁用: %q", r)
	}
	// 中间版内核（无新字段）：ws 节点也挡。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	if r := nodeProvinceLimitBlockReason(ws); !strings.Contains(r, "更新 sing-box 内核") {
		t.Errorf("旧内核 + CF 边缘证据应禁用并引导更新内核: %q", r)
	}
	if proxyEdgeSeenRecently("vless-ws-9", now.Add(2*time.Hour)) {
		t.Error("证据 1 小时后过期")
	}
}

func TestDocHasTrustedSource(t *testing.T) {
	doc := map[string]any{"inbounds": []any{
		map[string]any{"type": "vless", "transport": map[string]any{"type": "ws"}},
	}}
	if docHasTrustedSource(doc) {
		t.Error("缺字段应返回 false")
	}
	applyTrustedSource(doc, trustedSourcePlan{peers: []string{"173.245.48.0/20"}}, true)
	if !docHasTrustedSource(doc) {
		t.Error("补上后应返回 true")
	}
	if !docHasTrustedSource(map[string]any{"inbounds": []any{map[string]any{"type": "vless"}}}) {
		t.Error("没有带得了字段的入站不算缺")
	}
}
