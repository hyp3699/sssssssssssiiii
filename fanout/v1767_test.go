package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// v1.7.67：P1/P2 回归测试。

func mustReadV1767Doc(t *testing.T, file string) map[string]any {
	t.Helper()
	doc, err := readNodeDoc(file)
	if err != nil {
		t.Fatalf("读 %s 失败: %v", file, err)
	}
	return doc
}

func docJSON(t *testing.T, doc map[string]any) string {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func userByName(t *testing.T, ib map[string]any, name string) map[string]any {
	t.Helper()
	for _, u := range inboundUserMaps(ib) {
		if userDisplayName(u) == name {
			return u
		}
	}
	return nil
}

func placeholderUsers(ib map[string]any) []map[string]any {
	var out []map[string]any
	users, _ := ib["users"].([]any)
	for _, u := range users {
		if m := obj(u); m != nil && isPlaceholderUser(m) {
			out = append(out, m)
		}
	}
	return out
}

// P1-2 / P1-3：naiveproxy、shadowtls 最后一个用户到期 -> 随机占位用户，
// 原凭据无法连入；修改为未来日期或取消到期 -> 原凭据完整恢复。
func TestV1767ExpireNaiveShadowTLSPlaceholderRestore(t *testing.T) {
	lp, _ := setupPanel(t)
	certFile, keyFile := testSelfSignedCert(t, "a.example.com")
	naiveDoc := map[string]any{"inbounds": []any{map[string]any{
		"type": "naive", "tag": "naive-1", "listen": "::", "listen_port": 24441,
		"users": []any{map[string]any{"username": "alice", "password": "old-naive-pw"}},
		"tls":   map[string]any{"enabled": true, "server_name": "a.example.com", "certificate_path": certFile, "key_path": keyFile},
	}}}
	writeTestNode(t, lp, "naiveproxy-1.json", docJSON(t, naiveDoc))
	writeTestNode(t, lp, "shadowtls-1.json", `{"inbounds":[{"type":"shadowtls","tag":"shadowtls-1","listen":"::","listen_port":24442,"version":3,"password":"old-stls-pw","handshake":{"server":"www.bing.com","server_port":443},"detour":"shadowtls-inner-1","users":[{"name":"alice","password":"old-stls-pw"}]}]}`)
	writeTestNode(t, lp, "shadowtls-inner-1.json", `{"inbounds":[{"type":"shadowsocks","tag":"shadowtls-inner-1","listen":"127.0.0.1","listen_port":24443,"method":"aes-256-gcm","password":"old-stls-pw","users":[{"name":"alice","password":"old-stls-pw"}]}]}`)

	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	if err := setUserLimit("alice", yesterday, 0); err != nil {
		t.Fatalf("设置过期失败: %v", err)
	}
	// naive：原用户摘掉，换成随机占位用户（username tttttt-xxx + 随机口令）
	naiveIb := firstInbound(mustReadV1767Doc(t, "naiveproxy-1.json"))
	if userByName(t, naiveIb, "alice") != nil {
		t.Fatal("naive 过期后 alice 仍在 users 里")
	}
	ph := placeholderUsers(naiveIb)
	if len(ph) != 1 || !strings.HasPrefix(str(ph[0]["username"]), "tttttt-") || str(ph[0]["password"]) == "" || str(ph[0]["password"]) == "old-naive-pw" {
		t.Fatalf("naive 占位用户不对: %+v", ph)
	}
	if strings.Contains(docJSON(t, mustReadV1767Doc(t, "naiveproxy-1.json")), "old-naive-pw") {
		t.Fatal("naive 配置里仍残留原凭据")
	}
	// shadowtls 外层 v3：占位用户 + 顶层 password 轮换；内层 SS：占位用户 + 顶层 password 轮换
	outer := firstInbound(mustReadV1767Doc(t, "shadowtls-1.json"))
	if userByName(t, outer, "alice") != nil {
		t.Fatal("shadowtls 过期后 alice 仍在 users 里")
	}
	if ph := placeholderUsers(outer); len(ph) != 1 || str(ph[0]["password"]) == "old-stls-pw" || str(outer["password"]) == "old-stls-pw" {
		t.Fatalf("shadowtls 外层占位/顶层口令不对: %+v top=%v", ph, outer["password"])
	}
	inner := firstInbound(mustReadV1767Doc(t, "shadowtls-inner-1.json"))
	if userByName(t, inner, "alice") != nil {
		t.Fatal("shadowtls 内层过期后 alice 仍在 users 里")
	}
	if ph := placeholderUsers(inner); len(ph) != 1 || str(inner["password"]) == "old-stls-pw" {
		t.Fatalf("shadowtls 内层占位/顶层口令不对: %+v top=%v", ph, inner["password"])
	}
	if strings.Contains(docJSON(t, mustReadV1767Doc(t, "shadowtls-1.json")), "old-stls-pw") ||
		strings.Contains(docJSON(t, mustReadV1767Doc(t, "shadowtls-inner-1.json")), "old-stls-pw") {
		t.Fatal("shadowtls 配置里仍残留原凭据")
	}
	e := userLimitOf("alice")
	if !e.DisabledByExpire || len(e.Saved) != 3 {
		t.Fatalf("备份数量不对: %+v", e)
	}

	// 修改为未来日期 -> 恢复
	future := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	if err := setUserLimit("alice", future, 0); err != nil {
		t.Fatalf("修改到期失败: %v", err)
	}
	naiveIb = firstInbound(mustReadV1767Doc(t, "naiveproxy-1.json"))
	if u := userByName(t, naiveIb, "alice"); u == nil || str(u["password"]) != "old-naive-pw" {
		t.Fatalf("naive 续期后未恢复原凭据: %v", u)
	}
	if len(placeholderUsers(naiveIb)) != 0 {
		t.Fatal("naive 续期后占位用户没删")
	}
	outer = firstInbound(mustReadV1767Doc(t, "shadowtls-1.json"))
	if u := userByName(t, outer, "alice"); u == nil || str(u["password"]) != "old-stls-pw" || str(outer["password"]) != "old-stls-pw" || len(placeholderUsers(outer)) != 0 {
		t.Fatalf("shadowtls 外层续期后未完整恢复: %+v", outer)
	}
	inner = firstInbound(mustReadV1767Doc(t, "shadowtls-inner-1.json"))
	if u := userByName(t, inner, "alice"); u == nil || str(u["password"]) != "old-stls-pw" || str(inner["password"]) != "old-stls-pw" || len(placeholderUsers(inner)) != 0 {
		t.Fatalf("shadowtls 内层续期后未完整恢复: %+v", inner)
	}
	if e := userLimitOf("alice"); e.DisabledByExpire || len(e.Saved) != 0 {
		t.Fatalf("续期后应清掉停用标记与备份: %+v", e)
	}

	// 再次过期，然后取消到期日期（清空）-> 同样恢复且整条记录清掉
	if err := setUserLimit("alice", yesterday, 0); err != nil {
		t.Fatal(err)
	}
	if err := setUserLimit("alice", "", 0); err != nil {
		t.Fatalf("取消到期失败: %v", err)
	}
	if u := userByName(t, firstInbound(mustReadV1767Doc(t, "naiveproxy-1.json")), "alice"); u == nil || str(u["password"]) != "old-naive-pw" {
		t.Fatal("取消到期后 naive 未恢复")
	}
	if u := userByName(t, firstInbound(mustReadV1767Doc(t, "shadowtls-1.json")), "alice"); u == nil || str(u["password"]) != "old-stls-pw" {
		t.Fatal("取消到期后 shadowtls 未恢复")
	}
	if _, ok := loadUserLimits().Users["alice"]; ok {
		t.Fatal("取消到期且无限 IP 后应清掉空记录")
	}
}

// P1-3：Snell / Shadowsocks 单用户方法（2022-chacha、none）主用户到期与恢复；
// 流量/IP/限速不支持要明确拦截，到期时间完整支持。
func TestV1767ExpireSnellAndSSSingleRestore(t *testing.T) {
	lp, _ := setupPanel(t)
	snellPSK := "snell-old-psk-0123456789abcdef"
	ssKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	writeTestNode(t, lp, "snell-1.json", `{"inbounds":[{"type":"snell","tag":"snell-1","listen":"::","listen_port":24501,"version":6,"psk":"`+snellPSK+`","mode":"default"}]}`)
	writeTestNode(t, lp, "shadowsocks-1.json", `{"inbounds":[{"type":"shadowsocks","tag":"shadowsocks-1","listen":"::","listen_port":24502,"method":"2022-blake3-chacha20-poly1305","password":"`+ssKey+`"}]}`)
	writeTestNode(t, lp, "shadowsocks-2.json", `{"inbounds":[{"type":"shadowsocks","tag":"shadowsocks-2","listen":"::","listen_port":24503,"method":"none","password":"old-none-pw"}]}`)

	// 用户列表里能管理这些单用户主用户，并标 single_user
	seen := map[string]bool{}
	for _, u := range listUsers().Users {
		if u.Name == "snell-user1" || u.Name == "shadowsocks-user1" || u.Name == "shadowsocks-user2" {
			seen[u.Name] = u.SingleUser
		}
	}
	for _, n := range []string{"snell-user1", "shadowsocks-user1", "shadowsocks-user2"} {
		if !seen[n] {
			t.Fatalf("listUsers 缺少单用户主用户 %s 或未标 single_user: %+v", n, seen)
		}
	}
	// 补建节点时流量上限被拦截、到期天数允许；直接设置也拦截
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default", TrafficGB: 2}, 1, 24504); err == nil || !strings.Contains(err.Error(), "Snell") {
		t.Fatalf("Snell 建节点填流量上限应报错，实际 %v", err)
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "shadowsocks", Transport: "native", Security: "2022-blake3-chacha20-poly1305", TrafficGB: 2}, 1, 24505); err == nil || !strings.Contains(err.Error(), "单用户") {
		t.Fatalf("SS 单用户建节点填流量上限应报错，实际 %v", err)
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default", ExpireDays: 30}, 1, 24506); err != nil {
		t.Fatalf("Snell 建节点填到期天数应允许: %v", err)
	}
	if err := setUserTraffic("snell-user1", "2", "none"); err == nil || !strings.Contains(err.Error(), "Snell") {
		t.Fatalf("Snell 流量上限应拦截，实际 %v", err)
	}
	if err := setUserTraffic("shadowsocks-user1", "2", "none"); err == nil || !strings.Contains(err.Error(), "单用户") {
		t.Fatalf("SS 单用户流量上限应拦截，实际 %v", err)
	}
	if err := setUserLimit("snell-user1", "", 2); err == nil || !strings.Contains(err.Error(), "IP 限制") {
		t.Fatalf("Snell IP 限制应拦截，实际 %v", err)
	}

	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	for _, name := range []string{"snell-user1", "shadowsocks-user1", "shadowsocks-user2"} {
		if err := setUserLimit(name, yesterday, 0); err != nil {
			t.Fatalf("%s 设置过期失败: %v", name, err)
		}
	}
	snellIb := firstInbound(mustReadV1767Doc(t, "snell-1.json"))
	if str(snellIb["psk"]) == snellPSK || len(str(snellIb["psk"])) < 12 {
		t.Fatalf("Snell 过期后 psk 未替换为随机合法密钥: %q", snellIb["psk"])
	}
	if strings.Contains(docJSON(t, mustReadV1767Doc(t, "snell-1.json")), snellPSK) {
		t.Fatal("Snell 过期后配置里仍残留原 psk")
	}
	ss1 := firstInbound(mustReadV1767Doc(t, "shadowsocks-1.json"))
	if str(ss1["password"]) == ssKey || str(ss1["method"]) != "2022-blake3-chacha20-poly1305" {
		t.Fatalf("SS 2022 单用户过期后口令未替换: %+v", ss1)
	}
	raw, err := base64.StdEncoding.DecodeString(str(ss1["password"]))
	if err != nil || len(raw) != 32 {
		t.Fatalf("SS 2022 随机口令应为合法 32 字节 base64 密钥: %q err=%v", ss1["password"], err)
	}
	ss2 := firstInbound(mustReadV1767Doc(t, "shadowsocks-2.json"))
	if str(ss2["method"]) == "none" || str(ss2["password"]) == "old-none-pw" || ssSingleUserMethod(str(ss2["method"])) == false || str(ss2["password"]) == "" {
		t.Fatalf("SS none 过期后应切换为单用户方法随机密钥: %+v", ss2)
	}

	// 修改到期为未来日期 / 取消到期 -> 恢复
	future := time.Now().AddDate(0, 2, 0).Format("2006-01-02")
	if err := setUserLimit("snell-user1", future, 0); err != nil {
		t.Fatal(err)
	}
	if str(firstInbound(mustReadV1767Doc(t, "snell-1.json"))["psk"]) != snellPSK {
		t.Fatal("Snell 延后到期后未恢复原 psk")
	}
	if err := setUserLimit("shadowsocks-user1", "", 0); err != nil {
		t.Fatalf("取消 SS 2022 到期失败: %v", err)
	}
	ss1 = firstInbound(mustReadV1767Doc(t, "shadowsocks-1.json"))
	if str(ss1["method"]) != "2022-blake3-chacha20-poly1305" || str(ss1["password"]) != ssKey {
		t.Fatalf("SS 2022 取消到期后未恢复原口令: %+v", ss1)
	}
	if err := setUserLimit("shadowsocks-user2", future, 0); err != nil {
		t.Fatal(err)
	}
	ss2 = firstInbound(mustReadV1767Doc(t, "shadowsocks-2.json"))
	if str(ss2["method"]) != "none" || str(ss2["password"]) != "old-none-pw" {
		t.Fatalf("SS none 延后到期后未恢复原 method/password: %+v", ss2)
	}
	for _, name := range []string{"snell-user1", "shadowsocks-user1", "shadowsocks-user2"} {
		if e := userLimitOf(name); e.DisabledByExpire || len(e.Saved) != 0 {
			t.Fatalf("%s 恢复后停用标记/备份应清掉: %+v", name, e)
		}
	}
}

// 真实 sing-box 二进制校验：到期占位/替换与恢复后的配置都能通过 `sing-box check -C`。
func TestV1767RealSingboxCheck(t *testing.T) {
	bin := os.Getenv("FANOUT_REAL_SINGBOX")
	if bin == "" {
		for _, p := range []string{
			"/workspace/tmp/sing-box-1.14.9-linux-amd64/sing-box",
			"/workspace/tmp/sing-box-1.12.12-linux-amd64/sing-box",
		} {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				bin = p
				break
			}
		}
	}
	if bin == "" {
		t.Skip("没有真实 sing-box 二进制（可用 FANOUT_REAL_SINGBOX 指定）")
	}
	lp, _ := setupPanel(t)
	certFile, keyFile := testSelfSignedCert(t, "a.example.com")
	writeTestNode(t, lp, "naiveproxy-1.json", docJSON(t, map[string]any{"inbounds": []any{map[string]any{
		"type": "naive", "tag": "naive-1", "listen": "::", "listen_port": 24441,
		"users": []any{map[string]any{"username": "alice", "password": "old-naive-pw"}},
		"tls":   map[string]any{"enabled": true, "server_name": "a.example.com", "certificate_path": certFile, "key_path": keyFile},
	}}}))
	writeTestNode(t, lp, "shadowtls-1.json", `{"inbounds":[{"type":"shadowtls","tag":"shadowtls-1","listen":"::","listen_port":24442,"version":3,"password":"old-stls-pw","handshake":{"server":"www.bing.com","server_port":443},"detour":"shadowtls-inner-1","users":[{"name":"alice","password":"old-stls-pw"}]}]}`)
	writeTestNode(t, lp, "shadowtls-inner-1.json", `{"inbounds":[{"type":"shadowsocks","tag":"shadowtls-inner-1","listen":"127.0.0.1","listen_port":24443,"method":"aes-256-gcm","password":"old-stls-pw","users":[{"name":"alice","password":"old-stls-pw"}]}]}`)
	writeTestNode(t, lp, "snell-1.json", `{"inbounds":[{"type":"snell","tag":"snell-1","listen":"::","listen_port":24501,"version":6,"psk":"snell-old-psk-0123456789abcdef","mode":"default"}]}`)
	ssKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	writeTestNode(t, lp, "shadowsocks-1.json", `{"inbounds":[{"type":"shadowsocks","tag":"shadowsocks-1","listen":"::","listen_port":24502,"method":"2022-blake3-chacha20-poly1305","password":"`+ssKey+`"}]}`)
	writeTestNode(t, lp, "shadowsocks-2.json", `{"inbounds":[{"type":"shadowsocks","tag":"shadowsocks-2","listen":"::","listen_port":24503,"method":"none","password":"old-none-pw"}]}`)

	check := func(stage string) {
		t.Helper()
		out, err := exec.Command(bin, "check", "-C", lp.ConfDir).CombinedOutput()
		if err != nil {
			t.Fatalf("%s 后 sing-box check 失败: %v\n%s", stage, err, out)
		}
	}
	check("初始")
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	for _, name := range []string{"alice", "snell-user1", "shadowsocks-user1", "shadowsocks-user2"} {
		if err := setUserLimit(name, yesterday, 0); err != nil {
			t.Fatalf("%s 过期失败: %v", name, err)
		}
	}
	check("到期停用")
	future := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	for _, name := range []string{"alice", "snell-user1", "shadowsocks-user1", "shadowsocks-user2"} {
		if err := setUserLimit(name, future, 0); err != nil {
			t.Fatalf("%s 恢复失败: %v", name, err)
		}
	}
	check("续期恢复")
}

// 到期立刻调用 Clash API 断开该用户 / 对应入站的活跃连接。
func TestV1767ExpireKicksClashConnections(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-1.json", `{"inbounds":[{"type":"vless","tag":"vless-1","listen":"::","listen_port":24601,"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"},{"name":"bob","uuid":"22222222-3333-4444-5555-666666666666"}]}]}`)
	var mu sync.Mutex
	deleted := map[string]bool{}
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer testsecret" {
			t.Errorf("Authorization 不对: %q", r.Header.Get("Authorization"))
		}
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"connections":[
				{"id":"c-alice","rule":"auth_user=alice => route(limit-users)","start":"2026-12-18T08:44:32Z","metadata":{"sourceIP":"203.0.113.7","type":"vless/vless-1"}},
				{"id":"c-unknown","rule":"final","start":"2026-12-18T08:44:33Z","metadata":{"sourceIP":"203.0.113.8","type":"vless/vless-1"}},
				{"id":"c-bob","rule":"auth_user=bob => route(limit-users)","start":"2026-12-18T08:44:34Z","metadata":{"sourceIP":"203.0.113.9","type":"vless/vless-1"}},
				{"id":"c-other","rule":"final","start":"2026-12-18T08:44:35Z","metadata":{"sourceIP":"203.0.113.10","type":"vless/vless-2"}}
			]}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			mu.Lock()
			deleted[strings.TrimPrefix(r.URL.Path, "/connections/")] = true
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := os.WriteFile(lp.MainConfig, []byte(`{"experimental":{"clash_api":{"external_controller":"`+addr+`","secret":"testsecret"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	if err := setUserLimit("alice", yesterday, 0); err != nil {
		t.Fatalf("设置过期失败: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer testsecret" {
		t.Fatalf("未带 secret 调 Clash API: %q", gotAuth)
	}
	if !deleted["c-alice"] || !deleted["c-unknown"] {
		t.Fatalf("应断开 alice 与对应入站(vless-1)未识别用户的连接，实际 %v", deleted)
	}
	if deleted["c-bob"] || deleted["c-other"] {
		t.Fatalf("不应断开同入站已识别为 bob 的连接或其它入站的连接: %v", deleted)
	}
}

// P1-1：整节点 inbound_tags 规则视图认所有有效入站（不再只认 WireGuard）。
func TestV1767RuleViewsAllInboundTags(t *testing.T) {
	exits := []Exit{{Host: "jp.example.com", Label: "日本", Country: "JP", ExitIP: "1.2.3.4", Status: "up"}}
	byHost := map[string]int{sanitizeTag("jp.example.com"): 0}
	inbounds := []Inbound{
		{Tag: "vless-ws-1", Protocol: "vless", Users: []string{"alice"}},
		{Tag: "wireguard-1", Protocol: "wireguard"},
	}
	rules := []RouteRule{
		{ID: 1, Name: "vless 整节点", Enabled: true, All: true, InboundTags: []string{"vless-ws-1"}, Exit: sanitizeTag("jp.example.com")},
		{ID: 2, Name: "wg 整节点", Enabled: true, All: true, InboundTags: []string{"wireguard-1"}, Exit: sanitizeTag("jp.example.com")},
		{ID: 3, Name: "已删节点", Enabled: true, All: true, InboundTags: []string{"gone-1"}, Exit: sanitizeTag("jp.example.com")},
	}
	out := ruleViews(rules, exits, byHost, inbounds, nil, nil)
	if !out[0].Active || len(out[0].MissingInboundTags) != 0 {
		t.Fatalf("非 WG 整节点规则应有效: %+v", out[0])
	}
	if !out[1].Active || len(out[1].MissingInboundTags) != 0 {
		t.Fatalf("WireGuard 整节点规则应有效: %+v", out[1])
	}
	if out[2].Active || len(out[2].MissingInboundTags) != 1 || out[2].MissingInboundTags[0] != "gone-1" {
		t.Fatalf("已删节点应标缺失且不生效: %+v", out[2])
	}
}

// P2-1 & P2-2：WireGuard 详情每 peer 链接/.conf 用 ExternalPort；IPv6 Endpoint 加方括号。
func TestV1767WGExtPortAndIPv6Endpoint(t *testing.T) {
	lp, _ := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820, ExternalPort: 51821})
	if err != nil {
		t.Fatal(err)
	}
	// 覆盖链接文件里的对外地址为 IPv6，验证 .conf Endpoint 与链接都用外部端口和方括号
	linkFile := filepath.Join(lp.URLDir, "wireguard-1.txt")
	if err := os.WriteFile(linkFile, []byte("wg://[2001:db8::1]:51820?private_key=x#wireguard\n"), 0644); err != nil {
		t.Fatal(err)
	}
	peers := wgPeersPublic(n)
	if len(peers) != 1 {
		t.Fatalf("应有 1 个 peer: %v", peers)
	}
	if !strings.Contains(peers[0].Conf, "Endpoint = [2001:db8::1]:51821") {
		t.Fatalf(".conf Endpoint 应使用外部端口并给 IPv6 加方括号:\n%s", peers[0].Conf)
	}
	if !strings.HasPrefix(peers[0].Link, "wg://[2001:db8::1]:51821?") {
		t.Fatalf("链接应使用外部端口与 IPv6 方括号: %s", peers[0].Link)
	}
	conf := wgConf("2001:db8::2", 51820, 1280, wgPeer{PrivateKey: "a", Address: "10.0.0.2"}, "b")
	if !strings.Contains(conf, "Endpoint = [2001:db8::2]:51820") {
		t.Fatalf("IPv6 wgConf 不对:\n%s", conf)
	}
}

// P2-3：/api/firewall action=allow 按 file 放行端口与 kindNetProtos 同口径（UDP/双协议）。
func TestV1767FirewallAllowByFileProtocols(t *testing.T) {
	lp, fake := setupPanel(t)
	fakeNftChains(t, fake, "", "", fwTestInputChain, fwTestRuleset)
	if _, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820}); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := testSelfSignedCert(t, "a.example.com")
	writeTestNode(t, lp, "naiveproxy-1.json", docJSON(t, map[string]any{"inbounds": []any{map[string]any{
		"type": "naive", "tag": "naive-1", "listen": "::", "listen_port": 24441,
		"users": []any{map[string]any{"username": "alice", "password": "pw"}},
		"tls":   map[string]any{"enabled": true, "server_name": "a.example.com", "certificate_path": certFile, "key_path": keyFile},
	}}}))
	post := func(file string) {
		t.Helper()
		body := `{"action":"allow","file":"` + file + `"}`
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/firewall", strings.NewReader(body))
		handleFirewall(rec, req)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("firewall allow %s 失败: %d %s", file, rec.Code, rec.Body.String())
		}
	}
	post("wireguard-1.json")
	if !fake.has("nft add rule inet filter script_input udp dport 51820 accept") {
		t.Fatalf("WireGuard 应按 UDP 放行，实际调用: %v", fake.calls)
	}
	if fake.has("nft add rule inet filter script_input tcp dport 51820 accept") {
		t.Fatal("WireGuard 不应放行 TCP")
	}
	post("naiveproxy-1.json")
	if !fake.has("nft add rule inet filter script_input tcp dport 24441 accept") ||
		!fake.has("nft add rule inet filter script_input udp dport 24441 accept") {
		t.Fatalf("naiveproxy 应同时放行 TCP+UDP，实际调用: %v", fake.calls)
	}
}

// P2-5：release_80.sh 排除 docker.service；sb.sh 交互式证书申请有 INT/TERM trap 恢复 80 服务。
func TestV1767Release80ExcludeDockerAndSbTraps(t *testing.T) {
	if !strings.Contains(release80Script, "docker|docker.service") {
		t.Fatal("release_80.sh discover_services 未排除 docker.service")
	}
	sb, err := os.ReadFile("sb.sh")
	if err != nil {
		t.Fatal(err)
	}
	body := string(sb)
	// 新版 sb.sh 在恢复 80 端口服务后还会 _reset_int_trap 还原主循环的 Ctrl+C 处理。
	want := `trap '"$restore_80" >/dev/null 2>&1; _reset_int_trap; red "已取消，正在恢复 80 端口服务"; exit 130' INT TERM`
	if got := strings.Count(body, want); got < 2 {
		t.Fatalf("sb.sh run_ssl_task / run_ip_ssl_task 应各有一处 restore_80 INT TERM trap，实际 %d", got)
	}
}
