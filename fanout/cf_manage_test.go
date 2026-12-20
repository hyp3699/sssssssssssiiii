package main

// v1.5.33：顶部 CF 按钮的管理弹窗（脚本 manage_cf 的面板版）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
)

func callCFManage(t *testing.T, h http.HandlerFunc, body map[string]any) map[string]any {
	t.Helper()
	blob, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/cf/manage/x", strings.NewReader(string(blob)))
	rr := httptest.NewRecorder()
	h(rr, req)
	var out map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatalf("接口返回的不是 JSON: %v（body=%s）", err, rr.Body.String())
	}
	return out
}

func setupManageCred(t *testing.T) string {
	t.Helper()
	setupNamedCredForCF(t)
	creds := sortedNamedCreds()
	if len(creds) == 0 {
		t.Fatal("命名凭证没加上")
	}
	return creds[0].ID
}

func TestCFManageTunnels(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.tunnels = []map[string]any{
		{"id": "11111111-1111-1111-1111-111111111111", "name": "主隧道", "status": "healthy",
			"connections": []any{map[string]any{"origin_ip": "203.0.113.9"}}},
		{"id": "22222222-2222-2222-2222-222222222222", "name": "备用隧道", "status": "down", "connections": []any{}},
	}
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "service": "http://127.0.0.1:8080"},
		map[string]any{"hostname": "b.example.com", "service": "http://127.0.0.1:8081"},
		map[string]any{"service": "http_status:404"},
	}
	out := callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("查看隧道应成功，实际 %v", out["error"])
	}
	tunnels, _ := out["tunnels"].([]any)
	if len(tunnels) != 2 {
		t.Fatalf("应列出 2 条隧道，实际 %v", out["tunnels"])
	}
	first := obj(tunnels[0])
	if str(first["name"]) != "主隧道" || str(first["status"]) != "healthy" {
		t.Errorf("第一条隧道名/状态不对：%v", first)
	}
	hosts, _ := first["hostnames"].([]any)
	if len(hosts) != 2 {
		t.Errorf("主隧道应带 2 个 ingress 域名，实际 %v", first["hostnames"])
	}
	conns, _ := first["connections"].([]any)
	if len(conns) != 1 || str(conns[0]) != "203.0.113.9" {
		t.Errorf("主隧道出口 IP 不对：%v", first["connections"])
	}
	// 响应里不许出现凭证（token 只在请求头里，不进响应体）。
	blob, _ := json.Marshal(out)
	if strings.Contains(string(blob), namedCredByID(credID).Token) {
		t.Errorf("响应里泄露了凭证")
	}
	if mock.lastAuth != "Bearer "+namedCredByID(credID).Token {
		t.Errorf("应用指定凭证的 Token，实际 Authorization=%s", mock.lastAuth)
	}
}

// v1.7.70：隧道列表返回去重后的出口 IP + 原始连接数、未运行隧道的
// conns_inactive_at / created_at、每条隧道近 24 小时流量（按 Zone 分组查）。
func TestCFManageTunnelsDedupInactiveTraffic(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.tunnels = []map[string]any{
		{
			"id": "11111111-1111-1111-1111-111111111111", "name": "主隧道", "status": "healthy",
			"created_at": "2026-12-01T10:00:00Z", "conns_inactive_at": "0001-01-01T00:00:00Z",
			"connections": []any{
				map[string]any{"origin_ip": "52.198.245.115"},
				map[string]any{"origin_ip": "52.198.245.115"},
				map[string]any{"origin_ip": "52.198.245.115"},
				map[string]any{"origin_ip": "52.198.245.115"},
			},
		},
		{
			"id": "22222222-2222-2222-2222-222222222222", "name": "备用隧道", "status": "inactive",
			"created_at": "2026-12-02T10:00:00Z", "conns_inactive_at": "2026-12-16T08:00:00Z",
			"connections": []any{},
		},
		{
			"id": "33333333-3333-3333-3333-333333333333", "name": "未连过", "status": "inactive",
			"conns_inactive_at": "0001-01-01T00:00:00Z", "connections": []any{},
		},
	}
	mock.ingressByTunnel = map[string][]any{
		"11111111-1111-1111-1111-111111111111": {
			map[string]any{"hostname": "node.example.com", "service": "http://127.0.0.1:8080"},
			map[string]any{"hostname": "media.example.org", "service": "http://127.0.0.1:8081"},
			map[string]any{"service": "http_status:404"},
		},
		"22222222-2222-2222-2222-222222222222": {
			map[string]any{"hostname": "a.example.com", "service": "http://127.0.0.1:8082"},
			map[string]any{"service": "http_status:404"},
		},
		"33333333-3333-3333-3333-333333333333": {
			map[string]any{"service": "http_status:404"},
		},
	}
	mock.graphql = map[string]int64{
		"node.example.com":  1_000_000_000,
		"media.example.org": 24_000_000,
		"a.example.com":     512_000,
	}
	out := callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("查看隧道应成功，实际 %v", out["error"])
	}
	tunnels, _ := out["tunnels"].([]any)
	if len(tunnels) != 3 {
		t.Fatalf("应列出 3 条隧道，实际 %v", out["tunnels"])
	}
	first := obj(tunnels[0])
	conns, _ := first["connections"].([]any)
	if len(conns) != 1 || str(conns[0]) != "52.198.245.115" {
		t.Errorf("出口 IP 应去重为 1 个，实际 %v", first["connections"])
	}
	if num(first["conn_count"]) != 4 {
		t.Errorf("conn_count 应为 4，实际 %v", first["conn_count"])
	}
	if str(first["conns_inactive_at"]) != "" {
		t.Errorf("零值 conns_inactive_at 应返回空串，实际 %v", first["conns_inactive_at"])
	}
	if str(first["created_at"]) != "2026-12-01T10:00:00Z" {
		t.Errorf("created_at 应返回 RFC3339，实际 %v", first["created_at"])
	}
	if int64(num(first["traffic_24h_bytes"])) != 1_024_000_000 {
		t.Errorf("主隧道近 24h 流量应为 1_024_000_000，实际 %v", first["traffic_24h_bytes"])
	}
	if first["traffic_error"] != nil {
		t.Errorf("成功查询不该有 traffic_error: %v", first["traffic_error"])
	}
	second := obj(tunnels[1])
	if str(second["conns_inactive_at"]) != "2026-12-16T08:00:00Z" {
		t.Errorf("备用隧道 conns_inactive_at 不对: %v", second["conns_inactive_at"])
	}
	if int64(num(second["traffic_24h_bytes"])) != 512_000 {
		t.Errorf("备用隧道近 24h 流量应为 512000，实际 %v", second["traffic_24h_bytes"])
	}
	if con, _ := second["connections"].([]any); len(con) != 0 {
		t.Errorf("无连接隧道 connections 应是空数组，实际 %v", second["connections"])
	}
	third := obj(tunnels[2])
	if str(third["conns_inactive_at"]) != "" {
		t.Errorf("从未连接的隧道 conns_inactive_at 应为空串，实际 %v", third["conns_inactive_at"])
	}
	if _, ok := third["traffic_24h_bytes"]; ok {
		t.Errorf("没绑域名的隧道不该有 traffic_24h_bytes: %v", third)
	}
	if third["traffic_error"] != nil {
		t.Errorf("没绑域名的隧道不该有 traffic_error: %v", third["traffic_error"])
	}
	// GraphQL 应按 Zone 分组批量查：example.com 一组（node + a），example.org 一组（media）。
	if len(mock.graphqlLog) != 2 {
		t.Fatalf("应发 2 次 GraphQL（按 2 个 Zone 分组），实际 %d：%v", len(mock.graphqlLog), mock.graphqlLog)
	}
	byZone := map[string][]string{}
	for _, g := range mock.graphqlLog {
		q := str(g["query"])
		if !strings.Contains(q, "httpRequestsAdaptiveGroups") || !strings.Contains(q, "clientRequestHTTPHost") || !strings.Contains(q, "edgeResponseBytes") {
			t.Errorf("GraphQL query 字段不对: %s", q)
		}
		// v1.7.71：24h 窗口留 5 分钟余量（23h55m），避免 Free 套餐 86400 秒上限因时钟偏移被拒。
		since, err1 := time.Parse(time.RFC3339, str(g["since"]))
		until, err2 := time.Parse(time.RFC3339, str(g["until"]))
		if err1 != nil || err2 != nil || until.Sub(since) != 23*time.Hour+55*time.Minute {
			t.Errorf("流量查询时间窗应为 23h55m，实际 since=%q until=%q", g["since"], g["until"])
		}
		var hosts []string
		for _, h := range g["hosts"].([]any) {
			hosts = append(hosts, str(h))
		}
		sort.Strings(hosts)
		byZone[str(g["zone"])] = hosts
	}
	if got := strings.Join(byZone["zone-example"], ","); got != "a.example.com,node.example.com" {
		t.Errorf("zone-example 应批量查 a/node 两个域名，实际 %q", got)
	}
	if got := strings.Join(byZone["zone-example-org"], ","); got != "media.example.org" {
		t.Errorf("zone-example-org 应批量查 media，实际 %q", got)
	}
	// 第二次打开走 3 分钟缓存，不再打 GraphQL；refresh 必须绕过缓存重跑 cfAttachTunnelTraffic
	//（含重新写 e.tunnelsAt），把新流量带回并更新缓存。
	callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if len(mock.graphqlLog) != 2 {
		t.Errorf("缓存命中不该重打 GraphQL，实际 %d 次", len(mock.graphqlLog))
	}
	mock.graphql["node.example.com"] = 2_000_000_000
	out = callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID, "refresh": true})
	if len(mock.graphqlLog) != 4 {
		t.Errorf("refresh 应重打 GraphQL（2 个 Zone），实际共 %d 次", len(mock.graphqlLog))
	}
	if got := int64(num(obj(out["tunnels"].([]any)[0])["traffic_24h_bytes"])); got != 2_024_000_000 {
		t.Errorf("refresh 应绕过缓存拿到新流量 2_024_000_000，实际 %d", got)
	}
	// 刷新后写回了新的缓存时间戳：紧接着不带 refresh 再查应命中刚更新的缓存，不再打 GraphQL。
	out = callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if len(mock.graphqlLog) != 4 {
		t.Errorf("refresh 后普通查询应命中新缓存，实际共 %d 次", len(mock.graphqlLog))
	}
	if got := int64(num(obj(out["tunnels"].([]any)[0])["traffic_24h_bytes"])); got != 2_024_000_000 {
		t.Errorf("刷新后缓存应保存新流量，实际 %d", got)
	}
}

// v1.7.70：Token 没 Analytics 权限或 GraphQL 失败时，隧道列表照常返回，
// 只标 traffic_error，不抛错误。
func TestCFManageTunnelsTrafficGracefulDegrade(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(m *cfMock)
		want string
	}{
		{"无权限（HTTP 403 带原文）", func(m *cfMock) { m.graphqlErr = 403 }, "需 Zone Analytics:Read 权限（HTTP 403：Authentication error）"},
		{"无权限（GraphQL 报错）", func(m *cfMock) { m.graphqlFailMsg = "user does not have access to this zone" },
			"需 Zone Analytics:Read 权限：user does not have access to this zone"},
		{"查询失败带具体原因", func(m *cfMock) { m.graphqlFailMsg = "internal error" }, "查询失败: internal error"},
		{"字段/过滤报错带具体原因", func(m *cfMock) { m.graphqlFailMsg = "unknown field httpRequestsAdaptiveGroups" },
			"查询失败: unknown field httpRequestsAdaptiveGroups"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock, _ := setupCF(t)
			credID := setupManageCred(t)
			mock.tunnels = []map[string]any{
				{"id": "11111111-1111-1111-1111-111111111111", "name": "主隧道", "status": "healthy", "connections": []any{}},
			}
			mock.ingress = []any{
				map[string]any{"hostname": "a.example.com", "service": "http://127.0.0.1:8080"},
				map[string]any{"service": "http_status:404"},
			}
			tc.set(mock)
			out := callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
			if out["error"] != nil {
				t.Fatalf("流量查询失败不该影响隧道列表，实际 %v", out["error"])
			}
			tunnels, _ := out["tunnels"].([]any)
			if len(tunnels) != 1 {
				t.Fatalf("应照常列出 1 条隧道，实际 %v", out["tunnels"])
			}
			first := obj(tunnels[0])
			if str(first["traffic_error"]) != tc.want {
				t.Errorf("traffic_error 应为 %q，实际 %v", tc.want, first["traffic_error"])
			}
			if _, ok := first["traffic_24h_bytes"]; ok {
				t.Errorf("失败时不该有 traffic_24h_bytes: %v", first)
			}
			if str(first["name"]) != "主隧道" {
				t.Errorf("隧道名不对: %v", first)
			}
		})
	}
}

func TestCFManageTunnelRoute(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.tunnels = []map[string]any{
		{"id": "11111111-1111-1111-1111-111111111111", "name": "主隧道", "status": "healthy", "connections": []any{}},
	}
	mock.ingress = []any{}
	body := map[string]any{"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111",
		"hostname": "node.example.com", "path": "/ws", "port": 8080}
	out := callCFManage(t, handleCFManageTunnelRoute, body)
	if out["error"] != nil {
		t.Fatalf("添加隧道路由应成功，实际 %v", out["error"])
	}
	if str(out["hostname"]) != "node.example.com" {
		t.Errorf("返回的域名不对：%v", out)
	}
	if len(mock.ingress) != 2 { // 新路由 + 兜底 404
		t.Fatalf("ingress 应有 2 条，实际 %v", mock.ingress)
	}
	rule := obj(mock.ingress[0])
	if str(rule["hostname"]) != "node.example.com" || str(rule["service"]) != "http://127.0.0.1:8080" {
		t.Errorf("ingress 规则不对：%v", rule)
	}
	foundCNAME := false
	for _, rec := range mock.dns {
		if str(rec["type"]) == "CNAME" && str(rec["name"]) == "node.example.com" &&
			str(rec["content"]) == "11111111-1111-1111-1111-111111111111.cfargotunnel.com" {
			foundCNAME = true
		}
	}
	if !foundCNAME {
		t.Errorf("应给域名加上 Tunnel CNAME，实际 DNS=%v", mock.dns)
	}
	// 重复路由拒绝
	out = callCFManage(t, handleCFManageTunnelRoute, body)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "路由已存在") {
		t.Errorf("重复路由应报错，实际 %v", out["error"])
	}
	// 校验分支：端口无效、域名无效、没选隧道
	for _, tc := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"端口无效", map[string]any{"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111", "hostname": "x.example.com", "port": 0}, "端口无效"},
		{"域名无效", map[string]any{"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111", "hostname": "not a domain", "port": 8080}, "隧道域名无效"},
		{"没选隧道", map[string]any{"cred_id": credID, "hostname": "x.example.com", "port": 8080}, "先选一个 Tunnel"},
	} {
		out := callCFManage(t, handleCFManageTunnelRoute, tc.body)
		if out["error"] == nil || !strings.Contains(out["error"].(string), tc.want) {
			t.Errorf("%s：应报 %q，实际 %v", tc.name, tc.want, out["error"])
		}
	}
}

func TestCFManageDNSLifecycle(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	// 添加：主机记录 www，IP 留空（用本机公网 IP 203.0.113.9）
	out := callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "subdomain": "www", "ip": ""})
	if out["error"] != nil {
		t.Fatalf("添加 DNS 应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "www.example.com" || str(out["type"]) != "A" || str(out["ip"]) != "203.0.113.9" {
		t.Errorf("添加 DNS 返回不对：%v", out)
	}
	// 添加 IPv6 → AAAA
	out = callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "subdomain": "v6", "ip": "2001:db8::1"})
	if out["error"] != nil || str(out["type"]) != "AAAA" {
		t.Fatalf("IPv6 应建成 AAAA，实际 %v", out)
	}
	// 列出
	out = callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	recs, _ := out["records"].([]any)
	if len(recs) != 2 {
		t.Fatalf("应列出 2 条记录，实际 %v", out["records"])
	}
	// 删除第一条
	id := str(obj(recs[0])["id"])
	out = callCFManage(t, handleCFManageDNSDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_id": id})
	if out["error"] != nil {
		t.Fatalf("删除 DNS 应成功，实际 %v", out["error"])
	}
	out = callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if recs, _ := out["records"].([]any); len(recs) != 1 {
		t.Errorf("删后应剩 1 条记录，实际 %v", out["records"])
	}
	_ = mock
}

func TestCFManageOriginRules(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.sslMode = "flexible"
	mock.origin = []any{
		map[string]any{"description": "Auto_Script:VLESS_WSTLS_CDN_old.example.com", "enabled": true,
			"expression":        `(http.host eq "old.example.com")`,
			"action_parameters": map[string]any{"origin": map[string]any{"port": 8080}}},
	}
	// 列出：域名与端口从规则里解析出来，SSL 模式也带上
	out := callCFManage(t, handleCFManageOriginList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if out["error"] != nil {
		t.Fatalf("列回源规则应成功，实际 %v", out["error"])
	}
	if str(out["ssl"]) != "flexible" {
		t.Errorf("SSL 模式应是 flexible，实际 %v", out["ssl"])
	}
	rules, _ := out["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("应列出 1 条规则，实际 %v", out["rules"])
	}
	rv := obj(rules[0])
	if str(rv["domain"]) != "old.example.com" || num(rv["port"]) != 8080 {
		t.Errorf("规则解析不对：%v", rv)
	}
	// 新建：前缀 cdn、端口 9090、SSL 改 full
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "cdn", "port": 9090, "ssl": "full"})
	if out["error"] != nil {
		t.Fatalf("新建回源规则应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "cdn.example.com" {
		t.Errorf("新建的域名不对：%v", out)
	}
	if mock.sslMode != "full" {
		t.Errorf("SSL 模式应改成 full，实际 %s", mock.sslMode)
	}
	foundDNS, foundRule := false, false
	for _, rec := range mock.dns {
		if str(rec["name"]) == "cdn.example.com" && str(rec["content"]) == "203.0.113.9" {
			foundDNS = true
		}
	}
	for _, r := range mock.origin {
		if str(obj(r)["description"]) == "Auto_Script:VLESS_WSTLS_CDN_cdn.example.com" {
			foundRule = true
		}
	}
	if !foundDNS || !foundRule {
		t.Errorf("新建应同时写 DNS 与回源规则，DNS=%v 规则=%v", mock.dns, mock.origin)
	}
	// 前缀为空拒绝
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "", "port": 9090})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "域名前缀不能为空") {
		t.Errorf("前缀为空应报错，实际 %v", out["error"])
	}
	// 删除第 0 条（old.example.com）：规则没了，DNS 也一起删
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "old.example.com"})
	if out["error"] != nil {
		t.Fatalf("删除回源规则应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "old.example.com" {
		t.Errorf("删除返回的域名不对：%v", out)
	}
	if len(mock.origin) != 1 {
		t.Errorf("删后应剩 1 条规则，实际 %v", mock.origin)
	}
	// 序号越界拒绝
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 9, "domain": "old.example.com"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "规则已变化") {
		t.Errorf("序号越界应报错，实际 %v", out["error"])
	}
}

func TestCFManageRequiresCred(t *testing.T) {
	_, _ = setupCF(t) // 有 mock API，但没有命名凭证
	out := callCFManage(t, handleCFManageTunnels, map[string]any{})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "先配置凭证") {
		t.Errorf("没凭证应报先配置凭证，实际 %v", out["error"])
	}
}

func TestCFManageServerIP(t *testing.T) {
	_, _ = setupPanel(t)
	req := httptest.NewRequest(http.MethodGet, "/api/cf/manage/server-ip", nil)
	rr := httptest.NewRecorder()
	handleCFManageServerIP(rr, req)
	var out map[string]any
	_ = json.NewDecoder(rr.Body).Decode(&out)
	if str(out["ip"]) != "203.0.113.9" {
		t.Errorf("本机公网 IP 应是测试覆盖值，实际 %v", out)
	}
}

func TestParseOriginRuleDomain(t *testing.T) {
	cases := map[string]string{
		`(http.host eq "cdn.example.com")`: "cdn.example.com",
		`(http.host eq "a.b.example.com")`: "a.b.example.com",
		`http.host eq "x.example.org"`:     "x.example.org",
		`(ip.src eq 1.2.3.4)`:              "",
		``:                                 "",
	}
	for expr, want := range cases {
		if got := parseOriginRuleDomain(expr); got != want {
			t.Errorf("parseOriginRuleDomain(%q) = %q，应为 %q", expr, got, want)
		}
	}
}

// v1.5.34：隧道管理页（新建/列路由/删路由/删隧道）。

func TestCFManageTunnelCreate(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	out := callCFManage(t, handleCFManageTunnelCreate, map[string]any{"cred_id": credID, "name": "新隧道"})
	if out["error"] != nil {
		t.Fatalf("新建 Tunnel 应成功，实际 %v", out["error"])
	}
	if str(out["name"]) != "新隧道" || str(out["id"]) == "" {
		t.Errorf("新建返回不对：%v", out)
	}
	if len(mock.tunnels) != 1 {
		t.Fatalf("mock 里应有 1 条隧道，实际 %v", mock.tunnels)
	}
	// 校验分支：名为空、名太长
	for _, tc := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"名为空", map[string]any{"cred_id": credID, "name": "  "}, "隧道名不能为空"},
		{"名太长", map[string]any{"cred_id": credID, "name": strings.Repeat("x", 65)}, "隧道名太长"},
		{"没选隧道字段无关", map[string]any{"cred_id": credID}, "隧道名不能为空"},
	} {
		out := callCFManage(t, handleCFManageTunnelCreate, tc.body)
		if out["error"] == nil || !strings.Contains(out["error"].(string), tc.want) {
			t.Errorf("%s：应报 %q，实际 %v", tc.name, tc.want, out["error"])
		}
	}
}

func TestCFManageTunnelIngress(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "path": "/", "service": "http://127.0.0.1:8080"},
		map[string]any{"hostname": "b.example.com", "path": "/ws", "service": "https://127.0.0.1:8443"},
		map[string]any{"service": "http_status:404"},
		map[string]any{"service": ""},
	}
	out := callCFManage(t, handleCFManageTunnelIngress, map[string]any{"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111"})
	if out["error"] != nil {
		t.Fatalf("列路由应成功，实际 %v", out["error"])
	}
	routes, _ := out["routes"].([]any)
	if len(routes) != 2 {
		t.Fatalf("应列出 2 条路由（404 与空规则不列），实际 %v", out["routes"])
	}
	first := obj(routes[0])
	if str(first["hostname"]) != "a.example.com" || num(first["port"]) != 8080 || first["https"] != false {
		t.Errorf("第一条路由解析不对：%v", first)
	}
	second := obj(routes[1])
	if str(second["hostname"]) != "b.example.com" || str(second["path"]) != "/ws" ||
		num(second["port"]) != 8443 || second["https"] != true {
		t.Errorf("第二条路由解析不对：%v", second)
	}
	// 没选隧道拒绝
	out = callCFManage(t, handleCFManageTunnelIngress, map[string]any{"cred_id": credID})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "先选一个 Tunnel") {
		t.Errorf("没选隧道应报错，实际 %v", out["error"])
	}
}

func TestCFManageTunnelRouteDelete(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "path": "/", "service": "http://127.0.0.1:8080"},
		map[string]any{"hostname": "b.example.com", "path": "/ws", "service": "https://127.0.0.1:8443"},
		map[string]any{"service": "http_status:404"},
	}
	mock.dns = []map[string]any{
		{"id": "a-rec", "type": "CNAME", "name": "a.example.com", "content": "11111111-1111-1111-1111-111111111111.cfargotunnel.com"},
		{"id": "b-rec", "type": "CNAME", "name": "b.example.com", "content": "11111111-1111-1111-1111-111111111111.cfargotunnel.com"},
	}
	// 删 a.example.com /（path 留空也应匹配 "/"）
	out := callCFManage(t, handleCFManageTunnelRouteDelete, map[string]any{
		"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111", "hostname": "a.example.com", "path": ""})
	if out["error"] != nil {
		t.Fatalf("删除路由应成功，实际 %v", out["error"])
	}
	if out["dns_warn"] != nil {
		t.Errorf("DNS 应清干净，不应有 dns_warn：%v", out["dns_warn"])
	}
	if len(mock.ingress) != 2 { // b 路由 + 兜底 404
		t.Fatalf("ingress 应剩 2 条，实际 %v", mock.ingress)
	}
	if str(obj(mock.ingress[0])["hostname"]) != "b.example.com" {
		t.Errorf("剩下的应是 b 路由，实际 %v", mock.ingress)
	}
	if len(mock.dns) != 1 || str(mock.dns[0]["name"]) != "b.example.com" {
		t.Errorf("应只删 a 的 DNS，实际 %v", mock.dns)
	}
	// 删不存在的路由拒绝
	out = callCFManage(t, handleCFManageTunnelRouteDelete, map[string]any{
		"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111", "hostname": "no.example.com", "path": "/"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "路由不存在") {
		t.Errorf("删不存在的路由应报错，实际 %v", out["error"])
	}
	// 校验分支
	out = callCFManage(t, handleCFManageTunnelRouteDelete, map[string]any{
		"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111", "hostname": "not a domain"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "隧道域名无效") {
		t.Errorf("域名无效应报错，实际 %v", out["error"])
	}
}

func TestCFManageTunnelDelete(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.tunnels = []map[string]any{
		{"id": "11111111-1111-1111-1111-111111111111", "name": "主隧道", "status": "healthy", "connections": []any{}},
		{"id": "22222222-2222-2222-2222-222222222222", "name": "备用隧道", "status": "down", "connections": []any{}},
	}
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "path": "/", "service": "http://127.0.0.1:8080"},
		map[string]any{"hostname": "b.example.com", "path": "/ws", "service": "https://127.0.0.1:8443"},
		map[string]any{"service": "http_status:404"},
	}
	mock.dns = []map[string]any{
		{"id": "a-rec", "type": "CNAME", "name": "a.example.com", "content": "11111111-1111-1111-1111-111111111111.cfargotunnel.com"},
		{"id": "b-rec", "type": "CNAME", "name": "b.example.com", "content": "11111111-1111-1111-1111-111111111111.cfargotunnel.com"},
	}
	out := callCFManage(t, handleCFManageTunnelDelete, map[string]any{"cred_id": credID, "tunnel_id": "11111111-1111-1111-1111-111111111111"})
	if out["error"] != nil {
		t.Fatalf("删除 Tunnel 应成功，实际 %v", out["error"])
	}
	if out["dns_failed"] != nil {
		t.Errorf("DNS 应清干净，不应有 dns_failed：%v", out["dns_failed"])
	}
	if len(mock.tunnels) != 1 || str(mock.tunnels[0]["id"]) != "22222222-2222-2222-2222-222222222222" {
		t.Errorf("删后应只剩备用隧道，实际 %v", mock.tunnels)
	}
	if len(mock.dns) != 0 {
		t.Errorf("两个路由域名的 DNS 都应清掉，实际 %v", mock.dns)
	}
	// 域名不在当前账户下：隧道照删，域名进 dns_failed
	mock.ingress = []any{
		map[string]any{"hostname": "x.other.net", "path": "/", "service": "http://127.0.0.1:8080"},
		map[string]any{"service": "http_status:404"},
	}
	out = callCFManage(t, handleCFManageTunnelDelete, map[string]any{"cred_id": credID, "tunnel_id": "22222222-2222-2222-2222-222222222222"})
	if out["error"] != nil {
		t.Fatalf("删除 Tunnel 应成功（DNS 失败也不拦），实际 %v", out["error"])
	}
	failed, _ := out["dns_failed"].([]any)
	if len(failed) != 1 || str(failed[0]) != "x.other.net" {
		t.Errorf("dns_failed 应含 x.other.net，实际 %v", out["dns_failed"])
	}
	if len(mock.tunnels) != 0 {
		t.Errorf("备用隧道应已删除，实际 %v", mock.tunnels)
	}
	// 没选隧道拒绝
	out = callCFManage(t, handleCFManageTunnelDelete, map[string]any{"cred_id": credID})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "先选一个 Tunnel") {
		t.Errorf("没选隧道应报错，实际 %v", out["error"])
	}
}

func TestParseIngressService(t *testing.T) {
	cases := []struct {
		service string
		port    int
		https   bool
	}{
		{"http://127.0.0.1:8080", 8080, false},
		{"https://127.0.0.1:8443", 8443, true},
		{"https://localhost:443", 443, true},
		{"http_status:404", 0, false},
		{"", 0, false},
		{"warp://", 0, false},
	}
	for _, tc := range cases {
		port, https := parseIngressService(tc.service)
		if port != tc.port || https != tc.https {
			t.Errorf("parseIngressService(%q) = (%d, %v)，应为 (%d, %v)",
				tc.service, port, https, tc.port, tc.https)
		}
	}
	if got := normRoutePath(""); got != "/" {
		t.Errorf("normRoutePath(\"\") = %q，应为 \"/\"", got)
	}
	if got := normRoutePath("ws"); got != "/ws" {
		t.Errorf("normRoutePath(\"ws\") = %q，应为 \"/ws\"", got)
	}
}

// v1.5.34：DNS 多类型解析（A/AAAA/CNAME/TXT/MX/NS/SRV/CAA）+ 修改 + SSL 模式 + 回源汇总。

func TestCFManageDNSMultiType(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	add := func(body map[string]any) map[string]any {
		t.Helper()
		body["cred_id"] = credID
		body["zone"] = "example.com"
		return callCFManage(t, handleCFManageDNSAdd, body)
	}
	// A：内容留空 → 本机公网 IP
	out := add(map[string]any{"record_type": "A", "record_name": "www", "content": ""})
	if out["error"] != nil {
		t.Fatalf("添加 A 应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "www.example.com" || str(out["ip"]) != "203.0.113.9" {
		t.Errorf("A 记录返回不对：%v", out)
	}
	// AAAA / CNAME / TXT / MX / NS
	for _, tc := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"AAAA", map[string]any{"record_type": "AAAA", "record_name": "v6", "content": "2001:db8::1"}, "v6.example.com"},
		{"CNAME", map[string]any{"record_type": "CNAME", "record_name": "alias", "content": "www.example.com", "proxied": true}, "alias.example.com"},
		{"TXT", map[string]any{"record_type": "TXT", "record_name": "txt", "content": "v=spf1 -all"}, "txt.example.com"},
		{"MX", map[string]any{"record_type": "MX", "record_name": "@", "content": "mail.example.com", "priority": 10}, "example.com"},
		{"NS", map[string]any{"record_type": "NS", "record_name": "sub", "content": "ns1.example.com"}, "sub.example.com"},
	} {
		out := add(tc.body)
		if out["error"] != nil {
			t.Fatalf("添加 %s 应成功，实际 %v", tc.name, out["error"])
		}
		if str(out["domain"]) != tc.want {
			t.Errorf("%s 域名不对：%v", tc.name, out)
		}
	}
	// SRV：服务/协议/优先级/权重/端口/目标都在 data 里
	out = add(map[string]any{"record_type": "SRV", "record_name": "example.com",
		"data": map[string]any{"service": "_sip", "proto": "_tcp", "name": "example.com",
			"priority": 10, "weight": 60, "port": 5060, "target": "sip.example.com"}})
	if out["error"] != nil {
		t.Fatalf("添加 SRV 应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "_sip._tcp.example.com" {
		t.Errorf("SRV 记录名应拼成 _sip._tcp.example.com，实际 %v", out)
	}
	// CAA
	out = add(map[string]any{"record_type": "CAA", "record_name": "example.com",
		"data": map[string]any{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}})
	if out["error"] != nil {
		t.Fatalf("添加 CAA 应成功，实际 %v", out["error"])
	}
	// 列出：8 条，MX 带优先级，SRV/CAA 带 data
	out = callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	recs, _ := out["records"].([]any)
	if len(recs) != 8 {
		t.Fatalf("应列出 8 条记录，实际 %v", out["records"])
	}
	byType := map[string]map[string]any{}
	for _, r := range recs {
		byType[str(obj(r)["type"])] = obj(r)
	}
	if num(byType["MX"]["priority"]) != 10 {
		t.Errorf("MX 应带优先级 10，实际 %v", byType["MX"])
	}
	srvData := obj(byType["SRV"]["data"])
	if str(srvData["service"]) != "_sip" || num(srvData["port"]) != 5060 || str(srvData["target"]) != "sip.example.com" {
		t.Errorf("SRV data 不对：%v", byType["SRV"])
	}
	caaData := obj(byType["CAA"]["data"])
	if str(caaData["tag"]) != "issue" || str(caaData["value"]) != "letsencrypt.org" {
		t.Errorf("CAA data 不对：%v", byType["CAA"])
	}
	if byType["CNAME"]["proxied"] != true {
		t.Errorf("CNAME 小黄云应是开的，实际 %v", byType["CNAME"])
	}
	// 修改：把 www 的 A 记录改 IP、改 TTL、开小黄云
	wwwID := str(byType["A"]["id"])
	out = callCFManage(t, handleCFManageDNSUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_id": wwwID,
		"record_type": "A", "record_name": "www", "content": "203.0.113.10", "ttl": 300, "proxied": true})
	if out["error"] != nil {
		t.Fatalf("修改 A 应成功，实际 %v", out["error"])
	}
	out = callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	recs, _ = out["records"].([]any)
	for _, r := range recs {
		if str(obj(r)["type"]) == "A" && str(obj(r)["name"]) == "www.example.com" {
			if str(obj(r)["content"]) != "203.0.113.10" || num(obj(r)["ttl"]) != 300 || obj(r)["proxied"] != true {
				t.Errorf("修改后 www 记录不对：%v", r)
			}
		}
	}
	// 校验分支
	for _, tc := range []struct {
		name string
		body map[string]any
		want string
	}{
		{"A 填错 IP", map[string]any{"record_type": "A", "record_name": "bad", "content": "not-an-ip"}, "IP 无效"},
		{"AAAA 填 IPv4", map[string]any{"record_type": "AAAA", "record_name": "bad", "content": "1.2.3.4"}, "AAAA 记录要填 IPv6"},
		{"MX 优先级越界", map[string]any{"record_type": "MX", "record_name": "@", "content": "mail.example.com", "priority": 70000}, "MX 优先级"},
		{"SRV 缺目标", map[string]any{"record_type": "SRV", "record_name": "example.com",
			"data": map[string]any{"service": "_sip", "proto": "_tcp", "name": "example.com", "port": 5060, "target": ""}}, "SRV 目标域名无效"},
		{"CAA 标签非法", map[string]any{"record_type": "CAA", "record_name": "example.com",
			"data": map[string]any{"flags": 0, "tag": "bogus", "value": "x"}}, "CAA 标签"},
		{"未知类型", map[string]any{"record_type": "FOO", "record_name": "x", "content": "y"}, "不支持的解析类型"},
		{"TTL 非法", map[string]any{"record_type": "A", "record_name": "x", "content": "1.2.3.4", "ttl": 999}, "TTL 无效"},
	} {
		tc.body["cred_id"] = credID
		tc.body["zone"] = "example.com"
		out := callCFManage(t, handleCFManageDNSAdd, tc.body)
		if out["error"] == nil || !strings.Contains(out["error"].(string), tc.want) {
			t.Errorf("%s：应报 %q，实际 %v", tc.name, tc.want, out["error"])
		}
	}
	// 修改缺记录 ID 拒绝
	out = callCFManage(t, handleCFManageDNSUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_type": "A", "record_name": "www", "content": "1.2.3.4"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "先选一条 DNS 记录") {
		t.Errorf("修改缺记录 ID 应报错，实际 %v", out["error"])
	}
	_ = mock
}

func TestCFManageZoneSSL(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.sslMode = "flexible"
	out := callCFManage(t, handleCFManageZoneSSL, map[string]any{"cred_id": credID, "zone": "example.com"})
	if out["error"] != nil {
		t.Fatalf("读 SSL 模式应成功，实际 %v", out["error"])
	}
	if str(out["ssl"]) != "flexible" {
		t.Errorf("当前 SSL 应是 flexible，实际 %v", out["ssl"])
	}
	for _, mode := range []string{"full", "strict", "off", "flexible"} {
		out = callCFManage(t, handleCFManageZoneSSLSet, map[string]any{
			"cred_id": credID, "zone": "example.com", "ssl": mode})
		if out["error"] != nil {
			t.Fatalf("改 SSL 成 %s 应成功，实际 %v", mode, out["error"])
		}
		if str(out["ssl"]) != mode || mock.sslMode != mode {
			t.Errorf("改完 SSL 应是 %s，实际 %v / mock=%s", mode, out["ssl"], mock.sslMode)
		}
	}
	out = callCFManage(t, handleCFManageZoneSSLSet, map[string]any{
		"cred_id": credID, "zone": "example.com", "ssl": "bogus"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "SSL 模式无效") {
		t.Errorf("非法 SSL 模式应报错，实际 %v", out["error"])
	}
}

func TestCFManageOriginListAll(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.sslMode = "full"
	mock.origin = []any{
		map[string]any{"description": "Auto_Script:VLESS_WSTLS_CDN_cdn.example.com", "enabled": true,
			"expression":        `(http.host eq "cdn.example.com")`,
			"action_parameters": map[string]any{"origin": map[string]any{"port": 8080}}},
	}
	out := callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("回源汇总应成功，实际 %v", out["error"])
	}
	rules, _ := out["rules"].([]any)
	// mock 有 example.com 与 example.org 两个 zone，同一条规则各汇总一次
	if len(rules) != 2 {
		t.Fatalf("应汇总 2 条规则，实际 %v", out["rules"])
	}
	seen := map[string]bool{}
	for _, r := range rules {
		v := obj(r)
		if str(v["domain"]) != "cdn.example.com" || num(v["port"]) != 8080 || str(v["ssl"]) != "full" {
			t.Errorf("汇总的规则不对：%v", v)
		}
		seen[str(v["zone"])] = true
	}
	if !seen["example.com"] || !seen["example.org"] {
		t.Errorf("汇总应标明所属域名，实际 %v", rules)
	}
	// 没有规则时返回空列表，不报错（refresh 绕过短时缓存）
	mock.origin = nil
	out = callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID, "refresh": true})
	if out["error"] != nil {
		t.Fatalf("没有规则时应返回空列表，实际 %v", out["error"])
	}
	if rules, _ := out["rules"].([]any); len(rules) != 0 {
		t.Errorf("没有规则时应为空，实际 %v", out["rules"])
	}
}

// v1.7.70：回源规则管理弹窗修改（域名/端口/启用状态）+ 写后清缓存。
func TestCFManageOriginUpdate(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.origin = []any{
		map[string]any{"id": "rule-1", "description": "Auto_Script:VLESS_WSTLS_CDN_cdn.example.com", "enabled": true,
			"expression":        `(http.host eq "cdn.example.com")`,
			"action":            "route",
			"action_parameters": map[string]any{"origin": map[string]any{"port": 8080, "host": "keep.example"}}},
		map[string]any{"id": "rule-2", "description": "手写", "enabled": true,
			"expression":        `(http.host eq "keep.example.com")`,
			"action_parameters": map[string]any{"origin": map[string]any{"port": 9000}}},
		map[string]any{"id": "rule-3", "description": "带路径条件", "enabled": true,
			"expression":        `(http.host eq "app.example.com" and http.request.uri.path eq "/api")`,
			"action_parameters": map[string]any{"origin": map[string]any{"port": 7000}}},
	}
	// 先拉一次汇总把回源列表写进 3 分钟缓存，稍后验证修改后缓存被清掉。
	out := callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("回源汇总应成功，实际 %v", out["error"])
	}
	// 修改第 0 条：换域名、换端口、停用；保留 origin 其它字段与 action/description。
	out = callCFManage(t, handleCFManageOriginUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0,
		"domain": "cdn.example.com", "rule_id": "rule-1",
		"new_domain": "cdn2.example.com", "port": 8443, "enabled": false,
	})
	if out["error"] != nil {
		t.Fatalf("修改回源规则应成功，实际 %v", out["error"])
	}
	rule := obj(out["rule"])
	if str(rule["domain"]) != "cdn2.example.com" || num(rule["port"]) != 8443 || rule["enabled"] != false ||
		str(rule["expression"]) != `(http.host eq "cdn2.example.com")` {
		t.Errorf("修改后返回不对：%v", rule)
	}
	updated := obj(mock.origin[0])
	if str(updated["expression"]) != `(http.host eq "cdn2.example.com")` {
		t.Errorf("expression 应同步改写，实际 %v", updated["expression"])
	}
	ap := obj(updated["action_parameters"])
	org := obj(ap["origin"])
	if num(org["port"]) != 8443 || str(updated["action"]) != "route" {
		t.Errorf("改端口应保留 action 并按新字段重建 origin，实际 %v", updated)
	}
	// v1.7.71：用最新传入字段重建 action_parameters，没传的 origin.host 应被清除。
	if _, has := org["host"]; has {
		t.Errorf("未传 origin_host 应清除旧 origin.host，实际 %v", org)
	}
	if _, has := updated["ref"]; has {
		t.Errorf("原规则本来没有 ref，不该凭空加，实际 %v", updated)
	}
	if str(updated["description"]) != "cdn2.example.com" {
		t.Errorf("description 留空应默认用新域名，实际 %v", updated["description"])
	}
	// 其它规则保持不变。
	second := obj(mock.origin[1])
	if str(second["expression"]) != `(http.host eq "keep.example.com")` ||
		num(obj(obj(second["action_parameters"])["origin"])["port"]) != 9000 {
		t.Errorf("不该动别的规则：%v", second)
	}
	// 改完缓存应失效：不传 refresh 的汇总应看到新域名/端口。
	out = callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("修改后再汇总应成功，实际 %v", out["error"])
	}
	foundNew := false
	for _, r := range out["rules"].([]any) {
		v := obj(r)
		if str(v["zone"]) == "example.com" && str(v["domain"]) == "cdn2.example.com" && num(v["port"]) == 8443 && v["enabled"] == false {
			foundNew = true
		}
	}
	if !foundNew {
		t.Errorf("修改后汇总缓存应已失效并返回新值，实际 %v", out["rules"])
	}
	// 只改端口/启用（new_domain 传原域名）：expression 保持不变。
	out = callCFManage(t, handleCFManageOriginUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 1,
		"domain": "keep.example.com", "rule_id": "rule-2",
		"new_domain": "keep.example.com", "port": 9443, "enabled": true,
	})
	if out["error"] != nil {
		t.Fatalf("只改端口应成功，实际 %v", out["error"])
	}
	if got := str(obj(mock.origin[1])["expression"]); got != `(http.host eq "keep.example.com")` {
		t.Errorf("域名没变 expression 应保持，实际 %q", got)
	}
	if got := num(obj(obj(obj(mock.origin[1])["action_parameters"])["origin"])["port"]); got != 9443 {
		t.Errorf("第 1 条端口应改成 9443，实际 %v", got)
	}
	// 带额外条件的表达式：只替换 host 条件，其余条件保留。
	out = callCFManage(t, handleCFManageOriginUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 2,
		"domain": "app.example.com", "rule_id": "rule-3",
		"new_domain": "app2.example.com", "port": 7001, "enabled": true,
	})
	if out["error"] != nil {
		t.Fatalf("改带路径条件的规则应成功，实际 %v", out["error"])
	}
	if got := str(obj(mock.origin[2])["expression"]); got != `(http.host eq "app2.example.com" and http.request.uri.path eq "/api")` {
		t.Errorf("应只替换 host 条件并保留其余表达式，实际 %q", got)
	}
	// 校验失败场景。
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"端口无效", map[string]any{"cred_id": credID, "zone": "example.com", "index": 0, "domain": "cdn2.example.com", "port": 70000}, "端口无效"},
		{"重写项全空", map[string]any{"cred_id": credID, "zone": "example.com", "index": 0, "domain": "cdn2.example.com", "port": 0}, "至少设置一项回源重写"},
		{"域名无效", map[string]any{"cred_id": credID, "zone": "example.com", "index": 0, "domain": "cdn2.example.com", "new_domain": "bad domain!", "port": 8443}, "域名无效"},
		{"规则已变化（域名不符）", map[string]any{"cred_id": credID, "zone": "example.com", "index": 0, "domain": "old.example.com", "port": 8443}, "规则已变化"},
		{"规则已变化（规则 id 不符）", map[string]any{"cred_id": credID, "zone": "example.com", "index": 0, "domain": "cdn2.example.com", "rule_id": "other", "port": 8443}, "规则已变化"},
		{"序号越界", map[string]any{"cred_id": credID, "zone": "example.com", "index": 9, "domain": "cdn2.example.com", "port": 8443}, "规则已变化"},
		{"缺少核对信息", map[string]any{"cred_id": credID, "zone": "example.com", "index": 0, "port": 8443}, "缺少规则域名"},
	}
	for _, tc := range cases {
		out = callCFManage(t, handleCFManageOriginUpdate, tc.body)
		if out["error"] == nil || !strings.Contains(out["error"].(string), tc.want) {
			t.Errorf("%s：应报 %q，实际 %v", tc.name, tc.want, out["error"])
		}
	}
}

// v1.7.71：回源规则补全 Cloudflare Origin Rules 全部字段
// （host_header / origin.host / sni / description / expression，可只设其中几项）。
func TestCFManageOriginFullFields(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.sslMode = "flexible"
	// 列表回显：只有 host_header / sni / origin.host、没有 origin.port 的规则也能解析。
	mock.origin = []any{
		map[string]any{"id": "r0", "ref": "keep-ref", "description": "只改主机头", "enabled": true,
			"expression":        `(http.host eq "h.example.com")`,
			"action":            "route",
			"action_parameters": map[string]any{"host_header": "origin.internal", "sni": map[string]any{"value": "sni.internal"}}},
	}
	out := callCFManage(t, handleCFManageOriginList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if out["error"] != nil {
		t.Fatalf("列回源规则应成功，实际 %v", out["error"])
	}
	v0 := obj(out["rules"].([]any)[0])
	if str(v0["host_header"]) != "origin.internal" || str(v0["sni"]) != "sni.internal" ||
		str(v0["origin_host"]) != "" || num(v0["port"]) != 0 {
		t.Errorf("列表应回显 host_header/sni 且 port=0，实际 %v", v0)
	}
	// 新建校验：一项重写都没有、端口越界都拒绝。
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "empty"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "至少设置一项回源重写") {
		t.Errorf("没有任何重写项应报错，实际 %v", out["error"])
	}
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "bad", "port": 70000})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "端口无效") {
		t.Errorf("端口越界应报错，实际 %v", out["error"])
	}
	// 新建（域名前缀）：只改 Host Header + 目标主机 + SNI，不设端口（port=0），带规则名称。
	dnsBefore := len(mock.dns)
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "full", "description": "完整回源",
		"host_header": "hh.example.net", "origin_host": "origin.example.net", "sni": "sni.example.net", "ssl": "full"})
	if out["error"] != nil {
		t.Fatalf("新建只改 Host/目标主机/SNI 应成功，实际 %v", out["error"])
	}
	if str(out["domain"]) != "full.example.com" || mock.sslMode != "full" {
		t.Errorf("新建域名/SSL 不对：%v ssl=%s", out, mock.sslMode)
	}
	if len(mock.dns) != dnsBefore+1 {
		t.Errorf("域名前缀新建应写 DNS，前 %d 后 %d", dnsBefore, len(mock.dns))
	}
	last := obj(mock.origin[len(mock.origin)-1])
	if str(last["description"]) != "完整回源" || str(last["expression"]) != `(http.host eq "full.example.com")` {
		t.Errorf("新建规则名称/表达式不对：%v", last)
	}
	ap := obj(last["action_parameters"])
	org := obj(ap["origin"])
	if str(ap["host_header"]) != "hh.example.net" || str(org["host"]) != "origin.example.net" ||
		str(obj(ap["sni"])["value"]) != "sni.example.net" {
		t.Errorf("新建 action_parameters 不对：%v", ap)
	}
	if _, has := org["port"]; has {
		t.Errorf("port=0 不应写 origin.port，实际 %v", org)
	}
	// 新建（自定义表达式）：不写 DNS，只加规则；名称留空默认用解析出的域名。
	dnsBefore = len(mock.dns)
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "expression": `(http.host eq "api.example.com" and starts_with(http.request.uri.path, "/api"))`,
		"port": 8443})
	if out["error"] != nil {
		t.Fatalf("按自定义表达式新建应成功，实际 %v", out["error"])
	}
	if len(mock.dns) != dnsBefore {
		t.Errorf("自定义表达式新建不应改 DNS，前 %d 后 %d", dnsBefore, len(mock.dns))
	}
	last = obj(mock.origin[len(mock.origin)-1])
	if str(last["description"]) != "api.example.com" ||
		str(last["expression"]) != `(http.host eq "api.example.com" and starts_with(http.request.uri.path, "/api"))` ||
		num(obj(obj(last["action_parameters"])["origin"])["port"]) != 8443 {
		t.Errorf("自定义表达式规则不对：%v", last)
	}
	// 新建（纯自定义表达式 true）：解析不出域名，名称默认用表达式；不带端口只改 SNI。
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "expression": "true", "sni": "wild.example.com"})
	if out["error"] != nil {
		t.Fatalf("true 表达式新建应成功，实际 %v", out["error"])
	}
	last = obj(mock.origin[len(mock.origin)-1])
	if str(last["description"]) != "Auto_Script:true" || str(obj(obj(last["action_parameters"])["sni"])["value"]) != "wild.example.com" {
		t.Errorf("纯自定义表达式规则不对：%v", last)
	}
	// 修改：改名称/表达式/4 项重写（端口 0 清除），保留 ref/id/action 等元数据。
	rulesBefore := len(mock.origin)
	out = callCFManage(t, handleCFManageOriginUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "h.example.com", "rule_id": "r0",
		"description": "新名称", "expression": `(http.host eq "h2.example.com" and http.request.uri.path eq "/v2")`,
		"host_header": "hh2.internal", "origin_host": "oh2.internal", "port": 0, "sni": "sni2.internal", "enabled": true,
		"ssl": "full",
	})
	if out["error"] != nil {
		t.Fatalf("修改完整字段应成功，实际 %v", out["error"])
	}
	if len(mock.origin) != rulesBefore {
		t.Errorf("修改不应改变规则数量，实际 %d → %d", rulesBefore, len(mock.origin))
	}
	upd := obj(mock.origin[0])
	if str(upd["description"]) != "新名称" || str(upd["ref"]) != "keep-ref" || str(upd["id"]) != "r0" ||
		str(upd["action"]) != "route" ||
		str(upd["expression"]) != `(http.host eq "h2.example.com" and http.request.uri.path eq "/v2")` {
		t.Errorf("修改后元数据/名称/表达式不对：%v", upd)
	}
	ap = obj(upd["action_parameters"])
	org = obj(ap["origin"])
	if str(ap["host_header"]) != "hh2.internal" || str(org["host"]) != "oh2.internal" ||
		str(obj(ap["sni"])["value"]) != "sni2.internal" {
		t.Errorf("修改后 action_parameters 不对：%v", ap)
	}
	if _, has := org["port"]; has {
		t.Errorf("port=0 应清除 origin.port，实际 %v", org)
	}
	if mock.sslMode != "full" {
		t.Errorf("选了 SSL=full 应更新 Zone SSL，实际 %s", mock.sslMode)
	}
	vr := obj(out["rule"])
	if str(vr["host_header"]) != "hh2.internal" || str(vr["origin_host"]) != "oh2.internal" || str(vr["sni"]) != "sni2.internal" ||
		str(vr["description"]) != "新名称" || str(vr["domain"]) != "h2.example.com" || num(vr["port"]) != 0 {
		t.Errorf("修改返回的规则视图不对：%v", vr)
	}
	// 修改：只留 Host Header（清空目标主机/端口/SNI）——留空即清除。
	out = callCFManage(t, handleCFManageOriginUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "h2.example.com", "rule_id": "r0",
		"host_header": "only-host.internal", "port": 0, "enabled": false,
		"description": "只改主机头", "expression": `(http.host eq "h2.example.com")`,
	})
	if out["error"] != nil {
		t.Fatalf("只留 Host Header 修改应成功，实际 %v", out["error"])
	}
	ap = obj(obj(mock.origin[0])["action_parameters"])
	if str(ap["host_header"]) != "only-host.internal" || ap["origin"] != nil || ap["sni"] != nil {
		t.Errorf("留空项应被清除，实际 %v", ap)
	}
	if obj(mock.origin[0])["enabled"] != false {
		t.Errorf("停用状态应写入，实际 %v", obj(mock.origin[0])["enabled"])
	}
	// 修改回显里应带新值。
	out = callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID, "refresh": true})
	if out["error"] != nil {
		t.Fatalf("汇总应成功，实际 %v", out["error"])
	}
	seenHost := false
	for _, r := range out["rules"].([]any) {
		v := obj(r)
		if str(v["zone"]) == "example.com" && str(v["host_header"]) == "only-host.internal" {
			seenHost = true
		}
	}
	if !seenHost {
		t.Errorf("汇总应回显 host_header，实际 %v", out["rules"])
	}
	// 修改：重写项全空应报错且不改动规则。
	before := obj(mock.origin[0])["description"]
	out = callCFManage(t, handleCFManageOriginUpdate, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "h2.example.com", "port": 0})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "至少设置一项回源重写") {
		t.Errorf("重写项全空应报错，实际 %v", out["error"])
	}
	if obj(mock.origin[0])["description"] != before {
		t.Errorf("校验失败不应改动规则，实际 %v", mock.origin[0])
	}
}
