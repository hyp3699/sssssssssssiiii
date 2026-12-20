package main

import (
	"crypto/md5"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// cfMock 是一个最小的 Cloudflare API 假服务。
type cfMock struct {
	mu              sync.Mutex
	zones           []map[string]any
	dns             []map[string]any
	origin          []any
	tunnels         []map[string]any
	ingress         []any
	ingressByTunnel map[string][]any
	sslMode         string
	lastAuth        string
	auths           []string // 每次请求的 Authorization（P1 并发隔离测试用）
	failNext        bool
	requests        []string
	// certPEM/keyPEM：/certificates 返回的证书（留空用假值）。
	certPEM string
	keyPEM  string
	// v1.7.70：GraphQL 流量查询桩。graphql 是 hostname → edgeResponseBytes；
	// graphqlErr 非 0 时返回该 HTTP 状态码（带 10000 鉴权错误）；
	// graphqlFailMsg 非空时返回 200 + GraphQL errors。
	graphql        map[string]int64
	graphqlErr     int
	graphqlFailMsg string
	graphqlLog     []map[string]any
}

func newCFMock() *cfMock {
	return &cfMock{
		zones: []map[string]any{
			{"id": "zone-example", "name": "example.com", "status": "active", "account": map[string]any{"id": "acc-1"}},
			{"id": "zone-example-org", "name": "example.org", "status": "active", "account": map[string]any{"id": "acc-1"}},
		},
	}
}

func (m *cfMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	m.lastAuth = r.Header.Get("Authorization") + r.Header.Get("X-Auth-Email")
	m.auths = append(m.auths, r.Header.Get("Authorization"))
	body, _ := io.ReadAll(r.Body)
	ok := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	}
	fail := func(msg string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false,
			"errors": []any{map[string]any{"message": msg}}})
	}
	path := r.URL.Path
	switch {
	case path == "/zones":
		ok(m.zones)
	case strings.HasSuffix(path, "/rulesets/phases/http_request_origin/entrypoint"):
		if r.Method == http.MethodGet {
			if m.origin == nil {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"not found"}]}`))
				return
			}
			ok(map[string]any{"rules": m.origin})
			return
		}
		var payload struct {
			Rules []any `json:"rules"`
		}
		_ = json.Unmarshal(body, &payload)
		m.origin = payload.Rules
		ok(map[string]any{"rules": m.origin})
	case strings.HasSuffix(path, "/settings/ssl"):
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		if v, ok := payload["value"]; ok {
			m.sslMode = str(v)
		}
		ok(map[string]any{"value": m.sslMode})
	case strings.Contains(path, "/dns_records"):
		m.dnsHandler(w, r, body, ok, fail)
	case path == "/accounts/acc-1/cfd_tunnel":
		if r.Method == http.MethodGet {
			ok(m.tunnels)
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		t := map[string]any{"id": "tunnel-1", "name": str(payload["name"]), "status": "inactive"}
		m.tunnels = append(m.tunnels, t)
		ok(t)
	case strings.HasPrefix(path, "/accounts/acc-1/cfd_tunnel/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(path, "/accounts/acc-1/cfd_tunnel/")
		if strings.Contains(id, "/") {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"unknown endpoint"}]}`))
			return
		}
		for i, t := range m.tunnels {
			if str(t["id"]) == id {
				m.tunnels = append(m.tunnels[:i], m.tunnels[i+1:]...)
				break
			}
		}
		ok(map[string]any{"id": id})
	case strings.HasSuffix(path, "/token"):
		ok("TUNNEL-TOKEN")
	case strings.HasSuffix(path, "/configurations"):
		if r.Method == http.MethodGet {
			ing := m.ingress
			if m.ingressByTunnel != nil {
				id := filepath.Base(filepath.Dir(path))
				if one, ok := m.ingressByTunnel[id]; ok {
					ing = one
				}
			}
			ok(map[string]any{"config": map[string]any{"ingress": ing}})
			return
		}
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		cfg, _ := payload["config"].(map[string]any)
		m.ingress, _ = cfg["ingress"].([]any)
		ok(payload)
	case path == "/graphql":
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if m.graphqlErr != 0 {
			w.WriteHeader(m.graphqlErr)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
			return
		}
		if m.graphqlFailMsg != "" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data":   nil,
				"errors": []any{map[string]any{"message": m.graphqlFailMsg}},
			})
			return
		}
		var payload struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.Unmarshal(body, &payload)
		filter, _ := payload.Variables["filter"].(map[string]any)
		hostsAny, _ := filter["clientRequestHTTPHost_in"].([]any)
		m.graphqlLog = append(m.graphqlLog, map[string]any{
			"zone": str(payload.Variables["zoneTag"]), "hosts": hostsAny, "query": payload.Query,
			"since": str(filter["datetime_geq"]), "until": str(filter["datetime_lt"]),
		})
		var groups []any
		for _, hv := range hostsAny {
			h := strings.ToLower(str(hv))
			if b, ok := m.graphql[h]; ok {
				groups = append(groups, map[string]any{
					"dimensions": map[string]any{"clientRequestHTTPHost": h},
					"sum":        map[string]any{"edgeResponseBytes": b},
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"viewer": map[string]any{"zones": []any{
				map[string]any{"httpRequestsAdaptiveGroups": groups},
			}}},
			"errors": nil,
		})
	case path == "/certificates":
		if m.failNext {
			fail("no permission")
			return
		}
		cert, key := "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n", "-----BEGIN PRIVATE KEY-----\nY\n-----END PRIVATE KEY-----\n"
		if m.certPEM != "" {
			cert = m.certPEM
		}
		if m.keyPEM != "" {
			key = m.keyPEM
		}
		ok(map[string]any{"certificate": cert, "private_key": key})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"unknown endpoint"}]}`))
	}
}

func (m *cfMock) dnsHandler(w http.ResponseWriter, r *http.Request, body []byte, ok func(any), fail func(string)) {
	name := r.URL.Query().Get("name")
	switch r.Method {
	case http.MethodGet:
		var out []any
		for _, rec := range m.dns {
			if name == "" || str(rec["name"]) == name {
				out = append(out, rec)
			}
		}
		ok(out)
	case http.MethodPost, http.MethodPut:
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		payload["id"] = fmt.Sprintf("%x", md5.Sum([]byte(str(payload["name"])+"|"+str(payload["type"]))))
		if r.Method == http.MethodPut {
			// PUT /dns_records/<id>：按 id 找，找到了就地替换（改名也生效）。
			id := filepath.Base(r.URL.Path)
			for i, rec := range m.dns {
				if str(rec["id"]) == id {
					payload["id"] = id
					m.dns[i] = payload
					ok(payload)
					return
				}
			}
		}
		// POST：同名同类型视为覆盖（cfUpsertDNS 的行为），同名不同类型共存。
		for i, rec := range m.dns {
			if str(rec["name"]) == str(payload["name"]) && str(rec["type"]) == str(payload["type"]) {
				payload["id"] = str(rec["id"])
				m.dns[i] = payload
				ok(payload)
				return
			}
		}
		if strings.HasSuffix(r.URL.Path, "/dns_records") == false {
			ok(payload)
			return
		}
		m.dns = append(m.dns, payload)
		ok(payload)
	case http.MethodDelete:
		id := filepath.Base(r.URL.Path)
		for i, rec := range m.dns {
			if str(rec["id"]) == id {
				m.dns = append(m.dns[:i], m.dns[i+1:]...)
				break
			}
		}
		ok(map[string]any{"id": id})
	default:
		fail("method not allowed")
	}
}

func setupCF(t *testing.T) (*cfMock, *httptest.Server) {
	t.Helper()
	cfListCacheClearForTest() // 列表短时缓存不能串到下一个用例
	_, _ = setupPanel(t)
	mock := newCFMock()
	srv := httptest.NewServer(mock)
	cfBaseURL = srv.URL
	t.Cleanup(srv.Close)
	return mock, srv
}

// setupNamedCredForCF 加一条命名凭证给 Cloudflare API 测试用（全局凭证已移除，
// cfCall 默认用按名字排序的第一条命名凭证）。
func setupNamedCredForCF(t *testing.T) *cfCreds {
	t.Helper()
	if _, err := addNamedCred(&namedCred{Name: "测试", Kind: "token", Token: "abcdefghijklmnopqrstuvwxyz123456"}); err != nil {
		t.Fatal(err)
	}
	return firstNamedCred()
}

func TestCFTokenFileMigratesToNamedCred(t *testing.T) {
	lp, _ := setupPanel(t)
	if firstNamedCred() != nil {
		t.Fatal("一开始不该有命名凭证")
	}
	// 旧 token 文件第一次读列表时迁移成命名凭证
	if err := os.WriteFile(lp.CFTokenFile, []byte("abcdefghijklmnopqrstuvwxyz123456\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c := firstNamedCred()
	if c == nil || c.Kind != "token" || c.Token != "abcdefghijklmnopqrstuvwxyz123456" {
		t.Fatalf("迁移后第一条命名凭证不对: %+v", c)
	}
	if pathExists(lp.CFTokenFile) {
		t.Error("迁移后 token 文件应被删掉")
	}
	st, _ := os.Stat(lp.CFCredsFile)
	if st.Mode().Perm() != 0600 {
		t.Errorf("凭证文件权限应该是 0600，实际 %v", st.Mode().Perm())
	}
	if strings.Contains(c.masked(), c.Token) {
		t.Error("脱敏后不该出现完整 Token")
	}
	// 删掉命名凭证后，Cloudflare API 应该报“先配置凭证”
	if err := deleteNamedCred(loadCredStore().Creds[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := cfCall(firstNamedCred(), "GET", "/zones", nil); err == nil || !strings.Contains(err.Error(), "先配置凭证") {
		t.Errorf("没有凭证时 cfCall 应该报“先配置凭证”，实际 %v", err)
	}
}

func TestCFZonesAndFind(t *testing.T) {
	_, _ = setupCF(t)
	cr := setupNamedCredForCF(t)
	zones, err := cfZones(cr)
	if err != nil || len(zones) != 2 {
		t.Fatalf("域名列表不对: %v %+v", err, zones)
	}
	zone, err := cfFindZone(cr, "node.example.com")
	if err != nil || zone.ID != "zone-example" {
		t.Fatalf("Zone 匹配不对: %v %+v", err, zone)
	}
	if _, err := cfFindZone(cr, "other.net"); err == nil {
		t.Error("不存在的域名应该报错")
	}
	if err := cfVerify(cr); err != nil {
		t.Errorf("凭证应该有效: %v", err)
	}
}

func TestCFDNSLifecycle(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
	if err := cfUpsertDNS(cr, "zone-example", "node.example.com", "203.0.113.9", true); err != nil {
		t.Fatalf("加 DNS 失败: %v", err)
	}
	if len(mock.dns) != 1 || str(mock.dns[0]["type"]) != "A" {
		t.Fatalf("DNS 记录不对: %+v", mock.dns)
	}
	// 再调一次应该是 PUT 覆盖，而不是再加一条
	if err := cfUpsertDNS(cr, "zone-example", "node.example.com", "203.0.113.10", true); err != nil {
		t.Fatalf("改 DNS 失败: %v", err)
	}
	if len(mock.dns) != 1 || str(mock.dns[0]["content"]) != "203.0.113.10" {
		t.Fatalf("应该覆盖而不是新增: %+v", mock.dns)
	}
	// 同名 MX 不该被删
	mock.dns = append(mock.dns, map[string]any{"id": "mx-1", "type": "MX", "name": "node.example.com", "content": "mail"})
	if err := cfDeleteDNS(cr, "zone-example", "node.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(mock.dns) != 1 || str(mock.dns[0]["type"]) != "MX" {
		t.Fatalf("只该删 A/AAAA/CNAME: %+v", mock.dns)
	}
	// IPv6 用 AAAA
	if err := cfUpsertDNS(cr, "zone-example", "v6.example.com", "2001:db8::1", true); err != nil {
		t.Fatal(err)
	}
	last := mock.dns[len(mock.dns)-1]
	if str(last["type"]) != "AAAA" {
		t.Errorf("IPv6 应该写 AAAA: %+v", last)
	}
}

func TestCFOriginRules(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
	rules, err := cfGetOriginRules(cr, "zone-example")
	if err != nil || len(rules) > 0 {
		t.Fatalf("一开始没有回源规则，应返回空而不是报错: %v %+v", err, rules)
	}
	// 手工加一条别人的规则，确认不会被我们覆盖
	mock.origin = []any{map[string]any{"description": "手写的", "expression": `(http.host eq "keep.example.com")`}}
	if err := cfSetOriginPort(cr, "zone-example", "node.example.com", 2053); err != nil {
		t.Fatalf("设置回源端口失败: %v", err)
	}
	if len(mock.origin) != 2 {
		t.Fatalf("应该保留别人的规则并加一条新的: %+v", mock.origin)
	}
	// 同一个域名再来一次应该替换
	if err := cfSetOriginPort(cr, "zone-example", "node.example.com", 8443); err != nil {
		t.Fatal(err)
	}
	count := 0
	var port float64
	for _, r := range mock.origin {
		o := obj(r)
		if strings.HasSuffix(str(o["description"]), "_node.example.com") {
			count++
			params := obj(o["action_parameters"])
			port = obj(params["origin"])["port"].(float64)
		}
	}
	if count != 1 || int(port) != 8443 {
		t.Fatalf("同域名规则应该被替换: count=%d port=%v", count, port)
	}
	if err := cfRemoveOriginPort(cr, "zone-example", "node.example.com"); err != nil {
		t.Fatal(err)
	}
	if len(mock.origin) != 1 {
		t.Fatalf("删掉自己的规则后应该只剩下别人的: %+v", mock.origin)
	}
}

func TestCFDeleteCDN(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
	mock.origin = []any{map[string]any{
		"description": "Auto_Script:VLESS_WSTLS_CDN_cdn.example.com",
		"expression":  `(http.host eq "cdn.example.com")`,
	}}
	mock.dns = []map[string]any{{"id": "cdn-rec", "type": "A", "name": "cdn.example.com", "content": "203.0.113.9"}}
	if err := cfDeleteCDN(cr, "cdn.example.com"); err != nil {
		t.Fatalf("删 CDN 失败: %v", err)
	}
	if len(mock.dns) != 0 {
		t.Errorf("DNS 应该删掉: %+v", mock.dns)
	}
	if len(mock.origin) != 0 {
		t.Errorf("回源规则应该删掉: %+v", mock.origin)
	}
}

func TestCFSetupTunnel(t *testing.T) {
	mock, _ := setupCF(t)
	lp, _ := setupPanel(t)
	cr := setupNamedCredForCF(t)
	tun, host, err := cfSetupTunnel(cr, []tunnelRoute{{Path: "/ws", Port: 23456}}, "example.com", "node")
	if err != nil {
		t.Fatalf("配隧道失败: %v", err)
	}
	if host != "node.example.com" {
		t.Fatalf("隧道域名不对: %s", host)
	}
	if tun.ID != "tunnel-1" {
		t.Errorf("应该用新建的 Tunnel: %+v", tun)
	}
	// cloudflared 入站写进去了
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, "cloudflared.json"))
	if err != nil {
		t.Fatalf("cloudflared.json 没写: %v", err)
	}
	var doc map[string]any
	_ = json.Unmarshal(blob, &doc)
	ib := firstInbound(doc)
	if str(ib["type"]) != "cloudflared" || str(ib["token"]) != "TUNNEL-TOKEN" {
		t.Fatalf("cloudflared 入站不对: %s", blob)
	}
	// ingress 里最后一条是 404
	if len(mock.ingress) != 2 {
		t.Fatalf("ingress 条数不对: %+v", mock.ingress)
	}
	last := obj(mock.ingress[len(mock.ingress)-1])
	if str(last["service"]) != "http_status:404" {
		t.Errorf("最后一条应该是 404 兜底: %+v", last)
	}
	first := obj(mock.ingress[0])
	if str(first["service"]) != "http://127.0.0.1:23456" || str(first["path"]) != "/ws" {
		t.Errorf("路由不对: %+v", first)
	}
	// CNAME 指向 tunnel
	found := false
	for _, rec := range mock.dns {
		if str(rec["type"]) == "CNAME" && str(rec["content"]) == "tunnel-1.cfargotunnel.com" {
			found = true
		}
	}
	if !found {
		t.Errorf("没建 Tunnel CNAME: %+v", mock.dns)
	}
	// 重复路由要拒绝
	if _, _, err := cfSetupTunnel(cr, []tunnelRoute{{Path: "/ws", Port: 23456}}, "example.com", "node"); err == nil {
		t.Error("重复路由应该报错")
	}
}

func TestCFListTunnelsDedupAndTimes(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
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
			"created_at": "2026-12-02T10:00:00.123Z", "conns_inactive_at": "2026-12-16T08:00:00.5Z",
			"connections": []any{},
		},
		{
			"id": "33333333-3333-3333-3333-333333333333", "name": "未连过", "status": "inactive",
			"conns_inactive_at": "", "connections": []any{},
		},
	}
	got, err := cfListTunnels(cr, "acc-1")
	if err != nil {
		t.Fatalf("列隧道失败: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("应列出 3 条隧道，实际 %d", len(got))
	}
	t0 := got[0]
	if len(t0.Connections) != 1 || t0.Connections[0] != "52.198.245.115" {
		t.Errorf("同一 IP 的 4 条连接应去重为 1 个，实际 %v", t0.Connections)
	}
	if t0.ConnCount != 4 {
		t.Errorf("原始连接数应保留为 4，实际 %d", t0.ConnCount)
	}
	if !t0.ConnsInactiveAt.IsZero() {
		t.Errorf("0001-01-01 零值时间应解析为零值，实际 %v", t0.ConnsInactiveAt)
	}
	if t0.CreatedAt.UTC().Format(time.RFC3339) != "2026-12-01T10:00:00Z" {
		t.Errorf("created_at 解析不对: %v", t0.CreatedAt)
	}
	t1 := got[1]
	if t1.ConnCount != 0 || len(t1.Connections) != 0 {
		t.Errorf("无连接的隧道不该有出口 IP: %+v", t1)
	}
	if t1.ConnsInactiveAt.UTC().Format(time.RFC3339Nano) != "2026-12-16T08:00:00.5Z" {
		t.Errorf("conns_inactive_at 解析不对: %v", t1.ConnsInactiveAt)
	}
	if t1.CreatedAt.UTC().Format(time.RFC3339Nano) != "2026-12-02T10:00:00.123Z" {
		t.Errorf("created_at 带小数秒解析不对: %v", t1.CreatedAt)
	}
	if !got[2].ConnsInactiveAt.IsZero() || !got[2].CreatedAt.IsZero() {
		t.Errorf("空时间应保持零值: %+v", got[2])
	}
}

// v1.7.70：去重后 cfSetupTunnel 仍凭出口 IP 选中已在运行的隧道（不依赖重复长度）。
func TestCFSetupTunnelPicksDedupedConnection(t *testing.T) {
	mock, _ := setupCF(t)
	_, _ = setupPanel(t)
	cr := setupNamedCredForCF(t)
	oldIP := publicIPOverride
	setPublicIPOverride("52.198.245.115")
	t.Cleanup(func() { setPublicIPOverride(oldIP) })
	mock.tunnels = []map[string]any{
		{
			"id": "11111111-1111-1111-1111-111111111111", "name": "已在跑", "status": "healthy",
			"connections": []any{
				map[string]any{"origin_ip": "52.198.245.115"},
				map[string]any{"origin_ip": "52.198.245.115"},
				map[string]any{"origin_ip": "52.198.245.115"},
				map[string]any{"origin_ip": "52.198.245.115"},
			},
		},
	}
	tun, _, err := cfSetupTunnel(cr, []tunnelRoute{{Path: "/ws", Port: 23456}}, "example.com", "node")
	if err != nil {
		t.Fatalf("配隧道失败: %v", err)
	}
	if tun.ID != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("应选中出口 IP 匹配的已有隧道，实际 %+v", tun)
	}
	if len(mock.tunnels) != 1 {
		t.Errorf("不该新建隧道，实际 %d 条", len(mock.tunnels))
	}
}

func TestCFOriginCA(t *testing.T) {
	_, _ = setupCF(t)
	cr := setupNamedCredForCF(t)
	cert, key, err := cfOriginCA(cr, "origin.example.com")
	if err != nil {
		t.Fatalf("申请 Origin CA 失败: %v", err)
	}
	if !strings.Contains(cert, "BEGIN CERTIFICATE") || !strings.Contains(key, "BEGIN PRIVATE KEY") {
		t.Error("返回的证书不对")
	}
	if _, _, err := cfOriginCA(cr, "bad domain"); err == nil {
		t.Error("非法域名应该报错")
	}
}

func TestCFErrorMessage(t *testing.T) {
	_, _ = setupCF(t)
	cr := setupNamedCredForCF(t)
	// 未知接口返回 success:false，错误信息要带出来
	_, err := cfCall(cr, "GET", "/nope", nil)
	if err == nil || !strings.Contains(err.Error(), "unknown endpoint") {
		t.Fatalf("Cloudflare 的错误信息没带出来: %v", err)
	}
}

func TestCFRequiresCreds(t *testing.T) {
	_, _ = setupPanel(t)
	var cr *cfCreds
	if _, err := cfZones(cr); err == nil {
		t.Fatal("没凭证时应该报错")
	}
	if _, err := cfCall(cr, "GET", "/zones", nil); err == nil {
		t.Fatal("没凭证时 cfCall 应该报错")
	}
}
