package main

// v1.7.49：CF 隧道/回源列表查询加速——并发、短时缓存、刷新绕过、
// 写后失效、单项失败不拖垮整表。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cfSlowMock 是带延迟与并发计数的假 CF 接口，专测列表加速。
type cfSlowMock struct {
	delay       time.Duration
	zones       int
	tunnels     int
	failZone    string // 这个 zone 的回源规则查询报 500
	failIngress string // 这个隧道 id 的 ingress 查询报 500
	originRules bool   // zone 有没有回源规则

	inflight    atomic.Int32
	maxInflight atomic.Int32
	countsMu    sync.Mutex
	counts      map[string]int
}

func (m *cfSlowMock) count(key string) int {
	m.countsMu.Lock()
	defer m.countsMu.Unlock()
	return m.counts[key]
}

func (m *cfSlowMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cur := m.inflight.Add(1)
	for {
		old := m.maxInflight.Load()
		if cur <= old || m.maxInflight.CompareAndSwap(old, cur) {
			break
		}
	}
	defer m.inflight.Add(-1)
	if m.delay > 0 {
		time.Sleep(m.delay)
	}
	path := r.URL.Path
	kind := "other"
	switch {
	case path == "/zones":
		kind = "zones"
	case strings.HasSuffix(path, "/rulesets/phases/http_request_origin/entrypoint"):
		kind = "origin"
	case strings.HasSuffix(path, "/settings/ssl"):
		kind = "ssl"
	case strings.HasSuffix(path, "/configurations"):
		kind = "ingress"
	case strings.HasSuffix(path, "/cfd_tunnel"):
		kind = "tunnels"
	}
	m.countsMu.Lock()
	if m.counts == nil {
		m.counts = map[string]int{}
	}
	m.counts[kind]++
	m.countsMu.Unlock()

	ok := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
	}
	switch kind {
	case "zones":
		var zones []map[string]any
		for i := 0; i < m.zones; i++ {
			zones = append(zones, map[string]any{
				"id": fmt.Sprintf("zone-%d", i), "name": fmt.Sprintf("z%d.example.com", i),
				"status": "active", "account": map[string]any{"id": "acc-1"},
			})
		}
		ok(zones)
	case "origin":
		if r.Method != http.MethodGet {
			ok(map[string]any{"rules": []any{}})
			return
		}
		if m.failZone != "" && strings.Contains(path, "/zones/"+m.failZone+"/") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"boom"}]}`))
			return
		}
		if !m.originRules {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"not found"}]}`))
			return
		}
		ok(map[string]any{"rules": []any{map[string]any{
			"description": "r", "enabled": true,
			"expression":        `(http.host eq "cdn.example.com")`,
			"action_parameters": map[string]any{"origin": map[string]any{"port": 8080}},
		}}})
	case "ssl":
		ok(map[string]any{"value": "full"})
	case "tunnels":
		if r.Method != http.MethodGet {
			ok(map[string]any{"id": "tunnel-new", "name": "new", "status": "inactive"})
			return
		}
		var tunnels []map[string]any
		for i := 0; i < m.tunnels; i++ {
			tunnels = append(tunnels, map[string]any{
				"id": fmt.Sprintf("tun-%d", i), "name": fmt.Sprintf("隧道%d", i),
				"status": "healthy", "connections": []any{},
			})
		}
		ok(tunnels)
	case "ingress":
		if m.failIngress != "" && strings.Contains(path, "/"+m.failIngress+"/") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"boom"}]}`))
			return
		}
		ok(map[string]any{"config": map[string]any{"ingress": []any{
			map[string]any{"hostname": "a.example.com", "service": "http://127.0.0.1:8080"},
		}}})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"unknown endpoint"}]}`))
	}
}

func setupSlowCF(t *testing.T, m *cfSlowMock) string {
	t.Helper()
	cfListCacheClearForTest()
	_, _ = setupPanel(t)
	srv := httptest.NewServer(m)
	cfBaseURL = srv.URL
	t.Cleanup(srv.Close)
	// 节流间隔调小，测试不等真节流；节流本身单独测。
	old := cfOriginRateInterval
	cfOriginRateInterval = time.Millisecond
	t.Cleanup(func() { cfOriginRateInterval = old })
	return setupManageCred(t)
}

// 回源汇总：逐域名并发查（不是串行），没规则的域名不查 SSL。
func TestCFOriginListAllParallel(t *testing.T) {
	m := &cfSlowMock{delay: 120 * time.Millisecond, zones: 8, originRules: true}
	credID := setupSlowCF(t, m)
	start := time.Now()
	out := callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	elapsed := time.Since(start)
	if out["error"] != nil {
		t.Fatalf("回源汇总应成功，实际 %v", out["error"])
	}
	if rules, _ := out["rules"].([]any); len(rules) != 8 {
		t.Fatalf("应汇总 8 条规则，实际 %v", out["rules"])
	}
	// 串行要 1+8+8=17 次 ×120ms ≈ 2s；并发应远小于此。
	if elapsed > 1200*time.Millisecond {
		t.Errorf("并发查询应明显快于串行，实际耗时 %v", elapsed)
	}
	if got := m.maxInflight.Load(); got < 4 {
		t.Errorf("应有并发请求在飞，最大并发实际 %d", got)
	}
	if m.count("origin") != 8 || m.count("ssl") != 8 || m.count("zones") != 1 {
		t.Errorf("请求数不对：%v", m.counts)
	}
}

// 没规则的域名省掉 SSL 查询：请求数从 1+2N 降到 1+N。
func TestCFOriginListAllSkipsSSLWhenNoRules(t *testing.T) {
	m := &cfSlowMock{zones: 5, originRules: false}
	credID := setupSlowCF(t, m)
	out := callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("应成功，实际 %v", out["error"])
	}
	if m.count("ssl") != 0 {
		t.Errorf("没规则不该查 SSL，实际查了 %d 次", m.count("ssl"))
	}
	if m.count("origin") != 5 {
		t.Errorf("应逐域名查 5 次规则，实际 %d", m.count("origin"))
	}
}

// 单个域名查失败：其他域名照常显示，失败项标在 zone_errors。
func TestCFOriginListAllPartialFailure(t *testing.T) {
	m := &cfSlowMock{zones: 3, originRules: true, failZone: "zone-1"}
	credID := setupSlowCF(t, m)
	out := callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("单域名失败不该整表报错，实际 %v", out["error"])
	}
	if rules, _ := out["rules"].([]any); len(rules) != 2 {
		t.Errorf("应有 2 条成功规则，实际 %v", out["rules"])
	}
	ze, _ := out["zone_errors"].([]any)
	if len(ze) != 1 || str(obj(ze[0])["zone"]) != "z1.example.com" {
		t.Errorf("失败域名应标在 zone_errors，实际 %v", out["zone_errors"])
	}
}

// 缓存：重复打开不发请求；refresh 强制重查；写回源规则后缓存失效。
func TestCFOriginListAllCache(t *testing.T) {
	m := &cfSlowMock{zones: 3, originRules: true}
	credID := setupSlowCF(t, m)
	callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	before := m.count("origin")
	callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	if m.count("origin") != before {
		t.Errorf("缓存命中不该再发请求，origin 请求 %d → %d", before, m.count("origin"))
	}
	callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID, "refresh": true})
	if m.count("origin") == before {
		t.Errorf("refresh 应强制重查")
	}
	before = m.count("origin")
	// 写操作（整份写回源规则）后缓存失效，下次打开重查。
	cr := namedCredByID(credID).toCF()
	if err := cfPutOriginRules(cr, "zone-0", []any{}); err != nil {
		t.Fatal(err)
	}
	callCFManage(t, handleCFManageOriginListAll, map[string]any{"cred_id": credID})
	if m.count("origin") == before {
		t.Errorf("写回源规则后缓存应失效并重查")
	}
}

// 隧道列表：逐隧道 ingress 并发；重复打开走缓存（连 zones 都不查）；
// refresh 重查；新建隧道后缓存失效。
func TestCFTunnelsParallelAndCache(t *testing.T) {
	m := &cfSlowMock{delay: 120 * time.Millisecond, zones: 1, tunnels: 8}
	credID := setupSlowCF(t, m)
	start := time.Now()
	out := callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	elapsed := time.Since(start)
	if out["error"] != nil {
		t.Fatalf("隧道列表应成功，实际 %v", out["error"])
	}
	if tunnels, _ := out["tunnels"].([]any); len(tunnels) != 8 {
		t.Fatalf("应列出 8 条隧道，实际 %v", out["tunnels"])
	}
	// 串行要 zones+列表+8×ingress=10 次 ×120ms=1.2s。
	if elapsed > 800*time.Millisecond {
		t.Errorf("并发查询应明显快于串行，实际耗时 %v", elapsed)
	}
	if got := m.maxInflight.Load(); got < 4 {
		t.Errorf("应有并发请求在飞，最大并发实际 %d", got)
	}
	zonesBefore, ingressBefore := m.count("zones"), m.count("ingress")
	callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if m.count("zones") != zonesBefore || m.count("ingress") != ingressBefore {
		t.Errorf("缓存命中不该发请求：zones %d→%d ingress %d→%d",
			zonesBefore, m.count("zones"), ingressBefore, m.count("ingress"))
	}
	callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID, "refresh": true})
	if m.count("ingress") == ingressBefore {
		t.Errorf("refresh 应强制重查 ingress")
	}
	// 账号 id 有缓存：refresh 重查也不该再查 zones 拿 account。
	if m.count("zones") != zonesBefore {
		t.Errorf("账号 id 应走缓存，不该重查 zones：%d→%d", zonesBefore, m.count("zones"))
	}
	ingressBefore = m.count("ingress")
	cr := namedCredByID(credID).toCF()
	if _, err := cfCreateTunnel(cr, "acc-1", "新隧道"); err != nil {
		t.Fatal(err)
	}
	callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if m.count("ingress") == ingressBefore {
		t.Errorf("新建隧道后缓存应失效并重查")
	}
}

// 单条隧道 ingress 读失败：整表照常，那条标 ingress_error。
func TestCFTunnelsPartialIngressFailure(t *testing.T) {
	m := &cfSlowMock{zones: 1, tunnels: 3, failIngress: "tun-1"}
	credID := setupSlowCF(t, m)
	out := callCFManage(t, handleCFManageTunnels, map[string]any{"cred_id": credID})
	if out["error"] != nil {
		t.Fatalf("单隧道 ingress 失败不该整表报错，实际 %v", out["error"])
	}
	tunnels, _ := out["tunnels"].([]any)
	if len(tunnels) != 3 {
		t.Fatalf("应列出 3 条隧道，实际 %v", out["tunnels"])
	}
	if str(obj(tunnels[1])["ingress_error"]) == "" {
		t.Errorf("失败隧道应标 ingress_error，实际 %v", tunnels[1])
	}
	if hosts, _ := obj(tunnels[0])["hostnames"].([]any); len(hosts) != 1 {
		t.Errorf("成功隧道应带域名，实际 %v", tunnels[0])
	}
}

// 节流：突发额度用完后按间隔放行。
func TestCFOriginRateWait(t *testing.T) {
	oldInterval, oldBurst := cfOriginRateInterval, cfOriginRateBurst
	cfOriginRateInterval = 60 * time.Millisecond
	cfOriginRateBurst = 2
	cfOriginRateMu.Lock()
	cfOriginRateTAT = time.Time{}
	cfOriginRateMu.Unlock()
	t.Cleanup(func() { cfOriginRateInterval, cfOriginRateBurst = oldInterval, oldBurst })

	start := time.Now()
	for i := 0; i < 5; i++ {
		cfOriginRateWait()
	}
	// 突发 2 个立即放行，剩下 3 个各等 60ms ≈ 180ms。
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Errorf("节流应让超出突发的请求排队，实际只等了 %v", elapsed)
	}
}

func TestCFIsRateLimitErr(t *testing.T) {
	for _, msg := range []string{"Cloudflare: rate limit exceeded", "HTTP 429", "Too Many Requests"} {
		if !cfIsRateLimitErr(fmt.Errorf("%s", msg)) {
			t.Errorf("%q 应判为限流", msg)
		}
	}
	if cfIsRateLimitErr(fmt.Errorf("boom")) || cfIsRateLimitErr(nil) {
		t.Errorf("普通错误不该判为限流")
	}
}

// v1.7.59：隧道 / DNS / 回源三处列表缓存统一 3 分钟。
func TestCFListCacheTTLIs3Minutes(t *testing.T) {
	if cfListCacheTTL != 3*time.Minute {
		t.Fatalf("CF 列表缓存 TTL 应为 3 分钟，实际 %v", cfListCacheTTL)
	}
}

// v1.7.59：/api/cf/zones 列表缓存 3 分钟、refresh 强制重查（DNS 管理域名列表用）。
func TestCFZonesCacheAndRefresh(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	countZones := func() int {
		mock.mu.Lock()
		defer mock.mu.Unlock()
		n := 0
		for _, r := range mock.requests {
			if strings.HasPrefix(r, "GET /zones?") {
				n++
			}
		}
		return n
	}
	callZones := func(extra map[string]any) map[string]any {
		t.Helper()
		body := map[string]any{"cred_id": credID}
		for k, v := range extra {
			body[k] = v
		}
		blob, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/cf/zones", strings.NewReader(string(blob)))
		rr := httptest.NewRecorder()
		handleCFZonesOnce(rr, req)
		var out map[string]any
		_ = json.NewDecoder(rr.Body).Decode(&out)
		return out
	}
	out := callZones(nil)
	if out["error"] != nil {
		t.Fatalf("列域名应成功，实际 %v", out["error"])
	}
	if zs, _ := out["zones"].([]any); len(zs) != 2 {
		t.Fatalf("应列出 2 个域名，实际 %v", out["zones"])
	}
	before := countZones()
	out = callZones(nil)
	if out["error"] != nil {
		t.Fatalf("缓存命中应照常成功，实际 %v", out["error"])
	}
	if countZones() != before {
		t.Errorf("3 分钟缓存命中不该重查 zones：%d → %d", before, countZones())
	}
	out = callZones(map[string]any{"refresh": true})
	if out["error"] != nil {
		t.Fatalf("refresh 应成功，实际 %v", out["error"])
	}
	// refresh 会重新验证凭证（GET /zones?per_page=1）+ 拉域名列表（per_page=50），共 2 次。
	if countZones() != before+2 {
		t.Errorf("refresh 应强制重查 zones：%d → %d", before, countZones())
	}
}

// v1.7.59：DNS 解析记录列表缓存 3 分钟、refresh 强制重查、写后失效。
func TestCFManageDNSListCache(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.mu.Lock()
	mock.dns = []map[string]any{
		{"id": "r1", "type": "A", "name": "www.example.com", "content": "203.0.113.9"},
	}
	mock.mu.Unlock()
	countDNS := func() int {
		mock.mu.Lock()
		defer mock.mu.Unlock()
		n := 0
		for _, r := range mock.requests {
			if strings.Contains(r, "/dns_records") {
				n++
			}
		}
		return n
	}
	// 先读一次域名列表，后续 DNS 列表走缓存的 zones（不再重查 zones）。
	blob, _ := json.Marshal(map[string]any{"cred_id": credID})
	zreq := httptest.NewRequest(http.MethodPost, "/api/cf/zones", strings.NewReader(string(blob)))
	handleCFZonesOnce(httptest.NewRecorder(), zreq)

	out := callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if out["error"] != nil {
		t.Fatalf("列 DNS 应成功，实际 %v", out["error"])
	}
	if recs, _ := out["records"].([]any); len(recs) != 1 {
		t.Fatalf("应列出 1 条记录，实际 %v", out["records"])
	}
	before := countDNS()
	callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if countDNS() != before {
		t.Errorf("DNS 列表缓存命中不该重查：%d → %d", before, countDNS())
	}
	callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com", "refresh": true})
	if countDNS() == before {
		t.Errorf("refresh 应强制重查 DNS 列表")
	}
	// 新建一条解析后缓存失效，下次打开重查。
	out = callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_type": "A", "record_name": "new", "content": "198.51.100.7"})
	if out["error"] != nil {
		t.Fatalf("添加 DNS 应成功，实际 %v", out["error"])
	}
	before = countDNS()
	out = callCFManage(t, handleCFManageDNSList, map[string]any{"cred_id": credID, "zone": "example.com"})
	if countDNS() == before {
		t.Errorf("写 DNS 后缓存应失效并重查")
	}
	if recs, _ := out["records"].([]any); len(recs) != 2 {
		t.Errorf("写后应看到 2 条记录，实际 %v", out["records"])
	}
}
