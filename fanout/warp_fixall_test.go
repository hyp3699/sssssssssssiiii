package main

// ZeroTrust 注册 + 生成 WARP 节点审计修复（2026-12-26）的回归测试：
// 存储损坏拒绝覆盖、注册孤儿清理、ZT 优选分流、重定向同 host/相对
// 路径、模式判定、名字查重、endpoint 校验、license 补绑等。
// 全部 httptest mock 上游，不联网、不使用真实凭证。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func fixallLayout(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := layoutOverride
	layoutOverride = &panelLayout{WarpFile: filepath.Join(dir, "warp-nodes.json")}
	t.Cleanup(func() { layoutOverride = old })
	return dir
}

func fixallSeed(t *testing.T, nodes ...*warpIdentity) {
	t.Helper()
	warpStoreMu.Lock()
	defer warpStoreMu.Unlock()
	if err := saveWarpStoreLocked(&warpStore{Nodes: nodes}); err != nil {
		t.Fatal(err)
	}
}

func fixallStored(t *testing.T) []*warpIdentity {
	t.Helper()
	warpStoreMu.Lock()
	defer warpStoreMu.Unlock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		t.Fatal(err)
	}
	return s.Nodes
}

func fixallCall(t *testing.T, handler http.HandlerFunc, method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("接口回答不是 JSON: %s", rec.Body.String())
	}
	return rec, out
}

// 高1：存储损坏时所有接口报错且绝不覆盖；文件不存在是首装空表。
func TestFixallStoreCorruptRefusesOverwrite(t *testing.T) {
	dir := fixallLayout(t)
	path := filepath.Join(dir, "warp-nodes.json")

	// 首装：文件不存在，列表为空不报错
	_, out := fixallCall(t, handleWarpList, http.MethodGet, "/api/warp", "")
	if out["error"] != nil || len(out["nodes"].([]any)) != 0 {
		t.Fatalf("首装列表应为空: %v", out)
	}

	corrupt := []byte(`{"nodes":[{"id":"n1","private_key":"secret-key"},`)
	if err := os.WriteFile(path, corrupt, 0644); err != nil {
		t.Fatal(err)
	}
	rec, out := fixallCall(t, handleWarpList, http.MethodGet, "/api/warp", "")
	if out["error"] == nil {
		t.Fatalf("损坏存储列表应报错: %v", out)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("私钥列表应带 Cache-Control: no-store，实际 %q", rec.Header().Get("Cache-Control"))
	}
	// 生成在注册前就应被存储错误挡下，文件原样不动
	_, out = fixallCall(t, handleWarpGenerate, http.MethodPost, "/api/warp/generate", `{"type":"wireguard"}`)
	if out["error"] == nil {
		t.Fatalf("损坏存储生成应报错: %v", out)
	}
	_, out = fixallCall(t, handleWarpDelete, http.MethodPost, "/api/warp/delete", `{"id":"n1"}`)
	if out["error"] == nil {
		t.Fatalf("损坏存储删除应报错: %v", out)
	}
	blob, _ := os.ReadFile(path)
	if string(blob) != string(corrupt) {
		t.Fatalf("损坏文件被覆盖了: %s", blob)
	}
	// 订阅侧读失败报错，不出空订阅
	if _, err := selectedWarpIdentity(nil); err == nil {
		t.Fatal("订阅选身份遇损坏存储应报错")
	}
	// 空文件 / null 也算损坏
	for _, bad := range []string{"", "null", "{}", "{ }", `{"nodes":[null]}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		warpStoreMu.Lock()
		_, err := loadWarpStoreLocked()
		warpStoreMu.Unlock()
		if err == nil {
			t.Fatalf("坏存储 %q 应报错", bad)
		}
	}
}

// 存量 0644 收紧 0600、未知字段透传、旧 tmp 残留清理。
func TestFixallStorePermsUnknownFieldsTmpCleanup(t *testing.T) {
	dir := fixallLayout(t)
	path := filepath.Join(dir, "warp-nodes.json")
	blob := []byte(`{"nodes":[{"id":"n1","name":"WARP","type":"wireguard","private_key":"k","future_field":{"x":1}}],"store_future":true}`)
	if err := os.WriteFile(path, blob, 0644); err != nil {
		t.Fatal(err)
	}
	oldTmp := filepath.Join(dir, ".warp-tmp-12345")
	if err := os.WriteFile(oldTmp, []byte("priv"), 0600); err != nil {
		t.Fatal(err)
	}
	otherTmp := filepath.Join(dir, ".fanout-tmp-99999")
	if err := os.WriteFile(otherTmp, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(oldTmp, past, past)
	_ = os.Chtimes(otherTmp, past, past)
	freshTmp := filepath.Join(dir, ".warp-tmp-fresh")
	if err := os.WriteFile(freshTmp, []byte("priv"), 0600); err != nil {
		t.Fatal(err)
	}

	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		warpStoreMu.Unlock()
		t.Fatal(err)
	}
	if err := saveWarpStoreLocked(s); err != nil {
		warpStoreMu.Unlock()
		t.Fatal(err)
	}
	warpStoreMu.Unlock()

	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Fatalf("存量文件应收紧 0600，实际 %o", st.Mode().Perm())
	}
	out, _ := os.ReadFile(path)
	if !strings.Contains(string(out), "future_field") || !strings.Contains(string(out), "store_future") {
		t.Fatalf("未知字段应透传保留: %s", out)
	}
	if _, err := os.Stat(oldTmp); !os.IsNotExist(err) {
		t.Fatal("旧 warp tmp 残留应被清理")
	}
	if _, err := os.Stat(otherTmp); err != nil {
		t.Fatal("共享目录其他组件的 .fanout-tmp-* 不该被 warp 清理扫删")
	}
	if _, err := os.Stat(freshTmp); err != nil {
		t.Fatal("新鲜 tmp（可能正在写）不该删")
	}
	// 清理降频：10 分钟内第二次读不再扫目录
	againTmp := filepath.Join(dir, ".warp-tmp-again")
	if err := os.WriteFile(againTmp, []byte("priv"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(againTmp, past, past)
	warpStoreMu.Lock()
	_, err = loadWarpStoreLocked()
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(againTmp); err != nil {
		t.Fatal("清理降频期内不该重复扫删")
	}
}

// 中5：ZT 优选候选/抽样/预设走 197 段，普通走 198，串段当前 endpoint 剔除。
func TestFixallZTProbeCandidates(t *testing.T) {
	zt := warpMasqueProbeCandidatesFor("162.159.198.2:443",
		[]string{"162.159.197.20:443", "162.159.198.20:443"}, true)
	for _, ep := range zt {
		if strings.HasPrefix(ep, "162.159.198.") || strings.HasPrefix(ep, "162.159.199.") {
			t.Fatalf("ZT 候选混入普通段: %v", zt)
		}
	}
	if zt[0] != "162.159.197.2:443" {
		t.Fatalf("ZT 候选应以 197.2 打头: %v", zt)
	}
	ord := warpMasqueProbeCandidatesFor("162.159.197.2:443", nil, false)
	for _, ep := range ord {
		if strings.HasPrefix(ep, "162.159.197.") {
			t.Fatalf("普通候选混入 ZT 段: %v", ord)
		}
	}
	for _, ep := range warpMasqueSampleHostsFor(24, true) {
		if !strings.HasPrefix(ep, "162.159.197.") {
			t.Fatalf("ZT 抽样应全在 197 段: %s", ep)
		}
	}
	for _, ep := range warpMasquePresetsFor(true) {
		if !strings.HasPrefix(ep, "162.159.197.") {
			t.Fatalf("ZT 预设应全在 197 段: %s", ep)
		}
	}
	// NAT64 当前 endpoint 不判段，ZT/普通都保留
	nat64 := "[2602:fc59:b0:64::a29f:c602]:443"
	if got := warpMasqueProbeCandidatesFor(nat64, nil, true); got[0] != nat64 {
		t.Fatalf("ZT NAT64 当前 endpoint 应保留: %v", got)
	}
}

// 中5/低：endpoint 校验（串段、zone、引号、控制字符、NAT64 不误伤）。
func TestFixallValidateWarpEndpoint(t *testing.T) {
	cases := []struct {
		ep string
		zt bool
		ok bool
	}{
		{"162.159.197.2:443", true, true},
		{"162.159.198.2:443", true, false},
		{"162.159.199.2:443", true, false},
		{"162.159.197.2:443", false, false},
		{"162.159.198.2:443", false, true},
		{"[2602:fc59:b0:64::a29f:c602]:443", true, true},
		{"[2602:fc59:b0:64::a29f:c602]:443", false, true},
		{"[fe80::1%eth0]:443", false, false},
		{`162.159.198.2":443`, false, false},
		{"162.159.198.2:443\n", false, false},
		{"engage.cloudflareclient.com:2408", false, true},
		{"162.159.192.6:2408", false, true},
		{"162.159.192.6:0", false, false},
		{"没有端口", false, false},
	}
	for _, tc := range cases {
		err := validateWarpEndpoint(tc.ep, tc.zt)
		if (err == nil) != tc.ok {
			t.Fatalf("validateWarpEndpoint(%q, zt=%v) err=%v want ok=%v", tc.ep, tc.zt, err, tc.ok)
		}
	}
}

// 名字查重 + 控制字符/引号拒绝，且查重在注册前（不调上游）。
func TestFixallNameDupAndValidation(t *testing.T) {
	fixallLayout(t)
	f := setupFakeWarp(t)
	fixallSeed(t, &warpIdentity{ID: "n1", Name: "MyWarp", Type: "wireguard"})
	_, out := fixallCall(t, handleWarpGenerate, http.MethodPost, "/api/warp/generate",
		`{"type":"wireguard","name":"mywarp"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "已经有叫") {
		t.Fatalf("重名应拒绝: %v", out)
	}
	if f.regBody != nil {
		t.Fatal("重名拒绝不应调注册上游")
	}
	_, out = fixallCall(t, handleWarpGenerate, http.MethodPost, "/api/warp/generate",
		"{\"type\":\"wireguard\",\"name\":\"bad\\\"name\"}")
	if out["error"] == nil {
		t.Fatalf("名字带引号应拒绝: %v", out)
	}
}

// 中4：per-id 在途锁冲突明确报错；生成锁防重复提交。
func TestFixallPerIDLockConflict(t *testing.T) {
	fixallLayout(t)
	fixallSeed(t, &warpIdentity{ID: "n1", Name: "WARP", Type: "masque", Endpoint: warpMasqueEndpoint})
	release, ok := tryWarpOp("n1")
	if !ok {
		t.Fatal("首次抢锁应成功")
	}
	_, out := fixallCall(t, handleWarpEndpoint, http.MethodPost, "/api/warp/endpoint",
		`{"id":"n1","endpoint":"162.159.198.10:443"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "正在处理中") {
		t.Fatalf("同 id 并发应报错: %v", out)
	}
	release()
	release() // 幂等
	_, out = fixallCall(t, handleWarpEndpoint, http.MethodPost, "/api/warp/endpoint",
		`{"id":"n1","endpoint":"162.159.198.10:443"}`)
	if out["error"] != nil {
		t.Fatalf("释放后应能改 endpoint: %v", out)
	}
	relGen, _ := tryWarpOp(warpOpGenerate)
	_, out = fixallCall(t, handleWarpGenerate, http.MethodPost, "/api/warp/generate", `{"type":"wireguard"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "已有 WARP 生成") {
		t.Fatalf("生成并发应报错: %v", out)
	}
	relGen()
}

// 中7/中8：相对重定向先解析再校验（登录页诊断可达、同 host 相对跳成功）、
// 跨 host 重定向拒绝且 Secret 不带过去。
func TestFixallZTRedirects(t *testing.T) {
	oldBase := warpZTAccessBase
	t.Cleanup(func() { warpZTAccessBase = oldBase })

	// 相对路径跳登录页 → Service Auth 诊断
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/cdn-cgi/access/login/my-team", http.StatusFound)
	}))
	warpZTAccessBase = srv.URL
	_, err := warpZTFetchJWT(context.Background(), "my-team", "abc.access", "sekret")
	srv.Close()
	if err == nil || !strings.Contains(err.Error(), "服务身份验证") {
		t.Fatalf("相对登录重定向应给 Service Auth 诊断: %v", err)
	}

	// 相对路径跳同 host 回调页 → 拿到 JWT
	mux := http.NewServeMux()
	mux.HandleFunc("/warp", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/cb", http.StatusFound)
	})
	mux.HandleFunc("/cb", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html>token=%s</html>", testZTJWT)
	})
	srv2 := httptest.NewServer(mux)
	warpZTAccessBase = srv2.URL
	tok, err := warpZTFetchJWT(context.Background(), "my-team", "abc.access", "sekret")
	srv2.Close()
	if err != nil || tok != testZTJWT {
		t.Fatalf("同 host 相对重定向应成功: %q %v", tok, err)
	}

	// 跨 host 重定向拒绝，Secret 不到第二个 host
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("CF-Access-Client-Secret")
		fmt.Fprintf(w, "<html>token=%s</html>", testZTJWT)
	}))
	defer other.Close()
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/warp", http.StatusFound)
	}))
	warpZTAccessBase = srv3.URL
	_, err = warpZTFetchJWT(context.Background(), "my-team", "abc.access", "sekret")
	srv3.Close()
	if err == nil || !strings.Contains(err.Error(), "不同地址") {
		t.Fatalf("跨 host 重定向应拒绝: %v", err)
	}
	if leaked != "" {
		t.Fatal("Secret 被带到跨 host 重定向了")
	}
}

// 诊断按状态码分：404/429/5xx 不附 Service Auth 诊断。
func TestFixallZTDiagByStatus(t *testing.T) {
	oldBase := warpZTAccessBase
	t.Cleanup(func() { warpZTAccessBase = oldBase })
	for _, tc := range []struct {
		code    int
		want    string
		notWant string
	}{
		{404, "不存在", "服务身份验证"},
		{429, "429", "服务身份验证"},
		{503, "上游错误", "服务身份验证"},
		{403, "服务身份验证", ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			fmt.Fprint(w, `{"error":"upstream-body-secret-echo"}`)
		}))
		warpZTAccessBase = srv.URL
		_, err := warpZTFetchJWT(context.Background(), "my-team", "abc.access", "sekret")
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) ||
			(tc.notWant != "" && strings.Contains(err.Error(), tc.notWant)) ||
			strings.Contains(err.Error(), "upstream-body-secret-echo") {
			t.Fatalf("HTTP %d 诊断不对: %v", tc.code, err)
		}
	}
}

// JWT 提取：过期/结构/URL 解码/多 JWT 取未过期。
func TestFixallJWTExtract(t *testing.T) {
	mk := func(payload string) string {
		enc := func(s string) string {
			return base64.RawURLEncoding.EncodeToString([]byte(s))
		}
		return enc(`{"alg":"RS256"}`) + "." + enc(payload) + ".c2ln"
	}
	expired := mk(`{"exp":1000000000}`)
	valid := mk(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(time.Hour).Unix()))
	if _, err := extractWarpZTToken(expired); err == nil ||
		!strings.Contains(err.Error(), "已过期") {
		t.Fatalf("过期 JWT 应明示过期: %v", err)
	}
	if got, err := extractWarpZTToken(expired + " " + valid); err != nil || got != valid {
		t.Fatalf("多 JWT 应取未过期的: %q %v", got, err)
	}
	escaped := url.QueryEscape("com.cloudflare.warp://t/auth?token=" + valid)
	if got, err := extractWarpZTToken(escaped); err != nil || got != valid {
		t.Fatalf("URL 转义一层应能提取: %q %v", got, err)
	}
	noExp := mk(`{"team":"x"}`)
	if got, err := extractWarpZTToken(noExp); err != nil || got != noExp {
		t.Fatalf("无 exp 的 JWT 应接受（有 exp 才验过期）: %q %v", got, err)
	}
}

// 模式判定：token+client_id 同带报错；复用必须 use_saved_secret；
// saved 团队不一致不复用；Secret TrimSpace。
func TestFixallZTModeRules(t *testing.T) {
	fixallLayout(t)
	_, out := fixallCall(t, handleWarpZeroTrust, http.MethodPost, "/api/warp/zerotrust",
		`{"team":"my-team","token":"x","client_id":"abc.access","client_secret":"s"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "不能同时填") {
		t.Fatalf("token 与服务令牌同带应报错: %v", out)
	}
	_, out = fixallCall(t, handleWarpZeroTrust, http.MethodPost, "/api/warp/zerotrust",
		`{"team":"my-team","use_saved_secret":true}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "没有已保存") {
		t.Fatalf("无保存却复用应报错: %v", out)
	}
	// 保存一条别的团队的凭证，本次团队复用应拒绝
	enc, err := warpZTSealSecret("sekret")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveWarpZTSaved(&warpZTSaved{Team: "other-team", Mode: "service",
		ClientID: "abc.access", SecretEnc: enc}); err != nil {
		t.Fatal(err)
	}
	_, out = fixallCall(t, handleWarpZeroTrust, http.MethodPost, "/api/warp/zerotrust",
		`{"team":"my-team","use_saved_secret":true}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "不一致") {
		t.Fatalf("saved 团队不一致不该复用: %v", out)
	}
	// Secret 带首尾空格应 Trim 后使用
	newWarpZTMock(t, "abc.access", "sekret2")
	_, out = fixallCall(t, handleWarpZeroTrust, http.MethodPost, "/api/warp/zerotrust",
		`{"team":"my-team","client_id":"abc.access","client_secret":"  sekret2  "}`)
	if out["error"] != nil {
		t.Fatalf("Secret TrimSpace 后应注册成功: %v", out)
	}
}

// ZT regen 换团队报错，不静默换。
func TestFixallZTRegenTeamSwitch(t *testing.T) {
	fixallLayout(t)
	fixallSeed(t, &warpIdentity{ID: "zt1", Name: "WARP-ZT", Type: "masque",
		ZeroTrust: true, Team: "team-a", Endpoint: warpZTMasqueEndpoint})
	_, out := fixallCall(t, handleWarpZeroTrust, http.MethodPost, "/api/warp/zerotrust",
		`{"team":"team-b","token":"x","replace_id":"zt1"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "不能换团队") {
		t.Fatalf("ZT regen 换团队应报错: %v", out)
	}
}

// 中10：license 补绑成功/free 明示/ZT 拒绝/无凭据拒绝。
func TestFixallLicenseRebind(t *testing.T) {
	fixallLayout(t)
	f := setupFakeWarp(t)
	fixallSeed(t, &warpIdentity{ID: "n1", Name: "WARP", Type: "wireguard",
		IPv4: "172.16.0.2", Endpoint: "162.159.192.6:2408",
		DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: warpAPIBase, APIVersion: "v0a2158", AccountType: "free"})
	_, out := fixallCall(t, handleWarpLicense, http.MethodPost, "/api/warp/license",
		`{"id":"n1","license":"my-license"}`)
	if out["error"] != nil || out["license_error"] != nil || out["account_type"] != "unlimited" {
		t.Fatalf("补绑成功响应不对: %v", out)
	}
	if f.boundLic != "my-license" {
		t.Fatalf("补绑没把 license 发给上游: %q", f.boundLic)
	}
	stored := fixallStored(t)
	if stored[0].License != "my-license" || stored[0].AccountType != "unlimited" {
		t.Fatalf("补绑记录没落盘: %+v", stored[0])
	}

	// 上游 2xx 但 free：license_error 明示，记录不改
	freeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"account_type":"free","license":"whatever"}`)
	}))
	defer freeSrv.Close()
	fixallSeed(t, &warpIdentity{ID: "n1", Name: "WARP", Type: "wireguard",
		IPv4: "172.16.0.2", Endpoint: "162.159.192.6:2408",
		DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: freeSrv.URL, APIVersion: "v0a2158", AccountType: "free"})
	_, out = fixallCall(t, handleWarpLicense, http.MethodPost, "/api/warp/license",
		`{"id":"n1","license":"bad-license"}`)
	if out["ok"] != true || out["license_error"] == nil ||
		!strings.Contains(out["license_error"].(string), "free") || out["nodes"] == nil {
		t.Fatalf("free 应明示未绑且带 nodes: %v", out)
	}
	if st := fixallStored(t)[0]; st.License != "bad-license" || !st.LicenseRetry ||
		!st.public().LicensePend || st.public().HasLicense {
		t.Fatalf("补绑 free 应落 LicenseRetry 待重试且不标已绑: %+v", st)
	}

	// ZT 不许绑；无凭据老身份明示
	fixallSeed(t,
		&warpIdentity{ID: "zt1", Name: "WARP-ZT", Type: "masque", ZeroTrust: true, Team: "t"},
		&warpIdentity{ID: "old1", Name: "WARP", Type: "wireguard"})
	_, out = fixallCall(t, handleWarpLicense, http.MethodPost, "/api/warp/license",
		`{"id":"zt1","license":"x"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "ZeroTrust") {
		t.Fatalf("ZT 绑 license 应拒绝: %v", out)
	}
	_, out = fixallCall(t, handleWarpLicense, http.MethodPost, "/api/warp/license",
		`{"id":"old1","license":"x"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "补绑不了") {
		t.Fatalf("无凭据补绑应明示: %v", out)
	}
}

// 中2/中3：regen 注册失败旧身份不动；enroll/解析失败注销刚建设备；
// 可能已创建不盲重试；明确拒绝才换版本重试且每次新密钥。
func TestFixallRegenFailureKeepsOld(t *testing.T) {
	fixallLayout(t)
	f := setupFakeWarp(t)
	f.rateLimit = true
	fixallSeed(t, &warpIdentity{ID: "n1", Name: "WARP", Type: "wireguard",
		PrivateKey: "old-priv", IPv4: "172.16.0.2", Endpoint: "162.159.192.6:2408",
		DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: warpAPIBase, APIVersion: "v0a2158"})
	_, out := fixallCall(t, handleWarpRegen, http.MethodPost, "/api/warp/regen", `{"id":"n1"}`)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "旧身份没动") {
		t.Fatalf("regen 失败应明示旧身份没动: %v", out)
	}
	if fixallStored(t)[0].PrivateKey != "old-priv" || len(f.revoked) != 0 {
		t.Fatal("regen 注册失败不该动旧身份/注销旧身份")
	}
}

func fixallRegServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	old := warpAPIBase
	warpAPIBase = srv.URL
	t.Cleanup(func() { warpAPIBase = old })
}

const fixallRegOK = `{"id":"device-9","token":"token-9",
	"account":{"license":"free-license","account_type":"free"},
	"config":{"client_id":"AQID","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}},
	"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
	"endpoint":{"host":"engage.cloudflareclient.com:2408","v4":"162.159.192.6:0"}}]}}`

func TestFixallOrphanCleanup(t *testing.T) {
	// enroll 失败：注销刚建设备，只注册一次
	var regCount, delCount int
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reg"):
			regCount++
			fmt.Fprint(w, fixallRegOK)
		case r.Method == http.MethodPatch:
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, `{"error":"enroll boom secret-echo"}`)
		case r.Method == http.MethodDelete:
			delCount++
			w.WriteHeader(http.StatusNoContent)
		}
	})
	_, _, err := warpRegister(context.Background(), "masque", "")
	if err == nil || !strings.Contains(err.Error(), "已注销") ||
		strings.Contains(err.Error(), "secret-echo") {
		t.Fatalf("enroll 失败应注销并明示、不回显正文: %v", err)
	}
	if regCount != 1 || delCount != 1 {
		t.Fatalf("enroll 失败应只注册一次并注销一次: reg=%d del=%d", regCount, delCount)
	}

	// 解析失败（有 id/token 没 config）：注销刚建设备
	regCount, delCount = 0, 0
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			delCount++
			w.WriteHeader(http.StatusNoContent)
			return
		}
		regCount++
		fmt.Fprint(w, `{"id":"device-9","token":"token-9"}`)
	})
	_, _, err = warpRegister(context.Background(), "wireguard", "")
	if err == nil || regCount != 1 || delCount != 1 {
		t.Fatalf("解析失败应注销且不重试: err=%v reg=%d del=%d", err, regCount, delCount)
	}

	// 5xx 可能已创建：不盲重试（两个版本只敲一次）
	regCount = 0
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		regCount++
		w.WriteHeader(http.StatusBadGateway)
	})
	_, _, err = warpRegister(context.Background(), "wireguard", "")
	if err == nil || regCount != 1 {
		t.Fatalf("5xx 不该盲重试: err=%v reg=%d", err, regCount)
	}

	// 404 明确拒绝：换版本重试，且每次尝试新密钥对
	var keys []string
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		keys = append(keys, fmt.Sprint(body["key"]))
		if strings.Contains(r.URL.Path, "v0a2158") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, fixallRegOK)
	})
	id, _, err := warpRegister(context.Background(), "wireguard", "")
	if err != nil || id == nil || len(keys) != 2 || keys[0] == keys[1] {
		t.Fatalf("404 应换版本重试且新密钥: err=%v keys=%v", err, keys)
	}

	// 注册重定向不跟随
	var otherHit bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHit = true
	}))
	defer other.Close()
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/reg", http.StatusFound)
	})
	_, _, err = warpRegister(context.Background(), "wireguard", "")
	if err == nil || otherHit {
		t.Fatalf("注册重定向不该跟随: err=%v otherHit=%v", err, otherHit)
	}
}

// 中11：注册回答校验（缺 token/IPv6-only/坏 client_id/坏 peer）。
func TestFixallRegisterValidation(t *testing.T) {
	cases := map[string]string{
		"缺 token":     `{"id":"d1","config":{"client_id":"AQID","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.6:0"}}]}}`,
		"IPv6-only":   `{"id":"d1","token":"t1","config":{"client_id":"AQID","interface":{"addresses":{"v6":"2606:4700:110::2"}},"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.6:0"}}]}}`,
		"坏 client_id": `{"id":"d1","token":"t1","config":{"client_id":"!!","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.6:0"}}]}}`,
		"坏 peer":      `{"id":"d1","token":"t1","config":{"client_id":"AQID","interface":{"addresses":{"v4":"172.16.0.2"}},"peers":[{"public_key":"AAAA","endpoint":{"v4":"162.159.192.6:0"}}]}}`,
		"坏地址":         `{"id":"d1","token":"t1","config":{"client_id":"AQID","interface":{"addresses":{"v4":"999.1.1.1"}},"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","endpoint":{"v4":"162.159.192.6:0"}}]}}`,
	}
	for name, body := range cases {
		var delCount int
		fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				delCount++
				w.WriteHeader(http.StatusNoContent)
				return
			}
			fmt.Fprint(w, body)
		})
		_, _, err := warpRegister(context.Background(), "wireguard", "")
		if err == nil {
			t.Fatalf("%s 应校验失败", name)
		}
		if name != "缺 token" && delCount != 1 {
			t.Fatalf("%s 应注销刚建设备，del=%d err=%v", name, delCount, err)
		}
	}
}

// license 绑定 free：身份保留 license 记录待重试。
func TestFixallLicenseBindFreeKeepsRecord(t *testing.T) {
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/account") {
			fmt.Fprint(w, `{"account_type":"free"}`)
			return
		}
		fmt.Fprint(w, fixallRegOK)
	})
	id, bindErr, err := warpRegister(context.Background(), "wireguard", "my-license")
	if err != nil || bindErr == nil || id == nil {
		t.Fatalf("free 绑定应 bindErr 非空、身份保留: err=%v bindErr=%v", err, bindErr)
	}
	if id.License != "my-license" || !id.LicenseRetry || id.public().HasLicense ||
		!id.public().LicensePend {
		t.Fatalf("license 记录应保留待重试且不标已绑: %+v", id)
	}
	if id.boundLicense() != "my-license" {
		t.Fatal("regen 应能带上待重试 license")
	}
}

// regen 保留 endpoint 前校验：串段旧 endpoint 重置为默认。
func TestFixallRegenEndpointMismatchReset(t *testing.T) {
	fixallLayout(t)
	setupFakeWarp(t)
	fixallSeed(t, &warpIdentity{ID: "n1", Name: "WARP", Type: "wireguard",
		PrivateKey: "old", IPv4: "172.16.0.2", Endpoint: "162.159.197.2:443",
		DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: warpAPIBase, APIVersion: "v0a2158"})
	_, out := fixallCall(t, handleWarpRegen, http.MethodPost, "/api/warp/regen", `{"id":"n1"}`)
	if out["error"] != nil {
		t.Fatalf("regen 失败: %v", out)
	}
	if got := fixallStored(t)[0].Endpoint; got != "162.159.192.6:2408" {
		t.Fatalf("串段 endpoint 应重置默认，实际 %s", got)
	}
	if note, _ := out["endpoint_note"].(string); !strings.Contains(note, "162.159.197.2:443") ||
		!strings.Contains(note, "已改用默认") {
		t.Fatalf("regen 丢弃不合规旧 endpoint 应带说明字段: %v", out)
	}
	if out["revoked"] != true {
		t.Fatalf("新身份落盘后应注销旧身份: %v", out)
	}
}

// 删除最后一个 ZT 身份提示 saved Secret 仍在；不可注销明确标记。
func TestFixallDeleteLastZTSavedRemains(t *testing.T) {
	fixallLayout(t)
	enc, err := warpZTSealSecret("sekret")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveWarpZTSaved(&warpZTSaved{Team: "my-team", Mode: "service",
		ClientID: "abc.access", SecretEnc: enc}); err != nil {
		t.Fatal(err)
	}
	fixallSeed(t, &warpIdentity{ID: "zt1", Name: "WARP-ZT", Type: "masque",
		ZeroTrust: true, Team: "my-team", Endpoint: warpZTMasqueEndpoint})
	_, out := fixallCall(t, handleWarpDelete, http.MethodPost, "/api/warp/delete", `{"id":"zt1"}`)
	if out["error"] != nil || out["zt_saved_secret_remains"] != true ||
		out["message"] == nil || out["revocable"] != false ||
		out["revoke_error"] == nil {
		t.Fatalf("删最后 ZT 应提示 saved 仍在且标记不可注销: %v", out)
	}
}

// 探针：当前 endpoint 内网只排除当前项、优选照常跑；全局并发上限。
func TestFixallProbeGuards(t *testing.T) {
	oldTargets := warpMasqueProbeTargets
	t.Cleanup(func() { warpMasqueProbeTargets = oldTargets })
	warpMasqueProbeTargets = func(id *warpIdentity) []string {
		return []string{id.Endpoint, "162.159.198.2:443"}
	}
	id := &warpIdentity{Type: "masque", Endpoint: "127.0.0.1:443"}
	out, err := warpProbeMasqueEndpoints(context.Background(), id)
	if err != nil {
		t.Fatalf("MASQUE 当前 endpoint 内网不该整轮拒绝: %v", err)
	}
	for _, r := range out.Results {
		if r.Endpoint == "127.0.0.1:443" {
			t.Fatal("内网当前 endpoint 不该进探针结果")
		}
	}
	if !strings.Contains(out.Message, "已排除") {
		t.Fatalf("探针应说明当前 endpoint 已排除: %+v", out)
	}
	if include, _, _ := warpProbeCurrentCheck(context.Background(), "192.168.1.1:2408"); include {
		t.Fatal("WG 内网当前 endpoint 应只排除当前项")
	}
	if cands := warpCandidates(""); len(cands) == 0 {
		t.Fatal("排除当前项后手动候选仍应有常用 endpoint")
	}
	// 信号量占满时 acquire 超时报错
	warpProbeSem <- struct{}{}
	warpProbeSem <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := acquireWarpProbe(ctx); err == nil {
		t.Fatal("探针并发占满应报错")
	}
	<-warpProbeSem
	<-warpProbeSem
}

// 请求断连不半途而废：handler 用独立 context，取消的请求仍完成落盘。
func TestFixallGenerateSurvivesDisconnect(t *testing.T) {
	fixallLayout(t)
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		fmt.Fprint(w, fixallRegOK)
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 模拟用户已断开
	req := httptest.NewRequest(http.MethodPost, "/api/warp/generate",
		strings.NewReader(`{"type":"wireguard"}`)).WithContext(ctx)
	rec := httptest.NewRecorder()
	handleWarpGenerate(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != nil || len(fixallStored(t)) != 1 {
		t.Fatalf("断连后生成应仍完成落盘: %v", out)
	}
}

// 主密钥单一函数并发首创只生成一把。
func TestFixallMasterKeyConcurrent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sshhosts.key")
	var wg sync.WaitGroup
	keys := make([][]byte, 16)
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			k, err := loadOrCreateMasterKey(path)
			if err != nil {
				t.Error(err)
				return
			}
			keys[i] = k
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(keys); i++ {
		if string(keys[i]) != string(keys[0]) {
			t.Fatal("并发首创主密钥不一致")
		}
	}
}

// 落盘失败注销新身份（warpDiscardFresh）。
func TestFixallDiscardFreshRevokes(t *testing.T) {
	f := setupFakeWarp(t)
	fresh := &warpIdentity{Name: "WARP", Type: "wireguard",
		DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: warpAPIBase, APIVersion: "v0a2158"}
	rec := httptest.NewRecorder()
	c := newAPICtx(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	warpDiscardFresh(c, context.Background(), fresh, fmt.Errorf("disk full"))
	if len(f.revoked) != 1 || !strings.Contains(rec.Body.String(), "已注销") {
		t.Fatalf("落盘失败应注销新身份: revoked=%v body=%s", f.revoked, rec.Body.String())
	}
}

// saved 读取不回显末 4 位。
func TestFixallSavedNoHint(t *testing.T) {
	fixallLayout(t)
	enc, err := warpZTSealSecret("cfast_1234abcd")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveWarpZTSaved(&warpZTSaved{Team: "my-team", Mode: "service",
		ClientID: "abc.access", SecretEnc: enc}); err != nil {
		t.Fatal(err)
	}
	rec, out := fixallCall(t, handleWarpZTSaved, http.MethodGet, "/api/warp/zerotrust/saved", "")
	if out["has_secret"] != true || out["secret_hint"] != "" ||
		strings.Contains(rec.Body.String(), "abcd") {
		t.Fatalf("saved 不应回显末 4 位: %s", rec.Body.String())
	}
}

// 修后复查回归：saved 删除与 ZT 注册互斥、单标签主机名 endpoint、
// tmp 清理不误删同目录其他 .tmp。
func TestFixallReviewRegressions(t *testing.T) {
	dir := fixallLayout(t)
	release, ok := tryWarpOp(warpOpZTAny)
	if !ok {
		t.Fatal("抢 zt-any 应成功")
	}
	_, out := fixallCall(t, handleWarpZTSaved, http.MethodDelete,
		"/api/warp/zerotrust/saved", "")
	if out["error"] == nil || !strings.Contains(out["error"].(string), "正在进行") {
		t.Fatalf("ZT 注册在途时删 saved 应报错: %v", out)
	}
	release()
	if err := validateWarpEndpoint("myrelay:2408", false); err != nil {
		t.Fatalf("单标签主机名 endpoint 应允许: %v", err)
	}
	otherTmp := filepath.Join(dir, "singbox-config.tmp")
	if err := os.WriteFile(otherTmp, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour)
	_ = os.Chtimes(otherTmp, past, past)
	warpStoreMu.Lock()
	_, err := loadWarpStoreLocked()
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(otherTmp); err != nil {
		t.Fatal("同目录非 warp 的 .tmp 不该被清理")
	}
}

// ---- 独立回归复查（第二轮）----

func TestFixallReview2PreSendFallback(t *testing.T) {
	// 分类器：发送前失败可重试，写出后一律 maybeCreated
	if !warpPreSendFailure(&net.DNSError{IsNotFound: true}, false) {
		t.Fatal("DNS 失败应算发送前")
	}
	if !warpPreSendFailure(fmt.Errorf("dial: %w", syscall.ECONNREFUSED), false) {
		t.Fatal("connection refused 应算发送前")
	}
	if !warpPreSendFailure(&tls.CertificateVerificationError{}, false) {
		t.Fatal("TLS 证书校验失败应算发送前")
	}
	if warpPreSendFailure(fmt.Errorf("read: %w", syscall.ECONNRESET), true) {
		t.Fatal("已写出请求的连接中断不该算发送前")
	}
	if warpPreSendFailure(&net.OpError{Op: "read", Err: fmt.Errorf("timeout")}, false) {
		t.Fatal("读超时不该算发送前")
	}

	// connection refused：换 host 继续注册成功
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, fixallRegOK)
	}))
	defer good.Close()
	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	oldBase, oldHosts, oldVersions := warpAPIBase, warpAPIHosts, warpAPIVersions
	t.Cleanup(func() { warpAPIBase, warpAPIHosts, warpAPIVersions = oldBase, oldHosts, oldVersions })
	warpAPIBase = ""
	warpAPIHosts = []string{closedURL, good.URL}
	warpAPIVersions = []string{"v0a2158"}
	if id, _, err := warpRegister(context.Background(), "wireguard", ""); err != nil || id == nil {
		t.Fatalf("refused 后应换 host 注册成功: %v", err)
	}

	// TLS 握手失败（对明文 HTTP 服务发 TLS）：换 host 继续
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "plain")
	}))
	defer plain.Close()
	warpAPIHosts = []string{"https://" + strings.TrimPrefix(plain.URL, "http://"), good.URL}
	if id, _, err := warpRegister(context.Background(), "wireguard", ""); err != nil || id == nil {
		t.Fatalf("TLS 握手失败后应换 host 注册成功: %v", err)
	}

	// 发送后连接中断：maybeCreated，不换版本重建（只敲一次）
	var hits int
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits++
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
		}
	})
	if _, _, err := warpRegister(context.Background(), "wireguard", ""); err == nil || hits != 1 {
		t.Fatalf("发送后中断不该重试: err=%v hits=%d", err, hits)
	}
	// 408/425：maybeCreated 不换 host 重建
	for _, code := range []int{408, 425} {
		hits = 0
		fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.WriteHeader(code)
		})
		if _, _, err := warpRegister(context.Background(), "wireguard", ""); err == nil || hits != 1 {
			t.Fatalf("HTTP %d 不该换版本重建: err=%v hits=%d", code, err, hits)
		}
	}
}

func TestFixallReview2UpstreamShapes(t *testing.T) {
	// JWT：无 exp 接受，nbf 未来/无 alg 拒绝（extract 层已覆盖无 exp）
	mk := func(header, payload string) string {
		enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		return enc(header) + "." + enc(payload) + ".c2ln"
	}
	if valid, _ := warpZTJWTValid(mk(`{"alg":"RS256"}`, `{"team":"x"}`)); !valid {
		t.Fatal("无 exp JWT 应合法")
	}
	future := time.Now().Add(time.Hour).Unix()
	if valid, _ := warpZTJWTValid(mk(`{"alg":"RS256"}`,
		fmt.Sprintf(`{"nbf":%d}`, future))); valid {
		t.Fatal("nbf 在未来应拒绝")
	}
	if valid, _ := warpZTJWTValid(mk(`{}`, `{"team":"x"}`)); valid {
		t.Fatal("无 alg 应拒绝")
	}
	// client_id 标准/url、带/不带 padding
	raw := []byte{0xfb, 0xff, 0xfe}
	for _, cid := range []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
	} {
		got, err := warpReservedChecked(cid)
		if err != nil || got != [3]int{0xfb, 0xff, 0xfe} {
			t.Fatalf("client_id %q 应解析: %v %v", cid, got, err)
		}
	}
	// MASQUE 注册回答无 peer/client_id/地址，enroll 给齐即可
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	peerPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	fixallRegServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			resp := map[string]any{
				"id": "device-9", "token": "token-9",
				"account": map[string]any{"account_type": "free"},
				"config": map[string]any{
					"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2"}},
					"peers": []any{map[string]any{"public_key": peerPEM,
						"endpoint": map[string]any{"v4": "162.159.198.1:0"}}},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		fmt.Fprint(w, `{"id":"device-9","token":"token-9","account":{"account_type":"free"}}`)
	})
	id, _, err := warpRegister(context.Background(), "masque", "")
	if err != nil || id == nil || id.IPv4 != "172.16.0.2" || id.Endpoint != warpMasqueEndpoint {
		t.Fatalf("MASQUE 注册无 WG peer/reserved 应靠 enroll 成功: err=%v id=%+v", err, id)
	}
	// license account_type 嵌套形态 + 空体未确认 + free 不判成功
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"account":{"account_type":"unlimited"}}`, true},
		{`{"result":{"account":{"account_type":"unlimited"}}}`, true},
		{`{"account_type":"unlimited"}`, true},
		{``, false},
		{`{}`, false},
		{`{"account":{"account_type":"free"}}`, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, tc.body)
		}))
		acct, berr := warpBindLicense(context.Background(), srv.URL, "v0a2158",
			&warpDevice{ID: "d1", Token: "t1"}, "lic")
		srv.Close()
		if tc.ok && (berr != nil || acct != "unlimited") {
			t.Fatalf("license 嵌套形态 %s 应绑上: %q %v", tc.body, acct, berr)
		}
		if !tc.ok && berr == nil {
			t.Fatalf("license 形态 %q 不该判成功", tc.body)
		}
		if tc.body == "" && !strings.Contains(berr.Error(), "形态") {
			t.Fatalf("空体应说明可能是回答形态问题: %v", berr)
		}
	}
}

func TestFixallReview2EndpointExtraStore(t *testing.T) {
	// 前导零数字形态拒绝（串段绕过），下划线主机名放行
	for _, tc := range []struct {
		ep string
		zt bool
		ok bool
	}{
		{"162.159.198.02:443", true, false},
		{"162.159.197.02:443", false, false},
		{"162.159.198.02:443", false, false},
		{"my_relay.example.com:2408", false, true},
		{"_relay:2408", false, true},
	} {
		if err := validateWarpEndpoint(tc.ep, tc.zt); (err == nil) != tc.ok {
			t.Fatalf("validateWarpEndpoint(%q, zt=%v) err=%v want ok=%v", tc.ep, tc.zt, err, tc.ok)
		}
	}
	if warpEndpointSegment("162.159.198.02") != "ordinary" ||
		warpEndpointSegment("162.159.197.02") != "zerotrust" {
		t.Fatal("前导零形态应规范化后判段")
	}
	// extra 大小写变体丢弃、未知字段保留；regen 不带旧 extra
	dir := fixallLayout(t)
	path := filepath.Join(dir, "warp-nodes.json")
	blob := []byte(`{"nodes":[{"id":"n1","name":"WARP","type":"wireguard","private_key":"k","LICENSE":"old-lic","future_field":1}],"NODES":[]}`)
	if err := os.WriteFile(path, blob, 0600); err != nil {
		t.Fatal(err)
	}
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	if err == nil {
		err = saveWarpStoreLocked(s)
	}
	warpStoreMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := os.ReadFile(path)
	if strings.Contains(string(out), "LICENSE") || strings.Contains(string(out), "NODES") ||
		!strings.Contains(string(out), "future_field") {
		t.Fatalf("extra 变体应丢弃、未知字段保留: %s", out)
	}
	setupFakeWarp(t)
	fixallSeed(t, &warpIdentity{ID: "n1", Name: "WARP", Type: "wireguard",
		PrivateKey: "old", IPv4: "172.16.0.2", Endpoint: "162.159.192.6:2408",
		DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: warpAPIBase, APIVersion: "v0a2158",
		extra: map[string]json.RawMessage{"future_field": json.RawMessage("1")}})
	_, resp := fixallCall(t, handleWarpRegen, http.MethodPost, "/api/warp/regen", `{"id":"n1"}`)
	if resp["error"] != nil {
		t.Fatalf("regen 失败: %v", resp)
	}
	out, _ = os.ReadFile(path)
	if strings.Contains(string(out), "future_field") {
		t.Fatalf("regen 新身份不该带旧 extra: %s", out)
	}
	// fsync 降级分类
	if !syncUnsupported(syscall.ENOSYS) || !syncUnsupported(syscall.EINVAL) ||
		!syncUnsupported(syscall.EOPNOTSUPP) || syncUnsupported(syscall.EIO) {
		t.Fatal("fsync 只对不支持 sync 的错误降级")
	}
}

func TestFixallReview2ZTLockNoteSavedError(t *testing.T) {
	dir := fixallLayout(t)
	// 先抢锁再读 saved：zt-any 被占时报 busy，不报 saved 相关错误
	release, ok := tryWarpOp(warpOpZTAny)
	if !ok {
		t.Fatal("抢 zt-any 应成功")
	}
	_, out := fixallCall(t, handleWarpZeroTrust, http.MethodPost, "/api/warp/zerotrust",
		`{"team":"my-team","use_saved_secret":true}`)
	release()
	if out["error"] == nil || !strings.Contains(out["error"].(string), "正在进行") {
		t.Fatalf("ZT 应先抢锁再读 saved: %v", out)
	}
	// ZT 替换丢弃串段旧 endpoint 带说明；saved_error 无双层前缀
	newWarpZTMock(t, "abc.access", "sekret")
	fixallSeed(t, &warpIdentity{ID: "zt1", Name: "WARP-ZT", Type: "masque",
		ZeroTrust: true, Team: "my-team", Endpoint: "162.159.198.2:443"})
	if err := os.Mkdir(filepath.Join(dir, warpZTSavedFile), 0700); err != nil {
		t.Fatal(err)
	}
	_, out = fixallCall(t, handleWarpZeroTrust, http.MethodPost, "/api/warp/zerotrust",
		`{"team":"my-team","client_id":"abc.access","client_secret":"sekret","replace_id":"zt1"}`)
	if out["error"] != nil {
		t.Fatalf("ZT 替换失败: %v", out)
	}
	if note, _ := out["endpoint_note"].(string); !strings.Contains(note, "162.159.198.2:443") ||
		!strings.Contains(note, "已改用默认") {
		t.Fatalf("ZT 丢弃不合规旧 endpoint 应带说明: %v", out)
	}
	if se, _ := out["saved_error"].(string); se == "" ||
		strings.Contains(se, "保存注册信息失败") || strings.Contains(se, "注册成功") {
		t.Fatalf("saved_error 不该带双层前缀: %v", out)
	}
	if got := fixallStored(t)[0].Endpoint; got != warpZTMasqueEndpoint {
		t.Fatalf("ZT 串段 endpoint 应重置默认，实际 %s", got)
	}
}

func TestFixallReview2DiscardFreshNode(t *testing.T) {
	f := setupFakeWarp(t)
	f.revokeFail = true
	fresh := &warpIdentity{Name: "WARP", Type: "wireguard", IPv4: "172.16.0.2",
		PrivateKey: "priv", PeerPublicKey: warpTestPeer, Endpoint: "162.159.192.6:2408",
		DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: warpAPIBase, APIVersion: "v0a2158"}
	rec := httptest.NewRecorder()
	c := newAPICtx(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	warpDiscardFresh(c, context.Background(), fresh, fmt.Errorf("disk full"))
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	node, _ := out["node"].(map[string]any)
	if node == nil || node["link"] == "" || !strings.Contains(out["error"].(string), "弹窗") {
		t.Fatalf("落盘+注销都失败应带 node 链接供前端弹窗复制: %s", rec.Body.String())
	}
}
