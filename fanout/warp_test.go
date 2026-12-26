package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	stdhmac "crypto/hmac"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	stdhash "hash"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// 占位密钥（不是任何真实身份的）：32 字节 base64。
const (
	warpTestPriv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	warpTestPeer = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
)

func TestWarpWireGuardLink(t *testing.T) {
	id := &warpIdentity{
		Name: "WARP", Type: "wireguard",
		PrivateKey: "ab+cd/ef=", PeerPublicKey: warpTestPeer,
		IPv4: "172.16.0.2", IPv6: "2606:4700:110:8aea:1881:9d7c:58e3:4ae",
		Endpoint: "162.159.192.129:2408", Reserved: [3]int{230, 114, 151},
	}
	want := "wg://162.159.192.129:2408" +
		"?private_key=" + url.QueryEscape("ab+cd/ef=") +
		"&local_address=172.16.0.2/32-2606:4700:110:8aea:1881:9d7c:58e3:4ae/128" +
		"&mtu=1280&public_key=" + url.QueryEscape(warpTestPeer) +
		"&reserved=230-114-151&persistent_keepalive_interval=30#WARP"
	if got := id.link(); got != want {
		t.Fatalf("wg 链接格式不对:\n got %s\nwant %s", got, want)
	}
	// 参数顺序与样例一致：private_key 在 local_address 前，reserved 在 public_key 后。
	link := id.link()
	order := []string{"private_key=", "local_address=", "mtu=", "public_key=", "reserved=", "persistent_keepalive_interval="}
	last := -1
	for _, k := range order {
		i := strings.Index(link, k)
		if i < 0 || i < last {
			t.Fatalf("参数 %s 位置不对: %s", k, link)
		}
		last = i
	}
}

func TestWarpMasqueLinkAndJSON(t *testing.T) {
	id := &warpIdentity{
		Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: testMasquePriv(t), PeerPublicKey: testMasquePub(t),
		IPv4: "172.16.0.2", IPv6: "2606:4700:110:8aea:1881:9d7c:58e3:4ae",
		Endpoint: warpMasqueEndpoint,
	}
	want := "masque://" + url.QueryEscape(id.PrivateKey) + "@162.159.198.2:443" +
		"?transport=h3&address=172.16.0.2/32&mtu=1280" +
		"&sni=consumer-masque.cloudflareclient.com&insecure=1&keepalive=5#WARP-MASQUE"
	if got := id.link(); got != want {
		t.Fatalf("masque 链接格式不对:\n got %s\nwant %s", got, want)
	}
	if m, err := throneImportMasque(id.public().Throne); err != nil || m.Name != "WARP-MASQUE" ||
		m.PrivateKey != id.PrivateKey || m.PeerPublicKey != id.PeerPublicKey || len(m.Address) != 2 {
		t.Fatalf("Throne 链接导入不对: %v %+v", err, m)
	}
	if got := id.public().JSON; got == "" || got != id.masqueJSON() {
		t.Fatalf("MASQUE 的 public().JSON 应返回 masqueJSON 片段，实际 %q", got)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(id.masqueJSON()), &doc); err != nil {
		t.Fatalf("masque JSON 解析不了: %v", err)
	}
	if doc["type"] != "masque-client" || doc["server"] != "162.159.198.2" ||
		doc["server_port"] != float64(443) || doc["version"] != float64(3) {
		t.Fatalf("masque JSON 头部不对: %v", doc)
	}
	if doc["disable_version_fallback"] != true {
		t.Fatalf("warp 模式只认 HTTP/3，应锁 disable_version_fallback: %v", doc)
	}
	// 对齐 sing-box-ut：warp 段是 private_key/public_key/address，顶层不写 address
	if _, ok := doc["address"]; ok {
		t.Fatalf("warp 模式下顶层 address 会被拒，不应输出: %v", doc)
	}
	if tls, _ := doc["tls"].(map[string]any); tls["enabled"] != true {
		t.Fatalf("masque JSON tls 应恒开: %v", doc["tls"])
	}
	warp, _ := doc["warp"].(map[string]any)
	if warp["private_key"] != id.PrivateKey || warp["public_key"] != id.PeerPublicKey {
		t.Fatalf("masque JSON warp 段不对: %v", warp)
	}
	if _, ok := warp["enabled"]; ok {
		t.Fatalf("warp 段不应再有 enabled: %v", warp)
	}
	if _, ok := warp["peer_public_key"]; ok {
		t.Fatalf("warp 段不应再有 peer_public_key: %v", warp)
	}
	addrs, _ := warp["address"].([]any)
	if len(addrs) != 2 || addrs[0] != "172.16.0.2/32" || !strings.HasSuffix(addrs[1].(string), "/128") {
		t.Fatalf("masque JSON warp.address 不对: %v", addrs)
	}
}

func TestWarpReservedAndEndpointPick(t *testing.T) {
	// client_id 是 3 字节的 base64
	cid := base64.StdEncoding.EncodeToString([]byte{230, 114, 151})
	if got := warpReserved(cid); got != [3]int{230, 114, 151} {
		t.Fatalf("reserved 解析不对: %v", got)
	}
	if got := warpReserved("!!不是base64!!"); got != [3]int{0, 0, 0} {
		t.Fatalf("坏 client_id 应回退 0-0-0: %v", got)
	}
	dev := &warpDevice{EndpointHost: "engage.cloudflareclient.com:2408", EndpointV4: "162.159.192.6:0"}
	if got := warpPickEndpoint(dev); got != "162.159.192.6:2408" {
		t.Fatalf("endpoint 应优先 v4 字面 IP: %s", got)
	}
	dev = &warpDevice{EndpointHost: "engage.cloudflareclient.com:2408"}
	if got := warpPickEndpoint(dev); got != "engage.cloudflareclient.com:2408" {
		t.Fatalf("endpoint 应退回域名: %s", got)
	}
}

func TestWarpNames(t *testing.T) {
	s := &warpStore{Nodes: []*warpIdentity{{Name: "WARP"}, {Name: "WARP-MASQUE"}}}
	if got := warpNextName(s, "wireguard"); got != "WARP-2" {
		t.Fatalf("WG 默认名不对: %s", got)
	}
	if got := warpNextName(s, "masque"); got != "WARP-MASQUE-2" {
		t.Fatalf("MASQUE 默认名不对: %s", got)
	}
	if got := sanitizeWarpName(" 我的 WARP#1 "); got != "我的-WARP-1" {
		t.Fatalf("名字清洗不对: %q", got)
	}
}

// fakeWarpAPI 是本地假 Cloudflare 注册接口，记录请求并返回脱敏样例回答。
type fakeWarpAPI struct {
	t          *testing.T
	peerPEM    string
	regBody    map[string]any
	enrollReq  map[string]any
	boundLic   string
	rateLimit  bool
	revoked    []string // DELETE /reg/{id} 注销过的 device_id
	revokeFail bool     // 注销接口回 500
}

func (f *fakeWarpAPI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v0a2158/reg", func(w http.ResponseWriter, r *http.Request) {
		if f.rateLimit {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":"rate limited"}`)
			return
		}
		if r.Header.Get("User-Agent") != "okhttp/3.12.1" ||
			r.Header.Get("CF-Client-Version") != "a-6.30-3596" {
			f.t.Errorf("注册请求头不对: %v", r.Header)
		}
		_ = json.NewDecoder(r.Body).Decode(&f.regBody)
		fmt.Fprintf(w, `{
		  "id": "device-1", "token": "token-1",
		  "account": {"license": "free-license", "account_type": "free"},
		  "config": {
		    "client_id": %q,
		    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::2"}},
		    "peers": [{"public_key": %q,
		               "endpoint": {"host": "engage.cloudflareclient.com:2408",
		                            "v4": "162.159.192.6:0", "v6": "[2606:4700:d0::a]:0"}}]
		  }}`, base64.StdEncoding.EncodeToString([]byte{1, 2, 3}), warpTestPeer)
	})
	mux.HandleFunc("/v0a2158/reg/device-1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-1" {
			f.t.Errorf("enroll/注销没带 Bearer token: %v", r.Header)
		}
		if r.Header.Get("User-Agent") != "okhttp/3.12.1" ||
			r.Header.Get("CF-Client-Version") != "a-6.30-3596" {
			f.t.Errorf("enroll/注销请求头不对: %v", r.Header)
		}
		if r.Method == http.MethodDelete {
			if f.revokeFail {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, `{"error":"revoke failed"}`)
				return
			}
			f.revoked = append(f.revoked, "device-1")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPatch {
			f.t.Errorf("enroll 方法应为 PATCH，实际 %s", r.Method)
		}
		_ = json.NewDecoder(r.Body).Decode(&f.enrollReq)
		// enroll 回答的 peer 公钥是 PEM 形态
		resp := map[string]any{
			"id": "device-1", "token": "token-1",
			"account": map[string]any{"license": "free-license", "account_type": "free"},
			"config": map[string]any{
				"client_id": base64.StdEncoding.EncodeToString([]byte{1, 2, 3}),
				"interface": map[string]any{"addresses": map[string]any{"v4": "172.16.0.2", "v6": "2606:4700:110::2"}},
				"peers": []any{map[string]any{
					"public_key": f.peerPEM,
					"endpoint":   map[string]any{"host": "162.159.198.1:443", "v4": "162.159.198.1:0"},
				}},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/v0a2158/reg/device-1/account", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			f.t.Errorf("绑定 license 方法应为 PUT，实际 %s", r.Method)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.boundLic, _ = body["license"].(string)
		fmt.Fprint(w, `{"account_type":"unlimited","license":"bound"}`)
	})
	return mux
}

func setupFakeWarp(t *testing.T) *fakeWarpAPI {
	t.Helper()
	// enroll 回答里的 peer 公钥：现场生成一把 P-256 的 SPKI PEM（占位）。
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeWarpAPI{t: t, peerPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	old := warpAPIBase
	warpAPIBase = srv.URL
	t.Cleanup(func() { warpAPIBase = old })
	return f
}

func TestWarpRegisterWireGuard(t *testing.T) {
	f := setupFakeWarp(t)
	id, bindErr, err := warpRegister(context.Background(), "wireguard", "")
	if err != nil || bindErr != nil {
		t.Fatalf("注册失败: err=%v bindErr=%v", err, bindErr)
	}
	if f.regBody["key_type"] != "curve25519" || f.regBody["tunnel_type"] != "wireguard" {
		t.Fatalf("注册请求体不对: %v", f.regBody)
	}
	pub, _ := f.regBody["key"].(string)
	privRaw, err := base64.StdEncoding.DecodeString(id.PrivateKey)
	if err != nil || len(privRaw) != 32 {
		t.Fatalf("私钥格式不对: %v", err)
	}
	derived, err := curve25519.X25519(privRaw, curve25519.Basepoint)
	if err != nil || base64.StdEncoding.EncodeToString(derived) != pub {
		t.Fatalf("注册的公钥与私钥对不上")
	}
	if id.Endpoint != "162.159.192.6:2408" || id.Reserved != [3]int{1, 2, 3} ||
		id.IPv4 != "172.16.0.2" || id.PeerPublicKey != warpTestPeer {
		t.Fatalf("身份字段不对: %+v", id)
	}
	// 注销凭据落盘（token + host/版本），但绝不进前端返回
	if id.DeviceID != "device-1" || id.DeviceToken != "token-1" ||
		id.APIVersion != "v0a2158" || id.APIHost == "" || !id.revocable() {
		t.Fatalf("注销凭据没存: %+v", id)
	}
	pubBlob, _ := json.Marshal(id.public())
	if strings.Contains(string(pubBlob), "token-1") || !id.public().Revocable {
		t.Fatalf("前端返回不该带 token、应标 revocable: %s", pubBlob)
	}
}

func TestWarpRegisterMasqueAndLicense(t *testing.T) {
	f := setupFakeWarp(t)
	id, bindErr, err := warpRegister(context.Background(), "masque", "test-license-123")
	if err != nil || bindErr != nil {
		t.Fatalf("MASQUE 注册失败: err=%v bindErr=%v", err, bindErr)
	}
	if f.enrollReq["key_type"] != "secp256r1" || f.enrollReq["tunnel_type"] != "masque" {
		t.Fatalf("enroll 请求体不对: %v", f.enrollReq)
	}
	// enroll 的公钥应是 SPKI DER，私钥应是 SEC1 DER 且能解出 P-256 密钥
	enrollPub, err := base64.StdEncoding.DecodeString(f.enrollReq["key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKIXPublicKey(enrollPub); err != nil {
		t.Fatalf("enroll 公钥不是 SPKI DER: %v", err)
	}
	privRaw, err := base64.StdEncoding.DecodeString(id.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := x509.ParseECPrivateKey(privRaw)
	if err != nil || ecKey.Curve != elliptic.P256() {
		t.Fatalf("MASQUE 私钥不是 P-256 SEC1 DER: %v", err)
	}
	peerRaw, err := base64.StdEncoding.DecodeString(id.PeerPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKIXPublicKey(peerRaw); err != nil {
		t.Fatalf("peer 公钥不是 SPKI DER: %v", err)
	}
	if id.Endpoint != warpMasqueEndpoint {
		t.Fatalf("MASQUE endpoint 应固定 %s，实际 %s", warpMasqueEndpoint, id.Endpoint)
	}
	if f.boundLic != "test-license-123" || id.AccountType != "unlimited" {
		t.Fatalf("license 绑定不对: bound=%q type=%q", f.boundLic, id.AccountType)
	}
}

func TestWarpRegisterRateLimited(t *testing.T) {
	f := setupFakeWarp(t)
	f.rateLimit = true
	_, _, err := warpRegister(context.Background(), "wireguard", "")
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("限流应报错带 429，实际 %v", err)
	}
}

func TestWarpStoreAndHandlers(t *testing.T) {
	f := setupFakeWarp(t)
	dir := t.TempDir()
	old := layoutOverride
	layoutOverride = &panelLayout{WarpFile: filepath.Join(dir, "warp-nodes.json")}
	t.Cleanup(func() { layoutOverride = old })

	call := func(handler http.HandlerFunc, method, body string) map[string]any {
		req := httptest.NewRequest(method, "/api/warp", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("接口回答不是 JSON: %s", rec.Body.String())
		}
		return out
	}

	gen := call(handleWarpGenerate, http.MethodPost, `{"type":"masque"}`)
	if gen["error"] != nil {
		t.Fatalf("生成失败: %v", gen)
	}
	node, _ := gen["node"].(map[string]any)
	if node["name"] != "WARP-MASQUE" || node["type"] != "masque" ||
		!strings.HasPrefix(node["link"].(string), "masque://") || node["json"] == "" ||
		!strings.HasPrefix(node["throne"].(string), "throne://add/") {
		t.Fatalf("生成结果不对: %v", node)
	}
	id := node["id"].(string)
	// 落盘文件 0600
	st, err := os.Stat(filepath.Join(dir, "warp-nodes.json"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("身份文件权限不对: %v %v", st, err)
	}
	// 改 endpoint
	ep := call(handleWarpEndpoint, http.MethodPost,
		fmt.Sprintf(`{"id":%q,"endpoint":"162.159.198.10:8095"}`, id))
	if ep["error"] != nil {
		t.Fatalf("改 endpoint 失败: %v", ep)
	}
	if !strings.Contains(ep["node"].(map[string]any)["link"].(string), "@162.159.198.10:8095?") {
		t.Fatalf("改完 endpoint 链接没跟上: %v", ep["node"])
	}
	if m, err := throneImportMasque(ep["node"].(map[string]any)["throne"].(string)); err != nil ||
		m.Server != "162.159.198.10" || m.Port != 8095 {
		t.Fatalf("改完 endpoint Throne 链接没跟上: %v %+v", err, m)
	}
	// 地区出口预设（第三方 NAT64 IPv6）能通过保存校验，链接跟上
	for _, regionEP := range []string{
		"[2602:fc59:b0:64::a29f:c602]:443",
		"[2001:67c:2b0:db32::a29f:c602]:443",
		"[2001:67c:2960:6464::a29f:c602]:443",
		"[2a00:1098:2c::5:a29f:c602]:443",
		"[2a00:1098:2b::1:a29f:c602]:443",
		"[2402:4e20:b00b:7fff:64:ff9b:a29f:c602]:443",
	} {
		rep := call(handleWarpEndpoint, http.MethodPost,
			fmt.Sprintf(`{"id":%q,"endpoint":%q}`, id, regionEP))
		if rep["error"] != nil {
			t.Fatalf("地区预设 endpoint 保存失败 %s: %v", regionEP, rep)
		}
		if !strings.Contains(rep["node"].(map[string]any)["link"].(string), "@"+regionEP+"?") {
			t.Fatalf("地区预设保存后链接没跟上: %v", rep["node"])
		}
	}
	// 改传输档位：默认 auto，改 h2 后导出跟着变，落盘保留
	if node["transport"] != "auto" {
		t.Fatalf("新身份传输应默认 auto: %v", node["transport"])
	}
	tr := call(handleWarpTransport, http.MethodPost,
		fmt.Sprintf(`{"id":%q,"transport":"h2"}`, id))
	if tr["error"] != nil {
		t.Fatalf("改传输失败: %v", tr)
	}
	tnode := tr["node"].(map[string]any)
	if tnode["transport"] != "h2" ||
		!strings.Contains(tnode["link"].(string), "transport=h2") {
		t.Fatalf("改完传输链接没跟上: %v", tnode)
	}
	bad := call(handleWarpTransport, http.MethodPost,
		fmt.Sprintf(`{"id":%q,"transport":"h9"}`, id))
	if bad["error"] == nil {
		t.Fatalf("非法传输应拒绝: %v", bad)
	}
	// 删除默认作废：先注销注册再删记录
	del := call(handleWarpDelete, http.MethodPost, fmt.Sprintf(`{"id":%q}`, id))
	if del["error"] != nil || len(del["nodes"].([]any)) != 0 || del["revoked"] != true {
		t.Fatalf("删除失败: %v", del)
	}
	if len(f.revoked) != 1 || f.revoked[0] != "device-1" {
		t.Fatalf("删除没先注销注册: %v", f.revoked)
	}
}

// 删除/重新生成的注销分支：注销失败也删记录/换新身份，回答带
// revoke_error；存量无 token 身份删除只删记录、不调注销。
func TestWarpRevokeBranches(t *testing.T) {
	f := setupFakeWarp(t)
	dir := t.TempDir()
	old := layoutOverride
	layoutOverride = &panelLayout{WarpFile: filepath.Join(dir, "warp-nodes.json")}
	t.Cleanup(func() { layoutOverride = old })

	call := func(handler http.HandlerFunc, body string) map[string]any {
		req := httptest.NewRequest(http.MethodPost, "/api/warp", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("接口回答不是 JSON: %s", rec.Body.String())
		}
		return out
	}
	seed := func(nodes ...*warpIdentity) {
		warpStoreMu.Lock()
		defer warpStoreMu.Unlock()
		if err := saveWarpStoreLocked(&warpStore{Nodes: nodes}); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() []*warpIdentity {
		warpStoreMu.Lock()
		defer warpStoreMu.Unlock()
		st, err := loadWarpStoreLocked()
		if err != nil {
			t.Fatal(err)
		}
		return st.Nodes
	}
	revocable := &warpIdentity{ID: "n1", Name: "WARP", Type: "wireguard",
		PrivateKey: "priv", PeerPublicKey: warpTestPeer, IPv4: "172.16.0.2",
		Endpoint: "162.159.192.6:2408", DeviceID: "device-1", DeviceToken: "token-1",
		APIHost: warpAPIBase, APIVersion: "v0a2158"}

	// 注销失败：删除照样删记录，回答带 revoke_error、revoked=false
	seed(revocable)
	f.revokeFail = true
	del := call(handleWarpDelete, `{"id":"n1"}`)
	if del["error"] != nil || del["revoked"] != false || del["revoke_error"] == nil ||
		len(stored()) != 0 || len(f.revoked) != 0 {
		t.Fatalf("注销失败删除应照删记录并带 revoke_error: %v stored=%d revoked=%v", del, len(stored()), f.revoked)
	}
	// 注销失败：重新生成照样换新身份，回答带 revoke_error
	seed(revocable)
	regen := call(handleWarpRegen, `{"id":"n1"}`)
	if regen["error"] != nil || regen["revoked"] != false || regen["revoke_error"] == nil ||
		stored()[0].PrivateKey == "priv" {
		t.Fatalf("注销失败重新生成应照换新身份并带 revoke_error: %v", regen)
	}
	// 注销成功：重新生成先注销旧身份，换新身份且新凭据落盘
	f.revokeFail = false
	regen = call(handleWarpRegen, `{"id":"n1"}`)
	if regen["error"] != nil || len(f.revoked) != 1 {
		t.Fatalf("重新生成应先注销旧身份: %v revoked=%v", regen, f.revoked)
	}
	if n := stored()[0]; n.PrivateKey == "priv" || !n.revocable() || n.DeviceToken != "token-1" {
		t.Fatalf("重新生成后新身份凭据不对: %+v", n)
	}
	// 存量无 token：删除只删记录、不调注销、回答 revoked=false
	seed(&warpIdentity{ID: "old1", Name: "WARP", Type: "wireguard",
		PrivateKey: "priv", PeerPublicKey: warpTestPeer, IPv4: "172.16.0.2",
		Endpoint: "162.159.192.6:2408", DeviceID: "device-1"})
	before := len(f.revoked)
	del = call(handleWarpDelete, `{"id":"old1"}`)
	if del["error"] != nil || del["revoked"] != false || len(stored()) != 0 ||
		len(f.revoked) != before {
		t.Fatalf("存量身份删除应只删记录不注销: %v revoked=%v", del, f.revoked)
	}
	if pub := (&warpIdentity{DeviceID: "device-1"}).public(); pub.Revocable {
		t.Fatalf("存量身份不应标 revocable")
	}
}

// 握手 initiation 包：长度、消息头 reserved、mac1、静态公钥加密段
// 都按 wireguard-go 的构造验一遍（模拟 responder 解密静态公钥）。
func TestWarpHandshakeInitiation(t *testing.T) {
	responder, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	initiator, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := warpHandshakeInitiation(initiator.Bytes(), responder.PublicKey().Bytes(), [3]int{9, 8, 7})
	if err != nil {
		t.Fatal(err)
	}
	if len(msg) != 148 || msg[0] != 1 || msg[1] != 9 || msg[2] != 8 || msg[3] != 7 {
		t.Fatalf("initiation 头不对: len=%d head=%v", len(msg), msg[:4])
	}
	// mac1 校验：必须按 reserved 为零的消息头算（wireguard-go marshal
	// 后 AddMacs，sing-box ClientBind 在 mac 算完后才盖 reserved；
	// 先盖 reserved 再算 mac1 会被 Cloudflare 边缘静默丢弃——
	// v1.7.29 优选全灭就是这个 bug）。包上 reserved 三字节照常在。
	hash := func(parts ...[]byte) []byte {
		h, _ := blake2s.New256(nil)
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	macKey := hash([]byte("mac1----"), responder.PublicKey().Bytes())
	zeroed := append([]byte{}, msg[:116]...)
	zeroed[1], zeroed[2], zeroed[3] = 0, 0, 0
	mac, _ := blake2s.New128(macKey)
	mac.Write(zeroed)
	if string(mac.Sum(nil)) != string(msg[116:132]) {
		t.Fatal("mac1 对不上（应按 reserved 为零算）")
	}
	macBad, _ := blake2s.New128(macKey)
	macBad.Write(msg[:116])
	if string(macBad.Sum(nil)) == string(msg[116:132]) {
		t.Fatal("mac1 不应覆盖 reserved 三字节")
	}
	if msg[1] != 9 || msg[2] != 8 || msg[3] != 7 {
		t.Fatal("reserved 三字节没盖上")
	}
	// responder 侧重演 Noise 流程，解出 initiator 静态公钥
	chaining := hash([]byte("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"))
	h := hash(chaining, []byte("WireGuard v1 zx2c4 Jason@zx2c4.com"))
	h = hash(h, responder.PublicKey().Bytes())
	ephPub := msg[8:40]
	// KDF 用的是 RFC 2104 HMAC-BLAKE2s（wireguard-go noise-helpers.go 的
	// HMAC1/HMAC2），不是 keyed BLAKE2s——v1.7.30 及之前用错成 keyed
	// 模式，Cloudflare 解不开静态公钥、一个回包都没有。这里用标准库
	// crypto/hmac 独立实现，不复用被测代码。
	hmac := func(key, data []byte) []byte {
		m := stdhmac.New(func() stdhash.Hash { hh, _ := blake2s.New256(nil); return hh }, key)
		m.Write(data)
		return m.Sum(nil)
	}
	kdf := func(chaining, input []byte, n int) [][]byte {
		temp := hmac(chaining, input)
		outs := make([][]byte, 0, n)
		var prev []byte
		for i := 1; i <= n; i++ {
			prev = hmac(temp, append(append([]byte{}, prev...), byte(i)))
			outs = append(outs, prev)
		}
		return outs
	}
	chaining = kdf(chaining, ephPub, 1)[0]
	h = hash(h, ephPub)
	dh, err := curve25519.X25519(responder.Bytes(), ephPub)
	if err != nil {
		t.Fatal(err)
	}
	keys := kdf(chaining, dh, 2)
	aead, err := chacha20poly1305.New(keys[1])
	if err != nil {
		t.Fatal(err)
	}
	staticPub, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), msg[40:88], h)
	if err != nil {
		t.Fatalf("responder 解不开静态公钥段: %v", err)
	}
	if string(staticPub) != string(initiator.PublicKey().Bytes()) {
		t.Fatal("解出的静态公钥不对")
	}
	// 再解时间戳段（静态-静态 DH），确认整条 Noise 链都对。
	h = hash(h, msg[40:88])
	ss, err := curve25519.X25519(responder.Bytes(), staticPub)
	if err != nil {
		t.Fatal(err)
	}
	keys = kdf(keys[0], ss, 2)
	aead2, err := chacha20poly1305.New(keys[1])
	if err != nil {
		t.Fatal(err)
	}
	ts, err := aead2.Open(nil, make([]byte, chacha20poly1305.NonceSize), msg[88:116], h)
	if err != nil || len(ts) != 12 {
		t.Fatalf("responder 解不开时间戳段: %v", err)
	}
}

// 探针：本地 UDP 服务回一个 type 2 包，应测到延迟。
func TestWarpProbeOne(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("本地 UDP 不可用: %v", err)
	}
	defer conn.Close()
	replied := make(chan bool, 1)
	go func() {
		buf := make([]byte, 256)
		n, addr, err := conn.ReadFrom(buf)
		if err != nil || n != 148 {
			replied <- false
			return
		}
		resp := make([]byte, 92)
		resp[0] = 2
		copy(resp[4:8], []byte{0xde, 0xad, 0xbe, 0xef}) // 对端自己的 sender
		copy(resp[8:12], buf[4:8])                      // receiver = 本次 sender
		_, err = conn.WriteTo(resp, addr)
		replied <- err == nil
	}()
	initiator, _ := ecdh.X25519().GenerateKey(rand.Reader)
	responder, _ := ecdh.X25519().GenerateKey(rand.Reader)
	host, portStr, _ := net.SplitHostPort(conn.LocalAddr().String())
	port := 0
	fmt.Sscan(portStr, &port)
	ms, st := warpProbeOne(context.Background(), initiator.Bytes(),
		responder.PublicKey().Bytes(), [3]int{1, 2, 3}, host, port, false, time.Second)
	if st != warpProbeAnswered {
		if <-replied {
			t.Fatal("探针包到了、回应也发出了，但没收到")
		}
		// 本 VM 沙箱禁 UDP sendto（回环回包都被拦），探针在这测不了；
		// 握手包构造已由 TestWarpHandshakeInitiation 覆盖。
		t.Skip("本地 UDP 被沙箱拦了，探针测不了")
	}
	_ = ms
}

// 优选失败分类文案与候选列表（离线可验，不发包）。
func TestWarpProbeMessageAndCandidates(t *testing.T) {
	if m := warpProbeMessage(warpProbeStats{Tried: 10, Answered: 1}); m != "" {
		t.Fatalf("有结果时不应有失败文案: %q", m)
	}
	m := warpProbeMessage(warpProbeStats{Tried: 10, SendErrors: 10})
	if !strings.Contains(m, "没发出去") {
		t.Fatalf("发送全失败文案不对: %q", m)
	}
	m = warpProbeMessage(warpProbeStats{Tried: 10, Unreachable: 10})
	if !strings.Contains(m, "不可达") {
		t.Fatalf("不可达文案不对: %q", m)
	}
	m = warpProbeMessage(warpProbeStats{Tried: 300, NoReply: 300})
	if !strings.Contains(m, "没回包") || strings.Contains(m, "UDP 可能被拦") {
		t.Fatalf("无回包文案不对（不应默认归因 UDP 被拦）: %q", m)
	}
	c := warpCandidates("162.159.192.6:2408")
	if len(c) < 5 || c[0] != "162.159.192.6:2408" {
		t.Fatalf("候选列表不对: %v", c)
	}
	c = warpCandidates("162.159.192.1:2408")
	seen := map[string]int{}
	for _, ep := range c {
		seen[ep]++
		if seen[ep] > 1 {
			t.Fatalf("候选列表有重复: %v", c)
		}
	}
}
