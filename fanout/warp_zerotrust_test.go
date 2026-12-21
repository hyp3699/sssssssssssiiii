package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testZTJWT = "eyJhbGciOiJSUzI1NiJ9.eyJ0ZWFtIjoibXktdGVhbSJ9.c2lnbmF0dXJl"

func TestExtractWarpZTToken(t *testing.T) {
	cases := map[string]string{
		"裸 JWT":       testZTJWT,
		"callback 链接": "com.cloudflare.warp://my-team.cloudflareaccess.com/auth?token=" + testZTJWT,
		"完整 HTML": "<html><button id=\"redirect-button\" onclick=\"location.href='com.cloudflare.warp://my-team.cloudflareaccess.com/auth?token=" +
			testZTJWT + "'\">Open</button></html>",
	}
	for name, in := range cases {
		got, err := extractWarpZTToken(in)
		if err != nil || got != testZTJWT {
			t.Fatalf("%s 提取不对: %q %v", name, got, err)
		}
	}
	for _, bad := range []string{"", "  ", "没有 token 的页面", "token=abc"} {
		if _, err := extractWarpZTToken(bad); err == nil {
			t.Fatalf("坏输入应报错: %q", bad)
		}
	}
}

func TestValidWarpZTTeam(t *testing.T) {
	for _, ok := range []string{"my-team", "a", "team123", "a-b-c"} {
		if !validWarpZTTeam(ok) {
			t.Fatalf("团队名应合法: %q", ok)
		}
	}
	for _, bad := range []string{"", "-team", "team-", "My-Team", "my_team", "my.team", "a b"} {
		if validWarpZTTeam(bad) {
			t.Fatalf("团队名应非法: %q", bad)
		}
	}
}

// 注册请求形状对照 wgcf-teams-go：POST /v0/reg、Cf-Access-Jwt-Assertion
// 头、secp256r1/masque、设备标识显式 null；回答 result 包裹形态。
func TestWarpZTRegisterMock(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	peerPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	var gotHeader http.Header
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Clone()
		blob, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(blob, &gotBody)
		fmt.Fprintf(w, `{"result":{"id":"dev-zt-1","token":"device-token-1",
			"account":{"id":"acct-1"},
			"config":{"client_id":"AAEC","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}},
			"peers":[{"public_key":%q,"endpoint":{"host":"zt-masque.cloudflareclient.com","v4":"162.159.197.1:0","v6":"[2606:4700:103::1]:0","ports":[443]}}]}}}`,
			peerPEM)
	}))
	defer srv.Close()
	old := warpZTRegURL
	warpZTRegURL = srv.URL + "/v0/reg"
	t.Cleanup(func() { warpZTRegURL = old })

	id, err := warpZTRegister(context.Background(), "my-team", testZTJWT)
	if err != nil {
		t.Fatalf("注册失败: %v", err)
	}
	if gotHeader.Get("Cf-Access-Jwt-Assertion") != testZTJWT ||
		gotHeader.Get("CF-Client-Version") != "linux-2026.7.1377.0" ||
		gotHeader.Get("User-Agent") != "WARP for Linux" {
		t.Fatalf("请求头不对: %v", gotHeader)
	}
	if gotBody["type"] != "linux" || gotBody["key_type"] != "secp256r1" ||
		gotBody["tunnel_type"] != "masque" || gotBody["multi_user_enabled"] != true ||
		gotBody["physical_device_id"] != nil || gotBody["hardware_id"] != nil ||
		gotBody["key"] == "" || gotBody["tos"] == "" {
		t.Fatalf("请求体不对: %v", gotBody)
	}
	if !id.ZeroTrust || id.Team != "my-team" || id.Type != "masque" ||
		id.Endpoint != warpZTMasqueEndpoint || id.DeviceID != "dev-zt-1" ||
		id.DeviceToken != "device-token-1" || id.IPv4 != "172.16.0.2" {
		t.Fatalf("身份不对: %+v", id)
	}
	// 三种导出都用 zt-masque SNI 与所选 endpoint
	id.Name = "WARP-ZT"
	if !strings.Contains(id.link(), "@"+warpZTMasqueEndpoint+"?") ||
		!strings.Contains(id.link(), "sni="+warpZTMasqueSNI) {
		t.Fatalf("masque 链接 ZT SNI/endpoint 不对: %s", id.link())
	}
	td := throneDoc(t, id.throneMasqueLink())
	if td["server"] != "162.159.197.2" || td["server_port"] != float64(443) ||
		td["tls"].(map[string]any)["server_name"] != warpZTMasqueSNI {
		t.Fatalf("throne ZT 导出不对: %v", td)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(id.masqueJSON()), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["server"] != "162.159.197.2" ||
		doc["tls"].(map[string]any)["server_name"] != warpZTMasqueSNI {
		t.Fatalf("JSON ZT 导出不对: %v", doc)
	}
}

// handler 全流程：JWT 不落盘、不进响应；普通 regen 拦截 ZT 身份。
func TestWarpZeroTrustHandlerNoJWTLeak(t *testing.T) {
	dir := t.TempDir()
	oldLayout := layoutOverride
	layoutOverride = &panelLayout{WarpFile: filepath.Join(dir, "warp-nodes.json")}
	t.Cleanup(func() { layoutOverride = oldLayout })

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	peerPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"result":{"id":"dev-zt-1","token":"device-token-1","account":{"id":"a"},
			"config":{"interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::2"}},
			"peers":[{"public_key":%q,"endpoint":{"v4":"162.159.197.1:0","ports":[443]}}]}}}`, peerPEM)
	}))
	defer srv.Close()
	old := warpZTRegURL
	warpZTRegURL = srv.URL + "/v0/reg"
	t.Cleanup(func() { warpZTRegURL = old })

	html := "<html>onclick=\"location.href='com.cloudflare.warp://my-team.cloudflareaccess.com/auth?token=" +
		testZTJWT + "'\"</html>"
	body, _ := json.Marshal(map[string]any{"team": "my-team", "token": html})
	req := httptest.NewRequest(http.MethodPost, "/api/warp/zerotrust", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	handleWarpZeroTrust(rec, req)
	if strings.Contains(rec.Body.String(), testZTJWT) {
		t.Fatal("响应里不能有 JWT")
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out["error"] != nil {
		t.Fatalf("注册 handler 失败: %v %s", err, rec.Body.String())
	}
	node := out["node"].(map[string]any)
	if node["zerotrust"] != true || node["team"] != "my-team" || node["name"] != "WARP-ZT" {
		t.Fatalf("节点标记不对: %v", node)
	}
	blob, err := os.ReadFile(filepath.Join(dir, "warp-nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), testZTJWT) {
		t.Fatal("JWT 不能落盘")
	}
	// 普通重新生成拦截 ZT 身份
	req2 := httptest.NewRequest(http.MethodPost, "/api/warp/regen",
		strings.NewReader(fmt.Sprintf(`{"id":%q}`, node["id"])))
	rec2 := httptest.NewRecorder()
	handleWarpRegen(rec2, req2)
	if !strings.Contains(rec2.Body.String(), "ZeroTrust") {
		t.Fatalf("ZT 身份普通 regen 应拦截: %s", rec2.Body.String())
	}
	// 团队名校验
	req3 := httptest.NewRequest(http.MethodPost, "/api/warp/zerotrust",
		strings.NewReader(`{"team":"Bad_Team","token":"x"}`))
	rec3 := httptest.NewRecorder()
	handleWarpZeroTrust(rec3, req3)
	if !strings.Contains(rec3.Body.String(), "团队名格式不对") {
		t.Fatalf("坏团队名应拒绝: %s", rec3.Body.String())
	}
}
