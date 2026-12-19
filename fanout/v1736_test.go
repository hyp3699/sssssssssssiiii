package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.36：注册回答里 Cloudflare 给每台设备的免费 license 不算「已绑」，
// 也不拿去绑重新生成的新设备；用户绑成功的才记。
func TestWarpFreeLicenseNotBound(t *testing.T) {
	f := setupFakeWarp(t)
	id, bindErr, err := warpRegister(context.Background(), "wireguard", "")
	if err != nil || bindErr != nil {
		t.Fatal(err, bindErr)
	}
	if id.License != "" || id.public().HasLicense {
		t.Fatalf("免费 license 不应记成已绑: %+v", id)
	}
	m, _, _ := warpRegister(context.Background(), "masque", "")
	if m.License != "" || m.public().HasLicense {
		t.Fatalf("MASQUE 免费 license 不应记成已绑: %+v", m)
	}
	f.boundLic = ""
	p, bindErr, err := warpRegister(context.Background(), "wireguard", "user-key-1")
	if err != nil || bindErr != nil || p.License != "user-key-1" || !p.public().HasLicense {
		t.Fatalf("用户 license 应记下: %+v %v %v", p, err, bindErr)
	}
	// 老数据：免费 license 存进了 License、账号 free → 不算已绑
	legacy := &warpIdentity{License: "free-license", AccountType: "free"}
	if legacy.boundLicense() != "" {
		t.Fatal("老数据免费 license 不应算已绑")
	}
}

// 重新生成：名字、用户 license、手动改过的 endpoint 都保留；链接/JSON 跟着换。
func TestWarpRegenKeepsNameLicenseEndpoint(t *testing.T) {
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
			t.Fatalf("not json: %s", rec.Body.String())
		}
		return out
	}
	gen := call(handleWarpGenerate, `{"type":"wireguard","name":"我的 WARP%1","license":"k-1"}`)
	node := gen["node"].(map[string]any)
	id := node["id"].(string)
	if node["name"] != "我的-WARP-1" {
		t.Fatalf("名字清洗不对: %v", node["name"])
	}
	call(handleWarpEndpoint, fmt.Sprintf(`{"id":%q,"endpoint":"188.114.97.3:500"}`, id))
	f.boundLic = ""
	rg := call(handleWarpRegen, fmt.Sprintf(`{"id":%q}`, id))
	if rg["error"] != nil {
		t.Fatalf("regen: %v", rg)
	}
	n := rg["node"].(map[string]any)
	if n["name"] != "我的-WARP-1" || f.boundLic != "k-1" || n["has_license"] != true ||
		n["endpoint"] != "188.114.97.3:500" ||
		!strings.HasPrefix(n["link"].(string), "wg://188.114.97.3:500?") {
		t.Fatalf("regen 没保留名字/license/endpoint: %v bound=%q", n, f.boundLic)
	}
	var j map[string]any
	if err := json.Unmarshal([]byte(n["json"].(string)), &j); err != nil || j["type"] != "wireguard" {
		t.Fatalf("WireGuard JSON 不对: %v %v", err, n["json"])
	}
	peer := j["peers"].([]any)[0].(map[string]any)
	if peer["address"] != "188.114.97.3" || peer["port"].(float64) != 500 ||
		fmt.Sprint(peer["reserved"]) != "[1 2 3]" {
		t.Fatalf("WireGuard JSON peer 不对: %v", peer)
	}
}
