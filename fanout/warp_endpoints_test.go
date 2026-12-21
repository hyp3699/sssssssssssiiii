package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 内置快照四组条数与 2026-12-21 实查一致，国家名解析正确。
func TestWarpEndpointBuiltin(t *testing.T) {
	c := warpEndpointBuiltin()
	if c.UpdatedAt != 0 || len(c.Groups.WarpIPv6) != 24 || len(c.Groups.WarpIPv4) != 1 ||
		len(c.Groups.ZTIPv6) != 12 || len(c.Groups.ZTIPv4) != 4 || c.Groups.total() != 41 {
		t.Fatalf("内置快照条数不对: %+v", c.Groups)
	}
	if c.Groups.WarpIPv6[0].Country != "美国" || c.Groups.WarpIPv4[0].Country != "新加坡" ||
		c.Groups.ZTIPv4[0].Country != "日本" || c.Groups.ZTIPv4[3].Country != "香港" {
		t.Fatalf("国家名解析不对: %+v", c.Groups)
	}
}

// 解析器：主机名/畸形/错地址族/坏端口丢弃，去重，标签清洗，超限截断。
func TestParseWarpEndpointList(t *testing.T) {
	body := strings.Join([]string{
		"[2602:fc59:b0:64::a29f:c602]:443@🇺🇸 美国 US IPv6 | x",
		"[2602:fc59:b0:64::a29f:c602]:443@🇺🇸 美国 US IPv6 | 重复",
		"evil.example.com:443@🇺🇸 美国 | 主机名拒绝",
		"1.2.3.4:443@🇺🇸 美国 | IPv6 组里混 IPv4",
		"[::1]:0@🇺🇸 美国 | 坏端口",
		"[::1]:99999@🇺🇸 美国 | 坏端口",
		"没有端口@🇺🇸 美国",
		"[2001:db8::1]:443@<script>alert(1)</script> 德国 | 标签清洗",
		"",
	}, "\n")
	got := parseWarpEndpointList(body, true)
	if len(got) != 2 || got[0].Endpoint != "[2602:fc59:b0:64::a29f:c602]:443" ||
		got[1].Country != "德国" {
		t.Fatalf("解析结果不对: %+v", got)
	}
	// 超限截断到 200
	var sb strings.Builder
	for i := 0; i < 250; i++ {
		fmt.Fprintf(&sb, "10.0.%d.%d:443@🇺🇸 美国\n", i/250, i%250+1)
	}
	if n := len(parseWarpEndpointList(sb.String(), false)); n != warpEndpointMaxItems {
		t.Fatalf("应截断到 %d，实际 %d", warpEndpointMaxItems, n)
	}
}

// 更新成功写缓存；上游挂了保留旧数据；无缓存回内置快照。
func TestWarpEndpointsUpdate(t *testing.T) {
	dir := t.TempDir()
	oldLayout := layoutOverride
	layoutOverride = &panelLayout{WarpFile: filepath.Join(dir, "warp-nodes.json")}
	t.Cleanup(func() { layoutOverride = oldLayout })

	if c := loadWarpEndpoints(); c.UpdatedAt != 0 || c.Groups.total() != 41 {
		t.Fatalf("无缓存应回内置快照: %+v", c)
	}

	mux := http.NewServeMux()
	for _, src := range warpEndpointSources {
		body := warpEndpointSnapshot[src.path]
		mux.HandleFunc(src.path, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, body)
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	oldBase := warpEndpointBase
	warpEndpointBase = srv.URL
	t.Cleanup(func() { warpEndpointBase = oldBase })

	c, err := updateWarpEndpoints(context.Background())
	if err != nil || c.UpdatedAt == 0 || c.Groups.total() != 41 {
		t.Fatalf("更新失败: %v %+v", err, c)
	}
	st, err := os.Stat(filepath.Join(dir, "warp-endpoints.json"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("缓存文件权限不对: %v %v", st, err)
	}
	if got := loadWarpEndpoints(); got.UpdatedAt != c.UpdatedAt {
		t.Fatalf("缓存没读回来: %+v", got)
	}

	// 上游 500：更新失败，旧缓存保留
	srv.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer bad.Close()
	warpEndpointBase = bad.URL
	if _, err := updateWarpEndpoints(context.Background()); err == nil {
		t.Fatal("上游 500 应报错")
	}
	if got := loadWarpEndpoints(); got.UpdatedAt != c.UpdatedAt || got.Groups.total() != 41 {
		t.Fatalf("更新失败应保留旧数据: %+v", got)
	}
}

// IPv4 中继端点（新加坡）三种导出格式正确。
func TestWarpEndpointIPv4RelayExports(t *testing.T) {
	ep := warpEndpointBuiltin().Groups.WarpIPv4[0].Endpoint
	if ep != "47.236.6.10:8883" {
		t.Fatalf("新加坡中继端点不对: %s", ep)
	}
	id := &warpIdentity{
		Name: "WARP-MASQUE", Type: "masque", Transport: "auto",
		PrivateKey: testMasquePriv(t), PeerPublicKey: testMasquePub(t),
		IPv4: "172.16.0.2", Endpoint: ep,
	}
	if !strings.Contains(id.link(), "@"+ep+"?transport=h3&") {
		t.Fatalf("masque 链接中继 endpoint 不对: %s", id.link())
	}
	td := throneDoc(t, id.throneMasqueLink())
	if td["server"] != "47.236.6.10" || td["server_port"] != float64(8883) {
		t.Fatalf("throne 中继 server/port 不对: %v", td)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(id.masqueJSON()), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["server"] != "47.236.6.10" || doc["server_port"] != float64(8883) {
		t.Fatalf("JSON 中继 server/port 不对: %v", doc)
	}
}
