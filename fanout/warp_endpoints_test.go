package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 内置快照：masque 部分 41 条、nat64 部分 33 条，合并去重后仍 41 条
// （nat64 内置前缀生成的端点与 masque 列表重合，大马只在 masque 有）。
func TestWarpEndpointBuiltin(t *testing.T) {
	c := warpEndpointBuiltin()
	if c.UpdatedAt != 0 || len(c.Groups.WarpIPv6) != 24 || len(c.Groups.WarpIPv4) != 1 ||
		len(c.Groups.ZTIPv6) != 12 || len(c.Groups.ZTIPv4) != 4 || c.Groups.total() != 41 {
		t.Fatalf("内置合并条数不对: %+v", c.Groups)
	}
	if c.MasqueGroups.total() != 41 || c.Nat64Groups.total() != 33 ||
		len(c.Nat64Groups.WarpIPv6) != 22 || len(c.Nat64Groups.ZTIPv6) != 11 {
		t.Fatalf("内置两源条数不对: masque=%d nat64=%d", c.MasqueGroups.total(), c.Nat64Groups.total())
	}
	if c.Groups.WarpIPv6[0].Country != "美国" || c.Groups.WarpIPv4[0].Country != "新加坡" ||
		c.Groups.ZTIPv4[0].Country != "日本" || c.Groups.ZTIPv4[3].Country != "香港" {
		t.Fatalf("国家名解析不对: %+v", c.Groups)
	}
	found := false
	for _, it := range c.Nat64Groups.WarpIPv6 {
		if it.Endpoint == "[2a00:1098:2b::1:a29f:c602]:443" && it.Country == "荷兰" {
			found = true
		}
	}
	if !found {
		t.Fatalf("nat64 内置生成缺荷兰端点: %+v", c.Nat64Groups.WarpIPv6)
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
	var sb strings.Builder
	for i := 0; i < 250; i++ {
		fmt.Fprintf(&sb, "10.0.%d.%d:443@🇺🇸 美国\n", i/250, i%250+1)
	}
	if n := len(parseWarpEndpointList(sb.String(), false)); n != warpEndpointMaxItems {
		t.Fatalf("应截断到 %d，实际 %d", warpEndpointMaxItems, n)
	}
}

// nat64.net 清单解析：只取前缀数>0 的 IPv6 DNS64 行，地点映射国家。
func TestParseNat64Providers(t *testing.T) {
	page := `<table>
<tr><th>Provider</th><th>Location</th><th>DNS64 address</th><th>NAT64 prefixes</th></tr>
<tr><td><a href="https://nat64.net/">nat64.net</a></td><td>Amsterdam</td><td>2a00:1098:2b::1</td><td>3</td></tr>
<tr><td>nat64.net</td><td>Ashburn</td><td>2a01:4ff:f0:9876::1</td><td>3</td></tr>
<tr><td>Trex</td><td>Tampere</td><td>2001:67c:2b0::4</td><td>1</td></tr>
<tr><td>Cloudflare</td><td>Global anycast</td><td>2606:4700:4700::64</td><td>0</td></tr>
<tr><td>evil</td><td>London</td><td>evil.example.com</td><td>1</td></tr>
<tr><td>evil2</td><td>London</td><td>1.2.3.4</td><td>1</td></tr>
<tr><td>dup</td><td>Amsterdam</td><td>2a00:1098:2b::1</td><td>3</td></tr>
</table>`
	got := parseNat64Providers(page)
	if len(got) != 3 || got[0].country != "荷兰" || got[1].country != "美国" || got[2].country != "芬兰" {
		t.Fatalf("清单解析不对: %+v", got)
	}
}

// DNS64 响应解析：取尾巴 192.0.0.170/171 的前缀，拒绝
// well-known 前缀、错尾巴、错 id、畸形报文。
func TestDNS64ParsePrefixes(t *testing.T) {
	build := func(id uint16, answers []net.IP) []byte {
		resp := dns64BuildQuery(id)
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], uint16(len(answers)))
		for _, ip := range answers {
			resp = append(resp, 0xc0, 0x0c)
			resp = binary.BigEndian.AppendUint16(resp, 28)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = binary.BigEndian.AppendUint16(resp, 16)
			resp = append(resp, ip.To16()...)
		}
		return resp
	}
	good := net.ParseIP("2602:fc59:b0:64::c000:aa")
	good2 := net.ParseIP("2a00:1098:2b::1:c000:ab")
	wellKnown := net.ParseIP("64:ff9b::c000:aa")
	wrongTail := net.ParseIP("2602:fc59:b0:64::a29f:c602")
	got, err := dns64ParsePrefixes(build(7, []net.IP{good, good2, wellKnown, wrongTail, good}), 7)
	if err != nil || len(got) != 2 {
		t.Fatalf("前缀解析不对: %v %v", got, err)
	}
	if got[0] != nat64PrefixFromString("2602:fc59:b0:64::", "").prefix ||
		got[1] != nat64PrefixFromString("2a00:1098:2b::1:0:0", "").prefix {
		t.Fatalf("前缀字节不对: %x %x", got[0], got[1])
	}
	if _, err := dns64ParsePrefixes(build(7, []net.IP{good}), 8); err == nil {
		t.Fatal("错 id 应报错")
	}
	if _, err := dns64ParsePrefixes([]byte{1, 2, 3}, 7); err == nil {
		t.Fatal("畸形报文应报错")
	}
}

// 双源合并：去重、国家以 masque 为准、nat64 独有条目补后面。
func TestMergeWarpEndpointGroups(t *testing.T) {
	masque := warpEndpointGroups{WarpIPv6: []warpEndpointItem{
		{"[2602:fc59:b0:64::a29f:c602]:443", "美国"},
		{"[2402:4e20:b00b:7fff:64:ff9b:a29f:c602]:443", "大马"},
	}}
	nat64 := warpEndpointGroups{WarpIPv6: []warpEndpointItem{
		{"[2602:fc59:b0:64::a29f:c602]:443", "芬兰"},
		{"[2a01:4ff:f0:9876:64::a29f:c602]:443", "美国"},
	}}
	got := mergeWarpEndpointGroups(masque, nat64)
	if len(got.WarpIPv6) != 3 || got.WarpIPv6[0].Country != "美国" ||
		got.WarpIPv6[1].Country != "大马" || got.WarpIPv6[2].Endpoint != "[2a01:4ff:f0:9876:64::a29f:c602]:443" {
		t.Fatalf("合并结果不对: %+v", got.WarpIPv6)
	}
}

const testNat64Page = `<table>
<tr><th>Provider</th><th>Location</th><th>DNS64 address</th><th>NAT64 prefixes</th></tr>
<tr><td>nat64.net</td><td>Amsterdam</td><td>2a00:1098:2b::1</td><td>3</td></tr>
<tr><td>nat64.net</td><td>Ashburn</td><td>2a01:4ff:f0:9876::1</td><td>3</td></tr>
</table>`

// 双源更新：成功写缓存并整合；单源失败降级保留该源旧部分；
// 双源失败报错保留旧数据；无缓存回内置快照。
func TestWarpEndpointsUpdate(t *testing.T) {
	dir := t.TempDir()
	oldLayout := layoutOverride
	layoutOverride = &panelLayout{WarpFile: filepath.Join(dir, "warp-nodes.json")}
	t.Cleanup(func() { layoutOverride = oldLayout })

	if c := loadWarpEndpoints(); c.UpdatedAt != 0 || c.Groups.total() != 41 {
		t.Fatalf("无缓存应回内置快照: %+v", c)
	}

	masqueMux := http.NewServeMux()
	for _, src := range warpMasqueSources {
		body := warpMasqueSnapshot[src.path]
		masqueMux.HandleFunc(src.path, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, body)
		})
	}
	masqueSrv := httptest.NewServer(masqueMux)
	defer masqueSrv.Close()
	nat64Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, testNat64Page)
	}))
	defer nat64Srv.Close()

	oldMasque, oldNat64 := warpMasqueBase, warpNat64Base
	oldQuery, oldResolve := warpDNS64Query, warpResolveAAAA
	warpMasqueBase, warpNat64Base = masqueSrv.URL, nat64Srv.URL
	warpResolveAAAA = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2602:fc59:b0::53")}, nil
	}
	warpDNS64Query = func(ctx context.Context, server net.IP) ([][12]byte, error) {
		switch server.String() {
		case "2a00:1098:2b::1":
			return [][12]byte{
				nat64PrefixFromString("2a00:1098:2b::1:0:0", "").prefix,
				nat64PrefixFromString("2a00:1098:2c::5:0:0", "").prefix,
			}, nil
		case "2a01:4ff:f0:9876::1":
			return [][12]byte{nat64PrefixFromString("2a01:4ff:f0:9876:64::", "").prefix}, nil
		default:
			return [][12]byte{nat64PrefixFromString("2602:fc59:b0:64::", "").prefix}, nil
		}
	}
	t.Cleanup(func() {
		warpMasqueBase, warpNat64Base = oldMasque, oldNat64
		warpDNS64Query, warpResolveAAAA = oldQuery, oldResolve
	})

	c, err := updateWarpEndpoints(context.Background())
	if err != nil {
		t.Fatalf("双源更新失败: %v", err)
	}
	if c.Nat64Groups.total() != 12 || c.MasqueGroups.total() != 41 || c.Groups.total() != 44 {
		t.Fatalf("双源整合条数不对: masque=%d nat64=%d merged=%d",
			c.MasqueGroups.total(), c.Nat64Groups.total(), c.Groups.total())
	}
	st, err := os.Stat(filepath.Join(dir, "warp-endpoints.json"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("缓存文件权限不对: %v %v", st, err)
	}
	if got := loadWarpEndpoints(); got.UpdatedAt != c.UpdatedAt || got.Groups.total() != 44 {
		t.Fatalf("缓存没读回来: %+v", got)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer bad.Close()
	warpMasqueBase = bad.URL
	c2, err := updateWarpEndpoints(context.Background())
	if err != nil || c2.Groups.total() != 44 || c2.MasqueAt != c.MasqueAt {
		t.Fatalf("单源失败应降级: %v %+v", err, c2)
	}

	warpMasqueBase = masqueSrv.URL
	warpNat64Base = bad.URL
	c3, err := updateWarpEndpoints(context.Background())
	if err != nil || c3.Groups.total() != 44 || c3.Nat64At != c.Nat64At {
		t.Fatalf("单源失败应降级: %v %+v", err, c3)
	}

	warpMasqueBase = bad.URL
	if _, err := updateWarpEndpoints(context.Background()); err == nil {
		t.Fatal("双源都挂应报错")
	}
	if got := loadWarpEndpoints(); got.UpdatedAt != c3.UpdatedAt || got.Groups.total() != 44 {
		t.Fatalf("双源失败应保留旧数据: %+v", got)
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
