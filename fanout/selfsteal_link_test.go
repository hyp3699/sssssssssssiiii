package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// 偷自己节点经 adoptedLinks（入站详情）出的链接必须是域名:443，
// 不能把 SNI 分流后端端口（如 18443）和服务器 IP 写进去，外网连不上。
func TestAdoptedLinksSelfStealUsesDomain443(t *testing.T) {
	dir := t.TempDir()
	old := layoutOverride
	layoutOverride = &panelLayout{SelfStealFile: filepath.Join(dir, "selfsteal.json")}
	t.Cleanup(func() { layoutOverride = old })
	prevSB := singbox
	singbox.URLDir = filepath.Join(dir, "url")
	t.Cleanup(func() { singbox = prevSB })

	priv, _ := testRealityKeys(t)
	mk := func(listen string, port int, handshake, sni string) *adoptedInbound {
		return &adoptedInbound{
			Tag: "vless-reality-1", Type: "vless", Port: port, File: "vless-reality-1.json",
			Raw: map[string]any{
				"type": "vless", "tag": "vless-reality-1",
				"listen": listen, "listen_port": float64(port),
				"users": []any{map[string]any{
					"name": "vless-reality-user1",
					"uuid": "11111111-2222-3333-4444-555555555555",
					"flow": "xtls-rprx-vision",
				}},
				"tls": map[string]any{
					"enabled": true, "server_name": sni,
					"reality": map[string]any{
						"enabled": true, "private_key": priv,
						"short_id":  []any{"abcd1234"},
						"handshake": map[string]any{"server": handshake, "server_port": float64(8443)},
					},
				},
			},
		}
	}
	n := &Native{}

	// SNI 分流：只听回环后端 18443，链接对外域名:443。
	if err := saveSelfStealState(selfStealState{
		Enabled: true, Domain: "cesu.example.com", RealityPort: 18443,
	}); err != nil {
		t.Fatal(err)
	}
	links := n.adoptedLinks(mk("127.0.0.1", 18443, "127.0.0.1", "cesu.example.com"), "203.0.113.9")
	if len(links) != 1 || !strings.Contains(links[0], "@cesu.example.com:443?") ||
		strings.Contains(links[0], "18443") || strings.Contains(links[0], "203.0.113.9") ||
		!strings.Contains(links[0], "sni=cesu.example.com") {
		t.Fatalf("SNI 分流偷自己链接应为域名:443，实际 %v", links)
	}

	// 直连：入站直接听 443，链接地址用域名不用 IP。
	links = n.adoptedLinks(mk("::", 443, "127.0.0.1", "cesu.example.com"), "203.0.113.9")
	if len(links) != 1 || !strings.Contains(links[0], "@cesu.example.com:443?") {
		t.Fatalf("直连偷自己链接应为域名:443，实际 %v", links)
	}

	// 普通 Reality（借第三方站）：保持 IP:监听端口。
	links = n.adoptedLinks(mk("::", 8443, "www.microsoft.com", "www.microsoft.com"), "203.0.113.9")
	if len(links) != 1 || !strings.Contains(links[0], "@203.0.113.9:8443?") {
		t.Fatalf("普通 Reality 链接应保持 IP:端口，实际 %v", links)
	}
}
