package main

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const tV6 = "2a01:4f8:c17:1::2"

func TestLinkIPv6TwinURIs(t *testing.T) {
	cases := []struct{ in, want string }{
		{"vless://uuid@1.2.3.4:443?encryption=none&security=reality&sni=a.com&type=tcp#x-reality",
			"vless://uuid@[" + tV6 + "]:443?encryption=none&security=reality&sni=a.com&type=tcp#x-reality-v6"},
		{"trojan://pw@1.2.3.4:443?security=reality&type=grpc&serviceName=grpc#t",
			"trojan://pw@[" + tV6 + "]:443?security=reality&type=grpc&serviceName=grpc#t-v6"},
		{"hysteria2://pw@1.2.3.4:8443/?insecure=1&sni=www.bing.com&pinSHA256=AB%3ACD&alpn=h3#hy2%20%E8%8A%82",
			"hysteria2://pw@[" + tV6 + "]:8443/?insecure=1&sni=www.bing.com&pinSHA256=AB%3ACD&alpn=h3#hy2%20%E8%8A%82-v6"},
		{"tuic://uuid:pw@1.2.3.4:9443/?congestion_control=bbr&alpn=h3#tuic",
			"tuic://uuid:pw@[" + tV6 + "]:9443/?congestion_control=bbr&alpn=h3#tuic-v6"},
		{"anytls://pw@1.2.3.4:4443?#a", "anytls://pw@[" + tV6 + "]:4443?#a-v6"},
		{"socks://u:p@1.2.3.4:1080#s", "socks://u:p@[" + tV6 + "]:1080#s-v6"},
		{"http://u:p@1.2.3.4:8080#h", "http://u:p@[" + tV6 + "]:8080#h-v6"},
		{"shadowtls://pw@1.2.3.4:443?version=3&sni=www.bing.com#st", "shadowtls://pw@[" + tV6 + "]:443?version=3&sni=www.bing.com#st-v6"},
		{"snell://psk@1.2.3.4:6000?version=6&mode=default#sn", "snell://psk@[" + tV6 + "]:6000?version=6&mode=default#sn-v6"},
		// ss 用户信息是标准 base64，里面带 /
		{"ss://YWVzLTI1Ni1nY206cC9x+w==@1.2.3.4:8388#ss", "ss://YWVzLTI1Ni1nY206cC9x+w==@[" + tV6 + "]:8388#ss-v6"},
		{"ss://a/b@1.2.3.4:8388", "ss://a/b@[" + tV6 + "]:8388"},
	}
	for _, c := range cases {
		got, ok := linkIPv6Twin(c.in, tV6)
		if !ok || got != c.want {
			t.Errorf("%s\n got %q ok=%v\nwant %q", c.in, got, ok, c.want)
		}
	}
}

func TestLinkIPv6TwinSkip(t *testing.T) {
	for _, in := range []string{
		"vless://uuid@cdn.example.com:443?security=tls&type=ws#cdn",
		"vless://uuid@abc.trycloudflare.com:443?security=tls#quick",
		"naive+https://u:p@a.example.com:443?security=tls&sni=a.example.com#n",
		"https://u:p@a.example.com:443#h",
		"vless://uuid@[2001:470::1]:443#already-v6",
		"vless://uuid@<本机IP>:443#none",
		"not a link",
		"",
	} {
		if got, ok := linkIPv6Twin(in, tV6); ok {
			t.Errorf("%q should be skipped, got %q", in, got)
		}
	}
	// v6 地址不是全局的不给
	for _, bad := range []string{"", "fd00::1", "fe80::1", "2001:db8::1", "::1", "1.2.3.4"} {
		if _, ok := linkIPv6Twin("socks://u:p@1.2.3.4:1080#s", bad); ok {
			t.Errorf("v6 %q should be refused", bad)
		}
	}
}

func TestLinkIPv6TwinVmessAndSSBlob(t *testing.T) {
	in := vmessLink(map[string]any{"v": "2", "ps": "vm", "add": "1.2.3.4", "port": "80", "id": "u", "net": "ws", "host": ""})
	got, ok := linkIPv6Twin(in, tV6)
	if !ok {
		t.Fatal("vmess not twinned")
	}
	vm, _ := decodeVmess(got)
	if vm["add"] != tV6 || vm["ps"] != "vm-v6" || vm["id"] != "u" || vm["port"] != "80" {
		t.Fatalf("vmess twin wrong: %v", vm)
	}
	cdn := vmessLink(map[string]any{"v": "2", "ps": "vm", "add": "cdn.example.com", "port": "443"})
	if _, ok := linkIPv6Twin(cdn, tV6); ok {
		t.Fatal("vmess domain should be skipped")
	}
	blob := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:p@1.2.3.4:8388"))
	got, ok = linkIPv6Twin("ss://"+blob+"#old", tV6)
	if !ok {
		t.Fatal("ss blob not twinned")
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(got, "ss://"), "#old-v6"))
	if string(raw) != "aes-128-gcm:p@["+tV6+"]:8388" || !strings.HasSuffix(got, "#old-v6") {
		t.Fatalf("ss blob twin wrong: %q (%q)", got, raw)
	}
}

func TestNodeLinksV6Aligned(t *testing.T) {
	links := []string{"socks://u:p@1.2.3.4:1080#s", "vless://u@cdn.example.com:443#c"}
	l6 := nodeLinksV6(links, tV6)
	if len(l6) != 2 || l6[0] == "" || l6[1] != "" {
		t.Fatalf("aligned twins wrong: %q", l6)
	}
	if nodeLinksV6(links, "") != nil || nodeLinksV6(links[1:], tV6) != nil {
		t.Fatal("no v6 / no IP links → nil")
	}
}

func TestPickIfInet6(t *testing.T) {
	s := "00000000000000000000000000000001 01 80 10 80       lo\n" +
		"fe800000000000000000000000000001 02 40 20 80     eth0\n" +
		"fd000000000000000000000000000005 02 40 00 80     eth0\n" +
		"2a0104f8000000000000000000000009 02 40 00 01     eth0\n" + // 临时地址
		"2a0104f80c1700010000000000000002 02 40 00 80     eth0\n"
	if got := pickIfInet6(s); got != "2a01:4f8:c17:1::2" {
		t.Fatalf("pickIfInet6 = %q", got)
	}
	if pickIfInet6("fe800000000000000000000000000001 02 40 20 80 eth0\n") != "" {
		t.Fatal("link-local only → empty")
	}
}

func TestHostGlobalIPv6Cached(t *testing.T) {
	old := hostIPv6Fn
	defer func() {
		hostIPv6Fn = old
		hostIPv6Mu.Lock()
		hostIPv6At = time.Time{}
		hostIPv6Mu.Unlock()
	}()
	n := 0
	hostIPv6Fn = func() string { n++; return tV6 }
	hostIPv6Mu.Lock()
	hostIPv6At = time.Time{}
	hostIPv6Mu.Unlock()
	if hostGlobalIPv6() != tV6 || hostGlobalIPv6() != tV6 || n != 1 {
		t.Fatalf("cache: n=%d", n)
	}
	if collectAgentInfo().IPv6 != tV6 {
		t.Fatal("agent info carries ipv6")
	}
}

func TestNodeDetailLinksV6(t *testing.T) {
	old := hostIPv6Fn
	defer func() {
		hostIPv6Fn = old
		hostIPv6Mu.Lock()
		hostIPv6At = time.Time{}
		hostIPv6Mu.Unlock()
	}()
	hostIPv6Fn = func() string { return tV6 }
	hostIPv6Mu.Lock()
	hostIPv6At = time.Time{}
	hostIPv6Mu.Unlock()
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-reality-1.txt"),
		[]byte("vless://u@1.2.3.4:23456?security=reality#t\nvless://u@cdn.example.com:443?security=tls#c\n"), 0644)
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodGet, "/api/nodes/detail?file=vless-reality-1.json", "")
	l6, _ := out["links_v6"].([]any)
	if out["ipv6"] != tV6 || len(l6) != 2 || l6[0] != "vless://u@["+tV6+"]:23456?security=reality#t-v6" || l6[1] != "" {
		t.Fatalf("detail v6: ipv6=%v links_v6=%v", out["ipv6"], out["links_v6"])
	}
	hostIPv6Fn = func() string { return "" }
	hostIPv6Mu.Lock()
	hostIPv6At = time.Time{}
	hostIPv6Mu.Unlock()
	_, out = callAPI(t, mux, http.MethodGet, "/api/nodes/detail?file=vless-reality-1.json", "")
	if _, has := out["links_v6"]; has || out["ipv6"] != nil {
		t.Fatalf("no v6 → no field: %v", out)
	}
}
