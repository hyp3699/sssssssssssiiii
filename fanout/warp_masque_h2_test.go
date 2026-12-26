package main

// MASQUE 传输三档（auto/h3/h2）导出映射、IPv6 endpoint、H2 优选
// 探针候选与证书判定（离线可验，探针集成用本地 TLS 假服务器）。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func throneDoc(t *testing.T, link string) map[string]any {
	t.Helper()
	blob, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "throne://add/"))
	if err != nil {
		t.Fatalf("throne 链接解不开: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(blob, &doc); err != nil {
		t.Fatalf("throne 链接不是 JSON: %v", err)
	}
	return doc
}

// 三档传输 × 三种导出；老身份没存 transport 字段按 auto。
func TestWarpMasqueTransportExports(t *testing.T) {
	base := warpIdentity{
		Name: "WARP-MASQUE", Type: "masque",
		PrivateKey: testMasquePriv(t), PeerPublicKey: testMasquePub(t),
		IPv4: "172.16.0.2", Endpoint: warpMasqueEndpoint,
	}
	cases := []struct {
		transport    string // 存盘值（"" = 老身份）
		wantPublic   string
		wantLink     string
		wantThroneHV float64
		wantNoFB     bool
		wantVersion  float64
		wantDisable  bool // JSON 里 disable_version_fallback 是否为 true
	}{
		// sing-box JSON（warp 模式）只认 HTTP/3：各档位都出 version 3 + 锁回退
		{"", "auto", "transport=h3", 3, false, 3, true},
		{"auto", "auto", "transport=h3", 3, false, 3, true},
		{"h3", "h3", "transport=h3", 3, true, 3, true},
		{"h2", "h2", "transport=h2", 2, true, 3, true},
		{"怪值", "auto", "transport=h3", 3, false, 3, true},
	}
	for _, tc := range cases {
		id := base
		id.Transport = tc.transport
		pub := id.public()
		if pub.Transport != tc.wantPublic {
			t.Fatalf("transport=%q public 应为 %q，实际 %q", tc.transport, tc.wantPublic, pub.Transport)
		}
		if !strings.Contains(pub.Link, "?"+tc.wantLink+"&") {
			t.Fatalf("transport=%q masque 链接应含 %s: %s", tc.transport, tc.wantLink, pub.Link)
		}
		td := throneDoc(t, pub.Throne)
		if td["http_version"] != tc.wantThroneHV || td["disable_version_fallback"] != tc.wantNoFB {
			t.Fatalf("transport=%q throne 应 http_version=%v disable=%v: %v",
				tc.transport, tc.wantThroneHV, tc.wantNoFB, td)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(pub.JSON), &doc); err != nil {
			t.Fatal(err)
		}
		if doc["version"] != tc.wantVersion {
			t.Fatalf("transport=%q JSON version 应 %v: %v", tc.transport, tc.wantVersion, doc)
		}
		if got := doc["disable_version_fallback"] == true; got != tc.wantDisable {
			t.Fatalf("transport=%q JSON disable 应 %v: %v", tc.transport, tc.wantDisable, doc)
		}
	}
}

// IPv6 endpoint 预设在三种导出里格式正确。
func TestWarpMasqueIPv6EndpointExports(t *testing.T) {
	id := &warpIdentity{
		Name: "WARP-MASQUE", Type: "masque", Transport: "h2",
		PrivateKey: testMasquePriv(t), PeerPublicKey: testMasquePub(t),
		IPv4: "172.16.0.2", Endpoint: "[2606:4700:103::2]:443",
	}
	if !strings.Contains(id.link(), "@[2606:4700:103::2]:443?transport=h2&") {
		t.Fatalf("masque 链接 IPv6 endpoint 不对: %s", id.link())
	}
	td := throneDoc(t, id.throneMasqueLink())
	if td["server"] != "2606:4700:103::2" || td["server_port"] != float64(443) {
		t.Fatalf("throne IPv6 server/port 不对: %v", td)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(id.masqueJSON()), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["server"] != "2606:4700:103::2" || doc["server_port"] != float64(443) {
		t.Fatalf("JSON IPv6 server/port 不对: %v", doc)
	}
}

// 地区出口预设（第三方 NAT64 IPv6 endpoint，前端 warpMasqueRegionPresets
// 同一份清单）：六个地址都能被 SplitHostPort 解析（保存校验同路），
// 三种导出格式正确（masque:// 带方括号、Throne/JSON 裸 IPv6）。
func TestWarpMasqueRegionPresetExports(t *testing.T) {
	presets := []string{
		"[2602:fc59:b0:64::a29f:c602]:443",            // 美国
		"[2001:67c:2b0:db32::a29f:c602]:443",          // 芬兰
		"[2001:67c:2960:6464::a29f:c602]:443",         // 德国
		"[2a00:1098:2c::5:a29f:c602]:443",             // 英国
		"[2a00:1098:2b::1:a29f:c602]:443",             // 荷兰
		"[2402:4e20:b00b:7fff:64:ff9b:a29f:c602]:443", // 大马
	}
	for _, ep := range presets {
		host, port, err := net.SplitHostPort(ep)
		if err != nil || port != "443" || net.ParseIP(host) == nil ||
			!strings.Contains(host, ":") {
			t.Fatalf("地区预设 endpoint 解析不对: %s (%v)", ep, err)
		}
		id := &warpIdentity{
			Name: "WARP-MASQUE", Type: "masque", Transport: "auto",
			PrivateKey: testMasquePriv(t), PeerPublicKey: testMasquePub(t),
			IPv4: "172.16.0.2", Endpoint: ep,
		}
		if !strings.Contains(id.link(), "@"+ep+"?transport=h3&") {
			t.Fatalf("masque 链接地区 endpoint 不对: %s", id.link())
		}
		td := throneDoc(t, id.throneMasqueLink())
		if td["server"] != host || td["server_port"] != float64(443) {
			t.Fatalf("throne 地区 server/port 不对: %v", td)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(id.masqueJSON()), &doc); err != nil {
			t.Fatal(err)
		}
		if doc["server"] != host || doc["server_port"] != float64(443) {
			t.Fatalf("JSON 地区 server/port 不对: %v", doc)
		}
	}
}

// 探针候选：当前 endpoint 在前、含官方/备用端口、去重、坏格式剔除。
func TestWarpMasqueProbeCandidates(t *testing.T) {
	got := warpMasqueProbeCandidates("162.159.198.10:443",
		[]string{"162.159.198.10:443", "162.159.198.20:443", "没端口", ""})
	want := []string{"162.159.198.10:443", "162.159.198.2:443", "162.159.198.3:443",
		"162.159.198.2:8443", "162.159.198.2:4443", "162.159.198.2:8095",
		"162.159.198.20:443"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("候选不对:\n got %v\nwant %v", got, want)
	}
	// 抽样范围 .2–.254，不含 .0/.1/.255 且不重复
	sampled := warpMasqueSampleHosts(24)
	if len(sampled) != 24 {
		t.Fatalf("抽样应 24 个，实际 %d", len(sampled))
	}
	seen := map[string]bool{}
	for _, ep := range sampled {
		host, port, err := net.SplitHostPort(ep)
		if err != nil || port != "443" || !strings.HasPrefix(host, "162.159.198.") ||
			host == "162.159.198.0" || host == "162.159.198.1" || host == "162.159.198.255" {
			t.Fatalf("抽样 endpoint 不对: %s", ep)
		}
		if seen[ep] {
			t.Fatalf("抽样重复: %s", ep)
		}
		seen[ep] = true
	}
}

// 证书判定：CN 与 ALPN 都对才算 MASQUE 边缘。
func TestWarpMasqueCertOK(t *testing.T) {
	good := &x509.Certificate{Subject: pkix.Name{CommonName: warpMasqueCertCN}}
	plain := &x509.Certificate{Subject: pkix.Name{CommonName: "cloudflareclient.com"}}
	if !warpMasqueCertOK(good, "h2") {
		t.Fatal("masque CN + h2 应通过")
	}
	if warpMasqueCertOK(plain, "h2") {
		t.Fatal("普通边缘 CN 不应通过")
	}
	if warpMasqueCertOK(good, "http/1.1") || warpMasqueCertOK(good, "") {
		t.Fatal("ALPN 不是 h2 不应通过")
	}
	if warpMasqueCertOK(nil, "h2") {
		t.Fatal("无证书不应通过")
	}
}

// 本地 TLS 假服务器：CN 对的算可用，CN 不对的全灭并给预设候选。
func TestWarpProbeMasqueEndpointsLocal(t *testing.T) {
	serve := func(cn string) string {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			NextProtos:   []string{"h2"},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if tc, ok := c.(*tls.Conn); ok {
						_ = tc.Handshake()
					}
				}(conn)
			}
		}()
		return ln.Addr().String()
	}

	old := warpMasqueProbeTargets
	t.Cleanup(func() { warpMasqueProbeTargets = old })
	id := &warpIdentity{Type: "masque", Endpoint: warpMasqueEndpoint}

	good := serve(warpMasqueCertCN)
	warpMasqueProbeTargets = func(*warpIdentity) []string { return []string{good} }
	out, err := warpProbeMasqueEndpoints(context.Background(), id)
	if err != nil || out.Stats.Answered != 1 || len(out.Results) != 1 ||
		out.Results[0].Endpoint != good || out.Message != "" {
		t.Fatalf("CN 对的探针结果不对: %v %+v", err, out)
	}

	plain := serve("cloudflareclient.com")
	warpMasqueProbeTargets = func(*warpIdentity) []string { return []string{plain} }
	out, err = warpProbeMasqueEndpoints(context.Background(), id)
	if err != nil || out.Stats.Answered != 0 || len(out.Results) != 0 ||
		out.Message == "" || len(out.Candidates) != len(warpMasquePresets) {
		t.Fatalf("CN 不对的探针结果不对: %v %+v", err, out)
	}
}
