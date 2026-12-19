package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// VPNGate 配置的典型形态：裸 auth-user-pass、老 cipher、内嵌证书。
const testOVPNRaw = `client
dev tun
proto udp
remote vpn123456789.opengw.net 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher AES-128-CBC
auth SHA1
verb 3
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
FAKECA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
FAKECERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
FAKEKEY
-----END PRIVATE KEY-----
</key>
`

func TestBuildExportOVPN(t *testing.T) {
	cfg, err := buildExportOVPN(testOVPNRaw)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"client", "dev tun", "remote vpn123456789.opengw.net 1194",
		"cipher AES-128-CBC", "auth SHA1",
		"data-ciphers AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		"<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>",
		"<ca>", "<cert>", "<key>",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("导出配置缺少 %q\n%s", want, cfg)
		}
	}
	// 裸 auth-user-pass 行必须被换掉，不能留着让手机手填
	for _, ln := range strings.Split(cfg, "\n") {
		if strings.TrimSpace(ln) == "auth-user-pass" {
			t.Errorf("导出配置仍有裸 auth-user-pass 行\n%s", cfg)
		}
	}
	if !strings.HasSuffix(cfg, "\n") {
		t.Error("导出配置应以换行结尾")
	}
}

func TestBuildExportOVPNVariants(t *testing.T) {
	// 已有内嵌凭据块：原样保留，不重复加
	raw := "client\nremote 1.2.3.4 443\nauth-user-pass auth.txt\n<auth-user-pass>\nu\np\n</auth-user-pass>\n"
	cfg, err := buildExportOVPN(raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(cfg, "<auth-user-pass>") != 1 || !strings.Contains(cfg, "\nu\np\n") {
		t.Errorf("已有凭据块不应改动\n%s", cfg)
	}
	// 没有 auth 行：补内嵌块（VPNGate 要 vpn/vpn）
	cfg, err = buildExportOVPN("client\nremote 1.2.3.4 443\n")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>") {
		t.Errorf("缺 auth 行应补内嵌凭据\n%s", cfg)
	}
	// 已有 data-ciphers：不重复加
	cfg, err = buildExportOVPN("client\nremote 1.2.3.4 443\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM\n")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(cfg, "data-ciphers ") != 1 {
		t.Errorf("data-ciphers 不应重复\n%s", cfg)
	}
	// 存量无配置原文 / 配置残缺：明确报错，不导出残缺配置
	if _, err := buildExportOVPN(""); err != errExitNoConfig {
		t.Errorf("空配置应报 errExitNoConfig，实际 %v", err)
	}
	if _, err := buildExportOVPN("client\ndev tun\n"); err == nil {
		t.Error("没有 remote 的配置应报错")
	}
}

// VPN Gate API 实际下发的形态（2026-12 抓取，证书截短）：CRLF、大量注释、
// auth-user-pass 被注释掉、data-ciphers 只有 AES-128-CBC、proxy 行用 ; 注释。
const testOVPNVPNGate = "###############################################################################\r\n" +
	"# OpenVPN 2.0 Sample Configuration File\r\n" +
	"dev tun\r\n\r\n" +
	"proto tcp\r\n" +
	"remote 218.112.23.210 1776\r\n" +
	";http-proxy-retry\r\n" +
	";http-proxy [proxy server] [proxy port]\r\n" +
	"cipher AES-128-CBC\r\n" +
	"data-ciphers AES-128-CBC\r\n" +
	"auth SHA1\r\n" +
	"resolv-retry infinite\r\nnobind\r\npersist-key\r\npersist-tun\r\nclient\r\nverb 3\r\n" +
	"#auth-user-pass\r\n\r\n" +
	"<ca>\r\n-----BEGIN CERTIFICATE-----\r\nMIIFazCCA1Og\r\n-----END CERTIFICATE-----\r\n\r\n</ca>\r\n\r\n" +
	"<cert>\r\n-----BEGIN CERTIFICATE-----\r\nMIICxjCCAa4C\r\n-----END CERTIFICATE-----\r\n\r\n</cert>\r\n\r\n" +
	"<key>\r\n-----BEGIN RSA PRIVATE KEY-----\r\nMIIEpAIBAAKC\r\n-----END RSA PRIVATE KEY-----\r\n\r\n</key>\r\n\r\n"

func TestBuildExportOVPNVPNGateReal(t *testing.T) {
	cfg, err := buildExportOVPN(testOVPNVPNGate)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "\r") {
		t.Error("导出配置不应留 CR")
	}
	for _, ln := range strings.Split(strings.TrimRight(cfg, "\n"), "\n") {
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			t.Errorf("导出配置不应留空行/注释：%q", ln)
		}
	}
	want := "dev tun\nproto tcp\nremote 218.112.23.210 1776\ncipher AES-128-CBC\ndata-ciphers AES-128-CBC\nauth SHA1\n" +
		"resolv-retry infinite\nnobind\npersist-key\npersist-tun\nclient\nverb 3\n" +
		"<ca>\n-----BEGIN CERTIFICATE-----\nMIIFazCCA1Og\n-----END CERTIFICATE-----\n</ca>\n" +
		"<cert>\n-----BEGIN CERTIFICATE-----\nMIICxjCCAa4C\n-----END CERTIFICATE-----\n</cert>\n" +
		"<key>\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKC\n-----END RSA PRIVATE KEY-----\n</key>\n" +
		"<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>\n"
	if cfg != want {
		t.Errorf("导出配置不对：\n%s\n--- 期望 ---\n%s", cfg, want)
	}
}

func TestBuildExportOVPNCipherAndDrop(t *testing.T) {
	// data-ciphers 不含 cipher 指定的老算法：补上，否则 2.6 内核协商失败
	cfg, err := buildExportOVPN("client\nremote 1.2.3.4 443\ncipher AES-128-CBC\ndata-ciphers AES-256-GCM:AES-128-GCM\n")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cfg, "data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC\n") || strings.Count(cfg, "data-ciphers") != 1 {
		t.Errorf("data-ciphers 应补上 AES-128-CBC 且只一行\n%s", cfg)
	}
	// data-ciphers 写在 cipher 前面也不重复补
	cfg, _ = buildExportOVPN("client\nremote 1.2.3.4 443\ndata-ciphers AES-128-CBC\ncipher AES-128-CBC\n")
	if strings.Count(cfg, "data-ciphers") != 1 {
		t.Errorf("data-ciphers 不应重复\n%s", cfg)
	}
	// 只在服务器本机有意义的指令去掉；auth-user-pass 文件路径换成内嵌
	raw := "client\nremote 1.2.3.4 443\nmanagement 127.0.0.1 7505\nlog /var/log/x.log\nstatus s.txt\n" +
		"script-security 2\nup /etc/up.sh\ndown /etc/down.sh\nroute-nopull\npull-filter ignore redirect-gateway\n" +
		"daemon\nroute-noexec\nifconfig-noexec\nsetenv FOO 1\nauth-nocache\nauth-user-pass /run/fanout/auth.txt\n"
	cfg, err = buildExportOVPN(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"management", "log ", "status", "script-security", "up ", "down ", "route-nopull",
		"pull-filter", "daemon", "noexec", "setenv", "auth-nocache", "/run/fanout", "auth-user-pass /"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("导出配置不应含 %q\n%s", bad, cfg)
		}
	}
	if cfg != "client\nremote 1.2.3.4 443\n<auth-user-pass>\nvpn\nvpn\n</auth-user-pass>\n" {
		t.Errorf("导出配置不对：\n%s", cfg)
	}
}

func TestExitExportNoShareLink(t *testing.T) {
	// ovpn:// 没有手机客户端认（Throne 实测报 Unsupported link type），
	// 整份配置 ~10KB 也远超二维码容量（约 2.9KB）：接口和界面都不再给链接/二维码。
	b, err := json.Marshal(exitExport{Name: "n", FileName: "f.ovpn", Config: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "link") {
		t.Errorf("导出响应不应再有 link：%s", b)
	}
	for _, f := range []string{"web.go", "web/app.js"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"ovpn://", "ovcopylink", "ovqr", "ovlink"} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s 不应再含 %q", f, bad)
			}
		}
	}
}

func testExportManager() *Manager {
	m := NewManager(8, "")
	m.tunnels[0] = &Tunnel{Slot: 0, Status: "up", Node: Node{
		HostName: "vpn123456789.opengw.net", IP: "1.2.3.4",
		Country: "Japan", CountryCode: "JP", Config: testOVPNRaw,
	}}
	m.tunnels[1] = &Tunnel{Slot: 1, Status: "up", Node: Node{
		HostName: "old.example.com", CountryCode: "KR",
	}}
	return m
}

func TestExportExit(t *testing.T) {
	m := testExportManager()
	exp, err := m.exportExit(0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(exp.FileName, ".ovpn") || !strings.Contains(exp.FileName, "JP") {
		t.Errorf("文件名不对：%s", exp.FileName)
	}
	if !strings.Contains(exp.Config, "<auth-user-pass>") || !strings.Contains(exp.Config, "<ca>") {
		t.Errorf("导出内容不完整：%+v", exp)
	}
	// 存量无配置：明确提示重新创建
	if _, err := m.exportExit(1); err != errExitNoConfig {
		t.Errorf("无配置存量应报 errExitNoConfig，实际 %v", err)
	}
	if _, err := m.exportExit(99); err != errExitGone {
		t.Errorf("不存在的出口应报 errExitGone，实际 %v", err)
	}
}

func TestAPIExitExport(t *testing.T) {
	h := apiExitExport(testExportManager())

	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/api/exits/export?slot=0", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("导出应 200，实际 %d %s", rec.Code, rec.Body)
	}
	var exp exitExport
	if err := json.Unmarshal(rec.Body.Bytes(), &exp); err != nil {
		t.Fatal(err)
	}
	if exp.Config == "" || exp.FileName == "" {
		t.Errorf("导出响应字段不齐：%+v", exp)
	}

	for _, tc := range []struct {
		url  string
		code int
	}{
		{"/api/exits/export?slot=1", http.StatusBadRequest},   // 存量无配置
		{"/api/exits/export?slot=99", http.StatusNotFound},    // 出口不存在
		{"/api/exits/export?slot=abc", http.StatusBadRequest}, // 参数无效
		{"/api/exits/export", http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
		if rec.Code != tc.code {
			t.Errorf("%s 应 %d，实际 %d %s", tc.url, tc.code, rec.Code, rec.Body)
		}
		if !strings.Contains(rec.Body.String(), "error") {
			t.Errorf("%s 应带 error 说明：%s", tc.url, rec.Body)
		}
	}
}
