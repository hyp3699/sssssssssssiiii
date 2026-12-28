package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v1.5.19：自签证书域名（添加入站流程里填域名，默认 www.bing.com）。
func TestV1519EnsureSelfSignedCertForDomain(t *testing.T) {
	lp, _ := setupPanel(t)
	domain := "self.example.com"
	certFile := filepath.Join(lp.CertDirs[0], domain, "fullchain.pem")
	keyFile := filepath.Join(lp.CertDirs[0], domain, "privkey.pem")

	// 第一次：没有就新生成一张
	c, k, err := ensureSelfSignedCertForDomain(domain)
	if err != nil {
		t.Fatalf("生成指定域名自签证书失败: %v", err)
	}
	if c != certFile || k != keyFile {
		t.Fatalf("证书路径不对: %s %s", c, k)
	}
	info := readCertInfo(certFile)
	if info == nil || !info.selfSigned {
		t.Fatalf("生成的文件应是自签证书: %+v", info)
	}
	if len(info.dnsNames) != 1 || info.dnsNames[0] != domain {
		t.Errorf("自签证书的 SAN 应为域名本身，实际 %v", info.dnsNames)
	}
	if info.notAfter.Before(time.Now().AddDate(9, 0, 0)) {
		t.Errorf("自签证书有效期应为 10 年，实际到期 %v", info.notAfter)
	}
	before, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("读证书失败: %v", err)
	}

	// 第二次：已有同域名自签证书就复用，不重复生成
	c2, k2, err := ensureSelfSignedCertForDomain(domain)
	if err != nil {
		t.Fatalf("复用指定域名自签证书失败: %v", err)
	}
	if c2 != certFile || k2 != keyFile {
		t.Errorf("复用应返回同一对文件: %s %s", c2, k2)
	}
	after, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("读证书失败: %v", err)
	}
	if string(before) != string(after) {
		t.Error("已有自签证书时应直接复用，不应重新生成")
	}

	// 空域名回退到共享自签证书
	c3, _, err := ensureSelfSignedCertForDomain("")
	if err != nil {
		t.Fatalf("空域名应回退共享自签证书: %v", err)
	}
	if c3 != lp.SelfCert {
		t.Errorf("空域名应返回共享自签证书 %s，实际 %s", lp.SelfCert, c3)
	}

	// 泛域名不支持
	if _, _, err := ensureSelfSignedCertForDomain("*.example.com"); err == nil {
		t.Error("泛域名自签应报错")
	}
	// 已有 CA 证书的域名不许覆盖
	domPEM, domKey := makeCAIssuedCert(t, "node.example.com", "Test CA")
	writeTestCertDir(t, lp, "node.example.com", domPEM, domKey)
	if _, _, err := ensureSelfSignedCertForDomain("node.example.com"); err == nil || !strings.Contains(err.Error(), "已有 CA") {
		t.Errorf("已有 CA 证书的域名生成自签应报错，实际 %v", err)
	}
}

// v1.5.19：添加入站选 VLESS 后勾“开启 VLESS 加密”，建站直接写 decryption，
// 链接里的 encryption 是推导出的公钥，不再是 none。
func TestV1519CreateNodeVLESSEnc(t *testing.T) {
	lp, _ := setupPanel(t)
	nodeRemarkEmoji = "🇯🇵"
	n, err := createNode(nodeCreateSpec{Protocol: "vless", Transport: "ws", Security: "none", Enc: true})
	if err != nil {
		t.Fatalf("建 VLESS 加密入站失败: %v", err)
	}
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, n.File))
	if err != nil {
		t.Fatalf("读入站配置失败: %v", err)
	}
	if !strings.Contains(string(blob), `"decryption"`) {
		t.Errorf("入站配置里应写 decryption，实际: %s", blob)
	}
	links, err := os.ReadFile(filepath.Join(lp.URLDir, strings.TrimSuffix(n.File, ".json")+".txt"))
	if err != nil {
		t.Fatalf("读链接文件失败: %v", err)
	}
	if !strings.Contains(string(links), "encryption=mlkem768x25519plus") {
		t.Errorf("链接里的 encryption 应是推导出的公钥，实际: %s", links)
	}
	if strings.Contains(string(links), "encryption=none") {
		t.Errorf("开了加密的链接不应再有 encryption=none: %s", links)
	}
	// 不勾就不写 decryption，链接保持 encryption=none
	n2, err := createNode(nodeCreateSpec{Protocol: "vless", Transport: "ws", Security: "none", Enc: false})
	if err != nil {
		t.Fatalf("建不加密 VLESS 入站失败: %v", err)
	}
	blob2, err := os.ReadFile(filepath.Join(lp.ConfDir, n2.File))
	if err != nil {
		t.Fatalf("读入站配置失败: %v", err)
	}
	if strings.Contains(string(blob2), `"decryption"`) {
		t.Errorf("没勾加密的入站不应写 decryption，实际: %s", blob2)
	}
	// 非 VLESS 协议勾加密应报错
	if _, err := createNode(nodeCreateSpec{Protocol: "vmess", Transport: "ws", Security: "none", Enc: true}); err == nil {
		t.Error("VMess 勾 VLESS 加密应报错")
	}
}

// v1.5.19：添加入站选 hy2 + 自签证书域名，建站用该域名的自签证书，
// 链接里的 sni 就是这个域名（走 insecure + 指纹分支）。
func TestV1519CreateNodeSelfDomain(t *testing.T) {
	lp, _ := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "hysteria2", SelfDomain: "self.example.com"})
	if err != nil {
		t.Fatalf("建 hy2 自签域名入站失败: %v", err)
	}
	certFile := filepath.Join(lp.CertDirs[0], "self.example.com", "fullchain.pem")
	if !pathExists(certFile) {
		t.Fatalf("应生成 self.example.com 的自签证书: %s", certFile)
	}
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, n.File))
	if err != nil {
		t.Fatalf("读入站配置失败: %v", err)
	}
	if !strings.Contains(string(blob), certFile) {
		t.Errorf("入站配置里的证书路径应是 %s，实际: %s", certFile, blob)
	}
	if !strings.Contains(string(blob), `"server_name": "self.example.com"`) && !strings.Contains(string(blob), `"server_name":"self.example.com"`) {
		t.Errorf("入站配置里应写 server_name=self.example.com，实际: %s", blob)
	}
	links, err := os.ReadFile(filepath.Join(lp.URLDir, strings.TrimSuffix(n.File, ".json")+".txt"))
	if err != nil {
		t.Fatalf("读链接文件失败: %v", err)
	}
	if !strings.Contains(string(links), "sni=self.example.com") {
		t.Errorf("链接里的 sni 应是自签域名，实际: %s", links)
	}
	if !strings.Contains(string(links), "pinSHA256=") || strings.Contains(string(links), "insecure=1") {
		t.Errorf("自签证书有指纹时链接应带 pinSHA256、不带 insecure，实际: %s", links)
	}
}
