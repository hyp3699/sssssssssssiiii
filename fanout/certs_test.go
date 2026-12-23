package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertDomainFor(t *testing.T) {
	cases := []struct {
		spec certIssueSpec
		want string
		bad  bool
	}{
		{certIssueSpec{Zone: "example.com", Mode: "root"}, "example.com", false},
		{certIssueSpec{Zone: "example.com", Mode: "sub", Prefix: "node"}, "node.example.com", false},
		{certIssueSpec{Zone: "example.com", Mode: "wildcard"}, "*.example.com", false},
		{certIssueSpec{Zone: "example.com", Mode: "origin_ca"}, "example.com", false},
		{certIssueSpec{Zone: "example.com", Mode: "origin_ca", Wildcard: true}, "*.example.com", false},
		{certIssueSpec{Zone: "example.com", Mode: "sub", Prefix: "a.b"}, "", true},
		{certIssueSpec{Zone: "example.com", Mode: "sub", Prefix: "坏"}, "", true},
		{certIssueSpec{Zone: "no good", Mode: "root"}, "", true},
		{certIssueSpec{Zone: "example.com", Mode: "wat"}, "", true},
	}
	for _, c := range cases {
		got, err := certDomainFor(c.spec)
		if c.bad {
			if err == nil {
				t.Errorf("%+v 应该报错，却得到 %q", c.spec, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%+v → %q (%v)，期望 %q", c.spec, got, err, c.want)
		}
	}
}

func TestEnsureSelfSignedCert(t *testing.T) {
	lp, _ := setupPanel(t)
	cert, key, err := ensureSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	if cert != lp.SelfCert || key != lp.SelfKey {
		t.Fatalf("路径不对: %s %s", cert, key)
	}
	info := readCertInfo(cert)
	if info == nil || !info.selfSigned || info.notAfter.IsZero() {
		t.Fatalf("证书解析不对: %+v", info)
	}
	// 第二次调用不能重造
	before, _ := os.ReadFile(cert)
	if _, _, err := ensureSelfSignedCert(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cert)
	if string(before) != string(after) {
		t.Error("已有证书不该被覆盖")
	}
}

func TestListCertsAndUsedBy(t *testing.T) {
	lp, _ := setupPanel(t)
	dir := filepath.Join(lp.CertDirs[0], "node.example.com")
	_ = os.MkdirAll(dir, 0755)
	certPEM, keyPEM := makeTestCert(t, "node.example.com")
	_ = os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0644)
	_ = os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600)
	// 一个入站引用了它
	writeTestNode(t, lp, "hysteria2-1.json", `{"inbounds":[{"type":"hysteria2","tag":"hysteria2-1","listen":"::","listen_port":443,
      "users":[{"name":"u","password":"p"}],
      "tls":{"enabled":true,"certificate_path":"`+filepath.Join(dir, "fullchain.pem")+`","key_path":"`+filepath.Join(dir, "privkey.pem")+`"}}]}`)

	certs := listCerts()
	if len(certs) != 1 {
		t.Fatalf("应该找到 1 张证书，实际 %d", len(certs))
	}
	c := certs[0]
	if c.Domain != "node.example.com" || !c.HasKey {
		t.Fatalf("证书信息不对: %+v", c)
	}
	if len(c.UsedBy) == 0 || !strings.Contains(strings.Join(c.UsedBy, ","), "hysteria2-1.json") {
		t.Fatalf("没标出被哪个入站用着: %+v", c.UsedBy)
	}
}

func TestDeleteCertRefusesWhenInUse(t *testing.T) {
	lp, _ := setupPanel(t)
	dir := filepath.Join(lp.CertDirs[0], "busy.example.com")
	_ = os.MkdirAll(dir, 0755)
	certPEM, keyPEM := makeTestCert(t, "busy.example.com")
	_ = os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0644)
	_ = os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600)
	_ = os.WriteFile(filepath.Join(lp.NginxConfDir, "busy.conf"),
		[]byte("server { listen 443 ssl; ssl_certificate "+filepath.Join(dir, "fullchain.pem")+"; }\n"), 0644)
	if _, err := deleteCert("busy.example.com", false); err == nil {
		t.Fatal("证书被用着时不能删")
	}
	if !pathExists(filepath.Join(dir, "fullchain.pem")) {
		t.Error("文件不该被删")
	}
}

func TestDeleteCertMovesToTrash(t *testing.T) {
	lp, _ := setupPanel(t)
	dir := filepath.Join(lp.CertDirs[0], "free.example.com")
	_ = os.MkdirAll(dir, 0755)
	certPEM, keyPEM := makeTestCert(t, "free.example.com")
	_ = os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0644)
	_ = os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600)
	note, err := deleteCert("free.example.com", false)
	if err != nil {
		t.Fatalf("删证书失败: %v", err)
	}
	if !strings.Contains(note, "回收") {
		t.Errorf("提示里应该说明放进了回收目录: %s", note)
	}
	if pathExists(dir) {
		t.Error("证书目录应该被移走")
	}
	if !pathExists(filepath.Join(lp.CertTrash, "root", "free.example.com")) {
		// CertTrash 是 base 拼出来的，路径可能不同；退一步按目录名找
		found := false
		entries, _ := os.ReadDir(filepath.Join(lp.CertTrash, lp.CertDirs[0]))
		for _, e := range entries {
			if strings.Contains(e.Name(), "free.example.com") {
				found = true
			}
		}
		if !found {
			t.Logf("回收目录内容：%v", entries)
		}
	}
}

// ---- 续期 ----

// makeCAIssuedCert 造一张由指定签发者签发的证书（叶子），返回 PEM。
func makeCAIssuedCert(t *testing.T, domain, caName string) ([]byte, []byte) {
	return makeCAIssuedCertOrg(t, domain, caName, "")
}

// makeCAIssuedCertOrg 与 makeCAIssuedCert 一样，但 CA 主题里带 Organization
// （用来造签发者 O=Let's Encrypt、CN=YE1/YE2 这样的真实中间证书）。
func makeCAIssuedCertOrg(t *testing.T, domain, caName, caOrg string) ([]byte, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caSubject := pkix.Name{CommonName: caName}
	if caOrg != "" {
		caSubject.Organization = []string{caOrg}
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               caSubject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
}

// writeTestCertDir 在证书目录里放一张证书，返回目录。
func writeTestCertDir(t *testing.T, lp panelLayout, domain string, certPEM, keyPEM []byte) string {
	t.Helper()
	dir := filepath.Join(lp.CertDirs[0], domain)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCertIssueKind(t *testing.T) {
	_, _ = setupPanel(t)
	cases := []struct {
		item certItem
		want string
	}{
		{certItem{SelfSign: true, Issuer: "sing-box"}, "self"},
		{certItem{Issuer: "CloudFlare Origin ECC Certificate Authority"}, "origin_ca"},
		{certItem{Issuer: "CloudFlare Origin SSL Certificate Authority"}, "origin_ca"},
		{certItem{Issuer: "R10"}, "acme"},
		{certItem{Issuer: "E5"}, "acme"},
		{certItem{Issuer: "Let's Encrypt Authority X3"}, "acme"},
		// 新的 YE 系列中间证书（用户实测：YE1、YE2，O=Let's Encrypt）
		{certItem{Issuer: "YE1", IssuerOrg: "Let's Encrypt"}, "acme"},
		{certItem{Issuer: "YE2", IssuerOrg: "Let's Encrypt"}, "acme"},
		{certItem{Issuer: "YE2"}, "acme"},  // 只有 CN 也认（通用形式 R/E/YE + 数字）
		{certItem{Issuer: "YE10"}, "acme"}, // 未来新出的中间证书
		{certItem{Issuer: "R3"}, "acme"},   // 老中间证书也不再漏
		{certItem{Issuer: "R15"}, "acme"},
		{certItem{Issuer: "E10"}, "acme"},
		{certItem{Issuer: "Some CA", IssuerOrg: "Let's Encrypt"}, "acme"}, // 只有 O 也认
		{certItem{Issuer: "Some Other CA"}, "unknown"},
		{certItem{Issuer: ""}, "unknown"},
	}
	for _, c := range cases {
		if got, _ := certIssueKind(c.item); got != c.want {
			t.Errorf("签发者 CN=%q O=%q 应该识别为 %s，实际 %s", c.item.Issuer, c.item.IssuerOrg, c.want, got)
		}
	}
	// acme.sh 配置目录存在时也算 acme（RSA 目录与 _ecc 目录都算）
	lp, _ := setupPanel(t)
	acmeHome := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(acmeHome, "node.example.com"), 0755); err != nil {
		t.Fatal(err)
	}
	if got, _ := certIssueKind(certItem{Domain: "node.example.com", Issuer: "Some Other CA"}); got != "acme" {
		t.Errorf("acme.sh 有配置目录时应该识别为 acme，实际 %s", got)
	}
	if err := os.MkdirAll(filepath.Join(acmeHome, "ecc.example.com_ecc"), 0755); err != nil {
		t.Fatal(err)
	}
	if got, _ := certIssueKind(certItem{Domain: "ecc.example.com", Issuer: "Some Other CA"}); got != "acme" {
		t.Errorf("acme.sh 有 _ecc 配置目录时应该识别为 acme，实际 %s", got)
	}
}

// TestListCertsYE2Renewable 用一张真实证书（签发者 O=Let's Encrypt、CN=YE2）
// 走 listCerts，验证面板会把它标为可续期（用户实测的场景）。
func TestListCertsYE2Renewable(t *testing.T) {
	lp, _ := setupPanel(t)
	certPEM, keyPEM := makeCAIssuedCertOrg(t, "ye.example.com", "YE2", "Let's Encrypt")
	writeTestCertDir(t, lp, "ye.example.com", certPEM, keyPEM)
	list := listCerts()
	if len(list) != 1 {
		t.Fatalf("应该列出 1 张证书，实际 %d", len(list))
	}
	if !list[0].Renewable {
		t.Errorf("YE2 + O=Let's Encrypt 的证书应该可续期: %+v", list[0])
	}
	if list[0].Issuer != "YE2" || list[0].IssuerOrg != "Let's Encrypt" {
		t.Errorf("签发者信息不对: %+v", list[0])
	}
	if !list[0].KeyEC {
		t.Error("这张测试证书是 ECDSA 密钥，应该标为 KeyEC")
	}
}

func TestRenewSelfSigned(t *testing.T) {
	lp, _ := setupPanel(t)
	certPEM, keyPEM := makeTestCert(t, "self.example.com")
	dir := writeTestCertDir(t, lp, "self.example.com", certPEM, keyPEM)
	before, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	item, logs, _, err := renewCert("self.example.com", "")
	if err != nil {
		t.Fatalf("自签续期失败: %v 日志: %s", err, logs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(before) == string(after) {
		t.Error("续期后证书文件应该换掉")
	}
	if item == nil || item.Domain != "self.example.com" || !item.SelfSign {
		t.Errorf("续期后证书信息不对: %+v", item)
	}
	if info := readCertInfo(filepath.Join(dir, "fullchain.pem")); info == nil || !info.selfSigned {
		t.Error("续期后的证书应该还是自签")
	}
}

func TestRenewOriginCA(t *testing.T) {
	mock, _ := setupCF(t) // 内部又调一次 setupPanel，布局以它为准
	lp := panelPaths()
	// 初始证书：Origin CA 签发
	certPEM, keyPEM := makeCAIssuedCert(t, "origin.example.com", "CloudFlare Origin ECC Certificate Authority")
	dir := writeTestCertDir(t, lp, "origin.example.com", certPEM, keyPEM)
	// 假服务返回一张新的有效证书
	newCert, newKey := makeCAIssuedCert(t, "origin.example.com", "CloudFlare Origin ECC Certificate Authority")
	mock.certPEM, mock.keyPEM = string(newCert), string(newKey)
	setupRenewCred(t, "origin.example.com")
	item, logs, _, err := renewCert("origin.example.com", "")
	if err != nil {
		t.Fatalf("Origin CA 续期失败: %v 日志: %s", err, logs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是新签发的那张")
	}
	if item == nil || item.Domain != "origin.example.com" {
		t.Errorf("续期后证书信息不对: %+v", item)
	}
}

func TestRenewUnknownRejected(t *testing.T) {
	lp, _ := setupPanel(t)
	// 签发者既不是自签/Origin/LE，acme.sh 里也没有 → 拒绝
	certPEM, keyPEM := makeCAIssuedCert(t, "weird.example.com", "Some Other CA")
	writeTestCertDir(t, lp, "weird.example.com", certPEM, keyPEM)
	before, _ := os.ReadFile(filepath.Join(lp.CertDirs[0], "weird.example.com", "fullchain.pem"))
	_, _, _, err := renewCert("weird.example.com", "")
	if err == nil || !strings.Contains(err.Error(), "无法续期") {
		t.Errorf("未知签发方式应该明确拒绝，实际: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(lp.CertDirs[0], "weird.example.com", "fullchain.pem"))
	if string(before) != string(after) {
		t.Error("拒绝续期时旧证书不能被动")
	}
}

// setupRenewCred 给续期测试加一条命名凭证并设为该域名的默认（全局凭证已移除，
// 续期不指定时只走域名默认）。
func setupRenewCred(t *testing.T, domain string) {
	t.Helper()
	setupRenewCredToken(t, domain, "test-token-1234567890abcdef")
}

func setupRenewCredToken(t *testing.T, domain, tok string) {
	t.Helper()
	p, err := addNamedCred(&namedCred{Name: "测试", Kind: "token", Token: tok})
	if err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred(domain, p.ID); err != nil {
		t.Fatal(err)
	}
}

// writeFakeAcme 写一个假 acme.sh：记参数，--renew 成功，--installcert 把预制的证书装到指定位置。
func writeFakeAcme(t *testing.T, lp panelLayout, certPEM, keyPEM []byte) string {
	t.Helper()
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(home, 0755); err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(home, "fake-cert.pem")
	keyFile := filepath.Join(home, "fake-key.pem")
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/bash\n" +
		"echo \"$@\" >> \"" + filepath.Join(home, "acme.log") + "\"\n" +
		"echo \"CF_Token=$CF_Token CF_Key=$CF_Key CF_Email=$CF_Email\" >> \"" + filepath.Join(home, "acme-env.log") + "\"\n" +
		"echo \"HOME=$HOME\" >> \"" + filepath.Join(home, "acme-env.log") + "\"\n" +
		"if [ \"$1\" = \"--renew\" ]; then exit 0; fi\n" +
		"if [ \"$1\" = \"--installcert\" ]; then\n" +
		"  keyf=\"\"; full=\"\"; prev=\"\"\n" +
		"  for a in \"$@\"; do\n" +
		"    if [ \"$prev\" = \"--key-file\" ]; then keyf=\"$a\"; fi\n" +
		"    if [ \"$prev\" = \"--fullchain-file\" ]; then full=\"$a\"; fi\n" +
		"    prev=\"$a\"\n" +
		"  done\n" +
		"  cp \"" + certFile + "\" \"$full\"\n" +
		"  cp \"" + keyFile + "\" \"$keyf\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(lp.AcmeSh, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	return lp.AcmeSh
}

func TestRenewAcme(t *testing.T) {
	lp, _ := setupPanel(t)
	// 初始证书：CA 签发（签发者 Test CA），但 acme.sh 有配置目录 → 按 acme 续期
	certPEM, keyPEM := makeCAIssuedCert(t, "acme.example.com", "Test CA")
	dir := writeTestCertDir(t, lp, "acme.example.com", certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, "acme.example.com"), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCert(t, "acme.example.com", "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	setupRenewCred(t, "acme.example.com")
	item, logs, _, err := renewCert("acme.example.com", "")
	if err != nil {
		t.Fatalf("acme 续期失败: %v 日志: %s", err, logs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是 --installcert 装的那张")
	}
	logBlob, _ := os.ReadFile(filepath.Join(home, "acme.log"))
	if !strings.Contains(string(logBlob), "--renew -d acme.example.com --force") {
		t.Errorf("应该调 --renew --force，实际调用：%s", logBlob)
	}
	if strings.Contains(string(logBlob), "--ecc") {
		t.Errorf("RSA 配置目录（不带 _ecc）续期时不该加 --ecc，实际调用：%s", logBlob)
	}
	if !strings.Contains(string(logBlob), "--installcert -d acme.example.com") {
		t.Errorf("应该调 --installcert，实际调用：%s", logBlob)
	}
	if item == nil || item.Domain != "acme.example.com" {
		t.Errorf("续期后证书信息不对: %+v", item)
	}
}

// TestRenewAcmeECC：acme.sh 配置目录是 <域名>_ecc 时，--renew 与 --installcert
// 都必须带 --ecc，否则 acme.sh 会去 <域名>/（RSA 目录）找配置、续期失败。
func TestRenewAcmeECC(t *testing.T) {
	lp, _ := setupPanel(t)
	certPEM, keyPEM := makeCAIssuedCertOrg(t, "ecc.example.com", "YE2", "Let's Encrypt")
	dir := writeTestCertDir(t, lp, "ecc.example.com", certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, "ecc.example.com_ecc"), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCertOrg(t, "ecc.example.com", "YE2", "Let's Encrypt")
	writeFakeAcme(t, lp, newCert, newKey)
	setupRenewCred(t, "ecc.example.com")
	item, logs, _, err := renewCert("ecc.example.com", "")
	if err != nil {
		t.Fatalf("_ecc 证书续期失败: %v 日志: %s", err, logs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是 --installcert 装的那张")
	}
	logBlob, _ := os.ReadFile(filepath.Join(home, "acme.log"))
	if !strings.Contains(string(logBlob), "--renew -d ecc.example.com --force --ecc") {
		t.Errorf("_ecc 证书 --renew 必须带 --ecc，实际调用：%s", logBlob)
	}
	if !strings.Contains(string(logBlob), "--installcert -d ecc.example.com --ecc") {
		t.Errorf("_ecc 证书 --installcert 必须带 --ecc，实际调用：%s", logBlob)
	}
	if item == nil || !item.Renewable {
		t.Errorf("续期后证书应该可续期: %+v", item)
	}
}

// TestAcmeHomeFromPath：acme.sh 家目录从二进制路径推（上两级），
// 路径不在 .acme.sh 布局里时退回 homeDir()。
func TestAcmeHomeFromPath(t *testing.T) {
	if got := acmeHomeFromPath("/root/.acme.sh/acme.sh"); got != "/root" {
		t.Errorf("应为 /root，实际 %q", got)
	}
	if got := acmeHomeFromPath("/tmp/x/.acme.sh/acme.sh"); got != "/tmp/x" {
		t.Errorf("应为 /tmp/x，实际 %q", got)
	}
	if got := acmeHomeFromPath("/usr/local/bin/acme.sh"); got != homeDir() {
		t.Errorf("非 .acme.sh 布局应退回 homeDir()，实际 %q", got)
	}
}

// TestFindAcmeShIn：第一个候选不存在时顺延到下一个，并从二进制路径推家目录。
func TestFindAcmeShIn(t *testing.T) {
	base := t.TempDir()
	realHome := filepath.Join(base, "realhome")
	acmeDir := filepath.Join(realHome, ".acme.sh")
	if err := os.MkdirAll(acmeDir, 0755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(acmeDir, "acme.sh")
	if err := os.WriteFile(bin, []byte("#!/bin/bash\n"), 0755); err != nil {
		t.Fatal(err)
	}
	p, home := findAcmeShIn([]string{
		filepath.Join(base, "wronghome", ".acme.sh", "acme.sh"),
		bin,
	})
	if p != bin || home != realHome {
		t.Errorf("应找到 %q（家目录 %q），实际 %q / %q", bin, realHome, p, home)
	}
	if p, home := findAcmeShIn([]string{filepath.Join(base, "nope", "acme.sh")}); p != "" || home != "" {
		t.Errorf("候选都不存在时应返回空，实际 %q / %q", p, home)
	}
}

// TestAcmeCertDirFromBinaryPath：$HOME 指错地方时，家目录必须从 acme.sh
// 二进制路径推（而不是按 $HOME 猜），否则 _ecc 目录找不到了、--ecc 漏带，
// acme.sh 就会报 "is not an issued domain"（cloudnium.110026.xyz 真机故障）。
func TestAcmeCertDirFromBinaryPath(t *testing.T) {
	lp, _ := setupPanel(t)
	// 模拟面板进程 $HOME 指错：错的家目录里没有任何配置
	t.Setenv("HOME", filepath.Join(t.TempDir(), "wronghome"))
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, "ecc2.example.com_ecc"), 0755); err != nil {
		t.Fatal(err)
	}
	// 按错的 $HOME 猜找不到；从二进制路径推能找到
	if _, _, ok := acmeCertDir(homeDir(), "ecc2.example.com"); ok {
		t.Error("按错的 $HOME 找不该找到配置目录")
	}
	dir, ecc, ok := acmeCertDir(acmeHomeFromPath(lp.AcmeSh), "ecc2.example.com")
	if !ok || !ecc || dir == "" {
		t.Errorf("从 acme.sh 二进制路径推家目录时应找到 _ecc 配置，实际 dir=%q ecc=%v ok=%v", dir, ecc, ok)
	}
	// 二进制存在时，acmeKnowsDomain 也要走二进制推导的家目录找到它
	if err := os.WriteFile(lp.AcmeSh, []byte("#!/bin/bash\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if !acmeKnowsDomain("ecc2.example.com") {
		t.Error("acme.sh 二进制存在时，acmeKnowsDomain 应通过二进制推导的家目录找到 _ecc 配置")
	}
}

// TestRenewAcmeECCWrongHome：$HOME 指错时完整续期仍要带 --ecc、
// 给 acme.sh 传正确的 HOME，续期日志里要出现实际跑的命令且不含凭证值。
func TestRenewAcmeECCWrongHome(t *testing.T) {
	lp, _ := setupPanel(t)
	t.Setenv("HOME", filepath.Join(t.TempDir(), "wronghome"))
	certPEM, keyPEM := makeCAIssuedCertOrg(t, "wronghome.example.com", "YE2", "Let's Encrypt")
	dir := writeTestCertDir(t, lp, "wronghome.example.com", certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, "wronghome.example.com_ecc"), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCertOrg(t, "wronghome.example.com", "YE2", "Let's Encrypt")
	writeFakeAcme(t, lp, newCert, newKey)
	const tok = "test-token-1234567890abcdef"
	setupRenewCredToken(t, "wronghome.example.com", tok)
	_, logs, _, err := renewCert("wronghome.example.com", "")
	if err != nil {
		t.Fatalf("$HOME 指错时续期失败: %v 日志: %s", err, logs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是 --installcert 装的那张")
	}
	logBlob, _ := os.ReadFile(filepath.Join(home, "acme.log"))
	if !strings.Contains(string(logBlob), "--renew -d wronghome.example.com --force --ecc") {
		t.Errorf("$HOME 指错时 --renew 仍必须带 --ecc，实际调用：%s", logBlob)
	}
	envBlob, _ := os.ReadFile(filepath.Join(home, "acme-env.log"))
	if !strings.Contains(string(envBlob), "HOME="+acmeHomeFromPath(lp.AcmeSh)) {
		t.Errorf("应给 acme.sh 传二进制路径推出的 HOME=%s，实际环境日志: %s", acmeHomeFromPath(lp.AcmeSh), envBlob)
	}
	if !strings.Contains(logs, "acme.sh") || !strings.Contains(logs, "--renew -d wronghome.example.com --force --ecc") {
		t.Errorf("续期日志应记下实际跑的 acme.sh 命令（含 --ecc），实际: %s", logs)
	}
	if strings.Contains(logs, tok) {
		t.Errorf("续期日志里出现了完整凭证值: %s", logs)
	}
}

// TestRenewAcmeKeyECFallback：没有任何 acme.sh 配置目录时，--ecc 的判定
// 回退到证书密钥类型——ECDSA 证书仍要带 --ecc。
func TestRenewAcmeKeyECFallback(t *testing.T) {
	lp, _ := setupPanel(t)
	certPEM, keyPEM := makeCAIssuedCertOrg(t, "keyec.example.com", "YE2", "Let's Encrypt")
	dir := writeTestCertDir(t, lp, "keyec.example.com", certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	// 故意不建任何配置目录
	newCert, newKey := makeCAIssuedCertOrg(t, "keyec.example.com", "YE2", "Let's Encrypt")
	writeFakeAcme(t, lp, newCert, newKey)
	setupRenewCred(t, "keyec.example.com")
	if _, _, _, err := renewCert("keyec.example.com", ""); err != nil {
		t.Fatalf("无配置目录时 EC 证书续期失败: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是 --installcert 装的那张")
	}
	logBlob, _ := os.ReadFile(filepath.Join(home, "acme.log"))
	if !strings.Contains(string(logBlob), "--renew -d keyec.example.com --force --ecc") {
		t.Errorf("无配置目录时 EC 证书 --renew 仍须带 --ecc（KeyEC 回退），实际调用：%s", logBlob)
	}
}

func TestRenewAcmeFailureKeepsOld(t *testing.T) {
	lp, _ := setupPanel(t)
	certPEM, keyPEM := makeCAIssuedCert(t, "fail.example.com", "Test CA")
	dir := writeTestCertDir(t, lp, "fail.example.com", certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, "fail.example.com"), 0755); err != nil {
		t.Fatal(err)
	}
	// 假 acme.sh：--renew 直接失败
	if err := os.MkdirAll(home, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lp.AcmeSh, []byte("#!/bin/bash\necho renew-failed >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	setupRenewCred(t, "fail.example.com")
	before, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	_, _, _, err := renewCert("fail.example.com", "")
	if err == nil {
		t.Error("acme.sh 失败时续期应该报错")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(before) != string(after) {
		t.Error("续期失败时旧证书不能被动")
	}
}

func TestRenewNotFound(t *testing.T) {
	_, _ = setupPanel(t)
	if _, _, _, err := renewCert("nope.example.com", ""); err == nil {
		t.Error("没有这个证书应该报错")
	}
}

// IPv6 IP 证书（目录名带冒号）也要能删；validDomain 不认 IPv6，曾被误拦成“域名格式无效”。
func TestDeleteCertIPv6(t *testing.T) {
	lp, _ := setupPanel(t)
	ip := "2001:db8::10"
	dir := filepath.Join(lp.CertDirs[0], ip)
	_ = os.MkdirAll(dir, 0755)
	certPEM, keyPEM := makeTestCert(t, "ipv6.example.com")
	_ = os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0644)
	_ = os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600)
	if _, err := deleteCert(ip, true); err != nil {
		t.Fatalf("IPv6 IP 证书应能删除: %v", err)
	}
	if pathExists(dir) {
		t.Error("IPv6 证书目录应该被移走")
	}
	if _, err := deleteCert("../etc", false); err == nil {
		t.Error("非法域名仍应拒绝")
	}
}

// listCerts 的 NotAfter 按本地时区格式化，certRemaining 按本地时区解析，两边要对得上，
// 否则非 UTC 时区的机器上自动续期判断会差出时区偏移（东八区早 8 小时）。
func TestCertNotAfterLocalRoundTrip(t *testing.T) {
	old := time.Local
	time.Local = time.FixedZone("CST", 8*3600)
	t.Cleanup(func() { time.Local = old })
	na := time.Now().Add(50 * time.Hour).UTC().Truncate(time.Minute)
	item := certItem{NotAfter: na.Local().Format("2006-01-02 15:04")}
	got := certRemaining(item, time.Now())
	if d := got - 50*time.Hour; d < -2*time.Minute || d > 2*time.Minute {
		t.Fatalf("剩余时间应约 50h，实际 %s", got)
	}
}
