package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- 测试辅助 ----

// makeCertExpiring 造一张指定到期时间 / 签发者的证书（ECDSA 密钥）。
// selfSigned=true 时是自签；否则由给定 CN/O 的临时 CA 签发。
func makeCertExpiring(t *testing.T, domain string, notAfter time.Time, selfSigned bool, issuerCN, issuerOrg string) ([]byte, []byte) {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(domain); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{domain}
	}
	var der []byte
	if selfSigned {
		der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &leafKey.PublicKey, leafKey)
	} else {
		caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		caSubject := pkix.Name{CommonName: issuerCN}
		if issuerOrg != "" {
			caSubject.Organization = []string{issuerOrg}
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
		caDER, e := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
		if e != nil {
			t.Fatal(e)
		}
		caCert, e := x509.ParseCertificate(caDER)
		if e != nil {
			t.Fatal(e)
		}
		der, err = x509.CreateCertificate(rand.Reader, tpl, caCert, &leafKey.PublicKey, caKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func writeCertExpiringFile(t *testing.T, lp panelLayout, domain string, notAfter time.Time, selfSigned bool, issuerCN, issuerOrg string) string {
	t.Helper()
	certPEM, keyPEM := makeCertExpiring(t, domain, notAfter, selfSigned, issuerCN, issuerOrg)
	return writeTestCertDir(t, lp, domain, certPEM, keyPEM)
}

func certItemNotAfter(t time.Time) string {
	return t.Format("2006-01-02 15:04")
}

// ---- 续期日志落盘、容量、脱敏 ----

func TestCertRenewLogPersistenceCapAndRedaction(t *testing.T) {
	lp, _ := setupPanel(t)
	const token = "very-secret-token-1234567890"
	const onceKey = "very-secret-once-key-1234567890"
	if _, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: token}); err != nil {
		t.Fatal(err)
	}
	oldClock := certAutoRenewClock
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.Local)
	cur := base
	certAutoRenewClock = func() time.Time { return cur }
	t.Cleanup(func() { certAutoRenewClock = oldClock })

	domain := "log.example.com"
	for i := 0; i < 25; i++ {
		cur = base.Add(time.Duration(i) * time.Minute)
		recordCertRenewAttempt(domain, certRenewSourceManual, "主站", fmt.Sprintf("第 %d 次", i), nil,
			fmt.Sprintf("output line %d", i))
	}
	snap := certAutoRenewSnapshot()
	entries := snap.Logs[domain]
	if len(entries) != certRenewLogMaxEntries {
		t.Fatalf("每个域名最多保留 %d 条，实际 %d", certRenewLogMaxEntries, len(entries))
	}
	if entries[0].Summary != "第 24 次" || entries[0].At != base.Add(24*time.Minute).Format(time.RFC3339) {
		t.Errorf("最新的记录应该在最前面: %+v", entries[0])
	}
	if entries[len(entries)-1].Summary != "第 5 次" {
		t.Errorf("最旧的一条应是第 5 次（裁掉前 5 条）: %+v", entries[len(entries)-1])
	}
	if entries[0].At < entries[1].At {
		t.Errorf("应按时间倒序（新在前）: %s < %s", entries[0].At, entries[1].At)
	}

	// 重新从磁盘读，确认真的落盘了
	snap2 := certAutoRenewSnapshot()
	if len(snap2.Logs[domain]) != certRenewLogMaxEntries {
		t.Errorf("重新读盘后条数不对: %d", len(snap2.Logs[domain]))
	}
	info, err := os.Stat(certAutoRenewFilePath())
	if err != nil {
		t.Fatalf("状态文件没落盘: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("状态文件权限应为 0600，实际 %o", info.Mode().Perm())
	}

	// 脱敏：命名凭证值、一次性凭证值、内联 CF_Token= 赋值都不能落盘
	cur = base.Add(time.Hour)
	once := &cfCreds{Kind: "global", Email: "a@b.c", Key: onceKey}
	recordCertRenewAttempt(domain, certRenewSourceAuto, "主站", "", fmt.Errorf("boom token=%s key=%s", token, onceKey),
		"CF_Token="+token+"\nCF_Key="+onceKey+"\nSAVED_CF_Token='"+token+"'\nnext line stays", once)
	snap = certAutoRenewSnapshot()
	top := snap.Logs[domain][0]
	if top.Result != certRenewResultError {
		t.Errorf("失败记录 result 应为 error: %+v", top)
	}
	blob, _ := os.ReadFile(certAutoRenewFilePath())
	raw := string(blob)
	for _, secret := range []string{token, onceKey} {
		if strings.Contains(raw, secret) {
			t.Errorf("落盘文件里出现了凭证值 %q", secret)
		}
		if strings.Contains(top.Summary, secret) || strings.Contains(top.Output, secret) {
			t.Errorf("日志条目里出现了凭证值 %q: %+v", secret, top)
		}
	}
	if !strings.Contains(top.Output, "***") || !strings.Contains(top.Output, "next line stays") {
		t.Errorf("脱敏后应保留 *** 与非敏感内容: %q", top.Output)
	}
	// 自动续期状态：失败后退避 6 小时（普通域名）
	st := snap.Status[domain]
	if st.LastAutoOK == nil || *st.LastAutoOK {
		t.Errorf("失败后 last_auto_ok 应为 false: %+v", st)
	}
	wantNext := cur.Add(certAutoRenewFailBackoff).Format(time.RFC3339)
	if st.NextRetryAt != wantNext {
		t.Errorf("失败后 next_retry_at 应为 %s，实际 %s", wantNext, st.NextRetryAt)
	}
	if st.LastAutoAt != cur.Format(time.RFC3339) || st.LastAutoErr == "" {
		t.Errorf("last_auto_at / last_auto_err 没记上: %+v", st)
	}

	// 输出截断：最多 8KB，保留末尾
	cur = base.Add(2 * time.Hour)
	big := strings.Repeat("A", 20000) + "TAIL-MARKER"
	recordCertRenewAttempt(domain, certRenewSourceManual, "主站", "大输出", nil, big)
	top = certAutoRenewSnapshot().Logs[domain][0]
	if len(top.Output) > certRenewLogMaxOutput {
		t.Errorf("输出应截断到 %d 字节内，实际 %d", certRenewLogMaxOutput, len(top.Output))
	}
	if !strings.HasSuffix(top.Output, "TAIL-MARKER") || !strings.Contains(top.Output, "前面已截断") {
		t.Errorf("截断应保留末尾并标注前面已截断: len=%d head=%q tail=%q", len(top.Output), top.Output[:20], top.Output[len(top.Output)-20:])
	}
	// 成功后续期状态：last_auto_ok（这条是手动，不覆盖自动状态）
	if got := certAutoRenewSnapshot().Status[domain]; got.LastAutoOK == nil || *got.LastAutoOK {
		t.Errorf("手动记录不应覆盖 last_auto_ok: %+v", got)
	}

	// IP 证书失败退避 2 小时
	cur = base.Add(3 * time.Hour)
	recordCertRenewAttempt("203.0.113.9", certRenewSourceAuto, "", "", fmt.Errorf("ip renew failed"), "")
	ipSt := certAutoRenewSnapshot().Status["203.0.113.9"]
	if ipSt.NextRetryAt != cur.Add(certAutoRenewIPFailBackoff).Format(time.RFC3339) {
		t.Errorf("IP 证书失败退避应为 2 小时: %+v", ipSt)
	}
	_ = lp
}

// ---- 自动续期资格 ----

func TestCertAutoRenewEligibility(t *testing.T) {
	lp, _ := setupPanel(t)
	// dns_cf 配置目录：让 certRenewPlanFor 判成 acme_dns_cf（NeedsCred=true）
	writeAcmeConfFor(t, lp, "dns.example.com", true, "Le_Webroot='dns_cf'\n")
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)

	cases := []struct {
		name       string
		item       certItem
		hasCred    bool
		nextRetry  time.Time
		disabled   bool
		wantOK     bool
		wantReason string
	}{
		{"域名 29 天：续", certItem{Domain: "a.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(29 * 24 * time.Hour))}, false, time.Time{}, false, true, ""},
		{"域名 31 天：不续", certItem{Domain: "a.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(31 * 24 * time.Hour))}, false, time.Time{}, false, false, certAutoSkipNotDue},
		{"域名整 30 天：不续", certItem{Domain: "a.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(30 * 24 * time.Hour))}, false, time.Time{}, false, false, certAutoSkipNotDue},
		{"IP 71 小时：续（不需要凭证）", certItem{Domain: "203.0.113.9", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(71 * time.Hour))}, false, time.Time{}, false, true, ""},
		{"IP 73 小时：不续", certItem{Domain: "203.0.113.9", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(73 * time.Hour))}, false, time.Time{}, false, false, certAutoSkipNotDue},
		{"自签：不续", certItem{Domain: "self.example.com", SelfSign: true, Issuer: "self.example.com", NotAfter: certItemNotAfter(now.Add(time.Hour))}, true, time.Time{}, false, false, certAutoSkipSelf},
		{"未知签发方式：不续", certItem{Domain: "unknown.example.com", Issuer: "Some Other CA", NotAfter: certItemNotAfter(now.Add(time.Hour))}, true, time.Time{}, false, false, certAutoSkipUnknown},
		{"dns_cf 缺默认凭证：跳过", certItem{Domain: "dns.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(10 * 24 * time.Hour))}, false, time.Time{}, false, false, certAutoSkipNoCred},
		{"dns_cf 有默认凭证：续", certItem{Domain: "dns.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(10 * 24 * time.Hour))}, true, time.Time{}, false, true, ""},
		{"Origin CA 10 天有凭证：续", certItem{Domain: "origin.example.com", Issuer: "CloudFlare Origin ECC Certificate Authority", NotAfter: certItemNotAfter(now.Add(10 * 24 * time.Hour))}, true, time.Time{}, false, true, ""},
		{"Origin CA 10 天缺凭证：跳过", certItem{Domain: "origin.example.com", Issuer: "CloudFlare Origin ECC Certificate Authority", NotAfter: certItemNotAfter(now.Add(10 * 24 * time.Hour))}, false, time.Time{}, false, false, certAutoSkipNoCred},
		{"Origin CA 40 天：不续", certItem{Domain: "origin.example.com", Issuer: "CloudFlare Origin ECC Certificate Authority", NotAfter: certItemNotAfter(now.Add(40 * 24 * time.Hour))}, true, time.Time{}, false, false, certAutoSkipNotDue},
		{"失败退避中：跳过", certItem{Domain: "a.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(5 * 24 * time.Hour))}, false, now.Add(time.Hour), false, false, certAutoSkipBackoff},
		{"退避已过：续", certItem{Domain: "a.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(5 * 24 * time.Hour))}, false, now.Add(-time.Hour), false, true, ""},
		{"单证书关闭：跳过", certItem{Domain: "a.example.com", Issuer: "R3", NotAfter: certItemNotAfter(now.Add(5 * 24 * time.Hour))}, false, time.Time{}, true, false, certAutoSkipDisabled},
	}
	for _, c := range cases {
		ok, reason, _ := certAutoRenewEligible(c.item, now, c.hasCred, c.nextRetry, c.disabled)
		if ok != c.wantOK || reason != c.wantReason {
			t.Errorf("%s：得到 ok=%v reason=%q，期望 ok=%v reason=%q", c.name, ok, reason, c.wantOK, c.wantReason)
		}
	}
	// NotAfter 读不出来时退回 Days
	ok, _, _ := certAutoRenewEligible(certItem{Domain: "days.example.com", Issuer: "R3", Days: 10}, now, false, time.Time{}, false)
	if !ok {
		t.Error("NotAfter 缺失时应退回 Days 判断（10 天 < 30 天 → 应续）")
	}
}

func TestCertAutoRenewEngineTable(t *testing.T) {
	cases := []struct {
		kind     string
		cron     bool
		global   bool
		disabled bool
		want     string
	}{
		{"acme", false, true, false, "builtin"},
		{"acme", true, true, false, "builtin+crontab"},
		{"acme", false, false, false, "off"},
		{"acme", true, false, false, "crontab"},
		{"acme", false, true, true, "off"},
		{"acme", true, true, true, "crontab"},
		{"origin_ca", false, true, false, "builtin"},
		{"self", true, true, false, "na"},
		{"unknown", true, true, false, "off"},
	}
	for _, c := range cases {
		if got := certAutoRenewEngine(c.kind, c.cron, c.global, c.disabled); got != c.want {
			t.Errorf("engine(%s, cron=%v, global=%v, disabled=%v)=%q，期望 %q", c.kind, c.cron, c.global, c.disabled, got, c.want)
		}
	}
}

// ---- 内置巡检循环 ----

func TestCertAutoRenewSchedulerPass(t *testing.T) {
	lp, _ := setupPanel(t)
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	writeCertExpiringFile(t, lp, "soon.example.com", now.Add(10*24*time.Hour), false, "R3", "")
	writeCertExpiringFile(t, lp, "later.example.com", now.Add(60*24*time.Hour), false, "R3", "")
	writeCertExpiringFile(t, lp, "self.example.com", now.Add(24*time.Hour), true, "", "")
	writeCertExpiringFile(t, lp, "dns.example.com", now.Add(10*24*time.Hour), false, "R3", "")
	writeAcmeConfFor(t, lp, "dns.example.com", true, "Le_Webroot='dns_cf'\n")

	var called []string
	oldFn := certAutoRenewFn
	certAutoRenewFn = func(domain string) error {
		called = append(called, domain)
		return nil
	}
	t.Cleanup(func() { certAutoRenewFn = oldFn })

	if n := runCertAutoRenewPass(now); n != 1 {
		t.Fatalf("第一轮应只尝试续期 1 张（soon.example.com），实际 %d 次: %v", n, called)
	}
	if len(called) != 1 || called[0] != "soon.example.com" {
		t.Fatalf("只应尝试 soon.example.com，实际: %v", called)
	}
	// 缺默认 CF 凭证：不报错重试，只记一条状态提示
	snap := certAutoRenewSnapshot()
	st, ok := snap.Status["dns.example.com"]
	if !ok || st.LastSkipNote != "缺默认 CF 凭证，跳过自动续期" || st.LastSkipAt == "" {
		t.Fatalf("缺凭证的 dns.example.com 应记状态提示: %+v", snap.Status)
	}
	firstSkipAt := st.LastSkipAt
	// 1 小时后仍缺凭证：24 小时内不重复记提示
	runCertAutoRenewPass(now.Add(time.Hour))
	if got := certAutoRenewSnapshot().Status["dns.example.com"].LastSkipAt; got != firstSkipAt {
		t.Errorf("24 小时冷却内不应重复写跳过提示: %s → %s", firstSkipAt, got)
	}
	// 25 小时后：重新记一次
	runCertAutoRenewPass(now.Add(25 * time.Hour))
	if got := certAutoRenewSnapshot().Status["dns.example.com"].LastSkipAt; got == firstSkipAt {
		t.Errorf("超过 24 小时应重新记跳过提示")
	}

	// 单证书关闭：不再尝试
	if err := setCertAutoRenewDomain("soon.example.com", false); err != nil {
		t.Fatal(err)
	}
	called = nil
	if n := runCertAutoRenewPass(now); n != 0 {
		t.Errorf("单证书关闭后不应尝试续期，实际 %d: %v", n, called)
	}
	items := listCerts()
	for _, it := range items {
		if it.Domain == "soon.example.com" {
			if !it.AutoRenewDisabled || it.AutoRenewEngine != "off" {
				t.Errorf("关闭的证书应标 auto_renew_disabled 且引擎为 off: %+v", it)
			}
		}
		if it.Domain == "later.example.com" && it.AutoRenewEngine != "builtin" {
			t.Errorf("未关闭的 acme 证书引擎应为 builtin: %+v", it)
		}
	}
	// 再打开：恢复尝试
	if err := setCertAutoRenewDomain("soon.example.com", true); err != nil {
		t.Fatal(err)
	}
	called = nil
	if n := runCertAutoRenewPass(now); n != 1 || len(called) != 1 {
		t.Errorf("重新开启后应再次尝试，实际 %d: %v", n, called)
	}

	// 全局关闭：一轮都不跑
	if err := setCertAutoRenewGlobal(false); err != nil {
		t.Fatal(err)
	}
	called = nil
	if n := runCertAutoRenewPass(now); n != 0 || len(called) != 0 {
		t.Errorf("全局关闭后不应尝试续期: n=%d called=%v", n, called)
	}
	if snap := certAutoRenewSnapshot(); snap.Enabled {
		t.Error("全局关闭后 snapshot.Enabled 应为 false")
	}
	if err := setCertAutoRenewGlobal(true); err != nil {
		t.Fatal(err)
	}
	if !certAutoRenewSnapshot().Enabled {
		t.Error("全局重新开启后 snapshot.Enabled 应为 true")
	}
}

// ---- 失败退避（集成：真走 renewCertWithSource + 假 acme.sh 失败） ----

func TestCertAutoRenewFailureBackoffIntegration(t *testing.T) {
	lp, _ := setupPanel(t)
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.Local)
	clock := now
	oldClock := certAutoRenewClock
	certAutoRenewClock = func() time.Time { return clock }
	t.Cleanup(func() { certAutoRenewClock = oldClock })

	domain := "bk.example.com"
	writeCertExpiringFile(t, lp, domain, now.Add(10*24*time.Hour), false, "Test CA", "")
	writeAcmeConfFor(t, lp, domain, true, "Le_Webroot='dns_cf'\n")
	// 假 acme.sh：记参数后直接失败
	home := filepath.Dir(lp.AcmeSh)
	acmeLog := filepath.Join(home, "acme.log")
	if err := os.WriteFile(lp.AcmeSh, []byte("#!/bin/bash\necho \"$@\" >> \""+acmeLog+"\"\necho boom >&2\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	setupRenewCred(t, domain)

	if n := runCertAutoRenewPass(now); n != 1 {
		t.Fatalf("第一次巡检应尝试续期 1 次，实际 %d", n)
	}
	readCalls := func() int {
		blob, _ := os.ReadFile(acmeLog)
		return strings.Count(string(blob), "--renew")
	}
	if got := readCalls(); got != 1 {
		t.Fatalf("第一次应调用 acme.sh --renew 1 次，实际 %d", got)
	}
	snap := certAutoRenewSnapshot()
	st := snap.Status[domain]
	if st.LastAutoOK == nil || *st.LastAutoOK {
		t.Fatalf("失败后 last_auto_ok 应为 false: %+v", st)
	}
	if st.NextRetryAt != now.Add(certAutoRenewFailBackoff).Format(time.RFC3339) {
		t.Errorf("失败后 next_retry_at 应为 %s，实际 %s", now.Add(certAutoRenewFailBackoff).Format(time.RFC3339), st.NextRetryAt)
	}
	if len(snap.Logs[domain]) != 1 || snap.Logs[domain][0].Source != certRenewSourceAuto || snap.Logs[domain][0].Result != certRenewResultError {
		t.Errorf("应记一条自动失败日志: %+v", snap.Logs[domain])
	}
	if snap.Logs[domain][0].CredName != "测试" {
		t.Errorf("日志应记凭证名字「测试」，实际 %q", snap.Logs[domain][0].CredName)
	}

	// 1 小时后仍在退避期：不能再调 acme.sh（免得撞 Let's Encrypt 限速）
	clock = now.Add(time.Hour)
	if n := runCertAutoRenewPass(now.Add(time.Hour)); n != 0 {
		t.Errorf("退避期内不应重试，实际尝试 %d", n)
	}
	if got := readCalls(); got != 1 {
		t.Errorf("退避期内 acme.sh 不应被再次调用，实际 %d 次", got)
	}
	// 7 小时后退避结束：再试一次
	clock = now.Add(7 * time.Hour)
	if n := runCertAutoRenewPass(now.Add(7 * time.Hour)); n != 1 {
		t.Errorf("退避结束后应再试，实际尝试 %d", n)
	}
	if got := readCalls(); got != 2 {
		t.Errorf("退避结束后应再调 acme.sh 一次（共 2 次），实际 %d", got)
	}
	if entries := certAutoRenewSnapshot().Logs[domain]; len(entries) != 2 || entries[0].At != now.Add(7*time.Hour).Format(time.RFC3339) {
		t.Errorf("两次尝试都应记日志且新的在前: %+v", entries)
	}
	// 手动续期失败也记日志（source=manual）
	clock = now.Add(8 * time.Hour)
	if _, _, _, err := renewCert(domain, ""); err == nil {
		t.Fatal("假 acme.sh 失败时手动续期应报错")
	}
	entries := certAutoRenewSnapshot().Logs[domain]
	if len(entries) != 3 || entries[0].Source != certRenewSourceManual || entries[0].Result != certRenewResultError {
		t.Errorf("手动续期失败也应记日志: %+v", entries)
	}
}

func TestCertRenewManualSuccessRecordsLog(t *testing.T) {
	lp, _ := setupPanel(t)
	domain := "manual.example.com"
	certPEM, keyPEM := makeCAIssuedCert(t, domain, "Test CA")
	writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
		t.Fatal(err)
	}
	writeAcmeConfFor(t, lp, domain, false, "Le_Webroot='dns_cf'\n")
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	setupRenewCred(t, domain)

	item, _, _, err := renewCert(domain, "")
	if err != nil {
		t.Fatalf("续期失败: %v", err)
	}
	entries := certAutoRenewSnapshot().Logs[domain]
	if len(entries) != 1 {
		t.Fatalf("手动续期成功应记 1 条日志，实际 %d", len(entries))
	}
	e := entries[0]
	if e.Source != certRenewSourceManual || e.Result != certRenewResultOK || e.CredName != "测试" {
		t.Errorf("手动成功日志字段不对: %+v", e)
	}
	if !strings.Contains(e.Summary, "续期成功") || !strings.Contains(e.Output, "--renew") {
		t.Errorf("日志摘要 / 输出不对: %+v", e)
	}
	if item == nil || item.NotAfter == "" {
		t.Errorf("续期后证书信息不对: %+v", item)
	}
}

// ---- 并发互斥 ----

func TestCertRenewConcurrentGuard(t *testing.T) {
	lp, _ := setupPanel(t)
	domain := "gw.example.com"
	writeCertExpiringFile(t, lp, domain, time.Now().Add(5*24*time.Hour), true, "", "")
	release, ok := acquireCertRenew(domain)
	if !ok {
		t.Fatal("第一次拿锁应该成功")
	}
	if _, _, _, err := renewCert(domain, ""); err == nil || !strings.Contains(err.Error(), "正在续期") {
		t.Errorf("同一域名正在续期时应拒绝并发第二次: %v", err)
	}
	release()
	// 释放后可以继续（自签证书手动续期应成功）
	if _, _, _, err := renewCert(domain, ""); err != nil {
		t.Errorf("锁释放后应能续期: %v", err)
	}
}

// ---- deleteCertWith 的 --ecc 修复 ----

func TestDeleteCertUsesECC(t *testing.T) {
	setupAcme := func(t *testing.T, lp panelLayout) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(lp.AcmeSh), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(lp.AcmeSh, []byte("#!/bin/bash\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("ECC 配置目录", func(t *testing.T) {
		lp, fake := setupPanel(t)
		setupAcme(t, lp)
		domain := "eccfree.example.com"
		writeCertExpiringFile(t, lp, domain, time.Now().Add(30*24*time.Hour), false, "Test CA", "")
		home := filepath.Dir(lp.AcmeSh)
		if err := os.MkdirAll(filepath.Join(home, domain+"_ecc"), 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := deleteCert(domain, false); err != nil {
			t.Fatalf("删除失败: %v", err)
		}
		want := lp.AcmeSh + " --remove -d " + domain + " --ecc"
		if !fake.has(want) {
			t.Errorf("ECC 证书删除应带 --ecc（%q），实际调用: %v", want, fake.calls)
		}
	})

	t.Run("RSA 配置目录不带 --ecc", func(t *testing.T) {
		lp, fake := setupPanel(t)
		setupAcme(t, lp)
		domain := "rsafree.example.com"
		// 用 RSA 密钥的证书 + RSA 配置目录
		writeTestRSAOrECCert(t, lp, domain, false)
		home := filepath.Dir(lp.AcmeSh)
		if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := deleteCert(domain, false); err != nil {
			t.Fatalf("删除失败: %v", err)
		}
		want := lp.AcmeSh + " --remove -d " + domain
		if !fake.has(want) {
			t.Errorf("RSA 证书删除应调用 %q，实际: %v", want, fake.calls)
		}
		for _, c := range fake.calls {
			if strings.Contains(c, "--remove") && strings.Contains(c, " --ecc") {
				t.Errorf("RSA 配置目录不应带 --ecc: %v", fake.calls)
			}
		}
	})

	t.Run("没有 acme 配置目录时按证书密钥类型回退", func(t *testing.T) {
		lp, fake := setupPanel(t)
		setupAcme(t, lp)
		domain := "noacmedir.example.com"
		// 不建 acme 配置目录；证书密钥是 ECC → 仍应带 --ecc
		writeCertExpiringFile(t, lp, domain, time.Now().Add(30*24*time.Hour), false, "Test CA", "")
		if _, err := deleteCert(domain, false); err != nil {
			t.Fatalf("删除失败: %v", err)
		}
		want := lp.AcmeSh + " --remove -d " + domain + " --ecc"
		if !fake.has(want) {
			t.Errorf("没有 acme 配置目录时 ECC 证书也应按 KeyEC 带 --ecc，实际: %v", fake.calls)
		}
	})
}

// writeTestRSAOrECCert 写一张指定密钥类型的测试证书（RSA 时用 RSA 密钥生成，KeyEC=false）。
func rsaGenerateKeyForTest() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

func writeTestRSAOrECCert(t *testing.T, lp panelLayout, domain string, ec bool) {
	t.Helper()
	// 用 ECDSA 证书也行，但要 RSA 判定：这里直接生成 RSA 密钥证书。
	key, err := rsaGenerateKeyForTest()
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	var der []byte
	var keyPEM []byte
	if ec {
		ek, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &ek.PublicKey, ek)
		if err != nil {
			t.Fatal(err)
		}
		kd, _ := x509.MarshalECPrivateKey(ek)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	} else {
		der, err = x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	}
	writeTestCertDir(t, lp, domain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM)
}

// ---- cert_port80 的 nft 回退：没有 script_input 链时往 input 链最前面插临时放行 - assembled ----

func TestPort80ScriptNFTInputChainFallback(t *testing.T) {
	e := setupFakePort80Env(t)
	if err := os.WriteFile(e.nftInput, []byte("table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n  }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.nftInputA, []byte("table inet filter {\n  chain input {\n    tcp dport 80 accept comment \"FanoutTemp80\" # handle 9\n  }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_NFT_NO_SCRIPT_INPUT", "1")
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}
	out, err := runPort80Script(t, port80ReleasePath())
	if err != nil {
		t.Fatalf("release 失败: %v\n%s", err, out)
	}
	calls := e.calls(t)
	if countContaining(calls, "nft insert rule inet filter input tcp dport 80 accept comment FanoutTemp80") != 1 {
		t.Errorf("script_input 链不可用时应往 input 链最前面插入临时放行，实际: %v", calls)
	}
	if st := strings.TrimSpace(readTestFileString(t, port80FirewallStatePath())); st != "nft" {
		t.Errorf("应记录 nft，实际 %q", st)
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatalf("restore 失败: %v", err)
	}
	calls = e.calls(t)
	if countContaining(calls, "nft delete rule inet filter input handle 9") != 1 {
		t.Errorf("restore 应删掉 input 链里的 nft 临时规则，实际: %v", calls)
	}
	if pathExists(port80FirewallStatePath()) {
		t.Error("restore 后应清理防火墙状态文件")
	}
}

// ---- certReloadCmd 的 nginx -t 护栏 ----

func TestCertReloadCmdNginxTestGuard(t *testing.T) {
	if !strings.Contains(certReloadCmd, "nginx -t >/dev/null 2>&1 && (systemctl reload nginx") {
		t.Errorf("certReloadCmd 应在 reload nginx 前先跑 nginx -t 护栏: %s", certReloadCmd)
	}
	if strings.Index(certReloadCmd, "nginx -t") > strings.Index(certReloadCmd, "reload nginx") {
		t.Errorf("nginx -t 必须在 reload nginx 之前: %s", certReloadCmd)
	}
	if !strings.Contains(certReloadCmd, "reload sing-box") {
		t.Errorf("certReloadCmd 仍应重载 sing-box: %s", certReloadCmd)
	}
	args := buildAcmeInstallArgs(&certItem{Domain: "x.example.com"}, true, certRenewPlan{Kind: renewKindAcmeWebroot}, "", "")
	joined := strings.Join(args, "\x00")
	if !strings.Contains(joined, "--reloadcmd\x00"+certReloadCmd) {
		t.Errorf("--installcert 应使用带护栏的 certReloadCmd: %v", args)
	}
}

// ---- HTTP 接口 ----

func TestCertAutoRenewAPI(t *testing.T) {
	lp, _ := setupPanel(t)
	domain := "api.example.com"
	writeCertExpiringFile(t, lp, domain, time.Now().Add(20*24*time.Hour), false, "R3", "")
	recordCertRenewAttempt(domain, certRenewSourceAuto, "主站", "续期成功", nil, "ok log")
	mux := newAdminMux()

	// GET /api/certs 顶层带 auto_renew 总览，证书本身带 auto_renew_engine
	code, out := callAPI(t, mux, http.MethodGet, "/api/certs", "")
	if code != 200 {
		t.Fatalf("GET /api/certs 状态码 %d", code)
	}
	auto, _ := out["auto_renew"].(map[string]any)
	if auto == nil || auto["enabled"] != true {
		t.Fatalf("GET /api/certs 应带 auto_renew.enabled=true: %+v", out["auto_renew"])
	}
	if auto["domain_days"] != float64(certAutoThresholdDomainDays) || auto["ip_hours"] != float64(certAutoThresholdIPHours) {
		t.Errorf("auto_renew 阈值字段不对: %+v", auto)
	}
	certs, _ := out["certs"].([]any)
	if len(certs) != 1 {
		t.Fatalf("应有 1 张证书: %+v", certs)
	}
	cm, _ := certs[0].(map[string]any)
	if cm["auto_renew_engine"] != "builtin" || cm["auto_renew_disabled"] != nil {
		t.Errorf("证书应带 auto_renew_engine=builtin 且未关闭: %+v", cm)
	}
	if cm["last_auto_at"] == nil || cm["last_auto_ok"] != true {
		t.Errorf("证书应带最近一次自动结果: %+v", cm)
	}

	// 单证书关闭
	code, out = callAPI(t, mux, http.MethodPost, "/api/certs/auto-renew", `{"domain":"api.example.com","enabled":false}`)
	if code != 200 || out["error"] != nil || out["enabled"] != false {
		t.Fatalf("单证书关闭失败: %d %+v", code, out)
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/certs", "")
	auto, _ = out["auto_renew"].(map[string]any)
	if fmt.Sprint(auto["disabled_domains"]) != "[api.example.com]" {
		t.Errorf("disabled_domains 应包含 api.example.com: %+v", auto)
	}
	certs, _ = out["certs"].([]any)
	cm, _ = certs[0].(map[string]any)
	if cm["auto_renew_disabled"] != true || cm["auto_renew_engine"] != "off" {
		t.Errorf("关闭后证书字段不对: %+v", cm)
	}

	// 续期日志接口
	code, out = callAPI(t, mux, http.MethodGet, "/api/certs/renew-log?domain=api.example.com", "")
	if code != 200 || out["error"] != nil {
		t.Fatalf("查续期日志失败: %d %+v", code, out)
	}
	if out["domain"] != "api.example.com" {
		t.Errorf("domain 字段不对: %+v", out)
	}
	entries, _ := out["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("应有 1 条续期日志: %+v", out)
	}
	e0, _ := entries[0].(map[string]any)
	if e0["result"] != "ok" || e0["source"] != "auto" || e0["cred_name"] != "主站" {
		t.Errorf("日志条目字段不对: %+v", e0)
	}
	if out["enabled"] != false || out["disabled"] != true || out["global_enabled"] != true {
		t.Errorf("日志接口的开关状态字段不对: %+v", out)
	}
	if out["last_auto_ok"] != true || out["last_auto_at"] == nil {
		t.Errorf("日志接口应带最近自动状态: %+v", out)
	}
	// 没有日志的域名返回空数组不是 null
	code, out = callAPI(t, mux, http.MethodGet, "/api/certs/renew-log?domain=none.example.com", "")
	if code != 200 {
		t.Fatalf("无日志域名状态码 %d", code)
	}
	if arr, ok := out["entries"].([]any); !ok || len(arr) != 0 {
		t.Errorf("没有日志时应返回空数组: %+v", out["entries"])
	}
	// 参数校验
	if code, _ := callAPI(t, mux, http.MethodGet, "/api/certs/renew-log", ""); code != 400 {
		t.Errorf("缺 domain 应 400，实际 %d", code)
	}
	if code, _ := callAPI(t, mux, http.MethodGet, "/api/certs/renew-log?domain=..%2Fevil", ""); code != 400 {
		t.Errorf("非法域名应 400，实际 %d", code)
	}
	if code, _ := callAPI(t, mux, http.MethodPost, "/api/certs/auto-renew", `{"domain":"api.example.com"}`); code != 400 {
		t.Errorf("缺 enabled 应 400，实际 %d", code)
	}
	// 全局关闭 / 开启
	code, out = callAPI(t, mux, http.MethodPost, "/api/certs/auto-renew", `{"enabled":false}`)
	if code != 200 || out["error"] != nil || out["enabled"] != false {
		t.Fatalf("全局关闭失败: %d %+v", code, out)
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/certs", "")
	auto, _ = out["auto_renew"].(map[string]any)
	if auto["enabled"] != false {
		t.Errorf("全局关闭后 auto_renew.enabled 应为 false: %+v", auto)
	}
	code, out = callAPI(t, mux, http.MethodPost, "/api/certs/auto-renew", `{"enabled":true}`)
	if code != 200 || out["enabled"] != true {
		t.Fatalf("全局开启失败: %d %+v", code, out)
	}
	// 重新打开单证书
	code, out = callAPI(t, mux, http.MethodPost, "/api/certs/auto-renew", `{"domain":"api.example.com","enabled":true}`)
	if code != 200 || out["enabled"] != true {
		t.Fatalf("单证书开启失败: %d %+v", code, out)
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/certs/renew-log?domain=api.example.com", "")
	if out["disabled"] != false || out["enabled"] != true {
		t.Errorf("重新开启后日志接口状态不对: %+v", out)
	}
}

// 80 端口释放/恢复脚本：只看 TCP 监听（UDP 80 上的 hy2 等不该被停），
// 面板自己与 docker-proxy 受保护不停不杀，不再用 fuser -k 无差别清场。
func TestPort80ScriptsProtectPanelAndDocker(t *testing.T) {
	for name, s := range map[string]string{"release": release80Script, "restore": restore80Script} {
		if strings.Contains(s, "ss -tulpn") {
			t.Errorf("%s 脚本不该把 UDP 80 也算进占用", name)
		}
		if !strings.Contains(s, "pid_protected()") || !strings.Contains(s, "killable_pids()") {
			t.Errorf("%s 脚本缺少受保护进程过滤", name)
		}
		if strings.Contains(s, "fuser -k") {
			t.Errorf("%s 脚本不该再 fuser -k 无差别杀 80 端口", name)
		}
		if !strings.Contains(s, "docker-proxy") || !strings.Contains(s, "fanout|fanout-agent|docker-proxy") {
			t.Errorf("%s 脚本应保护 fanout 与 docker-proxy", name)
		}
	}
	if !strings.Contains(release80Script, "fanout|fanout.service|fanout-agent|fanout-agent.service) return 0 ;;") {
		t.Error("service_ignored 应跳过 fanout 自身服务")
	}
}
