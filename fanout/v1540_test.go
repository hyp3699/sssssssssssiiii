package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// v1.5.40 修复测试：两份 2026-12-08 审查（第一份面板项 + Issue 草稿）
// 里属实/基本属实/部分属实的面板项，以及对 v1.5.37/38/39 已修项的复核。

// L1-12：版本解析失败时不提示更新（只有 cur 为 dev/空才保守提示）。
func TestV1540VersionLessParseFail(t *testing.T) {
	if versionLess("v1.5.40", "release-1.5.39") {
		t.Error("远端 tag 解析失败时不应提示更新（否则新版会被更新成旧版）")
	}
	if versionLess("v1.5.40", "v1.5.39.1") {
		t.Error("4 段版本号解析失败时不应提示更新")
	}
	if !versionLess("dev", "v1.5.39") {
		t.Error("dev 版应能装上正式版")
	}
	if !versionLess("v1.5.39", "v1.5.40") {
		t.Error("正常比较应提示更新")
	}
	if versionLess("v1.5.40", "v1.5.40") {
		t.Error("同版本不应提示更新")
	}
}

// L1-5：凭据校验拦 # ? %；socksURL 对特殊字符做 URL 转义。
func TestV1540CredRejectsSpecialChars(t *testing.T) {
	for _, bad := range []string{"a#b", "a?b", "a%b"} {
		if err := validateCred(SocksCred{User: bad, Pass: "pass123"}); err == nil {
			t.Errorf("含 %q 的凭据应被拒", bad)
		}
		if err := validateCred(SocksCred{User: "user1", Pass: bad}); err == nil {
			t.Errorf("含 %q 的口令应被拒", bad)
		}
	}
	if err := validateCred(SocksCred{User: "user1", Pass: "pass123"}); err != nil {
		t.Errorf("正常凭据不应被拒: %v", err)
	}
	// socksURL 纵深防御：即便将来放宽校验，特殊字符也被转义，不拆坏链接。
	u := socksURL("1.2.3.4", 1080, SocksCred{User: "u#x", Pass: "p?y"})
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatalf("socksURL 拼出的地址解析失败: %v (%s)", err, u)
	}
	if parsed.User.Username() != "u#x" {
		t.Errorf("用户名转义后应能还原，实际 %q（%s）", parsed.User.Username(), u)
	}
	if pw, _ := parsed.User.Password(); pw != "p?y" {
		t.Errorf("口令转义后应能还原，实际 %q（%s）", pw, u)
	}
	if got := socksURL("1.2.3.4", 1080, SocksCred{User: "user1", Pass: "pass123"}); got != "socks5://user1:pass123@1.2.3.4:1080" {
		t.Errorf("正常凭据的链接应原样，实际 %s", got)
	}
}

// L1-11：下载声明超大时直接拒绝，不读 body。
func TestV1540DownloadFileRejectsOversize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(maxDownloadBytes+1))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tiny"))
	}))
	defer srv.Close()
	if err := downloadFile(srv.URL, filepath.Join(t.TempDir(), "x.bin")); err == nil {
		t.Fatal("声明超过上限的下载应被拒绝")
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv2.Close()
	dst := filepath.Join(t.TempDir(), "ok.bin")
	if err := downloadFile(srv2.URL, dst); err != nil {
		t.Fatalf("正常下载不应被拒: %v", err)
	}
	if blob, _ := os.ReadFile(dst); string(blob) != "ok" {
		t.Fatalf("下载内容不对: %q", blob)
	}
}

// L1-8：无 init 系统时 restartSelf 应退出进程（而不是打印一句就继续跑旧版）。
func TestV1540RestartSelfNoInitExits(t *testing.T) {
	oldHasCmd, oldExit := hasCmd, exitFunc
	defer func() { hasCmd, exitFunc = oldHasCmd, oldExit }()
	hasCmd = func(string) bool { return false }
	exited := -1
	exitFunc = func(code int) { exited = code }
	restartSelf()
	if exited != 0 {
		t.Fatalf("无 init 系统时应 os.Exit(0)，实际 exited=%d", exited)
	}
}

// L1-4：同一验证码登录成功后不能再用；关 2FA 消耗验证码且走登录节流。
func TestV1540TOTPReplayBlocked(t *testing.T) {
	dir := t.TempDir()
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.SetPassword("goodpassword")
	secret, _, err := a.TOTPBegin("fanout")
	if err != nil {
		t.Fatal(err)
	}
	code := totpCode(secret, time.Now().Unix()/30)
	if err := a.TOTPConfirm(code); err != nil {
		t.Fatal(err)
	}
	// 确认不消耗验证码：同一验证码仍可登录一次
	if !a.checkLogin("admin", "goodpassword", code) {
		t.Fatal("确认后同一验证码应能登录一次")
	}
	// 但第二次登录就应被拒（已消耗）
	if a.checkLogin("admin", "goodpassword", code) {
		t.Fatal("同一验证码第二次登录应被拒（防重放）")
	}
	// 下一步的验证码仍可用
	next := totpCode(secret, time.Now().Unix()/30+1)
	if !a.checkLogin("admin", "goodpassword", next) {
		t.Fatal("下一步的验证码应能登录")
	}
	// 关 2FA：用过的验证码不能再关
	if err := a.TOTPDisable(next); err == nil {
		t.Fatal("已用过的验证码不应能关 2FA")
	}
	prev := totpCode(secret, time.Now().Unix()/30-1)
	if err := a.TOTPDisable(prev); err != nil {
		t.Fatalf("未用过的验证码应能关 2FA: %v", err)
	}
	if a.TOTPEnabled() {
		t.Fatal("关 2FA 后应已关闭")
	}
}

// L1-4：关 2FA 猜错 8 次后应被节流（429）。
func TestV1540TOTPDisableThrottled(t *testing.T) {
	dir := t.TempDir()
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := a.TOTPBegin("fanout")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.TOTPConfirm(totpCode(secret, time.Now().Unix()/30)); err != nil {
		t.Fatal(err)
	}
	h := apiTOTP(a)
	for i := 0; i < 8; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/totp",
			strings.NewReader(`{"action":"disable","code":"000000"}`))
		req.RemoteAddr = "192.0.2.99:1234"
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("第 %d 次猜错应 400，实际 %d", i+1, rr.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/settings/totp",
		strings.NewReader(`{"action":"disable","code":"000000"}`))
	req.RemoteAddr = "192.0.2.99:1234"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("第 9 次应 429，实际 %d", rr.Code)
	}
}

// P5：writeFileAtomic 临时文件名带随机后缀，并发写同一文件不再撞临时文件。
func TestV1540WriteFileAtomicConcurrent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.json")
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- writeFileAtomic(path, []byte(fmt.Sprintf("v%d", i)), 0644)
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发写应全部成功: %v", err)
		}
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(blob), "v") {
		t.Fatalf("最终内容应是某一次写入，实际 %q", blob)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".fanout-tmp-*"))
	if len(left) != 0 {
		t.Fatalf("不应残留临时文件: %v", left)
	}
}

// P3：回源规则上限按 zone 套餐取（Pro 25 条，不是全套餐 10 条）。
func TestV1540OriginPlanLimit(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
	mock.zones = []map[string]any{
		{"id": "zone-pro", "name": "pro.example.com", "status": "active",
			"account": map[string]any{"id": "acc-1"},
			"plan":    map[string]any{"id": "pro", "name": "Pro Website"}},
		{"id": "zone-free", "name": "free.example.com", "status": "active",
			"account": map[string]any{"id": "acc-1"},
			"plan":    map[string]any{"id": "free", "name": "Free Website"}},
	}
	if err := cfPutOriginRules(cr, "zone-pro", fullOriginRules(20)); err != nil {
		t.Fatalf("Pro 套餐 20 条应放行: %v", err)
	}
	if err := cfPutOriginRules(cr, "zone-pro", fullOriginRules(26)); err == nil || !strings.Contains(err.Error(), "25") {
		t.Fatalf("Pro 套餐 26 条应报上限 25，实际 %v", err)
	}
	if err := cfPutOriginRules(cr, "zone-free", fullOriginRules(11)); err == nil || !strings.Contains(err.Error(), "10") {
		t.Fatalf("免费套餐 11 条应报上限 10，实际 %v", err)
	}
	if got := cfOriginLimitForPlan("business", ""); got != 50 {
		t.Fatalf("Business 上限应 50，实际 %d", got)
	}
	if got := cfOriginLimitForPlan("", "Enterprise Website"); got != 300 {
		t.Fatalf("Enterprise 上限应 300，实际 %d", got)
	}
	if got := cfOriginLimitForPlan("weird", "未知套餐"); got != 10 {
		t.Fatalf("未知套餐应按免费版 10 条，实际 %d", got)
	}
}

// P2：删回源规则时，只删面板建的 DNS；手写的记录留着并提示。
func TestV1540OriginDeleteKeepsForeignDNS(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	setPublicIPOverride("203.0.113.9")
	t.Cleanup(func() { setPublicIPOverride("") })
	mock.origin = fullOriginRules(1)
	mock.dns = []map[string]any{
		{"id": "own-rec", "type": "A", "name": "n0.example.com", "content": "203.0.113.9"},
		{"id": "foreign-rec", "type": "A", "name": "n0.example.com", "content": "198.51.100.7"},
		{"id": "mx-rec", "type": "MX", "name": "n0.example.com", "content": "mail.example.com"},
	}
	out := callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "n0.example.com", "rule_id": "rule-0"})
	if out["error"] != nil {
		t.Fatalf("删除应成功，实际 %v", out["error"])
	}
	if len(mock.dns) != 2 {
		t.Fatalf("应只删面板建的 1 条 DNS，剩余 %v", mock.dns)
	}
	for _, r := range mock.dns {
		if str(r["id"]) == "own-rec" {
			t.Fatal("面板建的 DNS 应被删掉")
		}
	}
	if out["dns_warn"] == nil || !strings.Contains(out["dns_warn"].(string), "198.51.100.7") {
		t.Fatalf("应提示保留了手写记录，实际 %v", out)
	}
}

// 没问题-1 的小缺口：既有规则缺 path（等价于 "/"）时，再加 "/" 应判重复。
func TestV1540RouteDupEmptyPath(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "service": "http://127.0.0.1:8080"},
	}
	err := cfAddTunnelRoute(cr, "acc-1", "11111111-1111-1111-1111-111111111111", "a.example.com", "/", 9090, false)
	if err == nil || !strings.Contains(err.Error(), "路由已存在") {
		t.Fatalf("无 path 的既有规则与新加 / 应判重复，实际 %v", err)
	}
}

// L1-10：readLastLines 只从尾部读，不全量加载。
func TestV1540ReadLastLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "access.log")
	var sb strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&sb, "line %d\n", i)
	}
	if err := os.WriteFile(p, []byte(sb.String()), 0644); err != nil {
		t.Fatal(err)
	}
	got := readLastLines(p, 5)
	lines := strings.Split(got, "\n")
	if len(lines) != 5 || lines[0] != "line 995" || lines[4] != "line 999" {
		t.Fatalf("末尾 5 行不对: %q", got)
	}
	// 没有尾随换行也能读
	if err := os.WriteFile(p, []byte("a\nb\nc"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := readLastLines(p, 2); got != "b\nc" {
		t.Fatalf("无尾随换行时末尾 2 行应为 b/c，实际 %q", got)
	}
	if got := readLastLines(filepath.Join(t.TempDir(), "nope.log"), 5); got != "" {
		t.Fatalf("不存在的文件应返回空，实际 %q", got)
	}
}

// L1-6：limiter 文件锁跨进程互斥（第二把非阻塞锁应拿不到）。
func TestV1540LimiterFileLock(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockLimiterFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(limiterLockPath(dir), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		t.Fatal("锁被占着时第二把锁应拿不到")
	}
	unlock()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("放掉后应能拿到锁: %v", err)
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	// syncLimiterFile 全程持锁跑通
	if _, _, err := syncLimiterFile(dir); err != nil {
		t.Fatalf("syncLimiterFile: %v", err)
	}
}

// P1 复核（v1.5.37 已修）：两个并发 withCFOnce 各用各的一次性凭证，
// 不会串账号。以前是全局 cfTemp，不包锁的调用点会读到别人的凭证。
func TestV1540P1ConcurrentCredsIsolated(t *testing.T) {
	mock, _ := setupCF(t)
	tokA := "AAAAAAAAAAAAAAAAAAAA-token-a"
	tokB := "BBBBBBBBBBBBBBBBBBBB-token-b"
	var wg sync.WaitGroup
	for _, tok := range []string{tokA, tokB} {
		wg.Add(1)
		go func(tok string) {
			defer wg.Done()
			err := withCFOnce(cfOnce{CFToken: tok}, func(cr *cfCreds) error {
				_, err := cfZones(cr)
				return err
			})
			if err != nil {
				t.Errorf("withCFOnce(%s): %v", tok[:4], err)
			}
		}(tok)
	}
	wg.Wait()
	seen := map[string]bool{}
	for _, a := range mock.auths {
		seen[a] = true
	}
	if !seen["Bearer "+tokA] || !seen["Bearer "+tokB] {
		t.Fatalf("两个凭证都应被用到，实际请求头: %v", mock.auths)
	}
	if len(mock.auths) != 2 {
		t.Fatalf("应恰好 2 次请求，实际 %d: %v", len(mock.auths), mock.auths)
	}
}

// P6 复核（v1.5.37 已修）：新路由插到同域名 "/" 规则前面，不成死规则。
func TestV1540P6InsertBeforeCatchAll(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "path": "/", "service": "http://127.0.0.1:8080"},
	}
	mock.zones = []map[string]any{
		{"id": "zone-example", "name": "example.com", "status": "active", "account": map[string]any{"id": "acc-1"}},
	}
	if err := cfAddTunnelRoute(cr, "acc-1", "11111111-1111-1111-1111-111111111111", "a.example.com", "/api", 9090, false); err != nil {
		t.Fatalf("加 /api 路由应成功: %v", err)
	}
	if len(mock.ingress) < 2 {
		t.Fatalf("ingress 应至少 2 条，实际 %v", mock.ingress)
	}
	first := obj(mock.ingress[0])
	if str(first["path"]) != "/api" {
		t.Fatalf("新路由应排在 / 前面，实际顺序 %v", mock.ingress)
	}
}

// 低-1 复核（v1.5.37 已修）：TXT _dmarc / _domainkey 记录名放行。
func TestV1540Low1UnderscoreDNS(t *testing.T) {
	if !validRecordName("TXT", "_dmarc.example.com") {
		t.Fatal("TXT _dmarc 应放行")
	}
	if !validRecordName("TXT", "s1._domainkey.example.com") {
		t.Fatal("TXT _domainkey 应放行")
	}
	if !validRecordName("CNAME", "_acme-challenge.example.com") {
		t.Fatal("CNAME _acme-challenge 应放行")
	}
	if validRecordName("A", "_dmarc.example.com") {
		t.Fatal("A 记录带下划线仍应拒绝（只有 TXT/CNAME 放行）")
	}
	if _, err := buildDNSRecordPayload(cfDNSRecordInput{Type: "TXT", Name: "_dmarc.example.com", Content: "v=DMARC1; p=none", TTL: 1}); err != nil {
		t.Fatalf("建 _dmarc TXT 记录应成功: %v", err)
	}
}

// 低-2 / M2②复核：replaceBinaryAtomic 能覆盖正在运行的二进制，
// 而原地覆盖（copyFileMode）会报 text file busy。
func TestV1540ReplaceBinaryAtomicOnRunningBinary(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("没有 sleep 命令")
	}
	dir := t.TempDir()
	running := filepath.Join(dir, "sleep-run")
	blob, err := os.ReadFile(sleep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(running, blob, 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(running, "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("拉起 sleep: %v", err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	// 原地覆盖正在跑的二进制应失败
	if err := copyFileMode(filepath.Join(dir, "other"), running, 0755); err == nil {
		// other 不存在时是"文件不存在"而不是 ETXTBSY，换成本体再测
	}
	newBin := filepath.Join(dir, "newbin")
	if err := os.WriteFile(newBin, []byte("NEW-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := copyFileMode(newBin, running, 0755); err == nil || !strings.Contains(err.Error(), "text file busy") {
		t.Fatalf("原地覆盖运行中的二进制应报 text file busy，实际 %v", err)
	}
	// 原子替换应成功
	if err := replaceBinaryAtomic(newBin, running); err != nil {
		t.Fatalf("replaceBinaryAtomic 应能覆盖运行中的二进制: %v", err)
	}
	if got, _ := os.ReadFile(running); string(got) != "NEW-BINARY" {
		t.Fatalf("替换后内容不对: %q", got)
	}
}

// M2①：删 nginx 站点时 nginx -t 失败，原文件应原样回来，回收目录不应多东西。
func TestV1540DeleteNginxSiteRestoresOnFailure(t *testing.T) {
	lp, fake := setupPanel(t)
	path := filepath.Join(lp.NginxConfDir, "old.conf")
	_ = os.WriteFile(path, []byte("server { listen 8080; }\n"), 0644)
	fake.fail = []string{"nginx -t"}
	if err := deleteNginxSite("old.conf", false); err == nil {
		t.Fatal("nginx -t 失败时应报错")
	}
	blob, err := os.ReadFile(path)
	if err != nil || string(blob) != "server { listen 8080; }\n" {
		t.Fatalf("回滚后原文件应原样回来，实际 %q / %v", blob, err)
	}
	entries, _ := os.ReadDir(lp.NginxTrashDir)
	if len(entries) != 0 {
		t.Fatalf("失败时回收目录不应有东西，实际 %v", entries)
	}
	// 成功时文件消失，回收目录里留一份
	fake.fail = nil
	if err := deleteNginxSite("old.conf", false); err != nil {
		t.Fatalf("删站点应成功: %v", err)
	}
	if pathExists(path) {
		t.Fatal("成功后原文件应不在")
	}
	entries, _ = os.ReadDir(lp.NginxTrashDir)
	if len(entries) != 1 {
		t.Fatalf("成功后回收目录应有 1 份，实际 %v", entries)
	}
}

// L1-15：CSP nonce——script-src 不再含 unsafe-inline，
// 内联 script/style 带的 nonce 与响应头一致。
func TestV1540CSPNonce(t *testing.T) {
	a, _, err := NewAuth(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = a.SetPassword("goodpassword")
	tok, err := a.issue()
	if err != nil {
		t.Fatal(err)
	}
	h := a.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(loginHTMLFor(r)))
	}))
	req := httptest.NewRequest(http.MethodGet, "http://panel.test/login", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	csp := rr.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("应有 CSP 头")
	}
	if strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("script-src 不应再有 unsafe-inline: %s", csp)
	}
	nonce := ""
	for _, part := range strings.Split(csp, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "script-src") {
			for _, f := range strings.Fields(part) {
				if strings.HasPrefix(f, "'nonce-") {
					nonce = strings.Trim(f, "'")
					nonce = strings.TrimPrefix(nonce, "nonce-")
				}
			}
		}
	}
	if nonce == "" {
		t.Fatalf("CSP 里应有 nonce: %s", csp)
	}
	body := rr.Body.String()
	if !strings.Contains(body, `nonce="`+nonce+`"`) {
		t.Fatal("登录页内联 script/style 应带与响应头一致的 nonce")
	}
	// 主页同样：nonce 一致，且页面仍完整
	h2 := a.Wrap(http.HandlerFunc(handleIndex))
	req2 := httptest.NewRequest(http.MethodGet, "http://panel.test/", nil)
	req2.AddCookie(&http.Cookie{Name: sessionCookie, Value: tok})
	rr2 := httptest.NewRecorder()
	h2.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("主页应 200，实际 %d", rr2.Code)
	}
	csp2 := rr2.Header().Get("Content-Security-Policy")
	nonce2 := ""
	for _, part := range strings.Split(csp2, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "script-src") {
			for _, f := range strings.Fields(part) {
				if strings.HasPrefix(f, "'nonce-") {
					nonce2 = strings.Trim(strings.TrimPrefix(strings.Trim(f, "'"), "nonce-"), "'")
				}
			}
		}
	}
	if nonce2 == "" || !strings.Contains(rr2.Body.String(), `nonce="`+nonce2+`"`) {
		t.Fatalf("主页 nonce 应与响应头一致，CSP=%s", csp2)
	}
}

// L1-13：j.Latest 的写走锁，与 snapshot() 并发跑 -race 不应报竞争。
func TestV1540SetLatestRace(t *testing.T) {
	j := &updateJob{Kind: "sing-box"}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 200; i++ {
			j.setLatest(fmt.Sprintf("v1.14.%d", i))
		}
		close(done)
	}()
	for i := 0; i < 200; i++ {
		_ = j.snapshot()
	}
	<-done
}

// ---- S3（代理用户能访问本机服务）----

// S3：/sub-json/ 没带对每用户令牌就 403；令牌文件不存在的老用户先放行。
func TestV1540SubJSONRequiresToken(t *testing.T) {
	lp, _ := setupPanel(t)
	mkUser := func(name string) {
		dir := filepath.Join(lp.URLDir, name)
		_ = os.MkdirAll(dir, 0755)
		_ = os.WriteFile(filepath.Join(dir, name+"-uuid"), []byte("uuid-"+name), 0644)
	}
	call := func(name, tok string) int {
		req := httptest.NewRequest(http.MethodGet, "/sub-json/"+name, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		if tok != "" {
			req.Header.Set("X-Fanout-Sub-Token", tok)
		}
		rr := httptest.NewRecorder()
		handleSubJSON(rr, req)
		return rr.Code
	}
	mkUser("alice")
	tok, err := subTokenFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	if got := call("alice", ""); got != http.StatusForbidden {
		t.Fatalf("没带令牌应 403，实际 %d", got)
	}
	if got := call("alice", "wrong-token"); got != http.StatusForbidden {
		t.Fatalf("令牌错应 403，实际 %d", got)
	}
	if got := call("alice", tok); got != http.StatusOK {
		t.Fatalf("带对令牌应 200，实际 %d", got)
	}
	// 老用户：令牌文件还没生成，先放行（启动迁移会补）。
	mkUser("bob")
	if got := call("bob", ""); got != http.StatusOK {
		t.Fatalf("老用户（无令牌文件）应先放行，实际 %d", got)
	}
	if got := call("nosuchuser", ""); got != http.StatusNotFound {
		t.Fatalf("不存在的用户应 404，实际 %d", got)
	}
}

// S3：writeNginxUserConf 给两个 location 都带上订阅令牌头，
// -json location 还带反代密钥头。
func TestV1540WriteNginxUserConfHasTokenHeaders(t *testing.T) {
	lp, _ := setupPanel(t)
	if _, _, err := NewAuth(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := writeNginxUserConf("alice", "/abc123"); err != nil {
		t.Fatalf("写用户片段失败: %v", err)
	}
	blob, err := os.ReadFile(filepath.Join(lp.NginxUserDir, "alice.conf"))
	if err != nil {
		t.Fatal(err)
	}
	conf := string(blob)
	tok, err := subTokenFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(conf, "X-Fanout-Sub-Token "+tok) != 2 {
		t.Fatalf("两个 location 都应带订阅令牌头，实际:\n%s", conf)
	}
	if !strings.Contains(conf, "X-Fanout-Proxy "+currentProxyKey()) {
		t.Fatalf("-json location 应带反代密钥头，实际:\n%s", conf)
	}
	if st, _ := os.Stat(subTokenFile("alice")); st == nil || st.Mode().Perm() != 0600 {
		t.Fatalf("令牌文件应 0600，实际 %v", st)
	}
}

// S3：启动迁移给老用户片段补订阅令牌头（只补一次）。
func TestV1540SubTokenMigration(t *testing.T) {
	lp, _ := setupPanel(t)
	dir := filepath.Join(lp.URLDir, "alice")
	_ = os.MkdirAll(dir, 0755)
	_ = os.WriteFile(filepath.Join(dir, "alice-path"), []byte("/oldpath"), 0644)
	_ = os.WriteFile(filepath.Join(lp.NginxUserDir, "alice.conf"), []byte(
		"location = /oldpath {\nproxy_pass http://127.0.0.1:18080/sub/alice;\n}\n"), 0644)
	ensureSubTokenHeaders()
	blob, _ := os.ReadFile(filepath.Join(lp.NginxUserDir, "alice.conf"))
	if !strings.Contains(string(blob), "X-Fanout-Sub-Token") {
		t.Fatalf("迁移后片段应有令牌头，实际:\n%s", blob)
	}
	before := string(blob)
	ensureSubTokenHeaders()
	after, _ := os.ReadFile(filepath.Join(lp.NginxUserDir, "alice.conf"))
	if string(after) != before {
		t.Fatal("第二次迁移不应再改文件")
	}
}

// S3：隧道路由禁指管理界面端口与订阅服务 18080。
func TestV1540TunnelRouteRejectsPanelPort(t *testing.T) {
	mock, _ := setupCF(t)
	cr := setupNamedCredForCF(t)
	mock.zones = []map[string]any{
		{"id": "zone-example", "name": "example.com", "status": "active", "account": map[string]any{"id": "acc-1"}},
	}
	webSettingsMu.Lock()
	old := webSettingsCur
	webSettingsCur = WebSettings{Port: 18081}
	webSettingsMu.Unlock()
	t.Cleanup(func() {
		webSettingsMu.Lock()
		webSettingsCur = old
		webSettingsMu.Unlock()
	})
	tid := "11111111-1111-1111-1111-111111111111"
	if err := cfAddTunnelRoute(cr, "acc-1", tid, "a.example.com", "/", 18081, false); err == nil || !strings.Contains(err.Error(), "管理界面") {
		t.Fatalf("指向面板端口应拒绝，实际 %v", err)
	}
	if err := cfAddTunnelRoute(cr, "acc-1", tid, "a.example.com", "/", 18080, false); err == nil || !strings.Contains(err.Error(), "订阅服务") {
		t.Fatalf("指向 18080 应拒绝，实际 %v", err)
	}
	if err := cfAddTunnelRoute(cr, "acc-1", tid, "a.example.com", "/", 8080, false); err != nil {
		t.Fatalf("普通端口应放行: %v", err)
	}
	if _, _, err := cfSetupTunnel(cr, []tunnelRoute{{Path: "/", Port: 18080}}, "example.com", "x"); err == nil || !strings.Contains(err.Error(), "订阅服务") {
		t.Fatalf("cfSetupTunnel 指 18080 应拒绝，实际 %v", err)
	}
}

// S3：伪造 X-Real-IP 不能改变登录节流的计数桶——
// 8 次失败锁的是真实来源 IP，换个伪造 IP 再登仍被锁。
func TestV1540ForgedHeadersNoBypass(t *testing.T) {
	a, _, err := NewAuth(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = a.SetPassword("goodpassword")
	for i := 0; i < loginMaxFails; i++ {
		r := httptest.NewRequest(http.MethodPost, "/login", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Real-IP", "5.5.5.5")
		r.Header.Set("X-Forwarded-For", "5.5.5.5, 6.6.6.6")
		if ip := a.clientIP(r); ip != "127.0.0.1" {
			t.Fatalf("没带反代密钥时 clientIP 应为真实来源，实际 %s", ip)
		}
		a.recordFail(a.clientIP(r))
	}
	if !a.blocked("127.0.0.1") {
		t.Fatal("8 次失败后真实来源 IP 应被锁")
	}
	if a.blocked("5.5.5.5") {
		t.Fatal("伪造 IP 不应有独立的锁定桶")
	}
	// 换个伪造 IP、带正确口令登录，仍应 429（锁的是真实 IP）。
	form := url.Values{"username": {"admin"}, "password": {"goodpassword"}}
	req := httptest.NewRequest(http.MethodPost, "http://panel.test/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Real-IP", "9.9.9.9")
	rr := httptest.NewRecorder()
	a.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("被锁后换伪造 IP 登录仍应 429，实际 %d", rr.Code)
	}
}

// S3：面板反代配置补 X-Fanout-Proxy 密钥头；密钥轮换后旧头被换掉。
func TestV1540PanelProxyKeyHeader(t *testing.T) {
	_, fake := setupPanel(t)
	_ = fake
	if _, _, err := NewAuth(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	confPath := filepath.Join(dir, "fanout-panel.conf")
	old := panelNginxConf
	panelNginxConf = confPath
	t.Cleanup(func() { panelNginxConf = old })
	_ = os.WriteFile(confPath, []byte("server {\n    listen 443 ssl;\n    location / {\n        proxy_pass http://127.0.0.1:18081;\n    }\n}\n"), 0644)
	if err := ensurePanelProxyKey(); err != nil {
		t.Fatalf("写反代密钥头失败: %v", err)
	}
	blob, _ := os.ReadFile(confPath)
	key1 := currentProxyKey()
	if !strings.Contains(string(blob), "proxy_set_header X-Fanout-Proxy "+key1+";") {
		t.Fatalf("配置里应有反代密钥头，实际:\n%s", blob)
	}
	// 第二次调用不应再改文件
	before := string(blob)
	if err := ensurePanelProxyKey(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(confPath)
	if string(after) != before {
		t.Fatal("密钥没变时不应重写配置")
	}
	// 密钥轮换（重启）：旧头换掉，不留两条
	if _, _, err := NewAuth(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := ensurePanelProxyKey(); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(confPath)
	if strings.Count(string(blob), "X-Fanout-Proxy") != 1 {
		t.Fatalf("轮换后应只剩一条密钥头，实际:\n%s", blob)
	}
	if strings.Contains(string(blob), key1) {
		t.Fatal("轮换后旧密钥不应残留")
	}
	if !strings.Contains(string(blob), "proxy_set_header X-Fanout-Proxy "+currentProxyKey()+";") {
		t.Fatalf("轮换后应是新密钥，实际:\n%s", blob)
	}
}

// S3：sub_service.py 的令牌校验逻辑（跑真实 Python 代码）。
func TestV1540SubServiceTokenCheck(t *testing.T) {
	harness := `
import os, sys
src = open("sub_service.py", encoding="utf-8").read()
src = src.replace('ThreadingHTTPServer(("127.0.0.1", 18080), Handler).serve_forever()', "")
ns = {}
exec(compile(src, "sub_service.py", "exec"), ns)
tmpdir = sys.argv[1]
ns["URL_DIR"] = tmpdir
os.makedirs(os.path.join(tmpdir, "alice"), exist_ok=True)
open(os.path.join(tmpdir, "alice", "alice-subtoken"), "w").write("secret-token\n")
f = ns["sub_token_valid"]
assert f("alice", "secret-token") is True, "对的令牌应通过"
assert f("alice", "wrong") is False, "错的令牌应拒绝"
assert f("alice", None) is False, "没带令牌应拒绝"
assert f("alice", "") is False, "空令牌应拒绝"
assert f("bob", None) is True, "老用户（无令牌文件）先放行"
print("PY-OK")
`
	dir := t.TempDir()
	cmd := exec.Command("python3", "-", dir)
	cmd.Stdin = strings.NewReader(harness)
	cmd.Dir = "."
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sub_service.py 令牌校验失败: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PY-OK") {
		t.Fatalf("Python 断言没跑完: %s", out)
	}
}

// ---- S1 / M1（隧道防泄漏与并发）----

// S1：serve() 没 up 之前拒绝新 SOCKS 连接；up 之后才接。
func TestV1540ServeRefusesWhenNotUp(t *testing.T) {
	port, err := freeRandomPort(map[int]bool{})
	if err != nil {
		t.Fatal(err)
	}
	tun := &Tunnel{Slot: 99, Port: port, Status: "starting", Cred: SocksCred{User: "u", Pass: "p"}}
	if err := tun.serve(); err != nil {
		t.Fatalf("serve: %v", err)
	}
	defer tun.stop()
	dial := func() (net.Conn, error) {
		return net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	}
	// starting：连接应立刻被关掉
	c, err := dial()
	if err != nil {
		t.Fatalf("拨号失败: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("没 up 时连接应被立刻关掉，不应能读")
	}
	_ = c.Close()
	// up：连接应保持打开（等 SOCKS 握手），读会超时而不是 EOF
	tun.setStatus("up")
	c2, err := dial()
	if err != nil {
		t.Fatalf("拨号失败: %v", err)
	}
	defer c2.Close()
	_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := c2.Read(buf); err == nil || !os.IsTimeout(err) {
		t.Fatalf("up 时连接应保持打开（读超时），实际 err=%v", err)
	}
}

// S1：parseRemoteHosts 抠出全部 remote 行（主备都要放行）。
func TestV1540ParseRemoteHosts(t *testing.T) {
	cfg := "# 注释\nclient\nremote 1.2.3.4 1194\nremote vpn.example.com 443\nremote 1.2.3.4 1194\nproto udp\n"
	hosts := parseRemoteHosts(cfg)
	if len(hosts) != 2 || hosts[0] != "1.2.3.4" || hosts[1] != "vpn.example.com" {
		t.Fatalf("应抠出两个去重后的主机，实际 %v", hosts)
	}
	if got := parseRemoteHosts("client\nproto udp\n"); len(got) != 0 {
		t.Fatalf("没有 remote 行应返回空，实际 %v", got)
	}
}

// S1：防泄漏开关在沙箱装不上时必须报错（fail-closed），不能静默成功。
func TestV1540KillSwitchFailsClosed(t *testing.T) {
	tun := &Tunnel{Slot: 98, Node: Node{Config: "remote 1.2.3.4 1194\n"}}
	if err := tun.installKillSwitch(); err == nil {
		t.Fatal("沙箱没权限装 iptables 时应报错，不能假装装上了")
	}
}

// S1：出口 IP 等于母机公网 IP 时判为泄漏。
func TestV1540ExitIPIsHostIP(t *testing.T) {
	setPublicIPOverride("203.0.113.9")
	t.Cleanup(func() { setPublicIPOverride("") })
	if !exitIPIsHostIP("203.0.113.9") {
		t.Fatal("出口 IP 是母机 IP 时应判泄漏")
	}
	if exitIPIsHostIP("198.51.100.7") {
		t.Fatal("出口 IP 不是母机 IP 时不应判泄漏")
	}
}

// M1②：隧道字段访问器并发读写，-race 不应报竞争。
func TestV1540TunnelAccessorsRace(t *testing.T) {
	tun := &Tunnel{Slot: 1, Port: 1080, Status: "starting",
		Node: Node{HostName: "h1", CountryCode: "JP"}, Cred: SocksCred{User: "u", Pass: "p"}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 300; i++ {
			tun.setStatus("up")
			tun.setNode(Node{HostName: fmt.Sprintf("h%d", i)})
			tun.setExitIP("1.2.3.4")
			tun.setErr("e")
			tun.setPort(1080 + i%10)
			tun.setCredential(SocksCred{User: "u", Pass: "p"})
			tun.setPrevHost("x")
			tun.rememberSwap("h")
		}
	}()
	for i := 0; i < 300; i++ {
		_ = tun.status()
		_ = tun.node()
		_ = tun.nodeHost()
		_ = tun.exitIP()
		_ = tun.errText()
		_ = tun.port()
		_ = tun.credential()
		_ = tun.prevHostOf()
		_ = tun.swapAvoid()
	}
	<-done
}

// M1③(a)：重连标志——抢到的才跑，抢不到的直接让路；放掉后能再抢。
func TestV1540ReconnectFlag(t *testing.T) {
	tun := &Tunnel{Slot: 1, Status: "up", Node: Node{HostName: "h1"}}
	if !tun.tryBeginReconnect() {
		t.Fatal("第一次抢应成功")
	}
	if tun.tryBeginReconnect() {
		t.Fatal("已有人重连时第二次抢应失败")
	}
	tun.endReconnect()
	if !tun.tryBeginReconnect() {
		t.Fatal("放掉后应能再抢")
	}
	tun.endReconnect()
}

// M1③(a)：健康检查的重连在 Swap 已抢标志时直接让路，不改状态。
func TestV1540ReconnectYieldsToSwap(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(4, dir)
	tun := &Tunnel{Slot: 1, Status: "up", Node: Node{HostName: "h1"}}
	m.mu.Lock()
	m.tunnels[1] = tun
	m.mu.Unlock()
	// 模拟 Swap 已抢到标志
	if !tun.tryBeginReconnect() {
		t.Fatal("抢标志失败")
	}
	m.reconnect(tun, "h1")
	if got := tun.status(); got != "up" {
		t.Fatalf("Swap 重连中时健康检查应让路，状态应仍是 up，实际 %s", got)
	}
	tun.endReconnect()
	// 标志放掉后，健康检查的重连应把状态置 starting（goroutine 里跑 bringUp）
	m.reconnect(tun, "h1")
	if got := tun.status(); got != "starting" {
		t.Fatalf("重连应把状态置 starting，实际 %s", got)
	}
	// 停掉隧道，让后台 bringUp 退出并放标志（最多等 30 秒）
	tun.setStatus("stopped")
	m.mu.Lock()
	delete(m.tunnels, 1)
	m.mu.Unlock()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if tun.tryBeginReconnect() {
			tun.endReconnect()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("后台重连 30 秒内没放标志")
}

// M1①：saveState 并发调用不撞临时文件、不写坏 JSON。
func TestV1540SaveStateConcurrent(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(4, dir)
	m.mu.Lock()
	for i := 1; i <= 3; i++ {
		m.tunnels[i] = &Tunnel{Slot: i, Port: 20000 + i, Status: "up",
			Node: Node{HostName: fmt.Sprintf("h%d", i), CountryCode: "JP"},
			Cred: SocksCred{User: "u", Pass: "p"}}
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := m.saveState(); err != nil {
				t.Errorf("saveState: %v", err)
			}
		}()
	}
	wg.Wait()
	blob, err := os.ReadFile(statePath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var st persistedState
	if err := json.Unmarshal(blob, &st); err != nil {
		t.Fatalf("状态文件应是合法 JSON: %v\n%s", err, blob)
	}
	if len(st.Tunnels) != 3 {
		t.Fatalf("应存 3 条隧道，实际 %d", len(st.Tunnels))
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".state-*.tmp"))
	if len(left) != 0 {
		t.Fatalf("不应残留临时文件: %v", left)
	}
}

// M1④：bringUpPersist 里用户停掉的隧道不标 failed；还在跑的才标 failed。
func TestV1540BringUpPersistStoppedNotFailed(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(4, dir)
	// 已停掉的：tryCandidates 还没跑就因 tunnelActive=false 返回，
	// bringUpPersist 应原样返回，状态留在 stopped。
	stopped := &Tunnel{Slot: 1, Status: "stopped", Node: Node{HostName: "h1"}}
	m.mu.Lock()
	m.tunnels[1] = stopped
	m.mu.Unlock()
	m.bringUpPersist(stopped, false, false)
	if got := stopped.status(); got != "stopped" {
		t.Fatalf("停掉的隧道不应被改写成 failed，实际 %s", got)
	}
	// 还在跑的：候选全挂（沙箱没 netns，setupNetns 直接失败），
	// persist=false 时应标 failed。
	active := &Tunnel{Slot: 2, Status: "starting", Node: Node{HostName: "h2"}}
	m.mu.Lock()
	m.tunnels[2] = active
	m.mu.Unlock()
	m.bringUpPersist(active, false, false)
	if got := active.status(); got != "failed" {
		t.Fatalf("还在跑的隧道一轮全挂应标 failed，实际 %s", got)
	}
}

// ---- S2（SOCKS5 域名解析走母机 DNS）----

// fakeDNSConn 是内存里的假 DNS 服务器：
// dnsQueryA 发查询过来，按 rcode 回固定 A 记录（或 NXDOMAIN）。
// 用 net.Pipe 而不用真实 UDP——沙箱禁了 UDP 回环。
func fakeDNSConn(t *testing.T, rcode int) net.Conn {
	t.Helper()
	cli, srv := net.Pipe()
	go func() {
		defer srv.Close()
		buf := make([]byte, 2048)
		n, err := srv.Read(buf)
		if err != nil {
			return
		}
		req := append([]byte(nil), buf[:n]...)
		var resp bytes.Buffer
		resp.Write(req[0:2]) // ID
		flags := uint16(0x8180)
		an := uint16(1)
		if rcode != 0 {
			flags = 0x8180 | uint16(rcode)
			an = 0
		}
		_ = binary.Write(&resp, binary.BigEndian, flags)
		_ = binary.Write(&resp, binary.BigEndian, uint16(1)) // QDCOUNT
		_ = binary.Write(&resp, binary.BigEndian, an)
		_ = binary.Write(&resp, binary.BigEndian, uint16(0))
		_ = binary.Write(&resp, binary.BigEndian, uint16(0))
		resp.Write(req[12:]) // 问题段原样回
		if rcode == 0 {
			resp.Write([]byte{0xC0, 0x0C}) // NAME：压缩指针指问题段
			_ = binary.Write(&resp, binary.BigEndian, uint16(1))
			_ = binary.Write(&resp, binary.BigEndian, uint16(1))
			_ = binary.Write(&resp, binary.BigEndian, uint32(60))
			_ = binary.Write(&resp, binary.BigEndian, uint16(4))
			resp.Write(net.ParseIP("93.184.216.34").To4())
		}
		_, _ = srv.Write(resp.Bytes())
	}()
	return cli
}

// S2：隧道内 DNS 查询（手写 A 查询）能解析域名；IP 字面量原样过；
// NXDOMAIN 报错而不回退到母机解析。
func TestV1540DNSQueryA(t *testing.T) {
	oldDial := dnsDial
	oldServer := tunnelDNSServer
	t.Cleanup(func() { dnsDial = oldDial; tunnelDNSServer = oldServer })
	tunnelDNSServer = "127.0.0.1:53"
	dnsDial = func(network, address string, timeout time.Duration) (net.Conn, error) {
		return fakeDNSConn(t, 0), nil
	}
	ip, err := dnsQueryA(tunnelDNSServer, "example.com")
	if err != nil {
		t.Fatalf("假 DNS 应解析成功: %v", err)
	}
	if ip.String() != "93.184.216.34" {
		t.Fatalf("应解析出 93.184.216.34，实际 %s", ip)
	}
	got, err := resolveAddrInNetns("example.com:443")
	if err != nil || got != "93.184.216.34:443" {
		t.Fatalf("域名地址应解析成 IP:端口，实际 %q / %v", got, err)
	}
	got, err = resolveAddrInNetns("1.2.3.4:80")
	if err != nil || got != "1.2.3.4:80" {
		t.Fatalf("IP 字面量应原样返回，实际 %q / %v", got, err)
	}
	// NXDOMAIN：报错，不回退母机解析
	dnsDial = func(network, address string, timeout time.Duration) (net.Conn, error) {
		return fakeDNSConn(t, 3), nil
	}
	if _, err := dnsQueryA(tunnelDNSServer, "nonexistent.example"); err == nil {
		t.Fatal("NXDOMAIN 应报错")
	}
	if _, err := resolveAddrInNetns("nonexistent.example:443"); err == nil {
		t.Fatal("解析失败应报错，不能静默回退到母机解析")
	}
}

// S2：响应里先是 CNAME、再是 A 记录时，应跳过 CNAME 取到 A。
func TestV1540DNSParseCNAMEThenA(t *testing.T) {
	var msg bytes.Buffer
	_ = binary.Write(&msg, binary.BigEndian, uint16(0x1234)) // ID
	_ = binary.Write(&msg, binary.BigEndian, uint16(0x8180))
	_ = binary.Write(&msg, binary.BigEndian, uint16(1)) // QDCOUNT
	_ = binary.Write(&msg, binary.BigEndian, uint16(2)) // ANCOUNT
	_ = binary.Write(&msg, binary.BigEndian, uint16(0))
	_ = binary.Write(&msg, binary.BigEndian, uint16(0))
	// 问题段：example.com A
	msg.WriteByte(7)
	msg.WriteString("example")
	msg.WriteByte(3)
	msg.WriteString("com")
	msg.WriteByte(0)
	_ = binary.Write(&msg, binary.BigEndian, uint16(1))
	_ = binary.Write(&msg, binary.BigEndian, uint16(1))
	// 应答 1：CNAME → alias.example.com
	msg.Write([]byte{0xC0, 0x0C})
	_ = binary.Write(&msg, binary.BigEndian, uint16(5)) // CNAME
	_ = binary.Write(&msg, binary.BigEndian, uint16(1))
	_ = binary.Write(&msg, binary.BigEndian, uint32(60))
	cnameTarget := []byte{5}
	cnameTarget = append(cnameTarget, "alias"...)
	cnameTarget = append(cnameTarget, 0xC0, 0x0C)
	_ = binary.Write(&msg, binary.BigEndian, uint16(len(cnameTarget)))
	msg.Write(cnameTarget)
	// 应答 2：A 93.184.216.34
	msg.Write([]byte{0xC0, 0x0C})
	_ = binary.Write(&msg, binary.BigEndian, uint16(1))
	_ = binary.Write(&msg, binary.BigEndian, uint16(1))
	_ = binary.Write(&msg, binary.BigEndian, uint32(60))
	_ = binary.Write(&msg, binary.BigEndian, uint16(4))
	msg.Write(net.ParseIP("93.184.216.34").To4())
	ip, err := parseDNSAResponse(msg.Bytes(), 0x1234)
	if err != nil {
		t.Fatalf("CNAME 后应能取到 A：%v", err)
	}
	if ip.String() != "93.184.216.34" {
		t.Fatalf("应取到 93.184.216.34，实际 %s", ip)
	}
	// ID 对不上应报错
	if _, err := parseDNSAResponse(msg.Bytes(), 0x9999); err == nil {
		t.Fatal("ID 对不上应报错")
	}
}

// ---- S4 / L1-1 ----

// tcpPair 建一对已连通的 TCP 连接（a 是 relay 的一端，b 是对端）。
func tcpPair(t *testing.T) (a, b net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accept := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accept <- c
		}
	}()
	a, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	select {
	case b = <-accept:
	case <-time.After(5 * time.Second):
		t.Fatal("accept 超时")
	}
	return a, b
}

// L1-1：一端 shutdown 写之后，对端还能把回包发完（半关闭），而不是被掐掉。
func TestV1540RelayHalfClose(t *testing.T) {
	// relay(a1, b1)：a2 是 a1 的对端，b2 是 b1 的对端
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a1.Close()
	defer b1.Close()
	defer a2.Close()
	defer b2.Close()
	done := make(chan struct{})
	go func() {
		relayWithIdle(a1, b1, 10*time.Second)
		close(done)
	}()
	// a2 发请求
	if _, err := a2.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(b2, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("请求应透传到对端，实际 %q / %v", buf, err)
	}
	// a2 半关闭写端：旧实现会立刻关两边，回包发不回来
	if cw, ok := a2.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Skip("连接不支持半关闭")
	}
	// b2 读到 EOF（a2 的 FIN 透传过来了），但还能回包
	_ = b2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := b2.Read(buf)
	if err != io.EOF {
		t.Fatalf("半关闭后对端读应拿到 EOF，实际 n=%d err=%v", n, err)
	}
	// 回包：旧实现这时 a1 已关，写不回去
	if _, err := b2.Write([]byte("reply")); err != nil {
		t.Fatalf("半关闭后对端应还能回包: %v", err)
	}
	_ = a2.SetReadDeadline(time.Now().Add(2 * time.Second))
	rbuf := make([]byte, 5)
	if _, err := io.ReadFull(a2, rbuf); err != nil || string(rbuf) != "reply" {
		t.Fatalf("回包应透传回来，实际 %q / %v", rbuf, err)
	}
	// b2 关掉后 relay 应收尾返回
	_ = b2.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("两端都关后 relay 应返回")
	}
}

// L1-1：两端都不动超过超时，relay 应断开而不是一直占着。
func TestV1540RelayIdleTimeout(t *testing.T) {
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a1.Close()
	defer b1.Close()
	defer a2.Close()
	defer b2.Close()
	done := make(chan struct{})
	go func() {
		relayWithIdle(a1, b1, 300*time.Millisecond)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("空闲超过超时后 relay 应断开")
	}
}

// S4：UDP ASSOCIATE 只接受控制连接对端 IP 的包；会话数有上限。
func TestV1540UDPAssociateSourceCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accept := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accept <- c
		}
	}()
	ctrl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()
	server := <-accept
	defer server.Close()

	var dialMu sync.Mutex
	dialCount := 0
	dial := func(network, addr string) (net.Conn, error) {
		dialMu.Lock()
		dialCount++
		dialMu.Unlock()
		// 假隧道：一个只收不回的 UDP socket（net.Pipe 另一端要有人读，
		// 否则 Write 会堵住中继循环）。
		c1, c2 := net.Pipe()
		go func() {
			buf := make([]byte, 65535)
			for {
				if _, err := c2.Read(buf); err != nil {
					return
				}
			}
		}()
		return c1, nil
	}
	go serveUDPAssociate(server, dial)
	// 读 BND 回包，拿到中继 UDP 端口
	hdr := make([]byte, 10)
	_ = ctrl.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(ctrl, hdr); err != nil {
		t.Fatalf("应收到 BND 应答: %v", err)
	}
	if hdr[1] != 0 {
		t.Fatalf("BND 应答应成功，实际 REP=%d", hdr[1])
	}
	udpPort := int(hdr[8])<<8 | int(hdr[9])
	relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: udpPort}

	mkPkt := func(dest string, port int) []byte {
		ip := net.ParseIP(dest).To4()
		pkt := []byte{0, 0, 0, 0x01}
		pkt = append(pkt, ip...)
		pkt = append(pkt, byte(port>>8), byte(port))
		return append(pkt, []byte("ping")...)
	}
	sendFrom := func(localIP string, pkt []byte) {
		la := &net.UDPAddr{IP: net.ParseIP(localIP), Port: 0}
		c, err := net.DialUDP("udp", la, relayAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write(pkt)
	}
	// 同 IP（控制连接对端 127.0.0.1）的包应被受理：建会话
	sendFrom("127.0.0.1", mkPkt("8.8.8.8", 53))
	time.Sleep(200 * time.Millisecond)
	dialMu.Lock()
	got := dialCount
	dialMu.Unlock()
	if got != 1 {
		t.Fatalf("同源包应建 1 个会话，实际 dial %d 次", got)
	}
	// 不同源 IP（127.0.0.2）的包应被丢掉：不建会话
	sendFrom("127.0.0.2", mkPkt("8.8.4.4", 53))
	time.Sleep(200 * time.Millisecond)
	dialMu.Lock()
	got = dialCount
	dialMu.Unlock()
	if got != 1 {
		t.Fatalf("异源包应被丢掉不建会话，实际 dial %d 次", got)
	}
	// 会话上限：300 个不同目标，最多建 256 个会话
	for i := 0; i < 300; i++ {
		sendFrom("127.0.0.1", mkPkt(fmt.Sprintf("10.0.%d.%d", i/256, i%256+1), 1000+i))
	}
	time.Sleep(500 * time.Millisecond)
	dialMu.Lock()
	got = dialCount
	dialMu.Unlock()
	if got != maxUDPSessions {
		t.Fatalf("会话应封顶 %d 个（含第一个），实际 dial %d 次", maxUDPSessions, got)
	}
	// 关控制连接，association 应收尾
	_ = ctrl.Close()
	time.Sleep(200 * time.Millisecond)
}

// ---- S5（更新校验缺口）----

// S5：fanout 自更新——Release 里没有 checksums.txt 就拒绝挑包。
func TestV1540FanoutReleaseAssetsNoChecksumsRefused(t *testing.T) {
	arch := assetArch()
	assetName := "fanout-linux-" + arch + ".tar.gz"
	mkRel := func(withSums bool) *releaseInfo {
		assets := []releaseAsset{{Name: assetName, URL: "https://example.invalid/" + assetName}}
		if withSums {
			assets = append(assets, releaseAsset{Name: "checksums.txt", URL: "https://example.invalid/checksums.txt"})
		}
		return &releaseInfo{TagName: "v1.5.40", Assets: assets}
	}
	if _, _, err := fanoutReleaseAssets(mkRel(false), arch); err == nil || !strings.Contains(err.Error(), "checksums.txt") {
		t.Fatalf("没有 checksums.txt 应拒绝，实际 %v", err)
	}
	u, s, err := fanoutReleaseAssets(mkRel(true), arch)
	if err != nil || u == "" || s == "" {
		t.Fatalf("有 checksums.txt 应放行，实际 %v / %q / %q", err, u, s)
	}
	if _, _, err := fanoutReleaseAssets(&releaseInfo{TagName: "v1.5.40"}, arch); err == nil {
		t.Fatal("没有本架构的包也应拒绝")
	}
}

// S5：替换前先跑新二进制 -version，版本对不上不装。
func TestV1540CheckBinaryVersion(t *testing.T) {
	dir := t.TempDir()
	mkBin := func(out string) string {
		p := filepath.Join(dir, "fanout-"+strings.ReplaceAll(strings.TrimSpace(out), " ", "-"))
		script := "#!/bin/sh\necho \"" + out + "\"\n"
		if err := os.WriteFile(p, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := mkBin("fanout v1.5.40")
	if err := checkBinaryVersion(good, "v1.5.40"); err != nil {
		t.Fatalf("版本对上应通过: %v", err)
	}
	if err := checkBinaryVersion(good, "v1.5.39"); err == nil || !strings.Contains(err.Error(), "不是目标") {
		t.Fatalf("版本对不上应拒绝，实际 %v", err)
	}
	bad := mkBin("hello world")
	if err := checkBinaryVersion(bad, "v1.5.40"); err == nil || !strings.Contains(err.Error(), "读不懂") {
		t.Fatalf("输出读不懂应拒绝，实际 %v", err)
	}
	if err := checkBinaryVersion(filepath.Join(dir, "nope"), "v1.5.40"); err == nil {
		t.Fatal("二进制跑不起来应拒绝")
	}
}

// S5：sing-box 更新——没 checksums.txt、固定哈希表也没有时拒绝，旧二进制不动。
func TestV1540SingboxNoHashRefused(t *testing.T) {
	lp, _ := setupPanel(t)
	if err := os.WriteFile(lp.Bin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	assetName := "sing-box-linux-" + assetArch() + ".tar.gz"
	// 用一个固定哈希表里没有的版本（v9.9.9），测“没有任何校验和可用时拒绝”。
	rels := []releaseInfo{{TagName: "v9.9.9-xhttp-limiter", Assets: []releaseAsset{{Name: assetName, URL: ""}}}}
	script := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version v9.9.9\"; exit 0; fi\nexit 0\n"
	srv := singboxTestServer(t, rels, map[string][]byte{assetName: tarballWithBinary(t, "sing-box", []byte(script))})
	rels[0].Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	j := &updateJob{Kind: "sing-box"}
	applySingboxUpdate(j)
	snap := j.snapshot()
	if snap.Done && snap.Err == "" {
		t.Fatal("没有可用的校验和时应拒绝安装")
	}
	if !strings.Contains(snap.Err, "没有可用的校验和") {
		t.Fatalf("失败原因应提到没有校验和，实际 %q", snap.Err)
	}
	after, _ := os.ReadFile(lp.Bin)
	if string(after) != "OLD-BINARY" {
		t.Error("拒绝时旧二进制不能动")
	}
	if _, err := os.Stat(lp.Bin + ".bak"); err == nil {
		t.Error("拒绝在备份之前，不应留下 .bak")
	}
}

// S5：sing-box 更新——Release 自带 checksums.txt 时验过就能装（全程假二进制）。
func TestV1540SingboxChecksumsOK(t *testing.T) {
	lp, _ := setupPanel(t)
	if err := os.WriteFile(lp.Bin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	assetName := "sing-box-linux-" + assetArch() + ".tar.gz"
	script := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version v9.9.8\"; exit 0; fi\nexit 0\n"
	tarball := tarballWithBinary(t, "sing-box", []byte(script))
	sum := sha256.Sum256(tarball)
	sums := hex.EncodeToString(sum[:]) + "  " + assetName + "\n"
	rels := []releaseInfo{{TagName: "v9.9.8-xhttp-limiter", Assets: []releaseAsset{
		{Name: assetName, URL: ""},
		{Name: "checksums.txt", URL: ""},
	}}}
	srv := singboxTestServer(t, rels, map[string][]byte{
		assetName:       tarball,
		"checksums.txt": []byte(sums),
	})
	rels[0].Assets[0].URL = srv.URL + "/dl/" + assetName
	rels[0].Assets[1].URL = srv.URL + "/dl/checksums.txt"
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	restarted := 0
	oldRestart := restartSingboxForUpdate
	restartSingboxForUpdate = func() error { restarted++; return nil }
	defer func() { restartSingboxForUpdate = oldRestart }()

	j := &updateJob{Kind: "sing-box"}
	applySingboxUpdate(j)
	snap := j.snapshot()
	if !snap.Done || snap.Err != "" {
		t.Fatalf("有 checksums.txt 且哈希对上时应更新成功，实际 stage=%q err=%q", snap.Stage, snap.Err)
	}
	if restarted != 1 {
		t.Errorf("重启应恰好调 1 次，实际 %d 次", restarted)
	}
	after, _ := os.ReadFile(lp.Bin)
	if string(after) != script {
		t.Error("更新后二进制应是新版本内容")
	}
}

// S5：固定哈希表里的哈希对不上时拒绝。
func TestV1540SingboxPinnedHashMismatch(t *testing.T) {
	lp, _ := setupPanel(t)
	if err := os.WriteFile(lp.Bin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	assetName := "sing-box-linux-" + assetArch() + ".tar.gz"
	rels := []releaseInfo{{TagName: "v1.14.8-xhttp-limiter", Assets: []releaseAsset{{Name: assetName, URL: ""}}}}
	script := "#!/bin/sh\nexit 0\n"
	srv := singboxTestServer(t, rels, map[string][]byte{assetName: tarballWithBinary(t, "sing-box", []byte(script))})
	rels[0].Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	pinKey := "v1.14.8-xhttp-limiter/linux-" + assetArch()
	oldPin, hadPin := singboxPinnedHashes[pinKey]
	singboxPinnedHashes[pinKey] = strings.Repeat("0", 64) // 错的哈希
	t.Cleanup(func() {
		if hadPin {
			singboxPinnedHashes[pinKey] = oldPin
		} else {
			delete(singboxPinnedHashes, pinKey)
		}
	})

	j := &updateJob{Kind: "sing-box"}
	applySingboxUpdate(j)
	snap := j.snapshot()
	if snap.Done && snap.Err == "" {
		t.Fatal("固定哈希对不上时应拒绝")
	}
	if !strings.Contains(snap.Err, "校验和不匹配") {
		t.Fatalf("失败原因应提到校验和不匹配，实际 %q", snap.Err)
	}
	after, _ := os.ReadFile(lp.Bin)
	if string(after) != "OLD-BINARY" {
		t.Error("拒绝时旧二进制不能动")
	}
}

// S5：固定哈希表里有、且哈希对得上时，verifySingboxTarball 放行（不依赖 checksums.txt）。
func TestV1540SingboxPinnedHashOK(t *testing.T) {
	tarball := tarballWithBinary(t, "sing-box", []byte("#!/bin/sh\nexit 0\n"))
	sum := sha256.Sum256(tarball)
	pinKey := "v9.9.9-xhttp-limiter/linux-" + assetArch()
	oldPin, hadPin := singboxPinnedHashes[pinKey]
	singboxPinnedHashes[pinKey] = hex.EncodeToString(sum[:])
	t.Cleanup(func() {
		if hadPin {
			singboxPinnedHashes[pinKey] = oldPin
		} else {
			delete(singboxPinnedHashes, pinKey)
		}
	})
	tarPath := filepath.Join(t.TempDir(), "sing-box-linux-"+assetArch()+".tar.gz")
	if err := os.WriteFile(tarPath, tarball, 0600); err != nil {
		t.Fatal(err)
	}
	rel := &releaseInfo{TagName: "v9.9.9-xhttp-limiter"}
	if err := verifySingboxTarball(rel, "sing-box-linux-"+assetArch()+".tar.gz", tarPath); err != nil {
		t.Fatalf("固定哈希对得上时应放行，实际 %v", err)
	}
}

// ---- M2⑤（Go 侧：acme.sh 安装脚本校验）----

// M2⑤：acme.sh 安装脚本哈希对不上时拒绝执行（不再是子串检查）。
func TestV1540VerifyAcmeInstaller(t *testing.T) {
	p := filepath.Join(t.TempDir(), "acme_install.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho acme.sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyAcmeInstaller(p); err == nil || !strings.Contains(err.Error(), "校验和不匹配") {
		t.Fatalf("哈希对不上的安装脚本应拒绝，实际 %v", err)
	}
	if err := verifyAcmeInstaller(filepath.Join(t.TempDir(), "nope.sh")); err == nil {
		t.Fatal("不存在的文件应报错")
	}
}
