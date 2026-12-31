package main

// v1.7.21：VPS / 设置 12 小时安全验证锁 + SSH 客户端（unlock.go / ssh.go）。
// 测试用到的假 SSH 服务器在本文件末尾，只有测试会用到。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// ---- 12 小时验证锁 ----

type unlockEnv struct {
	dir  string
	auth *Auth
	h    http.Handler
	sess string
	ip   string
	jar  map[string]string
}

func newUnlockEnv(t *testing.T) *unlockEnv {
	t.Helper()
	oldDelay := passkeyFailDelay
	passkeyFailDelay = 0
	t.Cleanup(func() { passkeyFailDelay = oldDelay })
	dir := t.TempDir()
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetPassword("secret123"); err != nil {
		t.Fatal(err)
	}
	a.clearAllUnlocks()
	sess, err := a.issue()
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/servers", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "servers"})
	})
	mux.HandleFunc("/api/term/ticket", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "ticket"})
	})
	mux.HandleFunc("/api/fwmgr/keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "keys"})
	})
	mux.HandleFunc("/api/ssh", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "ssh"})
	})
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "settings"})
	})
	mux.HandleFunc("/api/exits", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "exits"})
	})
	mux.HandleFunc("/api/nodes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "nodes"})
	})
	mux.HandleFunc("/api/agent/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "info"})
	})
	mux.HandleFunc("/api/settings/province-overrides", apiProvinceOverrides(a))
	mux.HandleFunc("/api/settings/passkeys", apiPasskeys(a))
	mux.HandleFunc("/api/settings/passkeys/", apiPasskeys(a))
	registerUnlockRoutes(mux, a)
	return &unlockEnv{dir: dir, auth: a, h: a.Wrap(unlockGate(a, mux)), sess: sess, ip: "203.0.113.21:5555", jar: map[string]string{}}
}

// do 发一个请求（带 / 不带会话，可带本机令牌）。
func (e *unlockEnv) do(t *testing.T, method, path, body string, opts ...func(*http.Request)) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, "https://panel.example.com"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = e.ip
	req.Host = "panel.example.com"
	req.Header.Set("Origin", "https://panel.example.com")
	if e.sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
	}
	for k, v := range e.jar {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for _, o := range opts {
		o(req)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(e.jar, c.Name)
		} else {
			e.jar[c.Name] = c.Value
		}
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (e *unlockEnv) wantLocked(t *testing.T, path string) {
	t.Helper()
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		code, out := e.do(t, m, path, `{}`)
		if code != http.StatusForbidden || out["need_unlock"] != true {
			t.Fatalf("%s %s 未解锁时应 403 + need_unlock，实际 %d %v", m, path, code, out)
		}
	}
}

func (e *unlockEnv) wantOpen(t *testing.T, path string) {
	t.Helper()
	code, out := e.do(t, http.MethodGet, path, "")
	if code != http.StatusOK {
		t.Fatalf("%s 应放行，实际 %d %v", path, code, out)
	}
}

func TestUnlockGateBlocksSensitivePaths(t *testing.T) {
	e := newUnlockEnv(t)
	for _, p := range []string{"/api/servers", "/api/servers/add", "/api/term/ticket", "/api/ssh",
		"/api/fwmgr/keys", "/api/settings", "/api/settings/totp"} {
		e.wantLocked(t, p)
	}
	// 首页、节点、出口隧道、子机心跳这些非敏感接口不受影响
	for _, p := range []string{"/api/exits", "/api/nodes", "/api/agent/info"} {
		e.wantOpen(t, p)
	}
	// 地区判定修正：未解锁 GET 直接拿到当前连接 IP（弹窗一行要显示），POST 保存仍要验证。
	code, out := e.do(t, http.MethodGet, "/api/settings/province-overrides", "")
	if code != http.StatusOK || out["current_ip"] != "203.0.113.21" {
		t.Fatalf("未解锁 GET province-overrides 应返回当前 IP，实际 %d %v", code, out)
	}
	if _, ok := out["current_province"]; !ok {
		t.Fatalf("GET province-overrides 应带 current_province 字段: %v", out)
	}
	code, out = e.do(t, http.MethodPost, "/api/settings/province-overrides", `{"action":"delete","prefix":"203.0.113.0/24"}`)
	if code != http.StatusForbidden || out["need_unlock"] != true {
		t.Fatalf("未解锁 POST province-overrides 应 403 + need_unlock，实际 %d %v", code, out)
	}
}

func TestUnlockPasswordAndTTL(t *testing.T) {
	e := newUnlockEnv(t)
	// 状态接口：没解锁，且没有通行密钥
	code, st := e.do(t, http.MethodGet, "/api/unlock", "")
	if code != 200 || st["unlocked"] != false || st["passkey"] != false || st["ok"] != true {
		t.Fatalf("解锁状态不对: %d %v", code, st)
	}
	// 口令不对
	code, out := e.do(t, http.MethodPost, "/api/unlock/password", `{"password":"nope"}`)
	if code != http.StatusForbidden || out["error"] == nil {
		t.Fatalf("错口令应 403: %d %v", code, out)
	}
	e.wantLocked(t, "/api/servers")
	// 口令对了：解锁 12 小时
	code, out = e.do(t, http.MethodPost, "/api/unlock/password", `{"password":"secret123"}`)
	if code != 200 || out["left"] != float64(int(unlockTTL.Seconds())) {
		t.Fatalf("解锁失败: %d %v", code, out)
	}
	e.wantOpen(t, "/api/servers")
	e.wantOpen(t, "/api/settings")
	// 状态接口现在回报剩余时间
	if code, st = e.do(t, http.MethodGet, "/api/unlock", ""); code != 200 || st["unlocked"] != true || st["left"].(float64) < 3600 {
		t.Fatalf("解锁状态应回报已解锁: %d %v", code, st)
	}
	// 12 小时一到就再锁上
	e.auth.mu.Lock()
	e.auth.unlock[e.sess] = time.Now().Add(-time.Second)
	e.auth.mu.Unlock()
	e.wantLocked(t, "/api/servers")

	// 解锁有效期不超过登录会话本身
	e.auth.sessions[e.sess] = time.Now().Add(2 * time.Minute)
	e.auth.grantUnlock(e.sess)
	if left := e.auth.unlockLeft(e.sess); left > 2*time.Minute+time.Second {
		t.Fatalf("解锁不应超过会话有效期，剩 %v", left)
	}
}

func TestUnlockInvalidatedByLogoutAndPasswordChange(t *testing.T) {
	e := newUnlockEnv(t)
	if code, out := e.do(t, http.MethodPost, "/api/unlock/password", `{"password":"secret123"}`); code != 200 {
		t.Fatalf("解锁失败: %d %v", code, out)
	}
	// 改口令：所有解锁作废
	if err := e.auth.SetPassword("another12345"); err != nil {
		t.Fatal(err)
	}
	e.wantLocked(t, "/api/servers")
	// 新口令能解锁
	if code, out := e.do(t, http.MethodPost, "/api/unlock/password", `{"password":"another12345"}`); code != 200 {
		t.Fatalf("新口令解锁失败: %d %v", code, out)
	}
	// 退出登录：会话与解锁一起清掉
	e.do(t, http.MethodPost, "/logout", `{}`)
	if e.auth.unlockLeft(e.sess) != 0 {
		t.Fatal("退出登录后解锁状态应清掉")
	}
	// 踢掉其他会话：别人的解锁状态一起清掉，当前这个保留
	other, _ := e.auth.issue()
	e.auth.grantUnlock(other)
	e.auth.grantUnlock(e.sess)
	e.auth.RevokeOthers(e.sess)
	if e.auth.unlockLeft(other) != 0 {
		t.Fatal("被踢的会话不应还留着解锁状态")
	}
	if e.auth.unlockLeft(e.sess) == 0 {
		t.Fatal("当前会话的解锁状态不该被清掉")
	}
}

func TestUnlockAllowsLocalToken(t *testing.T) {
	e := newUnlockEnv(t)
	// 本机令牌（root 才能读）调用：子机转发布局下由主面板转来，主面板那层已验过
	code, out := e.do(t, http.MethodPost, "/api/fwmgr/keys", `{}`, func(r *http.Request) {
		r.Header.Set("X-Fanout-Local", e.auth.localToken)
		r.RemoteAddr = "127.0.0.1:4444"
	})
	if code != 200 {
		t.Fatalf("本机令牌应放行: %d %v", code, out)
	}
	// 没有令牌、没有会话：不放行
	code, out = e.do(t, http.MethodGet, "/api/fwmgr/keys", "", func(r *http.Request) {
		r.Header.Set("X-Fanout-Local", "wrong")
		r.Header.Del("Cookie")
		r.RemoteAddr = "127.0.0.1:4444"
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("错令牌应 401: %d %v", code, out)
	}
}

// 开了两步验证：口令 + 验证码都要对才能解锁
func TestUnlockRequiresTOTPWhenEnabled(t *testing.T) {
	e := newUnlockEnv(t)
	secret, _, err := e.auth.TOTPBegin("fanout")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.auth.TOTPConfirm(totpCode(secret, time.Now().Unix()/30)); err != nil {
		t.Fatal(err)
	}
	code, out := e.do(t, http.MethodPost, "/api/unlock/password", `{"password":"secret123"}`)
	if code != http.StatusForbidden {
		t.Fatalf("开了 2FA 只给口令不该解锁: %d %v", code, out)
	}
	body, _ := json.Marshal(map[string]string{"password": "secret123", "code": totpCode(secret, time.Now().Unix()/30+1)})
	code, out = e.do(t, http.MethodPost, "/api/unlock/password", string(body))
	if code != 200 {
		t.Fatalf("口令 + 验证码应解锁: %d %v", code, out)
	}
}

// 绑了通行密钥：默认走通行密钥验证，口令走「改用密码」
func TestUnlockWithPasskey(t *testing.T) {
	e := newUnlockEnv(t)
	sa := newSoftAuthn(t)
	// 先解锁（添加通行密钥要再确认口令），再添加
	if code, out := e.do(t, http.MethodPost, "/api/unlock/password", `{"password":"secret123"}`); code != 200 {
		t.Fatalf("解锁失败: %d %v", code, out)
	}
	code, opts := e.do(t, http.MethodPost, "/api/settings/passkeys/begin", `{"name":"手机","password":"secret123"}`)
	if code != 200 {
		t.Fatalf("添加通行密钥开始失败: %d %v", code, opts)
	}
	code, out := e.do(t, http.MethodPost, "/api/settings/passkeys/finish", string(sa.create(t, opts, "panel.example.com", "https://panel.example.com")))
	if code != 200 {
		t.Fatalf("添加通行密钥失败: %d %v", code, out)
	}
	// 锁上以后状态接口应告诉前端「有通行密钥，优先用它」
	e.auth.clearAllUnlocks()
	code, st := e.do(t, http.MethodGet, "/api/unlock", "")
	if code != 200 || st["unlocked"] != false || st["passkey"] != true {
		t.Fatalf("有通行密钥时状态不对: %d %v", code, st)
	}
	code, opts = e.do(t, http.MethodPost, "/api/unlock/passkey/begin", `{}`)
	if code != 200 {
		t.Fatalf("通行密钥验证开始失败: %d %v", code, opts)
	}
	code, out = e.do(t, http.MethodPost, "/api/unlock/passkey/finish", string(sa.get(t, opts, "panel.example.com", "https://panel.example.com")))
	if code != 200 {
		t.Fatalf("通行密钥验证失败: %d %v", code, out)
	}
	e.wantOpen(t, "/api/servers")
	// 挑战一次性：同一份断言再用一次不行
	if code, out = e.do(t, http.MethodPost, "/api/unlock/passkey/finish", string(sa.get(t, opts, "panel.example.com", "https://panel.example.com"))); code == 200 {
		t.Fatalf("挑战应一次性，重复提交却过了: %v", out)
	}
}

func TestNeedsUnlockPaths(t *testing.T) {
	for _, p := range []string{"/api/servers", "/api/servers/add", "/api/term/ws", "/api/term/files/a",
		"/api/ssh", "/api/ssh/ws", "/api/fwmgr", "/api/fwmgr/keys", "/api/settings", "/api/settings/passkeys/x"} {
		if !needsUnlock(http.MethodGet, p) || !needsUnlock(http.MethodPost, p) {
			t.Fatalf("%s 应该需要解锁", p)
		}
	}
	for _, p := range []string{"/api/exits", "/api/nodes", "/api/nodes/cdn", "/api/exits/x", "/api/agent/info",
		"/api/settingsx", "/api/serversx", "/sub-json/x", "/api/users"} {
		if needsUnlock(http.MethodGet, p) || needsUnlock(http.MethodPost, p) {
			t.Fatalf("%s 不该需要解锁", p)
		}
	}
	// 地区判定修正：GET 只读查看不设防（当前连接 IP 一行要直接显示），POST 保存保留验证。
	if needsUnlock(http.MethodGet, "/api/settings/province-overrides") {
		t.Fatal("GET province-overrides 不该需要解锁")
	}
	if !needsUnlock(http.MethodPost, "/api/settings/province-overrides") {
		t.Fatal("POST province-overrides 应该需要解锁")
	}
}

// ---- SSH：加密落盘 / 零明文 ----

func newSSHEnv(t *testing.T) (*sshStore, *sshHub) {
	t.Helper()
	dir := t.TempDir()
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := newSSHHub(dir, a)
	if err != nil {
		t.Fatal(err)
	}
	return h.store, h
}

func TestSSHSealOpen(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	enc, err := sshSeal(key, "s3cret-pw")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(enc, "s3cret") {
		t.Fatal("密文里不该有明文")
	}
	got, err := sshOpen(key, enc)
	if err != nil || got != "s3cret-pw" {
		t.Fatalf("解密不对: %q %v", got, err)
	}
	// 每次密文都不同（随机 nonce）
	enc2, _ := sshSeal(key, "s3cret-pw")
	if enc == enc2 {
		t.Fatal("同一明文两次加密结果相同")
	}
	// 换密钥解不开
	other := make([]byte, 32)
	_, _ = rand.Read(other)
	if _, err := sshOpen(other, enc); err == nil {
		t.Fatal("换密钥不该解得开")
	}
	// 密文被改过也解不开
	if _, err := sshOpen(key, enc[:len(enc)-4]+"AAAA"); err == nil {
		t.Fatal("被改过的密文不该解得开")
	}
}

func TestSSHMasterKeyFile(t *testing.T) {
	st, _ := newSSHEnv(t)
	k1, err := st.masterKey()
	if err != nil || len(k1) != 32 {
		t.Fatalf("主密钥: %d %v", len(k1), err)
	}
	fi, err := os.Stat(filepath.Join(st.dir, sshMasterKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("主密钥文件权限应为 0600，实际 %v", fi.Mode().Perm())
	}
	// 重新打开同一个目录：读到同一把，不重新生成
	st2, err := newSSHStore(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := st2.masterKey()
	if err != nil || string(k1) != string(k2) {
		t.Fatal("重开目录应读到同一把主密钥")
	}
	// 长度不对的密钥文件要报错，不能悄悄换一把（换了旧密文就全解不开）
	if err := os.WriteFile(filepath.Join(st.dir, sshMasterKeyFile), []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	st3, _ := newSSHStore(st.dir)
	if _, err := st3.masterKey(); err == nil {
		t.Fatal("主密钥文件损坏应报错")
	}
}

func TestSSHSaveEncryptsAndHidesPlaintext(t *testing.T) {
	st, h := newSSHEnv(t)
	priv := testSSHPrivateKey(t)
	v, err := st.save(sshHostInput{Name: "生产", Host: "1.2.3.4", Port: 2222, User: "root", Auth: "password", Password: "hunter2-pw"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.HasPass || v.HasKey {
		t.Fatalf("视图状态不对: %+v", v)
	}
	// 数据文件 0600，且不含明文
	p := filepath.Join(st.dir, sshHostsFile)
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("sshhosts.json 权限应为 0600，实际 %v", fi.Mode().Perm())
	}
	blob, _ := os.ReadFile(p)
	if strings.Contains(string(blob), "hunter2-pw") {
		t.Fatal("数据文件里出现了明文密码")
	}
	// 接口返回的 JSON 里也不能有明文
	view, _ := json.Marshal(struct {
		Hosts []sshHostView `json:"hosts"`
		Keys  []sshKeyPick  `json:"keys"`
	}{Hosts: []sshHostView{v}, Keys: st.panelKeys(nil)})
	if strings.Contains(string(view), "hunter2-pw") {
		t.Fatal("接口返回里出现了明文密码")
	}

	// 私钥同理
	v2, err := st.save(sshHostInput{Name: "备份机", Host: "ssh.example.com", Auth: "key", KeyText: priv})
	if err != nil {
		t.Fatal(err)
	}
	if !v2.HasKey || v2.HasPass {
		t.Fatalf("私钥视图状态不对: %+v", v2)
	}
	blob, _ = os.ReadFile(p)
	if strings.Contains(string(blob), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatal("数据文件里出现了明文私钥")
	}
	// 加密后的私钥能解回原样（连接时要用）
	rec, _ := st.get(v2.ID)
	k, _ := st.masterKey()
	got, err := sshOpen(k, rec.KeyEnc)
	if err != nil || !strings.Contains(got, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("私钥解密不对: %v", err)
	}

	// 编辑时密码、私钥留空 = 保持原值
	if _, err := st.save(sshHostInput{ID: v.ID, Name: "生产2", Host: "1.2.3.4", Port: 2222, User: "root", Auth: "password"}); err != nil {
		t.Fatal(err)
	}
	rec, _ = st.get(v.ID)
	if rec.PassEnc == "" || rec.Name != "生产2" {
		t.Fatalf("留空应保持原密码: %+v", rec)
	}
	// 留空且原来就没有：报错
	if _, err := st.save(sshHostInput{Name: "空", Host: "5.6.7.8", Auth: "password"}); err == nil {
		t.Fatal("密码认证没密码应报错")
	}
	if _, err := st.save(sshHostInput{Name: "空", Host: "5.6.7.8", Auth: "key"}); err == nil {
		t.Fatal("私钥认证没私钥应报错")
	}
	// 私钥格式不对当场报错
	if _, err := st.save(sshHostInput{Name: "坏", Host: "5.6.7.8", Auth: "key", KeyText: "not a key"}); err == nil {
		t.Fatal("坏私钥应报错")
	}
	// 同一地址同一用户不许加两条
	if _, err := st.save(sshHostInput{Name: "重复", Host: "1.2.3.4", Port: 2222, User: "root", Auth: "password", Password: "x"}); err == nil {
		t.Fatal("重复地址应报错")
	}
	// 地址校验
	if _, err := st.save(sshHostInput{Name: "坏地址", Host: "1.2.3.4;rm -rf /", Auth: "password", Password: "x"}); err == nil {
		t.Fatal("非法地址应报错")
	}
	// 删除
	if err := st.remove(v.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.get(v.ID); ok {
		t.Fatal("删了还在")
	}
	_ = h
}

// ---- SSH：防 SSRF ----

func TestSSHSSRFGuard(t *testing.T) {
	bad := []string{"127.0.0.1", "127.10.0.1", "::1", "10.1.2.3", "172.16.0.1", "172.31.255.254",
		"192.168.1.1", "169.254.169.254", "fe80::1", "fc00::1", "fd12:3456::1", "100.64.0.1",
		"0.0.0.0", "0.1.2.3", "::"}
	for _, s := range bad {
		if !sshAddrForbidden(net.ParseIP(s)) {
			t.Fatalf("%s 应被拦", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "172.32.0.1", "100.128.0.1"} {
		if sshAddrForbidden(net.ParseIP(s)) {
			t.Fatalf("%s 不该被拦", s)
		}
	}
	// 域名解析到私网也要拦
	oldLookup := sshLookupIP
	defer func() { sshLookupIP = oldLookup }()
	sshLookupIP = func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("169.254.169.254")}, nil
	}
	if err := sshCheckTarget("metadata.example.com"); err != errSSRFBlocked {
		t.Fatalf("解析到元数据地址应拦: %v", err)
	}
	sshLookupIP = func(host string) ([]net.IP, error) { return nil, fmt.Errorf("no such host") }
	if err := sshCheckTarget("nope.invalid"); err == nil || !strings.Contains(err.Error(), "解析") {
		t.Fatalf("解析失败应报人话: %v", err)
	}
	// 拨号时再核一次（防 DNS 重绑定）：解析到私网的目标连不上
	sshLookupIP = oldLookup
	oldOK := sshAddrOK
	sshAddrOK = func(ip net.IP) bool { return !sshAddrForbidden(ip) }
	defer func() { sshAddrOK = oldOK }()
	if _, err := sshDial("127.0.0.1:22"); err == nil {
		t.Fatal("拨号到回环应被 Control 拦下")
	}
}

// ---- SSH：TOFU 指纹 ----

func TestSSHTOFUAndFingerprintChange(t *testing.T) {
	st, h := newSSHEnv(t)
	oldOK := sshAddrOK
	sshAddrOK = func(ip net.IP) bool { return true } // 测试服务器在 127.0.0.1
	defer func() { sshAddrOK = oldOK }()

	srv1 := newFakeSSHServer(t, "root", "pw1")
	rec, err := st.save(sshHostInput{Name: "测试机", Host: "127.0.0.1", Port: srv1.port(t), User: "root", Auth: "password", Password: "pw1"})
	if err != nil {
		t.Fatal(err)
	}
	host, _ := st.get(rec.ID)
	if host.HostFP != "" {
		t.Fatal("新加的机器不该已有指纹")
	}
	// 第一次连接：放行并记下指纹
	cli, sess, stdin, stdout, err := h.dial(host, 24, 80)
	if err != nil {
		t.Fatalf("首次连接失败: %v", err)
	}
	sess.Close()
	cli.Close()
	_ = stdin
	_ = stdout
	host, _ = st.get(rec.ID)
	if host.HostFP == "" || !strings.HasPrefix(host.HostFP, "SHA256:") {
		t.Fatalf("首次连接应记下指纹: %q", host.HostFP)
	}
	if host.Used == 0 {
		t.Fatal("应记下最后使用时间")
	}
	// 同一台再连：指纹对得上，放行
	if cli, sess, _, _, err = h.dial(host, 24, 80); err != nil {
		t.Fatalf("同指纹再连应放行: %v", err)
	}
	sess.Close()
	cli.Close()

	// 换一台（换了主机密钥，模拟重装/中间人）同一地址端口不同：指纹对不上，直接拦
	srv2 := newFakeSSHServer(t, "root", "pw1")
	if _, err := st.save(sshHostInput{ID: rec.ID, Name: "测试机", Host: "127.0.0.1", Port: srv2.port(t), User: "root", Auth: "password"}); err != nil {
		t.Fatal(err)
	}
	host, _ = st.get(rec.ID)
	_, _, _, _, err = h.dial(host, 24, 80)
	if err == nil || !strings.Contains(err.Error(), "主机指纹已变化") {
		t.Fatalf("指纹变了应阻断: %v", err)
	}
	// 重置指纹后重新 TOFU
	if err := st.setHostFP(rec.ID, ""); err != nil {
		t.Fatal(err)
	}
	host, _ = st.get(rec.ID)
	cli, sess, _, _, err = h.dial(host, 24, 80)
	if err != nil {
		t.Fatalf("重置指纹后应能连: %v", err)
	}
	sess.Close()
	cli.Close()
	host, _ = st.get(rec.ID)
	if host.HostFP == "" {
		t.Fatal("重置后应重新记下指纹")
	}
}

func TestSSHAuthFailureMessage(t *testing.T) {
	st, h := newSSHEnv(t)
	oldOK := sshAddrOK
	sshAddrOK = func(ip net.IP) bool { return true }
	defer func() { sshAddrOK = oldOK }()
	srv := newFakeSSHServer(t, "root", "right-pw")
	rec, err := st.save(sshHostInput{Name: "机器", Host: "127.0.0.1", Port: srv.port(t), User: "root", Auth: "password", Password: "wrong-pw"})
	if err != nil {
		t.Fatal(err)
	}
	host, _ := st.get(rec.ID)
	if _, _, _, _, err := h.dial(host, 24, 80); err == nil || !strings.Contains(err.Error(), "认证失败") {
		t.Fatalf("密码错应报认证失败: %v", err)
	}
}

// ---- SSH：票据 → WebSocket 全流程 ----

func TestSSHSessionOverWebSocket(t *testing.T) {
	dir := t.TempDir()
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.SetPassword("secret123")
	a.clearAllUnlocks()
	hub, err := newSSHHub(dir, a)
	if err != nil {
		t.Fatal(err)
	}
	oldOK := sshAddrOK
	sshAddrOK = func(ip net.IP) bool { return true }
	defer func() { sshAddrOK = oldOK }()
	srv := newFakeSSHServer(t, "root", "pw")
	rec, err := hub.store.save(sshHostInput{Name: "测试机", Host: "127.0.0.1", Port: srv.port(t), User: "root", Auth: "password", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerSSHRoutes(mux, hub)
	sess, _ := a.issue()
	a.grantUnlock(sess)
	srvHTTP := httptest.NewServer(a.Wrap(unlockGate(a, mux)))
	defer srvHTTP.Close()

	// 没解锁：连票据接口都 403 + need_unlock
	a.clearAllUnlocks()
	body := strings.NewReader(`{"id":"` + rec.ID + `"}`)
	req, _ := http.NewRequest(http.MethodPost, srvHTTP.URL+"/api/ssh/ticket", body)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "need_unlock") {
		t.Fatalf("未解锁应 403 + need_unlock: %d %s", resp.StatusCode, raw)
	}

	a.grantUnlock(sess)
	req, _ = http.NewRequest(http.MethodPost, srvHTTP.URL+"/api/ssh/ticket", strings.NewReader(`{"id":"`+rec.ID+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sess})
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	var tk struct {
		Ticket string `json:"ticket"`
		Name   string `json:"name"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(raw, &tk)
	if tk.Error != "" || tk.Ticket == "" {
		t.Fatalf("换票据失败: %s", raw)
	}

	// WebSocket：票据放子协议，Origin 必须是本站
	hdr := http.Header{}
	hdr.Set("Origin", srvHTTP.URL)
	hdr.Set("Cookie", sessionCookie+"="+sess)
	u := "ws" + strings.TrimPrefix(srvHTTP.URL, "http") + "/api/ssh/ws"
	d := websocket.Dialer{Subprotocols: []string{sshSubproto, "t." + tk.Ticket}, HandshakeTimeout: 10 * time.Second}
	ws, _, err := d.Dial(u, hdr)
	if err != nil {
		t.Fatalf("WebSocket 握手失败: %v", err)
	}
	defer ws.Close()
	// 第一条文本帧是续连令牌，接着回放登录横幅
	sawSess, sawWelcome := false, false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !(sawSess && sawWelcome) {
		_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		mt, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("读帧失败: %v", err)
		}
		if mt == websocket.TextMessage {
			var c termCtl
			_ = json.Unmarshal(data, &c)
			if c.T == "sess" && c.ID != "" {
				sawSess = true
			}
			continue
		}
		if strings.Contains(string(data), "welcome") {
			sawWelcome = true
		}
	}
	if !sawSess || !sawWelcome {
		t.Fatalf("应收到续连令牌与登录横幅: sess=%v welcome=%v", sawSess, sawWelcome)
	}
	// 输入回显
	if err := ws.WriteMessage(websocket.BinaryMessage, []byte("ls -la\r")); err != nil {
		t.Fatal(err)
	}
	echoed := false
	for time.Now().Before(deadline.Add(5*time.Second)) && !echoed {
		_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
		mt, data, err := ws.ReadMessage()
		if err != nil {
			t.Fatalf("读回显失败: %v", err)
		}
		if mt == websocket.BinaryMessage && strings.Contains(string(data), "ls -la") {
			echoed = true
		}
	}
	if !echoed {
		t.Fatal("输入没有回显")
	}
	// 关掉：服务端结束会话
	_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"t":"close"}`))
	_ = ws.Close()
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		hub.mu.Lock()
		n := len(hub.sess)
		active := hub.active
		hub.mu.Unlock()
		if n == 0 && active == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("关掉后会话与名额应释放")
}

// ---- 测试用的假 SSH 服务器 ----

type fakeSSHServer struct {
	ln   net.Listener
	user string
	pass string
	mu   sync.Mutex
	n    int
}

func fakeSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newFakeSSHServer(t *testing.T, user, pass string) *fakeSSHServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSSHServer{ln: ln, user: user, pass: pass}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if c.User() == s.user && string(pw) == s.pass {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(fakeSigner(t))
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					_ = c.Close()
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					if nch.ChannelType() != "session" {
						_ = nch.Reject(ssh.UnknownChannelType, "only session")
						continue
					}
					ch, chreqs, err := nch.Accept()
					if err != nil {
						continue
					}
					go func(ch ssh.Channel, chreqs <-chan *ssh.Request) {
						defer ch.Close()
						for req := range chreqs {
							if req.Type == "shell" {
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("welcome\r\n"))
								buf := make([]byte, 1024)
								for {
									n, err := ch.Read(buf)
									if n > 0 {
										_, _ = ch.Write(buf[:n]) // 回显
									}
									if err != nil {
										return
									}
								}
							}
							// v1.7.22：文件管理走 SFTP 子系统（就这么一台真协议的假服务器）
							if req.Type == "subsystem" {
								var sub struct{ Name string }
								_ = ssh.Unmarshal(req.Payload, &sub)
								sftpOK := sub.Name == "sftp"
								if req.WantReply {
									_ = req.Reply(sftpOK, nil)
								}
								if sftpOK {
									if srv, err := sftp.NewServer(ch); err == nil {
										_ = srv.Serve()
										_ = srv.Close()
									}
								}
								return
							}
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}(ch, chreqs)
				}
			}(c)
		}
	}()
	return s
}

func (s *fakeSSHServer) port(t *testing.T) int {
	t.Helper()
	_, p, err := net.SplitHostPort(s.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var n int
	_, _ = fmt.Sscanf(p, "%d", &n)
	return n
}

// testSSHPrivateKey 一把可用的 OpenSSH 私钥（测试私钥，不是真凭证）。
func testSSHPrivateKey(t *testing.T) string {
	t.Helper()
	pub, privPEM, _, err := genSSHKey("fanout-test")
	if err != nil || pub == "" {
		t.Fatalf("生成测试私钥失败: %v", err)
	}
	return privPEM
}
