package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// ---- 软件认证器：ES256 + attestation "none"，按 WebAuthn 规范拼 authData / clientDataJSON ----

type softAuthn struct {
	key     *ecdsa.PrivateKey
	credID  []byte
	userID  []byte
	counter uint32
	uv      bool // 是否置 UV（用户验证）位
}

func newSoftAuthn(t *testing.T) *softAuthn {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &softAuthn{key: k, credID: id, uv: true}
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64u(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		t.Fatalf("base64url: %v", err)
	}
	return b
}

func (s *softAuthn) flags(at bool) byte {
	f := byte(0x01) // UP
	if s.uv {
		f |= 0x04
	}
	if at {
		f |= 0x40
	}
	return f
}

func (s *softAuthn) authData(rpID string, at bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, s.flags(at))
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], s.counter)
	out = append(out, c[:]...)
	if at {
		out = append(out, make([]byte, 16)...) // AAGUID 全 0
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(s.credID)))
		out = append(out, l[:]...)
		out = append(out, s.credID...)
		x := s.key.PublicKey.X.FillBytes(make([]byte, 32))
		y := s.key.PublicKey.Y.FillBytes(make([]byte, 32))
		cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
		if err != nil {
			panic(err)
		}
		out = append(out, cose...)
	}
	return out
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// create 模拟 navigator.credentials.create，返回浏览器会 POST 的 JSON。
func (s *softAuthn) create(t *testing.T, opts map[string]any, rpID, origin string) []byte {
	t.Helper()
	pk := opts["publicKey"].(map[string]any)
	s.userID = unb64u(t, pk["user"].(map[string]any)["id"].(string))
	cd := clientData("webauthn.create", pk["challenge"].(string), origin)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": s.authData(rpID, true)})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64u(s.credID), "rawId": b64u(s.credID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response":               map[string]any{"clientDataJSON": b64u(cd), "attestationObject": b64u(att), "transports": []string{"internal"}},
	})
	return out
}

// get 模拟 navigator.credentials.get。
func (s *softAuthn) get(t *testing.T, opts map[string]any, rpID, origin string) []byte {
	t.Helper()
	pk := opts["publicKey"].(map[string]any)
	s.counter++
	cd := clientData("webauthn.get", pk["challenge"].(string), origin)
	ad := s.authData(rpID, false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64u(s.credID), "rawId": b64u(s.credID), "type": "public-key",
		"clientExtensionResults": map[string]any{},
		"response": map[string]any{"clientDataJSON": b64u(cd), "authenticatorData": b64u(ad),
			"signature": b64u(sig), "userHandle": b64u(s.userID)},
	})
	return out
}

// ---- 测试环境：Auth.Wrap + 设置/终端路由，请求走 https://host（httptest 会带上 TLS） ----

type pkEnv struct {
	dir  string
	auth *Auth
	h    http.Handler
	sess string
	host string // 访问主机（含端口）
	org  string // Origin
	jar  map[string]string
	ip   string
}

func newPkEnv(t *testing.T) *pkEnv {
	t.Helper()
	oldD, oldT := passkeyFailDelay, termFailDelay
	passkeyFailDelay, termFailDelay = 0, 0
	t.Cleanup(func() { passkeyFailDelay, termFailDelay = oldD, oldT })
	dir := t.TempDir()
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	hub := newTermHub(dir, a, mustStore(t))
	t.Cleanup(func() { hub.closeAll() })
	_ = setTermLocal(dir, true)
	mux := http.NewServeMux()
	registerTermRoutes(mux, hub)
	mux.HandleFunc("/api/settings/passkeys", apiPasskeys(a))
	mux.HandleFunc("/api/settings/passkeys/", apiPasskeys(a))
	sess, _ := a.issue()
	return &pkEnv{dir: dir, auth: a, h: a.Wrap(mux), sess: sess, host: "panel.example.com:8443",
		org: "https://panel.example.com:8443", jar: map[string]string{}, ip: "203.0.113.9:5555"}
}

func (e *pkEnv) do(t *testing.T, path string, body []byte, withSess bool) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://"+e.host+path, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = e.ip
	if e.org != "" {
		req.Header.Set("Origin", e.org)
	}
	if withSess && e.sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
	}
	for k, v := range e.jar {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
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

func (e *pkEnv) register(t *testing.T, s *softAuthn) {
	t.Helper()
	code, opts := e.do(t, "/api/settings/passkeys/begin", []byte(`{"name":"手机","password":"`+e.auth.password+`"}`), true)
	if code != 200 {
		t.Fatalf("添加开始失败: %d %v", code, opts)
	}
	pk := opts["publicKey"].(map[string]any)
	as := pk["authenticatorSelection"].(map[string]any)
	if as["residentKey"] != "required" || as["userVerification"] != "required" {
		t.Fatalf("应要求可发现凭据 + 用户验证: %v", as)
	}
	if pk["rp"].(map[string]any)["id"] != "panel.example.com" {
		t.Fatalf("RP ID 应为去掉端口的主机名: %v", pk["rp"])
	}
	code, out := e.do(t, "/api/settings/passkeys/finish", s.create(t, opts, "panel.example.com", e.org), true)
	if code != 200 {
		t.Fatalf("添加完成失败: %d %v", code, out)
	}
}

func (e *pkEnv) loginBegin(t *testing.T) map[string]any {
	t.Helper()
	code, opts := e.do(t, "/login/passkey/begin", []byte(`{}`), false)
	if code != 200 {
		t.Fatalf("登录开始失败: %d %v", code, opts)
	}
	return opts
}

func TestPasskeyRegisterLoginAndList(t *testing.T) {
	e := newPkEnv(t)
	s := newSoftAuthn(t)
	e.register(t, s)

	fi, err := os.Stat(filepath.Join(e.dir, passkeyFile))
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("passkeys.json 应为 0600: %v %v", fi, err)
	}
	keys, _ := e.auth.passkeyList()
	if len(keys) != 1 || keys[0].Name != "手机" || keys[0].RPID != "panel.example.com" || keys[0].LastUsed != 0 {
		t.Fatalf("列表不对: %+v", keys)
	}

	// 登录：只凭通行密钥，不要口令 / 验证码
	opts := e.loginBegin(t)
	if pk := opts["publicKey"].(map[string]any); pk["userVerification"] != "required" || pk["allowCredentials"] != nil {
		t.Fatalf("登录应为可发现凭据 + 用户验证: %v", pk)
	}
	delete(e.jar, sessionCookie)
	code, out := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", e.org), false)
	if code != 200 {
		t.Fatalf("通行密钥登录失败: %d %v", code, out)
	}
	if tok := e.jar[sessionCookie]; tok == "" || !e.auth.valid(tok) {
		t.Fatal("登录成功应发有效会话 cookie")
	}
	keys, _ = e.auth.passkeyList()
	if keys[0].LastUsed == 0 {
		t.Fatal("应记录最后使用时间")
	}
	d, _ := e.auth.pkStore().load()
	if d.Keys[0].Cred.Authenticator.SignCount != s.counter {
		t.Fatalf("签名计数应更新为 %d: %d", s.counter, d.Keys[0].Cred.Authenticator.SignCount)
	}

	// 同一把再加一次：被排除
	code, opts = e.do(t, "/api/settings/passkeys/begin", []byte(`{"name":"二号","password":"`+e.auth.password+`"}`), true)
	if code != 200 || len(opts["publicKey"].(map[string]any)["excludeCredentials"].([]any)) != 1 {
		t.Fatalf("应带 excludeCredentials: %d %v", code, opts)
	}
	code, _ = e.do(t, "/api/settings/passkeys/finish", s.create(t, opts, "panel.example.com", e.org), true)
	if code == 200 {
		t.Fatal("同一凭据不应重复添加")
	}
	// 第二把（另一台设备）可以加
	s2 := newSoftAuthn(t)
	e.register(t, s2)
	if keys, _ = e.auth.passkeyList(); len(keys) != 2 {
		t.Fatalf("应有 2 把: %d", len(keys))
	}

	// 删除
	code, out = e.do(t, "/api/settings/passkeys", []byte(`{"action":"delete","id":"`+b64u(s.credID)+`"}`), true)
	if code != 200 || len(out["keys"].([]any)) != 1 {
		t.Fatalf("删除失败: %d %v", code, out)
	}
	opts = e.loginBegin(t)
	if code, _ = e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", e.org), false); code == 200 {
		t.Fatal("删掉的通行密钥不应还能登录")
	}
}

func TestPasskeyRegisterNeedsSessionAndReconfirm(t *testing.T) {
	e := newPkEnv(t)
	// 没登录
	if code, _ := e.do(t, "/api/settings/passkeys/begin", []byte(`{"password":"`+e.auth.password+`"}`), false); code != http.StatusUnauthorized {
		t.Fatalf("没登录应 401: %d", code)
	}
	// 口令错
	if code, _ := e.do(t, "/api/settings/passkeys/begin", []byte(`{"password":"wrongwrong"}`), true); code != http.StatusForbidden {
		t.Fatalf("口令错应 403: %d", code)
	}
	// 都不填
	if code, _ := e.do(t, "/api/settings/passkeys/begin", []byte(`{}`), true); code != http.StatusForbidden {
		t.Fatalf("不再确认应 403: %d", code)
	}
	// 开了两步验证：只填验证码也行，且验证码用过即作废
	secret := "JBSWY3DPEHPK3PXP"
	e.auth.mu.Lock()
	e.auth.totpSecret = secret
	e.auth.mu.Unlock()
	now := totpCode(secret, time.Now().Unix()/30)
	if code, out := e.do(t, "/api/settings/passkeys/begin", []byte(`{"code":"`+now+`"}`), true); code != 200 {
		t.Fatalf("验证码再确认应通过: %d %v", code, out)
	}
	if code, _ := e.do(t, "/api/settings/passkeys/begin", []byte(`{"code":"`+now+`"}`), true); code != http.StatusForbidden {
		t.Fatalf("同一验证码不能用两次: %d", code)
	}
	// 本机脚本令牌不能添加
	req := httptest.NewRequest(http.MethodPost, "https://"+e.host+"/api/settings/passkeys/begin", strings.NewReader(`{"password":"`+e.auth.password+`"}`))
	req.RemoteAddr = "127.0.0.1:3333"
	req.Header.Set("X-Fanout-Local", e.auth.localToken)
	req.Header.Set("Origin", e.org)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("脚本令牌应被拒: %d", rec.Code)
	}
	// 注册结果绑定发起它的会话：换个会话来完成不行
	e.auth.mu.Lock()
	e.auth.totpSecret = ""
	e.auth.mu.Unlock()
	s := newSoftAuthn(t)
	_, opts := e.do(t, "/api/settings/passkeys/begin", []byte(`{"password":"`+e.auth.password+`"}`), true)
	e.sess, _ = e.auth.issue()
	if code, _ := e.do(t, "/api/settings/passkeys/finish", s.create(t, opts, "panel.example.com", e.org), true); code == 200 {
		t.Fatal("别的会话不能完成注册")
	}
}

func TestPasskeyChallengeSingleUse(t *testing.T) {
	e := newPkEnv(t)
	s := newSoftAuthn(t)
	e.register(t, s)
	opts := e.loginBegin(t)
	pkCookie := e.jar[passkeyCookieLog]
	body := s.get(t, opts, "panel.example.com", e.org)
	if code, _ := e.do(t, "/login/passkey/finish", body, false); code != 200 {
		t.Fatalf("首次应成功: %d", code)
	}
	// 重放同一份断言 + 同一个挑战 cookie
	e.jar[passkeyCookieLog] = pkCookie
	if code, _ := e.do(t, "/login/passkey/finish", body, false); code == 200 {
		t.Fatal("挑战只能用一次")
	}
	// 没有挑战 cookie
	delete(e.jar, passkeyCookieLog)
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", e.org), false); code == 200 {
		t.Fatal("没有待验证记录应失败")
	}
	// 新挑战，旧断言（旧挑战签的）也不行
	e.loginBegin(t)
	if code, _ := e.do(t, "/login/passkey/finish", body, false); code == 200 {
		t.Fatal("旧挑战签的断言不能用在新挑战上")
	}
}

func TestPasskeyWrongOriginOrRP(t *testing.T) {
	e := newPkEnv(t)
	s := newSoftAuthn(t)
	e.register(t, s)

	// clientDataJSON 里的来源不对（钓鱼站）
	opts := e.loginBegin(t)
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", "https://panel.example.com.evil.io"), false); code == 200 {
		t.Fatal("来源不对应失败")
	}
	// http 来源
	opts = e.loginBegin(t)
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", "http://panel.example.com:8443"), false); code == 200 {
		t.Fatal("http 来源应失败")
	}
	// authData 的 RP ID 哈希不对
	opts = e.loginBegin(t)
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "evil.example.com", e.org), false); code == 200 {
		t.Fatal("RP ID 不对应失败")
	}
	// 请求的 Origin 头和主机名不符：Wrap 直接拒绝
	e.org = "https://evil.example.com"
	if code, _ := e.do(t, "/login/passkey/begin", []byte(`{}`), false); code != http.StatusForbidden {
		t.Fatalf("跨站 begin 应 403: %d", code)
	}
	// 没有 Origin 头：通行密钥接口不认
	e.org = ""
	if code, _ := e.do(t, "/login/passkey/begin", []byte(`{}`), false); code == 200 {
		t.Fatal("没 Origin 不应开始")
	}
	// 换个端口开始、原端口完成：来源要和开始时一致
	e.org = "https://panel.example.com:8443"
	opts = e.loginBegin(t)
	e.org = "https://panel.example.com"
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", "https://panel.example.com"), false); code == 200 {
		t.Fatal("来源与开始时不一致应失败")
	}
	// 别的域名：凭据按 RP ID 分开，换域名要重新添加
	e.org, e.host = "https://other.example.net", "other.example.net"
	if code, out := e.do(t, "/login/passkey/begin", []byte(`{}`), false); code == 200 || out["error"] != "没有通行密钥" {
		t.Fatalf("别的域名下没有通行密钥: %d %v", code, out)
	}
	// 用户验证（UV）没做
	e.org, e.host = "https://panel.example.com:8443", "panel.example.com:8443"
	opts = e.loginBegin(t)
	s.uv = false
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", e.org), false); code == 200 {
		t.Fatal("没做用户验证应失败")
	}
	s.uv = true
	// 签名计数倒退（疑似被复制）
	opts = e.loginBegin(t)
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", e.org), false); code != 200 {
		t.Fatalf("正常登录应成功: %d", code)
	}
	s.counter -= 2
	opts = e.loginBegin(t)
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", e.org), false); code == 200 {
		t.Fatal("签名计数倒退应拒绝")
	}
}

func TestPasskeyIPHostDisabled(t *testing.T) {
	e := newPkEnv(t)
	for _, h := range []string{"203.0.113.5:8443", "[2001:db8::1]:8443", "203.0.113.5"} {
		e.host = h
		e.org = "https://" + h
		code, out := e.do(t, "/login/passkey/begin", []byte(`{}`), false)
		if code == 200 || out["error"] != "需用域名访问" {
			t.Fatalf("%s 应提示需用域名访问: %d %v", h, code, out)
		}
		code, out = e.do(t, "/api/settings/passkeys/begin", []byte(`{"password":"`+e.auth.password+`"}`), true)
		if code == 200 || out["error"] != "需用域名访问" {
			t.Fatalf("%s 添加应提示需用域名访问: %d %v", h, code, out)
		}
		req := httptest.NewRequest(http.MethodGet, "https://"+h+"/api/settings/passkeys", nil)
		req.RemoteAddr = e.ip
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		var g map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &g)
		if g["ok"] != false || g["error"] != "需用域名访问" {
			t.Fatalf("%s 列表应标出不可用: %v", h, g)
		}
	}
	if !passkeyIsIP("fe80::1%eth0") || passkeyIsIP("a.example.com") {
		t.Fatal("passkeyIsIP 判断不对")
	}
}

func TestPasskeyLoginLockout(t *testing.T) {
	e := newPkEnv(t)
	s := newSoftAuthn(t)
	e.register(t, s)
	bad := newSoftAuthn(t) // 没注册过的密钥
	bad.userID = s.userID
	for i := 0; i < loginMaxFails; i++ {
		opts := e.loginBegin(t)
		if code, _ := e.do(t, "/login/passkey/finish", bad.get(t, opts, "panel.example.com", e.org), false); code != http.StatusUnauthorized {
			t.Fatalf("错误密钥应 401: %d", code)
		}
	}
	// 锁定：通行密钥和口令登录都不行
	if code, _ := e.do(t, "/login/passkey/begin", []byte(`{}`), false); code != http.StatusTooManyRequests {
		t.Fatalf("应已锁定: %d", code)
	}
	if !e.auth.blocked("203.0.113.9") {
		t.Fatal("来源 IP 应进入冷却")
	}
	// 别的 IP 不受影响
	e.ip = "198.51.100.7:1"
	opts := e.loginBegin(t)
	if code, _ := e.do(t, "/login/passkey/finish", s.get(t, opts, "panel.example.com", e.org), false); code != 200 {
		t.Fatalf("别的 IP 应能登录: %d", code)
	}
}

func TestPasskeyCLIClearAndPendingCap(t *testing.T) {
	e := newPkEnv(t)
	s := newSoftAuthn(t)
	e.register(t, s)
	if rc := passkeyMain([]string{"list", "-dir", e.dir}); rc != 0 {
		t.Fatalf("list 退出码 %d", rc)
	}
	if rc := passkeyMain([]string{"clear", "--dir=" + e.dir}); rc != 0 {
		t.Fatalf("clear 退出码 %d", rc)
	}
	if _, err := os.Stat(filepath.Join(e.dir, passkeyFile)); !os.IsNotExist(err) {
		t.Fatal("clear 后文件应删除")
	}
	// 面板不用重启就不认了
	if code, out := e.do(t, "/login/passkey/begin", []byte(`{}`), false); code == 200 || out["error"] != "没有通行密钥" {
		t.Fatalf("清掉后应没有通行密钥: %d %v", code, out)
	}
	if rc := passkeyMain([]string{"bogus"}); rc != 2 {
		t.Fatal("未知子命令应退出码 2")
	}
	// 未登录也能调的 begin：待验证记录有上限
	var p pkPendingMap
	for i := 0; i < passkeyPendMax+50; i++ {
		if _, err := p.put(&pkPending{kind: "login", exp: time.Now().Add(passkeyPendTTL)}); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.m) > passkeyPendMax {
		t.Fatalf("待验证记录应有上限: %d", len(p.m))
	}
}

func TestPasskeyLoginPageMarkup(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/login", nil)
	html := loginHTMLFor(req)
	if !strings.Contains(html, "通行密钥登录") || !strings.Contains(html, "function pkLogin") {
		t.Fatal("登录页应有通行密钥登录按钮和脚本")
	}
	if strings.Contains(html, "{{PKJS}}") || strings.Contains(strings.ToLower(html), " onclick=") {
		t.Fatal("登录页不应有未替换占位或内联事件属性")
	}
	if !strings.Contains(indexHTML, "function pkRegister") || !strings.Contains(indexHTML, `id="pkList"`) || strings.Contains(indexHTML, `id="taPk"`) {
		t.Fatal("主页面应带通行密钥脚本、设置区，终端不再有通行密钥按钮")
	}
}
