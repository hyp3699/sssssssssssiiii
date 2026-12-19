package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// 通行密钥（WebAuthn / passkey，v1.7.7）。
//
// - 只用可发现凭据（resident key），userVerification 一律 required：
//   通行密钥 = 持有设备 + 设备上的指纹/面容/PIN，抗钓鱼，所以单独一次就算完整登录，
//   不再要口令和两步验证码；口令 + 两步验证留作后备。
// - RP ID 取本次请求的主机名（可信 nginx 给的 Host / X-Forwarded-Host，去掉端口），
//   来源必须是 https://主机名[:端口]。IP 访问不能用 WebAuthn（浏览器不认 IP 做 RP ID）。
// - 凭据按 RP ID 分开存：换了域名要重新添加。
// - 存 <workdir>/passkeys.json（0600，原子写）。每次操作都从磁盘读，
//   `fanout passkey clear` 删掉文件后面板马上就不认了，不用重启。
// - 挑战一次性、2 分钟有效，存在服务端的待验证记录里，浏览器只拿一个
//   HttpOnly cookie 指向它；取出即作废，成功失败都一样。

const (
	passkeyFile      = "passkeys.json"
	passkeyMax       = 20
	passkeyNameMax   = 32
	passkeyPendTTL   = 2 * time.Minute
	passkeyPendMax   = 256
	passkeyRPName    = "fanout"
	passkeyUserName  = "fanout"
	passkeyCookieReg = "fanout_pk_reg"
	passkeyCookieLog = "fanout_pk_login"
	passkeyCookieTrm = "fanout_pk_term"
	// 12 小时安全验证锁（unlock.go）：已登录会话再验一次通行密钥
	passkeyCookieUnlk = "fanout_pk_unlock"
)

// passkeyFailDelay 验证失败后拖一下，拖慢暴力尝试（测试里设 0）。
var passkeyFailDelay = 600 * time.Millisecond

var (
	errPasskeyIPHost = errors.New("需用域名访问")
	errPasskeyOrigin = errors.New("来源不对")
	errPasskeyNone   = errors.New("没有通行密钥")
	errPasskeyFail   = errors.New("通行密钥验证失败")
)

// passkeyRec 是一条已注册的通行密钥。
type passkeyRec struct {
	RPID     string              `json:"rp_id"`
	Name     string              `json:"name"`
	Created  time.Time           `json:"created"`
	LastUsed time.Time           `json:"last_used,omitempty"`
	Cred     webauthn.Credential `json:"cred"`
}

type passkeyData struct {
	// UserID 是 WebAuthn 的 user handle：首次添加时随机生成，跟用户名无关（改用户名不用重加）。
	UserID []byte       `json:"user_id"`
	Keys   []passkeyRec `json:"keys"`
}

// passkeyStore 管 passkeys.json。读写都加锁；读每次都走磁盘。
type passkeyStore struct {
	path string
	mu   sync.Mutex
}

func newPasskeyStore(dir string) *passkeyStore {
	return &passkeyStore{path: filepath.Join(dir, passkeyFile)}
}

func (s *passkeyStore) loadLocked() (*passkeyData, error) {
	blob, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return &passkeyData{}, nil
	}
	if err != nil {
		return nil, err
	}
	var d passkeyData
	if err := json.Unmarshal(blob, &d); err != nil {
		return nil, fmt.Errorf("通行密钥文件损坏: %w", err)
	}
	return &d, nil
}

func (s *passkeyStore) saveLocked(d *passkeyData) error {
	if len(d.Keys) == 0 && len(d.UserID) == 0 {
		if err := os.Remove(s.path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	blob, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, blob, 0600)
}

func (s *passkeyStore) load() (*passkeyData, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

// update 读-改-写，fn 返回错误就不落盘。
func (s *passkeyStore) update(fn func(d *passkeyData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.loadLocked()
	if err != nil {
		return err
	}
	if err := fn(d); err != nil {
		return err
	}
	return s.saveLocked(d)
}

// clear 删掉全部通行密钥，返回删了几把。
func (s *passkeyStore) clear() (int, error) {
	n := 0
	err := s.update(func(d *passkeyData) error {
		n = len(d.Keys)
		d.Keys, d.UserID = nil, nil
		return nil
	})
	return n, err
}

// pkStore 通行密钥存储；测试里手搓的 Auth 没有 dir 时落到临时空目录名上（读不到即为空）。
func (a *Auth) pkStore() *passkeyStore {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pk == nil {
		a.pk = newPasskeyStore(a.dir)
	}
	return a.pk
}

// pkUser 把某个 RP ID 下的凭据包成 webauthn.User。
type pkUser struct {
	id    []byte
	creds []webauthn.Credential
}

func (u *pkUser) WebAuthnID() []byte                         { return u.id }
func (u *pkUser) WebAuthnName() string                       { return passkeyUserName }
func (u *pkUser) WebAuthnDisplayName() string                { return passkeyUserName }
func (u *pkUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (d *passkeyData) user(rpID string) *pkUser {
	u := &pkUser{id: d.UserID}
	for _, k := range d.Keys {
		if strings.EqualFold(k.RPID, rpID) {
			u.creds = append(u.creds, k.Cred)
		}
	}
	return u
}

// ---- RP ID / 来源 ----

// passkeyHostOK 只读判定：这个请求的访问方式能不能用通行密钥，能就返回 RP ID。
// 只看主机名（域名、非 IP）和是不是 HTTPS，**不看 Origin 头**：
// 浏览器发 GET 不带 Origin，验证窗拉状态（GET /api/unlock）用 passkeyRP 判会恒失败。
func (a *Auth) passkeyHostOK(r *http.Request) (string, error) {
	host := a.passkeyHost(r)
	if host == "" {
		return "", errPasskeyOrigin
	}
	if passkeyIsIP(host) {
		return "", errPasskeyIPHost
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return "", errPasskeyOrigin
		}
	}
	if !a.isHTTPS(r) {
		return "", errPasskeyOrigin
	}
	return host, nil
}

// passkeyRP 从请求推出 RP ID 和期望来源。
// 主机名只采信 r.Host 或可信反代的 X-Forwarded-Host（同 originIsHost）；
// 是 IP 就报 errPasskeyIPHost。来源取浏览器的 Origin 头：必须是 https，
// 主机名与 RP ID 相同，端口随意（面板可能挂在非 443 端口，nginx 的 $host 不带端口）。
// 只有 begin / finish 这类真正签发、校验挑战的流程走这里。
func (a *Auth) passkeyRP(r *http.Request) (rpID, origin string, err error) {
	host, err := a.passkeyHostOK(r)
	if err != nil {
		return "", "", err
	}
	src := r.Header.Get("Origin")
	u, perr := url.Parse(src)
	if src == "" || perr != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" || u.User != nil ||
		!strings.EqualFold(u.Hostname(), host) {
		return "", "", errPasskeyOrigin
	}
	return host, "https://" + strings.ToLower(u.Host), nil
}

// passkeyHost 本次请求的主机名（小写、去端口和方括号）。
func (a *Auth) passkeyHost(r *http.Request) string {
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" && a.trustedProxy(r) {
		host = fh
	}
	host = strings.TrimSpace(host)
	if h, _, e := net.SplitHostPort(host); e == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
}

// passkeyIsIP 主机名是不是 IP（含 IPv6、带 zone 的写法）。
func passkeyIsIP(host string) bool {
	h := strings.Trim(host, "[]")
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	return net.ParseIP(h) != nil
}

func newWebAuthn(rpID, origin string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:                  rpID,
		RPDisplayName:         passkeyRPName,
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: protocol.ResidentKeyRequired(),
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyPendTTL, TimeoutUVD: passkeyPendTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: passkeyPendTTL, TimeoutUVD: passkeyPendTTL},
		},
	})
}

// ---- 待验证记录（一次性挑战） ----

type pkPending struct {
	kind    string // reg / login / term
	rpID    string
	origin  string
	sess    [32]byte // reg / term：绑定发起的浏览器会话
	name    string   // reg：密钥名
	session webauthn.SessionData
	exp     time.Time
}

type pkPendingMap struct {
	mu sync.Mutex
	m  map[string]*pkPending
}

func (p *pkPendingMap) put(rec *pkPending) (string, error) {
	tok, err := randomToken(24)
	if err != nil {
		return "", err
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]*pkPending{}
	}
	for k, v := range p.m {
		if now.After(v.exp) {
			delete(p.m, k)
		}
	}
	// 登录的 begin 不用登录就能调：设上限，满了丢掉最早过期的，防内存被刷爆
	for len(p.m) >= passkeyPendMax {
		var oldK string
		var oldT time.Time
		for k, v := range p.m {
			if oldK == "" || v.exp.Before(oldT) {
				oldK, oldT = k, v.exp
			}
		}
		delete(p.m, oldK)
	}
	p.m[tok] = rec
	return tok, nil
}

// take 取出并作废（只能用一次）。过期、类型不符都返回 nil。
func (p *pkPendingMap) take(tok, kind string) *pkPending {
	if tok == "" {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, ok := p.m[tok]
	if !ok {
		return nil
	}
	delete(p.m, tok)
	if rec.kind != kind || time.Now().After(rec.exp) {
		return nil
	}
	return rec
}

func (a *Auth) setPendingCookie(w http.ResponseWriter, r *http.Request, name, tok string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: tok, Path: "/", HttpOnly: true,
		Secure: a.isHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: int(passkeyPendTTL.Seconds())})
}

func clearPendingCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
}

// takePending 按 cookie 取待验证记录，并核对来源与会话。
func (a *Auth) takePending(w http.ResponseWriter, r *http.Request, cookie, kind, sess string) (*pkPending, error) {
	c, err := r.Cookie(cookie)
	clearPendingCookie(w, cookie)
	if err != nil {
		return nil, errPasskeyFail
	}
	rec := a.pkPend.take(c.Value, kind)
	if rec == nil {
		return nil, errPasskeyFail
	}
	rpID, origin, err := a.passkeyRP(r)
	if err != nil {
		return nil, err
	}
	if rpID != rec.rpID || origin != rec.origin {
		return nil, errPasskeyOrigin
	}
	if kind != "login" && rec.sess != sha256.Sum256([]byte(sess)) {
		return nil, errPasskeyFail
	}
	return rec, nil
}

// ---- 仪式 ----

// passkeyBeginReg 开始添加：返回给 navigator.credentials.create 的参数。
func (a *Auth) passkeyBeginReg(w http.ResponseWriter, r *http.Request, sess, name string) (*protocol.CredentialCreation, error) {
	rpID, origin, err := a.passkeyRP(r)
	if err != nil {
		return nil, err
	}
	var user *pkUser
	err = a.pkStore().update(func(d *passkeyData) error {
		if len(d.Keys) >= passkeyMax {
			return fmt.Errorf("最多 %d 个", passkeyMax)
		}
		if len(d.UserID) == 0 {
			id := make([]byte, 32)
			if _, err := rand.Read(id); err != nil {
				return err
			}
			d.UserID = id
		}
		user = d.user(rpID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	wa, err := newWebAuthn(rpID, origin)
	if err != nil {
		return nil, err
	}
	var excl []protocol.CredentialDescriptor
	for _, c := range user.creds {
		excl = append(excl, c.Descriptor())
	}
	opts := []webauthn.RegistrationOption{webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired)}
	if len(excl) > 0 {
		opts = append(opts, webauthn.WithExclusions(excl))
	}
	creation, sd, err := wa.BeginRegistration(user, opts...)
	if err != nil {
		return nil, err
	}
	tok, err := a.pkPend.put(&pkPending{kind: "reg", rpID: rpID, origin: origin, sess: sha256.Sum256([]byte(sess)),
		name: name, session: *sd, exp: time.Now().Add(passkeyPendTTL)})
	if err != nil {
		return nil, err
	}
	a.setPendingCookie(w, r, passkeyCookieReg, tok)
	return creation, nil
}

// passkeyFinishReg 校验浏览器返回的注册结果并保存。
func (a *Auth) passkeyFinishReg(w http.ResponseWriter, r *http.Request, sess string, raw []byte) (*passkeyRec, error) {
	rec, err := a.takePending(w, r, passkeyCookieReg, "reg", sess)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return nil, errPasskeyFail
	}
	wa, err := newWebAuthn(rec.rpID, rec.origin)
	if err != nil {
		return nil, err
	}
	var out passkeyRec
	err = a.pkStore().update(func(d *passkeyData) error {
		if len(d.UserID) == 0 || !bytes.Equal(d.UserID, rec.session.UserID) {
			return errPasskeyFail
		}
		if len(d.Keys) >= passkeyMax {
			return fmt.Errorf("最多 %d 个", passkeyMax)
		}
		cred, cerr := wa.CreateCredential(d.user(rec.rpID), rec.session, parsed)
		if cerr != nil {
			return errPasskeyFail
		}
		if !cred.Flags.UserVerified {
			return errPasskeyFail
		}
		for _, k := range d.Keys {
			if bytes.Equal(k.Cred.ID, cred.ID) {
				return errors.New("已添加过")
			}
		}
		out = passkeyRec{RPID: rec.rpID, Name: rec.name, Created: time.Now(), Cred: *cred}
		d.Keys = append(d.Keys, out)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// passkeyBeginLogin 开始验证。kind=login：登录页，不限定凭据（可发现凭据）；
// kind=term：已登录会话开终端前再验一次，只列本域名下的凭据；
// kind=unlock：「VPS / 设置」的 12 小时安全验证（同 term，绑定当前会话）。
func (a *Auth) passkeyBeginLogin(w http.ResponseWriter, r *http.Request, kind, sess string) (*protocol.CredentialAssertion, error) {
	rpID, origin, err := a.passkeyRP(r)
	if err != nil {
		return nil, err
	}
	d, err := a.pkStore().load()
	if err != nil {
		return nil, err
	}
	user := d.user(rpID)
	if len(user.creds) == 0 || len(d.UserID) == 0 {
		return nil, errPasskeyNone
	}
	wa, err := newWebAuthn(rpID, origin)
	if err != nil {
		return nil, err
	}
	var (
		assertion *protocol.CredentialAssertion
		sd        *webauthn.SessionData
		cookie    = passkeyCookieLog
	)
	switch kind {
	case "term":
		cookie = passkeyCookieTrm
	case "unlock":
		cookie = passkeyCookieUnlk
	}
	if kind == "term" || kind == "unlock" {
		assertion, sd, err = wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	} else {
		assertion, sd, err = wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		return nil, err
	}
	tok, err := a.pkPend.put(&pkPending{kind: kind, rpID: rpID, origin: origin, sess: sha256.Sum256([]byte(sess)),
		session: *sd, exp: time.Now().Add(passkeyPendTTL)})
	if err != nil {
		return nil, err
	}
	a.setPendingCookie(w, r, cookie, tok)
	return assertion, nil
}

// passkeyFinishLogin 校验断言：签名、挑战、来源、RP ID、用户验证、签名计数；
// 通过后记下最后使用时间和新计数。返回所用密钥的名字。
func (a *Auth) passkeyFinishLogin(w http.ResponseWriter, r *http.Request, kind, sess string, raw []byte) (string, error) {
	cookie := passkeyCookieLog
	switch kind {
	case "term":
		cookie = passkeyCookieTrm
	case "unlock":
		cookie = passkeyCookieUnlk
	}
	rec, err := a.takePending(w, r, cookie, kind, sess)
	if err != nil {
		return "", err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return "", errPasskeyFail
	}
	wa, err := newWebAuthn(rec.rpID, rec.origin)
	if err != nil {
		return "", err
	}
	name := ""
	err = a.pkStore().update(func(d *passkeyData) error {
		user := d.user(rec.rpID)
		if len(user.creds) == 0 || len(d.UserID) == 0 {
			return errPasskeyFail
		}
		var cred *webauthn.Credential
		var verr error
		if kind == "term" || kind == "unlock" {
			if !bytes.Equal(rec.session.UserID, d.UserID) {
				return errPasskeyFail
			}
			cred, verr = wa.ValidateLogin(user, rec.session, parsed)
		} else {
			cred, verr = wa.ValidateDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
				if !bytes.Equal(userHandle, d.UserID) {
					return nil, errPasskeyFail
				}
				return user, nil
			}, rec.session, parsed)
		}
		if verr != nil {
			return errPasskeyFail
		}
		if !cred.Flags.UserVerified {
			return errPasskeyFail
		}
		// 计数器没往前走（且不是一直为 0 的同步型密钥）：可能被克隆，拒绝
		if cred.Authenticator.CloneWarning {
			log.Printf("通行密钥签名计数异常（可能被复制），已拒绝")
			return errPasskeyFail
		}
		for i := range d.Keys {
			k := &d.Keys[i]
			if strings.EqualFold(k.RPID, rec.rpID) && bytes.Equal(k.Cred.ID, cred.ID) {
				k.Cred.Authenticator.SignCount = cred.Authenticator.SignCount
				k.Cred.Flags.BackupState = cred.Flags.BackupState
				k.LastUsed = time.Now()
				name = k.Name
				return nil
			}
		}
		return errPasskeyFail
	})
	if err != nil {
		return "", err
	}
	return name, nil
}

// ---- 列表 / 删除 ----

type passkeyView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	RPID     string `json:"rp_id"`
	Created  int64  `json:"created"`
	LastUsed int64  `json:"last_used"`
}

func passkeyIDString(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

// passkeyCount 某个 RP ID 下有几把通行密钥：验证窗据此决定默认走通行密钥还是口令。
func (a *Auth) passkeyCount(rpID string) int {
	d, err := a.pkStore().load()
	if err != nil {
		return 0
	}
	n := 0
	for _, k := range d.Keys {
		if strings.EqualFold(k.RPID, rpID) {
			n++
		}
	}
	return n
}

func (a *Auth) passkeyList() ([]passkeyView, error) {
	d, err := a.pkStore().load()
	if err != nil {
		return nil, err
	}
	out := make([]passkeyView, 0, len(d.Keys))
	for _, k := range d.Keys {
		v := passkeyView{ID: passkeyIDString(k.Cred.ID), Name: k.Name, RPID: k.RPID, Created: k.Created.Unix()}
		if !k.LastUsed.IsZero() {
			v.LastUsed = k.LastUsed.Unix()
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created < out[j].Created })
	return out, nil
}

func (a *Auth) passkeyDelete(id string) (string, error) {
	name := ""
	err := a.pkStore().update(func(d *passkeyData) error {
		for i, k := range d.Keys {
			if passkeyIDString(k.Cred.ID) == id {
				name = k.Name
				d.Keys = append(d.Keys[:i], d.Keys[i+1:]...)
				return nil
			}
		}
		return errors.New("不存在")
	})
	return name, err
}

func passkeyName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		s = "通行密钥"
	}
	if utf8.RuneCountInString(s) > passkeyNameMax {
		return "", fmt.Errorf("名称最多 %d 字", passkeyNameMax)
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return "", errors.New("名称含非法字符")
		}
	}
	return s, nil
}

// reconfirm 添加通行密钥前的再确认：口令或两步验证码，对一个就行。
func (a *Auth) reconfirm(pw, code string) bool {
	if pw != "" && a.check(pw) {
		return true
	}
	a.mu.RLock()
	secret := a.totpSecret
	a.mu.RUnlock()
	if secret == "" || strings.TrimSpace(code) == "" {
		return false
	}
	step, ok := totpMatchStep(secret, code)
	return ok && a.totpConsume(secret, step)
}

// ---- HTTP ----

func passkeyErrText(err error) string {
	switch {
	case errors.Is(err, errPasskeyIPHost), errors.Is(err, errPasskeyOrigin), errors.Is(err, errPasskeyNone):
		return err.Error()
	}
	return errPasskeyFail.Error()
}

// handlePasskeyLogin 登录页的通行密钥登录（未登录可调）：
// POST /login/passkey/begin  → 断言参数
// POST /login/passkey/finish → 校验，过了发会话 cookie
func (a *Auth) handlePasskeyLogin(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	switch r.URL.Path {
	case "/login/passkey/begin", "/login/passkey/finish":
	default:
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
		return
	}
	if a.blocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "登录失败次数过多，请 2 分钟后再试"})
		return
	}
	if r.URL.Path == "/login/passkey/begin" {
		opts, err := a.passkeyBeginLogin(w, r, "login", "")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": passkeyErrText(err)})
			return
		}
		writeJSON(w, http.StatusOK, opts)
		return
	}
	raw, err := readBodyLimited(w, r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式不对"})
		return
	}
	name, err := a.passkeyFinishLogin(w, r, "login", "", raw)
	if err != nil {
		a.recordFail(ip)
		recordOp("面板登录失败", ip+" 通行密钥", err)
		time.Sleep(passkeyFailDelay)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": passkeyErrText(err)})
		return
	}
	a.clearFails(ip)
	tok, err := a.issue()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	recordOp("面板登录", ip+" 通行密钥 "+truncate(name, 32), nil)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true,
		Secure: a.isHTTPS(r), SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	writeJSON(w, http.StatusOK, map[string]string{"ok": "已登录"})
}

func readBodyLimited(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("空")
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(http.MaxBytesReader(w, r.Body, 64<<10)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// browserSession 只认浏览器会话（本机脚本令牌不行）。
func browserSession(r *http.Request) (string, bool) {
	sess := sessionFrom(r)
	if sess == "" || r.Header.Get("X-Fanout-Local") != "" {
		return "", false
	}
	return sess, true
}

// apiPasskeys 设置里的通行密钥：
// GET  /api/settings/passkeys          → {keys, host, ok}
// POST /api/settings/passkeys          {action:"delete", id}
// POST /api/settings/passkeys/begin    {name, password, code} → 创建参数
// POST /api/settings/passkeys/finish   {credential}
func apiPasskeys(auth *Auth) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := newAPICtx(w, r)
		switch r.URL.Path {
		case "/api/settings/passkeys":
			if r.Method == http.MethodPost {
				var in struct {
					Action string `json:"action"`
					ID     string `json:"id"`
				}
				if !c.decode(&in) {
					return
				}
				if in.Action != "delete" {
					c.fail(http.StatusBadRequest, "未知操作")
					return
				}
				name, err := auth.passkeyDelete(in.ID)
				recordOp("删除通行密钥", name, err)
				if err != nil {
					c.fail(http.StatusBadRequest, "%s", err.Error())
					return
				}
			}
			keys, err := auth.passkeyList()
			if err != nil {
				c.fail(http.StatusInternalServerError, "%s", err.Error())
				return
			}
			host := auth.passkeyHost(r)
			out := map[string]any{"keys": keys, "host": host, "ok": true}
			if passkeyIsIP(host) {
				out["ok"], out["host"], out["error"] = false, "", errPasskeyIPHost.Error()
			}
			c.ok(out)
		case "/api/settings/passkeys/begin":
			if !c.needMethod(http.MethodPost) {
				return
			}
			sess, ok := browserSession(r)
			if !ok {
				c.fail(http.StatusForbidden, "只能在网页上操作")
				return
			}
			var in struct {
				Name     string `json:"name"`
				Password string `json:"password"`
				Code     string `json:"code"`
			}
			if !c.decode(&in) {
				return
			}
			name, err := passkeyName(in.Name)
			if err != nil {
				c.fail(http.StatusBadRequest, "%s", err.Error())
				return
			}
			ip := auth.clientIP(r)
			if auth.blocked(ip) {
				c.fail(http.StatusTooManyRequests, "失败次数过多，请 2 分钟后再试")
				return
			}
			if !auth.reconfirm(in.Password, in.Code) {
				auth.recordFail(ip)
				recordOp("添加通行密钥", ip, errors.New("口令或验证码不对"))
				time.Sleep(passkeyFailDelay)
				c.fail(http.StatusForbidden, "口令或验证码不对")
				return
			}
			auth.clearFails(ip)
			opts, err := auth.passkeyBeginReg(w, r, sess, name)
			if err != nil {
				c.fail(http.StatusBadRequest, "%s", passkeyRegErrText(err))
				return
			}
			c.ok(opts)
		case "/api/settings/passkeys/finish":
			if !c.needMethod(http.MethodPost) {
				return
			}
			sess, ok := browserSession(r)
			if !ok {
				c.fail(http.StatusForbidden, "只能在网页上操作")
				return
			}
			raw, err := readBodyLimited(w, r)
			if err != nil {
				c.fail(http.StatusBadRequest, "请求格式不对")
				return
			}
			rec, err := auth.passkeyFinishReg(w, r, sess, raw)
			if err != nil {
				recordOp("添加通行密钥", auth.clientIP(r), err)
				c.fail(http.StatusBadRequest, "%s", passkeyRegErrText(err))
				return
			}
			recordOp("添加通行密钥", rec.Name+" @ "+rec.RPID, nil)
			c.ok(map[string]any{"ok": true, "name": rec.Name})
		default:
			c.fail(http.StatusNotFound, "没有这个接口")
		}
	}
}

func passkeyRegErrText(err error) string {
	msg := err.Error()
	if strings.HasPrefix(msg, "最多 ") || msg == "已添加过" {
		return msg
	}
	return passkeyErrText(err)
}

// ---- 命令行：fanout passkey list|clear [-dir /var/lib/fanout] ----

func passkeyMain(args []string) int {
	dir := "/var/lib/fanout"
	var cmd string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-dir" || a == "--dir":
			if i+1 < len(args) {
				dir = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "-dir=") || strings.HasPrefix(a, "--dir="):
			dir = a[strings.IndexByte(a, '=')+1:]
		case cmd == "":
			cmd = a
		}
	}
	st := newPasskeyStore(dir)
	switch cmd {
	case "list":
		d, err := st.load()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if len(d.Keys) == 0 {
			fmt.Println("没有通行密钥")
			return 0
		}
		for _, k := range d.Keys {
			last := "-"
			if !k.LastUsed.IsZero() {
				last = k.LastUsed.Local().Format("2006-01-02 15:04")
			}
			fmt.Printf("%s\t%s\t添加 %s\t最后使用 %s\n", k.Name, k.RPID, k.Created.Local().Format("2006-01-02 15:04"), last)
		}
		return 0
	case "clear":
		n, err := st.clear()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("已删除 %d 个通行密钥\n", n)
		return 0
	}
	fmt.Fprintln(os.Stderr, "用法: fanout passkey list|clear [-dir /var/lib/fanout]")
	return 2
}
