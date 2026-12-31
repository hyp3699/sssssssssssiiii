package main

// 12 小时安全验证锁（v1.7.21）：顶部「VPS」与其右边的「设置」两个入口，打开前先验一次身份。
//
//   - 验证方式：面板口令（开了两步验证还要验证码），或已绑定的通行密钥（有通行密钥时默认走它）。
//   - 验证过在当前登录会话上记 12 小时：这期间再点「VPS」「设置」不再问。
//   - 退出登录、改口令 / 用户名、踢掉其他会话、会话过期，解锁状态一起作废（见 RevokeOthers、
//     handleLogout、SetPassword）。
//   - 前端拦一层不够：所有 VPS 管理（/api/servers*、/api/term*、/api/ssh*、/api/fwmgr*）与
//     系统设置的敏感接口都在服务端再验一次，没解锁回 403 + {"need_unlock":true}。
//     首页、节点、订阅、出口隧道、子机 /_fo/rev 这些不受影响。
//   - 只拦浏览器会话：带本机令牌（X-Fanout-Local，只有 root 能读）的请求放行。子机在转发布局下
//     由主面板经 mTLS 转来，解锁在主面板那一步已经验过；本机脚本本来就等于 root 权限。

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

const unlockTTL = 12 * time.Hour

// unlockPathPrefixes 需要解锁的接口前缀（auth.Wrap 之后、剥掉访问路径的干净路径）。
var unlockPathPrefixes = []string{
	"/api/servers",  // 多 VPS 管理：增删改、反向加入命令、密钥登录
	"/api/term",     // 网页终端 / 文件管理
	"/api/ssh",      // SSH 客户端（v1.7.21）
	"/api/fwmgr",    // 防火墙管理与密钥登录
	"/api/settings", // 系统设置：口令、两步验证、通行密钥、登录会话
}

// needsUnlock 这个请求要不要解锁。
func needsUnlock(method, p string) bool {
	// 地区判定修正的只读查看（当前连接 IP + 判定省份 + 修正列表）不设防：
	// 端口/节点弹窗不用解锁就能打开，这一行数据跟着显示（仍需登录）。
	// 点「修正IP」保存是 POST，改访问判定，保留安全验证。
	if method == http.MethodGet && p == "/api/settings/province-overrides" {
		return false
	}
	for _, pre := range unlockPathPrefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

// ---- 解锁状态（挂在登录会话上） ----

// grantUnlock 给一个会话记 12 小时解锁；不超过会话自身有效期。
func (a *Auth) grantUnlock(sess string) {
	if sess == "" {
		return
	}
	now := time.Now()
	exp := now.Add(unlockTTL)
	a.mu.Lock()
	defer a.mu.Unlock()
	if se, ok := a.sessions[sess]; ok && se.Before(exp) {
		exp = se
	}
	if a.unlock == nil {
		a.unlock = map[string]time.Time{}
	}
	a.unlock[sess] = exp
}

// unlockLeft 这个会话还剩多久解锁；没解锁 / 过期返回 0。
func (a *Auth) unlockLeft(sess string) time.Duration {
	if sess == "" {
		return 0
	}
	now := time.Now()
	a.mu.RLock()
	exp, ok := a.unlock[sess]
	a.mu.RUnlock()
	if !ok || now.After(exp) {
		return 0
	}
	return exp.Sub(now)
}

func (a *Auth) clearUnlock(sess string) {
	a.mu.Lock()
	delete(a.unlock, sess)
	a.mu.Unlock()
}

// clearAllUnlocks 全部作废（改口令后用：旧口令换来的信任不再算数）。
func (a *Auth) clearAllUnlocks() {
	a.mu.Lock()
	a.unlock = nil
	a.mu.Unlock()
}

// ---- 中间件 ----

// unlockGate 拦需要解锁的接口：没解锁直接 403 + need_unlock，前端据此弹验证窗。
func unlockGate(a *Auth, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a == nil || !needsUnlock(r.Method, r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		sess := sessionFrom(r)
		if sess == "" {
			// 本机令牌（root 才能读）调用：主面板已在它那层验过解锁，本机脚本本就等于 root。
			if r.Header.Get("X-Fanout-Local") != "" && fromLoopback(r) {
				next.ServeHTTP(w, r)
				return
			}
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "需要安全验证", "need_unlock": true})
			return
		}
		if a.unlockLeft(sess) <= 0 {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "需要安全验证", "need_unlock": true})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- 接口 ----

var (
	errUnlockPass = errors.New("口令不正确")
	errUnlockCode = errors.New("验证码不正确")
)

// unlockWithPassword 口令（开了两步验证连验证码一起）验证一次身份。
func (a *Auth) unlockWithPassword(pw, code string) bool {
	if strings.TrimSpace(pw) == "" {
		return false
	}
	if a.TOTPEnabled() {
		// 开了 2FA：用户名固定是本面板的，口令和验证码都要对。
		return a.checkLogin(a.Username(), pw, code)
	}
	return a.check(pw)
}

// registerUnlockRoutes 挂上验证锁的接口（都在登录之后，本身不受解锁限制）。
func registerUnlockRoutes(mux *http.ServeMux, a *Auth) {
	mux.HandleFunc("/api/unlock", func(w http.ResponseWriter, r *http.Request) {
		if a == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unlocked": true})
			return
		}
		sess := sessionFrom(r)
		left := int(a.unlockLeft(sess).Seconds())
		out := map[string]any{
			"ok":       true,
			"unlocked": left > 0,
			"left":     left,
			"ttl":      int(unlockTTL.Seconds()),
			"totp":     a.TOTPEnabled(),
			"passkey":  false,
		}
		// 通行密钥能不能用：绑过 + 当前访问方式符合 WebAuthn（域名 + HTTPS）。
		// 这里只能做不看 Origin 头的只读判定：GET 请求浏览器不带 Origin，
		// 用 passkeyRP 判会恒失败，前端就退回口令框了（v1.7.22 修）。
		if host, err := a.passkeyHostOK(r); err != nil {
			out["passkey_hint"] = passkeyErrText(err)
		} else if n := a.passkeyCount(host); n > 0 {
			out["passkey"] = true
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("/api/unlock/password", func(w http.ResponseWriter, r *http.Request) {
		c := newAPICtx(w, r)
		if !c.needMethod(http.MethodPost) {
			return
		}
		if a == nil {
			c.fail(http.StatusForbidden, "未启用")
			return
		}
		sess, ok := browserSession(r)
		if !ok {
			c.fail(http.StatusForbidden, "只能在网页上操作")
			return
		}
		var in struct {
			Password string `json:"password"`
			Code     string `json:"code"`
		}
		if !c.decode(&in) {
			return
		}
		ip := a.clientIP(r)
		// 跟登录共用一套失败节流：偷到会话的人不能在这里无限猜口令。
		if a.blocked(ip) {
			c.fail(http.StatusTooManyRequests, "失败次数过多，请 2 分钟后再试")
			return
		}
		if !a.unlockWithPassword(in.Password, in.Code) {
			a.recordFail(ip)
			recordOp("安全验证失败", ip+" 口令", errUnlockPass)
			time.Sleep(passkeyFailDelay)
			c.fail(http.StatusForbidden, "口令或验证码不对")
			return
		}
		a.clearFails(ip)
		a.grantUnlock(sess)
		recordOp("安全验证", ip+" 口令", nil)
		c.ok(map[string]any{"ok": true, "left": int(unlockTTL.Seconds())})
	})

	mux.HandleFunc("/api/unlock/passkey/begin", func(w http.ResponseWriter, r *http.Request) {
		c := newAPICtx(w, r)
		if !c.needMethod(http.MethodPost) {
			return
		}
		if a == nil {
			c.fail(http.StatusForbidden, "未启用")
			return
		}
		sess, ok := browserSession(r)
		if !ok {
			c.fail(http.StatusForbidden, "只能在网页上操作")
			return
		}
		if a.blocked(a.clientIP(r)) {
			c.fail(http.StatusTooManyRequests, "失败次数过多，请 2 分钟后再试")
			return
		}
		opts, err := a.passkeyBeginLogin(w, r, "unlock", sess)
		if err != nil {
			c.fail(http.StatusBadRequest, "%s", passkeyErrText(err))
			return
		}
		c.ok(opts)
	})

	mux.HandleFunc("/api/unlock/passkey/finish", func(w http.ResponseWriter, r *http.Request) {
		c := newAPICtx(w, r)
		if !c.needMethod(http.MethodPost) {
			return
		}
		if a == nil {
			c.fail(http.StatusForbidden, "未启用")
			return
		}
		sess, ok := browserSession(r)
		if !ok {
			c.fail(http.StatusForbidden, "只能在网页上操作")
			return
		}
		ip := a.clientIP(r)
		if a.blocked(ip) {
			c.fail(http.StatusTooManyRequests, "失败次数过多，请 2 分钟后再试")
			return
		}
		raw, err := readBodyLimited(w, r)
		if err != nil {
			c.fail(http.StatusBadRequest, "请求格式不对")
			return
		}
		name, err := a.passkeyFinishLogin(w, r, "unlock", sess, raw)
		if err != nil {
			a.recordFail(ip)
			recordOp("安全验证失败", ip+" 通行密钥", err)
			time.Sleep(passkeyFailDelay)
			c.fail(http.StatusForbidden, "%s", passkeyErrText(err))
			return
		}
		a.clearFails(ip)
		a.grantUnlock(sess)
		recordOp("安全验证", ip+" 通行密钥 "+truncate(name, 32), nil)
		c.ok(map[string]any{"ok": true, "left": int(unlockTTL.Seconds())})
	})
}
