package main

// v1.7.22：验证窗拉状态走的是 GET /api/unlock，浏览器发 GET 不带 Origin 头。
// 之前这里用要求 Origin 的 passkeyRP 判「能不能用通行密钥」，passkey 恒为 false，
// 绑了通行密钥也退回口令框。现在只读判定走 passkeyHostOK（域名 + HTTPS，不看 Origin），
// begin / finish 那两步 POST 仍然严格校验来源。

import (
	"net/http"
	"testing"
)

// dropOrigin 模拟浏览器发 GET：没有 Origin 头。
func dropOrigin(r *http.Request) { r.Header.Del("Origin") }

func TestUnlockStatePasskeyWithoutOrigin(t *testing.T) {
	e := newUnlockEnv(t)

	// 没绑通行密钥：不带 Origin 也只是 false，且不该给「用不了通行密钥」的提示
	code, st := e.do(t, http.MethodGet, "/api/unlock", "", dropOrigin)
	if code != 200 || st["passkey"] != false || st["passkey_hint"] != nil {
		t.Fatalf("没绑通行密钥时状态不对: %d %v", code, st)
	}

	// 绑一把通行密钥（添加要再确认口令）
	if code, out := e.do(t, http.MethodPost, "/api/unlock/password", `{"password":"secret123"}`); code != 200 {
		t.Fatalf("解锁失败: %d %v", code, out)
	}
	sa := newSoftAuthn(t)
	code, opts := e.do(t, http.MethodPost, "/api/settings/passkeys/begin", `{"name":"手机","password":"secret123"}`)
	if code != 200 {
		t.Fatalf("添加通行密钥开始失败: %d %v", code, opts)
	}
	if code, out := e.do(t, http.MethodPost, "/api/settings/passkeys/finish",
		string(sa.create(t, opts, "panel.example.com", "https://panel.example.com"))); code != 200 {
		t.Fatalf("添加通行密钥失败: %d %v", code, out)
	}
	e.auth.clearAllUnlocks()

	// 关键场景：HTTPS 域名 + 已绑定 + 不带 Origin → passkey 必须是 true
	code, st = e.do(t, http.MethodGet, "/api/unlock", "", dropOrigin)
	if code != 200 || st["unlocked"] != false || st["passkey"] != true {
		t.Fatalf("不带 Origin 的 GET /api/unlock 应报有通行密钥: %d %v", code, st)
	}
	if st["passkey_hint"] != nil {
		t.Fatalf("能用的通行密钥不该带提示: %v", st)
	}
	// 带 Origin 的结果要一致（别的调用可能带）
	if _, st = e.do(t, http.MethodGet, "/api/unlock", ""); st["passkey"] != true {
		t.Fatalf("带 Origin 时应同样报有通行密钥: %v", st)
	}

	// 只读判定不看 Origin，但 begin / finish 仍必须校验来源
	code, out := e.do(t, http.MethodPost, "/api/unlock/passkey/begin", `{}`, dropOrigin)
	if code == 200 {
		t.Fatalf("不带 Origin 的 begin 不该通过: %v", out)
	}
	code, opts = e.do(t, http.MethodPost, "/api/unlock/passkey/begin", `{}`)
	if code != 200 {
		t.Fatalf("带 Origin 的 begin 应通过: %d %v", code, opts)
	}
	code, out = e.do(t, http.MethodPost, "/api/unlock/passkey/finish",
		string(sa.get(t, opts, "panel.example.com", "https://panel.example.com")), dropOrigin)
	if code == 200 {
		t.Fatalf("不带 Origin 的 finish 不该通过: %v", out)
	}
	e.wantLocked(t, "/api/servers")

	// IP 访问：WebAuthn 用不了，不带 Origin 也要报出来（前端据此提示改口令）
	code, st = e.do(t, http.MethodGet, "/api/unlock", "", dropOrigin, func(r *http.Request) {
		r.Host = "203.0.113.9:8443"
	})
	if code != 200 || st["passkey"] != false || st["passkey_hint"] == nil {
		t.Fatalf("IP 主机名应报用不了通行密钥: %d %v", code, st)
	}

	// 非 HTTPS：同样用不了
	code, st = e.do(t, http.MethodGet, "/api/unlock", "", dropOrigin, func(r *http.Request) {
		r.TLS = nil
	})
	if code != 200 || st["passkey"] != false || st["passkey_hint"] == nil {
		t.Fatalf("非 HTTPS 应报用不了通行密钥: %d %v", code, st)
	}
}
