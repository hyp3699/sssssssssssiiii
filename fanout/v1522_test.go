package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v1.5.22：开 CDN / 开隧道能选已保存的命名凭证（cred_id）。
// 后端早已支持（handleNodeCDN / handleNodeTunnel 内嵌 cfOnce、走 withCFOnce），
// 这里回归：cred_id 指定的凭证真的被用上（而不是第一条或一次性凭证）。
func TestCDNTunnelCredIDUsesNamedCred(t *testing.T) {
	mock, _ := setupCF(t)
	// 两条命名凭证：按名字排序“主站”在前、“备用”在后；指定备用时必须用备用的 Token
	if _, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01"}); err != nil {
		t.Fatal(err)
	}
	p2, err := addNamedCred(&namedCred{Name: "备用", Kind: "token", Token: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02"})
	if err != nil {
		t.Fatal(err)
	}
	// withCFOnce + cred_id：期间 cfCall 用的必须是备用的 Token
	err = withCFOnce(cfOnce{CredID: p2.ID}, func(cr *cfCreds) error {
		_, err := cfCall(cr, "GET", "/zones?per_page=1", nil)
		return err
	})
	if err != nil {
		t.Fatalf("cred_id 指定的凭证应能调通 CF API: %v", err)
	}
	if mock.lastAuth != "Bearer bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02" {
		t.Errorf("应使用备用凭证的 Token，实际 Authorization=%q", mock.lastAuth)
	}
	// 不存在的 cred_id 报错，不静默回落
	if err := withCFOnce(cfOnce{CredID: "no-such-id"}, func(cr *cfCreds) error { return nil }); err == nil || !strings.Contains(err.Error(), "凭证不存在") {
		t.Errorf("不存在的 cred_id 应报错，实际 %v", err)
	}
	// handler 层：/api/cf/zones 带 cred_id 能列出域名
	body, _ := json.Marshal(map[string]string{"cred_id": p2.ID})
	req := httptest.NewRequest(http.MethodPost, "/api/cf/zones", strings.NewReader(string(body)))
	rr := httptest.NewRecorder()
	handleCFZonesOnce(rr, req)
	var out map[string]any
	_ = json.NewDecoder(rr.Body).Decode(&out)
	if out["error"] != nil {
		t.Errorf("/api/cf/zones 带 cred_id 应成功，实际 %v", out["error"])
	}
	if mock.lastAuth != "Bearer bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02" {
		t.Errorf("zones 接口也应用备用凭证，实际 Authorization=%q", mock.lastAuth)
	}
	// 两者都不给：后端保持原行为（先填 Token…），前端由“先选一个凭证”兜底
	req = httptest.NewRequest(http.MethodPost, "/api/cf/zones", strings.NewReader("{}"))
	rr = httptest.NewRecorder()
	handleCFZonesOnce(rr, req)
	_ = json.NewDecoder(rr.Body).Decode(&out)
	if out["error"] == nil || !strings.Contains(out["error"].(string), "先填 Token") {
		t.Errorf("两者都不给应报先填 Token，实际 %v", out["error"])
	}
}
