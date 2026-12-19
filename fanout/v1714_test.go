package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v1.7.14：网页终端脚本内联在主页里，主页必须 no-store，手机刷新才拿得到新的 term.js；
// v1.7.15 起 Ctrl + 软键盘改成 CloudSSH 的做法：只改写 xterm 交出的数据，去重 / 拦截逻辑都去掉；
// v1.7.16 起输入法处理逐行照搬 CloudSSH（组字状态 + 回车确认 + iOS keyup 兜底）。
func TestV1714IndexNoStoreAndTermIME(t *testing.T) {
	rec := httptest.NewRecorder()
	handleIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("主页应 200，实际 %d", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("主页 Cache-Control 应为 no-store，实际 %q", cc)
	}
	body := rec.Body.String()
	for _, want := range []string{"function termInput", "function termImeAttrs", "'enterkeyhint'", "function termKeyEvent", "compositionstart", "function termIsIOS"} {
		if !strings.Contains(body, want) {
			t.Fatalf("主页里的 term.js 缺少 %q", want)
		}
	}
	for _, gone := range []string{"TERM_SWALLOW_MS", "TERM_EAT_MS", "'beforeinput'", "function termImeClear", "function termBarDown", "function termModApplies"} {
		if strings.Contains(body, gone) {
			t.Fatalf("旧的 Ctrl 去重 / 拦截逻辑 %q 应已去掉", gone)
		}
	}
}
