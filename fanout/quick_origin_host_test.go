package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 单元 --url 回源地址跟入站监听走：127.0.0.1 / "::"（bindv6only=0）写
// 127.0.0.1；只听 ::1 或 "::" 且 bindv6only=1 写 localhost。
func TestQuickOriginHost(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bindv6only")
	old := bindV6OnlyPath
	bindV6OnlyPath = p
	defer func() { bindV6OnlyPath = old }()

	_ = os.WriteFile(p, []byte("0\n"), 0644)
	cases := map[string]string{"127.0.0.1": "127.0.0.1", "": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "127.0.0.1", "::1": "localhost"}
	for l, want := range cases {
		if got := quickOriginHost(&node{Listen: l}); got != want {
			t.Errorf("bindv6only=0 listen=%q got %q want %q", l, got, want)
		}
	}
	_ = os.WriteFile(p, []byte("1\n"), 0644)
	if got := quickOriginHost(&node{Listen: "::"}); got != "localhost" {
		t.Errorf("bindv6only=1 listen=:: got %q", got)
	}
	if got := quickOriginHost(&node{Listen: "127.0.0.1"}); got != "127.0.0.1" {
		t.Errorf("bindv6only=1 listen=127.0.0.1 got %q", got)
	}
	// 诊断/幂等读端口两种写法都认
	if m := quickDiagURLPortRe.FindStringSubmatch("--url http://localhost:8101 "); m == nil || m[1] != "8101" {
		t.Fatal("localhost 单元读不到端口")
	}
}
