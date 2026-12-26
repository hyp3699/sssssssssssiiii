package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// IP 过滤按来源 IP 整体比较，不再子串匹配。
func TestConnLogIPFilterWholeToken(t *testing.T) {
	lines := []string{
		"2026-12-26 12:00:00 [连接] 来源 1.2.3.4:5000（北京） 用户 a TCP → 9.9.9.9:443",
		"2026-12-26 12:00:01 [连接] 来源 11.2.3.45:6000（境外） 用户 b TCP → 1.2.3.4:443",
		"2026-12-26 12:00:02 [拒绝] 来源 1.2.3.40（境外） 原因：境外来源",
		"2026-12-26 12:00:03 [连接] 来源 [2001:db8::1]:7000（境外） 用户 c",
		"2026-12-26 12:00:04 [到期] 节点 用户 d 原因：到期 断开来源 5.6.7.8、1.2.3.4",
		"2026-12-26 12:00:05 [新连接] TCP 来源 2001:db8::12（境外）",
		"2026-12-26 12:00:06 [提示] 1.2.3.4 不是来源",
		"2026-12-26 12:00:07 [断开] UDP 来源 [::ffff:1.2.3.4]:53（北京）",
	}
	count := func(f string) []int {
		m := connLogIPMatcher(f)
		var out []int
		for i, l := range lines {
			if m(l) {
				out = append(out, i)
			}
		}
		return out
	}
	eq := func(f string, want ...int) {
		t.Helper()
		got := count(f)
		if len(got) != len(want) {
			t.Fatalf("%q got %v want %v", f, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%q got %v want %v", f, got, want)
			}
		}
	}
	eq("1.2.3.4", 0, 4, 7)   // 不匹配 11.2.3.45、1.2.3.40、目标 1.2.3.4、提示行
	eq("1.2.3.4:5000", 0)    // 带端口：IP + 端口
	eq("1.2.3.", 0, 2, 4, 7) // 不完整：来源 IP 前缀
	eq("11.2.3.45", 1)
	eq("2001:db8::1", 3)        // IPv6 完整：不匹配 2001:db8::12
	eq("[2001:db8::1]:7000", 3) // [v6]:port
	eq("[2001:db8::1]", 3)
	eq("2001:db8::")      // 本身是完整地址 2001:db8::，与两者都不等
	eq("2001:db8:", 3, 5) // 不完整：前缀
	if connLogIPMatcher("  ") != nil {
		t.Fatal("空过滤词不该过滤")
	}
}

func TestConnLogTailIPFilter(t *testing.T) {
	_, _ = setupConnLogTest(t)
	path := filepath.Join(t.TempDir(), "x.log")
	_ = connLogAppend(path, []string{
		"t [连接] 来源 1.2.3.4:1（北京）",
		"t [连接] 来源 11.2.3.45:1（北京）",
	})
	got, _, _ := connLogTail(path, 10, "1.2.3.4")
	if len(got) != 1 || !strings.Contains(got[0], "1.2.3.4:1") {
		t.Fatalf("%v", got)
	}
}
