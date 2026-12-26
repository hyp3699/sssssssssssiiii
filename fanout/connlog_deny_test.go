package main

// v1.9.1：拒绝/丢弃类事件单独存 .deny.log（各自 1 MiB），接口 view=conn|deny
// （兼容 only=deny）、清空只清当前页、删节点两份都删、旧单文件启动时一次性拆分。

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConnLogEmitSplitsDenyLines(t *testing.T) {
	_, _ = setupConnLogTest(t)
	path := filepath.Join(t.TempDir(), "node-a.log")
	connLogEmit(path, []string{
		"2026-12-26 20:00:00 [连接] 来源 1.1.1.1:1（境外） → a.com:443 备注 [拒绝]", // 描述里碰巧有 [拒绝] 不算
		"2026-12-26 20:00:01 [踢出] 来源 1.1.1.1:1（境外） 原因：省份限制",
		"2026-12-26 20:00:02 [断开] 来源 1.1.1.1:1（境外） 时长 1秒",
		"2026-12-26 20:00:03 [拒绝] 来源 2.2.2.2（境外） 原因：境外来源",
	})
	normal, _, _ := connLogTail(path, 10, "")
	deny, _, _ := connLogTail(connLogDenyPath(path), 10, "")
	if len(normal) != 2 || !strings.Contains(normal[0], "[断开]") || !strings.Contains(normal[1], "[连接]") {
		t.Fatalf("正常日志应只有连接/断开: %v", normal)
	}
	if len(deny) != 2 || !strings.Contains(deny[0], "[拒绝]") || !strings.Contains(deny[1], "[踢出]") {
		t.Fatalf("拒绝日志应只有踢出/拒绝（新的在前）: %v", deny)
	}
	if connLogDenyPath("/x/port-443.log") != "/x/port-443.deny.log" {
		t.Fatal("deny 路径")
	}
	if _, err := connLogNodePath("x.deny.json"); err == nil {
		t.Fatal("x.deny 节点会撞上 x 的拒绝日志，应拒绝")
	}
}

// 两份各自 1 MiB：大量连接行不会把拒绝行挤掉。
func TestConnLogDenyNotPushedOut(t *testing.T) {
	_, _ = setupConnLogTest(t)
	connLogMaxBytes = 4096
	path := filepath.Join(t.TempDir(), "port-443.log")
	connLogEmit(path, []string{"2026-12-26 20:00:00 [丢弃-地区] TCP 来源 9.9.9.9:1（境外）"})
	for i := 0; i < 400; i++ {
		connLogEmit(path, []string{fmt.Sprintf("2026-12-26 20:00:01 [新连接] TCP 来源 1.1.1.%d:1（境外）", i%250)})
	}
	deny, _, _ := connLogTail(connLogDenyPath(path), 10, "")
	if len(deny) != 1 || !strings.Contains(deny[0], "9.9.9.9") {
		t.Fatalf("丢弃行应还在: %v", deny)
	}
	fi, _ := os.Stat(path)
	if fi.Size() > connLogMaxBytes {
		t.Fatal("正常日志超上限")
	}
	for i := 0; i < 400; i++ {
		connLogEmit(path, []string{fmt.Sprintf("2026-12-26 20:00:02 [丢弃统计] 近 60 秒地区限制丢弃 %d 个包", i)})
	}
	fi, _ = os.Stat(connLogDenyPath(path))
	if fi.Size() > connLogMaxBytes {
		t.Fatal("拒绝日志也要守 1 MiB（这里 4 KiB）上限")
	}
}

func TestConnLogSplitLegacy(t *testing.T) {
	_, _ = setupConnLogTest(t)
	dir := connLogDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old := strings.Join([]string{
		"2026-12-26 19:00:00 [开启记录]",
		"2026-12-26 19:00:01 [拒绝] 来源 8.8.4.4（境外） 原因：境外来源（内核省份门控）",
		"2026-12-26 19:00:02 [连接] 来源 1.1.1.1:1（境外）",
		"2026-12-26 19:00:03 [踢出] 来源 1.1.1.1:1（境外） 原因：省份限制",
		"2026-12-26 19:00:04 [断开] 来源 1.1.1.1:1（境外） 时长 2秒",
	}, "\n") + "\n"
	node := filepath.Join(dir, "node-vless-ws-7.log")
	port := filepath.Join(dir, "port-443.log")
	clean := filepath.Join(dir, "port-80.log")
	done := filepath.Join(dir, "port-8443.log")
	_ = os.WriteFile(node, []byte(old), 0600)
	_ = os.WriteFile(port, []byte("2026-12-26 19:00:00 [新连接] TCP 来源 1.1.1.1:1（境外）\n2026-12-26 19:00:01 [丢弃-地区] TCP 来源 9.9.9.9:2（境外）\n2026-12-26 19:01:00 [丢弃统计] 近 60 秒地区限制丢弃 3 个包\n"), 0600)
	_ = os.WriteFile(clean, []byte("2026-12-26 19:00:00 [新连接] TCP 来源 1.1.1.1:1（境外）\n"), 0600)
	_ = os.WriteFile(done, []byte("2026-12-26 19:00:01 [丢弃-地区] TCP 来源 9.9.9.9:2（境外）\n"), 0600)
	_ = os.WriteFile(connLogDenyPath(done), []byte("x [丢弃-地区] 已有\n"), 0600)
	connLogSplitLegacy()
	nb, _ := os.ReadFile(node)
	db, _ := os.ReadFile(connLogDenyPath(node))
	if string(nb) != "2026-12-26 19:00:00 [开启记录]\n2026-12-26 19:00:02 [连接] 来源 1.1.1.1:1（境外）\n2026-12-26 19:00:04 [断开] 来源 1.1.1.1:1（境外） 时长 2秒\n" {
		t.Fatalf("节点正常日志拆分后: %q", nb)
	}
	if string(db) != "2026-12-26 19:00:01 [拒绝] 来源 8.8.4.4（境外） 原因：境外来源（内核省份门控）\n2026-12-26 19:00:03 [踢出] 来源 1.1.1.1:1（境外） 原因：省份限制\n" {
		t.Fatalf("节点拒绝日志应按原顺序: %q", db)
	}
	pd, _ := os.ReadFile(connLogDenyPath(port))
	if strings.Count(string(pd), "\n") != 2 || !strings.HasPrefix(string(pd), "2026-12-26 19:00:01 [丢弃-地区]") {
		t.Fatalf("端口丢弃行搬走: %q", pd)
	}
	if _, err := os.Stat(connLogDenyPath(clean)); !os.IsNotExist(err) {
		t.Fatal("没有拒绝行的日志不该建 .deny.log")
	}
	if b, _ := os.ReadFile(done); !strings.Contains(string(b), "[丢弃-地区]") {
		t.Fatal(".deny.log 已存在时不动原文件")
	}
	// 再跑一次不重复搬
	connLogSplitLegacy()
	db2, _ := os.ReadFile(connLogDenyPath(node))
	if string(db2) != string(db) {
		t.Fatal("迁移只做一次")
	}
}

func TestConnLogAPIViewAndClear(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	mux := http.NewServeMux()
	registerAdminAPI(mux)
	path, _ := connLogNodePath("vless-ws-1.json")
	connLogEmit(path, []string{
		connLogTime(time.Now()) + " [连接] 来源 203.0.113.7:1000（境外）",
		connLogTime(time.Now()) + " [拒绝] 来源 203.0.113.8（境外） 原因：境外来源",
	})
	get := func(q string) []string {
		code, out := callAPI(t, mux, http.MethodGet, "/api/connlog?kind=node&file=vless-ws-1.json"+q, "")
		if code != 200 {
			t.Fatalf("%s: %d %v", q, code, out)
		}
		var r []string
		for _, l := range out["lines"].([]any) {
			r = append(r, fmt.Sprint(l))
		}
		return r
	}
	if l := get(""); len(l) != 1 || !strings.Contains(l[0], "[连接]") {
		t.Fatalf("默认 conn 页: %v", l)
	}
	if l := get("&view=deny"); len(l) != 1 || !strings.Contains(l[0], "[拒绝]") {
		t.Fatalf("deny 页: %v", l)
	}
	if l := get("&only=deny"); len(l) != 1 || !strings.Contains(l[0], "[拒绝]") {
		t.Fatalf("旧参数 only=deny 兼容: %v", l)
	}
	if l := get("&view=deny&ip=203.0.113.7"); len(l) != 0 {
		t.Fatalf("IP 过滤作用在当前页: %v", l)
	}
	if code, _ := callAPI(t, mux, http.MethodGet, "/api/connlog?kind=node&file=vless-ws-1.json&view=x", ""); code != 400 {
		t.Fatal("非法 view 应 400")
	}
	if code, _ := callAPI(t, mux, http.MethodPost, "/api/connlog/clear", `{"kind":"node","file":"vless-ws-1.json","view":"deny"}`); code != 200 {
		t.Fatal("清空拒绝页失败")
	}
	if _, err := os.Stat(connLogDenyPath(path)); !os.IsNotExist(err) {
		t.Fatal("清空拒绝页应删 .deny.log")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("清空拒绝页不动连接页")
	}
	connLogEmit(path, []string{connLogTime(time.Now()) + " [拒绝] 来源 203.0.113.8（境外） 原因：境外来源"})
	if code, _ := callAPI(t, mux, http.MethodPost, "/api/connlog/clear", `{"kind":"node","file":"vless-ws-1.json"}`); code != 200 {
		t.Fatal("清空连接页失败")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("清空连接页应删正常日志")
	}
	if _, err := os.Stat(connLogDenyPath(path)); err != nil {
		t.Fatal("清空连接页不动拒绝页")
	}
	connLogEmit(path, []string{connLogTime(time.Now()) + " [连接] x"})
	if err := deleteNode("vless-ws-1.json", false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, connLogDenyPath(path)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("删节点应两份都删: %s", p)
		}
	}
}
