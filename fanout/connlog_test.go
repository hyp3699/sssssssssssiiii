package main

// 连接日志（v1.8.9）回归测试：1 MiB 上限与按行裁剪、节点连接/断开/踢出/
// 在线行、/proc/net/tcp 与 conntrack 解析、端口日志对比、接口开关/清空/
// 读取与 IP 过滤、删节点清日志、轮询只在开了日志时拉连接表。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func setupConnLogTest(t *testing.T) (panelLayout, *fakeExec) {
	t.Helper()
	lp, fake := setupPanel(t)
	oldSync, oldMax := connLogSync, connLogMaxBytes
	oldTCP, oldTCP6, oldCT := connLogProcTCP, connLogProcTCP6, connLogProcConntrack
	connLogSync = true
	t.Cleanup(func() {
		connLogSync, connLogMaxBytes = oldSync, oldMax
		connLogProcTCP, connLogProcTCP6, connLogProcConntrack = oldTCP, oldTCP6, oldCT
		connLogNodeReset()
		connLogPortLines(nil, nil, false, false, time.Now())
	})
	connLogNodeReset()
	connLogPortLines(nil, nil, false, false, time.Now())
	return lp, fake
}

func TestConnLogAppendCapsAtLimit(t *testing.T) {
	_, _ = setupConnLogTest(t)
	connLogMaxBytes = 4096
	path := filepath.Join(t.TempDir(), "x.log")
	for i := 0; i < 500; i++ {
		if err := connLogAppend(path, []string{fmt.Sprintf("line-%04d %s", i, strings.Repeat("x", 40))}); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > connLogMaxBytes {
			t.Fatalf("第 %d 行后文件 %d 字节，超过上限 %d", i, fi.Size(), connLogMaxBytes)
		}
	}
	blob, _ := os.ReadFile(path)
	s := string(blob)
	if !strings.HasPrefix(s, "line-") || !strings.HasSuffix(s, "\n") {
		t.Fatalf("裁剪应按整行切: %q", s[:40])
	}
	if !strings.Contains(s, "line-0499") || strings.Contains(s, "line-0000 ") {
		t.Fatal("应保留最新、丢最旧")
	}
	// 单批超过一半：只留最新部分，仍不超上限
	big := make([]string, 300)
	for i := range big {
		big[i] = fmt.Sprintf("big-%03d %s", i, strings.Repeat("y", 30))
	}
	if err := connLogAppend(path, big); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if fi.Size() > connLogMaxBytes {
		t.Fatalf("大批写入后超上限: %d", fi.Size())
	}
	lines, _, err := connLogTail(path, 3, "", false)
	if err != nil || len(lines) != 3 || !strings.HasPrefix(lines[0], "big-299") {
		t.Fatalf("tail 应新的在前: %v %v", lines, err)
	}
	lines, _, _ = connLogTail(path, 100, "big-12", false)
	for _, l := range lines {
		if !strings.Contains(l, "big-12") {
			t.Fatalf("过滤失败: %q", l)
		}
	}
}

func TestConnLogNodeLines(t *testing.T) {
	_, _ = setupConnLogTest(t)
	tags := map[string]string{"vless-ws-1": "vless-ws-1.json"}
	t0 := time.Date(2026, 12, 26, 20, 0, 0, 0, time.Local)
	early := clashConn{ID: "a", Node: "vless-ws-1", SourceIP: "10.0.0.5", SrcPort: "5555", Network: "tcp",
		Dest: "www.example.com:443", Chains: []string{"direct"}, Start: t0.Add(-time.Minute), Upload: 10, Download: 20}
	other := clashConn{ID: "z", Node: "other-tag", SourceIP: "1.1.1.1"}
	out := connLogNodeLines([]clashConn{early, other}, tags, nil, t0)
	got := out["vless-ws-1.json"]
	if len(got) != 1 || !strings.Contains(got[0], "[在线]") || !strings.Contains(got[0], "10.0.0.5:5555") ||
		!strings.Contains(got[0], "内网/回环") || !strings.Contains(got[0], "www.example.com:443") ||
		!strings.Contains(got[0], "TCP") || !strings.Contains(got[0], "出站 direct") || !strings.Contains(got[0], "开始于") {
		t.Fatalf("开启时已在线的连接应记「在线」带详情: %v", out)
	}
	if len(out) != 1 {
		t.Fatalf("没开日志的节点不应记: %v", out)
	}
	// 第二轮：新连接 b（带用户），a 仍在、字节更新
	b := clashConn{ID: "b", Node: "vless-ws-1", SourceIP: "8.8.8.8", SrcPort: "1234", User: "alice", Network: "udp", Dest: "1.2.3.4:53"}
	early.Upload, early.Download = 1<<20, 3<<20
	out = connLogNodeLines([]clashConn{early, b}, tags, map[string]string{"b": connLogReasonProvince}, t0.Add(3*time.Second))
	got = out["vless-ws-1.json"]
	if len(got) != 2 || !strings.Contains(got[0], "[连接]") || !strings.Contains(got[0], "用户 alice") ||
		!strings.Contains(got[1], "[踢出]") || !strings.Contains(got[1], "省份限制") {
		t.Fatalf("新连接记「连接」、被踢记「踢出」+原因: %v", got)
	}
	// 第三轮：两条都没了
	out = connLogNodeLines(nil, tags, nil, t0.Add(63*time.Second))
	got = out["vless-ws-1.json"]
	if len(got) != 2 {
		t.Fatalf("两条都应记断开: %v", got)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "[断开] 来源 10.0.0.5:5555") || !strings.Contains(joined, "↑1.00MB ↓3.00MB") ||
		!strings.Contains(joined, "时长 2分3秒") || !strings.Contains(joined, "（被面板断开）") {
		t.Fatalf("断开行应带时长与字节、被踢标注: %v", got)
	}
	// 关掉日志：状态清空，不再记
	if out := connLogNodeLines([]clashConn{early}, nil, nil, t0); out != nil {
		t.Fatalf("没开日志不应记: %v", out)
	}
}

func TestParseProcNetTCPAndConntrack(t *testing.T) {
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n" +
		"   1: 0100A8C0:01BB 0202A8C0:D431 01 00000000:00000000 00:00000000 00000000     0        0 2 1\n" +
		"   2: 0100A8C0:0016 0202A8C0:D432 01 00000000:00000000 00:00000000 00000000     0        0 3 1\n"
	got := parseProcNetTCP([]byte(tcp), false, map[int]bool{443: true})
	if len(got) != 1 || got[0].ip != "192.168.2.2" || got[0].sport != "54321" || got[0].port != 443 || got[0].proto != "tcp" {
		t.Fatalf("tcp 解析: %+v", got)
	}
	// ::ffff:1.2.3.4 → 1.2.3.4；纯 IPv6 2001:db8::1
	tcp6 := "  sl  local_address                         remote_address                        st\n" +
		"   0: 00000000000000000000000000000000:01BB 0000000000000000FFFF000004030201:1F90 01 0\n" +
		"   1: 00000000000000000000000000000000:01BB B80D0120000000000000000001000000:1F91 01 0\n"
	got = parseProcNetTCP([]byte(tcp6), true, map[int]bool{443: true})
	if len(got) != 2 || got[0].ip != "1.2.3.4" || got[0].sport != "8080" || got[1].ip != "2001:db8::1" {
		t.Fatalf("tcp6 解析: %+v", got)
	}
	ct := "ipv4     2 udp      17 25 src=1.2.3.4 dst=5.6.7.8 sport=5353 dport=443 packets=1 bytes=60 src=5.6.7.8 dst=1.2.3.4 sport=443 dport=5353 mark=0 use=1\n" +
		"ipv4     2 tcp      6 300 ESTABLISHED src=9.9.9.9 dst=5.6.7.8 sport=1 dport=443 src=5.6.7.8 dst=9.9.9.9 sport=443 dport=1 mark=0 use=1\n" +
		"ipv6     10 udp      17 25 src=2001:db8::2 dst=2001:db8::1 sport=7 dport=8443 src=2001:db8::1 dst=2001:db8::2 sport=8443 dport=7 mark=0 use=1\n"
	got = parseConntrackUDP([]byte(ct), map[int]bool{443: true, 8443: true})
	if len(got) != 2 || got[0].ip != "1.2.3.4" || got[0].sport != "5353" || got[0].port != 443 || got[1].ip != "2001:db8::2" {
		t.Fatalf("conntrack 解析: %+v", got)
	}
}

func TestPollPortConnLogs(t *testing.T) {
	lp, fake := setupConnLogTest(t)
	fake.out["nft list chain inet filter script_input"] = "\t\ttcp dport 443 accept comment \"ScriptManaged\"\n"
	dir := t.TempDir()
	connLogProcTCP = filepath.Join(dir, "tcp")
	connLogProcTCP6 = filepath.Join(dir, "tcp6")
	connLogProcConntrack = filepath.Join(dir, "nf_conntrack") // 不存在：UDP 不记
	head := "  sl  local_address rem_address   st\n"
	write := func(body string) {
		if err := os.WriteFile(connLogProcTCP, []byte(head+body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := setPortConnLog(8443, true); err == nil {
		t.Fatal("未放行端口不应能开日志")
	}
	if _, err := setPortConnLog(443, true); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	write("   1: 0100A8C0:01BB 0202A8C0:D431 01 0\n")
	pollPortConnLogs(t0)
	write("   1: 0100A8C0:01BB 0202A8C0:D431 01 0\n   2: 0100A8C0:01BB 0302A8C0:D432 01 0\n")
	pollPortConnLogs(t0.Add(5 * time.Second))
	write("")
	pollPortConnLogs(t0.Add(15 * time.Second))
	lines, _, err := connLogTail(connLogPortPath(443), 50, "", false)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "[开启记录") || !strings.Contains(all, "只记 TCP") {
		t.Fatalf("开启行应说明 UDP 不记: %v", lines)
	}
	if !strings.Contains(all, "[在线] TCP 来源 192.168.2.2:54321") || !strings.Contains(all, "[连接] TCP 来源 192.168.2.3:54322") ||
		!strings.Contains(all, "[断开] TCP 来源 192.168.2.2:54321") || !strings.Contains(all, "时长约 15秒") {
		t.Fatalf("端口日志行不对: %v", lines)
	}
	if !strings.HasPrefix(filepath.Dir(connLogPortPath(443)), lp.UserManagerDir) {
		t.Fatal("日志应放在 user_manager/connlog 下")
	}
	// 关掉：不删日志，之后不再记
	if _, err := setPortConnLog(443, false); err != nil {
		t.Fatal(err)
	}
	write("   9: 0100A8C0:01BB 0909A8C0:D439 01 0\n")
	pollPortConnLogs(t0.Add(20 * time.Second))
	lines, _, _ = connLogTail(connLogPortPath(443), 50, "192.168.9.9", false)
	if len(lines) != 0 {
		t.Fatalf("关掉后不应再记: %v", lines)
	}
}

func TestConnLogAPIAndNodePurge(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	mux := http.NewServeMux()
	registerAdminAPI(mux)
	code, out := callAPI(t, mux, http.MethodPost, "/api/connlog/toggle", `{"kind":"node","file":"vless-ws-1.json","enabled":true}`)
	if code != 200 {
		t.Fatalf("开启节点日志失败: %d %v", code, out)
	}
	if !loadConnLogSettings().Nodes["vless-ws-1.json"] {
		t.Fatal("开关应落盘")
	}
	cfg, _ := os.ReadFile(lp.MainConfig)
	if !strings.Contains(string(cfg), "clash_api") {
		t.Fatal("开启节点日志应补开 clash_api")
	}
	if tags := connLogEnabledNodeTags(); tags["vless-ws-1"] != "vless-ws-1.json" {
		t.Fatalf("tag 映射: %v", tags)
	}
	connLogNodeObserve([]clashConn{{ID: "x", Node: "vless-ws-1", SourceIP: "203.0.113.7", SrcPort: "1000"}},
		connLogEnabledNodeTags(), nil, time.Now())
	code, out = callAPI(t, mux, http.MethodGet, "/api/connlog?kind=node&file=vless-ws-1.json&ip=203.0.113.7", "")
	if code != 200 || out["enabled"] != true {
		t.Fatalf("读日志: %d %v", code, out)
	}
	lines, _ := out["lines"].([]any)
	if len(lines) != 1 || !strings.Contains(fmt.Sprint(lines[0]), "203.0.113.7:1000") {
		t.Fatalf("按 IP 过滤应只剩那一行: %v", out["lines"])
	}
	code, _ = callAPI(t, mux, http.MethodGet, "/api/connlog?kind=node&file=../../etc/passwd", "")
	if code != 400 {
		t.Fatal("路径穿越应拒绝")
	}
	code, _ = callAPI(t, mux, http.MethodPost, "/api/connlog/clear", `{"kind":"node","file":"vless-ws-1.json"}`)
	if code != 200 {
		t.Fatal("清空失败")
	}
	path, _ := connLogNodePath("vless-ws-1.json")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("清空后日志文件应删除")
	}
	_ = connLogAppend(path, []string{"x"})
	if err := deleteNode("vless-ws-1.json", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("删节点应删日志")
	}
	if loadConnLogSettings().Nodes["vless-ws-1.json"] {
		t.Fatal("删节点应清开关")
	}
}

// 只开节点日志、没有任何限制时：轮询照样拉连接表并记日志，返回 true；
// 全关时不拉（与原口径一致）。
func TestPollIPLimitsWithConnLogOnly(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"connections":[{"id":"c1","rule":"final","start":"2026-12-26T12:00:00Z","upload":1,"download":2,` +
			`"chains":["direct"],"metadata":{"sourceIP":"198.51.100.9","sourcePort":4321,"type":"vless/vless-ws-1","network":"tcp",` +
			`"destinationIP":"","destinationPort":"443","host":"example.org"}}]}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	if err := os.WriteFile(lp.MainConfig, []byte(`{"experimental":{"clash_api":{"external_controller":"`+addr+`"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if pollIPLimits() || hits.Load() != 0 {
		t.Fatal("没开日志也没限制时不应拉连接表")
	}
	if err := setNodeConnLog("vless-ws-1.json", true); err != nil {
		t.Fatal(err)
	}
	if !pollIPLimits() || hits.Load() != 1 {
		t.Fatalf("开了节点日志应拉一次连接表，hits=%d", hits.Load())
	}
	path, _ := connLogNodePath("vless-ws-1.json")
	lines, _, _ := connLogTail(path, 10, "", false)
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "198.51.100.9:4321") || !strings.Contains(all, "example.org:443") {
		t.Fatalf("应记下连接（数字端口也能解析）: %v", lines)
	}
}
