package main

// v1.9.1（二）：北京时间、认证失败 / 握手失败解析（上游 v1.14.11 原文样例，含 journal 前缀与
// ANSI 颜色）、到期 / 超流量行、24 小时汇总接口。

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConnLogTimeIsBeijing(t *testing.T) {
	_, _ = setupConnLogTest(t)
	old := time.Local
	time.Local = time.UTC // 服务器时区是 UTC 也要写北京时间
	defer func() { time.Local = old }()
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	if got := connLogTime(at); got != "2026-12-26 20:00:00" {
		t.Fatalf("应写北京时间: %s", got)
	}
	// [在线] 的开始时间同样是北京时间
	out := connLogNodeLines([]clashConn{{ID: "a", Node: "n1", SourceIP: "192.168.1.2", SrcPort: "1",
		Start: time.Date(2026, 12, 26, 11, 30, 0, 0, time.UTC)}}, map[string]string{"n1": "n1.json"}, nil, at)
	if l := out["n1.json"]; len(l) != 1 || !strings.HasPrefix(l[0], "2026-12-26 20:00:00 [在线]") ||
		!strings.Contains(l[0], "开始于 2026-12-26 19:30:00") {
		t.Fatalf("[在线] 行时间: %v", l)
	}
	if tm, ok := connLogLineTime("2026-12-26 20:00:00 [连接] x"); !ok || !tm.Equal(at) {
		t.Fatalf("行时间按北京时间解析: %v %v", tm, ok)
	}
}

const sbJournal = "2026-12-26T20:44:01+0800 vps sing-box[812]: "

func TestParseInboundFailure(t *testing.T) {
	cases := []struct {
		line, kind, inbound, src, reason string
	}{
		{sbJournal + "\x1b[31mERROR\x1b[0m [3456789012 15ms] inbound/vless[vless-reality-1]: process connection from 203.0.113.9:51234: TLS handshake: REALITY: processed invalid connection",
			"handshake", "vless-reality-1", "203.0.113.9:51234", "REALITY 校验未通过"},
		{sbJournal + "\x1b[31mERROR\x1b[0m [1 2ms] inbound/vless[vless-ws-1]: process connection from 198.51.100.7:40000: unknown UUID: 11111111-2222-3333-4444-555555555555",
			"auth", "vless-ws-1", "198.51.100.7:40000", "UUID 不存在"},
		{sbJournal + "ERROR [1 2ms] inbound/vless[vless-ws-1]: process connection from 198.51.100.7:40000: flow mismatch: expected xtls-rprx-vision, but got none",
			"auth", "vless-ws-1", "198.51.100.7:40000", "flow 不匹配"},
		{"+0800 2026-12-26 20:44:01 ERROR [9 0ms] inbound/vmess[vmess-ws-8]: process connection from 198.51.100.8:1: bad request",
			"auth", "vmess-ws-8", "198.51.100.8:1", "VMess 用户 ID 不存在"},
		{"+0800 2026-12-26 20:44:01 ERROR [9 0ms] inbound/vmess[vmess-ws-8]: process connection from 198.51.100.8:1: bad timestamp",
			"auth", "vmess-ws-8", "198.51.100.8:1", "时间戳偏差"},
		{"+0800 2026-12-26 20:44:01 ERROR [9 0ms] inbound/vmess[vmess-ws-8]: process connection from 198.51.100.8:1: replayed request",
			"handshake", "vmess-ws-8", "198.51.100.8:1", "重放"},
		{sbJournal + "ERROR [5 1ms] inbound/trojan[trojan-1]: process connection from 198.51.100.9:2: bad request: fallback disabled",
			"auth", "trojan-1", "198.51.100.9:2", "Trojan 密码错误"},
		{sbJournal + "ERROR [5 1ms] inbound/trojan[trojan-1]: process connection from 198.51.100.9:2: bad request size: fallback disabled",
			"handshake", "trojan-1", "198.51.100.9:2", "畸形请求"},
		{sbJournal + "ERROR [5 1ms] inbound/shadowsocks[ss-1]: process connection from 198.51.100.10:3: chacha20poly1305: message authentication failed",
			"auth", "ss-1", "198.51.100.10:3", "Shadowsocks 解密失败"},
		{sbJournal + "ERROR [5 1ms] inbound/shadowsocks[ss-2022]: process connection from 198.51.100.10:3: invalid request",
			"auth", "ss-2022", "198.51.100.10:3", "SS2022 用户密钥不存在"},
		{sbJournal + "ERROR [5 1ms] inbound/shadowsocks[ss-2022]: process connection from 198.51.100.10:3: bad timestamp: received 1, diff 99s",
			"auth", "ss-2022", "198.51.100.10:3", "时间戳偏差"},
		{sbJournal + "ERROR [5 1ms] inbound/naive[naive-1]: process connection from [2001:db8::5]:443: authorization failed",
			"auth", "naive-1", "[2001:db8::5]:443", "Naive 用户名或密码错误"},
		{sbJournal + "ERROR [5 1ms] inbound/anytls[anytls-1]: process connection from 198.51.100.11:4: unknown user password: fallback disabled",
			"auth", "anytls-1", "198.51.100.11:4", "AnyTLS 密码错误"},
		{sbJournal + "ERROR [5 1ms] inbound/vless[vless-ws-1]: process connection from 172.70.1.2:5555: bad path: /wp-login.php",
			"handshake", "vless-ws-1", "172.70.1.2:5555", "请求路径不对"},
		{sbJournal + "ERROR [5 1ms] inbound/trojan[trojan-1]: process connection from 198.51.100.9:2: TLS handshake: tls: first record does not look like a TLS handshake",
			"handshake", "trojan-1", "198.51.100.9:2", "TLS 握手失败"},
		{sbJournal + "\x1b[31mERROR\x1b[0m inbound/tuic[tuic-1]: connection failed: authentication: unknown user 11111111-2222-3333-4444-555555555555",
			"auth", "tuic-1", "", "TUIC UUID 不存在"},
		{sbJournal + "ERROR inbound/tuic[tuic-1]: connection failed: authentication timeout",
			"handshake", "tuic-1", "", "认证超时"},
	}
	for _, c := range cases {
		f, ok := parseInboundFailure(c.line)
		if !ok || f.kind != c.kind || f.inbound != c.inbound || f.src != c.src || !strings.Contains(f.reason, c.reason) {
			t.Fatalf("解析 %q 得到 %+v ok=%v", c.line, f, ok)
		}
	}
	f, _ := parseInboundFailure(cases[11].line)
	if f.ip != "2001:db8::5" {
		t.Fatalf("IPv6 来源应去掉端口与方括号: %q", f.ip)
	}
	for _, l := range []string{
		sbJournal + "ERROR [5 1ms] inbound/vless[vless-ws-1]: process connection from 1.2.3.4:5: EOF",
		sbJournal + "INFO [5 1ms] inbound/vless[vless-ws-1]: inbound connection from 1.2.3.4:5",
		sbJournal + "ERROR [5 1ms] outbound/direct[direct]: process connection from 1.2.3.4:5: unknown UUID: x",
		"random line",
	} {
		if f, ok := parseInboundFailure(l); ok {
			t.Fatalf("不该认出 %q: %+v", l, f)
		}
	}
	// 拒绝行（省份门控）不被当成认证失败
	if _, ok := parseInboundFailure("ERROR province gate rejected foreign source 8.8.4.4 on inbound vless-ws-7"); ok {
		t.Fatal("拒绝行不是认证失败")
	}
}

func TestHandleInboundFailureWritesDenyThrottled(t *testing.T) {
	_, _ = setupConnLogTest(t)
	connLogFailSeen = connLogDedupeMap{}
	setConnLogNodeTags(map[string]string{"vless-reality-1": "vless-reality-1.json"})
	defer setConnLogNodeTags(nil)
	now := time.Now()
	probe := func(ip string) string {
		return sbJournal + "\x1b[31mERROR\x1b[0m [1 1ms] inbound/vless[vless-reality-1]: process connection from " + ip + ":5000: TLS handshake: REALITY: processed invalid connection"
	}
	handleSingboxLogLine(probe("203.0.113.9"), now)
	handleSingboxLogLine(probe("203.0.113.9"), now.Add(20*time.Second)) // 同一 IP 1 分钟只记一次
	handleSingboxLogLine(probe("203.0.113.10"), now.Add(21*time.Second))
	handleSingboxLogLine(probe("203.0.113.9"), now.Add(61*time.Second))
	handleSingboxLogLine(sbJournal+"ERROR [1 1ms] inbound/vless[vless-reality-1]: process connection from 203.0.113.9:5001: unknown UUID: 1", now.Add(22*time.Second)) // 不同类别各自节流
	handleSingboxLogLine(sbJournal+"ERROR [1 1ms] inbound/vless[other]: process connection from 203.0.113.9:5001: unknown UUID: 1", now)                               // 没开日志
	path, _ := connLogNodePath("vless-reality-1.json")
	deny, _, _ := connLogTail(connLogDenyPath(path), 50, "")
	all := strings.Join(deny, "\n")
	if len(deny) != 4 || strings.Count(all, "[握手失败]") != 3 || strings.Count(all, "[认证失败]") != 1 {
		t.Fatalf("握手失败按 IP 每分钟节流、认证失败另算: %v", deny)
	}
	if !strings.Contains(all, "来源 203.0.113.9:5000（") || !strings.Contains(all, "内核原文：TLS handshake: REALITY: processed invalid connection") {
		t.Fatalf("行内容: %v", deny)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("认证/握手失败只进拒绝日志")
	}
}

func TestConnLogNodeAuthNote(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "hy2-1.json", `{"inbounds":[{"type":"hysteria2","tag":"hy2-1","listen_port":443,"users":[{"password":"x"}]}]}`)
	writeTestNode(t, lp, "trojan-tcp-3.json", `{"inbounds":[{"type":"trojan","tag":"t1","listen_port":444,"fallback":{"server":"127.0.0.1","server_port":80},"users":[{"password":"x"}]}]}`)
	writeTestNode(t, lp, "vless-ws-9.json", `{"inbounds":[{"type":"vless","tag":"v1","listen_port":445,"tls":{"enabled":true},"transport":{"type":"ws","path":"/a"},"users":[{"uuid":"x"}]}]}`)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	if n := connLogNodeAuthNote("hy2-1.json"); !strings.Contains(n, "Hysteria2") {
		t.Fatalf("hy2 提示: %q", n)
	}
	if n := connLogNodeAuthNote("trojan-tcp-3.json"); !strings.Contains(n, "Trojan 配了 fallback") {
		t.Fatalf("trojan fallback 提示: %q", n)
	}
	if n := connLogNodeAuthNote("vless-ws-9.json"); !strings.Contains(n, "传输层（ws）自带 TLS") {
		t.Fatalf("ws+tls 提示: %q", n)
	}
	if n := connLogNodeAuthNote("vless-ws-1.json"); n != "" {
		t.Fatalf("普通节点不提示: %q", n)
	}
}

func TestConnLogExpiryAndQuotaEvents(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	if err := setNodeConnLog("vless-ws-1.json", true); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	path, _ := connLogNodePath("vless-ws-1.json")
	connLogUserEvent("[到期]", "vless-ws-user1", []string{"vless-ws-1", "not-logged"},
		map[string][]string{"vless-ws-1": {"198.51.100.2", "198.51.100.1", "198.51.100.2"}}, "到期停用（到期日 2026-12-25）", now)
	deny, _, _ := connLogTail(connLogDenyPath(path), 10, "")
	if len(deny) != 1 || !strings.Contains(deny[0], "[到期] 用户 vless-ws-user1 原因：到期停用（到期日 2026-12-25） 断开来源 198.51.100.1、198.51.100.2") {
		t.Fatalf("[到期] 行: %v", deny)
	}
	// 超流量：基线后新出现的停用目录记一条，IP 取最近见过的
	qdir := t.TempDir()
	old := connLogQuotaDir
	connLogQuotaDir = qdir
	defer func() { connLogQuotaDir = old; connLogQuotaReset() }()
	connLogQuotaReset()
	_ = os.MkdirAll(filepath.Join(qdir, "already"), 0700)
	connLogQuotaCheck(now) // 基线：已有的不记
	connLogNoteUserIP("vless-ws-user1", "vless-ws-1", "203.0.113.50", now)
	_ = os.MkdirAll(filepath.Join(qdir, "vless-ws-user1"), 0700)
	_ = os.WriteFile(filepath.Join(qdir, "vless-ws-user1", "vless-ws-1.json"), []byte(`{"users":[{"inbound_index":0}]}`), 0600)
	connLogQuotaCheck(now.Add(time.Minute))
	connLogQuotaCheck(now.Add(2 * time.Minute)) // 不重复
	deny, _, _ = connLogTail(connLogDenyPath(path), 10, "")
	if len(deny) != 2 || !strings.Contains(deny[0], "[超流量] 用户 vless-ws-user1 原因：流量用完") || !strings.Contains(deny[0], "最近来源 203.0.113.50") {
		t.Fatalf("[超流量] 行: %v", deny)
	}
	for _, l := range deny {
		if strings.Contains(l, "already") {
			t.Fatal("基线里已停用的不该记")
		}
	}
	// 没有任何 IP 时写明未知
	connLogUserEvent("[到期]", "nobody", []string{"vless-ws-1"}, nil, "到期停用", now)
	deny, _, _ = connLogTail(connLogDenyPath(path), 1, "")
	if !strings.Contains(deny[0], "来源 IP 未知") {
		t.Fatalf("无 IP: %v", deny)
	}
}

func TestConnLogSummary(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	path, _ := connLogNodePath("vless-ws-1.json")
	now := time.Now()
	ts := func(d time.Duration) string { return connLogTime(now.Add(-d)) }
	connLogEmit(path, []string{
		ts(25*time.Hour) + " [连接] 来源 9.9.9.9:1（境外）", // 超过 24 小时不算
		ts(3*time.Hour) + " [连接] 来源 1.1.1.1:1（境外） → a.com:443",
		ts(3*time.Hour) + " [断开] 来源 1.1.1.1:1（境外） 时长 1秒",
		ts(2*time.Hour) + " [连接] 来源 114.114.114.114:2（江苏）",
		ts(2*time.Hour) + " [拒绝] 来源 1.1.1.1（境外） 原因：境外来源",
		ts(time.Hour) + " [认证失败] 来源 1.1.1.1:9（境外） 原因：UUID 不存在",
		ts(time.Hour) + " [握手失败] 来源 [2001:db8::1]:443（境外） 原因：REALITY",
		ts(time.Hour) + " [认证失败] 来源 未知（内核日志不带来源） 原因：TUIC",
		ts(time.Minute) + " [到期] 用户 u1 原因：到期停用 断开来源 1.1.1.1",
		ts(time.Minute) + " [丢弃统计] 近 60 秒地区限制丢弃 15 个包",
		"garbage line",
	})
	sum, err := connLogSummarize([]string{path, connLogDenyPath(path)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Counts["连接"] != 2 || sum.Counts["拒绝"] != 1 || sum.Counts["认证失败"] != 2 || sum.Counts["握手失败"] != 1 ||
		sum.Counts["到期"] != 1 || sum.Counts["丢弃"] != 0 || sum.DropPkts != 15 {
		t.Fatalf("计数: %+v drop=%d", sum.Counts, sum.DropPkts)
	}
	if len(sum.TopIPs) != 3 || sum.TopIPs[0].IP != "1.1.1.1" || sum.TopIPs[0].Count != 4 || sum.TopIPs[0].Place != "境外" {
		t.Fatalf("来源 IP 排行: %+v", sum.TopIPs)
	}
	if sum.Places[0].Place != "境外" || sum.Places[0].Count != 5 || sum.Places[1].Place != "江苏" || sum.Places[1].Count != 1 {
		t.Fatalf("来源地: %+v", sum.Places)
	}
	// 接口
	mux := http.NewServeMux()
	registerAdminAPI(mux)
	code, out := callAPI(t, mux, http.MethodGet, "/api/connlog/summary?kind=node&file=vless-ws-1.json", "")
	if code != 200 {
		t.Fatalf("汇总接口: %d %v", code, out)
	}
	s := fmt.Sprint(out["summary"])
	if !strings.Contains(s, "1.1.1.1") || !strings.Contains(s, "认证失败:2") {
		t.Fatalf("汇总接口内容: %s", s)
	}
	if code, _ := callAPI(t, mux, http.MethodGet, "/api/connlog/summary?kind=port&port=0", ""); code != 400 {
		t.Fatal("非法端口应 400")
	}
	// 前 10
	var many []string
	for i := 0; i < 15; i++ {
		many = append(many, ts(time.Minute)+fmt.Sprintf(" [新连接] TCP 来源 10.0.0.%d:1（内网/回环）", i))
	}
	p443 := connLogPortPath(443)
	connLogEmit(p443, many)
	sum, _ = connLogSummarize([]string{p443, connLogDenyPath(p443)}, now)
	if len(sum.TopIPs) != 10 || sum.Counts["连接"] != 15 {
		t.Fatalf("只留前 10: %d", len(sum.TopIPs))
	}
}

// [到期] / [超流量] 行的来源 IP（断开来源 / 最近来源，多个以、分隔）也要进
// 24 小时汇总的 TopIP / 来源地。
func TestConnLogSummaryCountsExpiryQuotaSources(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	path, _ := connLogNodePath("vless-ws-1.json")
	now := time.Now()
	ts := func(d time.Duration) string { return connLogTime(now.Add(-d)) }
	connLogEmit(path, []string{
		ts(2*time.Minute) + " [到期] 用户 u1 原因：到期停用 断开来源 198.51.100.1、198.51.100.2",
		ts(2*time.Minute) + " [超流量] 用户 u2 原因：流量用完 最近来源 203.0.113.7",
		ts(time.Minute) + " [到期] 用户 u3 原因：到期停用 来源 IP 未知（没有在线连接）",
	})
	sum, err := connLogSummarize([]string{path, connLogDenyPath(path)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Counts["到期"] != 2 || sum.Counts["超流量"] != 1 {
		t.Fatalf("计数: %+v", sum.Counts)
	}
	got := map[string]int{}
	for _, it := range sum.TopIPs {
		got[it.IP] = it.Count
	}
	if got["198.51.100.1"] != 1 || got["198.51.100.2"] != 1 || got["203.0.113.7"] != 1 || len(got) != 3 {
		t.Fatalf("[到期]/[超流量] 来源 IP 应进 TopIP: %+v", sum.TopIPs)
	}
}
