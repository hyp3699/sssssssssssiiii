package main

// v1.7.1：多 VPS 审计（2026-12-11）各项的回归测试。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// serveAgentOn 在指定端口上再起一个同工作目录的子机（模拟 set-port 后重启）。
func serveAgentOn(t *testing.T, dir string, api http.Handler) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAgentServer(dir, api)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: trackHandlers(t, a), TLSConfig: a.tlsConfig()}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func connFor(t *testing.T, dir string, port int) string { return testConn(t, dir, port) }

func mustPair(t *testing.T, s *serverStore, conn, name string) pairResult {
	t.Helper()
	r, err := s.pairWith(context.Background(), conn, name)
	if err != nil {
		t.Fatalf("配对失败: %v", err)
	}
	return r
}

// P1-2 / bug 1：子机改端口（set-port + reset 出新串）后贴新串 → 原条目就地更新，id 不变。
func TestV171ReAddAfterPortChangeUpdatesSameEntry(t *testing.T) {
	dir, _, port := startTestAgent(t, echoAPI())
	m := mustStore(t)
	first := mustPair(t, m, connFor(t, dir, port), "东京")
	// 子机换端口：set-port 后用 reset 拿新串（已配对的 info 不再给令牌）
	if agentMain([]string{"reset", "--dir", dir, "--host", "127.0.0.1"}) != 0 {
		t.Fatal("reset 失败")
	}
	port2 := serveAgentOn(t, dir, echoAPI())
	r := mustPair(t, m, connFor(t, dir, port2), "")
	if !r.Updated || r.Entry.ID != first.Entry.ID || r.Entry.Port != port2 || r.Entry.Name != "东京" {
		t.Fatalf("应就地更新原条目: %+v", r)
	}
	if n := len(m.entries()); n != 1 {
		t.Fatalf("不应多出一台: %d", n)
	}
	m.wait()
	if st := m.check(r.Entry); !st.Online {
		t.Fatalf("更新后应在线: %+v", st)
	}
}

// bug 1：init --force 换了证书，同地址贴新串 → 按地址对上，更新指纹。
func TestV171ReAddAfterForceInitUpdatesFingerprint(t *testing.T) {
	dir, _, port := startTestAgent(t, echoAPI())
	m := mustStore(t)
	first := mustPair(t, m, connFor(t, dir, port), "东京")
	if _, err := agentInit(dir, port, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	r := mustPair(t, m, connFor(t, dir, port), "")
	if !r.Updated || r.Entry.ID != first.Entry.ID || r.Entry.FP == first.Entry.FP {
		t.Fatalf("应按地址更新证书指纹: %+v", r)
	}
	m.wait()
	if st := m.check(r.Entry); !st.Online {
		t.Fatalf("换证书后应在线: %+v", st)
	}
}

// bug 1：「更新连接串」指定条目重新配对；连接串属于别的条目时拒绝；同时撞两台报冲突。
func TestV171RepairAndConflicts(t *testing.T) {
	dirA, _, portA := startTestAgent(t, echoAPI())
	dirB, _, portB := startTestAgent(t, echoAPI())
	m := mustStore(t)
	a := mustPair(t, m, connFor(t, dirA, portA), "A")
	b := mustPair(t, m, connFor(t, dirB, portB), "B")
	if _, err := agentInit(dirA, portA, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	r, err := m.repair(context.Background(), a.Entry.ID, connFor(t, dirA, portA), "")
	if err != nil || r.Entry.ID != a.Entry.ID {
		t.Fatalf("更新连接串失败: %v %+v", err, r)
	}
	// B 的新串贴到 A 上：属于 B，拒绝
	_ = agentMain([]string{"reset", "--dir", dirB, "--host", "127.0.0.1"})
	if _, err := m.repair(context.Background(), a.Entry.ID, connFor(t, dirB, portB), ""); err == nil || !strings.Contains(err.Error(), "B") {
		t.Fatalf("别的条目的串应拒绝: %v", err)
	}
	// 指纹撞 A、地址撞 B：冲突
	_, fpA, _ := loadKeyPairFP(filepath.Join(agentDir(dirA), agentCertFile), filepath.Join(agentDir(dirA), agentKeyFile))
	stB, _ := loadAgentState(dirB)
	mix := agentConnString(stB.Token, "127.0.0.1", portB, fpA)
	if _, err := m.pairWith(context.Background(), mix, ""); err == nil || !strings.Contains(err.Error(), "同时对上") {
		t.Fatalf("应报冲突: %v", err)
	}
	_ = b
}

// bug 1：修改名称 / 地址 / 端口。
func TestV171EditHostPort(t *testing.T) {
	dir, _, port := startTestAgent(t, echoAPI())
	m := mustStore(t)
	e := mustPair(t, m, connFor(t, dir, port), "东京").Entry
	port2 := serveAgentOn(t, dir, echoAPI())
	got, err := m.edit(e.ID, "大阪", "127.0.0.1", port2)
	if err != nil || got.Port != port2 || got.Name != "大阪" || got.ID != e.ID {
		t.Fatalf("修改失败: %v %+v", err, got)
	}
	m.wait()
	if st := m.check(got); !st.Online {
		t.Fatalf("改端口后应在线: %+v", st)
	}
	for _, bad := range []struct {
		host string
		port int
	}{{"bad host!", port2}, {"127.0.0.1", 0}, {"127.0.0.1", 70000}} {
		if _, err := m.edit(e.ID, "x", bad.host, bad.port); err == nil {
			t.Fatalf("应拒绝 %v", bad)
		}
	}
	// 走 HTTP 接口
	mux := http.NewServeMux()
	registerServerRoutes(mux, m)
	body, _ := json.Marshal(map[string]any{"id": e.ID, "name": "神户", "host": "127.0.0.1", "port": port2})
	r := httptest.NewRequest("POST", "/api/servers/edit", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "神户") {
		t.Fatalf("edit 接口: %d %s", w.Code, w.Body.String())
	}
}

// bug 1：已配对的 info 打印地址与证书指纹（不含令牌）；reset 打印完整新串。
func TestV171AgentInfoPairedAndResetPrintsString(t *testing.T) {
	dir, _, port := startTestAgent(t, echoAPI())
	m := mustStore(t)
	mustPair(t, m, connFor(t, dir, port), "x")
	out := captureStdout(t, func() {
		if agentMain([]string{"info", "--dir", dir, "--host", "203.0.113.5"}) != 0 {
			t.Error("info 失败")
		}
	})
	_, fp, _ := loadKeyPairFP(filepath.Join(agentDir(dir), agentCertFile), filepath.Join(agentDir(dir), agentKeyFile))
	if !strings.Contains(out, "已配对") || !strings.Contains(out, "203.0.113.5:"+strconv.Itoa(port)) ||
		!strings.Contains(out, "证书 sha256 "+fp) || strings.Contains(out, "fanout://") {
		t.Fatalf("已配对 info 输出不对: %q", out)
	}
	out = captureStdout(t, func() {
		if agentMain([]string{"reset", "--dir", dir, "--host", "203.0.113.5"}) != 0 {
			t.Error("reset 失败")
		}
	})
	if !regexp.MustCompile(`fanout://[A-Za-z0-9_-]{43}@203\.0\.113\.5:` + strconv.Itoa(port) + `#` + fp).MatchString(out) {
		t.Fatalf("reset 应打印完整连接串: %q", out)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	fn()
	os.Stdout = old
	w.Close()
	return <-done
}

// P2-1 / bug 3：写盘失败时内存不动（添加、修改、删除都一样）。
func TestV171SaveFailureLeavesNoGhost(t *testing.T) {
	dir, _, port := startTestAgent(t, echoAPI())
	m := mustStore(t)
	e := mustPair(t, m, connFor(t, dir, port), "东京").Entry
	dir2, _, port2 := startTestAgent(t, echoAPI())
	old := writeServersFile
	writeServersFile = func(string, []byte, os.FileMode) error { return errors.New("磁盘满") }
	t.Cleanup(func() { writeServersFile = old })
	if _, err := m.pairWith(context.Background(), connFor(t, dir2, port2), "大阪"); err == nil || !strings.Contains(err.Error(), "保存失败") {
		t.Fatalf("应报保存失败: %v", err)
	}
	if n := len(m.views()); n != 2 {
		t.Fatalf("不应出现幽灵 VPS: %d", n)
	}
	if _, err := m.edit(e.ID, "改名", e.Host, e.Port); err == nil {
		t.Fatal("修改应失败")
	}
	if got, _ := m.get(e.ID); got.Name != "东京" {
		t.Fatalf("修改失败后名称不应变: %s", got.Name)
	}
	if _, err := m.remove(e.ID); err == nil {
		t.Fatal("删除应失败")
	}
	if _, ok := m.get(e.ID); !ok {
		t.Fatal("删除失败后条目应还在")
	}
	// 磁盘上的也没变
	b, _ := os.ReadFile(filepath.Join(m.dir, serversFile))
	if strings.Contains(string(b), "大阪") || !strings.Contains(string(b), "东京") {
		t.Fatalf("servers.json 不对: %s", b)
	}
}

// P2-2 / bug 4：并发添加同一连接串只留一条。
func TestV171ConcurrentAddNoDuplicate(t *testing.T) {
	dir, _, port := startTestAgent(t, echoAPI())
	m := mustStore(t)
	conn := connFor(t, dir, port)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = m.pairWith(context.Background(), conn, "东京") }()
	}
	wg.Wait()
	if n := len(m.entries()); n != 1 {
		t.Fatalf("并发添加应只有 1 条，实际 %d", n)
	}
}

// P2-4：不能叫「本机」，不能重名。
func TestV171ReservedAndDuplicateNames(t *testing.T) {
	dirA, _, portA := startTestAgent(t, echoAPI())
	dirB, _, portB := startTestAgent(t, echoAPI())
	m := mustStore(t)
	if _, err := m.pairWith(context.Background(), connFor(t, dirA, portA), "本机"); err == nil {
		t.Fatal("不能叫本机")
	}
	a := mustPair(t, m, connFor(t, dirA, portA), "东京")
	if _, err := m.pairWith(context.Background(), connFor(t, dirB, portB), "东京"); err == nil {
		t.Fatal("不能重名")
	}
	b := mustPair(t, m, connFor(t, dirB, portB), "大阪")
	if err := m.rename(b.Entry.ID, "东京"); err == nil {
		t.Fatal("改名不能撞别的")
	}
	if err := m.rename(a.Entry.ID, "本机"); err == nil {
		t.Fatal("改名不能叫本机")
	}
}

// P2-5 / P2-14：删除 VPS 时子机解除配对，跨 VPS 用户立刻摘掉那台。
func TestV171DeleteUnpairsAndForgetsXUserNodes(t *testing.T) {
	e := newXTestEnv(t)
	e.store.onRemove = e.m.forgetServer
	if _, _, err := e.m.save(xSaveReq{Name: "alice", Nodes: []xNode{
		{Server: "local", File: "vless-ws-1.json"}, {Server: e.ida, File: "trojan-1.json"},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.remove(e.ida); err != nil {
		t.Fatal(err)
	}
	v := e.m.views()[0]
	for _, n := range v.Nodes {
		if n.Server == e.ida {
			t.Fatalf("删掉的 VPS 应立刻从用户里摘掉: %+v", v.Nodes)
		}
	}
	// 表单还带着那台（删除前打开的）：编辑照样成功，那台被丢掉
	if _, _, err := e.m.save(xSaveReq{Name: "alice", Edit: true, Nodes: []xNode{
		{Server: "local", File: "vless-ws-1.json"}, {Server: e.ida, File: "trojan-1.json"},
	}}); err != nil {
		t.Fatalf("编辑不应报 VPS 不存在: %v", err)
	}
}

// P2-3 / bug 5：转发模式下本机面板没在跑 → 不算在线，显示「面板未运行」。
func TestV171RelayPanelDownNotOnline(t *testing.T) {
	setupPanel(t)
	work := t.TempDir()
	relay := newPanelRelay(work)
	setPanelAlive(relay.alive)
	t.Cleanup(func() { setPanelAlive(func() bool { return true }) })
	_ = os.WriteFile(filepath.Join(work, "localtoken"), []byte("tok\n"), 0600)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	_ = os.WriteFile(webSettingsFilePath(work), []byte(`{"port":`+strconv.Itoa(dead)+`}`), 0600)

	dir, _, port := startTestAgent(t, relay)
	m := mustStore(t)
	e := mustPair(t, m, connFor(t, dir, port), "子机").Entry
	m.wait()
	st := m.check(e)
	if st.Online || !st.PanelDown || st.Error != "面板未运行" || st.Info == nil {
		t.Fatalf("面板没跑不应在线: %+v", st)
	}
	var fanoutRunning *bool
	for _, s := range st.Info.Services {
		if s.Name == "fanout" {
			v := s.Running
			fanoutRunning = &v
		}
	}
	if fanoutRunning == nil || *fanoutRunning {
		t.Fatalf("fanout 应显示停止: %+v", st.Info.Services)
	}
	// 面板起来了 → 在线
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Fanout-Local") != "tok" {
			w.WriteHeader(401)
			return
		}
		writeJSON(w, 200, map[string]any{"available": true})
	}))
	defer panel.Close()
	pp := panel.Listener.Addr().(*net.TCPAddr).Port
	_ = os.WriteFile(webSettingsFilePath(work), []byte(`{"port":`+strconv.Itoa(pp)+`}`), 0600)
	if st := m.check(e); !st.Online || st.PanelDown {
		t.Fatalf("面板在跑应在线: %+v", st)
	}
}

// 卡片状态：服务、CPU 核数、内存、硬盘、网络。
func TestV171AgentInfoCardStats(t *testing.T) {
	setupPanel(t)
	in := collectAgentInfo()
	names := map[string]bool{}
	for _, s := range in.Services {
		names[s.Name] = true
	}
	if !names["sing-box"] || !names["nginx"] || !names["fanout"] || len(in.Services) != 4 {
		t.Fatalf("服务不全: %+v", in.Services)
	}
	fw := in.Services[3].Name
	if fw != "nftables" && fw != "ufw" && fw != "firewalld" {
		t.Fatalf("防火墙名不对: %s", fw)
	}
	if in.Cores < 1 || in.MemTotal == 0 || in.MemUsed > in.MemTotal || in.DiskTotal == 0 || in.DiskUsed > in.DiskTotal || in.Uptime <= 0 {
		t.Fatalf("资源数据不对: %+v", in)
	}
	b, _ := json.Marshal(in)
	for _, k := range []string{`"net_rx_rate"`, `"net_tx_rate"`, `"services"`, `"disk_total"`, `"mem_total"`, `"cores"`} {
		if !strings.Contains(string(b), k) {
			t.Fatalf("缺 %s: %s", k, b)
		}
	}
}

func TestV171NetDevAndRate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dev")
	old := netDevPath
	netDevPath = p
	t.Cleanup(func() { netDevPath = old })
	write := func(rx, tx int) {
		body := "Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes\n" +
			"    lo: 999999 0 0 0 0 0 0 0 999999 0 0 0 0 0 0 0\n" +
			"  eth0: " + strconv.Itoa(rx) + " 0 0 0 0 0 0 0 " + strconv.Itoa(tx) + " 0 0 0 0 0 0 0\n" +
			"veth1a2b: 5555 0 0 0 0 0 0 0 5555 0 0 0 0 0 0 0\n"
		_ = os.WriteFile(p, []byte(body), 0644)
	}
	write(1000, 2000)
	a := readNetDev()
	if a.rx != 1000 || a.tx != 2000 {
		t.Fatalf("应只算物理网卡: %+v", a)
	}
	netLastMu.Lock()
	netLastT = time.Time{}
	netLastMu.Unlock()
	t0 := time.Now()
	rx, tx := netRate(a, t0, netSample{3000, 6000}, t0.Add(2*time.Second))
	if rx != 1000 || tx != 2000 {
		t.Fatalf("短窗口速率不对: %d %d", rx, tx)
	}
	// 下一次心跳（10 秒后）用两次心跳的差
	rx, tx = netRate(netSample{3500, 6500}, t0.Add(11*time.Second), netSample{13000, 26000}, t0.Add(12*time.Second))
	if rx != 1000 || tx != 2000 {
		t.Fatalf("心跳差值速率不对: %d %d", rx, tx)
	}
}

// P1-3 / bug 2：跨 VPS 用户的 ShadowTLS 不进 base64 合并订阅，JSON 订阅里有本机和子机的出站（子机离线用缓存）。
func TestV171XUserShadowTLSJSONSubAcrossVPS(t *testing.T) {
	e := newXTestEnv(t)
	lp := e.lp
	user := writeTestShadowTLSNode(t, lp, 22471)
	n := &node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}
	if _, err := ensureInnerSS(n); err != nil {
		t.Fatal(err)
	}
	links := buildNodeLinks(describeNode("shadowtls-1.json", mustReadDoc(t, "shadowtls-1.json")), user, nil)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(strings.Join(links, "\n")+"\n"), 0644)
	e.a.set(func() { e.a.nodes = append(e.a.nodes, "shadowtls-1.json") })
	oldX := xusers
	xusers = e.m
	t.Cleanup(func() { xusers = oldX })

	v, _, err := e.m.save(xSaveReq{Name: "alice", Nodes: []xNode{
		{Server: "local", File: "shadowtls-1.json"}, {Server: "local", File: "vless-ws-1.json"},
		{Server: e.ida, File: "shadowtls-1.json"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if sub := readSub(t, lp, "alice"); strings.Contains(sub, "shadowtls://") {
		t.Fatalf("base64 订阅里不应有 shadowtls://: %s", sub)
	}
	for _, l := range v.Links {
		if strings.HasPrefix(l, "shadowtls://") {
			t.Fatalf("合并链接里不应有 shadowtls: %v", v.Links)
		}
	}
	if v.SubJSONURL == "" {
		t.Fatal("有 ShadowTLS 时应给 JSON 订阅地址")
	}
	get := func() []map[string]any {
		tok, _ := subTokenFor("alice")
		req := httptest.NewRequest("GET", "/sub-json/alice", nil)
		req.Header.Set("X-Fanout-Sub-Token", tok)
		rec := httptest.NewRecorder()
		handleSubJSON(rec, req)
		var out []map[string]any
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("JSON 订阅: %d %s", rec.Code, rec.Body.String())
		}
		return out
	}
	check := func(out []map[string]any) {
		t.Helper()
		tags := map[string]string{}
		for _, o := range out {
			tags[str(o["tag"])] = str(o["detour"])
		}
		if len(out) != 4 {
			t.Fatalf("应有本机 2 条 + 子机 2 条: %v", out)
		}
		if _, ok := tags["shadowtls-1"]; !ok {
			t.Fatalf("缺本机出站: %v", tags)
		}
		if tags["shadowtls-1-ss-东京"] != "shadowtls-1-东京" {
			t.Fatalf("子机出站 tag 撞了要改名且 detour 跟着改: %v", tags)
		}
	}
	check(get())
	// 子机离线：用缓存
	e.a.set(func() { e.a.down = true })
	check(get())
}

// P2-12：摘用户只动面板管理的入站文件，第三方文件不碰。
func TestV171RemoveUserExceptSkipsUnmanagedFiles(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	doc, _ := readNodeDoc("vless-ws-1.json")
	if err := addUserToInbound(firstInbound(doc), "bob", "12345678-aaaa-bbbb-cccc-123456789abc"); err != nil {
		t.Fatal(err)
	}
	_ = saveNodeDoc("vless-ws-1.json", doc)
	custom := `{"inbounds":[{"type":"vless","tag":"mine","listen_port":1,"users":[{"name":"bob","uuid":"x"}]}]}`
	writeTestNode(t, lp, "my-custom.json", custom)
	if _, err := removeUserExcept("bob", map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	d2, _ := readNodeDoc("vless-ws-1.json")
	if docHasUser(d2, "bob") {
		t.Fatal("面板的入站里应摘掉")
	}
	b, _ := os.ReadFile(filepath.Join(lp.ConfDir, "my-custom.json"))
	if string(b) != custom {
		t.Fatalf("第三方文件不应被改: %s", b)
	}
}

// slowXBackend status 卡住，模拟慢 / 离线的子机。
type slowXBackend struct {
	gate chan struct{}
}

func (b slowXBackend) apply(string, xApplyReq) (xApplyResp, error) {
	return xApplyResp{Links: []string{}, Files: []string{}}, nil
}
func (b slowXBackend) status(string, xStatusReq) (xStatusResp, error) {
	<-b.gate
	return xStatusResp{}, errors.New("超时")
}
func (b slowXBackend) nodes(string) ([]xNodeBrief, error) { return nil, nil }

// P2-11：后台检查拉用量时不持操作锁，别的用户的操作不排队。
func TestV171XUserCheckDoesNotBlockOps(t *testing.T) {
	setupPanel(t)
	m, err := newXUserMgr(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	m.be = slowXBackend{gate: gate}
	for _, n := range []string{"a", "b"} {
		u := &xUser{Name: n, UUID: "12345678-aaaa-bbbb-cccc-123456789abc", Nodes: []xNode{{Server: "local", File: "vless-ws-1.json"}}, Servers: map[string]*xServerState{}}
		u.state("local")
		m.data.Users = append(m.data.Users, u)
	}
	done := make(chan struct{})
	go func() { m.check(); close(done) }()
	time.Sleep(100 * time.Millisecond)
	t0 := time.Now()
	if _, err := m.setLimit("b", "5"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.reset("a"); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("后台检查期间操作被卡了 %v", d)
	}
	close(gate)
	<-done
}

// P2-6：main.go 里包级变量在起心跳之前赋值（避免数据竞争）。
func TestV171MainAssignsBeforeHeartbeat(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	hb := strings.Index(s, "go store.heartbeat()")
	for _, k := range []string{"termEnabledHere = ", "xusers = xm", "store.onRemove = "} {
		i := strings.Index(s, k)
		if i < 0 || hb < 0 || i > hb {
			t.Fatalf("%s 应在 go store.heartbeat() 之前", k)
		}
	}
}

// P2-7：票据只认 WebSocket 子协议里的（不进 URL）；v1.7.4 起不再绑来源 IP
// （套 Cloudflare / 双栈切换时回源 IP 会变，强绑会让 WS 握手 403）。
func TestV171TermTicketNotInURL(t *testing.T) {
	h := newTermHub(t.TempDir(), nil, nil)
	tk, _ := h.issue("local", "s", "1.1.1.1")
	if _, ok := h.consume(tk, "s"); !ok {
		t.Fatal("同会话换 IP 也应该能用")
	}
	e := newTermTestEnv(t, nil)
	tk = e.ticket(t, "local")
	u := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/api/term/ws?t=" + tk
	hdr := http.Header{}
	hdr.Set("Cookie", sessionCookie+"="+e.sess)
	hdr.Set("Origin", e.srv.URL)
	if _, resp, err := websocket.DefaultDialer.Dial(u, hdr); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("URL 里的票据不应被接受")
	}
	c, resp, err := e.dialWS(t, e.ticket(t, "local"), e.srv.URL)
	if err != nil {
		t.Fatalf("子协议带票据应能连上: %v", err)
	}
	if resp.Header.Get("Sec-WebSocket-Protocol") != termSubproto {
		t.Fatalf("应回 %s 子协议", termSubproto)
	}
	// v1.7.5 起只断连接会保留会话，真关要发 close
	_ = c.WriteMessage(websocket.TextMessage, []byte(`{"t":"close"}`))
	c.Close()
	waitTermIdle(t, e)
}

// waitTermIdle 等服务端把终端收干净（别让它跨到下一个测试里读全局变量）。
func waitTermIdle(t *testing.T, e *termTestEnv) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.hub.mu.Lock()
		n := e.hub.active["local"]
		e.hub.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("终端没收干净")
}

// P2-8：setsid / nohup 逃出会话的后台进程在断开时也被杀掉；僵尸不算活进程。
func TestV171TermKillsSetsidEscapees(t *testing.T) {
	if _, err := os.Stat("/usr/bin/setsid"); err != nil {
		t.Skip("没有 setsid")
	}
	old := termIdleTimeout
	termIdleTimeout = 2 * time.Second
	t.Cleanup(func() { termIdleTimeout = old })
	e := newTermTestEnv(t, nil)
	c, _, err := e.dialWS(t, e.ticket(t, "local"), e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("setsid sleep 1717 & nohup setsid sh -c 'sleep 1718' >/dev/null 2>&1 & sleep 0.3; echo OUT-$((40+2))\n"))
	out, _ := readUntil(t, c, "OUT-42", 10*time.Second)
	if !strings.Contains(out, "OUT-42") {
		t.Fatalf("命令没跑: %q", out)
	}
	if len(sleepers()) < 2 {
		t.Fatalf("后台进程没起来: %v", sleepers())
	}
	_, _ = readUntil(t, c, "", 6*time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for len(sleepers()) > 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if p := sleepers(); len(p) > 0 {
		t.Fatalf("setsid 逃出的进程没杀掉: %v", p)
	}
	waitTermIdle(t, e)
}

// sleepers 还活着（非僵尸）的 sleep 1717 / 1718。
func sleepers() []int {
	var out []int
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, _ := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		cmd := strings.ReplaceAll(string(b), "\x00", " ")
		if !strings.Contains(cmd, "sleep 1717") && !strings.Contains(cmd, "sleep 1718") {
			continue
		}
		if st, _, _, ok := procStat(e.Name()); ok && st != 'Z' {
			out = append(out, pid)
		}
	}
	return out
}

// 第三节：sessionPIDs 不把僵尸算作活进程。
func TestV171SessionPIDsSkipsZombies(t *testing.T) {
	// 自己的进程不是僵尸，也不在会话 1 里被统计（pid<=1 跳过）
	for _, p := range termProcs(1, "") {
		if st, _, _, ok := procStat(strconv.Itoa(p)); ok && st == 'Z' {
			t.Fatalf("僵尸 %d 不应计入", p)
		}
	}
	// 造一个僵尸：子进程退出但不回收
	cmd := exec.Command("sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st, _, _, ok := procStat(strconv.Itoa(pid)); ok && st == 'Z' {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _, sid, _ := procStat(strconv.Itoa(pid))
	for _, p := range sessionPIDs(sid) {
		if p == pid {
			t.Fatal("僵尸不应算在会话进程里")
		}
	}
	_ = cmd.Wait()
}

// P2-9：新装默认关终端（本机与子机）；老安装不变。
func TestV171TerminalDefaultOffForNewInstall(t *testing.T) {
	dir := t.TempDir()
	seedTermDefault(dir, true)
	if termLocalOn(dir) {
		t.Fatal("新装本机终端应默认关")
	}
	old := t.TempDir()
	seedTermDefault(old, false)
	if !termLocalOn(old) {
		t.Fatal("老安装（没有开关文件）保持开")
	}
	_ = setTermLocal(dir, true)
	seedTermDefault(dir, true)
	if !termLocalOn(dir) {
		t.Fatal("已有开关文件不覆盖")
	}
	st, _ := agentInit(t.TempDir(), 23001, false)
	if st.terminalOn() {
		t.Fatal("新 init 的子机终端应默认关")
	}
	var legacy agentState
	if !legacy.terminalOn() {
		t.Fatal("v1.7.0 的 agent.json（没有 terminal 字段）保持开")
	}
}

// P2-10：子机端口按来源 IP 限并发连接。
func TestV171AgentConnLimit(t *testing.T) {
	old := agentConnPerIP
	agentConnPerIP = 2
	t.Cleanup(func() { agentConnPerIP = old })
	raw, _ := net.Listen("tcp", "127.0.0.1:0")
	ln := newLimitedListener(raw)
	defer ln.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var cs []net.Conn
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(accepted); n != 2 {
		t.Fatalf("应只接 2 条，实际 %d", n)
	}
	_ = cs[2].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := cs[2].Read(make([]byte, 1)); err == nil {
		t.Fatal("第 3 条应被关掉")
	}
	// 关掉一条后能再接
	(<-accepted).Close()
	c4, _ := net.Dial("tcp", raw.Addr().String())
	defer c4.Close()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("释放后应能再接")
	}
	for _, c := range cs {
		c.Close()
	}
}

// P1-1：一条命令装子机：单元文件、仓库模板、install.sh --agent、放行命令。
func TestV171AgentInstallPieces(t *testing.T) {
	unit := agentUnitText("/usr/local/bin/fanout", "/var/lib/fanout")
	if !strings.Contains(unit, "ExecStart=/usr/local/bin/fanout agent run --dir /var/lib/fanout") {
		t.Fatalf("单元不对: %s", unit)
	}
	repo, err := os.ReadFile("fanout-agent.service")
	if err != nil || string(repo) != unit {
		t.Fatalf("仓库里的 fanout-agent.service 应与内置模板一致: %v", err)
	}
	sh, _ := os.ReadFile("install.sh")
	if !strings.Contains(string(sh), "--agent") || !strings.Contains(string(sh), "agent install") {
		t.Fatal("install.sh 应支持 --agent")
	}
	// 打包用的是仓库根目录的 release-fanout.yml（fanout/.github 下的旧 release.yml 已删除）；
	// 单独拷出 fanout 目录测试时可能两者都不在，跳过这条发布包检查。
	wf, err := os.ReadFile("../.github/workflows/release-fanout.yml")
	if os.IsNotExist(err) {
		wf, err = os.ReadFile(".github/workflows/release.yml")
	}
	if err == nil {
		if !strings.Contains(string(wf), "fanout-agent.service") {
			t.Fatal("发布包应带 fanout-agent.service")
		}
	} else if !os.IsNotExist(err) {
		t.Fatalf("读取发布工作流失败: %v", err)
	}
	if h := firewallOpenHint(24999); !strings.Contains(h, "24999") {
		t.Fatalf("放行命令: %s", h)
	}
	if !strings.Contains(agentUsage, "install") {
		t.Fatal("用法里应有 install")
	}
}

// E2E 发现：nginx 的 -json location 反代到不带访问路径的 /sub-json/<用户>，以前被 StripBasePath 404。
func TestV171SubJSONBypassesBasePath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "basepath"), []byte("abc123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	basePathMu.RLock()
	oldCur, oldDir := basePathCur, basePathDir
	basePathMu.RUnlock()
	t.Cleanup(func() {
		basePathMu.Lock()
		basePathCur, basePathDir = oldCur, oldDir
		basePathMu.Unlock()
	})
	if _, err := initBasePath(dir); err != nil {
		t.Fatal(err)
	}
	if currentBasePath() == "" {
		t.Skip("访问路径没生效")
	}
	hit := ""
	h := StripBasePath(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = r.URL.Path }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/sub-json/alice", nil))
	if hit != "/sub-json/alice" {
		t.Fatalf("/sub-json/ 应绕过访问路径: %d %q", rec.Code, hit)
	}
	hit = ""
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/servers", nil))
	if hit != "" || rec.Code != 404 {
		t.Fatal("其它路径仍要访问路径")
	}
}

// E2E 发现：反代密钥每次启动换新，用户片段里 -json location 的旧密钥要跟着换（否则 JSON 订阅 403）。
func TestV171SubSnippetProxyKeyRefreshedOnStart(t *testing.T) {
	lp, _ := setupPanel(t)
	old := currentProxyKey()
	t.Cleanup(func() { setCurrentProxyKey(old) })
	setCurrentProxyKey("oldkey111")
	dir := filepath.Join(lp.URLDir, "alice")
	_ = os.MkdirAll(dir, 0755)
	_ = os.WriteFile(filepath.Join(dir, "alice-path"), []byte("/p1"), 0644)
	if err := writeNginxUserConf("alice", "/p1"); err != nil {
		t.Fatal(err)
	}
	setCurrentProxyKey("newkey222")
	ensureSubTokenHeaders()
	b, _ := os.ReadFile(filepath.Join(lp.NginxUserDir, "alice.conf"))
	if !strings.Contains(string(b), "X-Fanout-Proxy newkey222;") || strings.Contains(string(b), "oldkey111") {
		t.Fatalf("重启后片段应换成新反代密钥:\n%s", b)
	}
	before := string(b)
	ensureSubTokenHeaders()
	after, _ := os.ReadFile(filepath.Join(lp.NginxUserDir, "alice.conf"))
	if string(after) != before {
		t.Fatal("密钥没变时不应再改")
	}
}
