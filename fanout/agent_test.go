package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// startTestAgent 在随机端口上跑一个子机，api 是收到合法请求后交给的处理器。
func startTestAgent(t *testing.T, api http.Handler) (dir string, a *agentServer, port int) {
	t.Helper()
	dir = t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port = ln.Addr().(*net.TCPAddr).Port
	if _, err := agentInit(dir, port, false); err != nil {
		t.Fatal(err)
	}
	a, err = newAgentServer(dir, api)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: trackHandlers(t, a), TLSConfig: a.tlsConfig(), ErrorLog: nil}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return dir, a, port
}

// trackHandlers 关服务时等还在跑的处理函数结束（srv.Close 不等它们），
// 免得它们跨到下一个测试里读被还原的全局变量。
func trackHandlers(t *testing.T, h http.Handler) http.Handler {
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		closed bool
	)
	// 关门后再进来的请求直接拒（Add 与 Wait 并发是数据竞争）
	t.Cleanup(func() {
		mu.Lock()
		closed = true
		mu.Unlock()
		wg.Wait()
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if closed {
			mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		wg.Add(1)
		mu.Unlock()
		defer wg.Done()
		h.ServeHTTP(w, r)
	})
}

func testConn(t *testing.T, dir string, port int) string {
	t.Helper()
	st, err := loadAgentState(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, fp, err := loadKeyPairFP(filepath.Join(agentDir(dir), agentCertFile), filepath.Join(agentDir(dir), agentKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	return agentConnString(st.Token, "127.0.0.1", port, fp)
}

func echoAPI() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := map[string]string{}
		for k := range r.Header {
			hdr[k] = r.Header.Get(k)
		}
		b, _ := io.ReadAll(r.Body)
		writeJSON(w, http.StatusOK, map[string]any{"path": r.URL.Path, "query": r.URL.RawQuery, "method": r.Method, "headers": hdr, "body": string(b)})
	})
}

func mustStore(t *testing.T) *serverStore {
	t.Helper()
	s, err := newServerStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.wait)
	return s
}

func fileMode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestAgentInitIdempotentAndPerms(t *testing.T) {
	dir := t.TempDir()
	st1, err := agentInit(dir, 23456, false)
	if err != nil {
		t.Fatal(err)
	}
	// v1.7.1：新装默认关终端（P2-9）
	if st1.Port != 23456 || len(st1.Token) != 43 || st1.terminalOn() || st1.Terminal == nil {
		t.Fatalf("初始化状态不对: %+v", st1)
	}
	ad := agentDir(dir)
	if m := fileMode(t, ad); m != 0700 {
		t.Fatalf("agent 目录权限 %o", m)
	}
	for _, f := range []string{agentStateFile, agentCertFile, agentKeyFile} {
		if m := fileMode(t, filepath.Join(ad, f)); m != 0600 {
			t.Fatalf("%s 权限 %o", f, m)
		}
	}
	_, fp1, _ := loadKeyPairFP(filepath.Join(ad, agentCertFile), filepath.Join(ad, agentKeyFile))
	st2, _ := agentInit(dir, 0, false)
	_, fp2, _ := loadKeyPairFP(filepath.Join(ad, agentCertFile), filepath.Join(ad, agentKeyFile))
	if st2.Token != st1.Token || fp1 != fp2 || st2.Port != 23456 {
		t.Fatal("重复 init 应保留令牌、证书和端口")
	}
	st3, _ := agentInit(dir, 0, true)
	_, fp3, _ := loadKeyPairFP(filepath.Join(ad, agentCertFile), filepath.Join(ad, agentKeyFile))
	if st3.Token == st1.Token || fp3 == fp1 || st3.Port != 23456 {
		t.Fatal("--force 应换证书和令牌、保留端口")
	}
	c, _, _ := loadKeyPairFP(filepath.Join(ad, agentCertFile), filepath.Join(ad, agentKeyFile))
	if c.Leaf != nil && c.Leaf.Subject.CommonName != "fanout-agent" {
		t.Fatal("CN 应为 fanout-agent")
	}
}

func TestAgentCLI(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) int { return agentMain(append(args, "--dir", dir)) }
	if run("info") == 0 {
		t.Fatal("未初始化时 info 应失败")
	}
	if run("init", "--port", "70000") == 0 {
		t.Fatal("非法端口应失败")
	}
	if run("init", "--port", "24567") != 0 {
		t.Fatal("init 失败")
	}
	if run("info", "--host", "1.2.3.4") != 0 || run("status") != 0 {
		t.Fatal("info/status 失败")
	}
	if run("set-port", "abc") == 0 || run("set-port", "25000") != 0 {
		t.Fatal("set-port 结果不对")
	}
	if st, _ := loadAgentState(dir); st.Port != 25000 {
		t.Fatal("端口没改")
	}
	if run("terminal", "maybe") == 0 || run("terminal", "off") != 0 {
		t.Fatal("terminal 结果不对")
	}
	if st, _ := loadAgentState(dir); st.terminalOn() {
		t.Fatal("终端应已关")
	}
	st, _ := loadAgentState(dir)
	st.MasterFP, st.Token = strings.Repeat("a", 64), ""
	_ = saveAgentState(dir, st)
	if run("info") != 0 {
		t.Fatal("已配对时 info 打印已配对、退出码 0")
	}
	if run("reset") != 0 {
		t.Fatal("reset 失败")
	}
	if st, _ := loadAgentState(dir); st.paired() || st.Token == "" {
		t.Fatal("reset 应清配对并给新令牌")
	}
	if run("bogus") == 0 || agentMain(nil) == 0 {
		t.Fatal("未知命令应失败")
	}
}

func TestConnStringRoundTrip(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	tok, _ := newAgentToken()
	for _, h := range []string{"1.2.3.4", "2001:db8::1", "vps.example.com"} {
		s := agentConnString(tok, h, 443, fp)
		gt, gh, gp, gf, err := parseConnString(s)
		if err != nil || gt != tok || gh != h || gp != 443 || gf != fp {
			t.Fatalf("%s 解析不对: %v %s %s %d %s", s, err, gt, gh, gp, gf)
		}
	}
	for _, bad := range []string{
		"", "http://x@1.2.3.4:1#" + fp, "fanout://short@1.2.3.4:1#" + fp,
		"fanout://" + tok + "@1.2.3.4#" + fp, "fanout://" + tok + "@1.2.3.4:1#abc",
		"fanout://" + tok + ":pw@1.2.3.4:1#" + fp, "fanout://" + tok + "@1.2.3.4:1/x#" + fp,
		"fanout://" + tok + "@1.2.3.4:99999#" + fp,
	} {
		if _, _, _, _, err := parseConnString(bad); err == nil {
			t.Fatalf("应拒绝 %q", bad)
		}
	}
}

func TestPairGoodTokenSingleUseAndMTLS(t *testing.T) {
	dir, _, port := startTestAgent(t, echoAPI())
	conn := testConn(t, dir, port)
	m := mustStore(t)
	pr, err := m.pairWith(context.Background(), conn, "东京")
	if err != nil {
		t.Fatalf("配对失败: %v", err)
	}
	e := pr.Entry
	st, _ := loadAgentState(dir)
	if st.Token != "" || !st.paired() {
		t.Fatal("配对后令牌应作废并记下主面板指纹")
	}
	cert, _ := m.clientCert()
	if st.MasterFP != certFP(cert.Certificate[0]) {
		t.Fatal("记下的指纹应是主面板客户端证书")
	}
	// 主面板文件权限
	for _, f := range []string{serversFile, masterClientKey, masterClientCert} {
		if md := fileMode(t, filepath.Join(m.dir, f)); md != 0600 {
			t.Fatalf("%s 权限 %o", f, md)
		}
	}
	// 心跳能拿到信息
	if s := m.check(e); !s.Online || s.Info == nil {
		t.Fatalf("已配对子机应在线: %+v", s)
	}
	// 同一个连接串给另一台主面板：令牌已用过，而且握手就过不去
	m2 := mustStore(t)
	if _, err := m2.pairWith(context.Background(), conn, "x"); err == nil {
		t.Fatal("令牌只能用一次")
	}
	// v1.7.1：删除时子机在线就解除配对（换新令牌）；用子机上的新连接串重新添加
	if _, err := m.remove(e.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := loadAgentState(dir); st.paired() || st.Token == "" {
		t.Fatal("删除后子机应已解除配对并有新令牌")
	}
	if _, err := m.pairWith(context.Background(), conn, "东京"); err == nil {
		t.Fatal("旧令牌在解除配对后应失效")
	}
	if _, err := m.pairWith(context.Background(), testConn(t, dir, port), "东京"); err != nil {
		t.Fatalf("新连接串重新添加应成功: %v", err)
	}
	// 没有客户端证书：握手失败
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	noCert := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}}}
	if resp, err := noCert.Get("https://" + addr + "/api/agent/info"); err == nil {
		resp.Body.Close()
		t.Fatalf("没有客户端证书不应拿到响应: %d", resp.StatusCode)
	}
	// 其它证书：握手失败
	cp, kp, _ := genSelfSignedPEM("evil", true)
	evil, _ := tls.X509KeyPair(cp, kp)
	other := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{evil}}}}
	if resp, err := other.Get("https://" + addr + "/api/agent/info"); err == nil {
		resp.Body.Close()
		t.Fatalf("非配对证书不应拿到响应: %d", resp.StatusCode)
	}
	// TLS 1.2 一律拒绝
	tls12 := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}}}
	if resp, err := tls12.Get("https://" + addr + "/api/agent/info"); err == nil {
		resp.Body.Close()
		t.Fatal("TLS 1.2 应被拒绝")
	}
	// reset 之后旧主面板立刻被拒（不用重启服务）
	if agentMain([]string{"reset", "--dir", dir}) != 0 {
		t.Fatal("reset 失败")
	}
	time.Sleep(20 * time.Millisecond)
	e2 := m.entries()[0]
	m.mu.Lock()
	for _, c := range m.clients {
		c.c.CloseIdleConnections()
	}
	m.mu.Unlock()
	if s := m.check(e2); s.Online {
		t.Fatal("reset 后旧主面板应被拒")
	}
}

func TestPairBadTokenAndLockout(t *testing.T) {
	dir, a, port := startTestAgent(t, echoAPI())
	conn := testConn(t, dir, port)
	tok, _, _, fp, _ := parseConnString(conn)
	badTok, _ := newAgentToken()
	bad := strings.Replace(conn, tok, badTok, 1)
	m := mustStore(t)
	for i := 0; i < pairIPMax; i++ {
		_, err := m.pairWith(context.Background(), bad, "x")
		if err == nil || !strings.Contains(err.Error(), "令牌无效") {
			t.Fatalf("第 %d 次错误令牌应报令牌无效: %v", i, err)
		}
	}
	// 锁定后连正确令牌也不行
	_, err := m.pairWith(context.Background(), conn, "x")
	if err == nil || !strings.Contains(err.Error(), "锁定") {
		t.Fatalf("锁定期内应拒绝: %v", err)
	}
	if st, _ := loadAgentState(dir); st.paired() {
		t.Fatal("锁定期内不该配对成功")
	}
	// 解锁（时钟拨快）后正确令牌可用
	a.lim.mu.Lock()
	a.lim.now = func() time.Time { return time.Now().Add(pairWindow + time.Minute) }
	a.lim.mu.Unlock()
	if _, err := m.pairWith(context.Background(), conn, "x"); err != nil {
		t.Fatalf("解锁后应能配对: %v", err)
	}
	_ = fp
}

func TestPairLimiterGlobalLock(t *testing.T) {
	l := newPairLimiter()
	now := time.Now()
	l.now = func() time.Time { return now }
	for i := 0; i < pairGlobalMax; i++ {
		ip := "10.0.0." + strconv.Itoa(i)
		if !l.allowed(ip) {
			t.Fatalf("第 %d 个 IP 不该被拒", i)
		}
		l.fail(ip)
	}
	if l.allowed("10.9.9.9") {
		t.Fatal("全局失败达到上限后应全局锁定")
	}
	now = now.Add(pairGlobalLock - time.Minute)
	if l.allowed("10.9.9.9") {
		t.Fatal("全局锁定 30 分钟内仍应拒绝")
	}
	now = now.Add(2 * time.Minute)
	if !l.allowed("10.9.9.9") {
		t.Fatal("锁定期过后应放行")
	}
}

func TestUnpairedAgentRejectsAPI(t *testing.T) {
	_, _, port := startTestAgent(t, echoAPI())
	m := mustStore(t)
	e := serverEntry{ID: "x", Name: "x", Host: "127.0.0.1", Port: port}
	// 指纹故意错：主面板应拒绝连接
	e.FP = strings.Repeat("0", 64)
	if _, err := m.pairWith(context.Background(), agentConnString(strings.Repeat("A", 43), "127.0.0.1", port, e.FP), "x"); err == nil || !strings.Contains(err.Error(), "指纹") {
		t.Fatalf("子机证书指纹不符应拒绝: %v", err)
	}
	// 指纹对、但没配对：非配对接口一律 401
	dir2, _, port2 := startTestAgent(t, echoAPI())
	_, fp, _, _, _ := func() (string, string, string, int, error) {
		_, h, p, f, err := parseConnString(testConn(t, dir2, port2))
		return "", f, h, p, err
	}()
	e2 := serverEntry{ID: "y", Name: "y", Host: "127.0.0.1", Port: port2, FP: fp}
	c, _ := m.newAgentClient(e2)
	resp, err := c.Get("https://" + e2.addr() + "/api/agent/info")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || len(b) != 0 {
		t.Fatalf("未配对时应 401 且不带内容: %d %q", resp.StatusCode, b)
	}
}

// pairedPair 建一个已配对的主面板 + 子机，返回主面板转发 handler。
func pairedPair(t *testing.T, api http.Handler) (*serverStore, serverEntry, http.Handler) {
	t.Helper()
	dir, _, port := startTestAgent(t, api)
	m := mustStore(t)
	pr, err := m.pairWith(context.Background(), testConn(t, dir, port), "子机")
	if err != nil {
		t.Fatal(err)
	}
	e := pr.Entry
	local := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"local": true, "path": r.URL.Path})
	})
	return m, e, serverProxy(m, local)
}

func doProxy(h http.Handler, method, target, server string, body string, hdr map[string]string) (int, map[string]any) {
	var rb io.Reader
	if body != "" {
		rb = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rb)
	if server != "" {
		r.Header.Set("X-Fanout-Server", server)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestProxyForwardsAndStripsHeaders(t *testing.T) {
	_, e, h := pairedPair(t, echoAPI())
	code, out := doProxy(h, "POST", "/api/nodes/create?x=1", e.ID, `{"protocol":"vless"}`, map[string]string{
		"Content-Type": "application/json", "Cookie": "fanout_session=secret", "Authorization": "Bearer x",
		"X-Fanout-Local": "tok", "Origin": "https://panel", "Referer": "https://panel/", "X-Forwarded-For": "1.1.1.1",
		"X-Fanout-Proxy": "k", "X-Real-IP": "1.1.1.1",
	})
	if code != 200 || out["path"] != "/api/nodes/create" || out["query"] != "x=1" || out["body"] != `{"protocol":"vless"}` {
		t.Fatalf("转发结果不对: %d %v", code, out)
	}
	hdr := out["headers"].(map[string]any)
	for _, k := range []string{"Cookie", "Authorization", "X-Fanout-Local", "Origin", "Referer", "X-Forwarded-For", "X-Fanout-Proxy", "X-Real-Ip", "X-Fanout-Server"} {
		if _, ok := hdr[k]; ok {
			t.Fatalf("头 %s 不该转给子机", k)
		}
	}
	if hdr["Content-Type"] != "application/json" {
		t.Fatal("Content-Type 应保留")
	}
	// 不带头 / local：本机处理
	if _, out := doProxy(h, "GET", "/api/nodes", "", "", nil); out["local"] != true {
		t.Fatal("没带 X-Fanout-Server 应本机处理")
	}
	if _, out := doProxy(h, "GET", "/api/nodes", "local", "", nil); out["local"] != true {
		t.Fatal("local 应本机处理")
	}
	// 面板专属接口永远本机处理
	for _, p := range []string{"/api/settings", "/api/settings/totp", "/api/servers", "/api/servers/add", "/login", "/logout"} {
		if _, out := doProxy(h, "GET", p, e.ID, "", nil); out["local"] != true {
			t.Fatalf("%s 不该转发", p)
		}
	}
	// 非 /api/ 路径不转发
	if code, _ := doProxy(h, "GET", "/", e.ID, "", nil); code != http.StatusBadRequest {
		t.Fatalf("非 /api/ 应 400，实际 %d", code)
	}
	if code, _ := doProxy(h, "GET", "/sub-json/x", e.ID, "", nil); code != http.StatusBadRequest {
		t.Fatalf("/sub-json 应 400，实际 %d", code)
	}
	// 不存在的 VPS
	if code, _ := doProxy(h, "GET", "/api/nodes", "nope", "", nil); code != http.StatusNotFound {
		t.Fatalf("不存在的 VPS 应 404，实际 %d", code)
	}
}

func TestCleanAPIPath(t *testing.T) {
	ok := []string{"/api/nodes", "/api/nodes/create", "/api/x/"}
	bad := []string{"/", "/api", "/api/../login", "/api/./x", "/api//x", "/apix", "/sub-json/a", "", "/api/a\\b"}
	for _, p := range ok {
		if _, good := cleanAPIPath(p); !good {
			t.Fatalf("%s 应放行", p)
		}
	}
	for _, p := range bad {
		if _, good := cleanAPIPath(p); good {
			t.Fatalf("%s 应拒绝", p)
		}
	}
}

func TestAgentRejectsPanelOnlyPaths(t *testing.T) {
	m, e, _ := pairedPair(t, echoAPI())
	c, _ := m.client(e)
	for _, p := range []string{"/api/settings", "/api/servers", "/api/agent/pair2", "/api/settings/totp"} {
		resp, err := c.Get("https://" + e.addr() + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("子机应拒绝 %s，实际 %d", p, resp.StatusCode)
		}
	}
	resp, err := c.Get("https://" + e.addr() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("子机不应有网页，实际 %d", resp.StatusCode)
	}
}

func TestProxyOfflineAndTimeout(t *testing.T) {
	m := mustStore(t)
	// 关着的端口
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	off := serverEntry{ID: "off", Name: "离线机", Host: "127.0.0.1", Port: port, FP: strings.Repeat("1", 64)}
	m.list = append(m.list, off)
	h := serverProxy(m, http.NotFoundHandler())
	code, out := doProxy(h, "GET", "/api/nodes", "off", "", nil)
	if code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "离线") {
		t.Fatalf("离线应 502 + 离线: %d %v", code, out)
	}
	if st := m.check(off); st.Online || !strings.Contains(st.Error, "离线") {
		t.Fatalf("心跳应标离线: %+v", st)
	}
	// 只接受连接不握手：心跳超时
	hang, _ := net.Listen("tcp", "127.0.0.1:0")
	defer hang.Close()
	go func() {
		for {
			c, err := hang.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	old := heartbeatTimeout
	heartbeatTimeout = 300 * time.Millisecond
	defer func() { heartbeatTimeout = old }()
	slow := serverEntry{ID: "slow", Name: "慢", Host: "127.0.0.1", Port: hang.Addr().(*net.TCPAddr).Port, FP: strings.Repeat("2", 64)}
	m.list = append(m.list, slow)
	start := time.Now()
	st := m.check(slow)
	if st.Online || time.Since(start) > 3*time.Second {
		t.Fatalf("应很快超时离线: %+v %v", st, time.Since(start))
	}
	if st.Error != "超时" {
		t.Fatalf("应报超时: %q", st.Error)
	}
}

// 同一个创建请求并发发给多台：一台失败不影响其它。
func TestMultiVPSCreatePartialFailure(t *testing.T) {
	created := 0
	var mu sync.Mutex
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/nodes/create" {
			http.NotFound(w, r)
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b["port"] == float64(443) {
			writeJSON(w, http.StatusOK, map[string]any{"error": "端口 443 已被占用"})
			return
		}
		mu.Lock()
		created++
		mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"node": map[string]any{"tag": "vless-1"}})
	})
	m, e1, _ := pairedPair(t, api)
	// 第二台：真子机，复用同一主面板
	dir2, _, port2 := startTestAgent(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"error": "端口 443 已被占用"})
	}))
	pr2, err := m.pairWith(context.Background(), testConn(t, dir2, port2), "二号")
	if err != nil {
		t.Fatal(err)
	}
	e2 := pr2.Entry
	// 第三台：离线
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	p3 := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	m.mu.Lock()
	m.list = append(m.list, serverEntry{ID: "off", Name: "三号", Host: "127.0.0.1", Port: p3, FP: strings.Repeat("3", 64)})
	m.mu.Unlock()
	h := serverProxy(m, http.NotFoundHandler())
	ids := []string{e1.ID, e2.ID, "off"}
	res := make([]map[string]any, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			_, res[i] = doProxy(h, "POST", "/api/nodes/create", id, `{"port":8443}`, map[string]string{"Content-Type": "application/json"})
		}(i, id)
	}
	wg.Wait()
	if res[0]["node"] == nil {
		t.Fatalf("一号应成功: %v", res[0])
	}
	if !strings.Contains(res[1]["error"].(string), "端口") {
		t.Fatalf("二号应报端口占用: %v", res[1])
	}
	if !strings.Contains(res[2]["error"].(string), "离线") {
		t.Fatalf("三号应报离线: %v", res[2])
	}
	if created != 1 {
		t.Fatalf("应只建成 1 个，实际 %d", created)
	}
}

func TestServersAPIHidesSecrets(t *testing.T) {
	m, e, _ := pairedPair(t, echoAPI())
	mux := http.NewServeMux()
	registerServerRoutes(mux, m)
	r := httptest.NewRequest("GET", "/api/servers", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	body := w.Body.String()
	// v1.7.1：端口给「修改」表单用，可以发；指纹、令牌不行
	if strings.Contains(body, e.FP) || strings.Contains(body, `"fp"`) || strings.Contains(body, `"token"`) {
		t.Fatalf("不该把端口/指纹发给浏览器: %s", body)
	}
	if !strings.Contains(body, "子机") || !strings.Contains(body, "本机") {
		t.Fatalf("应列出本机和子机: %s", body)
	}
	// 改名、删除
	post := func(p, b string) map[string]any {
		r := httptest.NewRequest("POST", p, bytes.NewBufferString(b))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	if out := post("/api/servers/rename", `{"id":"`+e.ID+`","name":"新名"}`); out["error"] != nil {
		t.Fatal(out)
	}
	if got, _ := m.get(e.ID); got.Name != "新名" {
		t.Fatal("改名没生效")
	}
	if out := post("/api/servers/test", `{"id":"`+e.ID+`"}`); out["online"] != true {
		t.Fatalf("测试应在线: %v", out)
	}
	if out := post("/api/servers/add", `{"conn":"garbage","name":"x"}`); out["error"] == nil {
		t.Fatal("坏连接串应报错")
	}
	if out := post("/api/servers/delete", `{"id":"`+e.ID+`"}`); out["error"] != nil {
		t.Fatal(out)
	}
	m2, err := newServerStore(m.dir)
	if err != nil || len(m2.list) != 0 {
		t.Fatal("删除应落盘")
	}
}

func TestPanelRelay(t *testing.T) {
	dir := t.TempDir()
	var got *http.Request
	var gotBody string
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Set-Cookie", "x=1")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	}))
	defer panel.Close()
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(panel.URL, "http://"))
	_ = os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"port":`+ps+`}`), 0600)
	_ = os.WriteFile(filepath.Join(dir, "basepath"), []byte("abc\n"), 0600)
	_ = os.WriteFile(filepath.Join(dir, "localtoken"), []byte("LT\n"), 0600)
	rl := newPanelRelay(dir)
	r := httptest.NewRequest("POST", "/api/nodes/create?a=b", strings.NewReader(`{"x":1}`))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	rl.ServeHTTP(w, r)
	if w.Code != 200 || got == nil {
		t.Fatalf("转发失败 %d", w.Code)
	}
	if got.URL.Path != "/abc/api/nodes/create" || got.URL.RawQuery != "a=b" || got.Header.Get("X-Fanout-Local") != "LT" || gotBody != `{"x":1}` {
		t.Fatalf("转发到本机面板的请求不对: %s %s %q", got.URL.Path, got.Header.Get("X-Fanout-Local"), gotBody)
	}
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatal("不该把 Set-Cookie 回传")
	}
	_ = os.Remove(filepath.Join(dir, "localtoken"))
	w = httptest.NewRecorder()
	rl.ServeHTTP(w, httptest.NewRequest("GET", "/api/nodes", nil))
	if w.Code != http.StatusBadGateway {
		t.Fatal("本机面板没跑时应 502")
	}
}
