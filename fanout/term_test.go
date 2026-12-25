package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// termEnv 主面板（Auth + 终端路由 + VPS 转发）跑在 httptest 上。
type termTestEnv struct {
	dir   string
	auth  *Auth
	hub   *termHub
	store *serverStore
	srv   *httptest.Server
	sess  string
}

func newTermTestEnv(t *testing.T, store *serverStore) *termTestEnv {
	t.Helper()
	oldDelay := termFailDelay
	termFailDelay = 0
	t.Cleanup(func() { termFailDelay = oldDelay })
	dir := t.TempDir()
	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	if store == nil {
		store = mustStore(t)
	}
	hub := newTermHub(dir, a, store)
	mux := http.NewServeMux()
	registerTermRoutes(mux, hub)
	srv := httptest.NewServer(a.Wrap(serverProxy(store, mux)))
	t.Cleanup(srv.Close)
	sess, _ := a.issue()
	// 断线保留的会话别留到下一个测试
	t.Cleanup(func() { hub.closeAll() })
	return &termTestEnv{dir: dir, auth: a, hub: hub, store: store, srv: srv, sess: sess}
}

func (e *termTestEnv) post(t *testing.T, path string, body any, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	if e.sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *termTestEnv) ticket(t *testing.T, server string) string {
	t.Helper()
	code, out := e.post(t, "/api/term/ticket", map[string]string{"server": server, "password": e.auth.password}, nil)
	tk, _ := out["ticket"].(string)
	if code != http.StatusOK || tk == "" {
		t.Fatalf("拿票据失败: %d %v", code, out)
	}
	return tk
}

func (e *termTestEnv) dialWS(t *testing.T, ticket string, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	u := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/api/term/ws?" + url.Values{"cols": {"100"}, "rows": {"30"}}.Encode()
	h := http.Header{}
	h.Set("Cookie", sessionCookie+"="+e.sess)
	if origin != "" {
		h.Set("Origin", origin)
	}
	d := websocket.Dialer{Subprotocols: []string{termSubproto, "t." + ticket}}
	return d.Dial(u, h)
}

// readUntil 读终端输出直到出现 want（或控制消息 ctl）。
func readUntil(t *testing.T, c *websocket.Conn, want string, timeout time.Duration) (string, []termCtl) {
	t.Helper()
	var buf strings.Builder
	var ctls []termCtl
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	for {
		mt, data, err := c.ReadMessage()
		if err != nil {
			return buf.String(), ctls
		}
		if mt == websocket.TextMessage {
			var x termCtl
			_ = json.Unmarshal(data, &x)
			ctls = append(ctls, x)
			if want == "" {
				return buf.String(), ctls
			}
			continue
		}
		buf.Write(data)
		if want != "" && strings.Contains(buf.String(), want) {
			return buf.String(), ctls
		}
	}
}

func TestTermTicketSingleUseExpiryAndSession(t *testing.T) {
	h := newTermHub(t.TempDir(), nil, nil)
	now := time.Now()
	h.now = func() time.Time { return now }
	tk, err := h.issue("local", "sessA", "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h.consume(tk, "sessB"); ok {
		t.Fatal("别的会话不能用这张票据")
	}
	if _, ok := h.consume(tk, "sessA"); ok {
		t.Fatal("会话不符后票据应已作废")
	}
	tk, _ = h.issue("local", "sessA", "1.2.3.4")
	got, ok := h.consume(tk, "sessA")
	if !ok || got.server != "local" || got.ip != "1.2.3.4" {
		t.Fatalf("票据应可用一次: %+v %v", got, ok)
	}
	if _, ok := h.consume(tk, "sessA"); ok {
		t.Fatal("票据只能用一次")
	}
	tk, _ = h.issue("local", "sessA", "")
	now = now.Add(termTicketTTL + time.Second)
	if _, ok := h.consume(tk, "sessA"); ok {
		t.Fatal("过期票据应无效")
	}
	if _, ok := h.consume("", "sessA"); ok {
		t.Fatal("空票据无效")
	}
}

// 票据不绑来源 IP：套 Cloudflare 或双栈切换时，签发与 WS 握手的来源 IP 会变，
// 同会话换了 IP 仍要能用；会话不符或过期照样拒绝。
func TestTermTicketNotBoundToSourceIP(t *testing.T) {
	h := newTermHub(t.TempDir(), nil, nil)
	tk, _ := h.issue("local", "sessA", "1.1.1.1")
	got, ok := h.consume(tk, "sessA")
	if !ok || got.server != "local" {
		t.Fatalf("同会话换 IP 应可消费: %+v %v", got, ok)
	}
	if _, ok := h.consume(tk, "sessA"); ok {
		t.Fatal("换 IP 也不能让票据用两次")
	}
	tk, _ = h.issue("local", "sessA", "1.1.1.1")
	if _, ok := h.consume(tk, "sessB"); ok {
		t.Fatal("换了会话仍然要拒绝")
	}
}

func TestTermSessionLimit(t *testing.T) {
	h := newTermHub(t.TempDir(), nil, nil)
	for i := 0; i < termMaxPerVPS; i++ {
		if !h.acquire("x") {
			t.Fatal("前 3 个应能开")
		}
	}
	if h.acquire("x") {
		t.Fatal("第 4 个应被拒")
	}
	if !h.acquire("y") {
		t.Fatal("别的 VPS 不受影响")
	}
	h.release("x")
	if !h.acquire("x") {
		t.Fatal("关一个后应能再开")
	}
}

func TestTermTicketSessionOnly(t *testing.T) {
	e := newTermTestEnv(t, nil)
	// v1.7.17：有登录会话就给票据，不要口令
	code, out := e.post(t, "/api/term/ticket", map[string]string{"server": "local"}, nil)
	if tk, _ := out["ticket"].(string); code != http.StatusOK || len(tk) != 64 {
		t.Fatalf("有会话应直接给票据: %d %v", code, out)
	}
	// 老前端带错口令也不影响（字段忽略）
	code, _ = e.post(t, "/api/term/ticket", map[string]string{"server": "local", "password": "wrong"}, nil)
	if code != http.StatusOK {
		t.Fatalf("口令字段应忽略: %d", code)
	}
	// 没登录：401
	sess := e.sess
	e.sess = ""
	code, _ = e.post(t, "/api/term/ticket", map[string]string{"server": "local"}, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("没登录应 401: %d", code)
	}
	e.sess = sess
	// 开了两步验证也不要验证码
	e.auth.mu.Lock()
	e.auth.totpSecret = "JBSWY3DPEHPK3PXP"
	e.auth.mu.Unlock()
	if tk := e.ticket(t, "local"); len(tk) != 64 {
		t.Fatalf("票据长度不对: %q", tk)
	}
}

func TestTermLocalTokenRefused(t *testing.T) {
	e := newTermTestEnv(t, nil)
	e.sess = ""
	code, out := e.post(t, "/api/term/ticket", map[string]string{"server": "local", "password": e.auth.password},
		map[string]string{"X-Fanout-Local": e.auth.localToken})
	if code != http.StatusForbidden || out["ticket"] != nil {
		t.Fatalf("本机令牌不能开终端: %d %v", code, out)
	}
	// 本机令牌直接连 WS 也不行
	u := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/api/term/ws?t=x"
	h := http.Header{"X-Fanout-Local": {e.auth.localToken}}
	_, resp, err := websocket.DefaultDialer.Dial(u, h)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("本机令牌连 WS 应 403: %v", err)
	}
	// 会话 + 本机令牌头同时带：也拒绝
	sessTok, _ := e.auth.issue()
	e.sess = sessTok
	code, _ = e.post(t, "/api/term/ticket", map[string]string{"server": "local", "password": e.auth.password},
		map[string]string{"X-Fanout-Local": "x"})
	if code != http.StatusForbidden {
		t.Fatalf("带本机令牌头应拒绝: %d", code)
	}
}

func TestTermLocalSwitchOffRefused(t *testing.T) {
	e := newTermTestEnv(t, nil)
	if !termLocalOn(e.dir) {
		t.Fatal("默认应开")
	}
	tk := e.ticket(t, "local") // 关之前拿的票据，关了以后也不能用
	code, out := e.post(t, "/api/term/local", map[string]bool{"on": false}, map[string]string{"Origin": e.srv.URL})
	if code != http.StatusOK || out["on"] != false {
		t.Fatalf("关开关失败: %d %v", code, out)
	}
	if fileMode(t, filepath.Join(e.dir, termLocalFile)) != 0600 {
		t.Fatal("开关文件应 0600")
	}
	code, out = e.post(t, "/api/term/ticket", map[string]string{"server": "local", "password": e.auth.password}, nil)
	if code != http.StatusForbidden || !strings.Contains(out["error"].(string), "已关闭") {
		t.Fatalf("关着应拒绝: %d %v", code, out)
	}
	_, resp, err := e.dialWS(t, tk, e.srv.URL)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("关着 WS 应 403: %v", err)
	}
}

func TestTermWSOriginAndTicketChecks(t *testing.T) {
	e := newTermTestEnv(t, nil)
	tk := e.ticket(t, "local")
	if _, resp, err := e.dialWS(t, tk, ""); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("没有 Origin 应拒绝")
	}
	if _, resp, err := e.dialWS(t, tk, "https://evil.example"); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("跨站 Origin 应拒绝")
	}
	if _, resp, err := e.dialWS(t, "nope", e.srv.URL); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("假票据应拒绝")
	}
	// 别的会话拿不走这张票据
	other := *e
	other.sess, _ = e.auth.issue()
	if _, resp, err := other.dialWS(t, tk, e.srv.URL); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("票据绑定会话")
	}
	// 上面那次已把票据作废
	if _, resp, err := e.dialWS(t, tk, e.srv.URL); err == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("票据被试过一次后应作废")
	}
}

func TestTermLocalPTYRunsAndKillsSession(t *testing.T) {
	old := termIdleTimeout
	termIdleTimeout = 2 * time.Second
	t.Cleanup(func() { termIdleTimeout = old })
	e := newTermTestEnv(t, nil)
	c, _, err := e.dialWS(t, e.ticket(t, "local"), e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.WriteMessage(websocket.TextMessage, []byte(`{"t":"resize","cols":120,"rows":40}`))
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("stty size; echo SID=$$; sleep 1000 & echo OUT-$((40+2))\n"))
	out, _ := readUntil(t, c, "OUT-42", 10*time.Second)
	if !strings.Contains(out, "OUT-42") || !strings.Contains(out, "40 120") {
		t.Fatalf("命令没跑或尺寸没变: %q", out)
	}
	m := regexp.MustCompile(`SID=(\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("没拿到 shell pid: %q", out)
	}
	sid, _ := strconv.Atoi(m[1])
	if sid <= 1 || len(sessionPIDs(sid)) < 2 {
		t.Fatalf("会话里应有 shell 和 sleep: sid=%d %v", sid, sessionPIDs(sid))
	}
	// 并发上限：再开 3 个，第 4 个被拒
	e.hub.mu.Lock()
	n := e.hub.active["local"]
	e.hub.mu.Unlock()
	if n != 1 {
		t.Fatalf("活动终端计数 %d", n)
	}
	// 空闲超时：不输入，等服务端断开并杀掉整个会话（含后台 sleep）
	_, ctls := readUntil(t, c, "", 6*time.Second)
	if len(ctls) == 0 || ctls[0].T != "idle" {
		t.Fatalf("应收到空闲断开: %+v", ctls)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(sessionPIDs(sid)) > 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if p := sessionPIDs(sid); len(p) > 0 {
		t.Fatalf("会话进程没杀干净: %v", p)
	}
	if err := syscall.Kill(sid, 0); err == nil {
		t.Fatal("shell 还活着")
	}
	time.Sleep(200 * time.Millisecond)
	e.hub.mu.Lock()
	n = e.hub.active["local"]
	e.hub.mu.Unlock()
	if n != 0 {
		t.Fatalf("断开后计数应归零: %d", n)
	}
}

func TestTermLimitViaHandler(t *testing.T) {
	e := newTermTestEnv(t, nil)
	for i := 0; i < termMaxPerVPS; i++ {
		e.hub.acquire("local")
	}
	code, out := e.post(t, "/api/term/ticket", map[string]string{"server": "local", "password": e.auth.password}, nil)
	if code != http.StatusForbidden || !strings.Contains(out["error"].(string), "3 个终端") {
		t.Fatalf("满 3 个应拒绝: %d %v", code, out)
	}
}

// 主面板 → 子机：WebSocket 走钉住证书的 mTLS；子机开关关着就拒绝。
func TestTermRemoteOverMTLS(t *testing.T) {
	adir, _, port := startTestAgent(t, echoAPI())
	// v1.7.1：新 init 默认关终端，只能在子机上开
	if agentMain([]string{"terminal", "on", "--dir", adir}) != 0 {
		t.Fatal("开终端失败")
	}
	store := mustStore(t)
	entR, err := store.pairWith(context.Background(), testConn(t, adir, port), "东京")
	ent := entR.Entry
	if err != nil {
		t.Fatal(err)
	}
	on := true
	store.mu.Lock()
	store.status[ent.ID] = serverStatus{Online: true, Info: &agentInfo{Terminal: &on}}
	store.mu.Unlock()
	e := newTermTestEnv(t, store)

	c, _, err := e.dialWS(t, e.ticket(t, ent.ID), e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("echo REMOTE-$((6*7))\n"))
	out, _ := readUntil(t, c, "REMOTE-42", 10*time.Second)
	if !strings.Contains(out, "REMOTE-42") {
		t.Fatalf("子机终端没跑命令: %q", out)
	}
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("exit\n"))
	_, ctls := readUntil(t, c, "", 5*time.Second)
	if len(ctls) == 0 || ctls[0].T != "exit" {
		t.Fatalf("应收到退出: %+v", ctls)
	}
	c.Close()

	// 子机直连：没有主面板证书握手就失败（mTLS）
	d := websocket.Dialer{TLSClientConfig: agentTLSConfig(ent, mustSelfCert(t))}
	if _, _, err := d.Dial("wss://"+ent.addr()+"/api/agent/term", nil); err == nil {
		t.Fatal("别的客户端证书不能连子机终端")
	}

	// 子机上关掉终端：主面板转来的连接被拒，浏览器收到原因
	st, _ := loadAgentState(adir)
	off := false
	st.Terminal = &off
	if err := saveAgentState(adir, st); err != nil {
		t.Fatal(err)
	}
	c, _, err = e.dialWS(t, e.ticket(t, ent.ID), e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, ctls = readUntil(t, c, "", 5*time.Second)
	if len(ctls) == 0 || ctls[0].T != "error" || !strings.Contains(ctls[0].Msg, "终端已关闭") {
		t.Fatalf("子机关了终端应报错: %+v", ctls)
	}
	c.Close()
	// 心跳报告关了：直接不给票据
	store.mu.Lock()
	store.status[ent.ID] = serverStatus{Online: true, Info: &agentInfo{Terminal: &off}}
	store.mu.Unlock()
	code, res := e.post(t, "/api/term/ticket", map[string]string{"server": ent.ID, "password": e.auth.password}, nil)
	if code != http.StatusForbidden || !strings.Contains(res["error"].(string), "终端已关闭") {
		t.Fatalf("应拒绝: %d %v", code, res)
	}
	// 老版本子机（心跳里没有 terminal 字段）
	store.mu.Lock()
	store.status[ent.ID] = serverStatus{Online: true, Info: &agentInfo{}}
	store.mu.Unlock()
	code, _ = e.post(t, "/api/term/ticket", map[string]string{"server": ent.ID, "password": e.auth.password}, nil)
	if code != http.StatusForbidden {
		t.Fatal("老版本子机应拒绝")
	}
	// /api/term 不能被转发到子机
	if !panelOnlyPath("/api/term/ws") || !panelOnlyPath("/api/xusers/save") || panelOnlyPath("/api/xuser/apply") {
		t.Fatal("panelOnlyPath 不对")
	}
}

func mustSelfCert(t *testing.T) (c tls.Certificate) {
	t.Helper()
	cp, kp, err := genSelfSignedPEM("x", true)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "c"), cp, 0600)
	_ = os.WriteFile(filepath.Join(dir, "k"), kp, 0600)
	c, _, err = loadKeyPairFP(filepath.Join(dir, "c"), filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEnsurePanelWebSocket(t *testing.T) {
	dir := t.TempDir()
	old := panelNginxConf
	panelNginxConf = filepath.Join(dir, "fanout-panel.conf")
	t.Cleanup(func() { panelNginxConf = old })
	_, _ = setupPanel(t)
	conf := "server {\n    listen 443 ssl;\n    location / {\n        proxy_http_version 1.1;\n        proxy_pass http://127.0.0.1:8899;\n    }\n}\n"
	_ = os.WriteFile(panelNginxConf, []byte(conf), 0644)
	if err := ensurePanelWebSocket(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(panelNginxConf)
	s := string(b)
	if !strings.Contains(s, "proxy_set_header Upgrade $http_upgrade;") || strings.Count(s, "proxy_http_version") != 1 ||
		!strings.Contains(s, "proxy_read_timeout 3600s;") {
		t.Fatalf("WebSocket 头没补对:\n%s", s)
	}
	if err := ensurePanelWebSocket(); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(panelNginxConf)
	if string(b2) != s {
		t.Fatal("应幂等")
	}
}

// 面板站点不在 fanout-panel.conf（自建/证书站点在 sites-enabled）、
// 且文件里别的 location 已有升级头时，面板 location 也要补上
// Upgrade/Host 头，否则终端全员秒断（2026-12-25 真机报告）。
func TestEnsurePanelWebSocketOtherSiteFile(t *testing.T) {
	lp, _ := setupPanel(t)
	old := panelNginxConf
	panelNginxConf = filepath.Join(lp.NginxConfDir, "fanout-panel.conf")
	t.Cleanup(func() { panelNginxConf = old })
	if err := os.MkdirAll(lp.NginxSitesEnabledDir, 0755); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(lp.NginxSitesEnabledDir, "panel.example.com")
	conf := "server {\n    listen 443 ssl;\n" +
		"    location /ws-other/ {\n        proxy_pass http://127.0.0.1:9000;\n        proxy_set_header Upgrade $http_upgrade;\n    }\n" +
		"    location / {\n        proxy_pass http://127.0.0.1:8899;\n    }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensurePanelWebSocket(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(site)
	s := string(b)
	if strings.Count(s, "proxy_set_header Upgrade $http_upgrade;") != 2 {
		t.Fatalf("面板 location 应补上 Upgrade 头:\n%s", s)
	}
	if !strings.Contains(s, "proxy_set_header Host $host;") {
		t.Fatalf("面板 location 应补上 Host 头:\n%s", s)
	}
	if err := ensurePanelWebSocket(); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(site)
	if string(b2) != s {
		t.Fatal("应幂等")
	}
}
