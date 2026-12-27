package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// ---- 门：签名 / 防重放 / 加入令牌 HMAC ----

func TestRevGateSignVerifyReplay(t *testing.T) {
	cert := mustSelfCert(t)
	masterFP := strings.Repeat("ab", 32)
	now := time.Now()
	h, err := signRevGate(cert, masterFP, "", now)
	if err != nil {
		t.Fatal(err)
	}
	rc := newReplayCache()
	g, err := verifyRevGate(h, masterFP, now, rc)
	if err != nil || g.FP != certFP(cert.Certificate[0]) || len(g.mac) != 0 {
		t.Fatalf("合法签名应通过: %v %+v", err, g)
	}
	if _, err := verifyRevGate(h, masterFP, now.Add(time.Second), rc); err == nil {
		t.Fatal("重放应拒绝")
	}
	h2, _ := signRevGate(cert, masterFP, "", now)
	if _, err := verifyRevGate(h2, strings.Repeat("cd", 32), now, newReplayCache()); err == nil {
		t.Fatal("签给别的主面板的不能用")
	}
	for _, d := range []time.Duration{-61 * time.Second, 61 * time.Second} {
		h3, _ := signRevGate(cert, masterFP, "", now.Add(d))
		if _, err := verifyRevGate(h3, masterFP, now, newReplayCache()); err == nil {
			t.Fatalf("时间差 %v 应拒绝", d)
		}
	}
	h5, _ := signRevGate(cert, masterFP, "", now)
	h5.Set(revHdrTS, h5.Get(revHdrTS)+"0")
	if _, err := verifyRevGate(h5, masterFP, now, newReplayCache()); err == nil {
		t.Fatal("篡改应拒绝")
	}
	other := mustSelfCert(t)
	h7, _ := signRevGate(other, masterFP, "", now)
	h7.Set(revHdrC, h.Get(revHdrC)) // 冒用别人的证书
	if _, err := verifyRevGate(h7, masterFP, now, newReplayCache()); err == nil {
		t.Fatal("冒用证书应拒绝")
	}
	// 加入令牌：只有 HMAC 过网络，令牌对得上才算
	tok := strings.Repeat("T", 43)
	hj, _ := signRevGate(cert, masterFP, tok, now)
	if strings.Contains(strings.Join(hj.Values(revHdrJoin), ""), tok) {
		t.Fatal("令牌不能明文出现")
	}
	gj, err := verifyRevGate(hj, masterFP, now, newReplayCache())
	if err != nil || !gj.joinOK(tok) || gj.joinOK(strings.Repeat("X", 43)) {
		t.Fatal("令牌 HMAC 校验不对")
	}
}

func TestReplayCachePrunes(t *testing.T) {
	rc := newReplayCache()
	t0 := time.Now()
	if !rc.add("a", t0) || rc.add("a", t0) {
		t.Fatal("首次通过、重复拒绝")
	}
	rc.add("b", t0.Add(3*time.Minute))
	if _, ok := rc.seen["a"]; ok {
		t.Fatal("窗口外的随机数应清掉")
	}
}

func TestJoinStringAndCommand(t *testing.T) {
	j := joinInfo{Token: strings.Repeat("A", 43), FP: strings.Repeat("0F", 32), URLs: []string{"https://p.example.com:2053/x", "1.2.3.4:8443", "https://p.example.com:2053"}}
	s := encodeJoin(j)
	cmd := joinCommand(s)
	if !strings.Contains(cmd, installURL) || !strings.Contains(cmd, "--join '"+s+"'") {
		t.Fatalf("命令: %s", cmd)
	}
	got, err := decodeJoin(extractJoin(cmd))
	if err != nil {
		t.Fatal(err)
	}
	if got.Token != j.Token || got.FP != strings.ToLower(j.FP) || strings.Join(got.URLs, ",") != "https://p.example.com:2053,https://1.2.3.4:8443" {
		t.Fatalf("加入串往返（地址去路径、去重、补 https）: %+v", got)
	}
	for _, bad := range []string{"", "fanout-join:!!", encodeJoin(joinInfo{Token: "short", FP: j.FP, URLs: j.URLs}),
		encodeJoin(joinInfo{Token: j.Token, FP: "zz", URLs: j.URLs}), encodeJoin(joinInfo{Token: j.Token, FP: j.FP}),
		encodeJoin(joinInfo{Token: j.Token, FP: j.FP, URLs: []string{"ftp://x"}})} {
		if _, err := decodeJoin(bad); err == nil {
			t.Errorf("应拒绝: %q", bad)
		}
	}
	if u, _ := revWSURL("http://h.example:80"); u != "ws://h.example:80"+revWSPath {
		t.Fatalf("http → ws: %s", u)
	}
	if u, _ := revWSURL("h.example"); u != "wss://h.example"+revWSPath {
		t.Fatalf("默认 wss: %s", u)
	}
}

func TestMasterURLCandidates(t *testing.T) {
	dir := t.TempDir()
	old := panelNginxConf
	panelNginxConf = filepath.Join(dir, "fanout-panel.conf")
	defer func() { panelNginxConf = old }()
	setPublicIPOverride("203.0.113.5")
	defer setPublicIPOverride("")
	_ = os.WriteFile(panelNginxConf, []byte("server {\n    listen 2053 ssl;\n    listen [::]:2053 ssl;\n    server_name panel.example.com;\n}\n"), 0600)
	got := masterURLCandidates("https://panel.example.com:2053")
	want := "https://panel.example.com:2053,https://203.0.113.5:2053"
	if strings.Join(got, ",") != want {
		t.Fatalf("候选地址: %v", got)
	}
}

// recConn 记下反代与主面板之间的所有明文字节（即 Cloudflare 能看到的内容）。
type recorder struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recorder) add(p []byte) {
	r.mu.Lock()
	r.buf.Write(p)
	r.mu.Unlock()
}

func (r *recorder) contains(s string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Contains(r.buf.Bytes(), []byte(s))
}

func (r *recorder) size() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Len()
}

type recConn struct {
	net.Conn
	r *recorder
}

func (c *recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.r.add(p[:n])
	return n, err
}

func (c *recConn) Write(p []byte) (int, error) {
	c.r.add(p)
	return c.Conn.Write(p)
}

// fakeCF 一个终结 TLS 的反代（像 Cloudflare）：明文 HTTP 转给 upstream，并记录回源字节。
func fakeCF(t *testing.T, upstream string) (*httptest.Server, *recorder) {
	t.Helper()
	u, _ := url.Parse(upstream)
	rec := &recorder{}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &recConn{Conn: c, r: rec}, nil
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	rp.ErrorLog = nil
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "198.51.100.7")
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

const plainMarker = "PLAINTEXT-MARKER-7f3a"

// revMaster 主面板：反向入口（明文 HTTP，像 nginx 后面的面板）+ 模拟 Cloudflare 的 TLS 反代。
func revMaster(t *testing.T) (*serverStore, *httptest.Server, *recorder) {
	t.Helper()
	store := mustStore(t)
	panel := httptest.NewServer(revEndpoint(store, http.NotFoundHandler()))
	t.Cleanup(panel.Close)
	proxy, rec := fakeCF(t, panel.URL)
	return store, proxy, rec
}

// startRevAgent 子机：装好（直连端口也开着），后台反向客户端。
func startRevAgent(t *testing.T) (dir string, a *agentServer, port int) {
	t.Helper()
	dir, a, port = startTestAgent(t, revAPI())
	if agentMain([]string{"terminal", "on", "--dir", dir}) != 0 {
		t.Fatal("开终端失败")
	}
	srv := &http.Server{Handler: a}
	stop := a.startInner(srv)
	t.Cleanup(func() { stop(); _ = srv.Close() })
	return
}

func revAPI() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("/api/secret", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		writeJSON(w, http.StatusOK, map[string]any{"echo": string(b), "secret": plainMarker + "-RESP"})
	})
	return api
}

func fastRev(t *testing.T) {
	oldMin, oldMax, oldDial, oldWait := revBackoffMin, revBackoffMax, revDialTimeout, waitRevConnected
	revBackoffMin, revBackoffMax, revDialTimeout = 50*time.Millisecond, 200*time.Millisecond, 2*time.Second
	waitRevConnected = func(string, time.Duration) int { return 0 }
	t.Cleanup(func() {
		revBackoffMin, revBackoffMax, revDialTimeout, waitRevConnected = oldMin, oldMax, oldDial, oldWait
	})
}

func revWait(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("等不到：%s", what)
}

func onlyEntry(t *testing.T, s *serverStore) serverEntry {
	t.Helper()
	es := s.entries()
	if len(es) != 1 {
		t.Fatalf("应只有一台: %d", len(es))
	}
	return es[0]
}

func TestRevEndToEnd(t *testing.T) {
	fastRev(t)
	store, proxy, rec := revMaster(t)
	dir, _, _ := startRevAgent(t)
	// 第一个地址不通（端口没人听），自动换到第二个（经模拟的 Cloudflare）
	dead := "https://127.0.0.1:" + strconv.Itoa(freePort(t))
	join, _, err := store.newJoin([]string{dead, proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := decodeJoin(join)
	if _, err := agentJoin(dir, j); err != nil {
		t.Fatal(err)
	}
	revWait(t, "反向登记", func() bool { return len(store.entries()) == 1 })
	e := onlyEntry(t, store)
	revWait(t, "反向会话", func() bool { return store.rev.connected(e.FP) })
	if !e.Rev || e.Host != "" {
		t.Fatalf("应是只有反向的条目: %+v", e)
	}
	if st, _ := loadAgentState(dir); st.JoinToken != "" {
		t.Fatal("连上后令牌应清掉")
	}
	if rs := readRevStatus(dir); rs.URL != strings.TrimSuffix(proxy.URL, "/") {
		t.Fatalf("子机状态: %+v", rs)
	}
	st := store.check(e)
	if !st.Online || st.Via != pathRev {
		t.Fatalf("反向应在线: %+v", st)
	}

	// 1. 普通接口
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/secret", strings.NewReader(plainMarker+"-REQ"))
	store.forwardToAgent(rr, req, e, "/api/secret")
	if !strings.Contains(rr.Body.String(), plainMarker+"-RESP") || !strings.Contains(rr.Body.String(), plainMarker+"-REQ") {
		t.Fatalf("反向调接口: %d %s", rr.Code, rr.Body.String())
	}
	// 2. 上传 40MB / 下载比对
	updir := t.TempDir()
	payload := bytes.Repeat([]byte(plainMarker+"-FILE-"), 40<<20/len(plainMarker+"-FILE-"))
	var mb bytes.Buffer
	mw := multipart.NewWriter(&mb)
	fw, _ := mw.CreateFormFile("file", "big.bin")
	_, _ = fw.Write(payload)
	_ = mw.Close()
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/term/files/upload?dir="+url.QueryEscape(updir), bytes.NewReader(mb.Bytes()))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	store.forwardFiles(rr, req, e, "/api/agent/files/upload")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "big.bin") {
		t.Fatalf("上传: %d %s", rr.Code, rr.Body.String())
	}
	got, _ := os.ReadFile(filepath.Join(updir, "big.bin"))
	if !bytes.Equal(got, payload) {
		t.Fatalf("上传内容不符: %d / %d", len(got), len(payload))
	}
	rr = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/term/files/download?path="+url.QueryEscape(filepath.Join(updir, "big.bin")), nil)
	store.forwardFiles(rr, req, e, "/api/agent/files/download")
	if sha256.Sum256(rr.Body.Bytes()) != sha256.Sum256(payload) {
		t.Fatalf("下载内容不符: %d", rr.Body.Len())
	}
	// 3. 终端 WebSocket
	on := true
	store.mu.Lock()
	store.status[e.ID] = serverStatus{Online: true, Info: &agentInfo{Terminal: &on}}
	store.mu.Unlock()
	env := newTermTestEnv(t, store)
	c, _, err := env.dialWS(t, env.ticket(t, e.ID), env.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("echo "+plainMarker+"-TERM-$((6*7))\n"))
	out, ctls := readUntil(t, c, plainMarker+"-TERM-42", 10*time.Second)
	if !strings.Contains(out, plainMarker+"-TERM-42") {
		t.Fatalf("终端经反向没跑: %q %+v", out, ctls)
	}
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("exit\n"))
	readUntil(t, c, "", 5*time.Second)
	c.Close()
	env.hub.closeAll()

	// Cloudflare（反代）看到的只有密文
	if rec.size() < 80<<20 {
		t.Fatalf("反代应转过上传 + 下载 80MB 以上: %d", rec.size())
	}
	if rec.contains(plainMarker) || rec.contains("echo ") || rec.contains("/api/secret") || rec.contains("big.bin") || rec.contains(j.Token) {
		t.Fatal("反代看到了明文")
	}

	// 4. 断开后自动重连
	store.rev.drop(e.FP)
	revWait(t, "重连", func() bool { return store.rev.connected(e.FP) })
	store.mu.Lock()
	store.dropClientLocked(e.ID)
	store.mu.Unlock()
	if st := store.check(e); !st.Online || st.Via != pathRev {
		t.Fatalf("重连后应在线: %+v", st)
	}

	// 5. 同一令牌不能再用：另一台子机拿同一加入串
	dir2, _, _ := startRevAgent(t)
	if _, err := agentJoin(dir2, j); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	if n := len(store.entries()); n != 1 {
		t.Fatalf("令牌只能用一次: %d 台", n)
	}
	// 6. 删除：子机解除配对、断开
	if _, err := store.remove(e.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := loadAgentState(dir); st.paired() || len(st.MasterURLs) != 0 {
		t.Fatalf("删除后子机应解除配对并清掉地址: %+v", st)
	}
	revWait(t, "删除后断开", func() bool { return !store.rev.connected(e.FP) })
}

// 直连配对过的子机经直连切到反向（同一配对身份，不重新配对），再切回来。
func TestRevSwitchFromDirect(t *testing.T) {
	fastRev(t)
	store, proxy, _ := revMaster(t)
	dir, _, port := startRevAgent(t)
	r, err := store.pairWith(context.Background(), testConn(t, dir, port), "东京")
	if err != nil {
		t.Fatal(err)
	}
	store.wait()
	e, err := store.setRev(r.Entry, []string{proxy.URL}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !store.waitRev(e.FP) {
		t.Fatal("切到反向后应连上")
	}
	if n := len(store.entries()); n != 1 {
		t.Fatalf("不应多出一台: %d", n)
	}
	if st := store.check(e); st.Via != pathRev {
		t.Fatalf("反向连着优先走反向: %+v", st)
	}
	// 反向断了：自动回落直连
	store.rev.drop(e.FP)
	store.mu.Lock()
	store.dropClientLocked(e.ID)
	store.mu.Unlock()
	if st := store.check(e); !st.Online || (st.Via != pathDirect && st.Via != pathRev) {
		t.Fatalf("反向断开时应仍在线: %+v", st)
	}
	e, err = store.setRev(e, nil, false)
	if err != nil || e.Rev {
		t.Fatalf("关反向: %v %+v", err, e)
	}
	if st, _ := loadAgentState(dir); len(st.MasterURLs) != 0 {
		t.Fatal("子机应清掉主面板地址")
	}
	store.mu.Lock()
	store.dropClientLocked(e.ID)
	store.mu.Unlock()
	if st := store.check(e); !st.Online || st.Via != pathDirect {
		t.Fatalf("关反向后走直连: %+v", st)
	}
	// 只有反向的条目不能关反向
	only := serverEntry{ID: "x", FP: e.FP, Rev: true}
	if _, err := store.setRev(only, nil, false); err == nil {
		t.Fatal("没有直连地址不能关反向")
	}
}

// 门的失败锁定（v1.9.2 身份限流）：同一身份错 5 次后只锁它自己（无/错令牌进不来），
// 带正确令牌立刻能加入（过期令牌反复敲的子机换新命令不用等解锁）；已登记不受影响；令牌 1 小时过期。
func TestRevAdmitLockoutAndExpiry(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	join, _, err := store.newJoin([]string{"https://p.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := decodeJoin(join)
	agent := mustSelfCert(t)
	for i := 0; i < 5; i++ {
		h, _ := signRevGate(agent, mfp, strings.Repeat("W", 43), time.Now())
		if _, err := store.revAdmit(h, "198.51.100.9"); err == nil {
			t.Fatal("错令牌应拒绝")
		}
	}
	h, _ := signRevGate(agent, mfp, "", time.Now())
	if _, err := store.revAdmit(h, "198.51.100.9"); err != errRevLocked {
		t.Fatalf("身份锁定后无令牌应被锁挡: %v", err)
	}
	// 同一身份带正确令牌立刻能加入（不看身份锁）
	h, _ = signRevGate(agent, mfp, j.Token, time.Now())
	e, err := store.revAdmit(h, "198.51.100.9")
	if err != nil || !e.Rev || e.FP != certFP(agent.Certificate[0]) {
		t.Fatalf("正确令牌应登记: %v %+v", err, e)
	}
	// 已登记的子机从被锁的 IP 也能连（同配对：已配对的 mTLS 不受锁定）
	h, _ = signRevGate(agent, mfp, "", time.Now())
	if _, err := store.revAdmit(h, "198.51.100.9"); err != nil {
		t.Fatalf("已登记子机不受锁定: %v", err)
	}
	// 重新生成：旧令牌作废；过期
	join2, _, _ := store.newJoin([]string{"https://p.example.com"})
	j2, _ := decodeJoin(join2)
	oldNow := joinNow
	joinNow = func() time.Time { return time.Now().Add(61 * time.Minute) }
	defer func() { joinNow = oldNow }()
	h, _ = signRevGate(mustSelfCert(t), mfp, j2.Token, time.Now())
	if _, err := store.revAdmit(h, "198.51.100.11"); err == nil {
		t.Fatal("过期令牌应拒绝")
	}
}

// 连着的地址断了：按顺序换下一个地址重连。
func TestRevFailoverAcrossURLs(t *testing.T) {
	fastRev(t)
	store := mustStore(t)
	panel := httptest.NewServer(revEndpoint(store, http.NotFoundHandler()))
	t.Cleanup(panel.Close)
	p1, _ := fakeCF(t, panel.URL)
	p2, rec2 := fakeCF(t, panel.URL)
	dir, _, _ := startRevAgent(t)
	join, _, _ := store.newJoin([]string{p1.URL, p2.URL})
	j, _ := decodeJoin(join)
	if _, err := agentJoin(dir, j); err != nil {
		t.Fatal(err)
	}
	revWait(t, "登记", func() bool { return len(store.entries()) == 1 })
	e := onlyEntry(t, store)
	revWait(t, "经第一个地址", func() bool { return readRevStatus(dir).URL == p1.URL })
	p1.Close() // 第一个地址没了（劫持后的旧连接 httptest 不管，再从主面板这头断开）
	store.rev.drop(e.FP)
	revWait(t, "换到第二个地址", func() bool { return readRevStatus(dir).URL == p2.URL && store.rev.connected(e.FP) })
	if st := store.check(e); !st.Online || st.Via != pathRev {
		t.Fatalf("换地址后在线: %+v", st)
	}
	if rec2.size() == 0 {
		t.Fatal("应经第二个反代")
	}
}
