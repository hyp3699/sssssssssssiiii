package main

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// v1.7.5：终端断线保留 + 续连。

func (e *termTestEnv) dialResume(t *testing.T, tok string, cols, rows int) (*websocket.Conn, error) {
	t.Helper()
	u := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/api/term/ws?" +
		url.Values{"cols": {strconv.Itoa(cols)}, "rows": {strconv.Itoa(rows)}}.Encode()
	h := http.Header{}
	h.Set("Cookie", sessionCookie+"="+e.sess)
	h.Set("Origin", e.srv.URL)
	d := websocket.Dialer{Subprotocols: []string{termSubproto, "r." + tok}}
	c, _, err := d.Dial(u, h)
	return c, err
}

// openSess 开一个新终端，返回连接与续连令牌。
func (e *termTestEnv) openSess(t *testing.T, server string) (*websocket.Conn, string) {
	t.Helper()
	c, _, err := e.dialWS(t, e.ticket(t, server), e.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, ctls := readUntil(t, c, "", 10*time.Second)
	if len(ctls) == 0 || ctls[0].T != "sess" || len(ctls[0].ID) != 64 {
		t.Fatalf("第一条应是 sess 令牌: %+v", ctls)
	}
	return c, ctls[0].ID
}

func (e *termTestEnv) activeN(server string) int {
	e.hub.mu.Lock()
	defer e.hub.mu.Unlock()
	return e.hub.active[server]
}

func waitFor(t *testing.T, what string, d time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(what)
}

func shellPID(t *testing.T, out string) int {
	t.Helper()
	m := regexp.MustCompile(`SID=(\d+)`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("没拿到 shell pid: %q", out)
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func alive(pid int) bool { return pid > 1 && syscall.Kill(pid, 0) == nil }

func TestV175RingBounded(t *testing.T) {
	var r termRing
	r.write([]byte("hello\n"))
	if string(r.snapshot()) != "hello\n" {
		t.Fatal("没截断时原样回放")
	}
	line := bytes.Repeat([]byte("x"), 99)
	line = append(line, '\n')
	for i := 0; i < 5000; i++ { // 500 KB
		r.write(line)
	}
	r.write([]byte("TAIL"))
	s := r.snapshot()
	if len(s) > termRingMax || len(s) < termRingMax-200 {
		t.Fatalf("回放长度应接近上限: %d", len(s))
	}
	if !bytes.HasSuffix(s, []byte("TAIL")) || s[0] != 'x' || !bytes.HasPrefix(s, line) {
		t.Fatal("截断后应从整行开始、以最新输出结尾")
	}
	if cap(r.b) > 3*termRingMax {
		t.Fatalf("缓冲不该无限长: %d", cap(r.b))
	}
}

// 断线：会话与进程保留，计数不变；带令牌续连：同一个 shell，回放断线期间的输出，按新尺寸。
func TestV175LocalDetachReattachReplay(t *testing.T) {
	e := newTermTestEnv(t, nil)
	c, tok := e.openSess(t, "local")
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("echo SID=$$; echo MARK-$((1+1))\n"))
	out, _ := readUntil(t, c, "MARK-2", 10*time.Second)
	sid := shellPID(t, out)
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("sleep 0.5; echo LATER-$((3*3))\n"))
	c.Close() // 直接断，不发 close：像手机切后台
	time.Sleep(1200 * time.Millisecond)
	if !alive(sid) {
		t.Fatal("断线后 shell 应还活着")
	}
	if n := e.activeN("local"); n != 1 {
		t.Fatalf("断线保留的会话仍占名额: %d", n)
	}
	c2, err := e.dialResume(t, tok, 90, 33)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	out, _ = readUntil(t, c2, "LATER-9", 5*time.Second)
	if !strings.Contains(out, "MARK-2") || !strings.Contains(out, "LATER-9") {
		t.Fatalf("续连应回放断线前后的输出: %q", out)
	}
	_ = c2.WriteMessage(websocket.BinaryMessage, []byte("echo SID=$$; stty size\n"))
	out, _ = readUntil(t, c2, "33 90", 5*time.Second)
	if !strings.Contains(out, "33 90") || !strings.Contains(out, "SID="+strconv.Itoa(sid)) {
		t.Fatalf("应是同一个 shell 且尺寸跟着新连接: %q", out)
	}
	// 点关闭：真关，杀掉 shell、还名额，令牌作废
	_ = c2.WriteMessage(websocket.TextMessage, []byte(`{"t":"close"}`))
	_, ctls := readUntil(t, c2, "", 5*time.Second)
	if len(ctls) == 0 || ctls[0].T != "exit" {
		t.Fatalf("关闭应回 exit: %+v", ctls)
	}
	waitFor(t, "关闭后 shell 应被杀", 5*time.Second, func() bool { return !alive(sid) })
	waitFor(t, "关闭后名额应归还", 5*time.Second, func() bool { return e.activeN("local") == 0 })
	c3, err := e.dialResume(t, tok, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	_, ctls = readUntil(t, c3, "", 5*time.Second)
	c3.Close()
	if len(ctls) == 0 || ctls[0].T != "gone" {
		t.Fatalf("已关的会话续连应回 gone: %+v", ctls)
	}
}

// 令牌只认签发它的面板会话；乱填的令牌、没 Origin 的续连都拒绝；被拒不影响原会话。
func TestV175ResumeTokenMismatchRejected(t *testing.T) {
	e := newTermTestEnv(t, nil)
	c, tok := e.openSess(t, "local")
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("echo SID=$$; echo DONE-$((1+1))\n"))
	out, _ := readUntil(t, c, "DONE-2", 10*time.Second)
	sid := shellPID(t, out)
	c.Close()
	waitFor(t, "应进入断线保留", 3*time.Second, func() bool {
		e.hub.mu.Lock()
		defer e.hub.mu.Unlock()
		r := e.hub.recs[tok]
		if r == nil || r.pty == nil {
			return false
		}
		r.pty.mu.Lock()
		defer r.pty.mu.Unlock()
		return r.pty.cur == nil && r.pty.grace != nil
	})

	other := *e
	other.sess, _ = e.auth.issue()
	for _, tc := range []struct {
		env *termTestEnv
		tok string
	}{{&other, tok}, {e, "x" + tok[1:]}, {e, "nope"}} {
		c2, err := tc.env.dialResume(t, tc.tok, 80, 24)
		if err != nil {
			t.Fatal(err)
		}
		out, ctls := readUntil(t, c2, "", 5*time.Second)
		c2.Close()
		if out != "" || len(ctls) == 0 || ctls[0].T != "gone" {
			t.Fatalf("令牌不符应只回 gone、不给任何输出: %q %+v", out, ctls)
		}
	}
	// 没 Origin / 跨站：握手就拒
	u := "ws" + strings.TrimPrefix(e.srv.URL, "http") + "/api/term/ws"
	h := http.Header{}
	h.Set("Cookie", sessionCookie+"="+e.sess)
	d := websocket.Dialer{Subprotocols: []string{termSubproto, "r." + tok}}
	if _, resp, err := d.Dial(u, h); err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatal("续连没 Origin 应 403")
	}
	// 没登录：401
	h = http.Header{}
	h.Set("Origin", e.srv.URL)
	if _, resp, err := d.Dial(u, h); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("续连没会话应 401")
	}
	if !alive(sid) || e.activeN("local") != 1 {
		t.Fatal("被拒的续连不该动原会话")
	}
	c2, err := e.dialResume(t, tok, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.WriteMessage(websocket.BinaryMessage, []byte("echo OK-$((5+5))\n"))
	if out, _ := readUntil(t, c2, "OK-10", 5*time.Second); !strings.Contains(out, "OK-10") {
		t.Fatalf("本人续连应可用: %q", out)
	}
	c2.Close()
}

// 宽限到期：杀掉会话、还名额，之后续连回 gone。
func TestV175GraceExpiry(t *testing.T) {
	old := termDetachGrace
	termDetachGrace = 600 * time.Millisecond
	t.Cleanup(func() { termDetachGrace = old })
	e := newTermTestEnv(t, nil)
	c, tok := e.openSess(t, "local")
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("echo SID=$$; echo DONE-$((1+1))\n"))
	out, _ := readUntil(t, c, "DONE-2", 10*time.Second)
	time.Sleep(100 * time.Millisecond)
	sid := shellPID(t, out)
	c.Close()
	waitFor(t, "宽限到期后 shell 应被杀", 6*time.Second, func() bool { return !alive(sid) })
	waitFor(t, "宽限到期后名额应归还", 3*time.Second, func() bool { return e.activeN("local") == 0 })
	c2, err := e.dialResume(t, tok, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	_, ctls := readUntil(t, c2, "", 5*time.Second)
	c2.Close()
	if len(ctls) == 0 || ctls[0].T != "gone" {
		t.Fatalf("过期会话续连应回 gone: %+v", ctls)
	}
}

// 断线保留的会话也算进每台 3 个的上限；新连接接走会话时旧连接收到 taken。
func TestV175LimitCountsDetachedAndTakeover(t *testing.T) {
	e := newTermTestEnv(t, nil)
	var toks []string
	for i := 0; i < termMaxPerVPS; i++ {
		c, tok := e.openSess(t, "local")
		c.Close()
		toks = append(toks, tok)
	}
	time.Sleep(200 * time.Millisecond)
	code, out := e.post(t, "/api/term/ticket", map[string]string{"server": "local", "password": e.auth.password}, nil)
	if code != http.StatusForbidden || !strings.Contains(out["error"].(string), "3 个终端") {
		t.Fatalf("断线保留的也算名额: %d %v", code, out)
	}
	a, err := e.dialResume(t, toks[0], 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	b, err := e.dialResume(t, toks[0], 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	_, ctls := readUntil(t, a, "", 5*time.Second)
	found := false
	for _, x := range ctls {
		found = found || x.T == "taken"
	}
	if !found {
		t.Fatalf("旧连接应收到 taken: %+v", ctls)
	}
	a.Close()
	_ = b.WriteMessage(websocket.BinaryMessage, []byte("echo B-$((2+3))\n"))
	if o, _ := readUntil(t, b, "B-5", 5*time.Second); !strings.Contains(o, "B-5") {
		t.Fatalf("新连接应可用: %q", o)
	}
}

// 不保活（老主面板连新子机，没带 resume=1）：断了就关，和以前一样。
func TestV175NoKeepEndsOnDrop(t *testing.T) {
	s, err := startPTY(80, 24)
	if err != nil {
		t.Fatal(err)
	}
	s.run()
	w := &wsWriter{}
	s.mu.Lock()
	s.cur = w
	s.mu.Unlock()
	s.detach(w)
	select {
	case <-s.endc:
	case <-time.After(5 * time.Second):
		t.Fatal("不保活的会话断线应结束")
	}
	if alive(s.sid) {
		t.Fatal("shell 应被杀")
	}
}

// 子机：PTY 在子机上保留；主面板带子机令牌续连；点关闭两边都收干净。
func TestV175RemoteDetachReattach(t *testing.T) {
	adir, _, port := startTestAgent(t, echoAPI())
	if agentMain([]string{"terminal", "on", "--dir", adir}) != 0 {
		t.Fatal("开终端失败")
	}
	store := mustStore(t)
	entR, err := store.pairWith(context.Background(), testConn(t, adir, port), "东京")
	if err != nil {
		t.Fatal(err)
	}
	ent := entR.Entry
	on := true
	store.mu.Lock()
	store.status[ent.ID] = serverStatus{Online: true, Info: &agentInfo{Terminal: &on}}
	store.mu.Unlock()
	e := newTermTestEnv(t, store)
	t.Cleanup(func() {
		agentPTYs.mu.Lock()
		var ss []*ptySess
		for _, s := range agentPTYs.sess {
			ss = append(ss, s)
		}
		agentPTYs.mu.Unlock()
		for _, s := range ss {
			s.end("close")
		}
	})

	c, tok := e.openSess(t, ent.ID)
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("echo SID=$$; echo R-$((6*7))\n"))
	out, _ := readUntil(t, c, "R-42", 10*time.Second)
	sid := shellPID(t, out)
	e.hub.mu.Lock()
	agentTok := e.hub.recs[tok].agentTok
	e.hub.mu.Unlock()
	if agentTok == "" || agentTok == tok {
		t.Fatal("主面板应另发自己的令牌，不把子机令牌给浏览器")
	}
	_ = c.WriteMessage(websocket.BinaryMessage, []byte("sleep 0.5; echo LATER-$((4*4))\n"))
	c.Close()
	time.Sleep(1200 * time.Millisecond)
	if !alive(sid) || agentPTYs.count() != 1 || e.activeN(ent.ID) != 1 {
		t.Fatalf("断线后子机会话应保留: alive=%v agent=%d panel=%d", alive(sid), agentPTYs.count(), e.activeN(ent.ID))
	}
	c2, err := e.dialResume(t, tok, 100, 40)
	if err != nil {
		t.Fatal(err)
	}
	out, _ = readUntil(t, c2, "LATER-16", 8*time.Second)
	if !strings.Contains(out, "R-42") || !strings.Contains(out, "LATER-16") {
		t.Fatalf("子机续连应回放: %q", out)
	}
	_ = c2.WriteMessage(websocket.BinaryMessage, []byte("echo SID=$$; stty size\n"))
	out, _ = readUntil(t, c2, "40 100", 5*time.Second)
	if !strings.Contains(out, "SID="+strconv.Itoa(sid)) || !strings.Contains(out, "40 100") {
		t.Fatalf("应是同一个子机 shell、新尺寸: %q", out)
	}
	// 别的面板会话拿这个令牌：gone
	other := *e
	other.sess, _ = e.auth.issue()
	c3, err := other.dialResume(t, tok, 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	_, ctls := readUntil(t, c3, "", 5*time.Second)
	c3.Close()
	if len(ctls) == 0 || ctls[0].T != "gone" {
		t.Fatalf("别的会话续连应 gone: %+v", ctls)
	}
	_ = c2.WriteMessage(websocket.TextMessage, []byte(`{"t":"close"}`))
	_, _ = readUntil(t, c2, "", 5*time.Second)
	c2.Close()
	waitFor(t, "关闭后子机 shell 应被杀", 5*time.Second, func() bool { return !alive(sid) })
	waitFor(t, "关闭后两边名额归还", 5*time.Second, func() bool { return agentPTYs.count() == 0 && e.activeN(ent.ID) == 0 })
}
