package main

// 网页终端（哪吒探针那种）：
//
//	浏览器 ⇄ 主面板：同源 WebSocket（会话 cookie + Origin 校验 + 一次性票据）
//	主面板 ⇄ 子机：钉住证书的 TLS 1.3 + mTLS 上的 WebSocket（/api/agent/term）
//	本机：主面板进程自己开 PTY。
//
// 安全要点：
//   - 开终端只要有效的面板登录会话（v1.7.17 起不再重新输入口令 / 验证码），
//     面板自动换一张 60 秒有效、只能用一次、绑定当前会话与目标 VPS 的票据。
//     票据不绑来源 IP：套 Cloudflare 或双栈切换时，验证请求与 WS 握手的
//     回源 IP 会变，强绑会让终端直接 403「已断开」。
//   - 没有会话 cookie 的请求（本机脚本令牌 X-Fanout-Local）一律不能开终端。
//   - 子机的终端开关只能在子机上用 fanout agent terminal on|off 改，主面板改不了，
//     关着就拒绝；本机开关在面板里（<workdir>/terminal，默认开）。
//   - 每台 VPS 同时最多 3 个终端（断线保留中的也算）；30 分钟没有输入自动断开；
//     网络断线保留 30 分钟可续连（见 term_sess.go）；关闭时杀掉整个会话的进程。
//   - 打开 / 关闭都记进面板操作日志，带来源 IP。

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
)

const (
	termTicketTTL = 60 * time.Second
	termMaxPerVPS = 3
	termLocalFile = "terminal"
	termMaxMsg    = 64 << 10
)

// 变量：单测里调短。
var (
	termIdleTimeout = 30 * time.Minute
	termFailDelay   = 600 * time.Millisecond
)

// ---- 本机终端开关 ----

func termLocalOn(workDir string) bool {
	b, err := os.ReadFile(filepath.Join(workDir, termLocalFile))
	return err != nil || strings.TrimSpace(string(b)) != "off"
}

func setTermLocal(workDir string, on bool) error {
	v := "off"
	if on {
		v = "on"
	}
	return writeFileAtomic(filepath.Join(workDir, termLocalFile), []byte(v+"\n"), 0600)
}

// seedTermDefault 新装（fresh）且还没有开关文件时写成关：网页 root 终端默认不开，
// 在 VPS 页本机卡片上手动打开。老安装没有文件仍按开处理，行为不变。
func seedTermDefault(workDir string, fresh bool) {
	if !fresh || pathExists(filepath.Join(workDir, termLocalFile)) {
		return
	}
	if err := setTermLocal(workDir, false); err != nil {
		log.Printf("写终端开关失败: %v", err)
	}
}

// termEnabledHere 心跳信息里报告的终端开关：面板读 <workdir>/terminal，子机读 agent.json。
var termEnabledHere = func() bool { return termLocalOn(fanoutWorkDir()) }

// ---- 票据与并发 ----

type termTicket struct {
	server string
	sess   [32]byte
	ip     string
	exp    time.Time
}

type termHub struct {
	workDir string
	auth    *Auth
	store   *serverStore
	lim     *pairLimiter
	now     func() time.Time

	mu      sync.Mutex
	tickets map[string]termTicket
	active  map[string]int // 每台 VPS 的终端数，断线保留中的也算
	recs    map[string]*termRec
}

func newTermHub(workDir string, auth *Auth, store *serverStore) *termHub {
	return &termHub{workDir: workDir, auth: auth, store: store, lim: newPairLimiter(), now: time.Now,
		tickets: map[string]termTicket{}, active: map[string]int{}, recs: map[string]*termRec{}}
}

func normServer(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return "local"
	}
	return id
}

func (h *termHub) issue(server, sess, ip string) (string, error) {
	tok, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, t := range h.tickets {
		if now.After(t.exp) {
			delete(h.tickets, k)
		}
	}
	h.tickets[tok] = termTicket{server: server, sess: sha256.Sum256([]byte(sess)), ip: ip, exp: now.Add(termTicketTTL)}
	return tok, nil
}

// consume 取出并作废票据：过期、会话不符都算无效（取了就删，只能用一次）。
// 不比对来源 IP，见文件头注释。
func (h *termHub) consume(tok, sess string) (termTicket, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	t, ok := h.tickets[tok]
	if !ok || tok == "" {
		return termTicket{}, false
	}
	delete(h.tickets, tok)
	if h.now().After(t.exp) || t.sess != sha256.Sum256([]byte(sess)) {
		return termTicket{}, false
	}
	return t, true
}

func (h *termHub) acquire(server string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active[server] >= termMaxPerVPS {
		return false
	}
	h.active[server]++
	return true
}

func (h *termHub) release(server string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active[server] > 0 {
		h.active[server]--
	}
}

// target 检查目标 VPS 能不能开终端，返回显示名。
func (h *termHub) target(server string) (string, *serverEntry, error) {
	if server == "local" {
		if !termLocalOn(h.workDir) {
			return "本机", nil, errors.New("本机终端已关闭")
		}
		return "本机", nil, nil
	}
	if h.store == nil {
		return "", nil, errors.New("VPS 不存在")
	}
	e, ok := h.store.get(server)
	if !ok {
		return "", nil, errors.New("VPS 不存在")
	}
	st := h.store.statusOf(e.ID)
	if st.Info != nil {
		if st.Info.Terminal == nil {
			return e.Name, nil, errors.New(e.Name + " 版本过旧，不支持终端")
		}
		if !*st.Info.Terminal {
			return e.Name, nil, errors.New(e.Name + " 终端已关闭")
		}
	}
	return e.Name, &e, nil
}

// termSession 终端只给浏览器会话用：本机脚本令牌不行。
func termSession(r *http.Request) (string, bool) {
	sess := sessionFrom(r)
	if sess == "" || r.Header.Get("X-Fanout-Local") != "" {
		return "", false
	}
	return sess, true
}

func registerTermRoutes(mux *http.ServeMux, h *termHub) {
	mux.HandleFunc("/api/term/local", h.handleLocal)
	mux.HandleFunc("/api/term/ticket", h.handleTicket)
	mux.HandleFunc("/api/term/ws", h.handleWS)
	mux.HandleFunc("/api/term/files/", h.handleFiles)
	mux.HandleFunc("/api/term/cmds", h.handleCmds)
}

func (h *termHub) handleLocal(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if r.Method == http.MethodGet {
		c.ok(map[string]any{"on": termLocalOn(h.workDir)})
		return
	}
	if !c.needMethod(http.MethodPost) {
		return
	}
	if _, ok := termSession(r); !ok {
		c.fail(http.StatusForbidden, "只能在网页上操作")
		return
	}
	var b struct {
		On bool `json:"on"`
	}
	if !c.decode(&b) {
		return
	}
	err := setTermLocal(h.workDir, b.On)
	if err == nil && h.store != nil {
		h.store.setLocalTerminal(b.On)
	}
	recordOp("本机终端", map[bool]string{true: "开", false: "关"}[b.On]+" "+h.auth.clientIP(r), err)
	if err != nil {
		c.fail(http.StatusOK, "保存失败")
		return
	}
	c.ok(map[string]any{"on": b.On})
}

// handleTicket 开终端换票据（v1.7.17）：不再重新输入口令 / 验证码 / 通行密钥，
// 有效的面板登录会话（cookie，本机脚本令牌不行）即可；票据仍是 60 秒、一次性、
// 绑定当前会话与目标 VPS。老前端带来的 password / code / passkey 字段直接忽略。
func (h *termHub) handleTicket(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	sess, ok := termSession(r)
	if !ok {
		c.fail(http.StatusForbidden, "只能在网页上开终端")
		return
	}
	var b struct {
		Server string `json:"server"`
		// 老前端还会带这几个字段：收下不用
		Password string          `json:"password"`
		Code     string          `json:"code"`
		Passkey  json.RawMessage `json:"passkey"`
	}
	if !c.decode(&b) {
		return
	}
	ip := h.auth.clientIP(r)
	server := normServer(b.Server)
	name, _, err := h.target(server)
	if err != nil {
		c.fail(http.StatusForbidden, "%s", err.Error())
		return
	}
	h.mu.Lock()
	full := h.active[server] >= termMaxPerVPS
	h.mu.Unlock()
	if full {
		c.fail(http.StatusForbidden, "%s 已有 %d 个终端", name, termMaxPerVPS)
		return
	}
	tok, err := h.issue(server, sess, ip)
	if err != nil {
		c.fail(http.StatusInternalServerError, "生成票据失败")
		return
	}
	c.ok(map[string]any{"ticket": tok, "ttl": int(termTicketTTL.Seconds()), "name": name})
}

func termSize(q url.Values) (uint16, uint16) {
	p := func(k string, def int) uint16 {
		n, err := strconv.Atoi(q.Get(k))
		if err != nil || n < 2 || n > 1000 {
			return uint16(def)
		}
		return uint16(n)
	}
	return p("cols", 80), p("rows", 24)
}

// 票据放在 WebSocket 子协议里（Sec-WebSocket-Protocol: fanout-term, t.<票据>），
// 不进 URL，就不会落进 nginx 访问日志和浏览器历史。
const termSubproto = "fanout-term"

func termTicketFrom(r *http.Request) string {
	for _, p := range websocket.Subprotocols(r) {
		if strings.HasPrefix(p, "t.") {
			return p[2:]
		}
	}
	return ""
}

var termUpgrader = websocket.Upgrader{
	Subprotocols:    []string{termSubproto},
	ReadBufferSize:  8 << 10,
	WriteBufferSize: 32 << 10,
	// 来源在调用前已核对过（主面板）或由 mTLS 保证（子机）
	CheckOrigin: func(*http.Request) bool { return true },
}

func termResumeFrom(r *http.Request) string {
	for _, p := range websocket.Subprotocols(r) {
		if strings.HasPrefix(p, "r.") {
			return p[2:]
		}
	}
	return ""
}

func (h *termHub) handleWS(w http.ResponseWriter, r *http.Request) {
	sess, ok := termSession(r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只能在网页上开终端"})
		return
	}
	if r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "需要 WebSocket"})
		return
	}
	// WebSocket 不受同源策略保护：Origin 必须有且是本站
	if o := r.Header.Get("Origin"); o == "" || !h.auth.originIsHost(r, o) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "跨站请求被拒绝"})
		return
	}
	cols, rows := termSize(r.URL.Query())
	if rt := termResumeFrom(r); rt != "" {
		h.resumeWS(w, r, sess, rt, cols, rows)
		return
	}
	tk, ok := h.consume(termTicketFrom(r), sess)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "票据无效或已过期"})
		return
	}
	name, e, err := h.target(tk.server)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	if !h.acquire(tk.server) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("%s 已有 %d 个终端", name, termMaxPerVPS)})
		return
	}
	ws, err := termUpgrader.Upgrade(w, r, nil)
	if err != nil {
		h.release(tk.server)
		return
	}
	_ = ws.NetConn().SetDeadline(time.Time{})
	ws.SetReadLimit(termMaxMsg)
	ip := tk.ip
	recordOp("终端打开", name+" "+ip, nil)
	log.Printf("终端打开：%s，来自 %s", name, ip)
	rec := &termRec{owner: sha256.Sum256([]byte(sess)), server: tk.server, name: name, ip: ip, start: time.Now()}
	if e == nil {
		h.openLocal(ws, rec, cols, rows)
		return
	}
	rec.entry = *e
	h.relay(ws, rec, *e, cols, rows, false)
}

// resumeWS 续连：令牌对不上（或不是这个面板会话签发的）、会话已结束，一律回 {"t":"gone"}。
func (h *termHub) resumeWS(w http.ResponseWriter, r *http.Request, sess, tok string, cols, rows uint16) {
	ws, err := termUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	_ = ws.NetConn().SetDeadline(time.Time{})
	ws.SetReadLimit(termMaxMsg)
	gone := func() { (&wsWriter{c: ws}).closeWith(termCtl{T: "gone"}) }
	rec := h.lookupRec(tok, sess)
	if rec == nil {
		(&wsWriter{c: ws}).closeWith(goneCtl())
		return
	}
	_, e, err := h.target(rec.server)
	if err != nil {
		if rec.pty != nil {
			rec.pty.end("off")
		} else {
			h.endRec(rec, "off")
		}
		gone()
		return
	}
	log.Printf("终端重连：%s", rec.name)
	if rec.pty != nil {
		rec.pty.serve(ws, cols, rows)
		return
	}
	ent := rec.entry
	if e != nil {
		ent = *e
	}
	h.relay(ws, rec, ent, cols, rows, true)
}

// openLocal 本机：本进程开 PTY，断线保留，令牌发给浏览器。
func (h *termHub) openLocal(ws *websocket.Conn, rec *termRec, cols, rows uint16) {
	s, err := startPTY(cols, rows)
	if err != nil {
		(&wsWriter{c: ws}).closeWith(termCtl{T: "error", Msg: "启动 shell 失败"})
		h.release(rec.server)
		recordOp("终端关闭", rec.name+" "+rec.ip, err)
		return
	}
	s.keep = true
	rec.tok = s.token
	rec.pty = s
	h.addRec(rec)
	s.onEnd = func(why string) { h.endRec(rec, why) }
	s.onDrop = func() { log.Printf("终端断线，保留 %v：%s", termDetachGrace, rec.name) }
	s.run()
	_ = ws.WriteMessage(websocket.TextMessage, ctlJSON(termCtl{T: "sess", ID: rec.tok}))
	s.serve(ws, cols, rows)
}

// ---- 控制消息 ----

// 二进制帧是终端数据；文本帧是控制消息：
// 浏览器 → 服务端 {"t":"resize","cols":N,"rows":N} / {"t":"close"}（真关）
// 服务端 → 浏览器 {"t":"sess","id":"<续连令牌>"} / {"t":"hb"} / {"t":"exit"} / {"t":"idle"} /
// {"t":"gone"}（会话已不在）/ {"t":"taken"}（被别的连接接走）/ {"t":"error","msg":"…"}
type termCtl struct {
	T    string `json:"t"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
	Msg  string `json:"msg,omitempty"`
	ID   string `json:"id,omitempty"`
	New  bool   `json:"new,omitempty"` // gone 时：本进程刚重启过，浏览器可直接开新会话
}

// goneCtl 续连找不到会话：进程刚起来就带 new，让浏览器自动换新会话。
func goneCtl() termCtl { return termCtl{T: "gone", New: justStarted()} }

func ctlJSON(c termCtl) []byte {
	b, _ := json.Marshal(c)
	return b
}

// wsWriter 给一个 WebSocket 连接串行化写。
type wsWriter struct {
	mu sync.Mutex
	c  *websocket.Conn
}

func (w *wsWriter) send(mt int, b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return w.c.WriteMessage(mt, b)
}

func (w *wsWriter) closeWith(c termCtl) {
	_ = w.send(websocket.TextMessage, ctlJSON(c))
	w.mu.Lock()
	_ = w.c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	w.mu.Unlock()
	_ = w.c.Close()
}

// ---- PTY ----

// rootShell root 的登录 shell 与家目录（/etc/passwd），不可用时退回 /bin/bash、/bin/sh。
func rootShell() (string, string) {
	shell, home := "", "/root"
	if f, err := os.Open("/etc/passwd"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ":")
			if len(p) >= 7 && p[0] == "root" {
				shell, home = strings.TrimSpace(p[6]), strings.TrimSpace(p[5])
				break
			}
		}
		f.Close()
	}
	ok := func(s string) bool {
		if s == "" || strings.HasSuffix(s, "nologin") || strings.HasSuffix(s, "/false") {
			return false
		}
		fi, err := os.Stat(s)
		return err == nil && !fi.IsDir() && fi.Mode()&0111 != 0
	}
	if !ok(shell) {
		shell = "/bin/bash"
		if !ok(shell) {
			shell = "/bin/sh"
		}
	}
	if !dirExists(home) || syscall.Access(home, 1) != nil { // 1 = X_OK：进不去就退到 /
		home = "/"
	}
	return shell, home
}

func termEnv(shell, home string) []string {
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}
	return []string{
		"TERM=xterm-256color", "COLORTERM=truecolor",
		"HOME=" + home, "USER=root", "LOGNAME=root", "SHELL=" + shell,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=" + lang,
	}
}

// procStat /proc/<pid>/stat 里的状态、进程组与会话。
func procStat(pid string) (state byte, pgid, sid int, ok bool) {
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return 0, 0, 0, false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0, 0, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 4 || len(f[0]) == 0 {
		return 0, 0, 0, false
	}
	pg, e1 := strconv.Atoi(f[2])
	sd, e2 := strconv.Atoi(f[3])
	if e1 != nil || e2 != nil {
		return 0, 0, 0, false
	}
	return f[0][0], pg, sd, true
}

// procHasEnv 进程环境里有没有 kv（终端标记）。
func procHasEnv(pid, kv string) bool {
	b, err := os.ReadFile("/proc/" + pid + "/environ")
	if err != nil {
		return false
	}
	for _, e := range strings.Split(string(b), "\x00") {
		if e == kv {
			return true
		}
	}
	return false
}

// termProcs 属于这个终端的活进程（僵尸不算，它们已经死了，只等父进程回收）：
// 会话 sid 或进程组 sid 里的，加上环境里带终端标记 mark 的——
// setsid / nohup / 两次 fork 逃出会话的后台进程也继承着这个环境变量。
func termProcs(sid int, mark string) []int {
	ents, _ := os.ReadDir("/proc")
	var out []int
	self := os.Getpid()
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self || pid <= 1 {
			continue
		}
		state, pg, sd, ok := procStat(e.Name())
		if !ok || state == 'Z' || state == 'X' {
			continue
		}
		if (sid > 1 && (sd == sid || pg == sid)) || (mark != "" && procHasEnv(e.Name(), mark)) {
			out = append(out, pid)
		}
	}
	return out
}

// sessionPIDs 会话 sid 里的活进程（兼容旧调用）。
func sessionPIDs(sid int) []int { return termProcs(sid, "") }

// ---- cgroup v2：能用就把 shell 放进单独的 cgroup，关闭时整组杀 ----

var cgroupRoot = "/sys/fs/cgroup"

// termCgroup 在本进程所在 cgroup 下建一个子 cgroup（cgroup v2，root 才行）；不可用返回 ""。
func termCgroup(id string) string {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	var rel string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "0::") {
			rel = strings.TrimSpace(strings.TrimPrefix(line, "0::"))
		}
	}
	if rel == "" || !pathExists(filepath.Join(cgroupRoot, "cgroup.controllers")) {
		return ""
	}
	dir := filepath.Join(cgroupRoot, rel, "fanout-term-"+id)
	if err := os.Mkdir(dir, 0700); err != nil {
		return ""
	}
	return dir
}

// killCgroup 整组杀掉并删掉 cgroup。
func killCgroup(dir string) {
	if dir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0); err != nil {
		for i := 0; i < 5; i++ {
			b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
			pids := strings.Fields(string(b))
			if len(pids) == 0 {
				break
			}
			for _, p := range pids {
				if n, err := strconv.Atoi(p); err == nil && n > 1 {
					_ = syscall.Kill(n, syscall.SIGKILL)
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	for i := 0; i < 20; i++ {
		if os.Remove(dir) == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// killSession 先给进程组发 SIGHUP，再把同一会话、同一进程组、带终端标记的进程（含 setsid 逃出去的）
// 全部 SIGKILL；有 cgroup 时整组杀。
func killSession(sid int, mark, cg string) {
	if sid > 1 {
		_ = syscall.Kill(-sid, syscall.SIGHUP)
		time.Sleep(200 * time.Millisecond)
		_ = syscall.Kill(-sid, syscall.SIGKILL)
	}
	killCgroup(cg)
	for i := 0; i < 10; i++ {
		pids := termProcs(sid, mark)
		if len(pids) == 0 {
			return
		}
		for _, p := range pids {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ---- 主面板 → 子机 ----

// dialAgentWS 经钉住证书的 mTLS 向子机发起 WebSocket。
func (s *serverStore) dialAgentWS(ctx context.Context, e serverEntry, p string, q url.Values, hdr http.Header) (*websocket.Conn, *http.Response, error) {
	cert, err := s.clientCert()
	if err != nil {
		return nil, nil, fmt.Errorf("主面板证书不可用: %w", err)
	}
	d := websocket.Dialer{
		Proxy:            nil,
		HandshakeTimeout: checkTimeout(e) + 4*time.Second,
		TLSClientConfig:  agentTLSConfig(e, cert),
		// 直连 / CDN / 隧道按顺序试（cfpath.go），里层都是钉证书的 mTLS
		NetDialTLSContext: s.dialer(e, cert).DialTLSContext,
		ReadBufferSize:    32 << 10,
		WriteBufferSize:   8 << 10,
	}
	u := url.URL{Scheme: "wss", Host: e.addr(), Path: p, RawQuery: q.Encode()}
	return d.DialContext(ctx, u.String(), hdr)
}

// termResumeHeader 主面板续连子机会话时带的子机令牌（mTLS 内）。
const termResumeHeader = "X-Fanout-Term-Resume"

// relay 浏览器 ⇄ 子机转发帧。新子机开会话时先发 {"t":"sess"}：主面板记下子机令牌，
// 另发自己的令牌给浏览器；浏览器断了只关子机这条连接（子机保留 PTY），之后带令牌再连。
// 老子机不发 sess：任一端断开就两端都关（以前的行为）。
func (h *termHub) relay(browser *websocket.Conn, rec *termRec, e serverEntry, cols, rows uint16, resume bool) {
	bw := &wsWriter{c: browser}
	q := url.Values{"cols": {strconv.Itoa(int(cols))}, "rows": {strconv.Itoa(int(rows))}, "src": {rec.ip}, "resume": {"1"}}
	hdr := http.Header{}
	if resume {
		hdr.Set(termResumeHeader, rec.agentTok)
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout(e)+6*time.Second)
	aws, resp, err := h.store.dialAgentWS(ctx, e, "/api/agent/term", q, hdr)
	cancel()
	if err != nil {
		if resume {
			if resp == nil {
				_ = browser.Close() // 子机一时连不上：会话还留着，浏览器稍后再连
				return
			}
			h.endRec(rec, "gone")
			bw.closeWith(termCtl{T: "gone"})
			return
		}
		msg := describeAgentErr(err)
		if resp != nil {
			var d struct {
				Error string `json:"error"`
			}
			if json.NewDecoder(resp.Body).Decode(&d) == nil && d.Error != "" {
				msg = d.Error
			} else if resp.StatusCode == http.StatusUnauthorized {
				msg = "子机拒绝访问"
			} else if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
				msg = "子机不支持终端"
			}
		}
		bw.closeWith(termCtl{T: "error", Msg: e.Name + "：" + msg})
		h.release(rec.server)
		recordOp("终端关闭", rec.name+" "+rec.ip, errors.New(msg))
		return
	}
	aws.SetReadLimit(4 << 20)
	aw := &wsWriter{c: aws}
	var (
		mu    sync.Mutex
		final bool
		gen   int
		owned = resume // rec 已登记在 h.recs 里
	)
	kick := func() {
		bw.closeWith(termCtl{T: "taken"})
		_ = aws.Close()
	}
	// 能续连的子机每 25 秒发 hb，读超时就说明子机这条线死了
	live := func() { _ = aws.SetReadDeadline(time.Now().Add(termPongWait)) }
	if resume {
		gen = h.attachRec(rec, kick)
		live()
	}
	stop := termKeepalive(bw)
	done := make(chan struct{}, 2)
	// 子机 → 浏览器
	go func() {
		resumable := resume
		for {
			mt, data, rerr := aws.ReadMessage()
			if rerr != nil {
				break
			}
			if resumable {
				live()
			}
			if mt == websocket.TextMessage {
				var c termCtl
				if json.Unmarshal(data, &c) == nil {
					switch c.T {
					case "sess":
						mu.Lock()
						if !owned && c.ID != "" {
							if tok, terr := randomToken(32); terr == nil {
								rec.tok, rec.agentTok = tok, c.ID
								h.addRec(rec)
								owned, resumable = true, true
								gen = h.attachRec(rec, kick)
								live()
								_ = bw.send(websocket.TextMessage, ctlJSON(termCtl{T: "sess", ID: tok}))
							}
						}
						mu.Unlock()
						continue
					case "hb", "taken":
						continue
					case "exit", "idle", "error", "gone":
						mu.Lock()
						final = true
						mu.Unlock()
					}
				}
			}
			if bw.send(mt, data) != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	// 浏览器 → 子机（主面板这边也按输入计空闲）
	idle := time.NewTimer(termIdleTimeout)
	defer idle.Stop()
	go func() {
		for {
			mt, data, rerr := browser.ReadMessage()
			if rerr != nil {
				break
			}
			_ = browser.SetReadDeadline(time.Now().Add(termPongWait))
			if mt == websocket.BinaryMessage {
				idle.Reset(termIdleTimeout)
			} else {
				var c termCtl
				if json.Unmarshal(data, &c) == nil && c.T == "close" {
					mu.Lock()
					final = true
					mu.Unlock()
				}
			}
			if aw.send(mt, data) != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	select {
	case <-done:
	case <-idle.C:
		_ = aw.send(websocket.TextMessage, ctlJSON(termCtl{T: "close"}))
		_ = bw.send(websocket.TextMessage, ctlJSON(termCtl{T: "idle"}))
		mu.Lock()
		final = true
		mu.Unlock()
	}
	close(stop)
	aw.mu.Lock()
	_ = aws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	aw.mu.Unlock()
	_ = aws.Close()
	bw.mu.Lock()
	_ = browser.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(time.Second))
	bw.mu.Unlock()
	_ = browser.Close()
	mu.Lock()
	o, f, g := owned, final, gen
	mu.Unlock()
	switch {
	case !o: // 老子机：不能续连，名额随连接释放
		h.release(rec.server)
		dur := time.Since(rec.start).Round(time.Second)
		recordOp("终端关闭", fmt.Sprintf("%s %s %v", rec.name, rec.ip, dur), nil)
		log.Printf("终端关闭：%s，来自 %s，%v", rec.name, rec.ip, dur)
	case f:
		h.endRec(rec, "close")
	default:
		h.detachRec(rec, g)
	}
}

// ---- 续连记录 ----

// termRec 主面板记的一个可续连终端：本机直接指向 PTY，子机记着子机令牌。
type termRec struct {
	tok    string
	owner  [32]byte // sha256(面板会话)：只有签发时的登录会话能续连
	server string
	name   string
	ip     string
	start  time.Time

	pty      *ptySess
	entry    serverEntry
	agentTok string

	gen   int
	kick  func()
	grace *time.Timer
	ended bool
}

func (h *termHub) addRec(rec *termRec) {
	h.mu.Lock()
	h.recs[rec.tok] = rec
	h.mu.Unlock()
}

func (h *termHub) lookupRec(tok, sess string) *termRec {
	own := sha256.Sum256([]byte(sess))
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.recs[tok]
	if rec == nil || rec.ended || subtle.ConstantTimeCompare(rec.owner[:], own[:]) != 1 {
		return nil
	}
	return rec
}

// endRec 会话结束：删记录、还名额、记日志。只执行一次。
func (h *termHub) endRec(rec *termRec, why string) {
	h.mu.Lock()
	if rec.ended {
		h.mu.Unlock()
		return
	}
	rec.ended = true
	if h.recs[rec.tok] == rec {
		delete(h.recs, rec.tok)
	}
	if rec.grace != nil {
		rec.grace.Stop()
	}
	if h.active[rec.server] > 0 {
		h.active[rec.server]--
	}
	h.mu.Unlock()
	dur := time.Since(rec.start).Round(time.Second)
	recordOp("终端关闭", fmt.Sprintf("%s %s %v", rec.name, rec.ip, dur), nil)
	log.Printf("终端关闭：%s，来自 %s，%v（%s）", rec.name, rec.ip, dur, why)
}

// attachRec 子机会话挂上新的转发：挤掉旧的，停宽限计时。
func (h *termHub) attachRec(rec *termRec, kick func()) int {
	h.mu.Lock()
	rec.gen++
	g := rec.gen
	old := rec.kick
	rec.kick = kick
	if rec.grace != nil {
		rec.grace.Stop()
		rec.grace = nil
	}
	h.mu.Unlock()
	if old != nil {
		old()
	}
	return g
}

// detachRec 子机会话的转发断了：主面板这份记录保留 termDetachGrace（子机那边同样保留）。
func (h *termHub) detachRec(rec *termRec, gen int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if rec.ended || rec.gen != gen {
		return
	}
	rec.kick = nil
	rec.grace = time.AfterFunc(termDetachGrace, func() { h.endRec(rec, "grace") })
	log.Printf("终端断线，保留 %v：%s", termDetachGrace, rec.name)
}

// ---- 子机侧 ----

// handleTerm 子机的终端入口：只有已配对的主面板（mTLS）能到这里；开关关着就拒绝。
// 主面板带 resume=1 时会话断线保留；带 X-Fanout-Term-Resume 头是续连。
func (a *agentServer) handleTerm(w http.ResponseWriter, r *http.Request) {
	st, err := a.state()
	if err != nil || !st.terminalOn() {
		agentLogDenied("终端已关闭，拒绝打开")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "终端已关闭"})
		return
	}
	if r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "需要 WebSocket"})
		return
	}
	src := r.URL.Query().Get("src")
	if net.ParseIP(src) == nil {
		src = "?"
	}
	cols, rows := termSize(r.URL.Query())
	if tok := r.Header.Get(termResumeHeader); tok != "" {
		ws, err := termUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		_ = ws.NetConn().SetDeadline(time.Time{})
		ws.SetReadLimit(termMaxMsg)
		s := agentPTYs.get(tok)
		if s == nil {
			(&wsWriter{c: ws}).closeWith(goneCtl())
			return
		}
		log.Printf("agent: 终端重连（来源 %s）", src)
		s.serve(ws, cols, rows)
		return
	}
	if !agentPTYs.reserve() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("已有 %d 个终端", termMaxPerVPS)})
		return
	}
	ws, err := termUpgrader.Upgrade(w, r, nil)
	if err != nil {
		agentPTYs.unreserve()
		return
	}
	_ = ws.NetConn().SetDeadline(time.Time{})
	ws.SetReadLimit(termMaxMsg)
	s, err := startPTY(cols, rows)
	if err != nil {
		agentPTYs.unreserve()
		(&wsWriter{c: ws}).closeWith(termCtl{T: "error", Msg: "启动 shell 失败"})
		return
	}
	s.keep = r.URL.Query().Get("resume") == "1"
	agentPTYs.add(s)
	log.Printf("agent: 终端打开（主面板 %s，来源 %s）", remoteHost(r), src)
	start := time.Now()
	s.onEnd = func(why string) {
		agentPTYs.remove(s.token)
		agentPTYs.unreserve()
		log.Printf("agent: 终端关闭（来源 %s，%v，%s）", src, time.Since(start).Round(time.Second), why)
	}
	s.onDrop = func() { log.Printf("agent: 终端断线，保留 %v（来源 %s）", termDetachGrace, src) }
	s.run()
	if s.keep {
		_ = ws.WriteMessage(websocket.TextMessage, ctlJSON(termCtl{T: "sess", ID: s.token}))
	}
	s.serve(ws, cols, rows)
}

// closeAll 结束全部可续连会话（单测收尾用）。
func (h *termHub) closeAll() {
	h.mu.Lock()
	var recs []*termRec
	for _, r := range h.recs {
		recs = append(recs, r)
	}
	h.mu.Unlock()
	for _, r := range recs {
		if r.pty != nil {
			r.pty.end("close")
		} else {
			h.endRec(r, "close")
		}
	}
}
