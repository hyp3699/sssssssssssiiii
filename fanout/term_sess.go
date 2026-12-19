package main

// 终端会话保活（v1.7.5）：
//
// 手机切到后台时浏览器的 WebSocket 会断，以前服务端一断就杀 PTY，跑着的脚本菜单就没了。
// 现在 PTY 归 ptySess 管，WebSocket 只是“挂上来”的一条连接：
//   - 连接断了（不是用户点关闭、也不是 shell 退出）：PTY 和里面的进程保留 termDetachGrace（30 分钟），
//     期间不算空闲（没人能输入）；重新挂上后空闲计时从头算。
//   - 会话开始时服务端发 {"t":"sess","id":<续连令牌>}：随机 32 字节，只认签发时的面板会话，
//     重连时放在 WebSocket 子协议 r.<令牌> 里；首次打开仍要口令 + 验证码换的一次性票据。
//   - 重新挂上：回放最近 termRingMax 字节输出，再按新尺寸 resize 并给前台进程组补一个 SIGWINCH，
//     全屏菜单会重画。同一会话被新连接挂上时旧连接收到 {"t":"taken"} 后关闭。
//   - 浏览器发 {"t":"close"}：真关，杀掉整个会话。
//   - 子机：PTY 在子机上，保活也在子机；主面板记一份 浏览器令牌 → 子机令牌，重连时带
//     X-Fanout-Term-Resume 头再连子机。老子机不发 sess，就按老样子断了即关。
//   - 每台 VPS 最多 3 个终端，挂起的也算。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
	"golang.org/x/sys/unix"
)

const termRingMax = 128 << 10

// 变量：单测里调短。
var (
	termDetachGrace = 30 * time.Minute
	termPingEvery   = 25 * time.Second
	termPongWait    = 75 * time.Second
)

// ---- 输出环形缓冲 ----

type termRing struct {
	b   []byte
	cut bool
}

func (r *termRing) write(p []byte) {
	r.b = append(r.b, p...)
	if len(r.b) > 2*termRingMax {
		r.b = append([]byte(nil), r.b[len(r.b)-termRingMax:]...)
		r.cut = true
	}
}

// snapshot 最近 termRingMax 字节；截断过就从下一个换行后开始，
// 免得从半截转义序列或半个汉字开始回放。
func (r *termRing) snapshot() []byte {
	b := r.b
	cut := r.cut
	if len(b) > termRingMax {
		b = b[len(b)-termRingMax:]
		cut = true
	}
	if cut {
		lim := len(b)
		if lim > 4096 {
			lim = 4096
		}
		if i := bytes.IndexByte(b[:lim], '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	return append([]byte(nil), b...)
}

// ---- PTY 会话 ----

type ptySess struct {
	token string
	f     *os.File
	sid   int
	mark  string
	cg    string
	waitc chan struct{}
	endc  chan struct{}
	keep  bool // 断线后保留（续连）；false 时断线即关（老主面板）

	onEnd  func(why string)
	onDrop func()

	mu    sync.Mutex
	ring  termRing
	cur   *wsWriter
	idle  *time.Timer
	grace *time.Timer
	ended bool
	why   string
}

// startPTY 在本进程开一个 root 登录 shell（放进单独 cgroup，能用的话）。
func startPTY(cols, rows uint16) (*ptySess, error) {
	shell, home := rootShell()
	id, _ := randomToken(8)
	mark := "FANOUT_TERM=" + id
	unit := termUnitEnv + "=" + termUnitName()
	mk := func() *exec.Cmd {
		cmd := exec.Command(shell)
		cmd.Args = []string{"-" + filepath.Base(shell)}
		cmd.Dir = home
		cmd.Env = append(termEnv(shell, home), mark, unit)
		return cmd
	}
	cmd := mk()
	cg := termCgroup(id)
	cgfd := -1
	if cg != "" {
		if fd, err := syscall.Open(cg, syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC, 0); err == nil {
			cgfd = fd
			cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: fd}
		}
	}
	var f *os.File
	run := func() error {
		return inMainNetns(func() error {
			var e error
			f, e = pty.StartWithSize(cmd, &pty.Winsize{Cols: cols, Rows: rows})
			return e
		})
	}
	err := run()
	if err != nil && cmd.SysProcAttr != nil {
		// 内核不支持 clone3 进 cgroup：不用 cgroup 再起一次
		cmd = mk()
		err = run()
	}
	if cgfd >= 0 {
		syscall.Close(cgfd)
	}
	if err != nil {
		killCgroup(cg)
		return nil, fmt.Errorf("启动 shell 失败: %w", err)
	}
	tok, _ := randomToken(32)
	s := &ptySess{token: tok, f: f, sid: cmd.Process.Pid, mark: mark, cg: cg,
		waitc: make(chan struct{}), endc: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(s.waitc) }()
	return s, nil
}

// run 开始读 PTY 输出。先设好 keep / onEnd / onDrop 再调。
func (s *ptySess) run() { go s.readLoop() }

func (s *ptySess) readLoop() {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.f.Read(buf)
		if n > 0 {
			s.mu.Lock()
			s.ring.write(buf[:n])
			w := s.cur
			s.mu.Unlock()
			if w != nil && w.send(websocket.BinaryMessage, buf[:n]) != nil {
				_ = w.c.Close() // 连接的读循环随之出错并 detach
			}
		}
		if err != nil {
			go s.end("exit")
			return
		}
	}
}

// attach 把连接挂到会话上：回放缓冲、按新尺寸重画；挤掉之前挂着的连接。会话已结束返回 false。
func (s *ptySess) attach(w *wsWriter, cols, rows uint16) bool {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return false
	}
	old := s.cur
	s.cur = w
	if s.grace != nil {
		s.grace.Stop()
		s.grace = nil
	}
	if s.idle != nil {
		s.idle.Stop()
	}
	s.idle = time.AfterFunc(termIdleTimeout, s.idleFire)
	snap := s.ring.snapshot()
	// 先占住新连接的写锁再放会话锁：读循环的新输出只能排在回放之后
	w.mu.Lock()
	s.mu.Unlock()
	if len(snap) > 0 {
		_ = w.c.SetWriteDeadline(time.Now().Add(30 * time.Second))
		_ = w.c.WriteMessage(websocket.BinaryMessage, snap)
	}
	w.mu.Unlock()
	if old != nil && old != w {
		go old.closeWith(termCtl{T: "taken"})
	}
	s.resize(int(cols), int(rows), true)
	return true
}

// detach 连接断了：保活的会话开始 30 分钟宽限，不保活的直接结束。
func (s *ptySess) detach(w *wsWriter) {
	s.mu.Lock()
	if s.ended || s.cur != w {
		s.mu.Unlock()
		return
	}
	s.cur = nil
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	if !s.keep {
		s.mu.Unlock()
		s.end("ws")
		return
	}
	s.grace = time.AfterFunc(termDetachGrace, func() { s.end("grace") })
	s.mu.Unlock()
	if s.onDrop != nil {
		s.onDrop()
	}
}

func (s *ptySess) idleFire() {
	s.mu.Lock()
	on := s.cur != nil
	s.mu.Unlock()
	if on {
		s.end("idle")
	}
}

func (s *ptySess) touch() {
	s.mu.Lock()
	if s.idle != nil {
		s.idle.Reset(termIdleTimeout)
	}
	s.mu.Unlock()
}

// resize force 时给前台进程组补一个 SIGWINCH：尺寸没变内核不会发，全屏程序就不重画。
func (s *ptySess) resize(cols, rows int, force bool) {
	if cols < 2 || rows < 2 || cols > 1000 || rows > 1000 {
		return
	}
	_ = pty.Setsize(s.f, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if force {
		if pg, err := unix.IoctlGetInt(int(s.f.Fd()), unix.TIOCGPGRP); err == nil && pg > 1 {
			_ = syscall.Kill(-pg, syscall.SIGWINCH)
		}
	}
}

// end 结束会话：杀掉整个会话的进程，通知挂着的连接。只执行一次。
func (s *ptySess) end(why string) {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	s.why = why
	w := s.cur
	s.cur = nil
	for _, t := range []*time.Timer{s.idle, s.grace} {
		if t != nil {
			t.Stop()
		}
	}
	s.mu.Unlock()
	killSession(s.sid, s.mark, s.cg)
	_ = s.f.Close()
	select {
	case <-s.waitc:
	case <-time.After(3 * time.Second):
	}
	close(s.endc)
	if s.onEnd != nil {
		s.onEnd(why)
	}
	if w != nil {
		switch why {
		case "idle":
			w.closeWith(termCtl{T: "idle"})
		case "exit", "close":
			w.closeWith(termCtl{T: "exit"})
		default:
			_ = w.c.Close()
		}
	}
}

func (s *ptySess) isEnded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended
}

// serve 把一条 WebSocket 挂上会话，读到断开为止。会话已结束就回 {"t":"gone"}。
func (s *ptySess) serve(ws *websocket.Conn, cols, rows uint16) {
	w := &wsWriter{c: ws}
	if !s.attach(w, cols, rows) {
		w.closeWith(termCtl{T: "gone"})
		return
	}
	stop := termKeepalive(w)
	defer close(stop)
	for {
		mt, data, err := ws.ReadMessage()
		if err != nil {
			break
		}
		_ = ws.SetReadDeadline(time.Now().Add(termPongWait))
		switch mt {
		case websocket.BinaryMessage:
			s.touch()
			if _, werr := s.f.Write(data); werr != nil {
				go s.end("exit")
			}
		case websocket.TextMessage:
			var c termCtl
			if json.Unmarshal(data, &c) != nil {
				continue
			}
			switch c.T {
			case "resize":
				s.resize(c.Cols, c.Rows, false)
			case "close":
				s.end("close")
				return
			}
		}
	}
	s.detach(w)
}

// termKeepalive 每 termPingEvery 发一次 ping 和 {"t":"hb"}：ping 让这边及时发现死连接，
// hb 让浏览器能看出连接已经僵了（浏览器脚本看不到 ping）。
func termKeepalive(w *wsWriter) chan struct{} {
	stop := make(chan struct{})
	c := w.c
	_ = c.SetReadDeadline(time.Now().Add(termPongWait))
	c.SetPongHandler(func(string) error {
		return c.SetReadDeadline(time.Now().Add(termPongWait))
	})
	go func() {
		t := time.NewTicker(termPingEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if c.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)) != nil {
					return
				}
				if w.send(websocket.TextMessage, ctlJSON(termCtl{T: "hb"})) != nil {
					return
				}
			}
		}
	}()
	return stop
}

// servePTY 老接口：开一个不保活的会话，连接断了就关（兼容老主面板）。
func servePTY(ws *websocket.Conn, cols, rows uint16) error {
	s, err := startPTY(cols, rows)
	if err != nil {
		(&wsWriter{c: ws}).closeWith(termCtl{T: "error", Msg: "启动 shell 失败"})
		return err
	}
	s.run()
	s.serve(ws, cols, rows)
	<-s.endc
	return nil
}

// ---- 子机侧会话表 ----

type ptyTable struct {
	mu   sync.Mutex
	n    int // 已占名额（含正在启动的）
	sess map[string]*ptySess
}

var agentPTYs = &ptyTable{sess: map[string]*ptySess{}}

func (t *ptyTable) reserve() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.n >= termMaxPerVPS {
		return false
	}
	t.n++
	return true
}

func (t *ptyTable) unreserve() {
	t.mu.Lock()
	if t.n > 0 {
		t.n--
	}
	t.mu.Unlock()
}

func (t *ptyTable) add(s *ptySess) {
	t.mu.Lock()
	t.sess[s.token] = s
	t.mu.Unlock()
}

func (t *ptyTable) remove(tok string) {
	t.mu.Lock()
	delete(t.sess, tok)
	t.mu.Unlock()
}

func (t *ptyTable) get(tok string) *ptySess {
	if tok == "" {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.sess[tok]
}

func (t *ptyTable) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}
