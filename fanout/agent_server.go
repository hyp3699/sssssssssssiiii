package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// 请求体上限：入站/证书/规则的请求都很小，16 MiB 足够还能挡住灌包。
const agentMaxBody = 16 << 20

// agentServer 子机的 TLS 1.3 + mTLS 服务。
type agentServer struct {
	workDir string
	api     http.Handler // 真正处理 /api/* 的：本进程（独立模式）或本机面板（转发模式）
	lim     *pairLimiter

	mu      sync.Mutex
	st      agentState
	stMod   time.Time
	stSize  int64
	cert    tls.Certificate
	certFP  string
	certMod time.Time
	certFi  os.FileInfo

	// 反向连接的流交给里层 TLS 服务（rev.go）
	cfInner *chanListener
}

func newAgentServer(workDir string, api http.Handler) (*agentServer, error) {
	a := &agentServer{workDir: workDir, api: api, lim: newPairLimiter(), cfInner: newChanListener()}
	if _, err := a.state(); err != nil {
		return nil, err
	}
	if _, err := a.certificate(); err != nil {
		return nil, err
	}
	return a, nil
}

// state 读 agent.json；文件变了（命令行 reset / terminal）就重读，不用重启服务。
func (a *agentServer) state() (agentState, error) {
	p := filepath.Join(agentDir(a.workDir), agentStateFile)
	fi, err := os.Stat(p)
	if err != nil {
		return agentState{}, errAgentUninit
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if fi.ModTime().Equal(a.stMod) && fi.Size() == a.stSize && !a.stMod.IsZero() {
		return a.st, nil
	}
	st, err := loadAgentState(a.workDir)
	if err != nil {
		return a.st, err
	}
	a.st, a.stMod, a.stSize = st, fi.ModTime(), fi.Size()
	return st, nil
}

func (a *agentServer) certificate() (*tls.Certificate, error) {
	cp := filepath.Join(agentDir(a.workDir), agentCertFile)
	fi, err := os.Stat(cp)
	if err != nil {
		return nil, errAgentUninit
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// 原子替换会换 inode：同一毫秒内 init --force 的新证书也能认出来
	if !a.certMod.IsZero() && fi.ModTime().Equal(a.certMod) && a.certFi != nil && os.SameFile(fi, a.certFi) {
		c := a.cert
		return &c, nil
	}
	c, fp, err := loadKeyPairFP(cp, filepath.Join(agentDir(a.workDir), agentKeyFile))
	if err != nil {
		return nil, err
	}
	a.cert, a.certFP, a.certMod, a.certFi = c, fp, fi.ModTime(), fi
	return &c, nil
}

// tlsConfig 只许 TLS 1.3；总是要客户端证书。已配对时握手阶段就核对主面板指纹，
// 不对直接断开，不回任何信息。未配对时任何证书都能握手，但只能调配对接口。
func (a *agentServer) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return a.certificate()
		},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no client cert")
			}
			st, err := a.state()
			if err != nil {
				return err
			}
			if st.paired() && !eqFP(certFP(raw[0]), st.MasterFP) {
				agentLogDenied("握手拒绝：客户端证书不符")
				return errors.New("bad client cert")
			}
			return nil
		},
	}
}

func eqFP(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// agentLogDenied 拒绝日志限流：扫描器狂刷时别把日志灌满。
var (
	agentLogMu   sync.Mutex
	agentLogLast time.Time
	agentLogSkip int
)

func agentLogDenied(msg string) {
	agentLogMu.Lock()
	defer agentLogMu.Unlock()
	if time.Since(agentLogLast) < time.Second {
		agentLogSkip++
		return
	}
	if agentLogSkip > 0 {
		msg += fmt.Sprintf("（另有 %d 条同类已省略）", agentLogSkip)
	}
	agentLogSkip = 0
	agentLogLast = time.Now()
	log.Printf("agent: %s", msg)
}

// panelOnlyPath 只属于主面板的接口：子机一律拒绝，主面板收到时也不转发。
func panelOnlyPath(p string) bool {
	switch {
	case p == "/login", strings.HasPrefix(p, "/login/"), p == "/logout",
		p == "/api/settings", strings.HasPrefix(p, "/api/settings/"),
		p == "/api/servers", strings.HasPrefix(p, "/api/servers/"),
		p == "/api/ssh", strings.HasPrefix(p, "/api/ssh/"),
		p == "/api/xusers", strings.HasPrefix(p, "/api/xusers/"),
		p == "/api/term", strings.HasPrefix(p, "/api/term/"):
		return true
	case strings.HasPrefix(p, "/api/agent/") && p != "/api/agent/info":
		return true
	}
	return false
}

// cleanAPIPath 规范化并确认是 /api/ 下的路径；带 .. 之类绕路的直接拒绝。
func cleanAPIPath(p string) (string, bool) {
	if p == "" || strings.ContainsAny(p, "\\\x00") {
		return "", false
	}
	c := path.Clean(p)
	if c != p && c+"/" != p {
		return "", false
	}
	if !strings.HasPrefix(c, "/api/") {
		return "", false
	}
	return c, true
}

func (a *agentServer) deny(w http.ResponseWriter, code int) {
	w.Header().Set("Connection", "close")
	w.WriteHeader(code)
}

func (a *agentServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		a.deny(w, http.StatusUnauthorized)
		return
	}
	// 文件管理上传走自己的上限（fileUploadMax），其余请求 16MB
	if strings.HasPrefix(r.URL.Path, "/api/agent/files/") {
		r.Body = http.MaxBytesReader(w, r.Body, fileUploadMax+2<<20)
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, agentMaxBody)
	}
	peer := certFP(r.TLS.PeerCertificates[0].Raw)
	st, err := a.state()
	if err != nil {
		a.deny(w, http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/agent/pair" {
		a.handlePair(w, r, peer)
		return
	}
	// 握手时已核对过一次；这里再核一次：状态可能刚被 reset。
	if !st.paired() || !eqFP(peer, st.MasterFP) {
		agentLogDenied("拒绝未配对请求 " + remoteHost(r))
		a.deny(w, http.StatusUnauthorized)
		return
	}
	p, ok := cleanAPIPath(r.URL.Path)
	if ok && p == "/api/agent/term" {
		a.handleTerm(w, r)
		return
	}
	if ok && strings.HasPrefix(p, "/api/agent/files/") {
		a.handleFiles(w, r, p)
		return
	}
	if ok && p == "/api/agent/rev" {
		a.handleRevSet(w, r)
		return
	}
	if ok && p == "/api/agent/direct" {
		a.handleDirect(w, r)
		return
	}
	if ok && p == "/api/agent/cpu-guard" {
		handleAgentCPUGuard(w, r)
		return
	}
	if ok && p == "/api/agent/usage-detail" {
		handleAgentUsageDetail(w, r)
		return
	}
	if ok && p == "/api/agent/unpair" {
		a.handleUnpair(w, r)
		return
	}
	if !ok || panelOnlyPath(p) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "子机不支持此操作"})
		return
	}
	if p == "/api/agent/info" {
		handleAgentInfo(w, r)
		return
	}
	// 主面板侧已剥掉，这里再剥一遍：这些头在本机有特殊含义。
	for _, h := range []string{"X-Fanout-Local", "X-Fanout-Proxy", "X-Fanout-Server", "Cookie", "Authorization",
		"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-IP", "Origin", "Referer"} {
		r.Header.Del(h)
	}
	r.URL.Path = p
	r.URL.RawPath = ""
	a.api.ServeHTTP(w, r)
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// handlePair 一次性配对：令牌对（常数时间比较）就记下对方客户端证书指纹，令牌作废。
// 已配对且就是这台主面板（证书相同）时直接回成功，方便主面板删了再加。
func (a *agentServer) handlePair(w http.ResponseWriter, r *http.Request, peer string) {
	ip := remoteHost(r)
	if r.Method != http.MethodPost {
		a.deny(w, http.StatusUnauthorized)
		return
	}
	a.mu.Lock()
	cur := a.st
	a.mu.Unlock()
	if cur.paired() {
		if eqFP(peer, cur.MasterFP) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already": true})
			return
		}
		agentLogDenied("已配对，拒绝 " + ip + " 的配对请求")
		a.deny(w, http.StatusUnauthorized)
		return
	}
	if !a.lim.allowed(ip) {
		agentLogDenied("配对尝试过多，已锁定 " + ip)
		a.deny(w, http.StatusTooManyRequests)
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		a.lim.fail(ip)
		a.deny(w, http.StatusUnauthorized)
		return
	}
	a.mu.Lock()
	// 重新从盘上读最新状态再判断，配对过程整个在锁里，两个并发请求只有一个能成
	st, err := loadAgentState(a.workDir)
	if err != nil {
		a.mu.Unlock()
		a.deny(w, http.StatusUnauthorized)
		return
	}
	if st.paired() || st.Token == "" || !eqFP(body.Token, st.Token) {
		a.mu.Unlock()
		a.lim.fail(ip)
		log.Printf("agent: 配对失败（令牌错误）来自 %s", ip)
		a.deny(w, http.StatusUnauthorized)
		return
	}
	st.MasterFP, st.Token, st.PairedAt = peer, "", time.Now().Unix()
	if err := saveAgentState(a.workDir, st); err != nil {
		a.mu.Unlock()
		log.Printf("agent: 保存配对失败: %v", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存失败"})
		return
	}
	a.stMod = time.Time{} // 下次 state() 重读
	a.mu.Unlock()
	a.lim.clear(ip)
	log.Printf("agent: 已与主面板 %s 配对（来自 %s）", shortFP(peer), ip)
	host, _ := os.Hostname()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hostname": host})
}

// handleUnpair 主面板删除这台时调用：解除配对、换新令牌（子机继续监听，等下一次配对）。
func (a *agentServer) handleUnpair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	tok, err := newAgentToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "生成令牌失败"})
		return
	}
	a.mu.Lock()
	st, err := loadAgentState(a.workDir)
	if err == nil {
		st.Token, st.MasterFP, st.PairedAt = tok, "", 0
		st.MasterURLs, st.JoinToken = nil, ""
		err = saveAgentState(a.workDir, st)
	}
	a.stMod = time.Time{}
	a.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存失败"})
		return
	}
	log.Printf("agent: 主面板 %s 已删除本机，解除配对", remoteHost(r))
	w.Header().Set("Connection", "close")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- 连接限流 ----

// 每个来源 IP 同时最多 agentConnPerIP 条连接，全局 agentConnMax 条；超了直接关，
// 不做 TLS 握手（被扫时不把小机器 CPU 打满）。
var (
	agentConnPerIP = 16
	agentConnMax   = 256
)

type limitedListener struct {
	net.Listener
	maxIP, max int
	mu         sync.Mutex
	total      int
	perIP      map[string]int
}

func newLimitedListener(ln net.Listener) *limitedListener {
	return &limitedListener{Listener: ln, maxIP: agentConnPerIP, max: agentConnMax, perIP: map[string]int{}}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		l.mu.Lock()
		if l.total >= l.max || l.perIP[ip] >= l.maxIP {
			l.mu.Unlock()
			agentLogDenied("连接过多，拒绝 " + ip)
			_ = c.Close()
			continue
		}
		l.total++
		l.perIP[ip]++
		l.mu.Unlock()
		return &limitedConn{Conn: c, l: l, ip: ip}, nil
	}
}

func (l *limitedListener) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perIP[ip]--; l.perIP[ip] <= 0 {
		delete(l.perIP, ip)
	}
}

type limitedConn struct {
	net.Conn
	l    *limitedListener
	ip   string
	once sync.Once
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c.ip) })
	return err
}

// ---- 配对失败节流 ----

const (
	pairIPMax      = 5
	pairWindow     = 10 * time.Minute
	pairGlobalMax  = 20
	pairGlobalLock = 30 * time.Minute
)

type pairLimiter struct {
	mu          sync.Mutex
	now         func() time.Time
	ip          map[string][]time.Time
	global      []time.Time
	globalUntil time.Time
	// keys/keyUntil 按身份限流（反向加入用，key = 已验证指纹或来源 IP）：
	// 经 CDN 时来源 IP 轮换，按 IP 计数永远攒不满、失败全进全局桶，一个
	// 已删子机的旧 agent 就能长期锁住新加入。按身份计则只锁它自己，
	// 不占合法加入窗口，也不再喂全局锁。
	keys     map[string][]time.Time
	keyUntil map[string]time.Time
}

func newPairLimiter() *pairLimiter {
	return &pairLimiter{now: time.Now, ip: map[string][]time.Time{},
		keys: map[string][]time.Time{}, keyUntil: map[string]time.Time{}}
}

func pruneTimes(ts []time.Time, cut time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if t.After(cut) {
			out = append(out, t)
		}
	}
	return out
}

func (l *pairLimiter) allowed(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Before(l.globalUntil) {
		return false
	}
	cut := now.Add(-pairWindow)
	l.ip[ip] = pruneTimes(l.ip[ip], cut)
	if len(l.ip[ip]) == 0 {
		delete(l.ip, ip)
	}
	return len(l.ip[ip]) < pairIPMax
}

func (l *pairLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cut := now.Add(-pairWindow)
	l.ip[ip] = append(pruneTimes(l.ip[ip], cut), now)
	l.global = append(pruneTimes(l.global, cut), now)
	if len(l.global) >= pairGlobalMax {
		l.globalUntil = now.Add(pairGlobalLock)
		l.global = l.global[:0]
		log.Printf("agent: 配对失败过多，全局锁定 %v", pairGlobalLock)
	}
	// map 别无限长
	if len(l.ip) > 4096 {
		for k, v := range l.ip {
			if len(pruneTimes(v, cut)) == 0 {
				delete(l.ip, k)
			}
		}
	}
}

func (l *pairLimiter) clear(ip string) {
	l.mu.Lock()
	delete(l.ip, ip)
	l.mu.Unlock()
}

// allowedKey 身份 key 现在能不能尝试（key 自己的失败攒满才锁 key 自己）。
func (l *pairLimiter) allowedKey(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if until, ok := l.keyUntil[key]; ok {
		if now.Before(until) {
			return false
		}
		delete(l.keyUntil, key)
	}
	cut := now.Add(-pairWindow)
	l.keys[key] = pruneTimes(l.keys[key], cut)
	if len(l.keys[key]) == 0 {
		delete(l.keys, key)
	}
	return len(l.keys[key]) < pairIPMax
}

// failKey 记一次身份 key 的失败；攒满只锁这个 key，不进全局桶。
func (l *pairLimiter) failKey(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cut := now.Add(-pairWindow)
	l.keys[key] = append(pruneTimes(l.keys[key], cut), now)
	if len(l.keys[key]) >= pairIPMax {
		l.keyUntil[key] = now.Add(pairGlobalLock)
		delete(l.keys, key)
	}
	// map 别无限长：轮换身份刷失败时清掉过期项，仍超限就整表丢弃
	// （丢弃只会让已锁身份提前解锁，令牌是 256 位随机、只发 HMAC，
	// 猜不出来，限流在这里是防噪不是防爆破的唯一防线）。
	if len(l.keys)+len(l.keyUntil) > 8192 {
		for k, v := range l.keys {
			if len(pruneTimes(v, cut)) == 0 {
				delete(l.keys, k)
			}
		}
		for k, until := range l.keyUntil {
			if !now.Before(until) {
				delete(l.keyUntil, k)
			}
		}
		if len(l.keys)+len(l.keyUntil) > 8192 {
			l.keys = map[string][]time.Time{}
			l.keyUntil = map[string]time.Time{}
		}
	}
}

func (l *pairLimiter) clearKey(key string) {
	l.mu.Lock()
	delete(l.keys, key)
	delete(l.keyUntil, key)
	l.mu.Unlock()
}

// ---- 运行 ----

type agentRunOpts struct {
	sbBin, sbConf, sbService string
	maxSlots                 int
}

// panelUnitPaths 存在任一个就认为本机装了面板，子机转发给本机面板。
var panelUnitPaths = []string{"/etc/systemd/system/fanout.service", "/lib/systemd/system/fanout.service", "/etc/init.d/fanout"}

func panelInstalled() bool {
	for _, p := range panelUnitPaths {
		if pathExists(p) {
			return true
		}
	}
	return false
}

// agentRun 子机主流程。本机装了面板（或面板正占着工作目录）时转发给本机面板，
// 否则自己就地跑同一套 /api/* 处理器（无网页、无登录）。
func agentRun(workDir string, o agentRunOpts) error {
	if _, err := loadAgentState(workDir); err != nil {
		return errAgentUninit
	}
	st, _ := loadAgentState(workDir)
	mode := os.Getenv("FANOUT_AGENT_MODE") // relay / standalone，测试用
	var api http.Handler
	var cleanup func()
	if mode == "" {
		mode = "standalone"
		if panelInstalled() {
			mode = "relay"
		}
	}
	if mode == "standalone" {
		h, c, err := agentStandalone(workDir, o)
		if err != nil {
			if strings.Contains(err.Error(), "另一个 fanout") {
				mode = "relay"
			} else {
				return err
			}
		} else {
			api, cleanup = h, c
		}
	}
	if mode == "relay" {
		api = newPanelRelay(workDir)
		cleanup = func() {}
	}
	agentMode.Store(mode)
	if rl, ok := api.(*panelRelay); ok {
		setPanelAlive(rl.alive)
	}
	termEnabledHere = func() bool {
		st, err := loadAgentState(workDir)
		return err == nil && st.terminalOn()
	}
	a, err := newAgentServer(workDir, api)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(st.Port)))
	if err != nil {
		cleanup()
		return fmt.Errorf("无法监听端口 %d: %w", st.Port, err)
	}
	srv := &http.Server{
		Handler:           a,
		TLSConfig:         a.tlsConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      15 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // 握手失败不刷屏
	}
	a.startInner(srv) // 反向连接（有主面板地址时）
	log.Printf("fanout agent %s 监听 :%d（%s，%s）", version, st.Port, map[string]string{"relay": "转发本机面板", "standalone": "独立运行"}[mode],
		map[bool]string{true: "已配对 " + shortFP(st.MasterFP), false: "未配对"}[st.paired()])

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		go func() { time.Sleep(10 * time.Second); os.Exit(0) }()
		cleanup()
		os.Exit(0)
	}()
	// 独立模式下本机后来装了面板：放开工作目录，退出让 systemd 以转发模式重启
	if mode == "standalone" && os.Getenv("FANOUT_AGENT_MODE") == "" {
		go func() {
			for range time.Tick(15 * time.Second) {
				if panelInstalled() {
					log.Printf("agent: 检测到本机面板，切换到转发模式")
					cleanup()
					os.Exit(3)
				}
			}
		}()
	}
	err = srv.ServeTLS(newLimitedListener(ln), "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// agentMode 心跳里报告的运行方式：panel（面板自己）/ relay / standalone。
var agentMode atomic.Value

func agentModeNow() string {
	if v, ok := agentMode.Load().(string); ok {
		return v
	}
	return "panel"
}

// agentStandalone 本机没有面板：自己初始化 sing-box 后端与出口管理，挂上同一套接口。
func agentStandalone(workDir string, o agentRunOpts) (http.Handler, func(), error) {
	if os.Geteuid() != 0 {
		return nil, nil, errors.New("需要 root 权限")
	}
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return nil, nil, err
	}
	if err := initMainNetns(); err != nil {
		return nil, nil, err
	}
	unlock, err := lockWorkDir(workDir)
	if err != nil {
		return nil, nil, err
	}
	// 上一个面板/agent 崩溃时留下的连接日志 journalctl 子进程（已过继给
	// 1 号）收掉，与 main() 启动一致。
	connLogKillOrphans()
	if err := initInstance(workDir); err != nil {
		unlock()
		return nil, nil, err
	}
	setPublicIPOverride(os.Getenv("FANOUT_PUBLIC_IP"))
	go hostPublicIP()
	go refreshRemarkEmoji()
	if err := prepareHost(); err != nil {
		unlock()
		return nil, nil, err
	}
	configureSingBox(o.sbBin, o.sbConf, o.sbService)
	configurePanel(workDir)
	startUsageSampler() // 24h CPU/内存平均 + CPU 保护采样（每 5 分钟读 /proc）
	// 连接日志旧格式迁移提前到 HTTP 服务启动前（同 main）。
	connLogSplitLegacy()
	// 独立模式不走 initPanelCore，Web 设置没加载时 getWebSettings().Port
	// 恒为 0，写用户 nginx 片段会把 -json 反代写成 127.0.0.1:0，
	// 整份 nginx 配置失效。这里补加载（端口取 settings.json/默认 8899）。
	if _, err := loadWebSettings(workDir, 8899, false); err != nil {
		log.Printf("加载 Web 设置失败: %v", err)
	}
	if p, err := openPanel(); err != nil {
		log.Printf("sing-box 后端暂不可用: %v", err)
	} else {
		log.Printf("sing-box 后端: %s", p.Describe())
	}
	if o.maxSlots <= 0 {
		o.maxSlots = 20
	}
	mgr := NewManager(o.maxSlots, workDir)
	mux := http.NewServeMux()
	registerCoreRoutes(mux, mgr)
	registerUpdateRoutes(mux)
	go func() {
		if nginxInstalled() {
			if err := ensureDefaultNginxSNI(); err != nil {
				log.Printf("默认 SNI 443 分流未就绪: %v", err)
			}
		}
		if nginxInstalled() && ensureSubIncludes() {
			if err := nginxApply(); err != nil {
				log.Printf("订阅 include 生效失败: %v", err)
			}
		}
		if _, err := mgr.RefreshNodes(); err != nil {
			log.Printf("拉取节点失败: %v", err)
		}
		if _, err := mgr.restoreState(); err != nil {
			log.Printf("恢复上次状态失败: %v", err)
		}
		quickSyncWatchdog()
		startUserLimitLoop()
		startCertAutoRenewLoop()
		mgr.WatchHealth()
	}()
	var once sync.Once
	return mux, func() {
		once.Do(func() {
			connLogStopFollowers()
			mgr.Shutdown()
			closePanel()
			unlock()
		})
	}, nil
}

// ---- 转发模式：本机已有面板，经 127.0.0.1 + 本机令牌调它 ----

type panelRelay struct {
	workDir string
	client  *http.Client
}

func newPanelRelay(workDir string) *panelRelay {
	return &panelRelay{workDir: workDir, client: &http.Client{
		Timeout:       15 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{Proxy: nil, MaxIdleConns: 4, IdleConnTimeout: time.Minute},
	}}
}

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// panelTarget 本机面板的地址与本机令牌；令牌文件没有说明面板没起来过。
func (p *panelRelay) panelTarget(path, rawQuery string) (url.URL, string) {
	var ws WebSettings
	if b, err := os.ReadFile(webSettingsFilePath(p.workDir)); err == nil {
		_ = json.Unmarshal(b, &ws)
	}
	if ws.Port == 0 {
		ws.Port = 8899
	}
	tok := readTrim(filepath.Join(p.workDir, "localtoken"))
	u := url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(ws.Port)),
		Path: normalizeBasePath(readTrim(filepath.Join(p.workDir, "basepath"))) + path, RawQuery: rawQuery}
	return u, tok
}

// panelProbeTimeout 心跳里探本机面板的超时。
var panelProbeTimeout = 2 * time.Second

// alive 本机面板是否在应答（心跳用）：取一个很轻的接口，有 HTTP 应答就算活着。
func (p *panelRelay) alive() bool {
	u, tok := p.panelTarget("/api/backend", "")
	if tok == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), panelProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Fanout-Local", tok)
	resp, err := p.client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return resp.StatusCode < 500
}

func (p *panelRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u, tok := p.panelTarget(r.URL.Path, r.URL.RawQuery)
	if tok == "" {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "本机面板未运行"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求无效"})
		return
	}
	copyHeaders(req.Header, r.Header, forwardReqHeaders)
	req.Header.Set("X-Fanout-Local", tok)
	resp, err := p.client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "本机面板未运行"})
		return
	}
	defer resp.Body.Close()
	copyHeaders(w.Header(), resp.Header, forwardRespHeaders)
	w.WriteHeader(resp.StatusCode)
	streamCopy(w, resp.Body, agentMaxResp)
}
