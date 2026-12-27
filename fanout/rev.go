package main

// 反向连接（v1.7.19，哪吒式）：子机主动连主面板，IP 被墙 / NAT / 没有入站端口也能管。
//
// 子机按顺序试主面板地址（直连 IP:端口、套了 Cloudflare CDN 的面板域名、指向面板的 CF 隧道
// 域名……），连上 wss://<地址>/_fo/rev 后保持这条 WebSocket；断了按顺序换下一个地址，
// 全不通就退避重连（1→30 秒）。主面板在这条 WebSocket 上用 yamux 多路复用：每个流里照旧跑
// 原来那套 TLS 1.3（主面板钉子机证书 + 主面板客户端证书 mTLS，子机只认配对的那台主面板），
// 所以接口、上传下载（100MB）、终端 WebSocket、文件 / 防火墙管理、心跳全部原样复用。
// Cloudflare / nginx 只终结外层 TLS，看到的是里层 TLS 密文；端到端的密钥就是两端已有的证书，
// 外层证书不用验（自签、IP 访问都行）。
//
// 外层门（WebSocket 握手）：子机用自己的证书私钥对「主面板证书指纹 + 时间戳 + 随机数」做
// ECDSA 签名，时间差 ±60 秒，随机数 2 分钟内不许重复（防重放）。主面板只接受清单里登记过的
// 子机证书；新子机第一次连接时另带 HMAC(一次性加入令牌, 同一消息)，令牌本身不过网络，
// 对上就登记这台、令牌作废（1 小时过期）。不对一律 404。
// 两端每 25–30 秒 ping 一次（Cloudflare WebSocket 空闲 100 秒断开）。

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

const (
	revWSPath    = "/_fo/rev"
	revGateSkew  = 60 * time.Second
	revPingEvery = 30 * time.Second
	revReadIdle  = 95 * time.Second
	revMsgMax    = 64 << 10
	pathDirect   = "direct"
	pathRev      = "rev"
	revHdrTS     = "X-Fo-T"
	revHdrN      = "X-Fo-N"
	revHdrC      = "X-Fo-C"
	revHdrSig    = "X-Fo-S"
	revHdrJoin   = "X-Fo-J"
	revHdrHost   = "X-Fo-H"
)

func pathLabel(k string) string {
	if k == pathRev {
		return "反向"
	}
	return "直连"
}

// ---- 门：签名 / 校验 / 防重放 ----

func revGateMsg(masterFP, ts, nonce string) []byte {
	h := sha256.Sum256([]byte("fanout-rev1\n" + strings.ToLower(masterFP) + "\n" + ts + "\n" + nonce))
	return h[:]
}

// signRevGate 子机用自己的证书私钥签一次握手；joinToken 非空时另带 HMAC（令牌不过网络）。
func signRevGate(cert tls.Certificate, masterFP, joinToken string, now time.Time) (http.Header, error) {
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || len(cert.Certificate) == 0 {
		return nil, errors.New("子机证书不可用")
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return nil, err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nb)
	ts := strconv.FormatInt(now.Unix(), 10)
	msg := revGateMsg(masterFP, ts, nonce)
	sig, err := signer.Sign(rand.Reader, msg, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set(revHdrTS, ts)
	h.Set(revHdrN, nonce)
	h.Set(revHdrC, base64.StdEncoding.EncodeToString(cert.Certificate[0]))
	h.Set(revHdrSig, base64.StdEncoding.EncodeToString(sig))
	if joinToken != "" {
		h.Set(revHdrJoin, base64.StdEncoding.EncodeToString(joinMAC(joinToken, msg)))
	}
	return h, nil
}

func joinMAC(token string, msg []byte) []byte {
	m := hmac.New(sha256.New, []byte(token))
	m.Write(msg)
	return m.Sum(nil)
}

// replayCache 记住窗口内见过的随机数。
type replayCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
	last time.Time
}

func newReplayCache() *replayCache { return &replayCache{seen: map[string]time.Time{}} }

// add 第一次见返回 true。
func (c *replayCache) add(nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.last) > 30*time.Second || len(c.seen) > 100000 {
		for k, t := range c.seen {
			if now.Sub(t) > 2*revGateSkew+time.Second {
				delete(c.seen, k)
			}
		}
		c.last = now
	}
	if _, ok := c.seen[nonce]; ok {
		return false
	}
	c.seen[nonce] = now
	return true
}

var errRevGate = errors.New("bad gate")

// revGate 校验通过后的结果：子机证书指纹、签过的消息（给加入令牌核对 HMAC）。
type revGate struct {
	FP  string
	msg []byte
	mac []byte
}

// verifyRevGate 校验签名与时间窗、防重放。
func verifyRevGate(h http.Header, masterFP string, now time.Time, rc *replayCache) (revGate, error) {
	var g revGate
	ts, nonce := h.Get(revHdrTS), h.Get(revHdrN)
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return g, errRevGate
	}
	if d := now.Sub(time.Unix(sec, 0)); d > revGateSkew || d < -revGateSkew {
		return g, errRevGate
	}
	if nb, err := base64.RawURLEncoding.DecodeString(nonce); err != nil || len(nb) != 16 {
		return g, errRevGate
	}
	certB64, sigB64 := h.Get(revHdrC), h.Get(revHdrSig)
	if len(certB64) > 8192 || len(sigB64) > 512 {
		return g, errRevGate
	}
	der, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		return g, errRevGate
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return g, errRevGate
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return g, errRevGate
	}
	msg := revGateMsg(masterFP, ts, nonce)
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(pub, msg, sig) {
		return g, errRevGate
	}
	if !rc.add(nonce, now) {
		return g, errRevGate
	}
	g.FP, g.msg = certFP(der), msg
	if j := h.Get(revHdrJoin); j != "" {
		g.mac, _ = base64.StdEncoding.DecodeString(j)
	}
	return g, nil
}

// joinOK 新子机带的 HMAC 是否对得上这个令牌。
func (g revGate) joinOK(token string) bool {
	return len(g.mac) > 0 && hmac.Equal(g.mac, joinMAC(token, g.msg))
}

// ---- WebSocket ⇄ net.Conn ----

type wsAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *wsAddrConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

// newWSPipe 把 WebSocket 包成 net.Conn。中间隔一层 net.Pipe：上层随意设读写超时都不会碰到
// WebSocket 本身（gorilla 一次超时整条连接就废了）。两端各自每 30 秒 ping。
func newWSPipe(ws *websocket.Conn, remote net.Addr) net.Conn {
	user, inner := net.Pipe()
	var once sync.Once
	done := make(chan struct{})
	shut := func() {
		once.Do(func() {
			close(done)
			_ = ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(2*time.Second))
			_ = ws.Close()
			_ = inner.Close()
		})
	}
	live := func() { _ = ws.SetReadDeadline(time.Now().Add(revReadIdle)) }
	live()
	ws.SetReadLimit(revMsgMax + 1024)
	ws.SetPongHandler(func(string) error { live(); return nil })
	ws.SetPingHandler(func(d string) error {
		live()
		err := ws.WriteControl(websocket.PongMessage, []byte(d), time.Now().Add(5*time.Second))
		if err == websocket.ErrCloseSent {
			return nil
		}
		return err
	})
	go func() {
		defer shut()
		for {
			mt, r, err := ws.NextReader()
			if err != nil {
				return
			}
			live()
			if mt != websocket.BinaryMessage {
				continue
			}
			if _, err := io.Copy(inner, r); err != nil {
				return
			}
		}
	}()
	go func() {
		defer shut()
		buf := make([]byte, revMsgMax)
		for {
			n, err := inner.Read(buf)
			if n > 0 {
				_ = ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if werr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		t := time.NewTicker(revPingEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)) != nil {
					shut()
					return
				}
			}
		}
	}()
	return &wsAddrConn{Conn: user, remote: remote}
}

// revStream yamux 的超时错误不算「临时」，crypto/tls 读超时一次就把连接判死（http.Server
// 劫持 / 中断后台读时会设一个过去的读超时）。换成 os.ErrDeadlineExceeded，跟 TCP 一样。
type revStream struct{ net.Conn }

func (c revStream) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == yamux.ErrTimeout {
		err = os.ErrDeadlineExceeded
	}
	return n, err
}

func (c revStream) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err == yamux.ErrTimeout {
		err = os.ErrDeadlineExceeded
	}
	return n, err
}

func revYamuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.KeepAliveInterval = 25 * time.Second
	c.ConnectionWriteTimeout = 30 * time.Second
	c.MaxStreamWindowSize = 1 << 20
	c.LogOutput = io.Discard
	return c
}

// ---- 主面板：反向会话 ----

type revSess struct {
	sess   *yamux.Session
	remote string
	since  time.Time
}

// revHub 已连上来的子机（按子机证书指纹）。
type revHub struct {
	mu   sync.Mutex
	m    map[string]*revSess
	rc   *replayCache
	lim  *pairLimiter
	thr  revThrottle
	onUp func(fp string)
}

func newRevHub() *revHub {
	return &revHub{m: map[string]*revSess{}, rc: newReplayCache(), lim: newPairLimiter()}
}

func (h *revHub) get(fp string) *revSess {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.m[strings.ToLower(fp)]
	if s != nil && s.sess.IsClosed() {
		delete(h.m, strings.ToLower(fp))
		return nil
	}
	return s
}

func (h *revHub) connected(fp string) bool { return h.get(fp) != nil }

// remote 反向连上来的子机的来源 IP（切直连时默认地址用它）。
func (h *revHub) remote(fp string) string {
	if s := h.get(fp); s != nil {
		return s.remote
	}
	return ""
}

func (h *revHub) put(fp string, s *revSess) {
	fp = strings.ToLower(fp)
	h.mu.Lock()
	old := h.m[fp]
	h.m[fp] = s
	h.mu.Unlock()
	if old != nil {
		_ = old.sess.Close()
	}
	go func() {
		<-s.sess.CloseChan()
		h.mu.Lock()
		if h.m[fp] == s {
			delete(h.m, fp)
		}
		h.mu.Unlock()
	}()
}

// drop 断开一台（删除 VPS / 关掉反向）。
func (h *revHub) drop(fp string) {
	fp = strings.ToLower(fp)
	h.mu.Lock()
	s := h.m[fp]
	delete(h.m, fp)
	h.mu.Unlock()
	if s != nil {
		_ = s.sess.Close()
	}
}

var errRevDown = errors.New("反向未连接")

// open 在会话上开一个流。
func (h *revHub) open(ctx context.Context, fp string) (net.Conn, error) {
	s := h.get(fp)
	if s == nil {
		return nil, errRevDown
	}
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := s.sess.Open()
		ch <- res{c, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, errRevDown
		}
		return revStream{r.c}, nil
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// ---- 主面板：按顺序拨号 ----

var directDialTimeout = 5 * time.Second

// viaState 一台子机最近一次成功走的路径。
type viaState struct {
	mu     sync.Mutex
	active string
}

func (v *viaState) get() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.active
}

func (v *viaState) set(k string) {
	v.mu.Lock()
	v.active = k
	v.mu.Unlock()
}

// pathErr 每条路径各自的失败原因，合起来给人看。
type pathErr struct {
	parts []string
	errs  []error
}

func (p *pathErr) Error() string   { return strings.Join(p.parts, "；") }
func (p *pathErr) Unwrap() []error { return p.errs }

type pathDialer struct {
	e    serverEntry
	cert tls.Certificate
	via  *viaState
	hub  *revHub
}

// order 反向连着就先走反向，否则直连；都配了时互为备用。
func (d *pathDialer) order() []string {
	var out []string
	hasDirect := d.e.Host != "" && d.e.Port > 0
	if d.e.Rev && d.hub != nil && d.hub.connected(d.e.FP) {
		out = append(out, pathRev)
	}
	if hasDirect {
		out = append(out, pathDirect)
	}
	if len(out) == 0 && d.e.Rev {
		out = append(out, pathRev)
	}
	return out
}

func (d *pathDialer) dialOne(ctx context.Context, kind string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, directDialTimeout+5*time.Second)
	defer cancel()
	var raw net.Conn
	var err error
	switch kind {
	case pathDirect:
		dctx, dcancel := context.WithTimeout(ctx, directDialTimeout)
		raw, err = (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext(dctx, "tcp", d.e.addr())
		dcancel()
	case pathRev:
		if d.hub == nil {
			return nil, errRevDown
		}
		raw, err = d.hub.open(ctx, d.e.FP)
	default:
		return nil, errors.New("未知路径")
	}
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, agentTLSConfig(d.e, d.cert))
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tc, nil
}

func (d *pathDialer) DialTLSContext(ctx context.Context, _, _ string) (net.Conn, error) {
	pe := &pathErr{}
	for _, k := range d.order() {
		c, err := d.dialOne(ctx, k)
		if err == nil {
			d.via.set(k)
			return c, nil
		}
		pe.errs = append(pe.errs, err)
		pe.parts = append(pe.parts, pathLabel(k)+" "+describeOneErr(err))
		if ctx.Err() != nil {
			break
		}
	}
	switch len(pe.errs) {
	case 0:
		return nil, errors.New("没有可用的连接方式")
	case 1:
		return nil, pe.errs[0]
	}
	return nil, pe
}

// ---- 主面板：反向入口 /_fo/rev（挂在面板监听最外层，不经登录与 HTTPS 检查：门 + 里层 mTLS 才是认证） ----

func revEndpoint(store *serverStore, next http.Handler) http.Handler {
	up := websocket.Upgrader{
		ReadBufferSize:  revMsgMax,
		WriteBufferSize: revMsgMax,
		CheckOrigin:     func(*http.Request) bool { return true }, // 不是浏览器接口
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != revWSPath || store == nil {
			next.ServeHTTP(w, r)
			return
		}
		ip := remoteHost(r)
		if fromLoopback(r) {
			if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(v) != nil {
				ip = v
			}
		}
		if !websocket.IsWebSocketUpgrade(r) {
			http.NotFound(w, r)
			return
		}
		e, err := store.revAdmit(r.Header, ip)
		if err != nil {
			// 拒绝原因已由 revAdmit 带主机名+指纹短码记日志
			http.NotFound(w, r)
			return
		}
		ws, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		sess, err := yamux.Client(newWSPipe(ws, &net.TCPAddr{IP: net.ParseIP(ip)}), revYamuxConfig())
		if err != nil {
			ws.Close()
			return
		}
		store.rev.put(e.FP, &revSess{sess: sess, remote: ip, since: time.Now()})
		log.Printf("VPS %s 反向连接已建立（%s）", e.Name, ip)
		store.checkAsync(e)
	})
}

// ---- 子机：反向客户端 ----

// revDialTimeout 子机连一个主面板地址的上限（变量：单测调短）。
var revDialTimeout = 15 * time.Second

// revOuterTLS 外层 TLS 不验证书：端到端靠里层 TLS 钉证书，外层可以是自签 / IP / CF。
var revOuterTLS = func() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // 里层 TLS 钉证书
}

// revWSURL 主面板地址 → wss://host[:port]/_fo/rev（http 用 ws）。
func revWSURL(u string) (string, error) {
	pu, err := parseMasterURL(u)
	if err != nil {
		return "", err
	}
	scheme := "wss"
	if pu.Scheme == "http" {
		scheme = "ws"
	}
	return scheme + "://" + pu.Host + revWSPath, nil
}

// revStatus 子机当前的反向连接状态（命令行 status 读 rev.status）。
type revStatus struct {
	URL   string `json:"url,omitempty"`
	Since int64  `json:"since,omitempty"`
	Error string `json:"error,omitempty"`
}

// startRev 子机后台：有主面板地址就一直保持一条反向连接。
func (a *agentServer) startRev() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	go a.revLoop(ctx)
	return cancel
}

var (
	revBackoffMin = time.Second
	revBackoffMax = 30 * time.Second
)

func (a *agentServer) revLoop(ctx context.Context) {
	backoff := revBackoffMin
	for ctx.Err() == nil {
		st, err := a.state()
		if err != nil || !st.paired() || len(st.MasterURLs) == 0 {
			a.setRevStatus(revStatus{})
			sleepCtx(ctx, 3*time.Second)
			continue
		}
		var lastErr string
		for _, u := range st.MasterURLs {
			if ctx.Err() != nil {
				return
			}
			began := time.Now()
			err := a.revOnce(ctx, u, st)
			if err == nil {
				// 连上过：断开后从第一个地址重新开始
				if time.Since(began) > 30*time.Second {
					backoff = revBackoffMin
				}
				lastErr = ""
				break
			}
			lastErr = u + "：" + err.Error()
		}
		if lastErr != "" {
			a.setRevStatus(revStatus{Error: lastErr})
		}
		sleepCtx(ctx, backoff)
		if backoff *= 2; backoff > revBackoffMax {
			backoff = revBackoffMax
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// revOnce 连一个地址；连上后一直接流，直到断开（返回 nil）。连不上返回错误。
func (a *agentServer) revOnce(ctx context.Context, u string, st agentState) error {
	wsu, err := revWSURL(u)
	if err != nil {
		return err
	}
	cert, err := a.certificate()
	if err != nil {
		return err
	}
	hdr, err := signRevGate(*cert, st.MasterFP, st.JoinToken, time.Now())
	if err != nil {
		return err
	}
	if h, _ := hostnameShort(); h != "" {
		hdr.Set(revHdrHost, h)
	}
	hdr.Set("User-Agent", "Mozilla/5.0")
	d := websocket.Dialer{
		Proxy:            http.ProxyFromEnvironment,
		HandshakeTimeout: revDialTimeout,
		TLSClientConfig:  revOuterTLS(),
		ReadBufferSize:   revMsgMax,
		WriteBufferSize:  revMsgMax,
	}
	dctx, dcancel := context.WithTimeout(ctx, revDialTimeout)
	ws, resp, err := d.DialContext(dctx, wsu, hdr)
	dcancel()
	if err != nil {
		if resp != nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				return errors.New("主面板拒绝（未登记或令牌失效）")
			}
			return errors.New("HTTP " + strconv.Itoa(resp.StatusCode))
		}
		return errors.New(describeOneErr(err))
	}
	sess, err := yamux.Server(newWSPipe(ws, nil), revYamuxConfig())
	if err != nil {
		ws.Close()
		return err
	}
	defer sess.Close()
	// 令牌只能用一次：连上即作废
	if st.JoinToken != "" {
		_, _ = a.updateState(func(s *agentState) error { s.JoinToken = ""; return nil })
	}
	a.setRevStatus(revStatus{URL: u, Since: time.Now().Unix()})
	log.Printf("agent: 已反向连接主面板 %s", u)
	// 配置变了（解除配对、换地址）就断开重来
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sess.CloseChan():
				return
			case <-ctx.Done():
				sess.Close()
				return
			case <-t.C:
				cur, err := a.state()
				if err != nil || !cur.paired() || cur.MasterFP != st.MasterFP || strings.Join(cur.MasterURLs, " ") != strings.Join(st.MasterURLs, " ") {
					sess.Close()
					return
				}
			}
		}
	}()
	for {
		c, err := sess.Accept()
		if err != nil {
			log.Printf("agent: 反向连接断开 %s", u)
			a.setRevStatus(revStatus{})
			return nil
		}
		go a.cfInner.push(revStream{c})
	}
}

func hostnameShort() (string, error) {
	h, err := osHostname()
	if err != nil {
		return "", err
	}
	h = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' {
			return r
		}
		return -1
	}, h)
	if len(h) > 32 {
		h = h[:32]
	}
	return h, nil
}

// ---- 子机：里层 TLS 服务（反向流进这里） ----

// chanListener 反向连接的流交给里层 TLS 服务。
type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }
func (l *chanListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}

func (l *chanListener) push(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.done:
		_ = c.Close()
	case <-time.After(10 * time.Second):
		_ = c.Close()
	}
}

// startInner 起里层 TLS 服务（跟直连端口同一套 tlsConfig 与处理器）与反向客户端。
func (a *agentServer) startInner(srv *http.Server) (stop func()) {
	go func() {
		_ = srv.Serve(tls.NewListener(a.cfInner, a.tlsConfig()))
	}()
	stopRev := a.startRev()
	var once sync.Once
	return func() {
		once.Do(func() {
			stopRev()
			_ = a.cfInner.Close()
		})
	}
}
