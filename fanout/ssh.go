package main

// SSH 客户端（v1.7.21）：VPS 弹窗底部「SSH」按钮 → 已保存的 SSH 机器列表 → 全屏 xterm 里连。
//
// 安全要点：
//   - 密码与自定义私钥用随机 32 字节主密钥（<workdir>/sshhosts.key，0600）AES-256-GCM 加密后
//     存 <workdir>/sshhosts.json（0600）。列表 / 编辑接口只回 has_pass / has_key / key_id，
//     绝不回明文；编辑时密码、私钥留空即保持原值。
//   - 防 SSRF：拨号前先解析目标，回环、私网、链路本地、云元数据地址一律拒绝；
//     net.Dialer 的 Control 回调再核一次真正连到的 IP（防 DNS 重绑定）。
//   - 主机指纹 TOFU：第一次连接放行并记下 ssh.FingerprintSHA256，之后对不上就断开并报错；
//     「重置指纹」用于重装系统后重新信任。
//   - 开连接要先换一次性票据（跟网页终端同一套做法：票据放 WebSocket 子协议里，不进 URL；
//     Origin 必须是本站；票据绑定当前会话与那台机器），每台最多 3 个会话。
//   - 会话断线保留 termDetachGrace（与终端一致），重连带 r.<令牌> 续连。

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

const (
	sshHostsFile     = "sshhosts.json"
	sshMasterKeyFile = "sshhosts.key"
	sshMaxHosts      = 200
	// v1.7.22：可以同时连着多台 VPS，每台也能开几个。总共 6 条、单台 3 条（跟网页终端同量级）。
	sshMaxSessions = 6
	sshMaxPerHost  = 3
	sshTicketTTL   = 60 * time.Second
	sshSubproto    = "fanout-ssh"
	sshDefaultPort = 22
	sshDefaultUser = "root"
)

// 变量：单测里调短 / 放行 127.0.0.1（测试用的 SSH 服务器在本机）。
var (
	sshDialTimeout = 12 * time.Second
	sshLookupIP    = net.LookupIP
	sshAddrOK      = func(ip net.IP) bool { return !sshAddrForbidden(ip) }
)

var (
	errSSRFBlocked = errors.New("目标地址不允许连接（回环 / 私网 / 链路本地 / 云元数据）")
	errSSHNoPass   = errors.New("这台机器没有保存密码")
	errSSHNoKey    = errors.New("没有可用的私钥")
)

// ---- 数据 ----

// sshHost 一台保存的 SSH 机器。PassEnc / KeyEnc 是 AES-256-GCM 密文（base64）。
type sshHost struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Auth    string `json:"auth"` // password | key
	KeyID   string `json:"key_id,omitempty"`
	PassEnc string `json:"pass_enc,omitempty"`
	KeyEnc  string `json:"key_enc,omitempty"`
	HostFP  string `json:"host_fp,omitempty"` // TOFU：首次连接记下的主机密钥指纹
	Added   int64  `json:"added"`
	Used    int64  `json:"used,omitempty"`
}

func (h sshHost) addr() string { return net.JoinHostPort(h.Host, strconv.Itoa(h.Port)) }

// sshHostView 给浏览器看的：只有状态标记，没有明文。
type sshHostView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Auth    string `json:"auth"`
	KeyID   string `json:"key_id,omitempty"`
	KeyName string `json:"key_name,omitempty"`
	HasPass bool   `json:"has_pass"`
	HasKey  bool   `json:"has_key"`
	HostFP  string `json:"host_fp,omitempty"`
	Added   int64  `json:"added"`
	Used    int64  `json:"used,omitempty"`
}

// sshKeyPick 面板「密钥登录」里存着的一把私钥（只是给它选，不含私钥本身）。
type sshKeyPick struct {
	ID     string `json:"id"` // "<server>|<指纹>"
	Server string `json:"server"`
	FP     string `json:"fp"`
	Name   string `json:"name"`
}

type sshStore struct {
	dir string

	opMu sync.Mutex
	mu   sync.RWMutex
	list []sshHost

	keyMu sync.Mutex
	key   []byte
}

func newSSHStore(dir string) (*sshStore, error) {
	s := &sshStore{dir: dir}
	b, err := os.ReadFile(filepath.Join(dir, sshHostsFile))
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &s.list); err != nil {
			return nil, fmt.Errorf("sshhosts.json 损坏: %w", err)
		}
		_ = os.Chmod(filepath.Join(dir, sshHostsFile), 0600)
	case os.IsNotExist(err):
	default:
		return nil, err
	}
	return s, nil
}

// commitLocked 先写盘再换内存：写盘失败列表不动，界面不会「保存失败但列表里多一台」。调用方持 s.mu。
func (s *sshStore) commitLocked(next []sshHost) error {
	if next == nil {
		next = []sshHost{}
	}
	b, _ := json.MarshalIndent(next, "", "  ")
	if err := writeFileAtomic(filepath.Join(s.dir, sshHostsFile), b, 0600); err != nil {
		return err
	}
	s.list = next
	return nil
}

func (s *sshStore) entries() []sshHost {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]sshHost(nil), s.list...)
}

func (s *sshStore) findLocked(id string) (sshHost, bool) {
	for _, h := range s.list {
		if h.ID == id {
			return h, true
		}
	}
	return sshHost{}, false
}

func (s *sshStore) get(id string) (sshHost, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(id)
}

// setHostFP 记下 TOFU 指纹（首次连接时）。
func (s *sshStore) setHostFP(id, fp string) error {
	return s.update(id, func(h *sshHost) error {
		h.HostFP = fp
		return nil
	})
}

func (s *sshStore) touchUsed(id string) {
	_ = s.update(id, func(h *sshHost) error {
		h.Used = time.Now().Unix()
		return nil
	})
}

// update 读-改-写一条。fn 返回错误就不落盘。
func (s *sshStore) update(id string, fn func(h *sshHost) error) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.findLocked(id)
	if !ok {
		return errors.New("这台机器不在列表里")
	}
	next := make([]sshHost, len(s.list))
	for i, h := range s.list {
		if h.ID == id {
			h = cur
			if err := fn(&h); err != nil {
				return err
			}
		}
		next[i] = h
	}
	return s.commitLocked(next)
}

// ---- 主密钥与 AES-256-GCM ----

var sshSealAAD = []byte("fanout-ssh-v1")

// panelMasterKeyMu 是全进程唯一的主密钥文件锁：SSH 保存与 ZeroTrust
// saved Secret 共用同一把 sshhosts.key，必须走同一个函数生成，
// 否则两边各持一把锁并发首创时会各生成一把、后写的覆盖先写的，
// 先加密的数据就解不开了。
var panelMasterKeyMu sync.Mutex

// loadOrCreateMasterKey 读 32 字节主密钥；没有就生成一份（0600）。
// 存量文件权限过宽时顺手收紧到 0600。
func loadOrCreateMasterKey(p string) ([]byte, error) {
	panelMasterKeyMu.Lock()
	defer panelMasterKeyMu.Unlock()
	b, err := os.ReadFile(p)
	switch {
	case err == nil:
		if len(b) != 32 {
			return nil, errors.New("主密钥文件损坏（长度不对）")
		}
		if st, serr := os.Stat(p); serr == nil && st.Mode().Perm() != 0600 {
			_ = os.Chmod(p, 0600)
		}
		return append([]byte(nil), b...), nil
	case !os.IsNotExist(err):
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(p, k, 0600); err != nil {
		return nil, err
	}
	return k, nil
}

// masterKey 取 32 字节主密钥；没有就生成一份（0600）。
func (s *sshStore) masterKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if len(s.key) == 32 {
		return s.key, nil
	}
	k, err := loadOrCreateMasterKey(filepath.Join(s.dir, sshMasterKeyFile))
	if err != nil {
		return nil, err
	}
	s.key = k
	return k, nil
}

// sshSeal 加密一段明文，返回 base64(nonce||密文)。
func sshSeal(key []byte, plain string) (string, error) {
	g, err := sshGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(plain), sshSealAAD)), nil
}

// sshOpen 解密 sshSeal 的结果。
func sshOpen(key []byte, enc string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", errors.New("密文损坏")
	}
	g, err := sshGCM(key)
	if err != nil {
		return "", err
	}
	if len(raw) < g.NonceSize() {
		return "", errors.New("密文损坏")
	}
	out, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], sshSealAAD)
	if err != nil {
		return "", errors.New("解密失败（主密钥换了？）")
	}
	return string(out), nil
}

func sshGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("主密钥长度不对")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ---- 面板密钥登录里的私钥 ----

// panelKeys 列出所有 VPS 的「密钥登录」里存着的私钥（供下拉选用，只给名字与指纹）。
func (s *sshStore) panelKeys(store *serverStore) []sshKeyPick {
	ents, err := os.ReadDir(filepath.Join(s.dir, "sshkeys"))
	if err != nil {
		return []sshKeyPick{}
	}
	out := []sshKeyPick{}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		server := strings.TrimSuffix(e.Name(), ".json")
		sshKeyStoreMu.Lock()
		ks, err := loadSavedSSHKeys(s.dir, server)
		sshKeyStoreMu.Unlock()
		if err != nil {
			continue
		}
		label := server
		if store != nil {
			label = store.serverLabel(server)
		}
		for _, k := range ks {
			out = append(out, sshKeyPick{ID: server + "|" + k.FP, Server: label, FP: k.FP, Name: k.Name})
		}
	}
	return out
}

// findPanelKey 按 "<server>|<指纹>" 取回面板存着的那把私钥；没有 "|" 的老值时按指纹全查。
func (s *sshStore) findPanelKey(id string) (savedSSHKey, error) {
	server, fp := "", id
	if i := strings.IndexByte(id, '|'); i > 0 {
		server, fp = id[:i], id[i+1:]
	}
	if server != "" {
		sshKeyStoreMu.Lock()
		ks, err := loadSavedSSHKeys(s.dir, server)
		sshKeyStoreMu.Unlock()
		if err != nil {
			return savedSSHKey{}, err
		}
		for _, k := range ks {
			if k.FP == fp {
				return k, nil
			}
		}
		return savedSSHKey{}, errors.New("面板里那把私钥已经不在了，重新选一把")
	}
	for _, p := range s.panelKeys(nil) {
		if p.FP != fp {
			continue
		}
		return s.findPanelKey(p.ID)
	}
	return savedSSHKey{}, errors.New("面板里那把私钥已经不在了，重新选一把")
}

// ---- 防 SSRF ----

// sshAddrForbidden 这个 IP 不能连：回环、私网、链路本地、云元数据、CGNAT、未指定、组播。
func sshAddrForbidden(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0: // 0.0.0.0/8
			return true
		case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127: // 100.64.0.0/10 CGNAT
			return true
		}
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast()
}

// sshCheckTarget 拨号前先解析一遍地址，不合法就早点给出人话错误。
func sshCheckTarget(host string) error {
	if strings.TrimSpace(host) == "" {
		return errors.New("主机不能为空")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !sshAddrOK(ip) {
			return errSSRFBlocked
		}
		return nil
	}
	ips, err := sshLookupIP(host)
	if err != nil {
		return errors.New("域名解析失败")
	}
	if len(ips) == 0 {
		return errors.New("域名没有解析结果")
	}
	for _, ip := range ips {
		if sshAddrOK(ip) {
			return nil
		}
	}
	return errSSRFBlocked
}

// sshDial 拨号：Control 回调在真正连接前核对解析到的 IP（防 DNS 重绑定）。
func sshDial(addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: sshDialTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return errSSRFBlocked
			}
			ip := net.ParseIP(strings.Trim(h, "[]"))
			if ip == nil || !sshAddrOK(ip) {
				return errSSRFBlocked
			}
			return nil
		},
	}
	return d.Dial("tcp", addr)
}

// ---- 认证 ----

// sshAuthMethods 音认证方式凑 ssh.AuthMethod（密码 / 私钥）。
func sshAuthMethods(st *sshStore, h sshHost) ([]ssh.AuthMethod, error) {
	switch h.Auth {
	case "password":
		if h.PassEnc == "" {
			return nil, errSSHNoPass
		}
		k, err := st.masterKey()
		if err != nil {
			return nil, err
		}
		pw, err := sshOpen(k, h.PassEnc)
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.Password(pw)}, nil
	case "key":
		var priv []byte
		switch {
		case h.KeyEnc != "":
			k, err := st.masterKey()
			if err != nil {
				return nil, err
			}
			txt, err := sshOpen(k, h.KeyEnc)
			if err != nil {
				return nil, err
			}
			priv = []byte(txt)
		case h.KeyID != "":
			sk, err := st.findPanelKey(h.KeyID)
			if err != nil {
				return nil, err
			}
			priv = []byte(sk.Priv)
		}
		if len(priv) == 0 {
			return nil, errSSHNoKey
		}
		signer, err := ssh.ParsePrivateKey(priv)
		if err != nil {
			if _, ok := err.(*ssh.PassphraseMissingError); ok {
				return nil, errors.New("私钥带口令，暂不支持（先用 ssh-keygen -p 去掉口令）")
			}
			return nil, errors.New("私钥无法解析")
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return nil, errors.New("认证方式不对")
}

// ---- hub：票据与在线会话 ----

// sshPending 一次「已经连上、等浏览器挂进来」的会话。
type sshPending struct {
	sess *sshSess
	exp  time.Time
}

type sshHub struct {
	store *sshStore
	auth  *Auth
	now   func() time.Time

	mu      sync.Mutex
	pending map[string]sshPending
	sess    map[string]*sshSess
	hosts   map[string]int // 每台机器几个活会话（v1.7.22：多台并存，单台上限）
	active  int
}

func newSSHHub(dir string, auth *Auth) (*sshHub, error) {
	st, err := newSSHStore(dir)
	if err != nil {
		return nil, err
	}
	return &sshHub{store: st, auth: auth, now: time.Now,
		pending: map[string]sshPending{}, sess: map[string]*sshSess{}, hosts: map[string]int{}}, nil
}

// putPending 把刚连上的会话挂成待接管（票据 60 秒内有效）。
func (h *sshHub) putPending(tok string, s *sshSess) {
	now := h.now()
	h.mu.Lock()
	var stale []*sshSess
	for k, p := range h.pending {
		if now.After(p.exp) {
			stale = append(stale, p.sess)
			delete(h.pending, k)
		}
	}
	h.pending[tok] = sshPending{sess: s, exp: now.Add(2 * sshTicketTTL)}
	h.mu.Unlock()
	for _, x := range stale {
		x.end("expire")
	}
	// 浏览器一直不来接管：过期就关掉，别把 SSH 连接挂在那里
	time.AfterFunc(2*sshTicketTTL+5*time.Second, func() {
		h.mu.Lock()
		p, ok := h.pending[tok]
		if ok {
			delete(h.pending, tok)
		}
		h.mu.Unlock()
		if ok {
			p.sess.end("expire")
		}
	})
}

// takePending 取走待接管的会话：票据一次性，且只能是签发它的那个登录会话。
func (h *sshHub) takePending(tok, sess string) *sshSess {
	if tok == "" {
		return nil
	}
	h.mu.Lock()
	p, ok := h.pending[tok]
	delete(h.pending, tok)
	h.mu.Unlock()
	if !ok || h.now().After(p.exp) {
		if ok {
			p.sess.end("expire")
		}
		return nil
	}
	if subtle.ConstantTimeCompare(p.sess.owner[:], sha256Sum(sess)[:]) != 1 {
		p.sess.end("expire")
		return nil
	}
	return p.sess
}

func sha256Sum(s string) []byte {
	sum := sha256.Sum256([]byte(s))
	return sum[:]
}

func (h *sshHub) acquire() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active >= sshMaxSessions {
		return false
	}
	h.active++
	return true
}

func (h *sshHub) release() {
	h.mu.Lock()
	if h.active > 0 {
		h.active--
	}
	h.mu.Unlock()
}

// acquireHost 单台机器最多 sshMaxPerHost 条；释放时在 sshSess.end 里调 releaseHost。
func (h *sshHub) acquireHost(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hosts == nil {
		h.hosts = map[string]int{}
	}
	if h.hosts[id] >= sshMaxPerHost {
		return false
	}
	h.hosts[id]++
	return true
}

func (h *sshHub) releaseHost(id string) {
	if id == "" {
		return
	}
	h.mu.Lock()
	if n := h.hosts[id]; n > 1 {
		h.hosts[id] = n - 1
	} else {
		delete(h.hosts, id)
	}
	h.mu.Unlock()
}

func (h *sshHub) put(s *sshSess) {
	h.mu.Lock()
	h.sess[s.token] = s
	h.mu.Unlock()
}

func (h *sshHub) drop(tok string) {
	h.mu.Lock()
	delete(h.sess, tok)
	h.mu.Unlock()
}

func (h *sshHub) lookup(tok, sess string) *sshSess {
	if tok == "" {
		return nil
	}
	own := sha256.Sum256([]byte(sess))
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sess[tok]
	if s == nil || !s.live() || subtle.ConstantTimeCompare(s.owner[:], own[:]) != 1 {
		return nil
	}
	return s
}

// lookupAny 文件管理用：已挂上浏览器的会话，或者刚连上、还没被终端接管的（pending）都算。
// 反正都要过同一个登录会话的令牌校验。
func (h *sshHub) lookupAny(tok, sess string) *sshSess {
	if s := h.lookup(tok, sess); s != nil {
		return s
	}
	if tok == "" {
		return nil
	}
	h.mu.Lock()
	p, ok := h.pending[tok]
	h.mu.Unlock()
	if !ok || !p.sess.live() {
		return nil
	}
	if subtle.ConstantTimeCompare(p.sess.owner[:], sha256Sum(sess)) != 1 {
		return nil
	}
	return p.sess
}

// ---- 拨号（TOFU 在这里） ----

// hostKeyCB 主机指纹 TOFU：第一次记下，之后变了就拒绝。
func (h *sshHub) hostKeyCB(rec *sshHost) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if rec.HostFP == "" {
			if err := h.store.setHostFP(rec.ID, fp); err != nil {
				return fmt.Errorf("记录主机指纹失败: %w", err)
			}
			rec.HostFP = fp
			recordOp("SSH 记录主机指纹", rec.Name+" "+fp, nil)
			log.Printf("SSH 首次连接，记下主机指纹：%s %s", rec.Name, fp)
			return nil
		}
		if fp != rec.HostFP {
			return fmt.Errorf("主机指纹已变化（可能被中间人劫持）：原 %s，现 %s。确认是重装了系统后，在编辑里点「重置指纹」再连", rec.HostFP, fp)
		}
		return nil
	}
}

// dial 连一台机器并开一个 PTY 会话。
func (h *sshHub) dial(rec sshHost, cols, rows int) (*ssh.Client, *ssh.Session, io.WriteCloser, io.Reader, error) {
	if err := sshCheckTarget(rec.Host); err != nil {
		return nil, nil, nil, nil, err
	}
	methods, err := sshAuthMethods(h.store, rec)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cfg := &ssh.ClientConfig{
		User:            rec.User,
		Auth:            methods,
		HostKeyCallback: h.hostKeyCB(&rec),
		Timeout:         sshDialTimeout,
	}
	conn, err := sshDial(rec.addr())
	if err != nil {
		if errors.Is(err, errSSRFBlocked) {
			return nil, nil, nil, nil, errSSRFBlocked
		}
		return nil, nil, nil, nil, fmt.Errorf("连接失败: %s", sshDialErrText(err))
	}
	_ = conn.SetDeadline(time.Now().Add(sshDialTimeout + 5*time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, rec.addr(), cfg)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, nil, fmt.Errorf("%s", sshHandshakeErrText(err))
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, nil, nil, nil, fmt.Errorf("开会话失败: %s", sshDialErrText(err))
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, nil, nil, fmt.Errorf("申请 PTY 失败: %s", sshDialErrText(err))
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, nil, nil, errors.New("建立输入管道失败")
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, nil, nil, errors.New("建立输出管道失败")
	}
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, nil, nil, fmt.Errorf("启动 shell 失败: %s", sshDialErrText(err))
	}
	h.store.touchUsed(rec.ID)
	return client, sess, stdin, stdout, nil
}

func sshDialErrText(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, errSSRFBlocked):
		return errSSRFBlocked.Error()
	case errors.Is(err, context.DeadlineExceeded):
		return "超时"
	case errors.As(err, &ne) && ne.Timeout():
		return "超时"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "端口未开放"
	case strings.Contains(s, "no such host"):
		return "域名解析失败"
	case strings.Contains(s, "network is unreachable"):
		return "网络不可达"
	case strings.Contains(s, "connection reset"):
		return "连接被重置"
	}
	return s
}

// sshHandshakeErrText 握手阶段的错误：认证失败、指纹不对这些要说得清楚。
func sshHandshakeErrText(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "unable to authenticate"), strings.Contains(s, "no supported methods remain"):
		return "认证失败：用户名、密码或私钥不对"
	case strings.Contains(s, "主机指纹"), strings.Contains(s, "host key"):
		return s
	case strings.Contains(s, "handshake failed"):
		return "握手失败：对方可能不是 SSH 服务"
	}
	return sshDialErrText(err)
}

// ---- WebSocket 会话 ----

var sshUpgrader = websocket.Upgrader{
	Subprotocols:    []string{sshSubproto},
	ReadBufferSize:  8 << 10,
	WriteBufferSize: 32 << 10,
	CheckOrigin:     func(*http.Request) bool { return true },
}

// sshSess 一条 SSH 终端会话：断线保留 termDetachGrace，重连带令牌续连（与网页终端一致）。
type sshSess struct {
	token  string
	owner  [32]byte
	hub    *sshHub
	name   string
	hostID string // v1.7.22：哪台机器（标签条 / 「已连接」/ 单台上限）
	ip     string
	start  time.Time
	endc   chan struct{}

	client  *ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser
	out     io.Reader

	mu    sync.Mutex
	ring  termRing
	cur   *wsWriter
	idle  *time.Timer
	grace *time.Timer
	ended bool
	why   string
	rows  int
	cols  int
}

func (s *sshSess) live() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.ended
}

func (s *sshSess) run() { go s.readLoop() }

func (s *sshSess) readLoop() {
	buf := make([]byte, 32<<10)
	for {
		n, err := s.out.Read(buf)
		if n > 0 {
			s.mu.Lock()
			s.ring.write(buf[:n])
			w := s.cur
			s.mu.Unlock()
			if w != nil && w.send(websocket.BinaryMessage, buf[:n]) != nil {
				_ = w.c.Close()
			}
		}
		if err != nil {
			s.end("exit")
			return
		}
	}
}

func (s *sshSess) attach(w *wsWriter, cols, rows int) bool {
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
	s.resize(cols, rows, true)
	return true
}

func (s *sshSess) detach(w *wsWriter) {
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
	s.grace = time.AfterFunc(termDetachGrace, func() { s.end("grace") })
	s.mu.Unlock()
	log.Printf("SSH 断线，保留 %v：%s", termDetachGrace, s.name)
}

func (s *sshSess) idleFire() {
	s.mu.Lock()
	on := s.cur != nil
	s.mu.Unlock()
	if on {
		s.end("idle")
	}
}

func (s *sshSess) touch() {
	s.mu.Lock()
	if s.idle != nil {
		s.idle.Reset(termIdleTimeout)
	}
	s.mu.Unlock()
}

func (s *sshSess) resize(cols, rows int, force bool) {
	if cols < 2 || rows < 2 || cols > 1000 || rows > 1000 {
		return
	}
	s.mu.Lock()
	s.cols, s.rows = cols, rows
	sess := s.session
	s.mu.Unlock()
	if sess == nil {
		return
	}
	_ = sess.WindowChange(rows, cols)
	if force && rows > 3 {
		// 尺寸没变远端不会重画全屏程序：补一个很小的尺寸抖动再改回来
		_ = sess.WindowChange(rows-1, cols)
		_ = sess.WindowChange(rows, cols)
	}
}

// end 结束会话：关 SSH 连接，通知挂着的连接。只执行一次。
func (s *sshSess) end(why string) {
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
	sess, cli, in := s.session, s.client, s.stdin
	s.session, s.client, s.stdin = nil, nil, nil
	s.mu.Unlock()
	if in != nil {
		_ = in.Close()
	}
	if sess != nil {
		_ = sess.Close()
	}
	if cli != nil {
		_ = cli.Close()
	}
	s.hub.drop(s.token)
	s.hub.release()
	s.hub.releaseHost(s.hostID)
	close(s.endc)
	dur := time.Since(s.start).Round(time.Second)
	recordOp("SSH 会话关闭", fmt.Sprintf("%s %s %v（%s）", s.name, s.ip, dur, why), nil)
	log.Printf("SSH 会话关闭：%s，%s，%v（%s）", s.name, s.ip, dur, why)
	if w != nil {
		switch why {
		case "idle":
			w.closeWith(termCtl{T: "idle"})
		default:
			w.closeWith(termCtl{T: "exit"})
		}
	}
}

// serve 把一条 WebSocket 挂上会话，读到断开为止。
func (s *sshSess) serve(ws *websocket.Conn, cols, rows int) {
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
			s.mu.Lock()
			in := s.stdin
			s.mu.Unlock()
			if in != nil {
				if _, werr := in.Write(data); werr != nil {
					go s.end("exit")
				}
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

// ---- HTTP ----

func registerSSHRoutes(mux *http.ServeMux, h *sshHub) {
	post := func(fn func(c *apiCtx)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c := newAPICtx(w, r)
			if !c.needMethod(http.MethodPost) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
			fn(c)
		}
	}
	// GET /api/ssh → 机器列表 + 面板里可选的私钥
	mux.HandleFunc("/api/ssh", func(w http.ResponseWriter, r *http.Request) {
		c := newAPICtx(w, r)
		hosts := []sshHostView{}
		for _, e := range h.store.entries() {
			v := sshHostView{ID: e.ID, Name: e.Name, Host: e.Host, Port: e.Port, User: e.User,
				Auth: e.Auth, KeyID: e.KeyID, HasPass: e.PassEnc != "", HasKey: e.KeyEnc != "" || e.KeyID != "",
				HostFP: e.HostFP, Added: e.Added, Used: e.Used}
			if e.KeyID != "" {
				if sk, err := h.store.findPanelKey(e.KeyID); err == nil {
					v.KeyName = sk.Name
				}
			}
			hosts = append(hosts, v)
		}
		c.ok(map[string]any{"hosts": hosts, "keys": h.store.panelKeys(servers)})
	})

	// POST /api/ssh/save  新增 / 修改（密码、私钥留空即保持原值）
	mux.HandleFunc("/api/ssh/save", post(func(c *apiCtx) {
		var in sshHostInput
		if !c.decode(&in) {
			return
		}
		v, err := h.store.save(in)
		op := "添加 SSH 机器"
		if in.ID != "" {
			op = "修改 SSH 机器"
		}
		recordOp(op, v.Name+" "+net.JoinHostPort(v.Host, strconv.Itoa(v.Port)), err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"host": v})
	}))

	mux.HandleFunc("/api/ssh/delete", post(func(c *apiCtx) {
		var in struct {
			ID string `json:"id"`
		}
		if !c.decode(&in) {
			return
		}
		e, _ := h.store.get(in.ID)
		err := h.store.remove(in.ID)
		recordOp("删除 SSH 机器", e.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(nil)
	}))

	// 重装系统后主机指纹变了：确认后清掉，下次连接重新 TOFU。
	mux.HandleFunc("/api/ssh/resetfp", post(func(c *apiCtx) {
		var in struct {
			ID string `json:"id"`
		}
		if !c.decode(&in) {
			return
		}
		e, ok := h.store.get(in.ID)
		if !ok {
			c.fail(http.StatusOK, "这台机器不在列表里")
			return
		}
		err := h.store.setHostFP(in.ID, "")
		recordOp("重置 SSH 主机指纹", e.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(nil)
	}))

	mux.HandleFunc("/api/ssh/ticket", post(func(c *apiCtx) {
		sess, ok := browserSession(c.r)
		if !ok {
			c.fail(http.StatusForbidden, "只能在网页上开 SSH")
			return
		}
		var in struct {
			ID string `json:"id"`
		}
		if !c.decode(&in) {
			return
		}
		rec, ok := h.store.get(in.ID)
		if !ok {
			c.fail(http.StatusOK, "这台机器不在列表里")
			return
		}
		if err := sshCheckTarget(rec.Host); err != nil {
			c.fail(http.StatusOK, "%s", sshDialErrText(err))
			return
		}
		if !h.acquire() {
			c.fail(http.StatusForbidden, "同时最多 %d 个 SSH 会话", sshMaxSessions)
			return
		}
		if !h.acquireHost(rec.ID) {
			h.release()
			c.fail(http.StatusForbidden, "这台机器最多 %d 个会话", sshMaxPerHost)
			return
		}
		// 先在这里连上：连不上的原因（认证失败、指纹变了、超时）直接回给界面
		client, ss, stdin, stdout, err := h.dial(rec, 24, 80)
		if err != nil {
			h.release()
			h.releaseHost(rec.ID)
			recordOp("SSH 连接失败", rec.Name+" "+rec.addr(), err)
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		tok, err := randomToken(32)
		if err != nil {
			_ = ss.Close()
			_ = client.Close()
			h.release()
			h.releaseHost(rec.ID)
			c.fail(http.StatusInternalServerError, "生成票据失败")
			return
		}
		sc := &sshSess{token: tok, owner: sha256.Sum256([]byte(sess)), hub: h, name: rec.Name,
			hostID: rec.ID, ip: h.auth.clientIP(c.r), start: time.Now(), endc: make(chan struct{}),
			client: client, session: ss, stdin: stdin, out: stdout}
		h.putPending(tok, sc)
		sc.run() // 先读起来：登录横幅先进环形缓冲，浏览器挂上来时回放
		recordOp("SSH 连接", rec.Name+" "+rec.addr()+" "+sc.ip, nil)
		log.Printf("SSH 连接：%s（%s），来自 %s", rec.Name, rec.addr(), sc.ip)
		c.ok(map[string]any{"ticket": tok, "ttl": int(sshTicketTTL.Seconds()), "name": rec.Name, "host_fp": rec.HostFP})
	}))

	mux.HandleFunc("/api/ssh/ws", h.handleWS)
	mux.HandleFunc("/api/ssh/files/", h.handleFiles)
}

// sshWSSub 从子协议里取 t.<票据> / r.<续连令牌>。
func sshWSSub(r *http.Request, prefix string) string {
	for _, p := range websocket.Subprotocols(r) {
		if strings.HasPrefix(p, prefix) {
			return p[len(prefix):]
		}
	}
	return ""
}

func (h *sshHub) handleWS(w http.ResponseWriter, r *http.Request) {
	sess, ok := browserSession(r)
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只能在网页上开 SSH"})
		return
	}
	if r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "需要 WebSocket"})
		return
	}
	if o := r.Header.Get("Origin"); o == "" || !h.auth.originIsHost(r, o) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "跨站请求被拒绝"})
		return
	}
	cols, rows := sshTermSize(r)
	// 续连：令牌对不上、会话已结束，回 {"t":"gone"}
	if tok := sshWSSub(r, "r."); tok != "" {
		ws, err := sshUpgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		_ = ws.NetConn().SetDeadline(time.Time{})
		ws.SetReadLimit(termMaxMsg)
		s := h.lookup(tok, sess)
		if s == nil {
			(&wsWriter{c: ws}).closeWith(termCtl{T: "gone"})
			return
		}
		s.serve(ws, cols, rows)
		return
	}
	tk := sshWSSub(r, "t.")
	sc := h.takePending(tk, sess)
	if sc == nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "票据无效或已过期"})
		return
	}
	ws, err := sshUpgrader.Upgrade(w, r, nil)
	if err != nil {
		sc.end("ws")
		return
	}
	_ = ws.NetConn().SetDeadline(time.Time{})
	ws.SetReadLimit(termMaxMsg)
	h.put(sc) // 登记后可续连
	_ = ws.WriteMessage(websocket.TextMessage, ctlJSON(termCtl{T: "sess", ID: sc.token}))
	sc.serve(ws, cols, rows)
}

// sshTermSize 与终端同一套：cols 80、rows 24 兜底。
func sshTermSize(r *http.Request) (int, int) {
	cols, rows := termSize(r.URL.Query())
	return int(cols), int(rows)
}

// ---- 保存 ----

// sshHostInput 新增 / 修改一台机器。密码、私钥留空 = 不改；给了清的标记才清掉。
type sshHostInput struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	Auth      string `json:"auth"`
	KeyID     string `json:"key_id"`
	Password  string `json:"password"`
	KeyText   string `json:"key_text"`
	ClearPass bool   `json:"clear_pass,omitempty"`
	ClearKey  bool   `json:"clear_key,omitempty"`
}

func sshUserOK(u string) bool {
	if u == "" || len(u) > 32 {
		return false
	}
	for _, c := range u {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// save 新增或修改一台。返回给界面的视图（不含明文）。
func (s *sshStore) save(in sshHostInput) (sshHostView, error) {
	in.Name = cleanServerName(in.Name)
	in.Host = strings.Trim(strings.TrimSpace(in.Host), "[]")
	in.User = strings.TrimSpace(in.User)
	if in.User == "" {
		in.User = sshDefaultUser
	}
	if in.Port == 0 {
		in.Port = sshDefaultPort
	}
	if in.Auth == "" {
		in.Auth = "password"
	}
	if in.Auth != "password" && in.Auth != "key" {
		return sshHostView{}, errors.New("认证方式只能是密码或私钥")
	}
	if !validServerHost(in.Host) {
		return sshHostView{}, errors.New("主机地址无效")
	}
	if in.Port < 1 || in.Port > 65535 {
		return sshHostView{}, errors.New("端口无效")
	}
	if !sshUserOK(in.User) {
		return sshHostView{}, errors.New("用户名只能是字母、数字和 . _ -（最多 32 位）")
	}
	if in.Name == "" {
		in.Name = in.Host
	}
	// 私钥先验一遍：粘贴错了当场说，不要等到连接时才报
	var keyEnc string
	if in.KeyText != "" {
		blob := []byte(strings.TrimSpace(in.KeyText) + "\n")
		if _, err := ssh.ParsePrivateKey(blob); err != nil {
			if _, ok := err.(*ssh.PassphraseMissingError); ok {
				return sshHostView{}, errors.New("私钥带口令，暂不支持（先用 ssh-keygen -p 去掉口令）")
			}
			return sshHostView{}, errors.New("私钥格式不对（要 OpenSSH 私钥，以 -----BEGIN OPENSSH PRIVATE KEY----- 开头）")
		}
		var err error
		k, err := s.masterKey()
		if err != nil {
			return sshHostView{}, err
		}
		if keyEnc, err = sshSeal(k, string(blob)); err != nil {
			return sshHostView{}, err
		}
	}
	var passEnc string
	if in.Password != "" {
		k, err := s.masterKey()
		if err != nil {
			return sshHostView{}, err
		}
		if passEnc, err = sshSeal(k, in.Password); err != nil {
			return sshHostView{}, err
		}
	}

	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	var cur sshHost
	updated := false
	if in.ID != "" {
		h, ok := s.findLocked(in.ID)
		if !ok {
			return sshHostView{}, errors.New("这台机器不在列表里")
		}
		cur, updated = h, true
	} else {
		if len(s.list) >= sshMaxHosts {
			return sshHostView{}, fmt.Errorf("最多保存 %d 台", sshMaxHosts)
		}
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		cur = sshHost{ID: hex.EncodeToString(b), Added: time.Now().Unix()}
	}
	for _, h := range s.list {
		if h.ID != cur.ID && strings.EqualFold(h.Host, in.Host) && h.Port == in.Port && h.User == in.User {
			return sshHostView{}, fmt.Errorf("%s 已经有同一地址、同一用户的一条了", h.Name)
		}
	}

	cur.Name, cur.Host, cur.Port, cur.User, cur.Auth = in.Name, in.Host, in.Port, in.User, in.Auth
	if in.ClearPass {
		cur.PassEnc = ""
	}
	if in.ClearKey {
		cur.KeyEnc, cur.KeyID = "", ""
	}
	if passEnc != "" {
		cur.PassEnc = passEnc
	}
	if keyEnc != "" {
		cur.KeyEnc, cur.KeyID = keyEnc, ""
	}
	if in.KeyID != "" && keyEnc == "" {
		// 选了面板里存着的私钥：先用一遍确认还在，免得存下一个连不上的配置
		if _, err := s.findPanelKey(in.KeyID); err != nil {
			return sshHostView{}, err
		}
		cur.KeyID, cur.KeyEnc = in.KeyID, ""
	}
	switch cur.Auth {
	case "password":
		if cur.PassEnc == "" {
			return sshHostView{}, errors.New("密码认证要填密码")
		}
	case "key":
		if cur.KeyID == "" && cur.KeyEnc == "" {
			return sshHostView{}, errors.New("私钥认证要选一把面板里的私钥或粘贴私钥")
		}
	}
	if !updated {
		cur.Added = time.Now().Unix()
	}

	next := make([]sshHost, 0, len(s.list)+1)
	replaced := false
	for _, h := range s.list {
		if h.ID == cur.ID {
			h, replaced = cur, true
		}
		next = append(next, h)
	}
	if !replaced {
		next = append(next, cur)
	}
	if err := s.commitLocked(next); err != nil {
		return sshHostView{}, fmt.Errorf("保存失败: %w", err)
	}
	v := sshHostView{ID: cur.ID, Name: cur.Name, Host: cur.Host, Port: cur.Port, User: cur.User,
		Auth: cur.Auth, KeyID: cur.KeyID, HasPass: cur.PassEnc != "", HasKey: cur.KeyEnc != "" || cur.KeyID != "",
		HostFP: cur.HostFP, Added: cur.Added, Used: cur.Used}
	if cur.KeyID != "" {
		if sk, err := s.findPanelKey(cur.KeyID); err == nil {
			v.KeyName = sk.Name
		}
	}
	return v, nil
}

func (s *sshStore) remove(id string) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make([]sshHost, 0, len(s.list))
	found := false
	for _, h := range s.list {
		if h.ID == id {
			found = true
			continue
		}
		next = append(next, h)
	}
	if !found {
		return errors.New("这台机器不在列表里")
	}
	return s.commitLocked(next)
}
