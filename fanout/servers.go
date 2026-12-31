package main

// 主面板管理多台 VPS：servers.json 记子机（名称、地址、端口、子机证书指纹），
// 主面板自己的客户端证书（master-client.*）用来做 mTLS。浏览器只看得到名称、地址、状态。
// 浏览器请求带 X-Fanout-Server: <id> 时，在本面板的登录/CSRF 检查之后经钉住证书的
// mTLS 原样转给子机。转发集中在 forwardToAgent，第二阶段的 WebSocket 终端也从这里接。

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	serversFile        = "servers.json"
	masterClientCert   = "master-client.crt"
	masterClientKey    = "master-client.key"
	agentMaxResp       = 64 << 20
	proxyTimeout       = 15 * time.Minute
	serverNameMaxRunes = 32
)

// 浏览器 → 子机只带这几个头；cookie、鉴权、来源一类全剥掉。
var forwardReqHeaders = []string{"Content-Type", "Accept"}

// 子机 → 浏览器只回这几个头；安全头由本面板自己加。
var forwardRespHeaders = []string{"Content-Type", "Content-Disposition"}

func copyHeaders(dst, src http.Header, keys []string) {
	for _, k := range keys {
		if v := src.Values(k); len(v) > 0 {
			dst.Del(k)
			for _, x := range v {
				dst.Add(k, x)
			}
		}
	}
}

// streamCopy 边读边写并及时 flush（日志类接口不至于憋到最后），总量有上限。
func streamCopy(w http.ResponseWriter, r io.Reader, limit int64) {
	buf := make([]byte, 32<<10)
	lr := io.LimitReader(r, limit)
	rc := http.NewResponseController(w)
	for {
		n, err := lr.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

// serverEntry 一台子机。
type serverEntry struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	FP    string `json:"fp"`
	Added int64  `json:"added"`
	// Rev 反向连接（v1.7.19）：子机主动连主面板，见 rev.go。跟直连同一配对身份（FP）。
	Rev bool `json:"rev,omitempty"`
}

func (e serverEntry) addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

type serverStatus struct {
	Online bool `json:"online"`
	// PanelDown 子机装了面板（转发模式）但面板没在跑
	PanelDown bool       `json:"panel_down,omitempty"`
	Error     string     `json:"error,omitempty"`
	Info      *agentInfo `json:"info,omitempty"`
	Checked   int64      `json:"checked"`
	// Via 这次走的是 direct（直连）还是 rev（反向）
	Via string `json:"via,omitempty"`
}

// serverStore 子机清单 + 状态缓存 + 每台的 HTTP 客户端。
type serverStore struct {
	dir string

	// opMu 串行化添加 / 修改 / 删除：查重、配对、写盘整段在它里面，
	// 两个标签页同时添加同一台只会成一个（mu 只护内存，不跨网络调用）。
	opMu sync.Mutex

	mu      sync.RWMutex
	list    []serverEntry
	status  map[string]serverStatus
	clients map[string]agentClient
	via     map[string]*viaState // viaMu 护（client() 持 mu 时也要取）
	viaMu   sync.Mutex
	rev     *revHub
	joinMu  sync.Mutex
	local   serverStatus

	// tombs 已删子机指纹墓碑（rev_tombstone.go），tombMu 护
	tombMu sync.Mutex
	tombs  []removedEntry

	// onRemove 删除一台后回调（跨 VPS 用户立刻摘掉这台的入站）
	onRemove func(id string)
	// bg 后台心跳（添加 / 修改后补查一次）；测试等它结束
	bg sync.WaitGroup

	certOnce sync.Once
	cert     tls.Certificate
	certErr  error
}

var servers *serverStore

// 心跳间隔与单次超时（变量：单测里调短）。
var (
	heartbeatInterval = 10 * time.Second
	heartbeatTimeout  = 6 * time.Second
)

func newServerStore(dir string) (*serverStore, error) {
	s := &serverStore{dir: dir, status: map[string]serverStatus{}, clients: map[string]agentClient{}, via: map[string]*viaState{}, rev: newRevHub()}
	b, err := os.ReadFile(filepath.Join(dir, serversFile))
	if err == nil {
		if err := json.Unmarshal(b, &s.list); err != nil {
			return nil, fmt.Errorf("servers.json 损坏: %w", err)
		}
		_ = os.Chmod(filepath.Join(dir, serversFile), 0600)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	s.loadRemovedLocked()
	return s, nil
}

// writeServersFile 落盘（变量：单测里换成会失败的写法）。
var writeServersFile = writeFileAtomic

// commitLocked 先把新清单写盘（临时文件 + rename，0600），成功了才换进内存；
// 写盘失败内存不动，界面不会出现「保存失败但列表里多一台」。调用方持 s.mu。
func (s *serverStore) commitLocked(next []serverEntry) error {
	b, _ := json.MarshalIndent(next, "", "  ")
	if err := writeServersFile(filepath.Join(s.dir, serversFile), b, 0600); err != nil {
		return err
	}
	s.list = next
	return nil
}

// clientCert 主面板客户端证书，首次用到时生成（0600）。
func (s *serverStore) clientCert() (tls.Certificate, error) {
	s.certOnce.Do(func() {
		cp, kp := filepath.Join(s.dir, masterClientCert), filepath.Join(s.dir, masterClientKey)
		c, _, err := loadKeyPairFP(cp, kp)
		if err != nil {
			certPEM, keyPEM, gerr := genSelfSignedPEM("fanout-master", true)
			if gerr != nil {
				s.certErr = gerr
				return
			}
			if err := writeFileAtomic(kp, keyPEM, 0600); err != nil {
				s.certErr = err
				return
			}
			if err := writeFileAtomic(cp, certPEM, 0600); err != nil {
				s.certErr = err
				return
			}
			c, err = tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				s.certErr = err
				return
			}
		}
		s.cert = c
	})
	return s.cert, s.certErr
}

var errFPMismatch = errors.New("子机证书指纹不符")

// agentTLSConfig 只认连接串里那张证书（不走 CA），只用 TLS 1.3，带主面板客户端证书。
func agentTLSConfig(e serverEntry, cert tls.Certificate) *tls.Config {
	want := strings.ToLower(e.FP)
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // 自签证书，由 VerifyConnection 按指纹钉住
		ServerName:         "fanout-agent",
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !eqFP(certFP(cs.PeerCertificates[0].Raw), want) {
				return errFPMismatch
			}
			return nil
		},
	}
}

// newAgentClient 钉住证书的 mTLS 客户端，不跟随跳转，不走环境代理。
func (s *serverStore) newAgentClient(e serverEntry) (*http.Client, error) {
	cert, err := s.clientCert()
	if err != nil {
		return nil, fmt.Errorf("主面板证书不可用: %w", err)
	}
	tr := &http.Transport{
		Proxy: nil,
		// 反向连着走反向，否则直连（rev.go）；里层都是钉证书的 mTLS
		DialTLSContext:        s.dialer(e, cert).DialTLSContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: proxyTimeout,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     false,
		TLSClientConfig:       agentTLSConfig(e, cert),
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// agentClient 缓存的客户端连同它钉的地址与指纹：条目改过就不再复用。
type agentClient struct {
	key string
	c   *http.Client
}

func clientKey(e serverEntry) string {
	return e.addr() + "#" + strings.ToLower(e.FP) + "|" + strconv.FormatBool(e.Rev)
}

// viaOf 一台子机的路径状态（没有就建）。
func (s *serverStore) viaOf(id string) *viaState {
	s.viaMu.Lock()
	defer s.viaMu.Unlock()
	v := s.via[id]
	if v == nil {
		v = &viaState{}
		s.via[id] = v
	}
	return v
}

func (s *serverStore) dialer(e serverEntry, cert tls.Certificate) *pathDialer {
	v := &viaState{}
	if e.ID != "" {
		v = s.viaOf(e.ID)
	}
	return &pathDialer{e: e, cert: cert, via: v, hub: s.rev}
}

// checkTimeout 直连与反向都有时给切换留时间。
func checkTimeout(e serverEntry) time.Duration {
	if e.Rev && e.Host != "" && e.Port > 0 {
		return heartbeatTimeout + directDialTimeout
	}
	return heartbeatTimeout
}

func (s *serverStore) client(e serverEntry) (*http.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.clients[e.ID]; ok && c.key == clientKey(e) {
		return c.c, nil
	}
	c, err := s.newAgentClient(e)
	if err != nil {
		return nil, err
	}
	if old, ok := s.clients[e.ID]; ok {
		old.c.CloseIdleConnections()
	}
	// 只缓存清单里现行的那份（过时的 e 用完即弃）
	if cur, ok := s.findLocked(e.ID); ok && clientKey(cur) == clientKey(e) {
		s.clients[e.ID] = agentClient{key: clientKey(e), c: c}
	}
	return c, nil
}

func (s *serverStore) findLocked(id string) (serverEntry, bool) {
	for _, e := range s.list {
		if e.ID == id {
			return e, true
		}
	}
	return serverEntry{}, false
}

func (s *serverStore) dropClientLocked(id string) {
	if c, ok := s.clients[id]; ok {
		c.c.CloseIdleConnections()
		delete(s.clients, id)
	}
}

// wait 等后台补查结束（测试用）。
func (s *serverStore) wait() { s.bg.Wait() }

func (s *serverStore) checkAsync(e serverEntry) {
	s.bg.Add(1)
	go func() { defer s.bg.Done(); s.check(e) }()
}

func (s *serverStore) get(id string) (serverEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.list {
		if e.ID == id {
			return e, true
		}
	}
	return serverEntry{}, false
}

// statusOf 最近一次心跳结果。
func (s *serverStore) statusOf(id string) serverStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if id == "local" {
		return s.local
	}
	return s.status[id]
}

// agentJSON 向子机发一个 JSON 请求（主面板自己用，不经浏览器）。
func (s *serverStore) agentJSON(ctx context.Context, e serverEntry, method, p string, in, out any) error {
	c, err := s.client(e)
	if err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "https://"+e.addr()+p, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New(describeAgentErr(err))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotFound:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return errAgentOld
	case http.StatusUnauthorized:
		return errors.New("子机拒绝访问")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, agentMaxResp))
	if err != nil {
		return errors.New("读取失败")
	}
	var eb struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &eb) == nil && eb.Error != "" {
		return errors.New(eb.Error)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return errors.New("子机返回格式不对")
		}
	}
	return nil
}

var errAgentOld = errors.New("子机版本过旧，先升级")

// setLocalTerminal 本机终端开关改了，状态缓存立刻跟上（不等下一次心跳）。
func (s *serverStore) setLocalTerminal(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.local.Info != nil {
		in := *s.local.Info
		in.Terminal = &on
		s.local.Info = &in
	}
}

func (s *serverStore) entries() []serverEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]serverEntry(nil), s.list...)
}

// ---- 连接串 ----

// parseConnString 解析 fanout://<token>@<host>:<port>#<sha256-hex>
func parseConnString(raw string) (token, host string, port int, fp string, err error) {
	raw = strings.TrimSpace(raw)
	bad := errors.New("连接串格式错误")
	if !strings.HasPrefix(raw, "fanout://") || len(raw) > 512 {
		return "", "", 0, "", bad
	}
	u, perr := url.Parse(raw)
	if perr != nil || u.User == nil || u.Host == "" {
		return "", "", 0, "", bad
	}
	token = u.User.Username()
	if _, hasPw := u.User.Password(); hasPw || len(token) < 32 || len(token) > 128 {
		return "", "", 0, "", bad
	}
	for _, c := range token {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", "", 0, "", bad
		}
	}
	host = u.Hostname()
	port, perr = strconv.Atoi(u.Port())
	if perr != nil || port < 1 || port > 65535 || !validServerHost(host) {
		return "", "", 0, "", bad
	}
	fp = strings.ToLower(u.Fragment)
	if b, herr := hex.DecodeString(fp); herr != nil || len(b) != 32 {
		return "", "", 0, "", bad
	}
	if u.Path != "" || u.RawQuery != "" {
		return "", "", 0, "", bad
	}
	return token, host, port, fp, nil
}

// validServerHost 地址只能是 IP 或主机名（字母数字 - .）。
func validServerHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// 保留名：「本机」永远指主面板自己，子机不能叫这个。
const localServerName = "本机"

func cleanServerName(n string) string {
	n = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, n))
	if rs := []rune(n); len(rs) > serverNameMaxRunes {
		n = string(rs[:serverNameMaxRunes])
	}
	return n
}

func newServerID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// describeAgentErr 把连接错误说成人话。
func describeAgentErr(err error) string {
	if err == nil {
		return ""
	}
	var pe *pathErr
	if errors.As(err, &pe) {
		return pe.Error()
	}
	return describeOneErr(err)
}

func describeOneErr(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, errFPMismatch):
		return "证书指纹不符"
	case errors.Is(err, errRevDown):
		return "反向未连接"
	case strings.Contains(err.Error(), "no such host"):
		return "域名解析失败"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "超时"
	case strings.Contains(err.Error(), "connection refused"):
		return "离线：端口未开放"
	case strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "remote error"):
		return "握手失败（已被其它面板配对？）"
	}
	return "离线"
}

// pairResult 添加 / 更新连接串的结果。
type pairResult struct {
	Entry   serverEntry
	Updated bool // 连接串对上了已有的那台：原条目就地更新（id、名称、跨 VPS 用户都保留）
}

// nameTakenLocked 名称是否被别的条目占了（含保留名「本机」）。
func (s *serverStore) nameTakenLocked(name, exceptID string) bool {
	if name == localServerName {
		return true
	}
	for _, e := range s.list {
		if e.ID != exceptID && e.Name == name {
			return true
		}
	}
	return false
}

// matchLocked 找跟 fp 或 host:port 撞上的条目；两项分别撞上两台时报冲突。
func (s *serverStore) matchLocked(host string, port int, fp, exceptID string) (serverEntry, bool, error) {
	var byFP, byAddr *serverEntry
	for i := range s.list {
		e := &s.list[i]
		if e.ID == exceptID {
			continue
		}
		if eqFP(strings.ToLower(e.FP), fp) {
			byFP = e
		}
		if e.Host != "" && strings.EqualFold(e.Host, host) && e.Port == port {
			byAddr = e
		}
	}
	switch {
	case byFP != nil && byAddr != nil && byFP.ID != byAddr.ID:
		return serverEntry{}, false, fmt.Errorf("连接串同时对上 %s 和 %s，先删掉一台", byFP.Name, byAddr.Name)
	case byFP != nil:
		return *byFP, true, nil
	case byAddr != nil:
		return *byAddr, true, nil
	}
	return serverEntry{}, false, nil
}

// pairWith 用令牌向子机配对，成功后才写入 servers.json。
// 连接串的证书指纹或地址跟已有的一台对上（子机改了端口、换了 IP、init --force 换了证书），
// 就地更新那一台，不再报「已添加」。
func (s *serverStore) pairWith(ctx context.Context, conn, name string) (pairResult, error) {
	return s.pairInto(ctx, "", conn, name)
}

// repair 给指定的一台换连接串（重新配对），id 与跨 VPS 用户绑定不变。
func (s *serverStore) repair(ctx context.Context, id, conn, name string) (pairResult, error) {
	if id == "" || id == "local" {
		return pairResult{}, errors.New("VPS 不存在")
	}
	return s.pairInto(ctx, id, conn, name)
}

func (s *serverStore) pairInto(ctx context.Context, id, conn, name string) (pairResult, error) {
	token, host, port, fp, err := parseConnString(conn)
	if err != nil {
		return pairResult{}, err
	}
	name = cleanServerName(name)
	s.opMu.Lock()
	defer s.opMu.Unlock()

	s.mu.RLock()
	var e serverEntry
	updated := false
	if id != "" {
		cur, ok := s.findLocked(id)
		if !ok {
			s.mu.RUnlock()
			return pairResult{}, errors.New("VPS 不存在")
		}
		if other, hit, merr := s.matchLocked(host, port, fp, id); merr != nil || hit {
			s.mu.RUnlock()
			if merr != nil {
				return pairResult{}, merr
			}
			return pairResult{}, fmt.Errorf("这个连接串属于 %s", other.Name)
		}
		e, updated = cur, true
	} else {
		cur, hit, merr := s.matchLocked(host, port, fp, "")
		if merr != nil {
			s.mu.RUnlock()
			return pairResult{}, merr
		}
		if hit {
			e, updated = cur, true
		} else {
			e = serverEntry{ID: newServerID(), Added: time.Now().Unix()}
		}
	}
	if name == "" && !updated {
		// 没填名称用地址；同一地址的另一个端口已占了这个名字就加序号
		name = host
		for i := 2; s.nameTakenLocked(name, e.ID); i++ {
			name = fmt.Sprintf("%s-%d", host, i)
		}
	}
	if name != "" {
		if s.nameTakenLocked(name, e.ID) {
			s.mu.RUnlock()
			return pairResult{}, fmt.Errorf("名称 %s 已被占用", name)
		}
		e.Name = name
	}
	s.mu.RUnlock()
	e.Host, e.Port, e.FP = host, port, fp

	c, err := s.newAgentClient(e)
	if err != nil {
		return pairResult{Entry: e}, err
	}
	body, _ := json.Marshal(map[string]string{"token": token})
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+e.addr()+"/api/agent/pair", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		c.CloseIdleConnections()
		return pairResult{Entry: e}, errors.New(describeAgentErr(err))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		c.CloseIdleConnections()
		return pairResult{Entry: e}, errors.New("尝试过多，子机已暂时锁定")
	default:
		c.CloseIdleConnections()
		return pairResult{Entry: e}, errors.New("令牌无效或已被使用")
	}

	s.mu.Lock()
	next := make([]serverEntry, 0, len(s.list)+1)
	replaced := false
	for _, x := range s.list {
		if x.ID == e.ID {
			x, replaced = e, true
		}
		next = append(next, x)
	}
	if !replaced {
		if updated { // 配对期间被删了
			s.mu.Unlock()
			c.CloseIdleConnections()
			return pairResult{Entry: e}, errors.New("VPS 不存在")
		}
		next = append(next, e)
	}
	if err := s.commitLocked(next); err != nil {
		s.mu.Unlock()
		c.CloseIdleConnections()
		return pairResult{Entry: e}, fmt.Errorf("保存失败: %w", err)
	}
	s.dropClientLocked(e.ID)
	s.clients[e.ID] = agentClient{key: clientKey(e), c: c}
	delete(s.status, e.ID)
	s.mu.Unlock()
	s.clearTombstone(e.FP)
	if updated {
		log.Printf("已更新 VPS %s（%s）", e.Name, e.addr())
	} else {
		log.Printf("已添加 VPS %s（%s）", e.Name, e.addr())
	}
	s.checkAsync(e)
	return pairResult{Entry: e, Updated: updated}, nil
}

// edit 改名称 / 地址 / 端口（证书指纹不变；换证书用 repair）。
// validateEdit 只校验不落盘：改 VPS 时先校验名称/地址，再下发 CPU 保护，
// 避免配额已生效才发现重名整单报错。
func (s *serverStore) validateEdit(id, name, host string, port int) error {
	name = cleanServerName(name)
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if name == "" {
		return errors.New("名称不能为空")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	cur, ok := s.findLocked(id)
	if !ok {
		return errors.New("VPS 不存在")
	}
	revOnly := cur.Rev && host == "" && port == 0
	if !revOnly && !validServerHost(host) {
		return errors.New("地址无效")
	}
	if !revOnly && (port < 1 || port > 65535) {
		return errors.New("端口无效")
	}
	if s.nameTakenLocked(name, id) {
		return fmt.Errorf("名称 %s 已被占用", name)
	}
	for _, x := range s.list {
		if !revOnly && x.ID != id && strings.EqualFold(x.Host, host) && x.Port == port {
			return fmt.Errorf("%s 已经是这个地址", x.Name)
		}
	}
	return nil
}

func (s *serverStore) edit(id, name, host string, port int) (serverEntry, error) {
	name = cleanServerName(name)
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if name == "" {
		return serverEntry{}, errors.New("名称不能为空")
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.findLocked(id)
	if !ok {
		return serverEntry{}, errors.New("VPS 不存在")
	}
	revOnly := cur.Rev && host == "" && port == 0 // 只有反向：地址端口可以空着
	if !revOnly && !validServerHost(host) {
		return serverEntry{}, errors.New("地址无效")
	}
	if !revOnly && (port < 1 || port > 65535) {
		return serverEntry{}, errors.New("端口无效")
	}
	if s.nameTakenLocked(name, id) {
		return serverEntry{}, fmt.Errorf("名称 %s 已被占用", name)
	}
	for _, x := range s.list {
		if !revOnly && x.ID != id && strings.EqualFold(x.Host, host) && x.Port == port {
			return serverEntry{}, fmt.Errorf("%s 已经是这个地址", x.Name)
		}
	}
	e := cur
	e.Name, e.Host, e.Port = name, host, port
	next := make([]serverEntry, len(s.list))
	for i, x := range s.list {
		if x.ID == id {
			x = e
		}
		next[i] = x
	}
	if err := s.commitLocked(next); err != nil {
		return cur, fmt.Errorf("保存失败: %w", err)
	}
	if e.addr() != cur.addr() {
		s.dropClientLocked(id)
		delete(s.status, id)
		s.checkAsync(e)
	}
	return e, nil
}

func (s *serverStore) rename(id, name string) error {
	e, ok := s.get(id)
	if !ok {
		return errors.New("VPS 不存在")
	}
	_, err := s.edit(id, name, e.Host, e.Port)
	return err
}

// remove 删掉一台：先写盘再改内存，记已删指纹墓碑，再让子机解除配对
// （换新令牌）。返回 unpair 是否送达：没送到时子机仍信任主面板、旧 agent
// 还会敲反向入口，调用方必须把这件事告诉用户（界面提示在子机上 reset），
// 不能只报「已删除」。墓碑保证旧 agent 敲门被静默丢弃、不占加入窗口。
func (s *serverStore) remove(id string) (bool, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	e, ok := s.findLocked(id)
	if !ok {
		s.mu.Unlock()
		return false, errors.New("VPS 不存在")
	}
	next := make([]serverEntry, 0, len(s.list))
	for _, x := range s.list {
		if x.ID != id {
			next = append(next, x)
		}
	}
	if err := s.commitLocked(next); err != nil {
		s.mu.Unlock()
		return false, fmt.Errorf("保存失败: %w", err)
	}
	c := s.clients[id]
	delete(s.clients, id)
	delete(s.status, id)
	cb := s.onRemove
	s.viaMu.Lock()
	delete(s.via, id)
	s.viaMu.Unlock()
	s.mu.Unlock()
	// 先记墓碑再发 unpair：删除途中旧 agent 敲门也直接丢弃
	s.addTombstone(e.FP, e.Name)
	delivered := false
	// 有可达路径才试：反向连着，或有直连地址。纯反向又没连上时无处可送。
	if s.rev.connected(e.FP) || (e.Host != "" && e.Port > 0) {
		if c.c == nil {
			c.c, _ = s.newAgentClient(e)
		}
		if c.c != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+e.addr()+"/api/agent/unpair", nil)
			if resp, err := c.c.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				delivered = resp.StatusCode == http.StatusOK
			}
			cancel()
			c.c.CloseIdleConnections()
		}
	}
	s.rev.drop(e.FP)
	if cb != nil {
		cb(id)
	}
	if !delivered {
		log.Printf("VPS %s 已删除，但解除配对未送达，子机上线后还会敲门（已记墓碑静默丢弃）", e.Name)
	}
	return delivered, nil
}

// check 取一次 /api/agent/info 更新状态。子机是转发模式而本机面板没在跑时，
// 子机照样回 info 但带 panel_down：此时不算在线（所有操作都会 502）。
func (s *serverStore) check(e serverEntry) serverStatus {
	st := serverStatus{Checked: time.Now().Unix()}
	// 条目已删/已改就不再拨号：删除后凭旧条目信息直连子机会让「删了」
	// 变成假象（子机仍被主面板调用），旧结果也不进状态缓存。
	if cur, ok := s.get(e.ID); !ok || clientKey(cur) != clientKey(e) {
		st.Error = "VPS 不存在"
		return st
	}
	c, err := s.client(e)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), checkTimeout(e))
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+e.addr()+"/api/agent/info", nil)
		var resp *http.Response
		resp, err = c.Do(req)
		if err == nil {
			var in agentInfo
			if resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&in) == nil {
				st.Online, st.Info = true, &in
				if in.PanelDown {
					st.Online, st.PanelDown, st.Error = false, true, "面板未运行"
				}
			} else {
				st.Error = "拒绝访问"
			}
			resp.Body.Close()
		}
	}
	if err != nil {
		st.Error = describeAgentErr(err)
	}
	if st.Online || st.PanelDown {
		st.Via = s.viaOf(e.ID).get()
	}
	s.mu.Lock()
	// 只认清单里现行的那份：探测期间条目被改 / 删了，旧结果作废
	if cur, ok := s.findLocked(e.ID); ok && clientKey(cur) == clientKey(e) {
		s.status[e.ID] = st
	}
	s.mu.Unlock()
	return st
}

func (s *serverStore) has(id string) bool {
	for _, e := range s.list {
		if e.ID == id {
			return true
		}
	}
	return false
}

func (s *serverStore) checkAll() {
	var wg sync.WaitGroup
	for _, e := range s.entries() {
		wg.Add(1)
		go func(e serverEntry) { defer wg.Done(); s.check(e) }(e)
	}
	in := collectAgentInfo()
	s.mu.Lock()
	s.local = serverStatus{Online: true, Info: &in, Checked: time.Now().Unix()}
	s.mu.Unlock()
	wg.Wait()
}

// heartbeat 后台探活：有人开着网页每 10 秒一轮，没人看时 60 秒一轮；
// 网页重新打开时立即补一轮（v1.7.2）。
func (s *serverStore) heartbeat() {
	for {
		s.checkAll()
		last := time.Now()
		for {
			wait := nextHeartbeatInterval() - time.Since(last)
			if wait <= 0 {
				break
			}
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-uiWake: // 网页刚打开：间隔缩回 10 秒，离上一轮已超过就马上探
				t.Stop()
			}
		}
	}
}

// serverView 给浏览器看的一行：不含指纹、令牌（端口给「修改」用）。
type serverView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	Rev  bool   `json:"rev,omitempty"`
	serverStatus
}

func (s *serverStore) views() []serverView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []serverView{{ID: "local", Name: localServerName, serverStatus: s.local}}
	out[0].Online = true
	for _, e := range s.list {
		out = append(out, serverView{ID: e.ID, Name: e.Name, Host: e.Host, Port: e.Port, Rev: e.Rev, serverStatus: s.status[e.ID]})
	}
	sort.SliceStable(out[1:], func(i, j int) bool { return out[1+i].Name < out[1+j].Name })
	return out
}

// ---- 转发 ----

// serverProxy 放在登录检查之内：带 X-Fanout-Server 的 /api/ 请求转给对应子机。
// 面板专属接口（登录、设置、VPS 管理）永远在本机处理。
func serverProxy(store *serverStore, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get("X-Fanout-Server"))
		r.Header.Del("X-Fanout-Server")
		// Cloudflare 凭证只在主面板：凭证列表/状态/读域名选了子机也在本机处理。
		if id == "" || id == "local" || store == nil || panelOnlyPath(r.URL.Path) || masterCFPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		e, ok := store.get(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "VPS 不存在"})
			return
		}
		p, ok := cleanAPIPath(r.URL.Path)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "只能转发 /api/ 接口"})
			return
		}
		if !store.prepareChildForward(w, r, e, p) {
			return
		}
		store.forwardToAgent(w, r, e, p)
	})
}

// forwardToAgent 把一个请求经 mTLS 发给子机并把响应流回浏览器。
func (s *serverStore) forwardToAgent(w http.ResponseWriter, r *http.Request, e serverEntry, p string) {
	c, err := s.client(e)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body = http.MaxBytesReader(w, r.Body, agentMaxBody)
	}
	ctx, cancel := context.WithTimeout(r.Context(), proxyTimeout)
	defer cancel()
	u := url.URL{Scheme: "https", Host: e.addr(), Path: p, RawQuery: r.URL.RawQuery}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求无效"})
		return
	}
	copyHeaders(req.Header, r.Header, forwardReqHeaders)
	resp, err := c.Do(req)
	if err != nil {
		msg := describeAgentErr(err)
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			msg = "请求太大"
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": e.Name + "：" + msg})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": e.Name + "：子机拒绝访问"})
		return
	}
	copyHeaders(w.Header(), resp.Header, forwardRespHeaders)
	w.WriteHeader(resp.StatusCode)
	streamCopy(w, resp.Body, agentMaxResp)
}

// ---- 接口（只在主面板） ----

func registerServerRoutes(mux *http.ServeMux, store *serverStore) {
	mux.HandleFunc("/api/servers", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"servers": store.views()})
	})
	post := func(fn func(c *apiCtx)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c := newAPICtx(w, r)
			if !c.needMethod(http.MethodPost) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			fn(c)
		}
	}
	mux.HandleFunc("/api/servers/sshkeys", post(store.handleSSHKeys))
	registerRevRoutes(mux, store)
	mux.HandleFunc("/api/servers/add", post(func(c *apiCtx) {
		var b struct{ Conn, Name string }
		if !c.decode(&b) {
			return
		}
		res, err := store.pairWith(c.r.Context(), b.Conn, b.Name)
		op := "添加 VPS"
		if res.Updated {
			op = "更新 VPS 连接串"
		}
		recordOp(op, res.Entry.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"id": res.Entry.ID, "name": res.Entry.Name, "updated": res.Updated})
	}))
	mux.HandleFunc("/api/servers/repair", post(func(c *apiCtx) {
		var b struct{ ID, Conn, Name string }
		if !c.decode(&b) {
			return
		}
		res, err := store.repair(c.r.Context(), b.ID, b.Conn, b.Name)
		recordOp("更新 VPS 连接串", res.Entry.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"id": res.Entry.ID, "name": res.Entry.Name, "updated": true})
	}))
	mux.HandleFunc("/api/servers/edit", post(func(c *apiCtx) {
		var b struct {
			ID       string            `json:"id"`
			Name     string            `json:"name"`
			Host     string            `json:"host"`
			Port     int               `json:"port"`
			CPUGuard *cpuGuardSettings `json:"cpu_guard,omitempty"`
		}
		if !c.decode(&b) {
			return
		}
		// 本机：只改 CPU 保护设置（名称/地址不可改）
		if b.ID == "local" {
			if b.CPUGuard != nil {
				if err := setCPUGuard(*b.CPUGuard); err != nil {
					recordOp("修改 VPS CPU 保护", localServerName, err)
					c.fail(http.StatusOK, "%s", err.Error())
					return
				}
			}
			recordOp("修改 VPS CPU 保护", localServerName, nil)
			c.ok(map[string]any{"id": "local", "name": localServerName})
			return
		}
		// CPU 保护先下发子机：应用失败就整单失败、留在弹窗报错，
		// 不先改名再假装保存成功。老 agent 无端点 → 提示升级。
		if err := store.validateEdit(b.ID, b.Name, b.Host, b.Port); err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		if b.CPUGuard != nil {
			e, ok := store.get(b.ID)
			if !ok {
				c.fail(http.StatusOK, "VPS 不存在")
				return
			}
			ctx, cancel := context.WithTimeout(c.r.Context(), 180*time.Second)
			err := store.agentJSON(ctx, e, http.MethodPost, "/api/agent/cpu-guard", b.CPUGuard, nil)
			cancel()
			if err != nil {
				if err == errAgentOld || strings.Contains(err.Error(), "子机不支持此操作") {
					// 老 agent 对 /api/agent/cpu-guard 回 403（panelOnlyPath 拦）
					err = fmt.Errorf("子机版本过旧，没有 CPU 保护设置，先升级子机再改")
				}
				recordOp("修改 VPS CPU 保护", e.Name, err)
				c.fail(http.StatusOK, "%s", err.Error())
				return
			}
		}
		e, err := store.edit(b.ID, b.Name, b.Host, b.Port)
		recordOp("修改 VPS", e.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"id": e.ID, "name": e.Name})
	}))
	// 24h 程序详情按需拉取（不进心跳）：本机读本地聚合，子机经 mTLS 拉。
	mux.HandleFunc("/api/servers/usage-detail", post(func(c *apiCtx) {
		var b struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		}
		if !c.decode(&b) {
			return
		}
		if b.Kind != "cpu" && b.Kind != "mem" {
			c.fail(http.StatusOK, "参数不对")
			return
		}
		if b.ID == "local" {
			c.ok(currentUsageDetail())
			return
		}
		e, ok := store.get(b.ID)
		if !ok {
			c.fail(http.StatusOK, "VPS 不存在")
			return
		}
		var detail usageDetail
		ctx, cancel := context.WithTimeout(c.r.Context(), 15*time.Second)
		err := store.agentJSON(ctx, e, http.MethodGet, "/api/agent/usage-detail", nil, &detail)
		cancel()
		if err != nil {
			if err == errAgentOld || strings.Contains(err.Error(), "子机不支持此操作") {
				err = fmt.Errorf("子机版本过旧，没有程序详情，等待 agent 更新")
			}
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(detail)
	}))
	mux.HandleFunc("/api/servers/rename", post(func(c *apiCtx) {
		var b struct{ ID, Name string }
		if !c.decode(&b) {
			return
		}
		if err := store.rename(b.ID, b.Name); err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(nil)
	}))
	mux.HandleFunc("/api/servers/delete", post(func(c *apiCtx) {
		var b struct{ ID string }
		if !c.decode(&b) {
			return
		}
		e, _ := store.get(b.ID)
		delivered, err := store.remove(b.ID)
		detail := e.Name
		if err == nil && !delivered {
			detail += "（解除配对未送达）"
		}
		recordOp("删除 VPS", detail, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"unpair_delivered": delivered})
	}))
	mux.HandleFunc("/api/servers/test", post(func(c *apiCtx) {
		var b struct{ ID string }
		if !c.decode(&b) {
			return
		}
		e, ok := store.get(b.ID)
		if !ok {
			c.fail(http.StatusOK, "VPS 不存在")
			return
		}
		st := store.check(e)
		c.ok(map[string]any{"online": st.Online, "panel_down": st.PanelDown, "error": st.Error, "info": st.Info})
	}))
}
