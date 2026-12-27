package main

// 主面板侧反向连接：一次性加入令牌、生成子机一行命令、登记新子机、直连子机切到反向。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	joinFile   = "join.json"
	joinTTL    = time.Hour
	installURL = "https://raw.githubusercontent.com/hyp3699/sssssssssssiiii/main/fanout/install.sh"
)

type joinTok struct {
	Token string `json:"token"`
	Exp   int64  `json:"exp"`
}

// joinNow 单测里换。
var joinNow = time.Now

func (s *serverStore) loadJoinsLocked() []joinTok {
	var list []joinTok
	if b, err := os.ReadFile(filepath.Join(s.dir, joinFile)); err == nil {
		_ = json.Unmarshal(b, &list)
	}
	now := joinNow().Unix()
	out := list[:0]
	for _, t := range list {
		if t.Exp > now {
			out = append(out, t)
		}
	}
	return out
}

func (s *serverStore) saveJoinsLocked(list []joinTok) error {
	b, _ := json.Marshal(list)
	return writeFileAtomic(filepath.Join(s.dir, joinFile), b, 0600)
}

// newJoin 生成加入串；之前没用掉的令牌全部作废（「重新生成」）。
func (s *serverStore) newJoin(urls []string) (string, time.Time, error) {
	urls, err := cleanMasterURLs(urls)
	if err != nil {
		return "", time.Time{}, err
	}
	cert, err := s.clientCert()
	if err != nil {
		return "", time.Time{}, err
	}
	tok, err := newAgentToken()
	if err != nil {
		return "", time.Time{}, err
	}
	exp := joinNow().Add(joinTTL)
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	if err := s.saveJoinsLocked([]joinTok{{Token: tok, Exp: exp.Unix()}}); err != nil {
		return "", time.Time{}, fmt.Errorf("保存失败: %w", err)
	}
	return encodeJoin(joinInfo{Token: tok, FP: certFP(cert.Certificate[0]), URLs: urls}), exp, nil
}

// consumeJoin 门里带的 HMAC 对上哪个令牌就用掉它。
func (s *serverStore) consumeJoin(g revGate) bool {
	if len(g.mac) == 0 {
		return false
	}
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	list := s.loadJoinsLocked()
	for i, t := range list {
		if g.joinOK(t.Token) {
			list = append(list[:i], list[i+1:]...)
			_ = s.saveJoinsLocked(list)
			return true
		}
	}
	return false
}

func joinCommand(join string) string {
	return "bash <(curl -fsSL " + installURL + ") --join '" + join + "'"
}

var errRevLocked = errors.New("locked")

// errRevThrottled 反向敲门超过宽松节流桶（只节流，不锁定）。
var errRevThrottled = errors.New("throttled")

const (
	revThrottlePerIP  = 30  // 每来源 IP 每分钟
	revThrottleGlobal = 300 // 全局每分钟
)

// revThrottle 反向配对敲门的宽松节流：固定 1 分钟窗口计数，到窗口
// 重置，不留锁定状态。只计「未登记、无有效令牌」的敲门。
type revThrottle struct {
	mu      sync.Mutex
	window  time.Time
	global  int
	perIP   map[string]int
	dropped int
}

func (t *revThrottle) allow(ip string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.perIP == nil || now.Sub(t.window) >= time.Minute || now.Before(t.window) {
		if t.dropped > 0 {
			log.Printf("反向连接敲门节流：上一分钟静默丢弃 %d 次", t.dropped)
		}
		t.window = now
		t.global = 0
		t.perIP = map[string]int{}
		t.dropped = 0
	}
	if t.global >= revThrottleGlobal || t.perIP[ip] >= revThrottlePerIP {
		t.dropped++
		return false
	}
	t.global++
	t.perIP[ip]++
	return true
}

// revAdmit 反向连接的门：签名对、子机已登记（同一配对身份）就放行；新子机要用加入令牌。
// 失败按身份计数（签名验过的指纹；签名没验过只能按来源 IP，认领的指纹不可信）：
// 同一身份 10 分钟 5 次只锁它自己 30 分钟，不进全局桶——经 CDN 轮换 IP 的
// 未知/已删 agent 敲门不能再锁住带有效令牌的新加入。已登记子机不受锁定影响。
// 已删指纹（墓碑）无令牌敲门直接静默丢弃，不计失败。
func (s *serverStore) revAdmit(h http.Header, ip string) (serverEntry, error) {
	cert, err := s.clientCert()
	if err != nil {
		return serverEntry{}, err
	}
	host := cleanServerName(h.Get(revHdrHost))
	g, gerr := verifyRevGate(h, certFP(cert.Certificate[0]), time.Now(), s.rev.rc)
	if gerr == nil {
		if e, ok := s.byFP(g.FP); ok {
			// 已登记的子机执行了加入命令（直连切反向、老子机升级）：令牌顺手作废，不留着 1 小时
			if len(g.mac) > 0 {
				s.consumeJoin(g)
			}
			if !e.Rev {
				// 子机自己 join 过来（同一身份）：记成反向
				e, _ = s.updateEntry(e.ID, func(x *serverEntry) error { x.Rev = true; return nil })
			}
			return e, nil
		}
		if len(g.mac) == 0 && s.isTombstoned(g.FP) {
			// 已删子机的旧 agent 还在敲：静默丢弃，不计失败、不占加入窗口。
			// 带令牌的走下面正常加入（合法重加入清墓碑）。
			agentLogDenied(fmt.Sprintf("反向连接拒绝（已删除子机）%s 主机 %s 指纹 %s", ip, host, shortFP(g.FP)))
			return serverEntry{}, errRevGate
		}
	}
	key := "ip:" + ip
	if gerr == nil {
		key = "fp:" + strings.ToLower(g.FP)
	}
	// 带有效令牌直接放行，不看身份锁：子机拿过期令牌反复敲会把自己锁住，
	// 用户重新生成命令后新令牌必须能立刻进来。令牌 256 位随机、只发 HMAC，
	// 猜中才放行，错误令牌照常计数锁身份，防爆破口径不变。
	if gerr == nil && len(g.mac) > 0 && s.consumeJoin(g) {
		s.rev.lim.clearKey(key)
		return s.addRevEntry(g.FP, host)
	}
	// 宽松节流（v1.9.9）：未登记、无有效令牌的敲门按来源 IP 与全局
	// 各一个分钟桶，超了静默丢弃——只节流不锁定、不计失败、不记逐条
	// 日志（每次换自签证书就是新身份，身份锁拦不住刷日志/验签开销）。
	// 已登记子机与带有效令牌的加入在上面就放行了，不受影响。
	if !s.rev.thr.allow(ip, s.rev.lim.now()) {
		return serverEntry{}, errRevThrottled
	}
	if !s.rev.lim.allowedKey(key) {
		agentLogDenied(fmt.Sprintf("反向连接拒绝（尝试过多）%s 主机 %s 指纹 %s", ip, host, shortFP(g.FP)))
		return serverEntry{}, errRevLocked
	}
	s.rev.lim.failKey(key)
	if gerr == nil && len(g.mac) > 0 {
		log.Printf("反向加入失败（令牌无效或过期）来自 %s 主机 %s 指纹 %s", ip, host, shortFP(g.FP))
	} else {
		agentLogDenied(fmt.Sprintf("反向连接拒绝 %s 主机 %s 指纹 %s", ip, host, shortFP(g.FP)))
	}
	return serverEntry{}, errRevGate
}

func (s *serverStore) byFP(fp string) (serverEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.list {
		if eqFP(strings.ToLower(e.FP), strings.ToLower(fp)) {
			return e, true
		}
	}
	return serverEntry{}, false
}

// addRevEntry 登记一台新反向子机，名称用它的主机名（重名加序号）。
func (s *serverStore) addRevEntry(fp, host string) (serverEntry, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	name := cleanServerName(host)
	if name == "" {
		name = "VPS"
	}
	base := name
	// 同名旧条目还在（多半是重装 agent 换了证书）：不自动合并——同名谁都能
	// 声称，自动顶替会让攻击者靠主机名抢已登记子机的身份。照常加序号
	// 登记成新的一台，并留下可识别的提示，旧条目由用户手动删。
	sameNameOffline := ""
	for _, x := range s.list {
		if x.Name == base && !s.rev.connected(x.FP) && !s.status[x.ID].Online {
			sameNameOffline = x.Name
		}
	}
	for i := 2; s.nameTakenLocked(name, ""); i++ {
		name = cleanServerName(base + "-" + strconv.Itoa(i))
	}
	e := serverEntry{ID: newServerID(), Name: name, FP: strings.ToLower(fp), Rev: true, Added: time.Now().Unix()}
	next := append(append([]serverEntry{}, s.list...), e)
	if err := s.commitLocked(next); err != nil {
		return e, err
	}
	s.clearTombstone(fp)
	log.Printf("已添加 VPS %s（反向）", e.Name)
	detail := e.Name
	if sameNameOffline != "" {
		detail += "（与离线旧条目同名，未合并，旧条目可手动删除）"
		log.Printf("VPS %s 与离线旧条目同名，未自动合并", e.Name)
	}
	recordOp("添加 VPS（反向）", detail, nil)
	return e, nil
}

// updateEntry 改一台的条目并写盘；路径变了换客户端。
func (s *serverStore) updateEntry(id string, fn func(e *serverEntry) error) (serverEntry, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.findLocked(id)
	if !ok {
		return serverEntry{}, errors.New("VPS 不存在")
	}
	e := cur
	if err := fn(&e); err != nil {
		return cur, err
	}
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
	if clientKey(e) != clientKey(cur) {
		s.dropClientLocked(id)
	}
	return e, nil
}

// ---- 主面板地址候选 ----

var (
	reNgxListen = regexp.MustCompile(`(?m)^\s*listen\s+(\d+)\s+ssl`)
	reNgxName   = regexp.MustCompile(`(?m)^\s*server_name\s+([^;\s]+)`)
)

// masterURLCandidates 子机能连的主面板地址：浏览器当前地址、面板 nginx 站点（域名、公网 IP）。
func masterURLCandidates(origin string) []string {
	var out []string
	add := func(u string) {
		if pu, err := parseMasterURL(u); err == nil {
			k := pu.String()
			for _, x := range out {
				if x == k {
					return
				}
			}
			out = append(out, k)
		}
	}
	if origin != "" {
		add(origin)
	}
	if b, err := os.ReadFile(panelNginxConf); err == nil {
		port := ""
		if m := reNgxListen.FindSubmatch(b); m != nil {
			port = string(m[1])
		}
		hp := func(h string) string {
			if port == "" || port == "443" {
				return "https://" + h
			}
			return "https://" + h + ":" + port
		}
		if m := reNgxName.FindSubmatch(b); m != nil && string(m[1]) != "_" {
			add(hp(string(m[1])))
		}
		if ip := hostPublicIP(); ip != "" && port != "" {
			if strings.Contains(ip, ":") {
				ip = "[" + ip + "]"
			}
			add(hp(ip))
		}
	}
	return out
}

// ---- 直连 ⇄ 反向 ----

// isAgentOld 子机没有这个接口（v1.7.19 前的子机回 403「不支持」，更老的回 404）。
func isAgentOld(err error) bool {
	return err != nil && (errors.Is(err, errAgentOld) || strings.Contains(err.Error(), "不支持"))
}

// setRev on：经现有连接把主面板地址推给子机，子机开始反向拨号（同一配对身份，不用重新配对）。
// 子机太老（没有 /api/agent/rev）时回 errAgentOld，调用方改给一条加入命令（顺带升级子机）。
// off：切回直连，见 setDirect。
func (s *serverStore) setRev(e serverEntry, urls []string, on bool) (serverEntry, error) {
	if !on {
		return s.setDirect(e, "", 0)
	}
	urls, err := cleanMasterURLs(urls)
	if err != nil {
		return e, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout(e)+10*time.Second)
	defer cancel()
	err = s.agentJSON(ctx, e, http.MethodPost, "/api/agent/rev", map[string]any{"urls": urls}, nil)
	if isAgentOld(err) {
		return e, errAgentOld
	}
	if err != nil {
		return e, err
	}
	return s.updateEntry(e.ID, func(x *serverEntry) error { x.Rev = true; return nil })
}

// agentDirectResp 子机 /api/agent/direct：直连端口与防火墙放行结果。
type agentDirectResp struct {
	Port    int    `json:"port"`
	Opened  bool   `json:"opened"`
	OpenErr string `json:"open_error,omitempty"`
}

// setDirect 切到直连：host / port 留空自动取（地址 = 反向连上来的来源 IP，端口 = 子机报的监听端口）。
// 先让子机放行端口，再从主面板实测一次钉证书的 mTLS 握手，通了才让子机停掉反向、改记录；
// 不通就原样保持反向并报原因（多半是云服务商安全组没放行）。
func (s *serverStore) setDirect(e serverEntry, host string, port int) (serverEntry, error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		host = e.Host
	}
	if host == "" {
		host = s.rev.remote(e.FP)
	}
	if !validServerHost(host) {
		if !e.Rev || !s.rev.connected(e.FP) {
			return e, errors.New("没有直连地址")
		}
		return e, errors.New("地址无效")
	}
	if port < 0 || port > 65535 {
		return e, errors.New("端口无效")
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout(e)+directDialTimeout+20*time.Second)
	defer cancel()
	var dr agentDirectResp
	derr := s.agentJSON(ctx, e, http.MethodPost, "/api/agent/direct", map[string]any{}, &dr)
	old := isAgentOld(derr)
	if derr != nil && !old {
		return e, derr
	}
	if port == 0 {
		port = dr.Port
	}
	if port == 0 {
		port = e.Port
	}
	if port == 0 {
		return e, errors.New("子机版本过旧，填端口")
	}
	s.mu.RLock()
	for _, x := range s.list {
		if x.ID != e.ID && strings.EqualFold(x.Host, host) && x.Port == port {
			s.mu.RUnlock()
			return e, fmt.Errorf("%s 已经是这个地址", x.Name)
		}
	}
	s.mu.RUnlock()
	cert, err := s.clientCert()
	if err != nil {
		return e, err
	}
	probe := e
	probe.Host, probe.Port, probe.Rev = host, port, false
	c, err := (&pathDialer{e: probe, cert: cert, via: &viaState{}}).dialOne(ctx, pathDirect)
	if err != nil {
		msg := "直连不通 " + probe.addr() + "：" + describeOneErr(err)
		if dr.OpenErr != "" {
			msg += "（子机放行端口失败：" + dr.OpenErr + "）"
		}
		return e, errors.New(msg)
	}
	_ = c.Close()
	// 子机停掉反向拨号；推不过去就不改记录（不然子机还在拨，主面板又会把它记回反向）
	if err := s.agentJSON(ctx, e, http.MethodPost, "/api/agent/rev", map[string]any{"urls": []string{}}, nil); err != nil && !isAgentOld(err) {
		return e, errors.New("子机未停止反向：" + err.Error())
	}
	ne, err := s.updateEntry(e.ID, func(x *serverEntry) error {
		x.Host, x.Port, x.Rev = host, port, false
		return nil
	})
	if err != nil {
		return e, err
	}
	s.rev.drop(e.FP)
	return ne, nil
}

// waitRev 等反向连上（切换后给界面一个结果）。
var waitRevMax = 20 * time.Second

func (s *serverStore) waitRev(fp string) bool {
	deadline := time.Now().Add(waitRevMax)
	for time.Now().Before(deadline) {
		if s.rev.connected(fp) {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return s.rev.connected(fp)
}

func registerRevRoutes(mux *http.ServeMux, store *serverStore) {
	post := func(fn func(c *apiCtx)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c := newAPICtx(w, r)
			if !c.needMethod(http.MethodPost) {
				return
			}
			fn(c)
		}
	}
	mux.HandleFunc("/api/servers/join/urls", post(func(c *apiCtx) {
		var b struct {
			Origin string `json:"origin"`
		}
		if !c.decode(&b) {
			return
		}
		c.ok(map[string]any{"urls": masterURLCandidates(b.Origin)})
	}))
	mux.HandleFunc("/api/servers/join", post(func(c *apiCtx) {
		var b struct {
			URLs []string `json:"urls"`
		}
		if !c.decode(&b) {
			return
		}
		join, exp, err := store.newJoin(b.URLs)
		recordOp("生成反向加入命令", "", err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"cmd": joinCommand(join), "join": join, "expires": exp.Unix()})
	}))
	// 切换连接方式：{id, urls} 切到 / 更新反向；{id, off, host, port} 切到直连（host / port 可空 = 自动）。
	mux.HandleFunc("/api/servers/rev", post(func(c *apiCtx) {
		var b struct {
			ID   string   `json:"id"`
			URLs []string `json:"urls"`
			Off  bool     `json:"off"`
			Host string   `json:"host"`
			Port int      `json:"port"`
		}
		if !c.decode(&b) {
			return
		}
		e, ok := store.get(b.ID)
		if !ok {
			c.fail(http.StatusOK, "VPS 不存在")
			return
		}
		var ne serverEntry
		var err error
		op := "切到反向连接"
		if b.Off {
			op = "切到直连"
			ne, err = store.setDirect(e, b.Host, b.Port)
		} else {
			ne, err = store.setRev(e, b.URLs, true)
		}
		if !b.Off && errors.Is(err, errAgentOld) {
			// 老子机没有切换接口：给一条加入命令，子机执行后升级并以同一身份反向连上
			join, exp, jerr := store.newJoin(b.URLs)
			recordOp(op+"（加入命令）", e.Name, jerr)
			if jerr != nil {
				c.fail(http.StatusOK, "%s", jerr.Error())
				return
			}
			c.ok(map[string]any{"ok": true, "cmd": joinCommand(join), "expires": exp.Unix()})
			return
		}
		recordOp(op, e.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		out := map[string]any{"ok": true, "rev": ne.Rev}
		if ne.Rev {
			out["connected"] = store.waitRev(ne.FP)
		}
		store.checkAsync(ne)
		c.ok(out)
	}))
}
