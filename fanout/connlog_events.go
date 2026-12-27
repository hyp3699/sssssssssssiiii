package main

// 连接日志 v1.9.1（二）：更多「拒绝/丢弃」页事件 + 北京时间 + 24 小时汇总。
//
// 时间：日志行一律写北京时间（Asia/Shanghai，不随服务器时区；内嵌 tzdata，
// 精简系统没有 /usr/share/zoneinfo 也对）。旧版按服务器本地时区写的行原样保留。
//
// 认证失败 / 握手失败：同一个 sing-box 日志跟随（connlog_kernel.go）。上游
// sing-box v1.14.11 的入站在握手出错时打 ERROR：
//
//	inbound/<类型>[<tag>]: process connection from <来源>: <错误>
//
// 其中 <错误> 来自各协议库（按 v1.14.11 go.mod 锁定的版本核对过原文）：
//   - VLESS（sing-vmess/vless）："unknown UUID: <uuid>"、"flow mismatch: expected …"
//   - VMess（sing-vmess）："bad request"（认不出用户 ID）、"bad timestamp"（时钟差 >120 秒）、
//     "replayed request"（重放）、"bad header"
//   - Trojan（sing-box transport/trojan）："bad request: fallback disabled"（密码不对且没配
//     fallback；配了 fallback 时转给回落、内核不报错）、"bad request size: fallback disabled"
//   - Shadowsocks（sing-shadowsocks）：旧 AEAD 密码错 → "cipher: message authentication failed" /
//     "chacha20poly1305: message authentication failed"；2022 多用户找不到用户 → "invalid request"；
//     "bad timestamp: received …"、"salt not unique"（重放）、"bad header"
//   - Naive（sing-box protocol/naive）："authorization failed"、"not CONNECT request"、"missing naive padding"
//   - AnyTLS（sing-anytls）："unknown user password: fallback disabled"（配了 fallback 时不报错）
//   - TLS / REALITY："… : TLS handshake: <错误>"，REALITY 校验不过（主动探测 / 扫描 / 客户端公钥
//     或 short_id 不对）是 "TLS handshake: REALITY: processed invalid connection"（metacubex/utls）
//   - v2ray 传输（ws / httpupgrade / http / grpc-lite）："bad path: …"、"bad host: …"、
//     "bad method: …"、"not a websocket request" 等，来源是 TCP 对端（经 CDN 时是边缘 IP，行尾 ⚠）
//   - TUIC（sing-quic）：不带来源，"connection failed: authentication: unknown user <uuid>" /
//     "authentication: token mismatch" / "authentication timeout"
//
// 记不到的（内核根本不打）：Hysteria2 密码错（直接转伪装站，不报错）、Trojan / AnyTLS 配了
// fallback 时的密码错、ws/grpc/httpupgrade 等传输层自带 TLS 的握手失败（Go http 服务器内部吞掉）。
// 这些都在 ERROR 级别，sing-box 默认 info 能看到；面板不改日志级别，fatal/panic/disabled 时弹窗警告。
// 同一节点 + 同一来源 IP + 同一类别 1 分钟只记一次（扫描器很吵）。
//
// 到期 / 超流量：面板到期停用用户时（reconcileUserLimits）给受影响、开了日志的节点记 [到期]
// （用户、到期日、被断开连接的来源 IP）；流量到量停用由 singbox-traffic 服务做（面板不参与），
// 面板每分钟看 disabled_users/ 目录，新出现的用户给它原来所在、开了日志的节点记 [超流量]
// （来源 IP 取最近 10 分钟日志轮询里见过的该用户 IP；面板启动后第一次检查只建基线，
// 面板停机期间发生的到量停用不补记）。
//
// 汇总：GET /api/connlog/summary 现场读两份日志，算最近 24 小时各类事件数、来源 IP 前 10
// （带来源地）与按来源地计数。

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
)

// ---- 北京时间 ----

var connLogLoc = func() *time.Location {
	if loc, err := time.LoadLocation("Asia/Shanghai"); err == nil {
		return loc
	}
	return time.FixedZone("CST", 8*3600)
}()

// ---- 认证失败 / 握手失败 ----

type inboundFailure struct {
	kind    string // auth / handshake
	inType  string
	inbound string
	src     string // 原样来源（可能带端口），TUIC 为空
	ip      string // 解析出的 IP（解析不了 = src）
	reason  string
	detail  string // 内核原始错误（截断）
}

var (
	inboundErrRe   = regexp.MustCompile(`inbound/([A-Za-z0-9_-]+)\[([^\]]+)\]: (.*)$`)
	processFromRe  = regexp.MustCompile(`^process connection from (\S+?): (.*)$`)
	inboundFailHit = []string{"process connection from", "authentication"}
)

func connLogSplitSource(src string) string {
	if h, _, err := net.SplitHostPort(src); err == nil {
		return h
	}
	return strings.Trim(src, "[]")
}

// classifyInboundError 按入站类型与错误原文分类；不认识的返回 ok=false（不记）。
func classifyInboundError(typ, msg string) (kind, reason string, ok bool) {
	has := func(p string) bool { return strings.HasPrefix(msg, p) }
	if has("TLS handshake") {
		rest := strings.TrimPrefix(strings.TrimPrefix(msg, "TLS handshake"), ": ")
		switch {
		case strings.Contains(rest, "REALITY: processed invalid connection"):
			return "handshake", "REALITY 校验未通过（主动探测/扫描，或客户端 REALITY 公钥/short_id/SNI 不对）", true
		case strings.Contains(rest, "REALITY: failed to dial dest"):
			return "handshake", "REALITY 回落目标连不上（服务器侧问题）", true
		}
		return "handshake", "TLS 握手失败（扫描/探测或客户端 TLS 参数不对）", true
	}
	switch {
	case has("unknown UUID"):
		return "auth", "UUID 不存在（客户端用的旧配置或泄露的链接）", true
	case has("flow mismatch"):
		return "auth", "flow 不匹配（客户端配置过期）", true
	case typ == "vmess" && msg == "bad request":
		return "auth", "VMess 用户 ID 不存在（旧配置或泄露的链接）", true
	case has("bad timestamp"):
		return "auth", "时间戳偏差过大（客户端时钟不准）", true
	case typ == "trojan" && has("bad request") && !has("bad request size"):
		return "auth", "Trojan 密码错误（旧配置或泄露的链接）", true
	case has("unknown user password"):
		return "auth", "AnyTLS 密码错误（旧配置或泄露的链接）", true
	case has("authorization failed"):
		return "auth", "Naive 用户名或密码错误（旧配置或泄露的链接）", true
	case typ == "shadowsocks" && msg == "invalid request":
		return "auth", "SS2022 用户密钥不存在（旧配置或泄露的链接）", true
	case strings.Contains(msg, "message authentication failed"):
		return "auth", "Shadowsocks 解密失败（密码错误，或探测流量）", true
	case has("replayed request"), has("salt not unique"):
		return "handshake", "重放请求（疑似主动探测）", true
	case has("bad path: "):
		return "handshake", "请求路径不对（扫描，或客户端 path 过期）", true
	case has("bad host: "):
		return "handshake", "请求 Host 不对（扫描，或客户端 host 过期）", true
	case has("bad method: "), has("bad content type: "), has("not a upgrade request"), has("not a websocket request"),
		has("real websocket request received"), has("upgrade websocket connection"), has("decode early data"),
		has("bad header"), has("bad request size"), has("bad version"), has("not CONNECT request"),
		has("missing naive padding"):
		return "handshake", "畸形请求（扫描/探测）", true
	}
	return "", "", false
}

// parseInboundFailure 认一行 sing-box 日志（可带 journal 前缀、ANSI 颜色）。
func parseInboundFailure(line string) (inboundFailure, bool) {
	hit := false
	for _, h := range inboundFailHit {
		if strings.Contains(line, h) {
			hit = true
			break
		}
	}
	if !hit {
		return inboundFailure{}, false
	}
	line = strings.TrimRight(stripANSI(line), "\r\n ")
	m := inboundErrRe.FindStringSubmatch(line)
	if m == nil {
		return inboundFailure{}, false
	}
	f := inboundFailure{inType: strings.ToLower(m[1]), inbound: m[2]}
	body := m[3]
	if pm := processFromRe.FindStringSubmatch(body); pm != nil {
		f.src, f.ip = pm[1], connLogSplitSource(pm[1])
		kind, reason, ok := classifyInboundError(f.inType, pm[2])
		if !ok {
			return inboundFailure{}, false
		}
		f.kind, f.reason, f.detail = kind, reason, pm[2]
	} else if strings.HasPrefix(body, "connection failed: authentication") {
		// TUIC：sing-quic 不带来源地址。
		rest := strings.TrimPrefix(body, "connection failed: ")
		f.detail = rest
		switch {
		case strings.HasPrefix(rest, "authentication timeout"):
			f.kind, f.reason = "handshake", "认证超时（扫描/探测，或客户端参数不对）"
		case strings.Contains(rest, "unknown user"):
			f.kind, f.reason = "auth", "TUIC UUID 不存在（旧配置或泄露的链接）"
		case strings.Contains(rest, "token mismatch"):
			f.kind, f.reason = "auth", "TUIC 密码错误（旧配置或泄露的链接）"
		default:
			return inboundFailure{}, false
		}
	} else {
		return inboundFailure{}, false
	}
	if len(f.detail) > 200 {
		f.detail = f.detail[:200] + "…"
	}
	return f, true
}

func inboundFailureLine(f inboundFailure) string {
	tag := "[认证失败]"
	if f.kind == "handshake" {
		tag = "[握手失败]"
	}
	src := "未知（内核日志不带来源）"
	if f.src != "" {
		src = f.src + "（" + connLogPlace(f.ip) + "）"
	}
	return tag + " 来源 " + src + " 原因：" + f.reason + " 内核原文：" + f.detail
}

var connLogFailSeen connLogDedupeMap

// handleInboundFailureLine 是认证失败 / 握手失败就记到该节点的拒绝日志，返回是否认出。
func handleInboundFailureLine(line string, now time.Time) bool {
	f, ok := parseInboundFailure(line)
	if !ok {
		return false
	}
	if f.ip != "" {
		noteProxyEdgeSource(f.inbound, f.ip, now)
	}
	file := connLogNodeTags()[f.inbound]
	if file == "" {
		return true
	}
	key := f.kind + "|" + f.inbound + "|" + f.ip
	if f.ip == "" {
		key += "|" + f.reason
	}
	if !connLogDedupe(&connLogFailSeen, key, connLogKernelThrottle, now) {
		return true
	}
	if path, err := connLogNodePath(file); err == nil {
		hint := ""
		if f.ip != "" {
			hint = connLogSourceHint(f.ip, file, now)
		}
		connLogEmit(path, []string{connLogTime(now) + " " + inboundFailureLine(f) + hint})
	}
	return true
}

// connLogNodeAuthNote 这个节点有哪些失败内核不打日志（弹窗「拒绝/丢弃」页的条件提示）。
func connLogNodeAuthNote(file string) string {
	doc, err := readNodeDoc(file)
	if err != nil {
		return ""
	}
	var notes []string
	add := func(s string) {
		for _, n := range notes {
			if n == s {
				return
			}
		}
		notes = append(notes, s)
	}
	for _, ib := range inboundsOf(doc) {
		typ := str(ib["type"])
		switch typ {
		case "hysteria2":
			add("Hysteria2 密码错误时内核直接转给伪装站、不打日志，这里记不到它的认证失败")
		case "trojan", "anytls":
			if ib["fallback"] != nil || ib["fallback_for_alpn"] != nil {
				add(map[string]string{"trojan": "Trojan", "anytls": "AnyTLS"}[typ] + " 配了 fallback：密码错误的连接转给回落、内核不打日志，这里记不到")
			}
		}
		if tr := obj(ib["transport"]); tr != nil {
			if tls := obj(ib["tls"]); tls != nil && tls["enabled"] == true {
				add("传输层（" + str(tr["type"]) + "）自带 TLS 时握手失败内核不打日志，只记得到路径/Host 不对等请求错误")
			}
		}
	}
	return strings.Join(notes, "；")
}

// ---- 到期 / 超流量 ----

// connLogUserIPs 最近在日志轮询里见过的「用户 → 入站 tag → 来源 IP → 最后时间」。
var connLogUserIPs struct {
	sync.Mutex
	m map[string]map[string]map[string]time.Time
}

const connLogUserIPKeep = 10 * time.Minute

func connLogNoteUserIP(user, tag, ip string, now time.Time) {
	if user == "" || tag == "" || ip == "" {
		return
	}
	st := &connLogUserIPs
	st.Lock()
	defer st.Unlock()
	if st.m == nil || len(st.m) > 5000 {
		st.m = map[string]map[string]map[string]time.Time{}
	}
	if st.m[user] == nil {
		st.m[user] = map[string]map[string]time.Time{}
	}
	if st.m[user][tag] == nil {
		st.m[user][tag] = map[string]time.Time{}
	}
	ips := st.m[user][tag]
	if _, ok := ips[ip]; !ok && len(ips) >= 200 {
		// 满了先清过期的（超过 connLogUserIPKeep 的本来也不会被用到），
		// 不能满了就再也记不进新 IP——那样用户换过 200 个 IP 后
		// 「最近来源」永远是空的，已记的 IP 时间也不再刷新。
		for k, at := range ips {
			if now.Sub(at) > connLogUserIPKeep {
				delete(ips, k)
			}
		}
		if len(ips) >= 200 {
			return
		}
	}
	ips[ip] = now
}

func connLogRecentUserIPs(user, tag string, now time.Time) []string {
	st := &connLogUserIPs
	st.Lock()
	defer st.Unlock()
	var out []string
	for ip, at := range st.m[user][tag] {
		if now.Sub(at) <= connLogUserIPKeep {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

func connLogUniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// connLogUserEvent 给 tags 里开了日志的节点记一条用户停用事件（[到期] / [超流量]）。
// kicked：tag → 这次被断开连接的来源 IP；没有就用最近见过的该用户 IP。
func connLogUserEvent(tagName, user string, tags []string, kicked map[string][]string, reason string, now time.Time) {
	tagFile := connLogEnabledNodeTags()
	if len(tagFile) == 0 {
		return
	}
	done := map[string]bool{}
	for _, tag := range tags {
		file := tagFile[tag]
		if file == "" || done[file] {
			continue
		}
		done[file] = true
		ips := connLogUniq(kicked[tag])
		ipText := ""
		if len(ips) > 0 {
			ipText = " 断开来源 " + strings.Join(ips, "、")
		} else if recent := connLogRecentUserIPs(user, tag, now); len(recent) > 0 {
			ipText = " 最近来源 " + strings.Join(recent, "、")
		} else {
			ipText = " 来源 IP 未知（没有在线连接，或连接规则里认不出用户）"
		}
		path, err := connLogNodePath(file)
		if err != nil {
			continue
		}
		connLogEmit(path, []string{connLogTime(now) + " " + tagName + " 用户 " + user + " 原因：" + reason + ipText})
	}
}

// connLogQuotaDir 流量到量停用备份目录（singbox-traffic 服务写；测试可替换）。
var connLogQuotaDir = umDisabledDir

var connLogQuotaState struct {
	sync.Mutex
	seen map[string]bool
	init bool
}

// connLogQuotaTags 到量停用备份里记的入站 tag（备份文件名 = 入站配置文件名）。
func connLogQuotaTags(user string) []string {
	files, _ := filepath.Glob(filepath.Join(connLogQuotaDir, user, "*.json"))
	var tags []string
	for _, f := range files {
		var bk struct {
			Users []struct {
				Index int `json:"inbound_index"`
			} `json:"users"`
		}
		if readJSONFile(f, &bk) != nil {
			continue
		}
		doc, err := readNodeDoc(filepath.Base(f))
		if err != nil {
			continue
		}
		ibs := inboundsOf(doc)
		for _, u := range bk.Users {
			if u.Index >= 0 && u.Index < len(ibs) {
				tags = appendUniqueTag(tags, str(ibs[u.Index]["tag"]))
			}
		}
	}
	return tags
}

// connLogQuotaCheck 每分钟：disabled_users/ 下新出现的用户记 [超流量]。没开任何节点日志
// 时只维护基线（不读备份内容）。
func connLogQuotaCheck(now time.Time) {
	cur := map[string]bool{}
	if ents, err := os.ReadDir(connLogQuotaDir); err == nil {
		for _, e := range ents {
			if e.IsDir() && validUserName(e.Name()) {
				cur[e.Name()] = true
			}
		}
	}
	st := &connLogQuotaState
	st.Lock()
	prev, first := st.seen, !st.init
	st.seen, st.init = cur, true
	st.Unlock()
	if first {
		return
	}
	var fresh []string
	for u := range cur {
		if !prev[u] {
			fresh = append(fresh, u)
		}
	}
	if len(fresh) == 0 || len(connLogEnabledNodeTags()) == 0 {
		return // 没开任何节点日志：只维护基线，不读备份内容
	}
	sort.Strings(fresh)
	for _, u := range fresh {
		connLogUserEvent("[超流量]", u, connLogQuotaTags(u), nil, "流量用完，被流量统计服务停用", now)
	}
}

func connLogQuotaReset() {
	connLogQuotaState.Lock()
	connLogQuotaState.seen, connLogQuotaState.init = nil, false
	connLogQuotaState.Unlock()
}

// ---- 24 小时汇总 ----

type connLogIPCount struct {
	IP    string `json:"ip"`
	Place string `json:"place"`
	Count int    `json:"count"`
}

type connLogPlaceCount struct {
	Place string `json:"place"`
	Count int    `json:"count"`
}

type connLogSummary struct {
	Since    string              `json:"since"`
	Until    string              `json:"until"`
	Counts   map[string]int      `json:"counts"`
	DropPkts int64               `json:"drop_packets"`
	TopIPs   []connLogIPCount    `json:"top_ips"`
	Places   []connLogPlaceCount `json:"places"`
	Lines    int                 `json:"lines"`
}

// connLogSummaryCats 标签 → 汇总类别。
var connLogSummaryCats = map[string]string{
	"[连接]": "连接", "[新连接]": "连接",
	"[拒绝]": "拒绝", "[踢出]": "拒绝",
	"[丢弃-地区]": "丢弃",
	"[认证失败]":  "认证失败",
	"[握手失败]":  "握手失败",
	"[到期]":    "到期",
	"[超流量]":   "超流量",
}

var (
	connLogSrcRe     = regexp.MustCompile(`来源 (\S+?)（([^）]*)）`)
	connLogDropPktRe = regexp.MustCompile(`丢弃 (\d+) 个包`)
)

// connLogLineTime 行首「2006-01-02 15:04:05」按北京时间解析（旧版按服务器时区写的行同样当北京时间算，
// 服务器本来就在东八区时没有差别）。
func connLogLineTime(l string) (time.Time, bool) {
	if len(l) < 19 {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", l[:19], connLogLoc)
	return t, err == nil
}

// connLogUserEventIPs 取 [到期] / [超流量] 行里的来源 IP：connLogUserEvent
// 写的「断开来源 a、b」或「最近来源 a、b」（以、分隔，在行尾）。
// 没有返回 nil。
func connLogUserEventIPs(line string) []string {
	for _, key := range []string{"断开来源 ", "最近来源 "} {
		i := strings.Index(line, key)
		if i < 0 {
			continue
		}
		rest := line[i+len(key):]
		if j := strings.IndexByte(rest, ' '); j >= 0 {
			rest = rest[:j]
		}
		var out []string
		for _, s := range strings.Split(rest, "、") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// connLogSummarize 读两份日志算 [now-24h, now] 的汇总。
func connLogSummarize(paths []string, now time.Time) (connLogSummary, error) {
	since := now.Add(-24 * time.Hour)
	sum := connLogSummary{Since: connLogTime(since), Until: connLogTime(now), Counts: map[string]int{}}
	for _, c := range []string{"连接", "拒绝", "丢弃", "认证失败", "握手失败", "到期", "超流量"} {
		sum.Counts[c] = 0
	}
	ipCount := map[string]int{}
	ipPlace := map[string]string{}
	placeCount := map[string]int{}
	for _, p := range paths {
		mu := connLogLock(p)
		mu.Lock()
		blob, err := os.ReadFile(p)
		mu.Unlock()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return sum, err
		}
		for _, l := range strings.Split(string(blob), "\n") {
			t, ok := connLogLineTime(l)
			if !ok || t.Before(since) || t.After(now.Add(time.Minute)) {
				continue
			}
			tag := connLogLineTag(l)
			if tag == "[丢弃统计]" {
				if m := connLogDropPktRe.FindStringSubmatch(l); m != nil {
					n, _ := strconv.ParseInt(m[1], 10, 64)
					sum.DropPkts += n
				}
				continue
			}
			cat := connLogSummaryCats[tag]
			if cat == "" {
				continue
			}
			sum.Lines++
			sum.Counts[cat]++
			if cat == "到期" || cat == "超流量" {
				// 这两类行没有「来源 X（地区）」格式，来源 IP 在
				// 「断开来源 / 最近来源」里，地区现场按离线库算。
				for _, raw := range connLogUserEventIPs(l) {
					ip := connLogSplitSource(raw)
					if _, ok := parseSourceIP(ip); !ok {
						continue
					}
					ipCount[ip]++
					place := ipPlace[ip]
					if place == "" {
						place = connLogPlace(ip)
						ipPlace[ip] = place
					}
					placeCount[place]++
				}
				continue
			}
			m := connLogSrcRe.FindStringSubmatch(l)
			if m == nil || m[1] == "未知" || strings.HasPrefix(m[1], "未知") {
				continue
			}
			ip := connLogSplitSource(m[1])
			ipCount[ip]++
			if ipPlace[ip] == "" {
				ipPlace[ip] = m[2]
			}
			placeCount[m[2]]++
		}
	}
	for ip, n := range ipCount {
		sum.TopIPs = append(sum.TopIPs, connLogIPCount{IP: ip, Place: ipPlace[ip], Count: n})
	}
	sort.Slice(sum.TopIPs, func(i, j int) bool {
		if sum.TopIPs[i].Count != sum.TopIPs[j].Count {
			return sum.TopIPs[i].Count > sum.TopIPs[j].Count
		}
		return sum.TopIPs[i].IP < sum.TopIPs[j].IP
	})
	if len(sum.TopIPs) > 10 {
		sum.TopIPs = sum.TopIPs[:10]
	}
	for pl, n := range placeCount {
		sum.Places = append(sum.Places, connLogPlaceCount{Place: pl, Count: n})
	}
	sort.Slice(sum.Places, func(i, j int) bool {
		if sum.Places[i].Count != sum.Places[j].Count {
			return sum.Places[i].Count > sum.Places[j].Count
		}
		return sum.Places[i].Place < sum.Places[j].Place
	})
	if sum.TopIPs == nil {
		sum.TopIPs = []connLogIPCount{}
	}
	if sum.Places == nil {
		sum.Places = []connLogPlaceCount{}
	}
	return sum, nil
}

// apiConnLogSummary GET /api/connlog/summary?kind=node&file=…|kind=port&port=…
func apiConnLogSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	q := r.URL.Query()
	port, _ := strconv.Atoi(q.Get("port"))
	path, enabled, err := connLogTarget(q.Get("kind"), q.Get("file"), port)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sum, err := connLogSummarize([]string{path, connLogDenyPath(path)}, time.Now())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "读日志失败：" + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": enabled, "summary": sum})
}
