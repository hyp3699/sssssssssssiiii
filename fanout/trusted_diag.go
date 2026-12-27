package main

// 真实 IP 未还原的诊断（连接日志提示 + 设限制时的证据）。
//
// 节点前面套了 Cloudflare、但真实 IP 没还原（内核不支持新字段、
// 节点传输带不了、或同步失败）时，日志/限制看到的来源是 Cloudflare
// 边缘 IP（隧道 / 本机反代则是回环），省份限制会把所有人当成边缘
// 所在地拒掉。这里给两样东西：
//  1. 连接日志 [拒绝] / [连接] / [在线] 行的来源落在 Cloudflare 官方段
//     （与下发 peers 同一份 cloudflareTrustedPeers）时追加提示；
//     非隧道节点来源是回环也追加提示（隧道节点回环是正常的
//     cloudflared 回源，不提示）。
//  2. 最近见过边缘来源的入站 tag（内存，1 小时），设连接限制 /
//     设备连接数量时作为「流量明显经 CDN」的证据：传输带不了还原
//     字段、或内核不支持新字段时直接拒绝，存量限制给警告。

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	connLogCFEdgeHint   = "⚠ 来源是 Cloudflare 边缘 IP，真实 IP 未还原（节点未下发 CF-Connecting-IP 还原或内核不支持）"
	connLogLoopbackHint = "⚠ 来源是本机回环地址，真实 IP 未还原（节点前面有本机反代 / 隧道但未识别为隧道节点，面板不对非隧道节点采信回环转来的头）"
	// proxyEdgeSeenWindow 边缘来源证据保留多久。
	proxyEdgeSeenWindow = time.Hour
)

var cfEdgeCache struct {
	sync.Mutex
	at       time.Time
	prefixes []netip.Prefix
}

// cfEdgePrefixes 解析好的 Cloudflare 官方段，10 分钟重读一次缓存文件。
func cfEdgePrefixes() []netip.Prefix {
	cfEdgeCache.Lock()
	defer cfEdgeCache.Unlock()
	if cfEdgeCache.prefixes != nil && time.Since(cfEdgeCache.at) < 10*time.Minute {
		return cfEdgeCache.prefixes
	}
	var out []netip.Prefix
	for _, s := range cloudflareTrustedPeers() {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		}
	}
	cfEdgeCache.prefixes, cfEdgeCache.at = out, time.Now()
	return out
}

// parseSourceIP 认日志/clash_api 里的来源（可带 [] 或 IPv4 映射）。
func parseSourceIP(ip string) (netip.Addr, bool) {
	ip = strings.TrimSpace(strings.Trim(strings.TrimSpace(ip), "[]"))
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		ip = ip[:i]
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// isCloudflareEdgeIP 来源是不是 Cloudflare 官方段内的边缘地址。
func isCloudflareEdgeIP(ip string) bool {
	a, ok := parseSourceIP(ip)
	if !ok {
		return false
	}
	for _, p := range cfEdgePrefixes() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func isLoopbackSourceIP(ip string) bool {
	a, ok := parseSourceIP(ip)
	return ok && a.IsLoopback()
}

// connLogFileIsTunnel 入站文件是不是识别为隧道的节点（测试可替换）。
// 结果按文件缓存 1 分钟：隧道节点没还原时每条连接都是回环，不能每条都读配置。
var connLogFileIsTunnel = func(file string) bool {
	n, _, err := loadNode(file)
	return err == nil && nodeBehindTunnel(n)
}

var connLogTunnelCache struct {
	sync.Mutex
	m map[string]connLogTunnelEntry
}

type connLogTunnelEntry struct {
	tunnel bool
	at     time.Time
}

func connLogTunnelCached(file string, now time.Time) bool {
	connLogTunnelCache.Lock()
	if e, ok := connLogTunnelCache.m[file]; ok && now.Sub(e.at) < time.Minute && now.Sub(e.at) >= 0 {
		connLogTunnelCache.Unlock()
		return e.tunnel
	}
	connLogTunnelCache.Unlock()
	t := connLogFileIsTunnel(file)
	connLogTunnelCache.Lock()
	if connLogTunnelCache.m == nil || len(connLogTunnelCache.m) > 1000 {
		connLogTunnelCache.m = map[string]connLogTunnelEntry{}
	}
	connLogTunnelCache.m[file] = connLogTunnelEntry{tunnel: t, at: now}
	connLogTunnelCache.Unlock()
	return t
}

// connLogSourceHint 来源 IP 说明真实 IP 没还原时给日志行追加的提示（空 = 不提示）。
// file 是该节点入站文件名（判是不是隧道节点用）。
func connLogSourceHint(ip, file string, now time.Time) string {
	if isCloudflareEdgeIP(ip) {
		return " " + connLogCFEdgeHint
	}
	if isLoopbackSourceIP(ip) && file != "" && !connLogTunnelCached(file, now) {
		return " " + connLogLoopbackHint
	}
	return ""
}

// ---- 边缘来源证据 ----

var proxyEdgeSeen struct {
	sync.Mutex
	m map[string]time.Time // 入站 tag → 最近一次见到 Cloudflare 边缘来源
}

// noteProxyEdgeSource 记一条来源（不是 CF 边缘就什么都不做）。
func noteProxyEdgeSource(tag, ip string, now time.Time) {
	if tag == "" || !isCloudflareEdgeIP(ip) {
		return
	}
	proxyEdgeSeen.Lock()
	if proxyEdgeSeen.m == nil || len(proxyEdgeSeen.m) > 5000 {
		proxyEdgeSeen.m = map[string]time.Time{}
	}
	proxyEdgeSeen.m[tag] = now
	proxyEdgeSeen.Unlock()
}

// noteProxyEdgeConns 一轮 clash_api 连接表里的边缘来源。
func noteProxyEdgeConns(conns []clashConn, now time.Time) {
	for _, c := range conns {
		noteProxyEdgeSource(c.Node, c.SourceIP, now)
	}
}

// proxyEdgeRefresh 限流：一次列表/批量评估里多个节点都没证据时不要
// 每个都拉一遍 /connections（2 秒内只拉一次，测试可重置）。
var proxyEdgeRefresh struct {
	sync.Mutex
	at time.Time
}

// refreshProxyEdgeEvidence 主动读一次 clash_api /connections 刷新边缘
// 来源证据（nodeLimitBlockReasonFor 评估用）。clash_api 没配置时立刻返回，
// 不发请求不报错；短超时 1.5 秒，失败静默（下一次评估再试）。
func refreshProxyEdgeEvidence(now time.Time) {
	addr, secret, ok := clashAPIConf()
	if !ok {
		return
	}
	st := &proxyEdgeRefresh
	st.Lock()
	if !st.at.IsZero() && now.Sub(st.at) < 2*time.Second && now.Sub(st.at) >= 0 {
		st.Unlock()
		return
	}
	st.at = now
	st.Unlock()
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/connections", nil)
	if err != nil {
		return
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	noteProxyEdgeConns(parseClashConns(blob), now)
}

// proxyEdgeSeenRecently 该入站 tag 最近一小时见没见过 Cloudflare 边缘来源。
func proxyEdgeSeenRecently(tag string, now time.Time) bool {
	if tag == "" {
		return false
	}
	proxyEdgeSeen.Lock()
	defer proxyEdgeSeen.Unlock()
	t, ok := proxyEdgeSeen.m[tag]
	return ok && now.Sub(t) < proxyEdgeSeenWindow
}

func resetProxyEdgeSeen() {
	proxyEdgeSeen.Lock()
	proxyEdgeSeen.m = nil
	proxyEdgeSeen.Unlock()
	proxyEdgeRefresh.Lock()
	proxyEdgeRefresh.at = time.Time{}
	proxyEdgeRefresh.Unlock()
}

// docHasTrustedSource 入站文档里带得了还原字段的入站是否都已带上
// CF-Connecting-IP（没有这类入站返回 true，不算缺）。
func docHasTrustedSource(doc map[string]any) bool {
	for _, ib := range inboundsOf(doc) {
		var m map[string]any
		if str(ib["type"]) == "naive" {
			m = ib
		} else if tr := obj(ib["transport"]); tr != nil && xffTransportTypes[str(tr["type"])] {
			m = tr
		}
		if m == nil {
			continue
		}
		if m["trusted_source_header"] != "CF-Connecting-IP" || len(strList(m["trusted_source_peers"])) == 0 {
			return false
		}
	}
	return true
}
