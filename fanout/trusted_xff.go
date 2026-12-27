package main

// 真实 IP 还原字段下发（所有带得了字段的节点 / 隧道节点）。
//
// 经 CDN / 固定隧道 / 临时隧道进来的连接 TCP 对端是 Cloudflare
// 边缘或本机 cloudflared，真实 IP 只在 CF-Connecting-IP 头里。
// 新内核（探到 trusted_source_header）下发
// trusted_source_header="CF-Connecting-IP" +
// trusted_source_peers=[对端网段]：只有对端落在 peers 内才采信
// 头值。
//
// 内核兼容结论（v1.10.0 复查 trusted-xff/source/common/trustedsource）：
// 已发布内核的 trusted_source_header 只能写一个头名，且头值必须是单个纯
// IP（netip.ParseAddr）：带列表、带端口的写法一律回退到 TCP 对端；
// header 模式下 X-Forwarded-For 完全不看；trusted_source_peers 只决定
// 哪些对端可以声称这个头。所以节点层（sing-box 带宽限制的省份/设备
// 门控）当前只能这样分配：
//   - Cloudflare：CF-Connecting-IP 是单 IP，现有下发完全可用；
//   - Gcore：X-Real-IP 也是单 IP，但同一节点/同一个头字段只能填一个
//     头名，面板无法对未知节点自动判定它到底套了哪家 CDN，保持现有
//     CF-Connecting-IP 不变（不盲目改头名，不会把 Gcore 节点搞坏）；
//   - AWS CloudFront：CloudFront-Viewer-Address 是 "IP:port" /
//     "[IPv6]:port"，当前内核 ParseAddr 解析失败会直接回退到边缘对端，
//     单头模式也不看 X-Forwarded-For，因此现有内核无法在节点层还原；
//     需后续重编内核（支持剥端口或第二可信头）才能支持。
// 绝不能把 AWS/Gcore 段加进 CF-Connecting-IP 的 peers：CloudFront /
// Gcore 回源会把客户端自带的 CF-Connecting-IP 原样转进来，加进去就等于
// 直连伪造有效。面板访问地区、nginx 层端口判定与防火墙已在 v1.10.0
// 支持三家 CDN 真实 IP 还原（见 cdn_edge.go / panel_region.go /
// nginx_realip.go）。
//
// v1.8.9 起新内核下 peers=Cloudflare 官方段（cloudflareTrustedPeers）
// 发给「每一个」传输带得了字段的节点（http/ws/grpc/httpupgrade/
// xhttp transport 与 naive，nodeTrustedSourceCapable），不再只认
// 面板识别出的 CDN 节点——用户手动套 CF、脚本/别处生成的链接备注
// 对不上时，CDN 识别（nodeCDNDomains）会漏，漏了以前就不下发，
// 省份/设备限制按 CF 边缘 IP 判，全被拒。无条件下发是安全的：
// 头只在 TCP 对端落在 Cloudflare 官方段内才采信，直连客户端对端
// 是它自己的地址、伪造头没用；Cloudflare 回源时总是用真实客户端
// 地址覆盖 CF-Connecting-IP，别人经自己的 CF 区域转进来也只会报
// 出他自己的真实 IP，冒充不了别人。
// 回环 peers（127.0.0.1/32、::1/128）只给识别为隧道（固定隧道 /
// cf 临时隧道，cloudflared 在本机回源）的节点；非隧道节点绝不加
// 回环——前面可能挂着 nginx 之类本机反代，会把客户端伪造的头原样
// 转进来。
// 直连流量对端不在段内，伪造头没用，所以这类节点 IP 限制解禁
// （nodeIPLimitBlockReason）。
// 旧内核（只有 trusted_x_forwarded_for 布尔）保持原样：只在识别
// 出的 CDN / 隧道节点上下发旧布尔还原日志/路由的来源 IP，但布尔
// 无对端校验、直连可伪造，IP 限制保持禁用并说明需更新内核；再旧
// 的内核连布尔都没有，什么都不下发（unknown field 会 FATAL）。
//
// 字段位置：transport 类（http/ws/grpc/httpupgrade/xhttp）在
// transport 层，naive 在入站顶层，其余传输（tcp/reality/quic 等）
// 带不了，一律不下发。CDN/隧道开关只改链接文件、不碰入站，所以
// 靠对账收敛：开/关 CDN、隧道后立刻对账一次，面板启动与后台每
// 分钟再对账（升级面板后存量节点自动补上新字段；内核升级后自动
// 换新字段、降级后自动退回旧布尔/摘干净，不留旧内核会 FATAL 的
// 字段）。不该有字段的入站上的同名字段一律摘掉（含手改的），
// 手改的 peers（如 0.0.0.0/0）也被改回面板口径。同理手改的入站
// 顶层 proxy_protocol 也摘掉——直连客户端能自带 PROXY 头伪造来源
// IP；唯一例外是 SNI 分流偷自己节点，它与 nginx stream 形态
// 绑定，由 syncSelfStealProxyForm 协调切换，这里不碰（内核
// 降级到不支持时例外失效：字段留着旧内核直接 FATAL，必须摘，
// stream 形态由同一轮对账的 syncSelfStealProxyForm 恢复剥头）。

import (
	"log"
	"strings"
)

// xffTransportTypes 是支持 transport 层真实 IP 还原字段的传输。
var xffTransportTypes = map[string]bool{
	"http": true, "ws": true, "grpc": true, "httpupgrade": true, "xhttp": true,
}

// nodeBehindProxy 节点流量是否经 CDN / 隧道进来（TCP 对端不是
// 真实客户端，真实 IP 只在 CF-Connecting-IP 头里）。非专用入站
// 经 API 启的 Quick 隧道靠链接备注「临时隧道-」认（专用入站靠
// Quick 标记），两种都算。
func nodeBehindProxy(n *node) bool {
	if len(n.CDNDomains) > 0 || n.Quick {
		return true
	}
	for _, l := range n.Links {
		if strings.Contains(linkRemark(l), "Tunnel-") || isQuickLink(l) {
			return true
		}
	}
	return false
}

// nodeProxyKinds 把节点经的代理种类列出来（判定文案用）。
func nodeProxyKinds(n *node) []string {
	var kinds []string
	if len(n.CDNDomains) > 0 {
		kinds = append(kinds, "CDN")
	}
	quick, fixed := n.Quick, false
	for _, l := range n.Links {
		remark := linkRemark(l)
		if strings.Contains(remark, "Tunnel-") {
			fixed = true
		}
		if isQuickLink(l) {
			quick = true
		}
	}
	if fixed {
		kinds = append(kinds, "固定隧道")
	}
	if quick {
		kinds = append(kinds, "cf 临时隧道")
	}
	return kinds
}

// nodeBehindTunnel 节点是否经隧道回源（固定隧道 / cf 临时隧道，
// cloudflared 在本机回源，TCP 对端是回环）。
func nodeBehindTunnel(n *node) bool {
	for _, k := range nodeProxyKinds(n) {
		if k == "固定隧道" || k == "cf 临时隧道" {
			return true
		}
	}
	return false
}

// trustedLoopbackPeers 隧道节点额外采信的回环对端。
var trustedLoopbackPeers = []string{"127.0.0.1/32", "::1/128"}

// nodeTrustedPeers 新内核下该节点新字段要下发的 peers：一律
// Cloudflare 官方段（不看 CDN 识别，见文件头），识别为隧道的
// 再并上回环。传输带不带得了由 applyTrustedSource 按入站文档逐个
// 判（tcp/reality 等入站上什么都不写）。
// 不并 AWS/Gcore 段：单头模式头名固定是 CF-Connecting-IP，CloudFront /
// Gcore 转发客户端自带的 CF-Connecting-IP 时会被直接采信（伪造漏洞）；
// 节点层三家支持限制见文件头。
func nodeTrustedPeers(n *node) []string {
	var peers []string
	seen := map[string]bool{}
	add := func(list []string) {
		for _, p := range list {
			if !seen[p] {
				seen[p] = true
				peers = append(peers, p)
			}
		}
	}
	add(cloudflareTrustedPeers())
	if nodeBehindTunnel(n) {
		add(trustedLoopbackPeers)
	}
	return peers
}

// trustedSourcePlan 是一份入站文档要落成的还原字段形态：
// peers 非空 = 新字段；legacy = 旧布尔；都空 = 什么都不下发。
type trustedSourcePlan struct {
	peers  []string
	legacy bool
}

// nodeTrustedSourcePlan 按内核能力定形态：新内核所有节点新字段
// （CF 段，隧道再加回环；带不带得了由入站传输决定）；旧内核只有
// 识别出的 CDN / 隧道节点下旧布尔（无对端校验，不能扩到直连
// 节点）；再旧什么都不下发。
func nodeTrustedSourcePlan(n *node) trustedSourcePlan {
	if trustedSourceReady() {
		return trustedSourcePlan{peers: nodeTrustedPeers(n)}
	}
	if trustedXFFReady() && nodeBehindProxy(n) {
		return trustedSourcePlan{legacy: true}
	}
	return trustedSourcePlan{}
}

// strListEqual 比较文档里读回的 peers（[]any）与要下发的 []string。
func strListEqual(v any, want []string) bool {
	got := strList(v)
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// applyTrustedSource 按 plan 改一份入站文档的还原字段，返回有
// 没有改动。transport 类写 transport 层、naive 写入站顶层；
// 其余入站（tcp/quic 等）顶层/transport 里的同名字段是手改的，
// 一律摘掉。stripProxy 为真时连入站顶层 proxy_protocol 一起摘
// （手改伪造来源用；SNI 分流节点由调用方传 false 保护）。
func applyTrustedSource(doc map[string]any, plan trustedSourcePlan, stripProxy bool) bool {
	changed := false
	set := func(m map[string]any) {
		if len(plan.peers) > 0 {
			if m["trusted_source_header"] != "CF-Connecting-IP" {
				m["trusted_source_header"] = "CF-Connecting-IP"
				changed = true
			}
			if !strListEqual(m["trusted_source_peers"], plan.peers) {
				peers := make([]any, len(plan.peers))
				for i, p := range plan.peers {
					peers[i] = p
				}
				m["trusted_source_peers"] = peers
				changed = true
			}
			if _, ok := m["trusted_x_forwarded_for"]; ok {
				delete(m, "trusted_x_forwarded_for")
				changed = true
			}
			return
		}
		for _, k := range []string{"trusted_source_header", "trusted_source_peers"} {
			if _, ok := m[k]; ok {
				delete(m, k)
				changed = true
			}
		}
		if plan.legacy {
			if m["trusted_x_forwarded_for"] != true {
				m["trusted_x_forwarded_for"] = true
				changed = true
			}
		} else if _, ok := m["trusted_x_forwarded_for"]; ok {
			delete(m, "trusted_x_forwarded_for")
			changed = true
		}
	}
	strip := func(m map[string]any) {
		for _, k := range []string{
			"trusted_source_header", "trusted_source_peers", "trusted_x_forwarded_for",
		} {
			if _, ok := m[k]; ok {
				delete(m, k)
				changed = true
			}
		}
	}
	for _, ib := range inboundsOf(doc) {
		if stripProxy {
			if _, ok := ib["proxy_protocol"]; ok {
				delete(ib, "proxy_protocol")
				changed = true
			}
		}
		if str(ib["type"]) == "naive" {
			set(ib)
			continue
		}
		// naive 以外入站顶层不该有还原字段（手改的摘掉）。
		strip(ib)
		tr := obj(ib["transport"])
		if tr == nil {
			continue
		}
		if xffTransportTypes[str(tr["type"])] {
			set(tr)
		} else {
			strip(tr)
		}
	}
	return changed
}

// selfStealProxyProtectedFile 返回 proxy_protocol 不能被对账随手
// 摘掉的入站文件（SNI 分流正路由的偷自己节点，且内核支持该
// 字段）；没有返回空。状态丢了先按盘上 stream 配置认回来再判。
func selfStealProxyProtectedFile() string {
	if !proxyProtocolReady() {
		return ""
	}
	st := loadSelfStealState()
	adoptSelfStealStreamState(&st)
	if n := selfStealRoutedNode(st); n != nil {
		return n.File
	}
	return ""
}

// syncTrustedSource 对账全部节点的真实 IP 还原字段：该开的补上、
// 不该开的摘掉、新旧内核形态互换（面板启动与每分钟对账都跑，
// 升级面板后存量节点不用任何操作就按新口径补上 CF 段），改了的走 saveNodeDoc（check
// 不过回滚），有改动 reload 一次。单个节点失败只记日志，不挡
// 别的节点。存量已设 IP 限制后开 CDN/隧道的节点也在这里纳入：
// 限制记录不动，新字段补上后限制按还原的真实 IP 继续生效；
// 旧内核补不上时界面给警告（nodeIPLimitWarn）。
func syncTrustedSource() {
	confMu.Lock()
	defer confMu.Unlock()
	nodes, err := listNodes()
	if err != nil {
		return
	}
	// 新内核下所有带得了字段的节点都发 CF 段：有这样的节点且 CF
	// 段缓存过期就后台刷新，不挡对账（不再只看 CDN 识别）。
	if trustedSourceReady() {
		for _, n := range nodes {
			if nodeTrustedSourceCapable(n) || nodeBehindProxy(n) {
				maybeRefreshCloudflareRanges()
				break
			}
		}
	}
	protected := selfStealProxyProtectedFile()
	changed := false
	// 两轮：降级时先处理的节点整目录 check 可能被后面节点还没
	// 摘掉的新字段拖挂，失败的等一轮再试，别拖到下一分钟。
	pending := nodes
	for pass := 0; pass < 2 && len(pending) > 0; pass++ {
		var failed []*node
		for _, n := range pending {
			doc, err := readNodeDoc(n.File)
			if err != nil {
				continue
			}
			if !applyTrustedSource(doc, nodeTrustedSourcePlan(n), n.File != protected) {
				continue
			}
			if err := saveNodeDoc(n.File, doc); err != nil {
				if pass == 1 {
					log.Printf("同步 %s 的真实 IP 还原字段失败: %v", n.File, err)
				} else {
					failed = append(failed, n)
				}
				continue
			}
			changed = true
		}
		pending = failed
	}
	if changed {
		_ = applySingboxReload()
	}
}

// nodeHTTPTransport 节点是不是 HTTP 类传输（XFF 能进来的那类）：
// http/ws/grpc/httpupgrade/xhttp 传输、naive、http 入站。
func nodeHTTPTransport(n *node) bool {
	return xffTransportTypes[n.Transport] || n.Protocol == "naive" || n.Protocol == "http"
}

// nodeTrustedSourceCapable 节点传输能不能带真实 IP 还原字段
// （transport 类或 naive；http 入站顶层不在字段契约里）。
func nodeTrustedSourceCapable(n *node) bool {
	return xffTransportTypes[n.Transport] || n.Protocol == "naive"
}

// userIPLimitWarnFor 用户级设备连接数量限制挂在 CDN / 隧道 / SNI 偷自己节点
// 上的诚实警告（空 = 无警告）。用户级限制按来源 IP 计设备数，而当前内核
// 缺少对应的真实 IP 还原能力时：CDN 节点的来源 IP 会是 Cloudflare 边缘
// 地址、隧道节点是 127.0.0.1、SNI 分流偷自己是 127.0.0.1，可能把同一用户
// 的多条边缘连接当成多台设备而误拒本人，也可能把不同用户误并；已支持新
// 内核（trusted_source_header / PROXY protocol）且传输带得了还原字段的
// 节点不受影响，不误报也不阻断。
func userIPLimitWarnFor(nodes []*node) string {
	if len(nodes) == 0 {
		return ""
	}
	var proxyKinds []string
	seenKind := map[string]bool{}
	proxyUnfixable := false
	sniNodes := []string{}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		if nodeBehindProxy(n) && (!nodeTrustedSourceCapable(n) || !trustedSourceReady()) {
			if !nodeTrustedSourceCapable(n) {
				proxyUnfixable = true
			}
			for _, k := range nodeProxyKinds(n) {
				if !seenKind[k] {
					seenKind[k] = true
					proxyKinds = append(proxyKinds, k)
				}
			}
		}
		if n.SelfStealMode == selfStealModeSNI && !proxyProtocolReady() {
			label := n.Tag
			if label == "" {
				label = n.File
			}
			if label != "" {
				sniNodes = append(sniNodes, label)
			}
		}
	}
	var parts []string
	if len(proxyKinds) > 0 {
		reason := "当前内核不支持真实 IP 还原（trusted_source_header）"
		if proxyUnfixable {
			reason = "其中部分传输带不了真实 IP 还原字段"
		}
		parts = append(parts, "节点开了 "+strings.Join(proxyKinds, " / ")+"，"+reason+
			"，来源 IP 会按 Cloudflare 边缘 IP 或 127.0.0.1 计，可能误拒用户自己或误把不同用户并成同一台设备")
	}
	if len(sniNodes) > 0 {
		parts = append(parts, "节点 "+strings.Join(sniNodes, "、")+" 开了 SNI 分流偷自己，当前内核不支持 PROXY protocol 还原真实 IP，来源 IP 恒为 127.0.0.1，可能误拒用户自己")
	}
	if len(parts) == 0 {
		return ""
	}
	return "警告：已有用户启用设备连接数量上限，但" + strings.Join(parts, "；") +
		"；在系统页更新 sing-box 内核后可解（同版本号也要重装最新包），直连节点不受影响"
}

// userIPLimitWarn 读当前所有节点后给出用户级限制警告（/api/users 展示用）。
func userIPLimitWarn() string {
	nodes, err := listNodes()
	if err != nil || len(nodes) == 0 {
		return ""
	}
	return userIPLimitWarnFor(nodes)
}

// nodeIPLimitWarn IP 限制的警告（空 = 无警告），两种：
//  1. 存量已设上限、后来开了 CDN/隧道或 SNI 分流，但当前内核
//     不支持还原真实 IP：限制记录还在、实际不生效，更新内核
//     后对账自动恢复。此时设置入口是禁用态（block 非空），
//     警告照样给，免得用户以为限制还在管。
//  2. 旧内核（连 trusted_x_forwarded_for 都没有）采信客户端
//     自带 XFF，HTTP 类传输来源 IP 可伪造、限制可绕过；是
//     警告不是禁用（这类节点已有在用的限制），换新内核后
//     警告自动消失。已被禁用的节点不重复这条。
func nodeIPLimitWarn(n *node) string {
	if n.IPLimit > 0 {
		if nodeBehindProxy(n) && !trustedSourceReady() {
			return "警告：该节点已设设备连接数量上限，但当前内核不支持真实 IP 还原（trusted_source_header），经 " +
				strings.Join(nodeProxyKinds(n), " / ") +
				" 进来的流量认不出真实 IP、限制暂时不生效；在系统页更新 sing-box 内核后对账自动恢复（同版本号也要重装最新包）"
		}
		if n.SelfStealMode == selfStealModeSNI && !proxyProtocolReady() {
			return "警告：该节点已设设备连接数量上限，但当前内核不支持 PROXY protocol 还原真实 IP，SNI 分流进来的流量认不出真实 IP、限制暂时不生效；在系统页更新 sing-box 内核后对账自动恢复（同版本号也要重装最新包）"
		}
	}
	if trustedXFFReady() || !nodeHTTPTransport(n) {
		return ""
	}
	if nodeIPLimitBlockReason(n) != "" {
		return ""
	}
	return "警告：当前内核版本旧，会采信客户端自带的 X-Forwarded-For，这类 HTTP 传输的来源 IP 可被伪造，设备连接数量可被绕过；换成新版 -xhttp-limiter 内核后默认不采信，警告自动消失"
}
