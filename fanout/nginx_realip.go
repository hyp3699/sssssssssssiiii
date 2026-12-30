package main

// nginx 层端口地区/特定 IP 判定（v1.9.4 起；v1.9.9 重整）。
//
// 真实 IP 还原 v1.9.9 起改 server 级、只进 fanout 自己的站点，见
// nginx_realip_server.go（以前的 http 级 conf.d/fanout-real-ip.conf
// 会影响用户站点，启动时删掉）。
//
// nginx 层判定：端口上是 nginx http 站点时，地区/特定 IP 限制走 nginx
// 判定（geo 按真实客户端 IP 查省份 CIDR / 特定 IP），套 CDN 也能判；
// 非 nginx 端口保持 nftables 判定。真实客户端 IP 按对端所属厂商还原
// （v1.10.0 起支持三家 CDN，统一口径见 cdn_edge.go）：
//   - 对端在 Cloudflare 官方段 → CF-Connecting-IP；
//   - 对端在 AWS CloudFront 回源段 → CloudFront-Viewer-Address 剥 :port
//     （含无方括号 IPv6:port 无歧义写法），没有/无效 → X-Forwarded-For 最右
//     一个合法非边缘公网 IP；
//   - 对端在 Gcore 段 → 默认只信 XFF 最右合法非边缘公网 IP（不信 X-Real-IP；
//     FANOUT_GCORE_TRUST_X_REAL_IP=1 时改回 X-Real-IP 优先）；
//   - 头值必须公网（私网/回环/链路本地/未指定→无效），单值头重复出现→无效；
//     CDN 对端缺头/无效→哨兵 0.0.0.0（门变量 0 拒绝）；
//   - 其余对端（直连）→ $remote_addr，各种头一概不采信；
//   - 回环对端只对本机确有 cloudflared 隧道回源的端口采信 CF-Connecting-IP
//     （tunnel_ports.go）；隧道端口回环缺头/无效→哨兵拒绝，其余回环按豁免段处理。
// 对端归属按原始对端 $fanout_peer_ip（真实连接对端 / SNI 后端 PROXY 源）
// 判定，所以 server 级 real_ip 已把 CF 的 $remote_addr 还原成客户端 IP
// 时也不会误判厂商。server 级 fanout-real-ip-cf.conf 只信任 CF 段
// （nginx 单 server 块只能有一个 real_ip_header），AWS/Gcore 的还原由
// 这里的 map + geo 完成，绝不写第二个 real_ip_header。
// 每个端口合成一个门变量 $fanout_gate_<端口>（与/或组合、判定豁免
// 路径 /_fo/rev、/sub-json/、/sub-warp/、/.well-known/acme-challenge/
// 都在 geo 文件里算好），判定行只有一句 if。443 SNI 分流时不经 http
// 层的 Reality/无 SNI 分支在 stream 层判（stream_limit.go）。
// geo 配置 conf.d/fanout-province-geo.conf 由离线库生成，判定行以
// 标记块注入监听该端口的 server 块。保存/清除/离线库刷新/CF 段刷新
// 都会重新生成，nginx -t 校验失败回滚全部文件。

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var nginxRealIPMu sync.Mutex

// nginxRealIPConfPath 旧版（v1.9.4–v1.9.8）http 级真实 IP 还原配置的路径。
// v1.9.9 起改 server 级片段（见 nginx_realip_server.go），启动时把我们
// 写的这份删掉，免得影响用户自己的站点。
func nginxRealIPConfPath() string {
	return filepath.Join(panelPaths().NginxConfDir, "fanout-real-ip.conf")
}

func nginxProvinceGeoConfPath() string {
	return filepath.Join(panelPaths().NginxConfDir, "fanout-province-geo.conf")
}

// nginxRejectLogFmtPath 403 拒绝日志的 log_format 定义独立文件（v1.10.2）。
// nginx 的 log_format 必须在引用它的 access_log 之前解析，include
// conf.d/*.conf 按文件名字典序加载；fanout-panel.conf 排在
// fanout-province-geo.conf 前面，所以 log_format 不能放 geo 文件。
// 00- 前缀保证排在站点文件（fanout-panel.conf / singbox_sub.conf）之前。
func nginxRejectLogFmtPath() string {
	return filepath.Join(panelPaths().NginxConfDir, "00-fanout-reject-log.conf")
}

// nginxSiteFilesAll 全部可能含 http server 块的站点文件。
func nginxSiteFilesAll() []string {
	lp := panelPaths()
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if fi, err := os.Stat(path); err != nil || fi.IsDir() {
			return
		}
		canon := canonicalNginxPath(path)
		if seen[canon] {
			return
		}
		seen[canon] = true
		out = append(out, canon)
	}
	for _, dir := range []string{lp.NginxConfDir, lp.NginxSitesEnabledDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			// 只认 .conf：.bak 等残留文件 nginx 不加载，认了会误判
			// 端口/注入写进残留文件、foreign real_ip 误触发跳过。
			if !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			add(filepath.Join(dir, e.Name()))
		}
	}
	add(lp.NginxSubConf)
	add(panelNginxConf)
	return out
}

// nginxListen 一条 listen 指令。
type nginxListen struct {
	host       string
	port       int
	proxyProto bool
	ssl        bool
}

// nginxServerBlock 一个 http server 块在文件中的行范围与监听端口。
type nginxServerBlock struct {
	start, end int // 行号（含 server { 行与配对 } 行）
	ports      []int
	listens    []nginxListen
	proxyProto bool // 有 listen 带 proxy_protocol
}

// effectivePorts 该块对外服务的端口：普通 listen 是端口本身；SNI 分流
// 后端（回环 ssl proxy_protocol）对外是 443，判定注入要进后端块、
// 按 443 的限制判（v1.9.6 只认直接监听，SNI 形态落回 nft 挡 CF 回源）。
func (b nginxServerBlock) effectivePorts() []int {
	seen := map[int]bool{}
	var out []int
	add := func(p int) {
		if p > 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, l := range b.listens {
		if l.proxyProto {
			if l.ssl && l.port != 443 && (l.host == "127.0.0.1" || l.host == "[::1]" || l.host == "::1") {
				add(443)
			}
			continue
		}
		add(l.port)
	}
	return out
}

var (
	nginxServerOpenRe = regexp.MustCompile(`^server\s*\{`)
	nginxListenRe     = regexp.MustCompile(`(?:^|[;{]\s*)listen\s+([^;]+);`)
)

// nginxServerBlocks 按行扫描 server 块（面板生成的配置格式规整；
// 手写配置只要大括号配平也能认，含多空格 server  { 与单行
// server { listen ...; } 写法）。
func nginxServerBlocks(lines []string) []nginxServerBlock {
	var out []nginxServerBlock
	depth := 0
	var cur *nginxServerBlock
	curDepth := 0
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "#") {
			continue
		}
		opens := strings.Count(t, "{")
		closes := strings.Count(t, "}")
		if cur == nil && depth == 0 && nginxServerOpenRe.MatchString(t) {
			cur = &nginxServerBlock{start: i}
			curDepth = depth
		}
		if cur != nil && depth <= curDepth+1 {
			for _, m := range nginxListenRe.FindAllStringSubmatch(t, -1) {
				fields := strings.Fields(m[1])
				if len(fields) == 0 {
					continue
				}
				host, port, ok := parseNginxListenAddress(fields[0])
				if !ok {
					continue
				}
				l := nginxListen{host: host, port: port}
				for _, f := range fields[1:] {
					switch f {
					case "proxy_protocol":
						l.proxyProto = true
						cur.proxyProto = true
					case "ssl":
						l.ssl = true
					}
				}
				cur.listens = append(cur.listens, l)
				cur.ports = append(cur.ports, port)
			}
		}
		depth += opens - closes
		if cur != nil && depth == curDepth {
			cur.end = i
			out = append(out, *cur)
			cur = nil
		}
	}
	return out
}

var nginxPortsCache struct {
	sync.Mutex
	key   string
	ports map[int]bool
}

// nginxHTTPPorts 全部 nginx http 站点对外服务的端口（含 SNI 分流后端映射的 443）。
// 按站点文件指纹（路径+大小+mtime）缓存：已放行端口列表逐端口算风险
// 提示时不反复扫全部文件，站点新建/改动后指纹变、立即重扫。
func nginxHTTPPorts() map[int]bool {
	var key strings.Builder
	for _, path := range nginxSiteFilesAll() {
		if fi, err := os.Stat(path); err == nil {
			fmt.Fprintf(&key, "%s|%d|%d;", path, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	k := key.String()
	nginxPortsCache.Lock()
	if nginxPortsCache.ports != nil && nginxPortsCache.key == k {
		out := nginxPortsCache.ports
		nginxPortsCache.Unlock()
		return out
	}
	nginxPortsCache.Unlock()
	out := nginxHTTPPortsScan()
	nginxPortsCache.Lock()
	nginxPortsCache.key = k
	nginxPortsCache.ports = out
	nginxPortsCache.Unlock()
	return out
}

func nginxHTTPPortsScan() map[int]bool {
	out := map[int]bool{}
	for _, path := range nginxSiteFilesAll() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, blk := range nginxServerBlocks(strings.Split(string(blob), "\n")) {
			for _, p := range blk.effectivePorts() {
				out[p] = true
			}
		}
	}
	return out
}

func nginxListensOnPort(port int) bool {
	return nginxInstalled() && nginxHTTPPorts()[port]
}

// portProvinceModeOf 某端口地区限制的判定方式：nginx / nft（无限制返回空）。
func portProvinceModeOf(port int) string {
	if len(portAllowedProvincesOf(port)) == 0 {
		return ""
	}
	if loadUserLimits().PortProvinceModes[strconv.Itoa(port)] == "nginx" {
		return "nginx"
	}
	return "nft"
}

// nginxProvincePorts 当前走 nginx 判定的端口 → 允许省份。
func nginxProvincePorts() map[int][]string {
	out := map[int][]string{}
	modes := loadUserLimits().PortProvinceModes
	for ps, provs := range portAllowedProvinces() {
		if modes[ps] != "nginx" {
			continue
		}
		if port, err := strconv.Atoi(ps); err == nil {
			out[port] = provs
		}
	}
	return out
}

func provinceGeoVar(port int) string { return "fanout_prov_" + strconv.Itoa(port) }
func sourceGeoVar(port int) string   { return "fanout_src_" + strconv.Itoa(port) }
func allowGeoVar(port int) string    { return "fanout_allow_" + strconv.Itoa(port) }
func customGeoVar(port int) string   { return "fanout_custom_" + strconv.Itoa(port) }

// nginxCustomPorts nginx 网页端口的「特定 IP」限制（状态
// port_custom_ips）：套 CDN 时防火墙看到边缘 IP，特定 IP 只能在
// nginx 层按还原的真实 IP 判定，防火墙只放「特定 IP ∪ 三家 CDN 段」（v1.9.9 起 CF，v1.10.0 三家）。
func nginxCustomPorts() map[int][]string {
	out := map[int][]string{}
	for ps, ips := range loadUserLimits().PortCustomIPs {
		if len(ips) == 0 {
			continue
		}
		if port, err := strconv.Atoi(ps); err == nil && validPort(port) {
			out[port] = ips
		}
	}
	return out
}

func portCustomIPsOf(port int) []string {
	if !validPort(port) {
		return nil
	}
	return loadUserLimits().PortCustomIPs[strconv.Itoa(port)]
}

func setPortCustomIPsState(port int, ips []string) error {
	userLimitMu.Lock()
	defer userLimitMu.Unlock()
	st := loadUserLimits()
	if st.PortCustomIPs == nil {
		st.PortCustomIPs = map[string][]string{}
	}
	key := strconv.Itoa(port)
	if len(ips) == 0 {
		delete(st.PortCustomIPs, key)
	} else {
		st.PortCustomIPs[key] = ips
	}
	return saveUserLimits(st)
}

// nginxOrSourceRestricts 或模式 nginx 判定端口的 TCP 来源限制
// （双设才有；与模式/单设返回空表）。
func nginxOrSourceRestricts(ports map[int][]string) map[int]ipRestrict {
	out := map[int]ipRestrict{}
	for port := range ports {
		if !orActiveProto(port, "tcp") {
			continue
		}
		if len(portCustomIPsOf(port)) > 0 {
			continue // 特定 IP 已在 nginx 层按真实 IP 判定，或合并看 custom 变量
		}
		tcp, _, _, _ := portSourceRestricts(port)
		out[port] = tcp
	}
	return out
}

// cdnSetElements 读 nft CDN 集合元素（geo 来源判定用；读不到返回空）。
func cdnSetElements(set string) []string {
	if !haveCmd("nft") {
		return nil
	}
	out, err := adminExec("nft", "list", "set", "inet", "filter", set)
	if err != nil {
		return nil
	}
	i := strings.Index(out, "elements")
	if i < 0 {
		return nil
	}
	j := strings.Index(out[i:], "{")
	if j < 0 {
		return nil
	}
	start := i + j + 1
	k := strings.Index(out[start:], "}")
	if k < 0 {
		return nil
	}
	var elems []string
	for _, part := range strings.Split(out[start:start+k], ",") {
		if s := strings.TrimSpace(part); s != "" {
			elems = append(elems, s)
		}
	}
	return elems
}

// sourceGeoRanges 来源限制对应的 IP 段（custom 的 IP 列表 / CDN 厂商段）。
// Cloudflare 用落盘的官方段，Gcore/AWS 读 nft 集合（同步后分钟对账刷新）。
func sourceGeoRanges(r ipRestrict) []string {
	switch r.Mode {
	case ipModeCustom:
		var out []string
		for _, ip := range strings.Fields(r.Detail) {
			if validIPOrCIDR(ip) && !nginxGeoBadIP(ip) {
				out = append(out, ip)
			}
		}
		return out
	case ipModeCDN:
		vendors := cdnVendorsFromDetail(r.Detail)
		var out []string
		for _, v := range cdnVendors {
			fams, ok := vendors[v.key]
			if !ok {
				continue
			}
			if v.key == "cloudflare" {
				for _, cidr := range cloudflareTrustedPeers() {
					is6 := strings.Contains(cidr, ":")
					if (is6 && fams[1]) || (!is6 && fams[0]) {
						out = append(out, cidr)
					}
				}
				continue
			}
			if fams[0] {
				out = append(out, cdnSetElements(v.set4)...)
			}
			if fams[1] {
				out = append(out, cdnSetElements(v.set6)...)
			}
		}
		return out
	}
	return nil
}

// renderSourceGeo 生成或模式来源判定变量：按原始对端
// $fanout_peer_ip 判定（与防火墙来源限制同口径，还原前的来源；
// SNI 后端 $realip_remote_addr 是回环、原始对端在 $remote_addr，
// fanout_peer_ip 已把两种形态统一）。
func renderSourceGeo(b *strings.Builder, port int, r ipRestrict) {
	switch r.Mode {
	case ipModeIPv4:
		fmt.Fprintf(b, "map $fanout_peer_ip $%s {\n    \"~:\" 0;\n    default 1;\n}\n", sourceGeoVar(port))
	case ipModeIPv6:
		fmt.Fprintf(b, "map $fanout_peer_ip $%s {\n    \"~:\" 1;\n    default 0;\n}\n", sourceGeoVar(port))
	default:
		fmt.Fprintf(b, "geo $fanout_peer_ip $%s {\n    default 0;\n", sourceGeoVar(port))
		seen := map[string]bool{}
		for _, cidr := range sourceGeoRanges(r) {
			if seen[cidr] {
				continue
			}
			seen[cidr] = true
			fmt.Fprintf(b, "    %s 1;\n", cidr)
		}
		b.WriteString("}\n")
	}
	fmt.Fprintf(b, "map \"$%s:$%s\" $%s {\n    \"0:0\" 0;\n    default 1;\n}\n",
		provinceGeoVar(port), sourceGeoVar(port), allowGeoVar(port))
}

func gateGeoVar(port int) string { return "fanout_gate_" + strconv.Itoa(port) }

// nginxJudgeExemptURIs nginx 层判定豁免的路径（与面板层豁免同口径）：
// 子机反向连接 /_fo/rev（门签名 + mTLS 自带认证）、订阅拉取
// /sub-json/、/sub-warp/（拉订阅的客户端在哪都能更新）、证书续期
// HTTP-01 /.well-known/acme-challenge/（CA 验证机在境外）。按规范化后
// 的 $uri 匹配（已解码、合并斜杠），不认原始 $request_uri。
var nginxJudgeExemptURIs = []string{
	`~^/_fo/rev(/|$)`,
	`~^/sub-json/`,
	`~^/sub-warp/`,
	`~^/\.well-known/acme-challenge/`,
}

// nginxNonPublicClientCIDRs 与 Go isPublicClientAddr 同口径的非公网段：
// 来自 CDN 头的这类地址一律判无效（不能命中豁免段）。注意 255.255.255.255
// 在 240/4 里；0.0.0.0 哨兵不在豁免段，geo 默认 0 → 门变量 0。
var nginxNonPublicClientCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

// nginxAllCDNEdgeCIDRs 三家 CDN 边缘段并集（去重 + 合法 CIDR）。
func nginxAllCDNEdgeCIDRs() []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{currentCFEdgeCIDRs(), currentAWSEdgeCIDRs(), currentGcoreEdgeCIDRs()} {
		for _, cidr := range list {
			if seen[cidr] || !validIPOrCIDR(cidr) {
				continue
			}
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	return out
}

// renderNginxProvinceGeo 同 renderNginxProvinceGeoT，没有隧道回源端口。
func renderNginxProvinceGeo(ports map[int][]string, db *provinceDBState, orSrc map[int]ipRestrict, custom map[int][]string, orPorts map[int]bool) (string, []string, error) {
	return renderNginxProvinceGeoT(ports, db, orSrc, custom, orPorts, nil)
}

// renderNginxProvinceGeoT 生成 geo 配置：每个 nginx 判定端口一个地区
// 变量（允许省份 CIDR 与豁免段=1）、可选特定 IP 变量与或合并变量，
// 最后合成一个门变量 $fanout_gate_<端口>（判定豁免路径直接放行），
// 判定行只看门变量。orSrc 里的端口是或模式双设，另加来源变量；
// custom 是 nginx 端口特定 IP 限制，按还原的真实 IP 判定（豁免段同样
// 放行，本机/内网管理不锁死）。tunnel 是本机 cloudflared 隧道回源的
// 端口：只有这些端口的回环对端才采信 CF-Connecting-IP。
// 拒绝日志开关各一次快照传参，避免一次同步内多次读取竞态。
func renderNginxProvinceGeoT(ports map[int][]string, db *provinceDBState, orSrc map[int]ipRestrict, custom map[int][]string, orPorts map[int]bool, tunnel map[int]bool) (string, []string, error) {
	return renderNginxProvinceGeoTLog(ports, db, orSrc, custom, orPorts, tunnel, nginxRejectLogEnabledPorts())
}

// renderNginxProvinceGeoTLog 同 renderNginxProvinceGeoT，logEnabled 为本次同步
// 入口快照的「开了端口连接日志的端口」集合。
func renderNginxProvinceGeoTLog(ports map[int][]string, db *provinceDBState, orSrc map[int]ipRestrict, custom map[int][]string, orPorts map[int]bool, tunnel map[int]bool, logEnabled map[int]bool) (string, []string, error) {
	if len(ports) == 0 && len(custom) == 0 {
		return "# fanout 生成：端口地区限制（nginx 判定），当前无启用端口。\n", nil, nil
	}
	var warnings []string
	keySet := map[int]bool{}
	for p := range ports {
		keySet[p] = true
	}
	for p := range custom {
		keySet[p] = true
	}
	keys := make([]int, 0, len(keySet))
	for p := range keySet {
		keys = append(keys, p)
	}
	sort.Ints(keys)
	anyTunnel := false
	for _, p := range keys {
		if tunnel[p] {
			anyTunnel = true
		}
	}
	var b strings.Builder
	b.WriteString("# fanout 生成：端口地区限制（nginx 判定），按还原后的真实 IP 查省份。勿手改。\n")
	// 判定用真实客户端 IP（三家 CDN 统一口径，严格按对端所属厂商选头，
	// 并与 Go 层 cdn_edge.go / 内核 trustedsource 保持一致）：
	//   - $fanout_peer_trusted：$remote_addr 在 CF 段（直连 CF 回源、SNI 后端
	//     经 PROXY 头还原出的边缘 IP）→ 采信 CF-Connecting-IP（单 IP、公网）；
	//   - $fanout_peer_aws / $fanout_peer_gcore：原始对端 $fanout_peer_ip 在
	//     AWS CloudFront / Gcore 段 → CloudFront-Viewer-Address（剥端口，含无
	//     方括号 IPv6:port 的无歧义写法；XFF 兜底）/ 默认只信 X-Forwarded-For
	//     最右合法非边缘公网 IP（Gcore 默认不信 X-Real-IP；FANOUT_GCORE_TRUST_X_REAL_IP=1
	//     时改回 X-Real-IP 优先）；
	//   - 头值必须公网（私网/回环/链路本地/未指定/组播/保留段→无效）；单值头
	//     重复出现（nginx $http_* 把多行用逗号拼接）解析失败→无效；
	//   - CDN 对端缺头/无效/非公网 → 哨兵 0.0.0.0（不命中豁免段 → 门变量 0）；
	//   - XFF 兜底：取最右合法公网非边缘项，跳过尾部最多 2 项无效/边缘
	//     （nginx map 不能任意循环，>2 项时退化到最右合法公网项；Go/内核
	//     会继续往左扫）；
	//   - 其余直连对端一律用 $remote_addr（伪造头不认）。
	// 回环对端只在本机确有 cloudflared 隧道回源到该端口时采信 CF 头
	// （$fanout_client_ip_tun）：回环且是隧道端口却缺 CF 头/头值无效按无效
	// 处理（哨兵 0.0.0.0，不能按回环豁免放过去），豁免路径照旧放行。
	// 来源判定用原始对端 $fanout_peer_ip。
	b.WriteString("geo $remote_addr $fanout_peer_trusted {\n    default 0;\n")
	seenCF := map[string]bool{}
	for _, cidr := range currentCFEdgeCIDRs() {
		if seenCF[cidr] || !validIPOrCIDR(cidr) {
			continue
		}
		seenCF[cidr] = true
		fmt.Fprintf(&b, "    %s 1;\n", cidr)
	}
	b.WriteString("}\n")
	b.WriteString("map $realip_remote_addr $fanout_peer_ip {\n    \"\" $remote_addr;\n    \"~^127\\.\" $remote_addr;\n    \"~^::1$\" $remote_addr;\n    default $realip_remote_addr;\n}\n")
	// AWS CloudFront / Gcore 边缘段判定（按原始对端 $fanout_peer_ip）。
	b.WriteString("geo $fanout_peer_ip $fanout_peer_aws {\n    default 0;\n")
	seenAWS := map[string]bool{}
	for _, cidr := range currentAWSEdgeCIDRs() {
		if seenAWS[cidr] || !validIPOrCIDR(cidr) {
			continue
		}
		seenAWS[cidr] = true
		fmt.Fprintf(&b, "    %s 1;\n", cidr)
	}
	b.WriteString("}\n")
	b.WriteString("geo $fanout_peer_ip $fanout_peer_gcore {\n    default 0;\n")
	seenGcore := map[string]bool{}
	for _, cidr := range currentGcoreEdgeCIDRs() {
		if seenGcore[cidr] || !validIPOrCIDR(cidr) {
			continue
		}
		seenGcore[cidr] = true
		fmt.Fprintf(&b, "    %s 1;\n", cidr)
	}
	b.WriteString("}\n")
	// CloudFront-Viewer-Address 解析：IPv4:port、[IPv6]:port、纯 IPv4、
	// 无方括号 IPv6:5 位端口（尾段 5 位不可能是 IPv6 十六进制组，无歧义；
	// 1-4 位端口在 nginx 无法可靠区分纯 IPv6，按无效退回 XFF，Go 侧判歧义
	// 同样退回 XFF）。不做 IPv6 完整校验（无效值进 geo 走 default 0 拒绝）。
	b.WriteString("map $http_cloudfront_viewer_address $fanout_cfva_ip {\n" +
		"    \"~^([0-9]{1,3}(\\.[0-9]{1,3}){3}):[0-9]{1,5}$\" $1;\n" +
		"    \"~^\\[([0-9a-fA-F:]+)\\]:[0-9]{1,5}$\" $1;\n" +
		"    \"~^([0-9]{1,3}(\\.[0-9]{1,3}){3})$\" $1;\n" +
		"    \"~^([0-9a-fA-F]*:[0-9a-fA-F:]*[0-9a-fA-F]):[0-9]{5}$\" $1;\n" +
		"    default \"\";\n}\n")
	// CF-Connecting-IP：单个纯 IP（IPv4 / IPv6），重复行逗号拼接会解析失败。
	b.WriteString("map $http_cf_connecting_ip $fanout_cf_hdr_ip {\n" +
		"    \"~^([0-9]{1,3}(\\.[0-9]{1,3}){3})$\" $1;\n" +
		"    \"~^([0-9a-fA-F]*:[0-9a-fA-F:]*[0-9a-fA-F])$\" $1;\n" +
		"    default \"\";\n}\n")
	// XFF 最右一项与倒数第二项（原始值，后续统一剥端口/校验公网/跳过边缘）。
	b.WriteString("map $http_x_forwarded_for $fanout_xff_last_raw {\n    \"~([^,\\s]+)\\s*$\" $1;\n    default \"\";\n}\n")
	b.WriteString("map $http_x_forwarded_for $fanout_xff_prev_raw {\n    \"~([^,\\s]+)\\s*,\\s*[^,\\s]+\\s*$\" $1;\n    default \"\";\n}\n")
	for _, x := range []struct{ raw, ip string }{
		{"fanout_xff_last_raw", "fanout_xff_last_ip"},
		{"fanout_xff_prev_raw", "fanout_xff_prev_ip"},
	} {
		fmt.Fprintf(&b, "map $%s $%s {\n", x.raw, x.ip)
		b.WriteString("    \"~^([0-9]{1,3}(\\.[0-9]{1,3}){3}):[0-9]{1,5}$\" $1;\n")
		b.WriteString("    \"~^\\[([0-9a-fA-F:]+)\\]:[0-9]{1,5}$\" $1;\n")
		b.WriteString("    \"~^([0-9]{1,3}(\\.[0-9]{1,3}){3})$\" $1;\n")
		b.WriteString("    \"~^([0-9a-fA-F]*:[0-9a-fA-F:]*[0-9a-fA-F])$\" $1;\n")
		b.WriteString("    default \"\";\n}\n")
	}
	allEdge := nginxAllCDNEdgeCIDRs()
	// 原始对端是否属于任一 CDN 边缘段（用于最终兜底：server 级 real_ip 已把
	// $remote_addr 改成客户端 IP 时，若头值非公网仍拒）。
	b.WriteString("geo $fanout_peer_ip $fanout_peer_any_cdn {\n    default 0;\n")
	for _, c := range allEdge {
		fmt.Fprintf(&b, "    %s 1;\n", c)
	}
	b.WriteString("}\n")
	// 公网/边缘判定与清洗（各候选头变量独立一套）。
	writeNginxIPGeo := func(src, nonPub, edge string) {
		// 非公网段（与 Go isPublicClientAddr / 内核 isPublicClientAddr 同口径）。
		fmt.Fprintf(&b, "geo $%s $%s {\n    default 0;\n", src, nonPub)
		for _, c := range nginxNonPublicClientCIDRs {
			fmt.Fprintf(&b, "    %s 1;\n", c)
		}
		b.WriteString("}\n")
		// 三家 CDN 边缘段并集（XFF/厂商头值落在边缘段不算真实客户端）。
		fmt.Fprintf(&b, "geo $%s $%s {\n    default 0;\n", src, edge)
		for _, c := range allEdge {
			fmt.Fprintf(&b, "    %s 1;\n", c)
		}
		b.WriteString("}\n")
	}
	// clean = 合法且公网；nonedge = clean 且不在任何 CDN 边缘段。
	writeCleanPair := func(ipVar, nonPub, edge, clean, nonedge string) {
		fmt.Fprintf(&b, "map \"$%s|$%s\" $%s {\n    \"~^([^|]+)\\|0$\" $1;\n    default \"\";\n}\n", ipVar, nonPub, clean)
		fmt.Fprintf(&b, "map \"$%s|$%s\" $%s {\n    \"~^([^|]+)\\|0$\" $1;\n    default \"\";\n}\n", clean, edge, nonedge)
	}
	// 1) CF-Connecting-IP：合法且公网即可（CF 头不跳边缘段，与 Go 一致）。
	writeNginxIPGeo("fanout_cf_hdr_ip", "fanout_cf_hdr_nonpub", "fanout_cf_hdr_edge")
	b.WriteString("map \"$fanout_cf_hdr_ip|$fanout_cf_hdr_nonpub\" $fanout_cf_hdr_ok {\n    \"~^([^|]+)\\|0$\" $1;\n    default \"\";\n}\n")
	// 2) CloudFront-Viewer-Address：合法、公网且非边缘。
	writeNginxIPGeo("fanout_cfva_ip", "fanout_cfva_nonpub", "fanout_cfva_edge")
	b.WriteString("map \"$fanout_cfva_ip|$fanout_cfva_nonpub|$fanout_cfva_edge\" $fanout_cfva_ok {\n    \"~^([^|]+)\\|0\\|0$\" $1;\n    default \"\";\n}\n")
	// 3) XFF 最右两项：clean（合法公网）/ nonedge（非边缘）。
	writeNginxIPGeo("fanout_xff_last_ip", "fanout_xff_last_nonpub", "fanout_xff_last_edge")
	writeNginxIPGeo("fanout_xff_prev_ip", "fanout_xff_prev_nonpub", "fanout_xff_prev_edge")
	writeCleanPair("fanout_xff_last_ip", "fanout_xff_last_nonpub", "fanout_xff_last_edge", "fanout_xff_last_clean", "fanout_xff_last_nonedge")
	writeCleanPair("fanout_xff_prev_ip", "fanout_xff_prev_nonpub", "fanout_xff_prev_edge", "fanout_xff_prev_clean", "fanout_xff_prev_nonedge")
	// 取最右非边缘项；没有则取最右合法公网项（哪怕它是边缘）；最多看尾部两项。
	b.WriteString("map $fanout_xff_last_nonedge $fanout_xff_pick1 {\n    \"\" $fanout_xff_prev_nonedge;\n    default $fanout_xff_last_nonedge;\n}\n")
	b.WriteString("map $fanout_xff_pick1 $fanout_xff_pick2 {\n    \"\" $fanout_xff_last_clean;\n    default $fanout_xff_pick1;\n}\n")
	b.WriteString("map $fanout_xff_pick2 $fanout_xff_ip {\n    \"\" $fanout_xff_prev_clean;\n    default $fanout_xff_pick2;\n}\n")
	// 4) Gcore：默认不信 X-Real-IP，只看 XFF；显式打开才加 X-Real-IP 候选。
	gcoreTrust := gcoreTrustXRealIP()
	if gcoreTrust {
		b.WriteString("map $http_x_real_ip $fanout_gcore_xri_ip {\n" +
			"    \"~^([0-9]{1,3}(\\.[0-9]{1,3}){3})$\" $1;\n" +
			"    \"~^([0-9a-fA-F]*:[0-9a-fA-F:]*[0-9a-fA-F])$\" $1;\n" +
			"    default \"\";\n}\n")
		writeNginxIPGeo("fanout_gcore_xri_ip", "fanout_gcore_xri_nonpub", "fanout_gcore_xri_edge")
		writeCleanPair("fanout_gcore_xri_ip", "fanout_gcore_xri_nonpub", "fanout_gcore_xri_edge", "fanout_gcore_xri_clean", "fanout_gcore_xri_ok")
	}
	// 回环对端（隧道端口用）：缺 CF 头/头无效 → 哨兵 0.0.0.0。
	if anyTunnel {
		b.WriteString("geo $remote_addr $fanout_peer_lo {\n    default 0;\n    127.0.0.0/8 1;\n    ::1/128 1;\n}\n")
	}
	// CF 对端最终值：trusted=1 且有合法公网头 → 头值；trusted=1 但缺头/无效 → 0.0.0.0。
	b.WriteString("map \"$fanout_peer_trusted|$fanout_cf_hdr_ok\" $fanout_cf_ok {\n    \"~^1\\|([^|]+)$\" $1;\n    \"~^1\\|$\" 0.0.0.0;\n    default \"\";\n}\n")
	if anyTunnel {
		b.WriteString("map \"$fanout_peer_lo|$fanout_cf_hdr_ok\" $fanout_tun_cf_ok {\n    \"~^1\\|([^|]+)$\" $1;\n    \"~^1\\|$\" 0.0.0.0;\n    default \"\";\n}\n")
	}
	// AWS：peer_aws=1 时 CFVA 优先，否则 XFF；都不可用 → 0.0.0.0。
	b.WriteString("map \"$fanout_peer_aws|$fanout_cfva_ok|$fanout_xff_ip\" $fanout_aws_ip {\n" +
		"    \"~^1\\|([^|]+)\\|.*$\" $1;\n" +
		"    \"~^1\\|\\|(.+)$\" $1;\n" +
		"    \"~^1\\|\" 0.0.0.0;\n" +
		"    default \"\";\n" +
		"}\n")
	// Gcore：peer_gcore=1 时按是否显式信任 X-Real-IP 走不同候选，都不可用 → 0.0.0.0。
	if gcoreTrust {
		b.WriteString("map \"$fanout_peer_gcore|$fanout_gcore_xri_ok|$fanout_xff_ip\" $fanout_gcore_ip {\n" +
			"    \"~^1\\|([^|]+)\\|.*$\" $1;\n" +
			"    \"~^1\\|\\|(.+)$\" $1;\n" +
			"    \"~^1\\|\" 0.0.0.0;\n" +
			"    default \"\";\n" +
			"}\n")
	} else {
		b.WriteString("map \"$fanout_peer_gcore|$fanout_xff_ip\" $fanout_gcore_ip {\n" +
			"    \"~^1\\|(.+)$\" $1;\n" +
			"    \"~^1\\|$\" 0.0.0.0;\n" +
			"    default \"\";\n" +
			"}\n")
	}
	b.WriteString("map $fanout_gcore_ip $fanout_cdn_after_gcore {\n    \"\" $remote_addr;\n    default $fanout_gcore_ip;\n}\n")
	b.WriteString("map $fanout_aws_ip $fanout_cdn_after_aws {\n    \"\" $fanout_cdn_after_gcore;\n    default $fanout_aws_ip;\n}\n")
	b.WriteString("map \"$fanout_cf_ok|$fanout_cdn_after_aws\" $fanout_client_ip_chain {\n    \"~^([^|]+)\\|.*$\" $1;\n    default $fanout_cdn_after_aws;\n}\n")
	// 最终兜底（v1.10.3）：对端属于任一家 CDN 边缘、而最终客户端 IP 是非公网
	// （如 server 级 real_ip 被伪造私网头改写后的 $remote_addr）→ 哨兵 0.0.0.0；
	// 直连本机/局域网管理（对端不是 CDN 边缘）不受影响，仍命中豁免段。
	writeNginxIPGeo("fanout_client_ip_chain", "fanout_client_ip_chain_nonpub", "fanout_client_ip_chain_edge")
	b.WriteString("map \"$fanout_peer_any_cdn|$fanout_client_ip_chain_nonpub\" $fanout_client_ip {\n    \"~^1\\|1$\" 0.0.0.0;\n    default $fanout_client_ip_chain;\n}\n")
	if anyTunnel {
		b.WriteString("map \"$fanout_cf_ok|$fanout_tun_cf_ok\" $fanout_client_ip_tun_chain {\n" +
			"    \"~^([^|]+)\\|.*$\" $1;\n" +
			"    \"~^\\|(.+)$\" $1;\n" +
			"    default $remote_addr;\n" +
			"}\n")
		writeNginxIPGeo("fanout_client_ip_tun_chain", "fanout_client_ip_tun_chain_nonpub", "fanout_client_ip_tun_chain_edge")
		b.WriteString("map \"$fanout_peer_any_cdn|$fanout_client_ip_tun_chain_nonpub\" $fanout_client_ip_tun {\n    \"~^1\\|1$\" 0.0.0.0;\n    default $fanout_client_ip_tun_chain;\n}\n")
	}
	b.WriteString("map $uri $fanout_exempt_uri {\n    default 0;\n")
	for _, re := range nginxJudgeExemptURIs {
		fmt.Fprintf(&b, "    \"%s\" 1;\n", re)
	}
	b.WriteString("}\n")
	for _, port := range keys {
		clientVar := "fanout_client_ip"
		if tunnel[port] {
			clientVar = "fanout_client_ip_tun"
		}
		_, hasProv := ports[port]
		_, hasCustom := custom[port]
		if hasProv {
			v4, v6, err := provinceRangesToCIDRs(db, ports[port])
			if err != nil {
				return "", nil, err
			}
			if len(v4) == 0 && len(v6) == 0 {
				return "", nil, fmt.Errorf("所选省份在离线分省库里没有可用的 IP 段，请先更新离线分省库")
			}
			if len(v4) == 0 {
				warnings = append(warnings, "所选省份在离线分省库里没有 IPv4 段：IPv4 来源将被全部拒绝（回环/私网除外），请先点「更新离线库」")
			}
			if len(v6) == 0 {
				warnings = append(warnings, "所选省份在离线分省库里没有 IPv6 段（或离线库还没有 IPv6 表）：IPv6 来源将被全部拒绝（回环/私网除外），请先点「更新离线库」")
			}
			fmt.Fprintf(&b, "geo $%s $%s {\n    default 0;\n", clientVar, provinceGeoVar(port))
			for _, cidr := range append(append(append([]string{}, portProvExemptV4...), portProvExemptV6...), append(v4, v6...)...) {
				fmt.Fprintf(&b, "    %s 1;\n", cidr)
			}
			b.WriteString("}\n")
		}
		if hasCustom {
			fmt.Fprintf(&b, "geo $%s $%s {\n    default 0;\n", clientVar, customGeoVar(port))
			seen := map[string]bool{}
			for _, cidr := range append(append(append([]string{}, portProvExemptV4...), portProvExemptV6...), custom[port]...) {
				if seen[cidr] || !validIPOrCIDR(cidr) || nginxGeoBadIP(cidr) {
					continue
				}
				seen[cidr] = true
				fmt.Fprintf(&b, "    %s 1;\n", cidr)
			}
			b.WriteString("}\n")
			if hasProv && orPorts[port] {
				fmt.Fprintf(&b, "map \"$%s:$%s\" $%s {\n    \"0:0\" 0;\n    default 1;\n}\n",
					provinceGeoVar(port), customGeoVar(port), allowGeoVar(port))
			}
		}
		if r, ok := orSrc[port]; ok {
			renderSourceGeo(&b, port, r)
		}
		c1, c2 := "1", "1"
		if hasProv {
			c1 = "$" + provinceGeoVar(port)
			if orPorts[port] {
				c1 = "$" + allowGeoVar(port)
			}
		}
		if hasCustom && !orPorts[port] {
			c2 = "$" + customGeoVar(port)
		}
		fmt.Fprintf(&b, "map \"$fanout_exempt_uri:%s:%s\" $%s {\n    \"~^1:\" 1;\n    \"0:1:1\" 1;\n    default 0;\n}\n",
			c1, c2, gateGeoVar(port))
		// v1.10.0：该端口开了端口连接日志时，给 nginx 403 拒绝接一条条件
		// 拒绝日志（access_log ... if=$fanout_reject_log_<端口>，只在门变量
		// = 0、请求被 403 挡住时写一行，正常请求 0 写入）。
		//   - log_format 每端口一个（变量名带端口：$fanout_prov_<p> /
		//     $fanout_custom_<p> 只有对应的限制存在时才定义，单个公共格式
		//     写不了未定义的变量，nginx -t 会报 unknown variable）；
		//   - 没设的那一项记常量 1（= 该项不拦），Go 侧据此推原因；
		//   - $request_uri 原样（未解码、不含空格；$uri 会把 %20 解成空格，
		//     能往空格分隔的日志行里塞假字段）。
		if logEnabled[port] {
			// log_format 不写在这里：它必须在引用它的 access_log 之前解析，
			// 独立放 00-fanout-reject-log.conf（见 renderNginxRejectLogFmt /
			// nginxRejectLogFmtPath）。geo 文件只留条件日志 map（map 允许
			// 源变量后定义）。
			fmt.Fprintf(&b, "map $%s $%s {\n    \"0\" 1;\n    default 0;\n}\n",
				gateGeoVar(port), nginxRejectLogVar(port))
		}
	}
	return b.String(), warnings, nil
}

// nginxPortTunnelSet 把本机隧道回源端口集合收窄到当前受限端口（ports /
// custom）里：geo 判定与 00-fanout-reject-log.conf 的 client 字段都用它，
// 保证隧道端口两处口径一致。
func nginxPortTunnelSet(ports map[int][]string, custom map[int][]string, tunnel map[int]bool) map[int]bool {
	out := map[int]bool{}
	for p := range tunnel {
		if _, ok := ports[p]; ok {
			out[p] = true
		} else if _, ok := custom[p]; ok {
			out[p] = true
		}
	}
	return out
}

// renderNginxRejectLogFmt 生成 00-fanout-reject-log.conf 内容：开了端口连接
// 日志的受限端口各一条 log_format fanout_reject_<端口>。没有需要写的端口
// 返回空串（调用方据此删除文件，不留空文件）。
func renderNginxRejectLogFmt(ports map[int][]string, custom map[int][]string) string {
	return renderNginxRejectLogFmtPorts(ports, custom, nginxRejectLogEnabledPorts(),
		nginxPortTunnelSet(ports, custom, tunnelTargetPorts()))
}

// renderNginxRejectLogFmtPorts 同 renderNginxRejectLogFmt，logEnabled 由调用方
// 快照传入；tunnel 是隧道回源端口集合（与 geo 判定的 clientVar 同口径）。
// 隧道端口的 client 记 $fanout_client_ip_tun（$fanout_client_ip 对回环对端
// 只会是 127.0.0.1），普通端口仍记 $fanout_client_ip。log_format 用
// escape=json 的 JSON 行：头值含空白/引号/异常字符时 nginx 会转义，解析端
// 不会因字段数不对整行丢弃（v1.10.3）。
func renderNginxRejectLogFmtPorts(ports map[int][]string, custom map[int][]string, logEnabled map[int]bool, tunnel map[int]bool) string {
	keySet := map[int]bool{}
	for p := range ports {
		keySet[p] = true
	}
	for p := range custom {
		keySet[p] = true
	}
	keys := make([]int, 0, len(keySet))
	for p := range keySet {
		keys = append(keys, p)
	}
	sort.Ints(keys)
	var lines []string
	for _, port := range keys {
		if !logEnabled[port] {
			continue
		}
		_, hasProv := ports[port]
		_, hasCustom := custom[port]
		provExpr, customExpr := "1", "1"
		if hasProv {
			provExpr = "$" + provinceGeoVar(port)
		}
		if hasCustom {
			customExpr = "$" + customGeoVar(port)
		}
		clientExpr := "$fanout_client_ip"
		if tunnel[port] {
			clientExpr = "$fanout_client_ip_tun"
		}
		lines = append(lines, fmt.Sprintf("log_format %s escape=json '{\"ts\":\"$time_iso8601\",\"port\":%d,\"client\":\"%s\",\"peer\":\"$remote_addr\",\"prov\":\"%s\",\"custom\":\"%s\",\"host\":\"$host\",\"uri\":\"$request_uri\"}';",
			nginxRejectFormatName(port), port, clientExpr, provExpr, customExpr))
	}
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("# fanout 生成：端口连接日志的 403 拒绝日志格式（log_format 必须在站点 access_log 之前加载，故独立为 00- 前缀文件）。勿手改。\n")
	for _, ln := range lines {
		b.WriteString(ln)
		b.WriteString("\n")
	}
	return b.String()
}

func provinceInjectBegin(port int) string {
	return "# fanout-province-" + strconv.Itoa(port) + " begin"
}
func provinceInjectEnd(port int) string {
	return "# fanout-province-" + strconv.Itoa(port) + " end"
}

// provinceAccessLogOffRestore 注入块里的还原标记：这个 server 块原来有
// 同级 `access_log off;`（nginx 语义：同级 off 会关掉这一层全部 access_log，
// 403 拒绝日志就一条也写不出来）。注入时把 off 摘掉、在块里留这个标记，
// 剥离注入（清除限制 / 关闭端口日志）时还原成 `access_log off;`。
const provinceAccessLogOffRestore = "# fanout-accesslog-off restore"

// nginxRejectLogPath 拒绝日志文件（nginx 写，panel tail 后转进各端口的
// .deny.log）。固定路径 /var/log/nginx 下，nginx master 以 root 打开、
// 写用 O_APPEND，截断后照常写。变量方便单测替换。
var nginxRejectLogFilePath = "/var/log/nginx/fanout-reject.log"

func nginxRejectLogPath() string { return nginxRejectLogFilePath }

// nginxRejectFormatName 每端口一个 log_format 名。
func nginxRejectFormatName(port int) string { return "fanout_reject_" + strconv.Itoa(port) }

// nginxRejectLogVar 每端口的条件日志开关变量（$fanout_gate_<端口> = 0 时 1）。
func nginxRejectLogVar(port int) string { return "fanout_reject_log_" + strconv.Itoa(port) }

// nginxRejectLogEnabledPorts 开了端口连接日志的端口（只有这些端口的 403
// 拒绝才写 nginx 拒绝日志，与 nft 内核日志规则同口径：没开日志的端口不写）。
func nginxRejectLogEnabledPorts() map[int]bool {
	return connLogEnabledPorts()
}

// stripProvinceInjections 去掉文件里全部 fanout 地区判定注入块。注入块里
// 带 provinceAccessLogOffRestore 标记时，在块原来的位置还原 `access_log off;`。
func stripProvinceInjections(lines []string) []string {
	var out []string
	skip := false
	restoreOff := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "# fanout-province-") && strings.HasSuffix(t, " begin") {
			skip = true
			restoreOff = false
			continue
		}
		if skip {
			if t == provinceAccessLogOffRestore {
				restoreOff = true
			}
			if strings.HasPrefix(t, "# fanout-province-") && strings.HasSuffix(t, " end") {
				skip = false
				if restoreOff {
					out = append(out, "    access_log off;")
					restoreOff = false
				}
			}
			continue
		}
		out = append(out, ln)
	}
	return out
}

// isAccessLogOffDirective 这一行是不是 `access_log off;`（容忍多余空白）。
func isAccessLogOffDirective(t string) bool {
	t = strings.TrimSpace(t)
	if !strings.HasSuffix(t, ";") {
		return false
	}
	f := strings.Fields(strings.TrimSuffix(t, ";"))
	return len(f) == 2 && f[0] == "access_log" && f[1] == "off"
}

// serverLevelAccessLogDirectiveLines 块里直接子级（server 层，不是 location 里）
// 的全部 access_log 指令行号。
func serverLevelAccessLogDirectiveLines(lines []string, blk nginxServerBlock) []int {
	var out []int
	depth := 0
	for i := blk.start; i <= blk.end && i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if i == blk.start {
			depth = strings.Count(t, "{") - strings.Count(t, "}")
			continue
		}
		if depth == 1 && (strings.HasPrefix(t, "access_log ") || strings.HasPrefix(t, "access_log\t")) && strings.HasSuffix(t, ";") {
			out = append(out, i)
		}
		depth += strings.Count(t, "{") - strings.Count(t, "}")
	}
	return out
}

// nginxHTTPLevelAccessLogDirectives 收集 http 级（不在 server/location 内）
// 继承的 access_log 指令（从主配置及其 http 级 include 展开）：注入 server 级
// 条件拒绝日志时，若原 server 块没有同级 access_log，需要把 http 级日志照抄
// 一份进块里，否则 server 级新指令会整个覆盖继承的默认访问日志。跳过
// access_log off（原本就是关日志）。
func nginxHTTPLevelAccessLogDirectives() []string {
	var out []string
	seenFile := map[string]bool{}
	seenLine := map[string]bool{}
	addLog := func(t string) {
		t = strings.TrimSpace(t)
		if !(strings.HasPrefix(t, "access_log ") || strings.HasPrefix(t, "access_log\t")) {
			return
		}
		if !strings.HasSuffix(t, ";") || isAccessLogOffDirective(t) {
			return
		}
		t = nginxCustomFirewallSpecKey(t) // 压缩空白
		if seenLine[t] {
			return
		}
		seenLine[t] = true
		out = append(out, t)
	}
	stripComment := func(line string) string {
		quote := byte(0)
		for i := 0; i < len(line); i++ {
			c := line[i]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
				continue
			}
			if c == '#' {
				return line[:i]
			}
		}
		return line
	}
	// stripBraces 去掉引号内的花括号，避免 log_format 里花括号影响块深度。
	countBraces := func(line string) (opens, closes int) {
		quote := byte(0)
		for i := 0; i < len(line); i++ {
			c := line[i]
			if quote != 0 {
				if c == quote {
					quote = 0
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
				continue
			}
			switch c {
			case '{':
				opens++
			case '}':
				closes++
			}
		}
		return
	}
	var walk func(path string, stack []string, depth int)
	walk = func(path string, stack []string, depth int) {
		canon := canonicalNginxPath(path)
		if depth > 6 || seenFile[canon] {
			return
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			return
		}
		seenFile[canon] = true
		inHTTP := len(stack) > 0 && stack[len(stack)-1] == "http"
		for _, raw := range strings.Split(string(blob), "\n") {
			line := strings.TrimSpace(stripComment(raw))
			if line == "" {
				continue
			}
			if inHTTP && (strings.HasPrefix(line, "access_log ") || strings.HasPrefix(line, "access_log\t")) {
				addLog(line)
			}
			if inHTTP && (strings.HasPrefix(line, "include ") || strings.HasPrefix(line, "include\t")) {
				parts := strings.Split(line, ";")
				if len(parts) >= 1 {
					target := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(parts[0]), "include"))
					if target != "" {
						if !filepath.IsAbs(target) {
							target = filepath.Join(filepath.Dir(nginxMainConfFile()), target)
						}
						matches, _ := filepath.Glob(target)
						for _, m := range matches {
							if st, serr := os.Stat(m); serr == nil && !st.IsDir() {
								walk(m, stack, depth+1)
							}
						}
					}
				}
				continue
			}
			// 更新块栈：一行可能同时含 { 和 } 或头尾（如 http {）。
			// 本轮只关心 http / server 两类块名，其余块用 "*" 占位，
			// 只要不在 server 内、且仍在 http 内。
			opens, closes := countBraces(line)
			for k := 0; k < opens; k++ {
				if braceIdx := strings.Index(line, "{"); braceIdx >= 0 {
					head := strings.TrimSpace(line[:braceIdx])
					name := strings.Fields(head)
					kind := "*"
					if len(name) > 0 {
						kind = name[0]
					}
					stack = append(stack, kind)
				}
			}
			for k := 0; k < closes && len(stack) > 0; k++ {
				stack = stack[:len(stack)-1]
			}
			inHTTP = len(stack) > 0 && stack[len(stack)-1] == "http"
		}
	}
	walk(nginxMainConfFile(), nil, 0)
	return out
}

// injectProvinceChecks 给服务 ports（地区）或 customPorts（特定 IP）中
// 端口的 server 块注入判定行（先剥旧注入再按当前状态注入，幂等；
// SNI 后端块按对外 443 注入）。判定行只看门变量 $fanout_gate_<端口>
// （与/或组合、豁免路径都已在 geo 文件里合成），orPorts 只为兼容
// 旧调用保留。开了端口连接日志的端口同时注入条件拒绝日志
// （access_log <拒绝日志> <每端口格式> if=$fanout_reject_log_<端口>，
// 只在门变量 = 0 时写一行）；块里同级有 `access_log off;` 时先摘掉它并
// 留还原标记（见 provinceAccessLogOffRestore），否则 nginx 会把这一层
// 的 access_log 全关掉、拒绝日志一条也不落盘。块里没有同级 access_log
// 时，把 http 级继承的 access_log 照抄进注入块，避免新加 server 级
// access_log 把站点继承的默认访问日志静默吞掉（v1.10.3）。
// 返回新内容与实际注入到的端口集合。
func injectProvinceChecks(blob []byte, ports map[int][]string, orPorts map[int]bool, customPorts map[int]bool) ([]byte, map[int]bool) {
	return injectProvinceChecksWithLog(blob, ports, orPorts, customPorts, nginxRejectLogEnabledPorts())
}

// injectProvinceChecksWithLog 同 injectProvinceChecks，logPorts 由调用方快照传入。
func injectProvinceChecksWithLog(blob []byte, ports map[int][]string, orPorts map[int]bool, customPorts map[int]bool, logPorts map[int]bool) ([]byte, map[int]bool) {
	lines := stripProvinceInjections(strings.Split(string(blob), "\n"))
	blocks := nginxServerBlocks(lines)
	injected := map[int]bool{}
	var inheritedAccessLogs []string
	inheritedLoaded := false
	loadInherited := func() []string {
		if !inheritedLoaded {
			inheritedLoaded = true
			inheritedAccessLogs = nginxHTTPLevelAccessLogDirectives()
		}
		return inheritedAccessLogs
	}
	// 从后往前插入，行号不失效
	for i := len(blocks) - 1; i >= 0; i-- {
		blk := blocks[i]
		var targets []int
		seen := map[int]bool{}
		for _, p := range blk.effectivePorts() {
			_, hasProv := ports[p]
			if (hasProv || customPorts[p]) && !seen[p] {
				seen[p] = true
				targets = append(targets, p)
			}
		}
		if len(targets) == 0 {
			continue
		}
		for _, p := range targets {
			injected[p] = true
		}
		if blk.start == blk.end {
			// 单行 server { ... }：把判定行展开进块内，插到行外会
			// 落到 http 级导致 nginx -t 失败/判定失效（单行块不碰
			// access_log，也不加拒绝日志行）。
			var inject []string
			for _, p := range targets {
				inject = append(inject, "    "+provinceInjectBegin(p),
					fmt.Sprintf("    if ($%s = 0) { return 403; }", gateGeoVar(p)),
					"    "+provinceInjectEnd(p))
			}
			line := lines[blk.start]
			j := strings.Index(line, "{")
			if j < 0 {
				continue
			}
			expanded := []string{line[:j+1]}
			expanded = append(expanded, inject...)
			expanded = append(expanded, "    "+strings.TrimSpace(line[j+1:]))
			next := make([]string, 0, len(lines)+len(expanded))
			next = append(next, lines[:blk.start]...)
			next = append(next, expanded...)
			next = append(next, lines[blk.start+1:]...)
			lines = next
			continue
		}
		needLog := false
		for _, p := range targets {
			if logPorts[p] {
				needLog = true
				break
			}
		}
		offLine := -1
		hasExplicitLog := false
		if needLog {
			for _, idx := range serverLevelAccessLogDirectiveLines(lines, blk) {
				if isAccessLogOffDirective(lines[idx]) {
					if offLine < 0 {
						offLine = idx
					}
				} else {
					hasExplicitLog = true
				}
			}
		}
		var inject []string
		restoreMarked := false
		copyInherited := false
		for _, p := range targets {
			inject = append(inject, "    "+provinceInjectBegin(p))
			if logPorts[p] {
				if offLine >= 0 && !restoreMarked {
					inject = append(inject, "    "+provinceAccessLogOffRestore)
					restoreMarked = true
				}
				// 原块没有任何同级 access_log：把 http 级继承的日志照抄一份，
				// 避免 server 级新指令覆盖继承的默认访问日志。
				if !hasExplicitLog && offLine < 0 && !copyInherited {
					copyInherited = true
					for _, d := range loadInherited() {
						inject = append(inject, "    "+d)
					}
				}
				inject = append(inject, fmt.Sprintf("    access_log %s %s if=$%s;",
					nginxRejectLogPath(), nginxRejectFormatName(p), nginxRejectLogVar(p)))
			}
			inject = append(inject, fmt.Sprintf("    if ($%s = 0) { return 403; }", gateGeoVar(p)),
				"    "+provinceInjectEnd(p))
		}
		if restoreMarked {
			lines = append(lines[:offLine], lines[offLine+1:]...)
		}
		next := make([]string, 0, len(lines)+len(inject))
		next = append(next, lines[:blk.start+1]...)
		next = append(next, inject...)
		next = append(next, lines[blk.start+1:]...)
		lines = next
	}
	return []byte(strings.Join(lines, "\n")), injected
}

// injectProvinceChecksBytes 只取注入后内容（测试用）。
func injectProvinceChecksBytes(blob []byte, ports map[int][]string, orPorts map[int]bool, customPorts map[int]bool) []byte {
	out, _ := injectProvinceChecks(blob, ports, orPorts, customPorts)
	return out
}

// syncNginxProvince 按状态重建 geo 配置 + 注入判定行，nginx -t 校验，
// 失败回滚全部改动文件。无 nginx 判定端口时清掉注入与 geo 内容。
func syncNginxProvince() error {
	_, err := syncNginxProvinceWarn()
	return err
}

// syncNginxProvinceWarn 同 syncNginxProvince，另返回需要明说的警告
// （省份缺段、已有 foreign real_ip_header 还原可能不准）。
func syncNginxProvinceWarn() ([]string, error) {
	if !nginxInstalled() {
		return nil, nil
	}
	nginxRealIPMu.Lock()
	defer nginxRealIPMu.Unlock()
	return syncNginxProvinceLocked()
}

func syncNginxProvinceLocked() ([]string, error) {
	// 拒绝日志开关在同步入口快照一次，全程传参复用（避免中途切换导致
	// 同一轮渲染与注入口径不一致而整次回滚）。
	logPorts := nginxRejectLogEnabledPorts()
	ports := nginxProvincePorts()
	custom := nginxCustomPorts()
	orSrc := nginxOrSourceRestricts(ports)
	orPorts := map[int]bool{}
	for p := range orSrc {
		orPorts[p] = true
	}
	for p := range custom {
		if _, hasProv := ports[p]; hasProv && orActiveProto(p, "tcp") {
			orPorts[p] = true
		}
	}
	customPorts := map[int]bool{}
	for p := range custom {
		customPorts[p] = true
	}
	tunnel := nginxPortTunnelSet(ports, custom, tunnelTargetPorts())
	geoWant, warnings, err := renderNginxProvinceGeoTLog(ports, provinceDBCurrent(), orSrc, custom, orPorts, tunnel, logPorts)
	if err != nil {
		return nil, err
	}
	rejectFmtWant := renderNginxRejectLogFmtPorts(ports, custom, logPorts, tunnel)
	// 443 SNI 分流的 stream 层判定（偷自己 Reality / 无 SNI 分支）。
	streamText, streamOn := streamSNIActive()
	streamWant := ""
	if streamOn && streamJudgeInstalled(streamText) {
		sw, serr := renderStreamLimitCurrent()
		if serr != nil {
			return nil, serr
		}
		streamWant = sw
	} else if streamOn && streamConfHasJudgedBranches(streamText) {
		// 保存入口已先拦（streamJudgeNotReadyErr）；这里只可能是分流
		// 配置被外部改回旧形态，不因此挡住其他端口的同步，明说即可。
		_, has443Prov := ports[streamJudgePort]
		_, has443Custom := custom[streamJudgePort]
		if has443Prov || has443Custom {
			warnings = append(warnings, errStreamJudgeNotReady.Error())
			log.Printf("%v", errStreamJudgeNotReady)
		}
	}
	if (len(ports) > 0 || len(custom) > 0) && nginxHasForeignRealIPHeader() {
		warnings = append(warnings, "nginx 主配置或站点里有别的 real_ip_header：fanout 判定按原始对端是否在 Cloudflare / AWS CloudFront / Gcore 段采信对应厂商的头，那份配置若把来源改成别的头，判定可能不准，请检查")
	}
	type change struct {
		path string
		old  []byte
		had  bool
	}
	var changed []change
	rollback := func() {
		for _, c := range changed {
			if c.had {
				_ = writeFileAtomic(c.path, c.old, 0644)
			} else {
				_ = os.Remove(c.path)
			}
		}
	}
	apply := func(path string, want []byte) error {
		old, rerr := os.ReadFile(path)
		had := rerr == nil
		if had && string(old) == string(want) {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := writeFileAtomic(path, want, 0644); err != nil {
			return err
		}
		changed = append(changed, change{path, old, had})
		return nil
	}
	// 先刷新 server 级真实 IP 还原（只影响 fanout 自己的站点）。失败只
	// 记警告不挡判定：geo 判定按原始对端是否在 CF 段决定采信
	// CF-Connecting-IP（$fanout_peer_trusted），不依赖 real_ip 模块。
	if err := ensureNginxRealIPLocked(); err != nil {
		log.Printf("nginx 真实 IP 还原刷新失败（不影响地区/特定 IP 判定）: %v", err)
		if len(ports) > 0 || len(custom) > 0 {
			warnings = append(warnings, "nginx 真实 IP 还原未刷新（"+err.Error()+"）：不影响地区/特定 IP 判定，只影响 fanout 站点日志里的来源 IP")
		}
	}
	// 拒绝日志格式与 geo 同一事务：没有要写的端口就删掉旧文件（不留空
	// 文件）；nginx -t 失败时随其他文件一起回滚（新文件删除、旧内容还原）。
	rejectFmtPath := nginxRejectLogFmtPath()
	if rejectFmtWant == "" {
		if old, rerr := os.ReadFile(rejectFmtPath); rerr == nil {
			if err := os.Remove(rejectFmtPath); err != nil && !os.IsNotExist(err) {
				rollback()
				return nil, err
			}
			changed = append(changed, change{rejectFmtPath, old, true})
		}
	} else if err := apply(rejectFmtPath, []byte(rejectFmtWant)); err != nil {
		rollback()
		return nil, err
	}
	if err := apply(nginxProvinceGeoConfPath(), []byte(geoWant)); err != nil {
		rollback()
		return nil, err
	}
	if streamWant != "" {
		if err := apply(nginxStreamLimitConfPath(), []byte(streamWant)); err != nil {
			rollback()
			return nil, err
		}
	}
	injectedAll := map[int]bool{}
	for _, path := range nginxSiteFilesAll() {
		if canonicalNginxPath(path) == canonicalNginxPath(nginxProvinceGeoConfPath()) ||
			canonicalNginxPath(path) == canonicalNginxPath(nginxRejectLogFmtPath()) ||
			canonicalNginxPath(path) == canonicalNginxPath(nginxRealIPConfPath()) {
			continue
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		next, injected := injectProvinceChecksWithLog(blob, ports, orPorts, customPorts, logPorts)
		for p := range injected {
			injectedAll[p] = true
		}
		if string(next) == string(blob) {
			continue
		}
		if err := apply(path, next); err != nil {
			rollback()
			return nil, err
		}
	}
	// 注入落空（站点删了/被接管/未识别）不能静默失效：报错回滚，
	// 保存路径据此拒绝、对账日志可见，界面风险提示同步标明。
	for p := range ports {
		if !injectedAll[p] {
			rollback()
			return nil, fmt.Errorf("端口 %d 的 nginx 站点不存在或未识别，地区限制判定无处注入、未生效", p)
		}
	}
	for p := range custom {
		if !injectedAll[p] {
			rollback()
			return nil, fmt.Errorf("端口 %d 的 nginx 站点不存在或未识别，特定 IP 判定无处注入、未生效", p)
		}
	}
	if len(changed) > 0 {
		if err := nginxTest(); err != nil {
			rollback()
			return nil, fmt.Errorf("端口地区限制 nginx 配置未通过校验，已回滚: %w", err)
		}
		if err := nginxReloadTested(); err != nil {
			rollback()
			_ = nginxApply()
			return nil, err
		}
	}
	// 或模式地区命中要能过防火墙拦截：同步 script_input 地区集合
	// accept（与模式/单设清掉）。文件已落地后做，失败报错由分钟
	// 对账重试，期间保持与逻辑（fail-closed）。
	for port := range ports {
		if err := syncOrRegionAccepts(port, len(changed) > 0); err != nil {
			return nil, fmt.Errorf("同步端口 %d 地区放行规则失败: %w", port, err)
		}
	}
	// 地区限制已清除/回滚的端口：地区集合 accept 残留会绕过来源限制，清掉。
	// nft 判定端口的或 accept 不在这里动（provinces 非空）。
	for _, port := range orRegionAcceptPorts() {
		if len(portAllowedProvincesOf(port)) == 0 {
			if err := removeOrRegionAccepts(port); err != nil {
				return nil, fmt.Errorf("清理端口 %d 地区放行残留失败: %w", port, err)
			}
			_ = saveNftRules()
		}
	}
	return warnings, nil
}

// portCustomRuleScriptManaged 该端口 TCP 特定 IP 放行规则是否带
// ScriptManaged comment（面板/脚本写的；手工规则不迁移、不动）。
func portCustomRuleScriptManaged(port int) bool {
	for _, line := range strings.Split(nftChain("inet filter script_input"), "\n") {
		p, proto, mode, _, ok := parseAcceptRule(line)
		if ok && p == port && proto == "tcp" && mode.Mode == ipModeCustom &&
			strings.Contains(line, `comment "ScriptManaged"`) {
			return true
		}
	}
	return false
}

// nftAddrKey 把 IP/CIDR 规范成 nft 列规则时的写法（小写、压缩 IPv6、
// 网络地址、/32 与 /128 省略），用来比对状态与内核规则。用户填的
// 「2001:DB8::1」「1.2.3.4/32」「10.0.0.5/24」nft 显示成
// 「2001:db8::1」「1.2.3.4」「10.0.0.0/24」，不规范化比对会每分钟
// 判不一致、反复删加整组放行规则（删加之间的新连接被丢）。
func nftAddrKey(s string) string {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		p = p.Masked()
		if p.Bits() == p.Addr().BitLen() {
			return p.Addr().String()
		}
		return p.String()
	}
	return strings.ToLower(s)
}

// nginxCustomFirewallSpecs nginx 网页端口特定 IP 限制的防火墙 TCP 放行
// 规则原文：特定 IP 逐个写 ip/ip6 saddr，三家 CDN 回源段（Cloudflare /
// AWS CloudFront / Gcore）用 nft 集合引用（@cf_ipv4 等 6 个集合）。
// Gcore 公开段是上千个 /32，逐个展开成规则会把 nft 规则数打爆（每条规则
// 逐包线性匹配），必须走集合；集合内容由 syncCDNIPs / 后台刷新同步。
//
// 或模式（特定 IP + 地区、两个都满足关）例外：防火墙 TCP 不再按来源
// 预筛，整端口放行到 nginx 层统一判「特定 IP 或 地区」（http gate +
// 443 stream 判定，豁免路径也在 nginx 层放行）。此前靠 script_input
// 地区集合 accept 让省内直连过防火墙，集合被 flush/内容过期时 accept
// 永不命中、省内非名单 IP 在到达 nginx 前被默认 drop，且对账只查集合
// 存在不查元素、修不回来（2026-12-30 huang 实测：四川 IP + 四川地区
// + 或模式直连打不开）。443 须 stream 判定已装上才放开（Reality/无
// SNI 分支有人判），没装上保持旧预筛口径。
func nginxCustomFirewallSpecs(port int, ips []string) []string {
	base := "tcp dport " + strconv.Itoa(port)
	if portProvinceModeOf(port) == "nginx" && orActiveProto(port, "tcp") &&
		(port != streamJudgePort || streamJudgeReady()) {
		return []string{base}
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" || !validIPOrCIDR(ip) || nginxGeoBadIP(ip) {
			continue
		}
		canon := nftAddrKey(ip)
		if seen[canon] {
			continue
		}
		seen[canon] = true
		if strings.Contains(canon, ":") {
			out = append(out, "ip6 saddr "+canon+" "+base)
		} else {
			out = append(out, "ip saddr "+canon+" "+base)
		}
	}
	for _, v := range cdnVendors {
		out = append(out, "ip saddr @"+v.set4+" "+base)
		out = append(out, "ip6 saddr @"+v.set6+" "+base)
	}
	return out
}

// cdnVendorCIDRsByFamily 某家厂商当前边沿段按族拆开（v4/v6）。
func cdnVendorCIDRsByFamily(key string) [2][]string {
	cidrs, _ := cdnVendorEdgeRanges(key)
	var out [2][]string
	for _, c := range cidrs {
		if strings.Contains(c, ":") {
			out[1] = append(out[1], c)
		} else {
			out[0] = append(out[0], c)
		}
	}
	return out
}

// nginxCDNSetMatches 某厂商 IPv4/IPv6 nft 集合元素是否与当前段一致
// （规范化比较：小写、压缩 IPv6、网络地址；/32 与 /128 省略写法同 nftAddrKey）。
func nginxCDNSetMatches(set string, want []string) bool {
	got := cdnSetElements(set)
	if len(got) == 0 || len(got) != len(want) {
		return false
	}
	counts := map[string]int{}
	for _, w := range want {
		counts[nftAddrKey(w)]++
	}
	for _, g := range got {
		k := nftAddrKey(g)
		if counts[k] == 0 {
			return false
		}
		counts[k]--
	}
	for _, n := range counts {
		if n != 0 {
			return false
		}
	}
	return true
}

// ensureNginxCustomCDNSets 确保 6 个 CDN nft 集合存在且与当前段（CF 内置
// 快照 / 各厂商已同步文件）一致：集合空着（还没点过「仅 CDN IP」同步）
// 或段文件刷新后集合已过时（v1.10.3：以前只要集合非空就永远跳过，段刷新
// 后新边缘 IP 被防火墙丢）都会用当前段重新 flush+add；已一致时跳过，避免
// 分钟对账无谓重写 nft。
func ensureNginxCustomCDNSets() error {
	if err := ensureCDNSets(); err != nil {
		return err
	}
	ok := map[string]cdnFetched{}
	for _, v := range cdnVendors {
		fams := cdnVendorCIDRsByFamily(v.key)
		if len(fams[0]) == 0 || len(fams[1]) == 0 {
			continue // 没同步过的厂商（AWS/Gcore 空列表）不动，避免写空 add element
		}
		if nginxCDNSetMatches(v.set4, fams[0]) && nginxCDNSetMatches(v.set6, fams[1]) {
			continue
		}
		ok[v.key] = cdnFetched{key: v.key, v4: fams[0], v6: fams[1]}
	}
	if len(ok) == 0 {
		return nil
	}
	return applyCDNSets(ok)
}

// nginxCustomFirewallSpecKey 规则原文归一化空白（比较用）。
func nginxCustomFirewallSpecKey(spec string) string {
	return strings.Join(strings.Fields(spec), " ")
}

// nginxCustomFirewallInSync 防火墙 TCP 放行是不是正好期望形态（单设特定 IP：
// 「特定 IP ∪ 三家 CDN 集合」；或模式：整端口放行到 nginx 层统一判定）。
func nginxCustomFirewallInSync(port int, ips []string) bool {
	want := map[string]bool{}
	for _, s := range nginxCustomFirewallSpecs(port, ips) {
		want[nginxCustomFirewallSpecKey(s)] = true
	}
	got := map[string]bool{}
	for _, line := range strings.Split(nftChain("inet filter script_input"), "\n") {
		p, proto, _, spec, ok := parseAcceptRule(line)
		if !ok || p != port || proto != "tcp" {
			continue
		}
		got[nginxCustomFirewallSpecKey(spec)] = true
	}
	if len(got) != len(want) {
		return false
	}
	for s := range want {
		if !got[s] {
			return false
		}
	}
	return true
}

// applyNginxCustomFirewall 把端口 TCP 放行规则重写成期望形态（单设：
// 「特定 IP ∪ 三家 CDN 集合」；或模式：整端口放行到 nginx 层统一判定，
// 先删旧规则再写，失败回滚到操作前）。
func applyNginxCustomFirewall(port int, ips []string) error {
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令，无法放行端口")
	}
	if err := ensureNftBase(); err != nil {
		return err
	}
	if err := ensureNginxCustomCDNSets(); err != nil {
		return err
	}
	specs := nginxCustomFirewallSpecs(port, ips)
	prev, err := deletePortProtoRules(port, "tcp")
	if err != nil {
		restoreSpecs(prev)
		_ = saveNftRules()
		return err
	}
	rollback := func() {
		_, _ = deletePortProtoRules(port, "tcp")
		restoreSpecs(prev)
		_ = saveNftRules()
	}
	for _, spec := range specs {
		if err := nftAddSpec(spec); err != nil {
			rollback()
			return err
		}
	}
	if err := saveNftRules(); err != nil {
		rollback()
		return fmt.Errorf("保存 nft 规则失败，已回滚: %w", err)
	}
	return nil
}

// ensureNginxCustomFirewall 把 nginx 特定 IP 端口的防火墙 TCP 放行对成
// 期望形态（单设「特定 IP ∪ 三家 CDN 集合」/ 或模式整端口放行到 nginx
// 层；放行被外部删掉时补回、CDN 段刷新后跟上、存量或配置升级后分钟
// 对账自动迁到新形态，不用用户删了重设）。
// 对账在保存锁外跑：动手前再读一次状态，用户刚改/清了该端口特定 IP
// 就不拿旧列表覆盖（否则清除后防火墙被写回旧白名单、状态已空没人再对）。
func ensureNginxCustomFirewall(port int, ips []string) error {
	if !haveCmd("nft") || nginxCustomFirewallInSync(port, ips) {
		return nil
	}
	if cur := portCustomIPsOf(port); !sameStringSet(cur, ips) {
		return nil
	}
	return applyNginxCustomFirewall(port, ips)
}

func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		if m[s] == 0 {
			return false
		}
		m[s]--
	}
	return true
}

// nginxCustomMigratedMarker 特定 IP 一次性迁移做完的标记：之后脚本
// （SSH 菜单）写的 ScriptManaged 白名单按用户意图保持防火墙判定，
// 不再每分钟被转成 nginx 层判定。
func nginxCustomMigratedMarker() string {
	return filepath.Join(panelPaths().UserManagerDir, ".nginx_custom_ip_migrated")
}

// nginxPortServerNames 服务该端口（含 SNI 分流映射的 443）的 server_name。
func nginxPortServerNames(port int) []string {
	seen := map[string]bool{}
	var out []string
	nameRe := regexp.MustCompile(`(?:^|[;{]\s*)server_name\s+([^;]+);`)
	for _, path := range nginxSiteFilesAll() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(string(blob), "\n")
		for _, blk := range nginxServerBlocks(lines) {
			hit := false
			for _, p := range blk.effectivePorts() {
				if p == port {
					hit = true
				}
			}
			if !hit {
				continue
			}
			for i := blk.start; i <= blk.end && i < len(lines); i++ {
				for _, m := range nameRe.FindAllStringSubmatch(strings.TrimSpace(lines[i]), -1) {
					for _, n := range strings.Fields(m[1]) {
						n = strings.ToLower(strings.Trim(n, "."))
						if n == "" || n == "_" || strings.ContainsAny(n, "*~$") || seen[n] {
							continue
						}
						seen[n] = true
						out = append(out, n)
					}
				}
			}
		}
	}
	return out
}

// lookupHostIPs 解析域名（测试可替换）。
var lookupHostIPs = func(name string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		return nil
	}
	return addrs
}

// portHasCDNSources 该端口实际有 CDN 回源：端口上有开了 CDN 的节点，
// 或服务该端口的站点域名解析到 Cloudflare 段（小黄云）。只有这种端口
// 的旧 nft 特定 IP 才需要迁到 nginx 层（不迁 CDN 回源会被防火墙挡）；
// 没有 CDN 的保持纯防火墙按对端判定。
func portHasCDNSources(port int) bool {
	if len(portCDNNodeTags(port)) > 0 {
		return true
	}
	names := nginxPortServerNames(port)
	if len(names) > 20 {
		names = names[:20]
	}
	for _, n := range names {
		for _, ip := range lookupHostIPs(n) {
			if a, err := netip.ParseAddr(ip); err == nil && isAnyCDNEdgeIP(a.Unmap().String()) {
				return true
			}
		}
	}
	return false
}

// migrateNginxPortLimits 旧规则迁移（P1-2）：nginx 网页端口（含 SNI
// 分流 443）上升级前写的 nft 地区 drop 会挡 CF 回源，自动转 nginx 层
// 判定（地区限制 mode 转 nginx + UDP 保留 nft drop），幂等、每分钟对账。
// 443 是 SNI 分流且 stream 层判定还没装上时不迁移（Reality/无 SNI 分支
// 不经 http 层，迁了就没人判），保持 nft 判定。旧 nft 特定 IP 白名单
// 只做一次性迁移（migrateNginxCustomIPsOnce）。失败记日志且不丢放行
// （状态回滚、旧规则保留），下次对账重试。
func migrateNginxPortLimits() {
	if !nginxInstalled() {
		return
	}
	portProvMu.Lock()
	defer portProvMu.Unlock()
	streamOK := streamJudgeReady()
	for port := range nginxHTTPPorts() {
		if port == streamJudgePort && !streamOK {
			continue
		}
		if provs := portAllowedProvincesOf(port); len(provs) > 0 && portProvinceModeOf(port) != "nginx" {
			if err := setPortProvinceStateMode(port, provs, "nginx"); err != nil {
				log.Printf("端口 %d 地区限制迁移 nginx 判定失败: %v", port, err)
				continue
			}
			if err := syncNginxProvince(); err != nil {
				_ = setPortProvinceStateMode(port, provs, "nft")
				log.Printf("端口 %d 地区限制迁移 nginx 判定失败，已回滚: %v", port, err)
				continue
			}
			if haveCmd("nft") {
				if err := ensureNftBase(); err == nil {
					if _, err := applyPortProvincesNftProtos(port, provs, []string{"udp"}); err != nil {
						log.Printf("端口 %d 地区限制 UDP 规则迁移失败: %v", port, err)
					} else {
						_ = saveNftRules()
					}
				}
			}
			_ = syncNginxProvince()
			log.Printf("端口 %d 地区限制已迁移为 nginx 层判定（UDP 保持防火墙判定）", port)
		}
	}
	migrateNginxCustomIPsOnce(streamOK)
}

// migrateNginxCustomIPsOnce 旧 nft 特定 IP 白名单一次性迁移：只迁
// 面板/脚本写的（ScriptManaged）、端口确有 CDN 回源的；迁移后防火墙
// 保持「特定 IP ∪ 三家 CDN 段」，不再改成不限制。做完写标记，以后脚本再写
// 的白名单不动（尊重用户在 SSH 菜单里的选择）。有端口因 443 stream
// 判定未就绪或迁移失败而推迟时不写标记，下次对账再试。调用方持
// portProvMu。
func migrateNginxCustomIPsOnce(streamOK bool) {
	if !haveCmd("nft") || pathExists(nginxCustomMigratedMarker()) {
		return
	}
	deferred := false
	for port := range nginxHTTPPorts() {
		if len(portCustomIPsOf(port)) > 0 {
			continue
		}
		var ips []string
		for _, ap := range parseAllowedPorts(nftChain("inet filter script_input")) {
			if ap.Port == port && ap.TCP && ap.TCPIP.Mode == ipModeCustom {
				ips = strings.Fields(ap.TCPIP.Detail)
			}
		}
		if len(ips) == 0 || !portCustomRuleScriptManaged(port) {
			continue
		}
		if port == streamJudgePort && !streamOK {
			deferred = true // stream 判定装上后再判（期间保持 nft 判定）
			continue
		}
		if !portHasCDNSources(port) {
			log.Printf("端口 %d 特定 IP 没有 CDN 回源，保持防火墙按对端判定，不迁移", port)
			continue
		}
		if err := setPortCustomIPsState(port, ips); err != nil {
			log.Printf("端口 %d 特定 IP 迁移失败: %v", port, err)
			deferred = true
			continue
		}
		if err := syncNginxProvince(); err != nil {
			_ = setPortCustomIPsState(port, nil)
			_ = syncNginxProvince()
			log.Printf("端口 %d 特定 IP 迁移 nginx 判定失败，已回滚: %v", port, err)
			deferred = true
			continue
		}
		if err := ensureNginxCustomFirewall(port, ips); err != nil {
			// 状态与 nginx 判定已生效，旧 saddr 规则还在（CF 回源暂被挡，
			// fail-closed 不放大放行面）；分钟对账 ensureNginxCustomFirewall 再试。
			log.Printf("端口 %d 特定 IP 已迁移 nginx 判定，但防火墙改「特定 IP ∪ 三家 CDN 段」失败: %v", port, err)
			continue
		}
		log.Printf("端口 %d 特定 IP 已迁移为 nginx 层判定（防火墙保留特定 IP ∪ 三家 CDN 段）", port)
	}
	if !deferred {
		_ = os.MkdirAll(filepath.Dir(nginxCustomMigratedMarker()), 0755)
		_ = os.WriteFile(nginxCustomMigratedMarker(), []byte("v1.9.9\n"), 0644)
	}
}
