package main

// nginx 真实 IP 还原 + nginx 层端口地区判定（v1.9.4）。
//
// 真实 IP 还原：一份 http 级配置 conf.d/fanout-real-ip.conf，面板生成的
// 全部 http 站点（面板站、订阅站、偷自己伪装站、WARP 订阅站、反代站）
// 都继承：set_real_ip_from 只填 Cloudflare 官方回源段（与 CDN 节点
// trusted_source_peers 同一份数据，段刷新后本文件跟着重写），
// real_ip_header CF-Connecting-IP。只信任 CF 段来源：直连伪造
// CF-Connecting-IP 不认，$remote_addr 仍是真实来源。CF-Connecting-IP
// 是单个 IP，real_ip_recursive 不需要（那是给 XFF 链的）。
// 不覆盖的：stream/SNI 分流（stream 上下文，PROXY protocol 路径不动）、
// SNI 后端 server 块（自带 real_ip_header proxy_protocol + 回环
// set_real_ip_from，server 级定义覆盖 http 级继承）、cloudflared 隧道
// 回源（对端回环不在 CF 段，不还原，面板层按回环规则采信 CF 头）。
// 已有用户自己的 real_ip_header 配置时不写，免得重复指令让 nginx 起不来。
//
// nginx 层端口地区判定：端口上是 nginx http 站点时，地区限制改走
// nginx 判定（geo 按还原后的 $remote_addr 查省份 CIDR，不在允许省份
// return 403），套 CDN 也能判；非 nginx 端口保持 nftables 判定。
// geo 配置 conf.d/fanout-province-geo.conf 由离线库生成，判定行以
// 标记块注入监听该端口的 server 块。保存/清除/离线库刷新都会重新
// 生成，nginx -t 校验失败回滚全部文件。

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var nginxRealIPMu sync.Mutex

func nginxRealIPConfPath() string {
	return filepath.Join(panelPaths().NginxConfDir, "fanout-real-ip.conf")
}

func nginxProvinceGeoConfPath() string {
	return filepath.Join(panelPaths().NginxConfDir, "fanout-province-geo.conf")
}

// renderNginxRealIPConf 生成 http 级 real_ip 配置（只认合法 CIDR）。
func renderNginxRealIPConf(ranges []string) string {
	var b strings.Builder
	b.WriteString("# fanout 生成：Cloudflare 回源真实 IP 还原，只信任 CF 官方段来源。\n")
	b.WriteString("# 直连伪造 CF-Connecting-IP 不认。段随面板 CF 段同步刷新，勿手改。\n")
	seen := map[string]bool{}
	for _, s := range ranges {
		s = strings.TrimSpace(s)
		p, err := netip.ParsePrefix(s)
		if err != nil || seen[s] {
			continue
		}
		seen[s] = true
		fmt.Fprintf(&b, "set_real_ip_from %s;\n", p.Masked().String())
	}
	b.WriteString("real_ip_header CF-Connecting-IP;\n")
	return b.String()
}

// nginxHasForeignRealIPHeader 已有别的配置文件写了 real_ip_header
// （用户自己的还原配置）：再写一份会重复指令、nginx 起不来，跳过。
func nginxHasForeignRealIPHeader() bool {
	ours := nginxRealIPConfPath()
	for _, path := range nginxSiteFilesAll() {
		if canonicalNginxPath(path) == canonicalNginxPath(ours) {
			continue
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(blob), "\n") {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "#") {
				continue
			}
			if strings.HasPrefix(t, "real_ip_header ") || strings.HasPrefix(t, "real_ip_header\t") {
				// SNI 后端块的 proxy_protocol 是 server 级覆盖，不冲突
				if strings.Contains(t, "proxy_protocol") {
					continue
				}
				return true
			}
		}
	}
	return false
}

// ensureNginxRealIP 写/刷新 real_ip 配置并 reload；内容没变不动，
// nginx -t 不过回滚。没装 nginx 或已有用户配置时静默跳过。
func ensureNginxRealIP() error {
	if !nginxInstalled() {
		return nil
	}
	nginxRealIPMu.Lock()
	defer nginxRealIPMu.Unlock()
	return ensureNginxRealIPLocked()
}

func ensureNginxRealIPLocked() error {
	if nginxHasForeignRealIPHeader() {
		log.Printf("已有 real_ip_header 配置，跳过 fanout 真实 IP 还原配置")
		return nil
	}
	path := nginxRealIPConfPath()
	want := renderNginxRealIPConf(cloudflareTrustedPeers())
	if blob, err := os.ReadFile(path); err == nil && string(blob) == want {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := writeVerified(path, []byte(want), 0644, nginxTest); err != nil {
		return fmt.Errorf("真实 IP 还原配置未通过 nginx -t，已回滚: %w", err)
	}
	if err := nginxReloadTested(); err != nil {
		return err
	}
	log.Printf("nginx 真实 IP 还原配置已更新（%s）", path)
	return nil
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
// nginx 层按还原的真实 IP 判定，防火墙只留不限制放行。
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
	k := strings.LastIndex(out, "}")
	if j < 0 || k < i+j {
		return nil
	}
	var elems []string
	for _, part := range strings.Split(out[i+j+1:k], ",") {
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
			if validIPOrCIDR(ip) {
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

// renderNginxProvinceGeo 生成 geo 配置：每个 nginx 判定端口一个变量，
// 允许省份 CIDR 与豁免段（回环/私网/链路本地）=1，其余 default 0。
// orSrc 里的端口是或模式双设，另加来源变量与或合并变量。custom 是
// nginx 端口特定 IP 限制，按还原的真实 IP 判定（豁免段同样放行，
// 本机/内网管理不锁死）；与地区双设且或模式时或合并看 custom 变量。
func renderNginxProvinceGeo(ports map[int][]string, db *provinceDBState, orSrc map[int]ipRestrict, custom map[int][]string, orPorts map[int]bool) (string, []string, error) {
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
	var b strings.Builder
	b.WriteString("# fanout 生成：端口地区限制（nginx 判定），按还原后的真实 IP 查省份。勿手改。\n")
	// 判定用真实客户端 IP $fanout_client_ip：对端在 CF 官方段（SNI
	// 后端还原出的边缘 IP）或回环（cloudflared 隧道回源）时采信
	// CF-Connecting-IP，其余用 $remote_addr（直连真实来源、或直连
	// nginx 时 real_ip 已还原的客户端 IP）。直连伪造 CF 头对端不在
	// 可信段，不认。来源判定用原始对端 $fanout_peer_ip。
	b.WriteString("geo $remote_addr $fanout_peer_trusted {\n    default 0;\n    127.0.0.0/8 1;\n    ::1/128 1;\n")
	seenCF := map[string]bool{}
	for _, cidr := range cloudflareTrustedPeers() {
		if seenCF[cidr] || !validIPOrCIDR(cidr) {
			continue
		}
		seenCF[cidr] = true
		fmt.Fprintf(&b, "    %s 1;\n", cidr)
	}
	b.WriteString("}\n")
	b.WriteString("map \"$fanout_peer_trusted:$http_cf_connecting_ip\" $fanout_client_ip {\n    \"~^1:(.+)$\" $1;\n    default $remote_addr;\n}\n")
	b.WriteString("map $realip_remote_addr $fanout_peer_ip {\n    \"\" $remote_addr;\n    \"~^127\\.\" $remote_addr;\n    \"~^::1$\" $remote_addr;\n    default $realip_remote_addr;\n}\n")
	for _, port := range keys {
		if provs, ok := ports[port]; ok {
			v4, v6, err := provinceRangesToCIDRs(db, provs)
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
			fmt.Fprintf(&b, "geo $fanout_client_ip $%s {\n    default 0;\n", provinceGeoVar(port))
			for _, cidr := range append(append(append([]string{}, portProvExemptV4...), portProvExemptV6...), append(v4, v6...)...) {
				fmt.Fprintf(&b, "    %s 1;\n", cidr)
			}
			b.WriteString("}\n")
		}
		if ips, ok := custom[port]; ok {
			fmt.Fprintf(&b, "geo $fanout_client_ip $%s {\n    default 0;\n", customGeoVar(port))
			seen := map[string]bool{}
			for _, cidr := range append(append(append([]string{}, portProvExemptV4...), portProvExemptV6...), ips...) {
				if seen[cidr] || !validIPOrCIDR(cidr) {
					continue
				}
				seen[cidr] = true
				fmt.Fprintf(&b, "    %s 1;\n", cidr)
			}
			b.WriteString("}\n")
			if _, hasProv := ports[port]; hasProv && orPorts[port] {
				fmt.Fprintf(&b, "map \"$%s:$%s\" $%s {\n    \"0:0\" 0;\n    default 1;\n}\n",
					provinceGeoVar(port), customGeoVar(port), allowGeoVar(port))
			}
		}
		if r, ok := orSrc[port]; ok {
			renderSourceGeo(&b, port, r)
		}
	}
	return b.String(), warnings, nil
}

func provinceInjectBegin(port int) string {
	return "# fanout-province-" + strconv.Itoa(port) + " begin"
}
func provinceInjectEnd(port int) string {
	return "# fanout-province-" + strconv.Itoa(port) + " end"
}

// stripProvinceInjections 去掉文件里全部 fanout 地区判定注入块。
func stripProvinceInjections(lines []string) []string {
	var out []string
	skip := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "# fanout-province-") && strings.HasSuffix(t, " begin") {
			skip = true
			continue
		}
		if skip {
			if strings.HasPrefix(t, "# fanout-province-") && strings.HasSuffix(t, " end") {
				skip = false
			}
			continue
		}
		out = append(out, ln)
	}
	return out
}

// injectProvinceChecks 给服务 ports 中端口的 server 块注入判定行
// （先剥旧注入再按当前 ports 注入，幂等；SNI 后端块按对外 443 注入）。
// orPorts 里的端口是或模式双设，判定行看或合并变量（地区与来源都
// 为 0 才 403）；customPorts 是 nginx 特定 IP 判定端口，与模式另加
// 一条 custom 判定行。返回新内容与实际注入到的端口集合。
func injectProvinceChecks(blob []byte, ports map[int][]string, orPorts map[int]bool, customPorts map[int]bool) ([]byte, map[int]bool) {
	lines := stripProvinceInjections(strings.Split(string(blob), "\n"))
	blocks := nginxServerBlocks(lines)
	injected := map[int]bool{}
	// 从后往前插入，行号不失效
	for i := len(blocks) - 1; i >= 0; i-- {
		blk := blocks[i]
		var inject []string
		seen := map[int]bool{}
		for _, p := range blk.effectivePorts() {
			_, hasProv := ports[p]
			if (hasProv || customPorts[p]) && !seen[p] {
				seen[p] = true
				injected[p] = true
				inject = append(inject, "    "+provinceInjectBegin(p))
				if hasProv {
					varName := provinceGeoVar(p)
					if orPorts[p] {
						varName = allowGeoVar(p)
					}
					inject = append(inject,
						fmt.Sprintf("    if ($%s = 0) { return 403; }", varName))
				}
				if customPorts[p] && !orPorts[p] {
					inject = append(inject,
						fmt.Sprintf("    if ($%s = 0) { return 403; }", customGeoVar(p)))
				}
				inject = append(inject, "    "+provinceInjectEnd(p))
			}
		}
		if len(inject) == 0 {
			continue
		}
		if blk.start == blk.end {
			// 单行 server { ... }：把判定行展开进块内，插到行外会
			// 落到 http 级导致 nginx -t 失败/判定失效。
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
	geoWant, warnings, err := renderNginxProvinceGeo(ports, provinceDBCurrent(), orSrc, custom, orPorts)
	if err != nil {
		return nil, err
	}
	if (len(ports) > 0 || len(custom) > 0) && nginxHasForeignRealIPHeader() {
		warnings = append(warnings, "已有别的 real_ip_header 配置，fanout 真实 IP 还原未写入：nginx 层判定可能不准，请检查该配置是否正确还原 CF-Connecting-IP")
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
	// 先确保 real_ip 在（判定靠它还原），再 geo 与注入
	if err := ensureNginxRealIPLocked(); err != nil {
		return nil, err
	}
	if err := apply(nginxProvinceGeoConfPath(), []byte(geoWant)); err != nil {
		rollback()
		return nil, err
	}
	injectedAll := map[int]bool{}
	for _, path := range nginxSiteFilesAll() {
		if canonicalNginxPath(path) == canonicalNginxPath(nginxProvinceGeoConfPath()) ||
			canonicalNginxPath(path) == canonicalNginxPath(nginxRealIPConfPath()) {
			continue
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		next, injected := injectProvinceChecks(blob, ports, orPorts, customPorts)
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

// migrateNginxPortLimits 旧规则迁移（P1-2）：nginx 网页端口（含 SNI
// 分流 443）上升级前写的 nft 特定 IP / 地区 drop 会挡 CF 回源，
// 自动转 nginx 层判定：特定 IP 转 port_custom_ips + 防火墙改不限制
// 放行，地区限制 mode 转 nginx + UDP 保留 nft drop。幂等；失败
// 记日志且不丢放行（状态回滚、旧规则保留），下次对账重试。
func migrateNginxPortLimits() {
	if !nginxInstalled() {
		return
	}
	portProvMu.Lock()
	defer portProvMu.Unlock()
	for port := range nginxHTTPPorts() {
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
		if len(portCustomIPsOf(port)) > 0 || !haveCmd("nft") {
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
		if err := setPortCustomIPsState(port, ips); err != nil {
			log.Printf("端口 %d 特定 IP 迁移失败: %v", port, err)
			continue
		}
		if err := syncNginxProvince(); err != nil {
			_ = setPortCustomIPsState(port, nil)
			_ = syncNginxProvince()
			log.Printf("端口 %d 特定 IP 迁移 nginx 判定失败，已回滚: %v", port, err)
			continue
		}
		if _, err := allowPortIPSync(port, "tcp", ipModeNone, nil, nil); err != nil {
			// 状态与 nginx 判定已生效，旧 saddr 规则还在（fail-closed
			// 不丢放行面）；下次对账 allowPortIPSync 会再试改不限制。
			log.Printf("端口 %d 特定 IP 已迁移 nginx 判定，但防火墙改不限制放行失败: %v", port, err)
			continue
		}
		log.Printf("端口 %d 特定 IP 已迁移为 nginx 层判定（套 CDN 按真实 IP 判）", port)
	}
}
