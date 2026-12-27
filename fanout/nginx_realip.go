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
			add(filepath.Join(dir, e.Name()))
		}
	}
	add(lp.NginxSubConf)
	add(panelNginxConf)
	return out
}

// nginxServerBlock 一个 http server 块在文件中的行范围与监听端口。
type nginxServerBlock struct {
	start, end int // 行号（含 server { 行与配对 } 行）
	ports      []int
	proxyProto bool // listen 带 proxy_protocol（SNI 后端，不注入）
}

// nginxServerBlocks 按行扫描 server 块（面板生成的配置格式规整；
// 手写配置只要大括号配平也能认）。
func nginxServerBlocks(lines []string) []nginxServerBlock {
	var out []nginxServerBlock
	depth := 0
	var cur *nginxServerBlock
	curDepth := 0
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		opens := strings.Count(t, "{")
		closes := strings.Count(t, "}")
		if cur == nil && depth == 0 && (t == "server {" || strings.HasPrefix(t, "server {")) {
			cur = &nginxServerBlock{start: i}
			curDepth = depth
		}
		if cur != nil && depth == curDepth+1 && strings.HasPrefix(t, "listen ") {
			fields := strings.Fields(strings.TrimSuffix(t, ";"))
			if len(fields) >= 2 {
				if _, port, ok := parseNginxListenAddress(fields[1]); ok {
					cur.ports = append(cur.ports, port)
				}
				for _, f := range fields[2:] {
					if f == "proxy_protocol" {
						cur.proxyProto = true
					}
				}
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

// nginxHTTPPorts 全部 nginx http 站点监听的端口（不含 proxy_protocol 后端）。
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
			if blk.proxyProto {
				continue
			}
			for _, p := range blk.ports {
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

// renderNginxProvinceGeo 生成 geo 配置：每个 nginx 判定端口一个变量，
// 允许省份 CIDR 与豁免段（回环/私网/链路本地）=1，其余 default 0。
func renderNginxProvinceGeo(ports map[int][]string, db *provinceDBState) (string, error) {
	if len(ports) == 0 {
		return "# fanout 生成：端口地区限制（nginx 判定），当前无启用端口。\n", nil
	}
	keys := make([]int, 0, len(ports))
	for p := range ports {
		keys = append(keys, p)
	}
	sort.Ints(keys)
	var b strings.Builder
	b.WriteString("# fanout 生成：端口地区限制（nginx 判定），按还原后的真实 IP 查省份。勿手改。\n")
	for _, port := range keys {
		v4, v6, err := provinceRangesToCIDRs(db, ports[port])
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "geo $remote_addr $%s {\n    default 0;\n", provinceGeoVar(port))
		for _, cidr := range append(append(append([]string{}, portProvExemptV4...), portProvExemptV6...), append(v4, v6...)...) {
			fmt.Fprintf(&b, "    %s 1;\n", cidr)
		}
		b.WriteString("}\n")
	}
	return b.String(), nil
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

// injectProvinceChecks 给监听 ports 中端口的 server 块注入判定行
// （先剥旧注入再按当前 ports 注入，幂等）。返回新内容。
func injectProvinceChecks(blob []byte, ports map[int][]string) []byte {
	lines := stripProvinceInjections(strings.Split(string(blob), "\n"))
	blocks := nginxServerBlocks(lines)
	// 从后往前插入，行号不失效
	for i := len(blocks) - 1; i >= 0; i-- {
		blk := blocks[i]
		if blk.proxyProto {
			continue
		}
		var inject []string
		seen := map[int]bool{}
		for _, p := range blk.ports {
			if _, ok := ports[p]; ok && !seen[p] {
				seen[p] = true
				inject = append(inject,
					"    "+provinceInjectBegin(p),
					fmt.Sprintf("    if ($%s = 0) { return 403; }", provinceGeoVar(p)),
					"    "+provinceInjectEnd(p))
			}
		}
		if len(inject) == 0 {
			continue
		}
		next := make([]string, 0, len(lines)+len(inject))
		next = append(next, lines[:blk.start+1]...)
		next = append(next, inject...)
		next = append(next, lines[blk.start+1:]...)
		lines = next
	}
	return []byte(strings.Join(lines, "\n"))
}

// syncNginxProvince 按状态重建 geo 配置 + 注入判定行，nginx -t 校验，
// 失败回滚全部改动文件。无 nginx 判定端口时清掉注入与 geo 内容。
func syncNginxProvince() error {
	if !nginxInstalled() {
		return nil
	}
	nginxRealIPMu.Lock()
	defer nginxRealIPMu.Unlock()
	return syncNginxProvinceLocked()
}

func syncNginxProvinceLocked() error {
	ports := nginxProvincePorts()
	geoWant, err := renderNginxProvinceGeo(ports, provinceDBCurrent())
	if err != nil {
		return err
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
		return err
	}
	if err := apply(nginxProvinceGeoConfPath(), []byte(geoWant)); err != nil {
		rollback()
		return err
	}
	for _, path := range nginxSiteFilesAll() {
		if canonicalNginxPath(path) == canonicalNginxPath(nginxProvinceGeoConfPath()) ||
			canonicalNginxPath(path) == canonicalNginxPath(nginxRealIPConfPath()) {
			continue
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		next := injectProvinceChecks(blob, ports)
		if string(next) == string(blob) {
			continue
		}
		if err := apply(path, next); err != nil {
			rollback()
			return err
		}
	}
	if len(changed) == 0 {
		return nil
	}
	if err := nginxTest(); err != nil {
		rollback()
		return fmt.Errorf("端口地区限制 nginx 配置未通过校验，已回滚: %w", err)
	}
	if err := nginxReloadTested(); err != nil {
		rollback()
		_ = nginxApply()
		return err
	}
	return nil
}
