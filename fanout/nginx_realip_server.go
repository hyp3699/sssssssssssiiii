package main

// nginx 真实 IP 还原改 server 级（v1.9.9）。
//
// v1.9.4–v1.9.8 写的是 http 级 conf.d/fanout-real-ip.conf：http 级
// set_real_ip_from/real_ip_header 会被全部 server 继承，用户自己的站点
// 也被改了 $remote_addr——按 CF 段写的 allow/deny（只放 CF、其余 deny）
// 变成全 403、limit_req 的键与访问日志都变了。现在改成：
//   - 指令放在 nginx 主配置目录下的片段 fanout-real-ip-cf.conf（不在
//     conf.d 里，不会被 http 级 include 自动带上），只信任 CF 官方段、
//     real_ip_header CF-Connecting-IP；
//     nginx 单 server 块只能有一个 real_ip_header，所以这里只做 Cloudflare
//     的 $remote_addr 还原；AWS CloudFront / Gcore 的真实 IP 由
//     conf.d/fanout-province-geo.conf 的 map + geo（$fanout_client_ip）
//     按对端所属厂商判定，不会触发 real_ip_header 重复报错；面板层
//     地区限制由 Go panelRealIP 按同一口径还原；
//   - 只给 fanout 生成的站点文件（面板站 fanout-panel.conf、订阅站
//     singbox_sub.conf、文件头是「# fanout」的伪装站/WARP 订阅站/
//     面板建的反代站）的 server 块按标记注入一行 include；块里已有
//     real_ip_header / set_real_ip_from（含它 include 的文件里）或
//     listen 带 proxy_protocol（SNI 分流后端，自带 real_ip_header
//     proxy_protocol）的不注入，免得重复指令 nginx 起不来；只听回环
//     的块（伪装站）不注入；
//   - 用户自己的站点一概不动；我们写过的旧 http 级文件启动时删掉。
// nginx 层判定（geo）不依赖这里：$fanout_peer_trusted / $fanout_peer_aws /
// $fanout_peer_gcore 按原始对端属于哪家 CDN 段决定采信哪家的头（CF 用
// CF-Connecting-IP，AWS CloudFront 用 CloudFront-Viewer-Address（剥端口）
// 或 XFF，Gcore 用 X-Real-IP 或 XFF），还原没写进去也判得准，所以本步
// 失败只记警告，不挡判定同步。

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	realIPInjectBegin = "# fanout-realip begin"
	realIPInjectEnd   = "# fanout-realip end"
	realIPLegacyHead  = "# fanout 生成：Cloudflare 回源真实 IP 还原"
)

// nginxRealIPSnippetPath server 级真实 IP 还原片段（nginx.conf 同目录）。
func nginxRealIPSnippetPath() string {
	return filepath.Join(filepath.Dir(panelPaths().NginxConfDir), "fanout-real-ip-cf.conf")
}

// renderNginxRealIPConf 生成真实 IP 还原片段（只认合法 CIDR，去重）。
func renderNginxRealIPConf(ranges []string) string {
	var b strings.Builder
	b.WriteString(realIPLegacyHead + "片段（server 级 include），只信任 CF 官方段来源。\n")
	b.WriteString("# 直连伪造 CF-Connecting-IP 不认。AWS CloudFront / Gcore 真实 IP 由\n")
	b.WriteString("# fanout-province-geo.conf 的 map+geo 还原（单 server 块只能有一个 real_ip_header）。\n")
	b.WriteString("# 段随面板 CF 段同步刷新，勿手改。\n")
	seen := map[string]bool{}
	for _, s := range ranges {
		s = strings.TrimSpace(s)
		if seen[s] {
			continue
		}
		p, err := parseCIDRLoose(s)
		if err != nil {
			continue
		}
		seen[s] = true
		fmt.Fprintf(&b, "set_real_ip_from %s;\n", p)
	}
	b.WriteString("real_ip_header CF-Connecting-IP;\n")
	return b.String()
}

// stripRealIPInjections 去掉全部 fanout 真实 IP 注入块。
func stripRealIPInjections(lines []string) []string {
	var out []string
	skip := false
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == realIPInjectBegin {
			skip = true
			continue
		}
		if skip {
			if t == realIPInjectEnd {
				skip = false
			}
			continue
		}
		out = append(out, ln)
	}
	return out
}

// nginxFanoutOwnedSite 是不是 fanout 生成的站点文件（真实 IP 只注入这些）。
func nginxFanoutOwnedSite(path string, blob []byte) bool {
	canon := canonicalNginxPath(path)
	if canon == canonicalNginxPath(panelNginxConf) || canon == canonicalNginxPath(panelPaths().NginxSubConf) {
		return true
	}
	for _, ln := range strings.Split(string(blob), "\n") {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		return strings.HasPrefix(t, "# fanout")
	}
	return false
}

var nginxIncludeRe = regexp.MustCompile(`^include\s+([^;]+);`)

// nginxIncludeTargets 解析一条 include 的目标文件（相对路径按 nginx.conf
// 所在目录，支持通配）。
func nginxIncludeTargets(pattern string) []string {
	pattern = strings.Trim(strings.TrimSpace(pattern), `"'`)
	if pattern == "" {
		return nil
	}
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(filepath.Dir(nginxMainConfFile()), pattern)
	}
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range matches {
		if fi, err := os.Stat(m); err == nil && !fi.IsDir() {
			out = append(out, m)
		}
	}
	return out
}

// textHasRealIPDirective 文本里有没有（非注释的）real_ip_header / set_real_ip_from。
func textHasRealIPDirective(text string, headerOnly bool) bool {
	for _, ln := range strings.Split(text, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "real_ip_header ") || strings.HasPrefix(t, "real_ip_header\t") {
			return true
		}
		if !headerOnly && (strings.HasPrefix(t, "set_real_ip_from ") || strings.HasPrefix(t, "set_real_ip_from\t")) {
			return true
		}
	}
	return false
}

// serverBlockHasOwnRealIP 块里（或块里 include 的文件里）已有真实 IP
// 指令：再注入会重复，跳过。
func serverBlockHasOwnRealIP(lines []string, blk nginxServerBlock) bool {
	for i := blk.start; i <= blk.end && i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if strings.HasPrefix(t, "#") {
			continue
		}
		if textHasRealIPDirective(t, false) {
			return true
		}
		if m := nginxIncludeRe.FindStringSubmatch(t); m != nil {
			for _, f := range nginxIncludeTargets(m[1]) {
				if canonicalNginxPath(f) == canonicalNginxPath(nginxRealIPSnippetPath()) {
					continue
				}
				if blob, err := os.ReadFile(f); err == nil && textHasRealIPDirective(string(blob), false) {
					return true
				}
			}
		}
	}
	return false
}

// serverBlockLoopbackOnly 块的 listen 全是回环（伪装站）：来源恒为回环，不用还原。
func serverBlockLoopbackOnly(blk nginxServerBlock) bool {
	if len(blk.listens) == 0 {
		return false
	}
	for _, l := range blk.listens {
		if l.host != "127.0.0.1" && l.host != "[::1]" && l.host != "::1" && l.host != "localhost" {
			return false
		}
	}
	return true
}

// injectRealIPIncludes 给 fanout 站点文件的 server 块注入真实 IP 片段
// include（先剥旧注入，幂等）。
func injectRealIPIncludes(blob []byte, snippet string) []byte {
	lines := stripRealIPInjections(strings.Split(string(blob), "\n"))
	blocks := nginxServerBlocks(lines)
	for i := len(blocks) - 1; i >= 0; i-- {
		blk := blocks[i]
		if blk.start == blk.end || blk.proxyProto || serverBlockLoopbackOnly(blk) ||
			serverBlockHasOwnRealIP(lines, blk) {
			continue
		}
		inject := []string{"    " + realIPInjectBegin, "    include " + snippet + ";", "    " + realIPInjectEnd}
		next := make([]string, 0, len(lines)+len(inject))
		next = append(next, lines[:blk.start+1]...)
		next = append(next, inject...)
		next = append(next, lines[blk.start+1:]...)
		lines = next
	}
	return []byte(strings.Join(lines, "\n"))
}

// stripRealIPFrom443Blocks SNI 分流挪 443 站点前，先剥掉这些块里的真实
// IP 注入：挪到回环后块要用 real_ip_header proxy_protocol，与片段里的
// real_ip_header 重复会让 nginx -t 失败（之后对账按 proxy_protocol 跳过）。
func stripRealIPFrom443Blocks(text string, httpsPort int) string {
	if !strings.Contains(text, realIPInjectBegin) {
		return text
	}
	lines := strings.Split(text, "\n")
	blocks := nginxServerBlocks(lines)
	drop := map[int]bool{}
	for _, blk := range blocks {
		hit := false
		for _, l := range blk.listens {
			if l.port == 443 || (l.port == httpsPort && httpsPort > 0) {
				hit = true
			}
		}
		if !hit {
			continue
		}
		in := false
		for i := blk.start; i <= blk.end && i < len(lines); i++ {
			t := strings.TrimSpace(lines[i])
			if t == realIPInjectBegin {
				in = true
			}
			if in {
				drop[i] = true
			}
			if t == realIPInjectEnd {
				in = false
			}
		}
	}
	if len(drop) == 0 {
		return text
	}
	var out []string
	for i, ln := range lines {
		if !drop[i] {
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n")
}

// nginxConfFilesWithIncludes nginx.conf 与它（递归）include 的全部文件，
// 外加 conf.d / sites-enabled 站点文件。foreign real_ip 扫描用。
func nginxConfFilesWithIncludes() []string {
	seen := map[string]bool{}
	var out []string
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		canon := canonicalNginxPath(path)
		if seen[canon] || depth > 6 {
			return
		}
		blob, err := os.ReadFile(path)
		if err != nil {
			return
		}
		seen[canon] = true
		out = append(out, canon)
		for _, ln := range strings.Split(string(blob), "\n") {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "#") {
				continue
			}
			// 同一行可能是 「http { include x; ... 」
			for _, part := range strings.Split(t, ";") {
				part = strings.TrimSpace(part)
				if k := strings.LastIndex(part, "{"); k >= 0 {
					part = strings.TrimSpace(part[k+1:])
				}
				if strings.HasPrefix(part, "include ") || strings.HasPrefix(part, "include\t") {
					for _, f := range nginxIncludeTargets(strings.TrimSpace(part[len("include"):])) {
						walk(f, depth+1)
					}
				}
			}
		}
	}
	walk(nginxMainConfFile(), 0)
	for _, f := range nginxSiteFilesAll() {
		walk(f, 1)
	}
	return out
}

// nginxHasForeignRealIPHeader 主配置及其 include、站点文件里有别人写的
// real_ip_header（不算我们的片段/旧文件、不算 SNI 后端的 proxy_protocol）。
// v1.9.9 起只用于警告：server 级注入按块避开重复，不再因此不写。
func nginxHasForeignRealIPHeader() bool {
	ours := map[string]bool{
		canonicalNginxPath(nginxRealIPConfPath()):    true,
		canonicalNginxPath(nginxRealIPSnippetPath()): true,
	}
	for _, path := range nginxConfFilesWithIncludes() {
		if ours[canonicalNginxPath(path)] {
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
				if strings.Contains(t, "proxy_protocol") {
					continue
				}
				return true
			}
		}
	}
	return false
}

// ensureNginxRealIP 写/刷新真实 IP 片段、删旧 http 级文件、给 fanout
// 站点注入 include 并 reload；什么都没变不动，nginx -t 不过全部回滚。
func ensureNginxRealIP() error {
	if !nginxInstalled() {
		return nil
	}
	nginxRealIPMu.Lock()
	defer nginxRealIPMu.Unlock()
	return ensureNginxRealIPLocked()
}

func ensureNginxRealIPLocked() error {
	type change struct {
		path string
		old  []byte
		had  bool
	}
	var changed []change
	rollback := func() {
		for i := len(changed) - 1; i >= 0; i-- {
			c := changed[i]
			if c.had {
				_ = writeFileAtomic(c.path, c.old, 0644)
			} else {
				_ = os.Remove(c.path)
			}
		}
	}
	write := func(path string, want []byte) error {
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
	snippet := nginxRealIPSnippetPath()
	if err := write(snippet, []byte(renderNginxRealIPConf(cloudflareTrustedPeers()))); err != nil {
		rollback()
		return err
	}
	// 旧 http 级文件：只删我们写的（文件头认得出），用户同名文件不动。
	legacy := nginxRealIPConfPath()
	if blob, err := os.ReadFile(legacy); err == nil && strings.HasPrefix(string(blob), realIPLegacyHead) {
		if err := os.Remove(legacy); err != nil {
			rollback()
			return err
		}
		changed = append(changed, change{legacy, blob, true})
	}
	for _, path := range nginxSiteFilesAll() {
		canon := canonicalNginxPath(path)
		if canon == canonicalNginxPath(nginxProvinceGeoConfPath()) || canon == canonicalNginxPath(nginxRejectLogFmtPath()) || canon == canonicalNginxPath(legacy) {
			continue
		}
		blob, err := os.ReadFile(path)
		if err != nil || !nginxFanoutOwnedSite(path, blob) {
			continue
		}
		next := injectRealIPIncludes(blob, snippet)
		if string(next) == string(blob) {
			continue
		}
		if err := write(path, next); err != nil {
			rollback()
			return err
		}
	}
	if len(changed) == 0 {
		return nil
	}
	if err := nginxTest(); err != nil {
		rollback()
		return fmt.Errorf("真实 IP 还原配置未通过 nginx -t，已回滚: %w", err)
	}
	if err := nginxReloadTested(); err != nil {
		rollback()
		_ = nginxApply()
		return err
	}
	log.Printf("nginx 真实 IP 还原（server 级）已更新")
	return nil
}

// parseCIDRLoose 解析 CIDR（规范化成网络地址）。
func parseCIDRLoose(s string) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return "", err
	}
	return p.Masked().String(), nil
}
