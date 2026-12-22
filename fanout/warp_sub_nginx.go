package main

// WARP + VPN Gate 出口订阅的「域名智能识别 + /sub-warp/ Nginx 安全挂接」（v1.7.85）。
//
// 面板域名直接由 StripBasePath + auth.Wrap 放行 /sub-warp/；其它域名要能
// 拿到订阅链接，必须在该域名自己的 Nginx server 块里反代 /sub-warp/。
// 这里只做三件事，且都只碰 /sub-warp/，绝不代理 / 或暴露面板登录页：
//   - 识别候选域名在本机的状态（面板域名 / 已有 Nginx 已挂接 / 已有 Nginx 待挂接 /
//     无 Nginx 但有证书 / 无证书）。
//   - 待挂接：写一份只含 `location ^~ /sub-warp/` 的片段文件，往匹配的 server 块
//     server_name 行后注一行 include，nginx -t + reload 失败自动回滚。
//   - 无 Nginx 可建站：按 writeSubSite 的端口约定新建仅 /sub-warp/ 的 HTTPS 站点
//     （location / 一律 404），同样走 nginx -t + reload + 回滚。

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	warpSubStatusPanel       = "panel"        // 面板自己的域名，无需改 Nginx
	warpSubStatusNginxReady  = "nginx_ready"  // 已有 Nginx 且已挂接 /sub-warp/
	warpSubStatusNginxAttach = "nginx_attach" // 已有 Nginx 但还没挂接
	warpSubStatusNoNginxCert = "no_nginx_cert"
	warpSubStatusNoCert      = "no_cert"
)

// warpSubDomainInfo 是 UI 域名下拉要展示的状态。
type warpSubDomainInfo struct {
	Domain     string `json:"domain"`
	Status     string `json:"status"`
	Label      string `json:"label"`
	Note       string `json:"note"`
	NginxSite  string `json:"nginx_site,omitempty"`
	CertDomain string `json:"cert_domain,omitempty"`
}

func warpSubStatusLabel(status string) string {
	switch status {
	case warpSubStatusPanel:
		return "面板域名 · 免改"
	case warpSubStatusNginxReady:
		return "已有 Nginx · 已挂接 /sub-warp/"
	case warpSubStatusNginxAttach:
		return "已有 Nginx · 保存时挂接 /sub-warp/"
	case warpSubStatusNoNginxCert:
		return "无 Nginx · 可建站"
	default:
		return "无证书 · 不可用"
	}
}

func warpSubStatusNote(status string) string {
	switch status {
	case warpSubStatusPanel:
		return "当前面板域名，/sub-warp/ 已可直接访问，保存不会改动 Nginx。"
	case warpSubStatusNginxReady:
		return "该域名已有 Nginx 站点并已挂接 /sub-warp/，保存不会改动 Nginx。"
	case warpSubStatusNginxAttach:
		return "保存时会在现有 Nginx 站点里挂接 /sub-warp/（只代理 /sub-warp/，不动其它路径）。"
	case warpSubStatusNoNginxCert:
		return "保存时会用现有证书为该域名新建仅 /sub-warp/ 的 HTTPS 站点。"
	default:
		return "该域名没有 Nginx 站点也没有可用证书，请先申请证书或换一个域名。"
	}
}

// requestHostDomain 取请求 Host 的主机名（去端口、小写）。
func requestHostDomain(r *http.Request) string {
	if r == nil {
		return ""
	}
	h := strings.TrimSpace(r.Host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	return strings.ToLower(h)
}

// warpSubSnippetDir 是托管片段目录。放在 NginxUserDir 的子目录里，避开
// singbox_sub.conf 的 `include <NginxUserDir>/*.conf;`——否则多个域名的片段
// 会被订阅主站一起 include，产生重复的 /sub-warp/ location 让 nginx -t 失败。
func warpSubSnippetDir() string {
	return filepath.Join(panelPaths().NginxUserDir, "subwarp")
}

func warpSubFileStem(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	safe := strings.NewReplacer(".", "-", "*", "wild-").Replace(d)
	if len(safe) > 48 {
		safe = safe[:48] + "-" + sha256Hex([]byte(d))[:8]
	}
	if safe == "" {
		safe = "unknown"
	}
	return safe
}

// warpSubSnippetPath 是某域名对应托管片段的路径。
func warpSubSnippetPath(domain string) string {
	return filepath.Join(warpSubSnippetDir(), "warp-sub-"+warpSubFileStem(domain)+".conf")
}

// warpSubSitePath 是无 Nginx 时新建的专属站点文件名（conf.d）。
func warpSubSitePath(domain string) string {
	return filepath.Join(panelPaths().NginxConfDir, "warp-sub-"+warpSubFileStem(domain)+".conf")
}

// buildWarpSubSnippet 生成只反代 /sub-warp/ 的片段（绝不代理 /）。
func buildWarpSubSnippet(panelPort int, proxyKey string) string {
	var b strings.Builder
	b.WriteString("# fanout WARP + VPN Gate 出口订阅：只把 /sub-warp/ 反代到面板，不暴露面板其它路径\n")
	b.WriteString("location ^~ /sub-warp/ {\n")
	fmt.Fprintf(&b, "    proxy_pass http://127.0.0.1:%d;\n", panelPort)
	b.WriteString("    proxy_http_version 1.1;\n")
	b.WriteString("    proxy_set_header Host $host;\n")
	b.WriteString("    proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("    proxy_set_header X-Forwarded-Proto https;\n")
	if proxyKey != "" {
		fmt.Fprintf(&b, "    proxy_set_header X-Fanout-Proxy %s;\n", proxyKey)
	}
	b.WriteString("    proxy_buffering off;\n")
	b.WriteString("    proxy_no_cache 1;\n")
	b.WriteString("    proxy_cache_bypass 1;\n")
	b.WriteString("}\n")
	return b.String()
}

// serverNameValueMatchesDomain 判断一条 server_name 参数是否匹配 domain：
// 精确、通配 *.example.com 或 nginx 的 .example.com 写法。返回 (匹配, 是否精确)。
func serverNameValueMatchesDomain(name, domain string) (bool, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	d := strings.ToLower(strings.TrimSpace(domain))
	if n == "" || d == "" || strings.HasPrefix(n, "~") {
		return false, false
	}
	if n == d {
		return true, true
	}
	if strings.HasPrefix(n, "*.") {
		suffix := n[1:] // ".example.com"
		if len(d) > len(suffix) && strings.HasSuffix(d, suffix) {
			return true, false
		}
	}
	if strings.HasPrefix(n, ".") {
		if d == n[1:] || strings.HasSuffix(d, n) {
			return true, false
		}
	}
	return false, false
}

type warpSubNginxMatch struct {
	Path       string
	FileName   string
	BlockIdx   int
	MatchName  string
	Exact      bool
	SSL        bool
	HasSubWarp bool
}

// warpSubNginxScanFiles 列出可能包含 server 块的配置：conf.d/*.conf 与
// sites-enabled（解析符号链接、按真实文件去重），顺序确定。
func warpSubNginxScanFiles() []string {
	lp := panelPaths()
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		fi, err := os.Stat(path)
		if err != nil || fi.IsDir() {
			return
		}
		canon := canonicalNginxPath(path)
		if seen[canon] {
			return
		}
		seen[canon] = true
		out = append(out, canon)
	}
	if entries, err := os.ReadDir(lp.NginxConfDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".conf") {
				continue
			}
			add(filepath.Join(lp.NginxConfDir, name))
		}
	}
	if dir := nginxSitesEnabledDir(); dir != "" {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.Contains(name, ".dpkg-") {
					continue
				}
				add(filepath.Join(dir, name))
			}
		}
	}
	return out
}

// nginxBlockIsHTTPServer 顶层 server 块（文件内顶层，或 http{} 里的）。
func nginxBlockIsHTTPServer(b nginxBlock) bool {
	if b.Name != "server" {
		return false
	}
	if len(b.Context) == 0 {
		return true
	}
	if len(b.Context) == 1 && b.Context[0] == "http" {
		return true
	}
	return false
}

func nginxDirectiveInBlock(d nginxDirective, b nginxBlock, name string) bool {
	if d.Name != name || d.Start <= b.OpenBrace || d.End > b.CloseBrace {
		return false
	}
	if len(d.Context) == 0 || d.Context[len(d.Context)-1] != "server" {
		return false
	}
	if len(d.Context) > 1 {
		for _, c := range d.Context[:len(d.Context)-1] {
			if c != "http" {
				return false
			}
		}
	}
	return true
}

// nginxBlockHasWarpSub 块里是否已经有 /sub-warp/ location 或注入了托管片段。
func nginxBlockHasWarpSub(text string, parsed nginxParsedConf, b nginxBlock, snippetPath string) bool {
	want := filepath.Clean(snippetPath)
	for _, d := range parsed.Directives {
		if d.Name != "include" || len(d.Args) == 0 {
			continue
		}
		if d.Start <= b.OpenBrace || d.End > b.CloseBrace {
			continue
		}
		arg := strings.Trim(d.Args[0], "\"'")
		if filepath.Clean(arg) == want || strings.Contains(arg, "/subwarp/") {
			return true
		}
	}
	for _, lb := range parsed.Blocks {
		if lb.Name != "location" {
			continue
		}
		if lb.OpenBrace <= b.OpenBrace || lb.CloseBrace < 0 || lb.CloseBrace >= b.CloseBrace {
			continue
		}
		if len(lb.Context) == 0 || lb.Context[len(lb.Context)-1] != "server" {
			continue
		}
		if strings.Contains(text[lb.Start:lb.OpenBrace], "/sub-warp/") {
			return true
		}
	}
	return false
}

func scanWarpSubNginxFile(path, domain string) []warpSubNginxMatch {
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	text := string(blob)
	parsed, err := parseNginxConf(text)
	if err != nil {
		return nil
	}
	snippet := warpSubSnippetPath(domain)
	var out []warpSubNginxMatch
	for bi, b := range parsed.Blocks {
		if !nginxBlockIsHTTPServer(b) {
			continue
		}
		matched, exact, matchName, ssl := false, false, "", false
		for _, d := range parsed.Directives {
			if !nginxDirectiveInBlock(d, b, "server_name") && !nginxDirectiveInBlock(d, b, "listen") {
				continue
			}
			if d.Name == "server_name" {
				for _, arg := range d.Args {
					if ok, ex := serverNameValueMatchesDomain(arg, domain); ok {
						if ex {
							matched, exact, matchName = true, true, arg
						} else if !matched {
							matched, matchName = true, arg
						}
					}
				}
			} else if d.Name == "listen" {
				for _, a := range d.Args[1:] {
					if a == "ssl" {
						ssl = true
					}
				}
			}
		}
		if !matched {
			continue
		}
		out = append(out, warpSubNginxMatch{
			Path: path, FileName: filepath.Base(path), BlockIdx: bi,
			MatchName: matchName, Exact: exact, SSL: ssl,
			HasSubWarp: nginxBlockHasWarpSub(text, parsed, b, snippet),
		})
	}
	return out
}

// scanWarpSubNginx 找所有匹配 domain 的 server 块。
func scanWarpSubNginx(domain string) []warpSubNginxMatch {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		return nil
	}
	var out []warpSubNginxMatch
	for _, path := range warpSubNginxScanFiles() {
		out = append(out, scanWarpSubNginxFile(path, d)...)
	}
	return out
}

// warpSubMatchRank 越小越优先：HTTPS 块优先（不要只落在 80 跳转块），
// 同为 HTTPS 时精确 server_name 优先于通配。
func warpSubMatchRank(m warpSubNginxMatch) int {
	r := 0
	if !m.SSL {
		r += 2
	}
	if !m.Exact {
		r += 1
	}
	return r
}

func bestWarpSubMatch(matches []warpSubNginxMatch) (warpSubNginxMatch, bool) {
	if len(matches) == 0 {
		return warpSubNginxMatch{}, false
	}
	best := matches[0]
	for _, m := range matches[1:] {
		if warpSubMatchRank(m) < warpSubMatchRank(best) {
			best = m
		}
	}
	return best, true
}

// warpCertCoversDomain 判断证书是否覆盖 domain（精确或通配）。
func warpCertCoversDomain(c certItem, domain string) (exact bool, ok bool) {
	d := strings.ToLower(strings.TrimSpace(domain))
	if d == "" {
		return false, false
	}
	check := func(raw string) (bool, bool) {
		n := strings.ToLower(strings.TrimSpace(raw))
		if n == "" {
			return false, false
		}
		if n == d {
			return true, true
		}
		if strings.HasPrefix(n, "*.") {
			suffix := n[1:]
			if len(d) > len(suffix) && strings.HasSuffix(d, suffix) {
				return false, true
			}
		}
		return false, false
	}
	if ex, ok := check(c.Domain); ok {
		return ex, true
	}
	for _, n := range c.DNSNames {
		if ex, ok := check(n); ok {
			return ex, true
		}
	}
	return false, false
}

// findWarpSubCert 在 listCerts 结果里找覆盖 domain 的非自签证书，精确优先。
func findWarpSubCert(certs []certItem, domain string) (string, bool) {
	wildcard := ""
	for _, c := range certs {
		if c.SelfSign || !c.HasKey {
			continue
		}
		if c.NotAfter != "" && c.Days < 0 {
			continue
		}
		ex, ok := warpCertCoversDomain(c, domain)
		if !ok {
			continue
		}
		if ex {
			return c.Domain, true
		}
		if wildcard == "" {
			wildcard = c.Domain
		}
	}
	if wildcard != "" {
		return wildcard, true
	}
	return "", false
}

// classifyWarpSubDomain 判定一个候选域名在这台机器上的实际状态。
func classifyWarpSubDomain(domain string, r *http.Request, certs []certItem) warpSubDomainInfo {
	d := strings.ToLower(strings.TrimSpace(domain))
	info := warpSubDomainInfo{Domain: d}
	switch {
	case d == "":
		info.Status = warpSubStatusNoCert
	case d == requestHostDomain(r):
		info.Status = warpSubStatusPanel
	default:
		if matches := scanWarpSubNginx(d); len(matches) > 0 {
			best, _ := bestWarpSubMatch(matches)
			info.NginxSite = best.FileName
			if best.HasSubWarp {
				info.Status = warpSubStatusNginxReady
			} else {
				info.Status = warpSubStatusNginxAttach
			}
		} else if cd, ok := findWarpSubCert(certs, d); ok {
			info.Status = warpSubStatusNoNginxCert
			info.CertDomain = cd
		} else {
			info.Status = warpSubStatusNoCert
		}
	}
	info.Label = warpSubStatusLabel(info.Status)
	info.Note = warpSubStatusNote(info.Status)
	return info
}

// vpngateSubDomainInfos 给域名列表逐个附上状态（证书只读一次）。
func vpngateSubDomainInfos(r *http.Request, domains []string) []warpSubDomainInfo {
	certs := listCerts()
	out := make([]warpSubDomainInfo, 0, len(domains))
	for _, d := range domains {
		out = append(out, classifyWarpSubDomain(d, r, certs))
	}
	return out
}

// addWarpSubIncludeToBlock 往选中的 server 块里注入一行 include <inc>;。
// 幂等：块里已有同一 include 时原样返回 changed=false。
func addWarpSubIncludeToBlock(text string, parsed nginxParsedConf, block *nginxBlock, inc string) (string, bool, error) {
	if block == nil || block.Name != "server" {
		return text, false, fmt.Errorf("目标不是 server 块")
	}
	want := filepath.Clean(inc)
	for _, d := range parsed.Directives {
		if d.Name != "include" || len(d.Args) == 0 {
			continue
		}
		if d.Start <= block.OpenBrace || d.End > block.CloseBrace {
			continue
		}
		if filepath.Clean(strings.Trim(d.Args[0], "\"'")) == want {
			return text, false, nil
		}
	}
	insertAt := -1
	for _, d := range parsed.Directives {
		if !nginxDirectiveInBlock(d, *block, "server_name") {
			continue
		}
		insertAt = d.End
		break
	}
	if insertAt < 0 {
		return text, false, fmt.Errorf("server 块里没有 server_name 行，无法安全注入 include")
	}
	out := text[:insertAt] + "\n    include " + inc + ";" + text[insertAt:]
	return out, true, nil
}

func readFileIfExists(path string) ([]byte, bool, error) {
	blob, err := os.ReadFile(path)
	if err == nil {
		return blob, true, nil
	}
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	return nil, false, err
}

// writeWarpSubSnippet 写 /sub-warp/ 片段，返回旧内容与是否存在以便回滚。
func writeWarpSubSnippet(domain string) (snippetPath string, old []byte, had bool, err error) {
	port, err := panelWebPort()
	if err != nil {
		return "", nil, false, err
	}
	snippetPath = warpSubSnippetPath(domain)
	old, had, err = readFileIfExists(snippetPath)
	if err != nil {
		return "", nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(snippetPath), 0755); err != nil {
		return "", nil, false, err
	}
	if err := writeFileAtomic(snippetPath, []byte(buildWarpSubSnippet(port, currentProxyKey())), 0644); err != nil {
		return "", nil, false, err
	}
	return snippetPath, old, had, nil
}

func restoreWarpSubSnippet(snippetPath string, old []byte, had bool) {
	if had {
		_ = writeFileAtomic(snippetPath, old, 0644)
	} else {
		_ = os.Remove(snippetPath)
	}
}

// attachWarpSubNginx 把 /sub-warp/ 片段挂进 domain 已有的 server 块。
func attachWarpSubNginx(domain string) error {
	d := strings.ToLower(strings.TrimSpace(domain))
	matches := scanWarpSubNginx(d)
	best, ok := bestWarpSubMatch(matches)
	if !ok {
		return fmt.Errorf("没有找到 %s 对应的 Nginx server 块", d)
	}
	if best.HasSubWarp {
		return nil
	}
	snippetPath, oldSnippet, hadSnippet, err := writeWarpSubSnippet(d)
	if err != nil {
		return err
	}
	blob, err := os.ReadFile(best.Path)
	if err != nil {
		restoreWarpSubSnippet(snippetPath, oldSnippet, hadSnippet)
		return err
	}
	text := string(blob)
	parsed, err := parseNginxConf(text)
	if err != nil {
		restoreWarpSubSnippet(snippetPath, oldSnippet, hadSnippet)
		return fmt.Errorf("解析 %s 失败：%v", best.FileName, err)
	}
	if best.BlockIdx < 0 || best.BlockIdx >= len(parsed.Blocks) {
		restoreWarpSubSnippet(snippetPath, oldSnippet, hadSnippet)
		return fmt.Errorf("%s 的 Nginx 配置已变化，请再保存一次", best.FileName)
	}
	newText, changed, err := addWarpSubIncludeToBlock(text, parsed, &parsed.Blocks[best.BlockIdx], snippetPath)
	if err != nil {
		restoreWarpSubSnippet(snippetPath, oldSnippet, hadSnippet)
		return err
	}
	if !changed {
		return nil
	}
	if err := writeNginxVerified(best.Path, []byte(newText), false); err != nil {
		restoreWarpSubSnippet(snippetPath, oldSnippet, hadSnippet)
		return err
	}
	return nil
}

// buildWarpSubSiteConf 生成仅提供 /sub-warp/ 的 HTTPS 站点（listen 约定同
// writeSubSite：SNI 分流时写回环后端端口并带 proxy_protocol）。
func buildWarpSubSiteConf(domain, certDomain string, panelPort int) (string, error) {
	cp, kp := certPathsFor(certDomain)
	if !pathExists(cp) || !pathExists(kp) {
		return "", fmt.Errorf("没有找到 %s 的证书文件", certDomain)
	}
	_ = panelPort // 片段文件里已经带了反代端口；站点只用 include 片段
	listenH2, h2Line := " http2", ""
	if selfStealNginxHTTP2On() {
		listenH2, h2Line = "", "    http2 on;\n"
	}
	listen4 := fmt.Sprintf("listen 443 ssl%s;", listenH2)
	listen6 := fmt.Sprintf("listen [::]:443 ssl%s;", listenH2)
	sniLines := ""
	st := loadSelfStealState()
	if st.StreamInstalled && st.HTTPSPort > 0 {
		listen4 = fmt.Sprintf("listen 127.0.0.1:%d ssl%s proxy_protocol;", st.HTTPSPort, listenH2)
		listen6 = fmt.Sprintf("listen [::1]:%d ssl%s proxy_protocol;", st.HTTPSPort, listenH2)
		sniLines = strings.TrimSuffix(selfStealSiteProxyDirectives(false, false), "\n") + "\n"
	} else if st.Enabled && st.NginxPort > 0 && strings.EqualFold(domain, st.Domain) &&
		selfStealDesiredPort(st) == 443 && selfStealOwnsExternalPort(443) {
		listen4 = fmt.Sprintf("listen 127.0.0.1:%d ssl%s;", st.NginxPort, listenH2)
		listen6 = fmt.Sprintf("listen [::1]:%d ssl%s;", st.NginxPort, listenH2)
	}
	var b strings.Builder
	b.WriteString("# fanout WARP + VPN Gate 出口订阅站点（只提供 /sub-warp/，不暴露面板）\n")
	fmt.Fprintf(&b, "server {\n    %s\n    %s\n%s    server_name %s;\n", listen4, listen6, h2Line, domain)
	if sniLines != "" {
		b.WriteString(sniLines)
	}
	fmt.Fprintf(&b, "\n    ssl_certificate %s;\n    ssl_certificate_key %s;\n", cp, kp)
	b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n\n")
	fmt.Fprintf(&b, "    include %s;\n\n", warpSubSnippetPath(domain))
	b.WriteString("    location / {\n        return 404;\n    }\n")
	b.WriteString("    location ~ /\\. {\n        deny all;\n        access_log off;\n        log_not_found off;\n    }\n}\n")
	return b.String(), nil
}

// createWarpSubNginxSite 给「无 Nginx 但有证书」的域名新建仅 /sub-warp/ 的站点。
func createWarpSubNginxSite(domain, certDomain string) error {
	d := strings.ToLower(strings.TrimSpace(domain))
	if err := ensureDefaultNginxSNI(); err != nil {
		log.Printf("默认 SNI 443 分流未就绪: %v", err)
	}
	port, err := panelWebPort()
	if err != nil {
		return err
	}
	conf, err := buildWarpSubSiteConf(d, certDomain, port)
	if err != nil {
		return err
	}
	snippetPath, oldSnippet, hadSnippet, err := writeWarpSubSnippet(d)
	if err != nil {
		return err
	}
	sitePath := warpSubSitePath(d)
	if err := writeNginxVerified(sitePath, []byte(conf), false); err != nil {
		restoreWarpSubSnippet(snippetPath, oldSnippet, hadSnippet)
		return err
	}
	return nil
}

// applyWarpSubNginx 在保存域名时执行必要的 Nginx 改动。返回的动作与提示给 UI 用。
func applyWarpSubNginx(domain string, r *http.Request) (action, message string, err error) {
	d := strings.ToLower(strings.TrimSpace(domain))
	info := classifyWarpSubDomain(d, r, listCerts())
	switch info.Status {
	case warpSubStatusPanel, warpSubStatusNginxReady:
		return "", "", nil
	case warpSubStatusNginxAttach:
		if err := attachWarpSubNginx(d); err != nil {
			return "", "", err
		}
		return "attached", "已挂接 /sub-warp/ 到现有 Nginx", nil
	case warpSubStatusNoNginxCert:
		if err := createWarpSubNginxSite(d, info.CertDomain); err != nil {
			return "", "", err
		}
		return "created", "已为域名新建仅 /sub-warp/ 站点", nil
	default:
		return "", "", fmt.Errorf("域名 %s 既没有 Nginx 站点也没有可用证书，请先申请证书或换一个域名", d)
	}
}

// isWarpSubManagedInclude 判断 include 目标是否是我们托管的 /subwarp/ 片段。
func isWarpSubManagedInclude(arg string) bool {
	a := filepath.Clean(strings.Trim(strings.TrimSpace(arg), "\"'"))
	if a == "" {
		return false
	}
	dir := filepath.Clean(warpSubSnippetDir())
	if a == dir || strings.HasPrefix(a, dir+string(os.PathSeparator)) {
		return true
	}
	return strings.Contains(a, "/subwarp/")
}

// removeWarpSubIncludesFromText 去掉文本里我们注入的 /subwarp/ include 行，
// 返回新文本与去掉的条数。指令独占一行时连整行（含换行）一起删，其它内容原样保留。
func removeWarpSubIncludesFromText(text string) (string, int) {
	parsed, err := parseNginxConf(text)
	if err != nil {
		return text, 0
	}
	type span struct{ start, end int }
	var spans []span
	for _, d := range parsed.Directives {
		if d.Name != "include" || len(d.Args) == 0 || !isWarpSubManagedInclude(d.Args[0]) {
			continue
		}
		start, end := d.Start, d.End
		ls := strings.LastIndexByte(text[:start], '\n') + 1
		if strings.TrimSpace(text[ls:start]) == "" {
			start = ls
		}
		if nl := strings.IndexByte(text[end:], '\n'); nl >= 0 {
			if strings.TrimSpace(text[end:end+nl]) == "" {
				end = end + nl + 1
			}
		} else if strings.TrimSpace(text[end:]) == "" {
			end = len(text)
		}
		spans = append(spans, span{start, end})
	}
	if len(spans) == 0 {
		return text, 0
	}
	var b strings.Builder
	last := 0
	for _, sp := range spans {
		if sp.start < last {
			continue
		}
		b.WriteString(text[last:sp.start])
		last = sp.end
	}
	b.WriteString(text[last:])
	return b.String(), len(spans)
}

// isWarpSubSiteConf 确认是 createWarpSubNginxSite 生成的专属站点（只认我们的
// 标记 + /sub-warp/ 片段引用），同名但内容不是我们写的文件绝不动。
func isWarpSubSiteConf(text string) bool {
	return strings.Contains(text, "fanout WARP + VPN Gate 出口订阅站点") &&
		strings.Contains(text, "/subwarp/")
}

// writeWarpSubNginxCleanup 改动 Nginx 配置：装了 nginx 就走 nginx -t + reload
// 并在失败时回滚原文件；没装 nginx 时没有可验证/重载的服务，直接改文件。
func writeWarpSubNginxCleanup(path string, data []byte, remove bool) error {
	if !nginxInstalled() {
		if remove {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}
		return writeFileAtomic(path, data, 0644)
	}
	return writeNginxVerified(path, data, remove)
}

// cleanupWarpSubNginx 移除为 /sub-warp/ 建/改的所有 Nginx 配置：
//  1. conf.d 里我们生成的 warp-sub-*.conf 专属站点；
//  2. 已有站点里我们注入的 include .../subwarp/...; 行；
//  3. subwarp/ 下已不再被任何站点引用的托管片段（含空目录）。
//
// 只碰带我们标记或 /subwarp/ 路径的配置，不动其它站点；每一步失败都回滚，
// 片段留到最后删（前面失败时 include 还在引用它）。返回（是否改动、提示、错误）。
func cleanupWarpSubNginx() (bool, string, error) {
	lp := panelPaths()
	changed := false
	sites, hooks := 0, 0
	if entries, err := os.ReadDir(lp.NginxConfDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasPrefix(name, "warp-sub-") || !strings.HasSuffix(name, ".conf") {
				continue
			}
			path := filepath.Join(lp.NginxConfDir, name)
			blob, ok, err := readFileIfExists(path)
			if err != nil {
				return changed, "", err
			}
			if !ok || !isWarpSubSiteConf(string(blob)) {
				continue
			}
			if err := writeWarpSubNginxCleanup(path, nil, true); err != nil {
				return changed, "", fmt.Errorf("移除站点 %s 失败：%v", name, err)
			}
			changed = true
			sites++
		}
	}
	for _, path := range warpSubNginxScanFiles() {
		blob, ok, err := readFileIfExists(path)
		if err != nil || !ok {
			continue
		}
		newText, n := removeWarpSubIncludesFromText(string(blob))
		if n == 0 || newText == string(blob) {
			continue
		}
		if err := writeWarpSubNginxCleanup(path, []byte(newText), false); err != nil {
			return changed, "", fmt.Errorf("清理 %s 的 /sub-warp/ 挂接失败：%v", filepath.Base(path), err)
		}
		changed = true
		hooks += n
	}
	// 片段：仍被任何扫描到的站点引用就留着，不再引用才删。
	var remain []string
	for _, path := range warpSubNginxScanFiles() {
		if blob, ok, err := readFileIfExists(path); err == nil && ok {
			remain = append(remain, string(blob))
		}
	}
	snippetDir := warpSubSnippetDir()
	if entries, err := os.ReadDir(snippetDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), "warp-sub-") || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			path := filepath.Join(snippetDir, e.Name())
			referenced := false
			for _, text := range remain {
				if strings.Contains(text, filepath.Clean(path)) {
					referenced = true
					break
				}
			}
			if referenced {
				continue
			}
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return changed, "", fmt.Errorf("删除托管片段 %s 失败：%v", e.Name(), err)
			}
			changed = true
		}
		_ = os.Remove(snippetDir) // 空了就顺手删掉目录
	}
	if !changed {
		return false, "", nil
	}
	return true, fmt.Sprintf("已清理 Nginx 中的 /sub-warp/ 配置（站点 %d 个、挂接 %d 处）", sites, hooks), nil
}
