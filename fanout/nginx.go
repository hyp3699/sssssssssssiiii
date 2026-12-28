package main

import (
	"bytes"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Nginx 管理：与 sing-box-08.sh 共用 /etc/nginx/conf.d。
//
// 脚本自己有两个文件不能动：singbox_sub.conf（订阅主站）和 singbox_users/ 目录，
// 以及 sing-box.conf（脚本导出的订阅）。这里统一保护起来，页面上只能看不能删。
// 所有写入都先 nginx -t，不过就恢复成原来的内容。

// nginxProtected 是脚本拥有的配置，网页只读。
var nginxProtected = map[string]bool{
	"00-fanout-reject-log.conf": true,
	"fanout-real-ip.conf":       true,
	"fanout-province-geo.conf":  true,
	"singbox_sub.conf":          true,
	"sing-box.conf":             true,
	"sing-box1.conf":            true,
}

// isProtectedSite 判断是否为脚本的文件或用户订阅目录里的文件。
func isProtectedSite(name string) bool {
	return nginxProtected[name]
}

// nginxStatus 汇总 nginx 的运行状态。
type nginxStatus struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Active    bool   `json:"active"`
	Init      string `json:"init"`
	TestOK    bool   `json:"test_ok"`
	TestErr   string `json:"test_err"`
	ConfCount int    `json:"conf_count"`
	PID       string `json:"pid"`
}

func nginxInstalled() bool { return haveCmd("nginx") }

func getNginxStatus() nginxStatus {
	st := nginxStatus{Installed: nginxInstalled()}
	if !st.Installed {
		return st
	}
	if out, err := adminExec("nginx", "-v"); err == nil || out != "" {
		st.Version = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "nginx version:"))
	}
	st.Init = detectService("nginx")
	if st.Init == "systemd" {
		if out, err := adminExec("systemctl", "is-active", "nginx"); err == nil {
			st.Active = strings.TrimSpace(out) == "active"
		}
	} else if st.Init == "openrc" {
		if _, err := adminExec("rc-service", "nginx", "status"); err == nil {
			st.Active = true
		}
	}
	if blob, err := os.ReadFile("/run/nginx.pid"); err == nil {
		st.PID = strings.TrimSpace(string(blob))
	}
	if err := nginxTest(); err != nil {
		st.TestErr = err.Error()
	} else {
		st.TestOK = true
	}
	lp := panelPaths()
	if entries, err := os.ReadDir(lp.NginxConfDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				st.ConfCount++
			}
		}
	}
	return st
}

// nginxTest 跑 nginx -t。
func nginxTest() error {
	if !nginxInstalled() {
		return fmt.Errorf("本机没有安装 nginx")
	}
	pruneDanglingSites()
	out, err := adminExec("nginx", "-t")
	if err != nil {
		return fmt.Errorf("nginx -t 未通过：%s", trimOut(out))
	}
	return nil
}

// nginxApply 让 nginx 用上新配置：在跑就 reload，没跑就 start。
func nginxApply() error {
	if err := nginxTest(); err != nil {
		return err
	}
	return nginxReloadTested()
}

// nginxReloadTested 同 nginxApply 但不再跑 nginx -t：调用方刚校验过配置，
// 需要把 reload 紧贴在另一步（如 sing-box 重载）后面、尽量缩短两边形态
// 不一致的窗口时用（syncSelfStealProxyForm）。
func nginxReloadTested() error {
	switch detectService("nginx") {
	case "systemd":
		if out, err := adminExec("systemctl", "is-active", "nginx"); err == nil && strings.TrimSpace(out) == "active" {
			if out, err := adminExec("systemctl", "reload", "nginx"); err != nil {
				return fmt.Errorf("nginx reload 失败：%s", trimOut(out))
			}
			return nil
		}
		if out, err := adminExec("systemctl", "start", "nginx"); err != nil {
			return fmt.Errorf("nginx 启动失败：%s", trimOut(out))
		}
		return nil
	case "openrc":
		if _, err := adminExec("rc-service", "nginx", "status"); err == nil {
			if out, err := adminExec("rc-service", "nginx", "reload"); err != nil {
				return fmt.Errorf("nginx reload 失败：%s", trimOut(out))
			}
			return nil
		}
		if out, err := adminExec("rc-service", "nginx", "start"); err != nil {
			return fmt.Errorf("nginx 启动失败：%s", trimOut(out))
		}
		return nil
	}
	// 没有服务管理时退回 nginx -s reload
	if out, err := adminExec("nginx", "-s", "reload"); err != nil {
		return fmt.Errorf("nginx 重载失败：%s", trimOut(out))
	}
	return nil
}

// nginxService 执行 start / stop / restart / reload / enable / disable。
func nginxService(action string) error {
	if !nginxInstalled() {
		return fmt.Errorf("本机没有安装 nginx")
	}
	init := detectService("nginx")
	if init == "" {
		if action == "reload" {
			return nginxApply()
		}
		return fmt.Errorf("没有找到 nginx 服务（systemd / OpenRC）")
	}
	var out string
	var err error
	if init == "systemd" {
		out, err = adminExec("systemctl", action, "nginx")
	} else {
		out, err = adminExec("rc-service", "nginx", action)
	}
	if err != nil && action == "reload" {
		// reload 不支持时退一步 restart
		if init == "systemd" {
			out, err = adminExec("systemctl", "restart", "nginx")
		} else {
			out, err = adminExec("rc-service", "nginx", "restart")
		}
	}
	if err != nil {
		return fmt.Errorf("%s 失败：%s", action, trimOut(out))
	}
	return nil
}

// nginxSite 是 conf.d 里的一个站点文件。
type nginxSite struct {
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	Size        int64    `json:"size"`
	Modified    string   `json:"modified"`
	Protected   bool     `json:"protected"`
	UserSite    bool     `json:"user_site"` // singbox_users/ 里的订阅片段
	Listen      []string `json:"listen"`
	ServerNames []string `json:"server_names"`
	ProxyPass   []string `json:"proxy_pass"`
}

// listNginxSites 列出 conf.d 的站点与订阅用户目录里的片段。
func listNginxSites() []nginxSite {
	lp := panelPaths()
	out := []nginxSite{}
	read := func(dir string, userSite bool) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			if e.Name() == "fanout-real-ip.conf" || e.Name() == "fanout-province-geo.conf" || e.Name() == "00-fanout-reject-log.conf" {
				continue // 面板生成的 http 级配置，不是站点
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			site := nginxSite{
				Name:      e.Name(),
				Path:      filepath.Join(dir, e.Name()),
				Size:      info.Size(),
				Modified:  info.ModTime().Format("2006-01-02 15:04"),
				Protected: isProtectedSite(e.Name()),
				UserSite:  userSite,
			}
			if blob, err := os.ReadFile(site.Path); err == nil {
				site.Listen = matchAll(string(blob), `(?m)^\s*listen\s+([^;]+);`)
				site.ServerNames = matchAll(string(blob), `(?m)^\s*server_name\s+([^;]+);`)
				site.ProxyPass = matchAll(string(blob), `proxy_pass\s+([^;]+);`)
			}
			out = append(out, site)
		}
	}
	read(lp.NginxConfDir, false)
	read(lp.NginxUserDir, true)
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserSite != out[j].UserSite {
			return !out[i].UserSite
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func matchAll(text, pattern string) []string {
	re := regexp.MustCompile(pattern)
	var out []string
	for _, m := range re.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			if v := strings.TrimSpace(m[1]); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// readNginxSite 读一个站点文件的内容（最多 256KB）。
func readNginxSite(name string, userSite bool) (string, error) {
	path, err := nginxSitePath(name, userSite)
	if err != nil {
		return "", err
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(blob) > 256<<10 {
		return "", fmt.Errorf("文件太大（%d 字节），请在命令行里改", len(blob))
	}
	return string(blob), nil
}

// nginxSitePath 拼出站点文件路径，顺手挡住路径穿越。
func nginxSitePath(name string, userSite bool) (string, error) {
	if !validConfName(name) {
		return "", fmt.Errorf("文件名只能用字母、数字、- _ 和 .conf")
	}
	lp := panelPaths()
	base := lp.NginxConfDir
	if userSite {
		base = lp.NginxUserDir
	}
	return safeJoin(base, name)
}

// saveNginxSite 保存站点：先 nginx -t，再 reload；任何一步失败都恢复原文件。
func saveNginxSite(name, content string, userSite bool) error {
	path, err := nginxSitePath(name, userSite)
	if err != nil {
		return err
	}
	if isProtectedSite(name) {
		return fmt.Errorf("%s 由 sing-box-08.sh 维护，网页只读", name)
	}
	content = strings.TrimRight(content, "\n") + "\n"
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("内容不能为空")
	}
	// 只要装了 nginx 就默认开启 443 SNI 分流；自动触发失败（比如缺 stream
	// 模块又装不上）不挡保存，按原样写入即可。
	if err := ensureDefaultNginxSNI(); err != nil {
		log.Printf("默认 SNI 443 分流未就绪: %v", err)
	}
	// SNI 分流期间 443 是 nginx stream 的：手写站点的 443 listen 同样
	// 挪到回环后端端口并带 proxy_protocol，否则 nginx -t 会直接报 443
	// 被占用，站点存不下去。
	if st := loadSelfStealState(); st.StreamInstalled && st.HTTPSPort > 0 {
		rewritten, _, err := rewrite443SitesInText(content, st.HTTPSPort, name)
		if err != nil {
			return err
		}
		content = rewritten
	}
	return writeNginxVerified(path, []byte(content), false)
}

// writeNginxVerified 写文件 → nginx -t → 生效，任何一步不过都恢复原文件。
// saveNginxSite 与 deleteNginxSite 共用，避免只回滚一半。
func writeNginxVerified(path string, data []byte, remove bool) error {
	var old []byte
	had := false
	if blob, err := os.ReadFile(path); err == nil {
		old, had = blob, true
	}
	restore := func() {
		if had {
			_ = writeFileAtomic(path, old, 0644)
		} else {
			_ = os.Remove(path)
		}
	}
	if remove {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else if err := writeFileAtomic(path, data, 0644); err != nil {
		return err
	}
	if err := nginxTest(); err != nil {
		restore()
		return err
	}
	if err := nginxApply(); err != nil {
		restore()
		// 恢复后再让 nginx 读回旧配置，别把它留在坏状态
		_ = nginxApply()
		return err
	}
	// 新建/保存站点默认带真实 IP 还原（http 级 fanout-real-ip.conf）
	if err := ensureNginxRealIP(); err != nil {
		log.Printf("nginx 真实 IP 还原配置写入失败: %v", err)
	}
	return nil
}

// deleteNginxSite 删站点：先原位删除并走 nginx -t 校验，
// 校验不过就把内容写回原位（writeNginxVerified 的 restore）；
// 校验通过后，才把备份放进回收目录留底。
// 以前是先挪进回收目录再删，writeNginxVerified 按"原文件已不在"
// 判定 had=false、回滚只做"再删一次"，nginx -t 一失败文件就丢了（M2①）。
func deleteNginxSite(name string, userSite bool) error {
	if isProtectedSite(name) {
		return fmt.Errorf("%s 由 sing-box-08.sh 维护，不能删", name)
	}
	path, err := nginxSitePath(name, userSite)
	if err != nil {
		return err
	}
	if !pathExists(path) {
		return fmt.Errorf("站点文件 %s 不存在", name)
	}
	lp := panelPaths()
	blob, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// 原位删除 → 校验 → 失败写回；成功后备份进回收目录。
	if err := writeNginxVerified(path, blob, true); err != nil {
		return err
	}
	trash := filepath.Join(lp.NginxTrashDir, filepath.Base(path)+"."+nowStamp())
	if err := os.MkdirAll(lp.NginxTrashDir, 0700); err != nil {
		return err
	}
	if err := writeFileAtomic(trash, blob, 0644); err != nil {
		return err
	}
	return nil
}

// proxySpec 是「新增反向代理站点」的表单。
type proxySpec struct {
	Name       string `json:"name"`        // 文件名，不带 .conf
	Domain     string `json:"domain"`      // server_name
	ListenPort int    `json:"listen_port"` // 80 / 443 / 其他
	Target     string `json:"target"`      // 127.0.0.1:9393
	TLS        bool   `json:"tls"`
	WebSocket  bool   `json:"websocket"`
	ExtraConf  string `json:"extra"` // 追加到 location 里
}

// buildProxyConf 生成一个反向代理 server 块。
func buildProxyConf(spec proxySpec) (string, error) {
	// 新建反代站点前也确保默认 SNI 443 分流就绪（443 是 stream 的，
	// 反代站点的 443 得写回环后端端口并带 proxy_protocol）。
	if err := ensureDefaultNginxSNI(); err != nil {
		log.Printf("默认 SNI 443 分流未就绪: %v", err)
	}
	domain := strings.TrimSpace(spec.Domain)
	isIP := net.ParseIP(domain) != nil
	if !isIP && !validDomain(strings.TrimPrefix(domain, "*.")) {
		return "", fmt.Errorf("域名或 IP 格式无效")
	}
	if !validPort(spec.ListenPort) {
		return "", fmt.Errorf("监听端口无效")
	}
	if isIP && (!spec.TLS || spec.ListenPort == 80) {
		return "", fmt.Errorf("IP 反代只能用 HTTPS：先在「证书」里申请 IP 证书，端口不要用 80")
	}
	target, err := normalizeTarget(spec.Target)
	if err != nil {
		return "", err
	}
	scheme := "http"
	origin := target
	if strings.HasPrefix(target, "https://") {
		scheme = "https"
		origin = strings.TrimPrefix(target, "https://")
	}
	if !strings.Contains(origin, ":") {
		if scheme == "https" {
			origin += ":443"
		} else {
			origin += ":80"
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# fanout 生成的反向代理：%s → %s\n", domain, target)
	ssl := ""
	if spec.TLS && spec.ListenPort != 80 {
		ssl = " ssl"
	}
	// SNI 分流期间 443 由 nginx stream 收，站点的 443 得写在回环后端
	// 端口上并带 proxy_protocol（真实客户端 IP 在 PROXY 头里），
	// 否则会和 stream 抢 443。
	listen4 := strconv.Itoa(spec.ListenPort)
	listen6 := "[::]:" + strconv.Itoa(spec.ListenPort)
	proxyLines := ""
	if spec.TLS && spec.ListenPort == 443 {
		if st := loadSelfStealState(); st.StreamInstalled && st.HTTPSPort > 0 {
			listen4 = "127.0.0.1:" + strconv.Itoa(st.HTTPSPort)
			listen6 = "[::1]:" + strconv.Itoa(st.HTTPSPort)
			ssl += " proxy_protocol"
			proxyLines = strings.TrimSuffix(selfStealSiteProxyDirectives(false, false), "\n") + "\n"
		}
	}
	serverName := domain
	if isIP {
		// 用 IP 访问时 Host 头就是 IP，server_name 写 IP 也能匹配；IPv6 要加方括号
		if strings.Contains(domain, ":") {
			serverName = "[" + domain + "]"
		}
	}
	fmt.Fprintf(&b, "server {\n    listen %s%s;\n    listen %s%s;\n    server_name %s;\n%s",
		listen4, ssl, listen6, ssl, serverName, proxyLines)
	if spec.TLS {
		cert, key := certPathsFor(domain)
		if !pathExists(cert) || !pathExists(key) {
			return "", fmt.Errorf("没有找到 %s 的证书（%s），先在「证书」里申请，或把域名换成已有证书的域名", domain, cert)
		}
		fmt.Fprintf(&b, "\n    ssl_certificate %s;\n    ssl_certificate_key %s;\n", cert, key)
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n")
		fmt.Fprintf(&b, "    add_header Strict-Transport-Security \"max-age=31536000\" always;\n")
		if spec.ListenPort == 80 {
			fmt.Fprintf(&b, "    return 301 https://$host$request_uri;\n")
			b.WriteString("}\n")
			return b.String(), nil
		}
	}
	b.WriteString("\n    client_max_body_size 50m;\n")
	b.WriteString("    location / {\n")
	fmt.Fprintf(&b, "        proxy_pass %s://%s;\n", scheme, origin)
	b.WriteString("        proxy_http_version 1.1;\n")
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	if spec.WebSocket {
		b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
		b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		b.WriteString("        proxy_read_timeout 3600s;\n")
		b.WriteString("        proxy_send_timeout 3600s;\n")
	}
	if extra := strings.TrimSpace(spec.ExtraConf); extra != "" {
		for _, line := range strings.Split(extra, "\n") {
			if s := strings.TrimSpace(line); s != "" {
				b.WriteString("        " + s + "\n")
			}
		}
	}
	b.WriteString("    }\n}\n")
	return b.String(), nil
}

// normalizeTarget 校验反代目标，只允许 host:port 或 http(s)://host:port。
func normalizeTarget(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", fmt.Errorf("反代目标不能为空，例如 127.0.0.1:9393")
	}
	if strings.ContainsAny(t, " \t\n;{}()") {
		return "", fmt.Errorf("反代目标里有非法字符")
	}
	base := t
	if strings.Contains(base, "://") {
		parts := strings.SplitN(base, "://", 2)
		if parts[0] != "http" && parts[0] != "https" {
			return "", fmt.Errorf("只支持 http:// 或 https://")
		}
		base = parts[1]
	}
	host := base
	if strings.HasPrefix(base, "[") {
		if i := strings.Index(base, "]"); i > 0 {
			host = base[1:i]
		}
	} else if i := strings.LastIndex(base, ":"); i > 0 {
		host = base[:i]
	}
	if host == "" || strings.ContainsAny(host, "/?#") {
		return "", fmt.Errorf("反代目标格式不对")
	}
	return t, nil
}

// nginxSubListenPort 取订阅主站实际 listen 端口（SNI 分流时是回环后端端口）。
func nginxSubListenPort() string {
	lp := panelPaths()
	blob, err := os.ReadFile(lp.NginxSubConf)
	if err != nil {
		return ""
	}
	if parsed, err := parseNginxConf(string(blob)); err == nil {
		for _, l := range nginxHTTPListens(parsed) {
			if l.hasParam("ssl") && !l.hasParam("quic") {
				return strconv.Itoa(l.Port)
			}
		}
	}
	if v := matchAll(string(blob), `(?m)^\s*listen\s+([^;]+);`); len(v) > 0 {
		if p := regexp.MustCompile(`\d+`).FindString(v[0]); p != "" {
			return p
		}
	}
	return ""
}

// nginxSubListenLoopback 订阅主站的 ssl listen 是不是回环地址（SNI 分流
// 后端端口或直连偷自己伪装站的回环端口）。
func nginxSubListenLoopback() bool {
	blob, err := os.ReadFile(panelPaths().NginxSubConf)
	if err != nil {
		return false
	}
	if parsed, err := parseNginxConf(string(blob)); err == nil {
		for _, l := range nginxHTTPListens(parsed) {
			if l.hasParam("ssl") && !l.hasParam("quic") {
				host, _, _ := parseNginxListenAddress(l.Address)
				return host == "127.0.0.1" || host == "[::1]"
			}
		}
	}
	return false
}

// nginxSubDomain 从 singbox_sub.conf 里取订阅主站的域名与对外端口。
// SNI 分流时站点挪到回环后端端口，对外仍是 443，订阅链接不能带后端端口。
func nginxSubDomain() (string, string) {
	lp := panelPaths()
	blob, err := os.ReadFile(lp.NginxSubConf)
	if err != nil {
		return "", ""
	}
	text := string(blob)
	domain := ""
	if v := matchAll(text, `(?m)^\s*server_name\s+([^;]+);`); len(v) > 0 {
		domain = strings.TrimSpace(v[0])
	}
	port := nginxSubListenPort()
	st := loadSelfStealState()
	if st.StreamInstalled && st.HTTPSPort > 0 && port == strconv.Itoa(st.HTTPSPort) {
		port = "443"
	} else if st.Enabled && st.NginxPort > 0 &&
		port == strconv.Itoa(st.NginxPort) && domain != "" &&
		strings.EqualFold(domain, st.Domain) && nginxSubListenLoopback() {
		// 伪装站域名当订阅域名：订阅站与伪装站共用回环端口（直连模式
		// 443 被 Reality 占着，SNI 模式可能沿用直连时的配置），对外端口
		// 是偷自己节点端口（通常 443）。
		port = strconv.Itoa(selfStealDesiredPort(st))
	}
	if domain == "_" {
		domain = ""
	}
	return domain, port
}

// nginxLogs 返回最近的访问/错误日志（取存在的那个）。
// 从尾部倒读（L1-10）：以前是全量 ReadFile + string + Split，
// access.log 没轮转时几百 MB 会把面板进程内存顶到 2-3 倍文件大小。
func nginxLogs(lines int) string {
	if lines <= 0 || lines > 500 {
		lines = 120
	}
	candidates := []string{"/var/log/nginx/error.log", "/var/log/nginx/access.log"}
	var b strings.Builder
	for _, path := range candidates {
		tail := readLastLines(path, lines)
		if tail == "" {
			continue
		}
		fmt.Fprintf(&b, "== %s ==\n%s\n", path, tail)
	}
	if b.Len() == 0 {
		return "没有找到 nginx 日志（/var/log/nginx/）"
	}
	return trimOut(b.String())
}

// readLastLines 从文件尾部倒读最后 n 行，不把整个文件读进内存。
// 每次往前取一块（32KB），够了就停；找不到换行就一直读到文件头。
func readLastLines(path string, n int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return ""
	}
	const chunk = 32 << 10
	var buf []byte
	off := fi.Size()
	for off > 0 && bytes.Count(buf, []byte("\n")) <= n {
		read := int64(chunk)
		if off < read {
			read = off
		}
		off -= read
		part := make([]byte, read)
		if _, err := f.ReadAt(part, off); err != nil {
			return ""
		}
		buf = append(part, buf...)
	}
	text := strings.TrimRight(string(buf), "\n")
	if text == "" {
		return ""
	}
	parts := strings.Split(text, "\n")
	if len(parts) > n {
		parts = parts[len(parts)-n:]
	}
	return strings.Join(parts, "\n")
}

// nginxMTime 判断配置目录最近有没有变化（界面刷新用）。
func nginxMTime() time.Time {
	lp := panelPaths()
	st, err := os.Stat(lp.NginxConfDir)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

// portFromTarget 从 "127.0.0.1:9393" 里取端口，测试用。
func portFromTarget(t string) int {
	i := strings.LastIndex(t, ":")
	if i < 0 {
		return 0
	}
	p, _ := strconv.Atoi(strings.TrimRight(t[i+1:], "/"))
	return p
}

// pruneDanglingSites 清掉 sites-enabled 里指向已删除文件的断链，否则 nginx -t 直接失败。
func pruneDanglingSites() {
	matches, _ := filepath.Glob("/etc/nginx/sites-enabled/*")
	for _, f := range matches {
		if fi, err := os.Lstat(f); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if _, err := os.Stat(f); os.IsNotExist(err) {
				_ = os.Remove(f)
			}
		}
	}
}

// panelNginxConf 是脚本给面板写的反代站点。
var panelNginxConf = "/etc/nginx/conf.d/fanout-panel.conf"

var reProxyLocal = regexp.MustCompile(`proxy_pass http://127\.0\.0\.1:[0-9]+;`)

// rePanelProxy 只匹配指向面板端口的 proxy_pass，避免给别的本地
// 服务（测速/网盘伪装站等）的反代乱加头。面板端口取不到时
// 回退到任意本地端口（旧行为）。
func rePanelProxy() *regexp.Regexp {
	if port, err := panelWebPort(); err == nil {
		return regexp.MustCompile(fmt.Sprintf(`proxy_pass http://127\.0\.0\.1:%d;`, port))
	}
	return reProxyLocal
}

// panelSiteFiles 列出可能反代面板的 nginx 站点文件：脚本写的
// fanout-panel.conf，加上 conf.d/*.conf 与 sites-enabled 下的站点
// （自建/证书/订阅域名站点都可能指向面板，只补 fanout-panel.conf
// 会漏掉它们，终端 WS 升级头缺失时全员秒断且无报错）。
func panelSiteFiles() []string {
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
	add(panelNginxConf)
	for _, path := range subIncludeFiles() {
		add(path)
	}
	return out
}

// patchPanelSiteFiles 对每个站点文件跑 transform，写回有变化的，
// 再 reload nginx；reload 失败把所有文件还原。transform 返回 nil
// 表示该文件不动。
func patchPanelSiteFiles(transform func(blob []byte, re *regexp.Regexp) []byte) error {
	type change struct {
		path string
		old  []byte
	}
	var changed []change
	rollback := func() {
		for _, c := range changed {
			_ = writeFileAtomic(c.path, c.old, 0644)
		}
	}
	for _, path := range panelSiteFiles() {
		blob, err := os.ReadFile(path)
		// 脚本写的 fanout-panel.conf 里任意本地端口都是面板（改端口后
		// 可能还没 repoint）；别的站点只认面板端口，不误伤其它本地服务。
		re := rePanelProxy()
		if path == canonicalNginxPath(panelNginxConf) {
			re = reProxyLocal
		}
		if err != nil || !re.Match(blob) {
			continue
		}
		next := transform(blob, re)
		if next == nil || bytes.Equal(next, blob) {
			continue
		}
		if err := writeFileAtomic(path, next, 0644); err != nil {
			rollback()
			return err
		}
		changed = append(changed, change{path, blob})
	}
	if len(changed) == 0 {
		return nil
	}
	if err := nginxApply(); err != nil {
		rollback()
		_ = nginxApply()
		return err
	}
	return nil
}

// nginxBlockFlags 记录每个 proxy_pass 所在块已有哪些指令。
// 返回 proxy_pass 行号 -> 该块是否已有 Upgrade 头 / Host 头。
// 按块判断而不是按文件：别的 location 有升级头不能算面板 location 有。
func nginxBlockFlags(lines []string, re *regexp.Regexp) (hasUpgrade, hasHost map[int]bool) {
	hasUpgrade = map[int]bool{}
	hasHost = map[int]bool{}
	type block struct {
		proxyLines []int
		upgrade    bool
		host       bool
	}
	var stack []*block
	flush := func(b *block) {
		for _, ln := range b.proxyLines {
			hasUpgrade[ln] = b.upgrade
			hasHost[ln] = b.host
		}
	}
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasSuffix(t, "{") {
			stack = append(stack, &block{})
			continue
		}
		if t == "}" {
			if n := len(stack); n > 0 {
				flush(stack[n-1])
				stack = stack[:n-1]
			}
			continue
		}
		if len(stack) == 0 {
			continue
		}
		top := stack[len(stack)-1]
		switch {
		case re.MatchString(ln):
			top.proxyLines = append(top.proxyLines, i)
		case strings.Contains(ln, "proxy_set_header Upgrade"):
			top.upgrade = true
		case strings.Contains(ln, "proxy_set_header Host"):
			top.host = true
		}
	}
	for _, b := range stack {
		flush(b)
	}
	return hasUpgrade, hasHost
}

// ensurePanelProxyKey 保证面板反代配置里带上 X-Fanout-Proxy 密钥（S3）：
// 面板只采信 nginx 加上的这个头，客户端自带的 X-Forwarded-* 一律忽略。
// 密钥每次启动换一个，这里把新密钥写进配置并重载 nginx。
// 同时补上 X-Fanout-Orig-Real-IP $http_x_real_ip（Gcore 显式信任 X-Real-IP
// 的退路用）与 X-Fanout-Peer $realip_remote_addr（原始 TCP 对端，不被
// server 级 real_ip_header 改写；面板据此判对端是不是 CDN 边缘，堵住
// 「套 CF 的面板被别人用 Gcore/CloudFront 回源伪造头绕过」，v1.10.3）。
// 没配面板反代就不动；密钥还没生成（Auth 未建好）也不动。
// 扫描全部站点文件（见 panelSiteFiles），不只 fanout-panel.conf。
func ensurePanelProxyKey() error {
	key := currentProxyKey()
	if key == "" {
		return nil
	}
	want := "proxy_set_header X-Fanout-Proxy " + key + ";"
	wantOrig := "proxy_set_header X-Fanout-Orig-Real-IP $http_x_real_ip;"
	wantPeer := "proxy_set_header X-Fanout-Peer $realip_remote_addr;"
	return patchPanelSiteFiles(func(blob []byte, re *regexp.Regexp) []byte {
		text := string(blob)
		needKey := !strings.Contains(text, want)
		needOrig := !strings.Contains(text, "X-Fanout-Orig-Real-IP")
		needPeer := !strings.Contains(text, "X-Fanout-Peer")
		if !needKey && !needOrig && !needPeer {
			return nil
		}
		// 删掉旧密钥行（上次启动的），再在每个 proxy_pass 前插新密钥与透传头。
		var out []string
		for _, ln := range strings.Split(text, "\n") {
			if needKey && strings.Contains(ln, "X-Fanout-Proxy") {
				continue
			}
			if re.MatchString(ln) {
				indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
				if needKey {
					out = append(out, indent+want)
				}
				if needOrig {
					out = append(out, indent+wantOrig)
				}
				if needPeer {
					out = append(out, indent+wantPeer)
				}
			}
			out = append(out, ln)
		}
		return []byte(strings.Join(out, "\n"))
	})
}

// ensurePanelWebSocket 给面板反代补 WebSocket 升级头（v1.7.0 网页终端要用）：
// 每个指向面板的 proxy_pass 所在块缺 Upgrade 头时，加 Upgrade / Connection
// 头和 1 小时读超时；块里缺 Host 头时补 Host $host（不补的话 nginx 传
// 127.0.0.1:端口，终端 Origin 校验对不上直接 403 秒断）。
// 扫描全部站点文件、按块判断；nginx -t 不过就还原全部文件。
func ensurePanelWebSocket() error {
	return patchPanelSiteFiles(func(blob []byte, re *regexp.Regexp) []byte {
		lines := strings.Split(string(blob), "\n")
		hasUpgrade, hasHost := nginxBlockFlags(lines, re)
		var out []string
		for i, ln := range lines {
			if re.MatchString(ln) {
				indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
				if !hasUpgrade[i] {
					out = append(out, indent+"proxy_http_version 1.1;", indent+"proxy_set_header Upgrade $http_upgrade;",
						indent+"proxy_set_header Connection $http_connection;", indent+"proxy_read_timeout 3600s;")
				}
				if !hasHost[i] {
					out = append(out, indent+"proxy_set_header Host $host;")
				}
			}
			out = append(out, ln)
		}
		next := []byte(strings.Join(out, "\n"))
		if bytes.Equal(next, blob) {
			return nil
		}
		// 原来就有 proxy_http_version / proxy_read_timeout 的，去掉重复（nginx 不许同一指令写两次）
		return dedupeNginxDirectives(next, "proxy_http_version", "proxy_read_timeout")
	})
}

// dedupeNginxDirectives 同一个块里同名指令只留第一条。
func dedupeNginxDirectives(conf []byte, names ...string) []byte {
	var out []string
	seen := map[string]bool{}
	for _, ln := range strings.Split(string(conf), "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasSuffix(t, "{") || t == "}" {
			seen = map[string]bool{}
		}
		dup := false
		for _, n := range names {
			if strings.HasPrefix(t, n+" ") {
				if seen[n] {
					dup = true
				}
				seen[n] = true
			}
		}
		if !dup {
			out = append(out, ln)
		}
	}
	return []byte(strings.Join(out, "\n"))
}

// repointPanelNginx 改端口后把面板反代指向新端口并重载 nginx（没配反代就不动）。
func repointPanelNginx(port int) error {
	blob, err := os.ReadFile(panelNginxConf)
	if err != nil {
		return nil
	}
	next := reProxyLocal.ReplaceAll(blob, []byte(fmt.Sprintf("proxy_pass http://127.0.0.1:%d;", port)))
	if bytes.Equal(next, blob) {
		return nil
	}
	if err := writeFileAtomic(panelNginxConf, next, 0644); err != nil {
		return err
	}
	if err := nginxApply(); err != nil {
		_ = writeFileAtomic(panelNginxConf, blob, 0644)
		_ = nginxApply()
		return err
	}
	// 改端口后反代密钥头要保留（S3）：重写 proxy_pass 时旧头可能还在，
	// 但 ensurePanelProxyKey 会补上新密钥（密钥每次启动会换）。
	return ensurePanelProxyKey()
}
