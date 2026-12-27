package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// 订阅服务与订阅主站（脚本 add_user_menu 第一次添加用户时做的那部分）。

//go:embed sub_service.py
var subServicePy []byte

const (
	subServicePath = "/usr/local/bin/sing-box-subscription.py"
	subServiceUnit = "/etc/systemd/system/sing-box-subscription.service"
	subServiceName = "sing-box-subscription"
)

const subServiceUnitText = `[Unit]
Description=Sing-box Dynamic Subscription Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/sing-box-subscription.py
Restart=always
RestartSec=2
User=root

[Install]
WantedBy=multi-user.target
`

// subMu 串行化添加 / 删除 / 重建用户，防止连点建出好几个。
var subMu sync.Mutex

// subPorts 是订阅主站可选端口（Cloudflare 代理支持的 HTTPS 端口）。
var subPorts = map[int]bool{443: true, 2053: true, 2083: true, 2087: true, 2096: true, 8443: true}

// ensureSubService 确保订阅服务装好并在跑。
func ensureSubService() error {
	if layoutOverride != nil || !hasCmd("systemctl") || !dirExists("/run/systemd/system") {
		return nil
	}
	changed := false
	// 内嵌脚本有变化就重部署（S3：以前只在文件缺失/为空时才写，
	// 老版本 sub_service.py 永远不会被新版覆盖，令牌校验到不了已装机）。
	if old, err := os.ReadFile(subServicePath); err != nil || !bytes.Equal(bytes.TrimSpace(old), bytes.TrimSpace(subServicePy)) {
		if err := writeFileAtomic(subServicePath, subServicePy, 0755); err != nil {
			return fmt.Errorf("写订阅服务失败: %w", err)
		}
		changed = true
	}
	if !pathExists(subServiceUnit) {
		if err := writeFileAtomic(subServiceUnit, []byte(subServiceUnitText), 0644); err != nil {
			return fmt.Errorf("写订阅服务单元失败: %w", err)
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		changed = true
	}
	if changed {
		_ = exec.Command("systemctl", "enable", "--now", subServiceName).Run()
		_ = exec.Command("systemctl", "restart", subServiceName).Run()
		return nil
	}
	if exec.Command("systemctl", "is-active", "--quiet", subServiceName).Run() != nil {
		if out, err := exec.Command("systemctl", "enable", "--now", subServiceName).CombinedOutput(); err != nil {
			return fmt.Errorf("订阅服务启动失败: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// subSiteReady 订阅主站（singbox_sub.conf）是否已有域名。
func subSiteReady() bool {
	d, _ := nginxSubDomain()
	return d != ""
}

// subSiteHost 把选中的证书变成订阅域名：通配证书拼上前缀。
func subSiteHost(cert, prefix string) (string, string, error) {
	cert = strings.TrimSpace(cert)
	prefix = strings.Trim(strings.TrimSpace(prefix), ".")
	if cert == "" {
		return "", "", fmt.Errorf("选择订阅域名")
	}
	zone := strings.TrimPrefix(cert, "*.")
	host := cert
	if strings.HasPrefix(cert, "*.") {
		if prefix == "" {
			return "", "", fmt.Errorf("通配证书要填前缀")
		}
		host = prefix + "." + zone
	} else if prefix != "" && certIsWildcard(cert) {
		host = prefix + "." + zone
	}
	if net.ParseIP(host) == nil && !validDomain(host) {
		return "", "", fmt.Errorf("域名无效: %s", host)
	}
	return host, cert, nil
}

// certIsWildcard 证书是否带 *.域名。
func certIsWildcard(cert string) bool {
	if strings.HasPrefix(cert, "*.") {
		return true
	}
	for _, c := range listCerts() {
		if c.Domain != cert {
			continue
		}
		for _, n := range c.DNSNames {
			if n == "*."+cert {
				return true
			}
		}
	}
	return false
}

// writeSubSite 生成订阅主站配置（与脚本 add_user_menu 写的 singbox_sub.conf 一致）。
func writeSubSite(cert, prefix string, port int) error {
	if port == 0 {
		port = 443
	}
	if !subPorts[port] {
		return fmt.Errorf("订阅端口只能 443/2053/2083/2087/2096/8443")
	}
	host, certName, err := subSiteHost(cert, prefix)
	if err != nil {
		return err
	}
	cp, kp := certPathsFor(certName)
	if !pathExists(cp) || !pathExists(kp) {
		return fmt.Errorf("没有找到 %s 的证书", certName)
	}
	lp := panelPaths()
	if err := os.MkdirAll(lp.NginxUserDir, 0755); err != nil {
		return err
	}
	// 写订阅主站前确保默认 443 SNI 分流就绪：分流已开时订阅站写回环
	// 后端端口（带 proxy_protocol），对外仍经 443 按 SNI 进来。
	if err := ensureDefaultNginxSNI(); err != nil {
		log.Printf("默认 SNI 443 分流未就绪: %v", err)
	}
	serverName := host
	if strings.Contains(host, ":") {
		serverName = "[" + host + "]"
	}
	// http2 写法按 nginx 版本：≥1.25.1 用独立「http2 on;」，
	// 老版本不认该指令、继续 listen … http2（新版只多弃用警告）。
	listenH2, h2Line := " http2", ""
	if selfStealNginxHTTP2On() {
		listenH2, h2Line = "", "    http2 on;\n"
	}
	listen4 := fmt.Sprintf("listen %d ssl%s;", port, listenH2)
	listen6 := fmt.Sprintf("listen [::]:%d ssl%s;", port, listenH2)
	sniLines := ""
	if port == 443 {
		st := loadSelfStealState()
		if st.StreamInstalled && st.HTTPSPort > 0 {
			// SNI 分流期间 443 是 stream 的，订阅站写回环后端端口，
			// 对外仍经 443 按 SNI 进来（nginxSubDomain 会映射回 443）。
			// stream 会给回环上游带 PROXY 头：listen 要声明 proxy_protocol，
			// 再把真实客户端 IP 从 PROXY 头取回来（日志/限流才不会恒为回环）。
			listen4 = fmt.Sprintf("listen 127.0.0.1:%d ssl%s proxy_protocol;", st.HTTPSPort, listenH2)
			listen6 = fmt.Sprintf("listen [::1]:%d ssl%s proxy_protocol;", st.HTTPSPort, listenH2)
			sniLines = strings.TrimSuffix(selfStealSiteProxyDirectives(false, false), "\n")
		} else if st.Enabled && st.NginxPort > 0 && host != "" &&
			strings.EqualFold(host, st.Domain) && port == selfStealDesiredPort(st) &&
			selfStealOwnsExternalPort(port) {
			// 伪装站域名当订阅域名（直连偷自己）：该对外端口正被 Reality
			// 入站占着，再 listen 同一个端口会让 nginx reload 绑定失败。
			// 订阅请求本来就会被 Reality 原样转给伪装站回环端口，
			// 订阅主站挂到同一个回环端口即可（同端口多 server，按
			// server_name 选，两个块都带订阅 include，谁先加载都能用）。
			listen4 = fmt.Sprintf("listen 127.0.0.1:%d ssl%s;", st.NginxPort, listenH2)
			listen6 = fmt.Sprintf("listen [::1]:%d ssl%s;", st.NginxPort, listenH2)
		}
	}
	conf := fmt.Sprintf(`server {
    %s
    %s
%s    server_name %s;
%s
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    include %s/*.conf;

    location / {
        return 404;
    }
    location ~ /\. {
        deny all;
        access_log off;
        log_not_found off;
    }
}
`, listen4, listen6, h2Line, serverName, sniLines, cp, kp, lp.NginxUserDir)
	if err := writeVerified(lp.NginxSubConf, []byte(conf), 0644, nginxTest); err != nil {
		return fmt.Errorf("订阅主站配置未通过 nginx -t: %w", err)
	}
	if err := ensureNginxRealIP(); err != nil {
		log.Printf("nginx 真实 IP 还原配置写入失败: %v", err)
	}
	_ = allowPort(port, "tcp")
	// 订阅域名正好是已有 nginx 站点（反代站点 / sites-enabled 站点 / 偷自己
	// 伪装站）的域名时，立即把订阅片段的 include 注进去并重载生效，
	// 不等下次重启或下次加用户。
	if nginxInstalled() && ensureSubIncludes() {
		if err := nginxApply(); err != nil {
			return fmt.Errorf("订阅 include 生效失败: %w", err)
		}
	}
	return nil
}

// setSubSite 修改订阅主站域名并立即生效：写 singbox_sub.conf、往新域名已有
// 的 nginx 站点注入订阅 include，再重载 nginx。所有用户的订阅地址都由订阅
// 主站配置现算（userSubURL），改完即同步成新域名。
func setSubSite(cert, prefix string, port int) error {
	if err := writeSubSite(cert, prefix, port); err != nil {
		return err
	}
	if !nginxInstalled() {
		return nil
	}
	_ = ensureSubIncludes()
	if err := nginxApply(); err != nil {
		return fmt.Errorf("nginx 生效失败: %w", err)
	}
	return nil
}

// selfStealOwnsExternalPort 直连偷自己节点（非 SNI 分流）是否正听着这个对外
// 端口。这种端口不能再被 nginx listen，否则 reload 绑不上。
func selfStealOwnsExternalPort(port int) bool {
	if port <= 0 {
		return false
	}
	for _, n := range scanSelfStealNodes() {
		if n.SelfSteal && n.Port == port && n.Listen != "127.0.0.1" && n.Listen != "::1" {
			return true
		}
	}
	return false
}

// subIncludeFiles 列出可能要注入订阅 include 的 nginx 配置文件：
// conf.d/*.conf 与 sites-enabled 下的站点（解析符号链接到真实文件、去重，
// 免得原子写把 sites-enabled 的链接换成普通文件）。跳过目录、隐藏文件、
// 备份文件与订阅主站自己。
func subIncludeFiles() []string {
	lp := panelPaths()
	seen := map[string]bool{}
	var out []string
	subCanon := canonicalNginxPath(lp.NginxSubConf)
	add := func(path string) {
		fi, err := os.Stat(path)
		if err != nil || fi.IsDir() {
			return
		}
		canon := canonicalNginxPath(path)
		if canon == subCanon || seen[canon] {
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
	if lp.NginxSitesEnabledDir != "" {
		if entries, err := os.ReadDir(lp.NginxSitesEnabledDir); err == nil {
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.Contains(name, ".dpkg-") {
					continue
				}
				add(filepath.Join(lp.NginxSitesEnabledDir, name))
			}
		}
	}
	return out
}

// ensureSubIncludes：订阅域名+端口和别的站点（比如面板反代/反代站点/
// sites-enabled 站点/偷自己伪装站）是同一个时，nginx 只会用先加载的那个
// server，订阅路径就落到别的站点上（回 404）。把用户订阅片段也 include
// 进那些 server 里。
func ensureSubIncludes() bool {
	host, _ := nginxSubDomain()
	if host == "" {
		return false
	}
	// 与别的站点比对要用实际 listen 端口（SNI 分流时是回环后端端口）。
	port := nginxSubListenPort()
	if port == "" {
		port = "443"
	}
	lp := panelPaths()
	inc := lp.NginxUserDir + "/*.conf"
	selfCanon := canonicalNginxPath(filepath.Join(lp.NginxConfDir, selfStealNginxConf))
	any := false
	for _, path := range subIncludeFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var out string
		var changed bool
		if path == selfCanon {
			out, changed = addSubIncludeSelfSteal(string(blob), host, inc)
		} else {
			out, changed = addSubInclude(string(blob), host, port, inc)
		}
		if changed && writeVerified(path, []byte(out), 0644, nginxTest) == nil {
			any = true
		}
	}
	return any
}

// addSubInclude 在 server_name 含 host、listen 含 port、还没有 include 的 server 块里补一行 include。
func addSubInclude(text, host, port, inc string) (string, bool) {
	return addSubIncludeWhere(text, inc, func(block []string) (bool, bool, int) {
		hasName, hasPort, hasInc, nameIdx := false, false, false, -1
		for i, l := range block {
			t := strings.TrimSpace(l)
			if serverNameLineHasHost(t, host) {
				hasName, nameIdx = true, i
			}
			if strings.HasPrefix(t, "listen") {
				for _, f := range strings.Fields(strings.TrimSuffix(t, ";")) {
					if f == port || strings.HasSuffix(f, ":"+port) {
						hasPort = true
					}
				}
			}
			if isSubIncludeLine(t, inc) {
				hasInc = true
			}
		}
		return hasName && hasPort, hasInc, nameIdx
	})
}

// addSubIncludeSelfSteal 伪装站配置专用匹配：伪装站只听回环 8443（不是
// 订阅主站的 443/18444），所以不卡端口，只要 server_name 含 host 且这个
// server 块有 ssl 监听就注入；80 跳 HTTPS 的块没有 ssl，不会被误注入。
func addSubIncludeSelfSteal(text, host, inc string) (string, bool) {
	return addSubIncludeWhere(text, inc, func(block []string) (bool, bool, int) {
		hasName, hasSSL, hasInc, nameIdx := false, false, false, -1
		for i, l := range block {
			t := strings.TrimSpace(l)
			if serverNameLineHasHost(t, host) {
				hasName, nameIdx = true, i
			}
			if strings.HasPrefix(t, "listen") {
				for _, f := range strings.Fields(strings.TrimSuffix(t, ";")) {
					if f == "ssl" {
						hasSSL = true
					}
				}
			}
			if isSubIncludeLine(t, inc) {
				hasInc = true
			}
		}
		return hasName && hasSSL, hasInc, nameIdx
	})
}

// serverNameLineHasHost 判断一行 server_name 里有没有 host（支持多个名字与 IP）。
func serverNameLineHasHost(t, host string) bool {
	if !strings.HasPrefix(t, "server_name") {
		return false
	}
	rest := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(t, "server_name")), ";")
	for _, f := range strings.Fields(rest) {
		if strings.Trim(f, "[];") == host {
			return true
		}
	}
	return false
}

func isSubIncludeLine(t, inc string) bool {
	return strings.HasPrefix(t, "include") && strings.Contains(t, inc)
}

// addSubIncludeWhere 遍历顶层 server 块，match 返回 (该块是否要注入, 是否已有 include, server_name 行号)。
func addSubIncludeWhere(text, inc string, match func(block []string) (bool, bool, int)) (string, bool) {
	lines := strings.Split(text, "\n")
	depth := 0
	start := -1
	changed := false
	var out []string
	var block []string
	flush := func() {
		ok, hasInc, nameIdx := match(block)
		if ok && !hasInc && nameIdx >= 0 {
			b := append([]string{}, block[:nameIdx+1]...)
			b = append(b, "    include "+inc+";")
			block = append(b, block[nameIdx+1:]...)
			changed = true
		}
		out = append(out, block...)
		block = nil
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if depth == 0 && start < 0 && strings.HasPrefix(t, "server") && strings.Contains(t, "{") {
			start = len(out)
		}
		if start >= 0 {
			block = append(block, l)
		} else {
			out = append(out, l)
		}
		if !strings.HasPrefix(t, "#") {
			depth += strings.Count(l, "{") - strings.Count(l, "}")
		}
		if start >= 0 && depth == 0 {
			flush()
			start = -1
		}
	}
	if block != nil {
		out = append(out, block...)
	}
	return strings.Join(out, "\n"), changed
}

// reListenHTTP2 匹配旧写法 listen … http2;（含 proxy_protocol 顺序两种）。
var reListenHTTP2 = regexp.MustCompile(`(?m)^(\s*listen\s+[^;]*?)\s+http2(\s+proxy_protocol)?;`)

// healSubSiteHTTP2 把存量订阅主站的 listen … http2 旧写法改成
// http2 on;（仅 nginx ≥1.25.1 时；老版本保持旧写法不动）。
// 改完 nginx -t 校验、失败回滚原文件。启动迁移与添加用户前调。
func healSubSiteHTTP2() {
	if !selfStealNginxHTTP2On() {
		return
	}
	lp := panelPaths()
	blob, err := os.ReadFile(lp.NginxSubConf)
	if err != nil || !reListenHTTP2.Match(blob) {
		return
	}
	out := reListenHTTP2.ReplaceAllString(string(blob), "${1}${2};")
	if !strings.Contains(out, "http2 on;") {
		// 在第一条 listen 后补 http2 on;
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), "listen ") {
				lines = append(lines[:i+1], append([]string{"    http2 on;"}, lines[i+1:]...)...)
				break
			}
		}
		out = strings.Join(lines, "\n")
	}
	if writeVerified(lp.NginxSubConf, []byte(out), 0644, nginxTest) == nil {
		_ = nginxApply()
	}
}
