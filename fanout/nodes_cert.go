package main

import (
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// 入站绑证书（节点入站管理“添加证书”）。
//
// 哪种证书能用在哪种入站上，以 buildNodeLinks 的生成逻辑为准：
//   - 自签证书可用在 hysteria2 / TUIC / AnyTLS（链接走 pinSHA256 指纹校验）
//     与 VLESS TCP+TLS（链接走 pcs 指纹校验）。
//   - 域名证书与 IP 证书在所有 TLS 入站上能用（链接走 sni=域名/IP +
//     公开信任校验）。
// CDN 开着不影响选择：CDN 链接的 sni 是 CDN 域名，与源站证书无关。

// selfCertKinds 是支持自签证书的入站类型。
var selfCertKinds = map[string]bool{"hysteria2": true, "tuic": true, "anytls": true, "vless-tcp-tls": true}

// optionalTLSKinds 是可选 TLS 的入站类型：没加 TLS 时“添加证书”= 启用 TLS
// 并绑一张证书。
var optionalTLSKinds = map[string]bool{
	"vless-ws": true, "vmess-ws": true, "vless-xhttp": true,
	"trojan-ws": true, "vmess-xhttp": true, "trojan-xhttp": true,
	// v1.7.11：HTTP 代理 / Mixed 可选 TLS（域名证书；自签不给，客户端校验证书）
	"http-proxy": true, "mixed": true,
}

// fillNodeCertFields 补上节点的证书信息：当前绑的证书域名/类型与能不能换证书。
// 运行时态（Quick）要在 fillNodeRuntime 里定下来之后再算。
func fillNodeCertFields(n *node) {
	n.CertDomain, n.CertKind = nodeCertDomainKind(n)
	n.CertEligible, _ = nodeCertEligibility(n)
	// 自签证书：把双向指纹带到节点 JSON，详情弹窗直接展示 / 复制。
	if n.CertKind == "self" && n.CertPath != "" {
		fp := certFingerprints(n.CertPath)
		n.CertSHA256, n.CertSHA256Colon, n.CertPinSHA256, n.CertSPKISHA256 =
			fp.SHA256, fp.SHA256Colon, fp.PinSHA256, fp.SPKISHA256
	}
}

// nodeCertDomainKind 从 CertPath 反推当前证书的域名与类型。
// 自签：CertPath 是共享自签证书路径，或证书本身就是自签的（buildNodeLinks
// 也是按证书内容判自签）；域名/IP 证书：CertPath 所在目录名就是域名
// （certPathsFor 的布局）；都认不出来时用 SNI，SNI 也没有返回 ""。
func nodeCertDomainKind(n *node) (domain, kind string) {
	if n.CertPath == "" {
		return "", ""
	}
	lp := panelPaths()
	if n.CertPath == lp.SelfCert {
		return "自签证书", "self"
	}
	if self, _, _, err := certInfo(n.CertPath); err == nil && self {
		// 指定域名的自签证书：目录名就是域名（v1.5.18 申请证书里可生成），
		// 界面上按域名区分；共享自签证书上面已经返回了。
		if dir := filepath.Base(filepath.Dir(n.CertPath)); dir != "" && dir != "." &&
			(net.ParseIP(dir) != nil || validDomain(strings.TrimPrefix(dir, "*."))) {
			return dir, "self"
		}
		return "自签证书", "self"
	}
	dir := filepath.Base(filepath.Dir(n.CertPath))
	if dir != "" && dir != "." && (net.ParseIP(dir) != nil || validDomain(strings.TrimPrefix(dir, "*."))) {
		if net.ParseIP(dir) != nil {
			return dir, "ip"
		}
		return dir, "domain"
	}
	if n.SNI != "" {
		if net.ParseIP(n.SNI) != nil {
			return n.SNI, "ip"
		}
		return n.SNI, "domain"
	}
	return "", ""
}

// nodeCertEligibility 判断一个入站能不能换证书：只有传输层确实配了 TLS
// 且需要证书文件时才给入口；可选 TLS 的三种入站没加 TLS 时也可以
// （“添加证书”= 启用 TLS 并绑一张证书）。
// 返回 (eligible, reason)，不 eligible 时 reason 写清为什么。
func nodeCertEligibility(n *node) (bool, string) {
	if n.Reality {
		return false, "Reality 入站不用证书文件"
	}
	if n.Quick {
		return false, "cf隧道入站不支持更换证书"
	}
	if n.TLS && n.CertPath != "" {
		return true, ""
	}
	if optionalTLSKinds[n.Kind] && !n.TLS {
		return true, ""
	}
	if n.TLS {
		return false, "该入站的 TLS 配置异常（没有证书文件）"
	}
	return false, "该入站不走 TLS"
}

// nodeCertSelfAllowed 自签证书能不能绑到这个入站。
func nodeCertSelfAllowed(n *node) bool {
	return selfCertKinds[n.Kind]
}

// ---- 证书选项 ----

// nodeCertOptionItem 是 cert-options 里某类下的一张可选证书。
type nodeCertOptionItem struct {
	Domain   string `json:"domain"`
	Days     int    `json:"days"`
	NotAfter string `json:"not_after,omitempty"`
	Label    string `json:"label,omitempty"` // 自签证书那项为 "自签证书"
	// 自签证书指纹（其余证书也带上，便于界面直接展示 / 复制）
	SHA256      string `json:"sha256,omitempty"`
	SHA256Colon string `json:"sha256_colon,omitempty"`
	PinSHA256   string `json:"pin_sha256,omitempty"`
	SPKISHA256  string `json:"spki_sha256,omitempty"`
}

// nodeCertTypeOption 是 cert-options 里某一类证书（self / domain / ip）。
type nodeCertTypeOption struct {
	Type      string               `json:"type"`
	Available bool                 `json:"available"`
	Reason    string               `json:"reason,omitempty"`
	Certs     []nodeCertOptionItem `json:"certs"`
}

// certDaysLeft 读一张证书还剩多少天（读不出来返回 0）。
func certDaysLeft(certPath string) (days int, notAfter string) {
	if info := readCertInfo(certPath); info != nil {
		return int(time.Until(info.notAfter).Hours() / 24), info.notAfter.Local().Format("2006-01-02 15:04")
	}
	return 0, ""
}

// nodeCertOptions 算一个入站的证书选项（GET /api/nodes/cert-options 用）。
func nodeCertOptions(file string) (map[string]any, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	eligible, reason := nodeCertEligibility(n)

	var current any
	if n.CertDomain != "" {
		days := 0
		if n.CertKind == "self" {
			// 自签证书可能是共享的，也可能是指定域名的：按当前证书文件读天数。
			days, _ = certDaysLeft(n.CertPath)
		} else if c := certByDomain(n.CertDomain); c != nil {
			days = c.Days
		}
		current = map[string]any{"domain": n.CertDomain, "kind": n.CertKind, "days": days}
	}

	domainCerts := []nodeCertOptionItem{}
	ipCerts := []nodeCertOptionItem{}
	for _, c := range listCerts() {
		if c.SelfSign {
			continue
		}
		item := nodeCertOptionItem{Domain: c.Domain, Days: c.Days, NotAfter: c.NotAfter,
			SHA256: c.SHA256, SHA256Colon: c.SHA256Colon, PinSHA256: c.PinSHA256, SPKISHA256: c.SPKISHA256}
		if net.ParseIP(c.Domain) != nil {
			ipCerts = append(ipCerts, item)
		} else {
			domainCerts = append(domainCerts, item)
		}
	}

	selfAvailable := eligible && nodeCertSelfAllowed(n)
	selfCerts := []nodeCertOptionItem{}
	selfReason := ""
	if selfAvailable {
		days, notAfter := certDaysLeft(panelPaths().SelfCert)
		fp := certFingerprints(panelPaths().SelfCert)
		selfCerts = append(selfCerts, nodeCertOptionItem{Domain: "self", Label: "自签证书", Days: days, NotAfter: notAfter,
			SHA256: fp.SHA256, SHA256Colon: fp.SHA256Colon, PinSHA256: fp.PinSHA256, SPKISHA256: fp.SPKISHA256})
		// 指定域名的自签证书（v1.5.18 申请证书里可生成）：也列出来，按域名区分。
		for _, c := range listCerts() {
			if !c.SelfSign {
				continue
			}
			selfCerts = append(selfCerts, nodeCertOptionItem{Domain: c.Domain, Label: c.Domain + "（自签）", Days: c.Days, NotAfter: c.NotAfter,
				SHA256: c.SHA256, SHA256Colon: c.SHA256Colon, PinSHA256: c.PinSHA256, SPKISHA256: c.SPKISHA256})
		}
	} else if eligible {
		selfReason = "该入站的客户端会校验证书，自签证书无法通过验证（仅 hysteria2 / TUIC / AnyTLS / VLESS TCP+TLS 支持自签证书指纹校验）"
	} else {
		selfReason = reason
	}
	unavailReason := ""
	if !eligible {
		unavailReason = reason
	}
	types := []nodeCertTypeOption{
		{Type: "self", Available: selfAvailable, Reason: selfReason, Certs: selfCerts},
		{Type: "domain", Available: eligible, Reason: unavailReason, Certs: domainCerts},
		{Type: "ip", Available: eligible, Reason: unavailReason, Certs: ipCerts},
	}
	return map[string]any{
		"eligible": eligible,
		"reason":   reason,
		"current":  current,
		"types":    types,
	}, nil
}

// handleNodeCertOptions 返回一个入站能绑哪些证书。
func handleNodeCertOptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	file := strings.TrimSpace(r.URL.Query().Get("file"))
	out, err := nodeCertOptions(file)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- 绑定 / 解绑 ----

// setNodeCert 给一个入站绑证书：domain 是证书域名（IP 证书传 IP 字符串），
// "self" 表示共享自签证书。只改该入站 tls 节的 certificate_path /
// key_path / server_name：绑域名/IP 证书时 server_name = 域名/IP
// （所有 TLS 入站都要设，buildNodeLinks 靠它生成链接里的 sni）；
// 绑自签时删掉 server_name（链接走指纹分支，有 SHA-256 指纹时不再开启 insecure）。
// Reality / 非 TLS / 临时隧道入站直接报错，绝不写配置、绝不重载、绝不改链接。
func setNodeCert(file, domain string) (*node, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil, fmt.Errorf("请选择一张证书")
	}
	n, doc, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	if eligible, reason := nodeCertEligibility(n); !eligible {
		return nil, fmt.Errorf("%s", reason)
	}
	var certPath, keyPath, sni string
	if domain == "self" {
		if !nodeCertSelfAllowed(n) {
			return nil, fmt.Errorf("该入站的客户端会校验证书，自签证书无法通过验证（仅 hysteria2 / TUIC / AnyTLS / VLESS TCP+TLS 支持自签证书指纹校验）")
		}
		c, k, err := ensureSelfSignedCert()
		if err != nil {
			return nil, err
		}
		certPath, keyPath = c, k
	} else {
		c := certByDomain(domain)
		if c == nil {
			return nil, fmt.Errorf("没有找到 %s 的证书", domain)
		}
		// 自签证书只在支持指纹校验的入站上能用：域名证书组里不会列它，
		// 但直接调接口也要拦住，别让其他 TLS 入站绑上。
		if c.SelfSign && !nodeCertSelfAllowed(n) {
			return nil, fmt.Errorf("该入站的客户端会校验证书，自签证书无法通过验证（仅 hysteria2 / TUIC / AnyTLS / VLESS TCP+TLS 支持自签证书指纹校验）")
		}
		cp, kp := certPathsFor(domain)
		if !pathExists(cp) || !pathExists(kp) {
			return nil, fmt.Errorf("没有找到 %s 的证书文件（%s），请先在「证书」里申请", domain, cp)
		}
		certPath, keyPath, sni = cp, kp, domain
	}
	ib := firstInbound(doc)
	if ib == nil {
		return nil, fmt.Errorf("入站配置为空")
	}
	tls := obj(ib["tls"])
	if tls == nil {
		// 可选 TLS 的入站当前没加 TLS：新建 tls 节。
		tls = map[string]any{"enabled": true}
		ib["tls"] = tls
	}
	tls["enabled"] = true
	tls["certificate_path"] = certPath
	tls["key_path"] = keyPath
	if sni != "" {
		tls["server_name"] = sni
	} else {
		delete(tls, "server_name")
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return nil, err
	}
	return finishNodeCertChange(n, file)
}

// unbindNodeCert 给一个入站解绑证书：
//   - hysteria2 / TUIC / AnyTLS → 恢复成共享自签证书；
//   - vless-ws / vmess-ws / vless-xhttp / trojan-ws / vmess-xhttp / trojan-xhttp /
//     http-proxy / mixed → 整个删掉 tls 节（回到明文）；
//   - xhttp-udp-tls / naiveproxy 等必须用受信任证书的入站 → 报错。
//   - vless-tcp-tls 必须保留 TLS → 恢复成共享自签证书。
func unbindNodeCert(file string) (*node, error) {
	n, doc, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	if n.Reality {
		return nil, fmt.Errorf("Reality 入站不用证书文件")
	}
	if n.Quick {
		return nil, fmt.Errorf("cf隧道入站不支持更换证书")
	}
	if n.CertPath == "" && !n.TLS {
		return nil, fmt.Errorf("该入站当前没有绑定证书")
	}
	ib := firstInbound(doc)
	if ib == nil {
		return nil, fmt.Errorf("入站配置为空")
	}
	switch n.Kind {
	case "hysteria2", "tuic", "anytls", "vless-tcp-tls":
		tls := obj(ib["tls"])
		if tls == nil {
			return nil, fmt.Errorf("该入站没有 TLS 配置")
		}
		c, k, err := ensureSelfSignedCert()
		if err != nil {
			return nil, err
		}
		tls["certificate_path"] = c
		tls["key_path"] = k
		delete(tls, "server_name")
	case "vless-ws", "vmess-ws", "vless-xhttp", "trojan-ws", "vmess-xhttp", "trojan-xhttp", "http-proxy", "mixed":
		if !n.TLS {
			return nil, fmt.Errorf("该入站当前没有绑定证书")
		}
		delete(ib, "tls")
	default:
		return nil, fmt.Errorf("该入站必须使用受信任的证书，无法解绑")
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return nil, err
	}
	return finishNodeCertChange(n, file)
}

// finishNodeCertChange 换证书后的收尾：重读节点 → 直连链接按新节点重建
// （CDN / 隧道行原样保留）→ 重建订阅 → 重载 sing-box（只 reload 不重启，
// 与 v1.5.6 一致）。重载失败不算致命：原因写进 Remark 带回去。
func finishNodeCertChange(oldNode *node, file string) (*node, error) {
	return rebuildNodeLinkFile(oldNode, file)
}

// rebuildNodeLinkFile 重建一个入站的链接文件：直连链接按当前用户重建，
// CDN / 隧道行原样保留；然后重建订阅、重载 sing-box。
// 换证书、换凭据都要走这里：只做文本替换会漏掉口令早已不同步的老行
// （比如 SS 轮换前链接里的口令比配置里还旧一轮，按旧口令比对不上）。
func rebuildNodeLinkFile(oldNode *node, file string) (*node, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	oldLines := oldNode.Links
	var preserved []string
	for _, line := range oldLines {
		if isPreservedLinkLine(line) {
			preserved = append(preserved, line)
		}
	}
	var direct []string
	for _, u := range n.Users {
		// WireGuard 链接带用户私钥：链接文件（进总订阅）只能放主用户的，
		// 订阅用户的链接只进他自己的订阅，绝不能全写进来。
		if n.Kind == wgKind && len(direct) > 0 {
			break
		}
		direct = append(direct, buildNodeLinks(n, u, nil)...)
	}
	direct = carryCertLinkParams(oldLines, n, direct)
	direct = ensureHy2ObfsLinkParams(n, direct)
	all := append(append([]string{}, direct...), preserved...)
	body := ""
	if len(all) > 0 {
		body = strings.Join(all, "\n") + "\n"
	}
	_ = writeFileAtomic(nodeURLFile(n), []byte(body), 0644)
	// 链接文件已变：重读一份放回节点 JSON，免得返回的还是旧链接。
	n.Links = readNodeLinks(n)
	n.CDNDomains = nodeCDNDomains(n)
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	if err := applySingboxReloadSync(); err != nil {
		n.Remark = err.Error()
	}
	return n, nil
}

// isPreservedLinkLine 判断一行链接是不是 CDN / 隧道链接：
// CDN 行备注含 _cdn（或 isCDNRemark 认的 -cdn / CDN 写法）；固定隧道行备注含 Tunnel-；临时隧道行按
// quickTunnelKey 认（备注含“临时隧道”或 QuickTunnel-）。这些行的 sni
// 是 CDN / 隧道域名，与源站证书无关，换证书时原样保留。
func isPreservedLinkLine(line string) bool {
	sl := splitShareLink(line)
	if sl == nil {
		return strings.Contains(line, "_cdn") || strings.Contains(line, "Tunnel-")
	}
	frag := linkRemark(line)
	if (strings.Contains(frag, "_cdn") && !isCDNNegated(frag)) || strings.Contains(frag, "Tunnel-") || isCDNRemark(frag) {
		return true
	}
	if _, ok := quickTunnelKey(sl); ok {
		return true
	}
	return false
}

// certLinkExtraKeys 是换证书重建直连行时要从旧行带过来的参数：
// 端口跳跃（mport）与 Gecko 混淆（obfs…）。buildNodeLinks 不生成这些参数，
// 直接重建会把跳跃/混淆悄悄关掉。
var certLinkExtraKeys = map[string]bool{
	"mport": true, "obfs": true, "obfs-password": true, "obfs-min": true, "obfs-max": true,
	"min_packet_size": true, "max_packet_size": true,
}

// certLinkExtraParams 取一行链接里要带走的额外参数（只认 certLinkExtraKeys）。
func certLinkExtraParams(line string) []string {
	if strings.HasPrefix(line, "vmess://") {
		return nil
	}
	i := strings.Index(line, "?")
	if i < 0 {
		return nil
	}
	rest := line[i+1:]
	if j := strings.Index(rest, "#"); j >= 0 {
		rest = rest[:j]
	}
	parts := strings.Split(rest, "&")
	hasNew := map[string]bool{}
	for _, kv := range parts {
		if k, _, ok := strings.Cut(kv, "="); ok && (k == "min_packet_size" || k == "max_packet_size") {
			hasNew[k] = true
		}
	}
	rename := map[string]string{"obfs-min": "min_packet_size", "obfs-max": "max_packet_size"}
	var out []string
	for _, kv := range parts {
		k := kv
		if j := strings.Index(kv, "="); j >= 0 {
			k = kv[:j]
		}
		if !certLinkExtraKeys[k] {
			continue
		}
		// 旧包长参数名带过去时顺手迁移成 Throne 认的新名；新名已在就不重复带。
		if nk, isOld := rename[k]; isOld {
			if hasNew[nk] {
				continue
			}
			kv = nk + kv[len(k):]
		}
		out = append(out, kv)
	}
	return out
}

// certLinkIdentity 取一行链接对应的用户身份（UUID/密码/用户名），用来把旧行
// 对到新行；认不出来返回 ""。
func certLinkIdentity(line string, users []nodeUser) string {
	for _, u := range users {
		for _, id := range []string{u.UUID, u.Password, u.Username} {
			if id == "" {
				continue
			}
			if strings.Contains(line, "://"+id+"@") || strings.Contains(line, "://"+id+":") ||
				strings.Contains(line, u.Username+":"+id+"@") {
				return id
			}
		}
		// vmess 链接的 id 藏在 base64 里：解出来对
		if strings.HasPrefix(line, "vmess://") {
			if vm, ok := decodeVmess(line); ok && u.UUID != "" && str(vm["id"]) == u.UUID {
				return u.UUID
			}
		}
	}
	return ""
}

// carryCertLinkParams 把旧直连行里的 mport / obfs 参数带到新直连行上。
func carryCertLinkParams(oldLines []string, n *node, newLines []string) []string {
	byIdentity := map[string][]string{}
	for _, line := range oldLines {
		if isPreservedLinkLine(line) {
			continue
		}
		params := certLinkExtraParams(line)
		if len(params) == 0 {
			continue
		}
		if id := certLinkIdentity(line, n.Users); id != "" {
			byIdentity[id] = params
		}
	}
	if len(byIdentity) == 0 {
		return newLines
	}
	out := make([]string, len(newLines))
	for i, line := range newLines {
		out[i] = line
		if id := certLinkIdentity(line, n.Users); id != "" {
			if params, ok := byIdentity[id]; ok && len(params) > 0 {
				// addQueryParams 返回整段文本（末尾带 \n）：只取第一行
				rewritten := addQueryParams(line, params...)
				if lines := strings.Split(strings.TrimSuffix(rewritten, "\n"), "\n"); len(lines) > 0 {
					out[i] = lines[0]
				}
			}
		}
	}
	return out
}

// handleNodeCert 绑定 / 解绑入站证书。
func handleNodeCert(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File   string `json:"file"`
		Action string `json:"action"` // bind / unbind
		Domain string `json:"domain"` // bind 时：证书域名（IP 证书传 IP），或 "self"
	}
	if !c.decode(&body) {
		return
	}
	var n *node
	var err error
	switch body.Action {
	case "bind":
		n, err = setNodeCert(body.File, body.Domain)
		recordOp("入站绑定证书", body.File+" → "+body.Domain, err)
	case "unbind":
		n, err = unbindNodeCert(body.File)
		recordOp("入站解绑证书", body.File, err)
	default:
		c.fail(http.StatusBadRequest, "未知操作 %q", body.Action)
		return
	}
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"node": n})
}
