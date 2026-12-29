package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 入站（节点）相关的网页接口。

// nodeKindOption 是「添加入站」下拉里的一个选项。
type nodeKindOption struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	Proto string `json:"proto"`
	TLS   string `json:"tls"` // none / self / domain / optional / reality
	Net   string `json:"net"`
	Note  string `json:"note"`
}

var nodeKindLabels = map[string]struct{ label, note string }{
	"vless-reality": {"VLESS Reality", "最常用，抗封锁，默认伪装 www.iij.ad.jp"},
	"hysteria2":     {"Hysteria2", "UDP，弱网快；支持端口跳跃与 Salamander / Gecko 混淆"},
	"tuic":          {"TUIC v5", "UDP，拥塞控制可选（默认 bbr）"},
	"http-reality":  {"HTTP Reality", "Reality + HTTP 传输"},
	"grpc-reality":  {"gRPC Reality", "Reality + gRPC"},
	"anytls":        {"AnyTLS", "TLS 填充，抗主动探测"},
	"socks5":        {"SOCKS5", "带用户名密码的本地代理入站"},
	"xhttp-reality": {"XHTTP Reality", "Reality + XHTTP"},
	"vless-xhttp":   {"VLESS XHTTP", "无 TLS 也能跑，可后面加 CDN / 隧道"},
	"xhttp-udp-tls": {"XHTTP UDP TLS", "需要域名证书，支持 CDN / 隧道"},
	"vless-tcp-tls": {"VLESS TCP TLS", "需要域名证书"},
	"naiveproxy":    {"Naiveproxy", "需要域名证书"},
	"vmess-ws":      {"VMess WS", "可加 CDN / 固定隧道 / cf隧道"},
	"vless-ws":      {"VLESS WS", "可加 CDN / 固定隧道 / cf隧道"},
	// v1.5.17 组合式添加入站新增的类型
	"vless-tcp":              {"VLESS TCP", "明文 TCP"},
	"vless-http":             {"VLESS HTTP", "明文 HTTP"},
	"vless-http-tls":         {"VLESS HTTP TLS", "需要域名证书"},
	"vless-grpc":             {"VLESS gRPC", "明文 gRPC"},
	"vless-grpc-tls":         {"VLESS gRPC TLS", "需要域名证书"},
	"vless-quic-tls":         {"VLESS QUIC TLS", "QUIC 必须配 TLS，需要域名证书"},
	"vless-httpupgrade":      {"VLESS HTTPUpgrade", "明文 HTTPUpgrade"},
	"vless-httpupgrade-tls":  {"VLESS HTTPUpgrade TLS", "需要域名证书"},
	"vmess-tcp":              {"VMess TCP", "明文 TCP"},
	"vmess-tcp-tls":          {"VMess TCP TLS", "需要域名证书"},
	"vmess-http":             {"VMess HTTP", "明文 HTTP"},
	"vmess-http-tls":         {"VMess HTTP TLS", "需要域名证书"},
	"vmess-grpc":             {"VMess gRPC", "明文 gRPC"},
	"vmess-grpc-tls":         {"VMess gRPC TLS", "需要域名证书"},
	"vmess-quic-tls":         {"VMess QUIC TLS", "QUIC 必须配 TLS，需要域名证书"},
	"vmess-httpupgrade":      {"VMess HTTPUpgrade", "明文 HTTPUpgrade"},
	"vmess-httpupgrade-tls":  {"VMess HTTPUpgrade TLS", "需要域名证书"},
	"vmess-xhttp":            {"VMess XHTTP", "可加 CDN / 固定隧道"},
	"trojan-tcp":             {"Trojan TCP", "明文 TCP"},
	"trojan-tcp-tls":         {"Trojan TCP TLS", "需要域名证书"},
	"trojan-reality":         {"Trojan Reality", "Reality + TCP"},
	"trojan-ws":              {"Trojan WS", "可加 CDN / 固定隧道"},
	"trojan-http":            {"Trojan HTTP", "明文 HTTP"},
	"trojan-http-tls":        {"Trojan HTTP TLS", "需要域名证书"},
	"trojan-grpc":            {"Trojan gRPC", "明文 gRPC"},
	"trojan-grpc-tls":        {"Trojan gRPC TLS", "需要域名证书"},
	"trojan-quic-tls":        {"Trojan QUIC TLS", "QUIC 必须配 TLS，需要域名证书"},
	"trojan-httpupgrade":     {"Trojan HTTPUpgrade", "明文 HTTPUpgrade"},
	"trojan-httpupgrade-tls": {"Trojan HTTPUpgrade TLS", "需要域名证书"},
	"trojan-xhttp":           {"Trojan XHTTP", "可加 CDN / 固定隧道"},
	"shadowsocks":            {"Shadowsocks", "选加密方法，无传输与安全选择"},
	"shadowtls":              {"ShadowTLS", "选版本与握手域名"},
	// v1.7.11 补齐的类型
	"http-proxy":           {"HTTP 代理", "用户名密码认证，可选 TLS（域名证书）"},
	"mixed":                {"Mixed", "同端口 SOCKS5 + HTTP 代理，可选 TLS（域名证书）"},
	"trojan-http-reality":  {"Trojan HTTP Reality", "Reality + HTTP 传输"},
	"trojan-grpc-reality":  {"Trojan gRPC Reality", "Reality + gRPC"},
	"trojan-xhttp-reality": {"Trojan XHTTP Reality", "Reality + XHTTP"},
	"wireguard":            {"WireGuard", "UDP 隧道，每用户独立密钥；限速/流量统计不支持"},
}

func nodeKindOptions() []nodeKindOption {
	out := make([]nodeKindOption, 0, len(nodeKinds)+1)
	// 脚本「添加入站」的第 15 项：专用 cf 隧道（VMess WS 127.0.0.1:8101 + trycloudflare）
	out = append(out, nodeKindOption{Kind: quickKindAlias,
		Label: "cf隧道（VMess WS）", Proto: "vmess", TLS: "none", Net: "tcp",
		Note: "建 127.0.0.1:8101 的入站并立刻开 trycloudflare 隧道，域名每次重启都会变"})
	for _, k := range nodeKinds {
		info := nodeKindInfos[k]
		meta := nodeKindLabels[k]
		out = append(out, nodeKindOption{Kind: k, Label: meta.label, Proto: info.Proto,
			TLS: info.TLS, Net: info.Net, Note: meta.note})
	}
	return out
}

// handleNodes 列出全部入站，顺带把表单要用的东西一次给全。
func handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	nodes, err := listNodes()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
		return
	}
	if nodes == nil {
		nodes = []*node{}
	}
	// 证书域名给「需要证书」的入站类型用；自签证书（含指纹）给添加节点里
	// 选中自签证书时直接展示 / 复制。
	var certDomains []string
	selfCerts := []nodeCertOptionItem{}
	for _, c := range listCerts() {
		if !c.SelfSign && c.Days > 0 {
			certDomains = append(certDomains, c.Domain)
		}
		if c.SelfSign {
			selfCerts = append(selfCerts, nodeCertOptionItem{Domain: c.Domain, Label: c.Domain + "（自签）", Days: c.Days, NotAfter: c.NotAfter,
				SHA256: c.SHA256, SHA256Colon: c.SHA256Colon, PinSHA256: c.PinSHA256, SPKISHA256: c.SPKISHA256})
		}
	}
	sort.Strings(certDomains)
	var selfShared any
	lp := panelPaths()
	if pathExists(lp.SelfCert) {
		days, notAfter := certDaysLeft(lp.SelfCert)
		fp := certFingerprints(lp.SelfCert)
		selfShared = nodeCertOptionItem{Domain: "self", Label: "自签证书（共享）", Days: days, NotAfter: notAfter,
			SHA256: fp.SHA256, SHA256Colon: fp.SHA256Colon, PinSHA256: fp.PinSHA256, SPKISHA256: fp.SPKISHA256}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":             nodes,
		"kinds":             nodeKindOptions(),
		"combos":            comboOptions(),
		"reality_sites":     realitySites,
		"cert_domains":      certDomains,
		"self_certs":        selfCerts,
		"self_shared":       selfShared,
		"outbound_options":  nodeBindOutboundOptions(),
		"quick":             listQuickTunnels(),
		"public_ip":         hostPublicIP(),
		"ips":               certIPOptions(),
		"vision_enc":        visionEncSupported(),   // v1.7.28：本机内核支持 VLESS 加密 + Vision
		"province_db":       provinceDBStatusNow(),  // 连接限制的离线分省库状态
		"province_settings": loadProvinceSettings(), // 连接限制全局开关（纯离线 / 仅官方源）
	})
}

// handleNodeDetail 单个入站：完整配置 + 链接。
func handleNodeDetail(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	file := strings.TrimSpace(r.URL.Query().Get("file"))
	n, _, err := loadNode(file)
	if err != nil {
		m := map[string]any{"error": err.Error()}
		if isNodeGoneErr(err) {
			m["gone"] = true
		}
		writeJSON(w, http.StatusOK, m)
		return
	}
	cfg, _ := nodeConfigText(file)
	obfsPwd := ""
	if n.Kind == "hysteria2" {
		obfsPwd = hy2ObfsPassword(n)
	}
	out := map[string]any{"node": n, "config": cfg, "obfs_password": obfsPwd, "province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings()}
	if n.Kind == wgKind {
		// 每 peer 自己的链接与 .conf（含私钥，管理员分发用）。
		out["wg_peers"] = wgPeersPublic(n)
	}
	// v1.7.15：本机有全局 IPv6 时，IP 直连的链接配一条 v6 链接（与 node.links 一一对应，给不了的是空串）
	if v6 := hostGlobalIPv6(); v6 != "" {
		out["ipv6"] = v6
		if l6 := nodeLinksV6(n.Links, v6); l6 != nil {
			out["links_v6"] = l6
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleNodeRealityKeypair 给添加节点的 Reality 密钥对字段用：
//   - POST {private_key:""}：随机生成一对；
//   - POST {private_key:"xxx"}：只推算公钥（手填私钥后自动补公钥）。
//
// 私钥不进 URL 查询串：面板一般套 nginx 反代，access log 会记完整请求行，
// 手填的 Reality 私钥不能落到日志里。GET 保留无参数的随机生成。
func handleNodeRealityKeypair(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			PrivateKey string `json:"private_key"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式不对"})
			return
		}
		priv := strings.TrimRight(strings.TrimSpace(body.PrivateKey), "=")
		if priv != "" {
			if !realityPrivateKeyOK(priv) {
				writeJSON(w, http.StatusOK, map[string]any{"error": "Reality 私钥无效（要 32 字节 base64url）"})
				return
			}
			pub, _ := realityPublicKey(priv)
			writeJSON(w, http.StatusOK, map[string]any{"private_key": priv, "public_key": pub})
			return
		}
		priv, pub, err := newRealityKeyPair()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"private_key": priv, "public_key": pub})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 POST / GET"})
		return
	}
	if strings.TrimSpace(r.URL.Query().Get("private_key")) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "私钥不要放 URL 里，请用 POST JSON 提交"})
		return
	}
	priv, pub, err := newRealityKeyPair()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"private_key": priv, "public_key": pub})
}

// handleNodeConfig 只取配置文本（「查看配置」）。
func handleNodeConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	cfg, err := nodeConfigText(strings.TrimSpace(r.URL.Query().Get("file")))
	if err != nil {
		m := map[string]any{"error": err.Error()}
		if isNodeGoneErr(err) {
			m["gone"] = true
		}
		writeJSON(w, http.StatusOK, m)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": cfg})
}

// handleNodeCreate 添加一个入站。
func handleNodeCreate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var spec nodeCreateSpec
	if !c.decode(&spec) {
		return
	}
	n, err := createNode(spec)
	// 组合式添加时 Kind 是解析出来的，记录里写三项选择，免得是空的。
	rec := spec.Kind
	if rec == "" {
		rec = spec.Protocol + "/" + spec.Transport + "/" + spec.Security
	}
	recordOp("添加入站", rec, err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"node": n})
}

// handleNodeDelete 删除入站。
func handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File      string `json:"file"`
		RemoveCDN bool   `json:"remove_cdn"`
		cfOnce
	}
	if !c.decode(&body) {
		return
	}
	// 主面板操作子机时删 CDN 的凭证按请求带来，只用这一次。
	once, err := body.cfOnce.creds()
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	err = scrubCredErr(deleteNodeWith(body.File, body.RemoveCDN, once), once)
	recordOp("删除入站", body.File, err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"ok": true})
}

// handleNodePort 改端口。
func handleNodePort(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File string `json:"file"`
		Port int    `json:"port"`
	}
	if !c.decode(&body) {
		return
	}
	n, err := setNodePort(body.File, body.Port)
	recordOp("修改端口", fmt.Sprintf("%s → %d", body.File, body.Port), err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"node": n})
}

// handleNodeCred 改 UUID / 密码（value 留空就随机）。
func handleNodeCred(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File  string `json:"file"`
		User  string `json:"user"`
		Value string `json:"value"`
	}
	if !c.decode(&body) {
		return
	}
	val, err := rotateNodeCred(body.File, body.User, body.Value)
	recordOp("修改凭据", body.File+" "+body.User, err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"value": val})
}

// handleNodeReality 改 Reality 伪装域名。
func handleNodeReality(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File string `json:"file"`
		SNI  string `json:"sni"`
	}
	if !c.decode(&body) {
		return
	}
	err := setRealitySNI(body.File, body.SNI)
	recordOp("修改 Reality 域名", body.File+" → "+body.SNI, err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"ok": true})
}

// handleNodeHy2 Hysteria2 端口跳跃 / 混淆。
func handleNodeHy2(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File     string `json:"file"`
		Action   string `json:"action"` // hop_on / hop_off / obfs_on / obfs_off
		Type     string `json:"type"`   // obfs_on：salamander / gecko（空 = gecko，兼容老前端）
		MinPort  int    `json:"min_port"`
		MaxPort  int    `json:"max_port"`
		Password string `json:"password"`
		// Gecko 包长两组（整组为 0 = 默认 512/1200，兼容老前端）
		ServerMin int `json:"server_min"`
		ServerMax int `json:"server_max"`
		ClientMin int `json:"client_min"`
		ClientMax int `json:"client_max"`
	}
	if !c.decode(&body) {
		return
	}
	var err error
	var password string
	switch body.Action {
	case "hop_on":
		err = setHy2Hopping(body.File, body.MinPort, body.MaxPort)
		recordOp("Hysteria2 端口跳跃", fmt.Sprintf("%s %d-%d", body.File, body.MinPort, body.MaxPort), err)
	case "hop_off":
		err = disableHy2Hopping(body.File)
		recordOp("Hysteria2 端口跳跃", body.File+" 关闭", err)
	case "obfs_on":
		typ := strings.TrimSpace(body.Type)
		if typ == "" {
			typ = "gecko"
		}
		password, err = setHy2Obfs(body.File, typ, body.Password,
			hy2PktSizes{body.ServerMin, body.ServerMax, body.ClientMin, body.ClientMax})
		recordOp("Hysteria2 混淆", body.File+" "+typ, err)
	case "obfs_off":
		_, err = setHy2Obfs(body.File, "", "", hy2PktSizes{})
		recordOp("Hysteria2 混淆", body.File+" 关闭", err)
	default:
		c.fail(http.StatusBadRequest, "未知操作 %q", body.Action)
		return
	}
	if err != nil {
		c.failNode(err)
		return
	}
	resp := map[string]any{"ok": true}
	if password != "" {
		resp["password"] = password
	}
	c.ok(resp)
}

// handleNodeOptions 改协议可选参数（v1.7.11）：TUIC 拥塞控制、Hysteria2
// 伪装站点 / bbr_profile / 带宽、VLESS TCP+TLS flow、Trojan fallback。
// 字段都是指针：没传的字段不动，传了才改（清空类操作靠传空值 / 0）。
func handleNodeOptions(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File string `json:"file"`
		nodeOptions
	}
	if !c.decode(&body) {
		return
	}
	n, err := setNodeOptions(body.File, body.nodeOptions)
	recordOp("修改入站参数", body.File, err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"node": n})
}

// handleNodeCDN 开 / 关 CDN。
func handleNodeCDN(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File   string `json:"file"`
		Action string `json:"action"` // enable / disable
		Zone   string `json:"zone"`
		Prefix string `json:"prefix"`
		Domain string `json:"domain"`
		cfOnce
	}
	if !c.decode(&body) {
		return
	}
	switch body.Action {
	case "enable":
		var domain, link string
		err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
			var e error
			domain, link, e = enableCDN(cr, body.File, body.Zone, body.Prefix)
			return e
		})
		recordOp("开启 CDN", body.File+" "+domain, err)
		if err != nil && domain == "" {
			c.failNode(err)
			return
		}
		resp := map[string]any{"domain": domain, "link": link}
		if err != nil {
			resp["warning"] = safeErrText(err.Error())
		}
		c.ok(resp)
	case "disable":
		err := withCFOnce(body.cfOnce, func(cr *cfCreds) error { return disableCDN(cr, body.File, body.Domain) })
		recordOp("关闭 CDN", body.File+" "+body.Domain, err)
		if err != nil {
			c.failNode(err)
			return
		}
		c.ok(nil)
	default:
		c.fail(http.StatusBadRequest, "未知操作")
	}
}

// handleNodeTunnel 开固定隧道（Cloudflare Tunnel）。
func handleNodeTunnel(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File   string `json:"file"`
		Zone   string `json:"zone"`
		Prefix string `json:"prefix"`
		cfOnce
	}
	if !c.decode(&body) {
		return
	}
	var host, link string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		var e error
		host, link, e = enableFixedTunnel(cr, body.File, body.Zone, body.Prefix)
		return e
	})
	recordOp("开启固定隧道", body.File+" "+host, err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"domain": host, "link": link})
}

// handleNodeEnc 开 / 关 VLESS 加密。
func handleNodeEnc(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File   string `json:"file"`
		Action string `json:"action"` // on / off
	}
	if !c.decode(&body) {
		return
	}
	var on bool
	switch body.Action {
	case "on":
		on = true
	case "off":
	default:
		c.fail(http.StatusBadRequest, "未知操作")
		return
	}
	err := setNodeEnc(body.File, on)
	verb := "关闭"
	if on {
		verb = "开启"
	}
	recordOp("VLESS 加密", body.File+" "+verb, err)
	if err != nil {
		c.failNode(err)
		return
	}
	c.ok(map[string]any{"ok": true})
}

// handleQuickList cf 隧道列表。
func handleQuickList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"quick": listQuickTunnels()})
}

// handleQuickWatchdogLog 读 cf 隧道守护日志（watchdog.log，最后 200 行）。
// 面板里要能看到 watchdog 每次拉起隧道的原因，否则“自动恢复”了用户也不知道。
func handleQuickWatchdogLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	blob, err := os.ReadFile(filepath.Join(panelPaths().QuickDir, "watchdog.log"))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"log": ""})
		return
	}
	lines := strings.Split(strings.TrimRight(string(blob), "\n"), "\n")
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"log": strings.Join(lines, "\n")})
}

// handleQuickLog 读一条 cf 隧道的 cloudflared 日志尾巴（最后 200 行）。
// v1.5.28 卡片上的“日志”按钮用。?unit=<单元名> 或 ?file=<入站文件>。
func handleQuickLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	unit := r.URL.Query().Get("unit")
	if unit == "" {
		n, _, err := loadNode(r.URL.Query().Get("file"))
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
			return
		}
		unit = quickUnitForNode(n)
	}
	if !strings.HasPrefix(unit, "cf-quick-") || strings.Contains(unit, "/") {
		writeJSON(w, http.StatusOK, map[string]any{"error": "单元名不合法"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"log": quickReadLogTail(unit, 200)})
}

// handleQuickAction cf 隧道的启停 / 重启 / 重载 / 换域名 / 重置凭据 / 切协议。
func handleQuickAction(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		File   string `json:"file"`
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if !c.decode(&body) {
		return
	}
	switch body.Action {
	case "start", "reset_domain":
		n, err := quickStart(body.File)
		recordOp("cf隧道", body.File+" "+body.Action, err)
		if err != nil {
			c.failNode(err)
			return
		}
		// 非专用入站启隧道后链接带「临时隧道-」备注，立刻对账
		// 补真实 IP 还原字段（peers=回环），存量 IP 限制靠它生效。
		syncTrustedSource()
		c.ok(map[string]any{"node": n})
	case "restart":
		// 重启就是强制再跑一次启动（systemctl restart，换新域名），与节点
		// 管理里“重启（换域名）”同款；单独一个动作名，操作日志里才能分清
		// 用户点的是启动还是重启。v1.5.30：quickStart 现在是幂等的（在跑
		// 就不重启），重启必须调 quickStartForce，否则点重启域名不变。
		n, err := quickStartForce(body.File)
		recordOp("cf隧道", body.File+" 重启", err)
		if err != nil {
			c.failNode(err)
			return
		}
		syncTrustedSource()
		c.ok(map[string]any{"node": n})
	case "reload":
		dom, err := quickReload(body.File)
		recordOp("cf隧道", body.File+" 重载", err)
		if err != nil {
			c.failNode(err)
			return
		}
		c.ok(map[string]any{"domain": dom})
	case "stop":
		err := quickStop(body.File)
		recordOp("cf隧道", body.File+" 停止", err)
		if err != nil {
			c.failNode(err)
			return
		}
		// 隧道停了摘还原字段（专用入站仍只听回环，peers 保留）。
		syncTrustedSource()
		c.ok(nil)
	case "reset_creds":
		id, path, err := quickResetCreds(body.File)
		recordOp("cf隧道", body.File+" 重置凭据", err)
		if err != nil {
			c.failNode(err)
			return
		}
		c.ok(map[string]any{"uuid": id, "path": path})
	case "switch":
		n, err := quickSwitchProtocol(body.File, body.Target)
		recordOp("cf隧道", body.File+" 切换协议", err)
		if err != nil {
			c.failNode(err)
			return
		}
		syncTrustedSource()
		c.ok(map[string]any{"node": n})
	case "probe":
		n, _, err := loadNode(body.File)
		if err != nil {
			c.failNode(err)
			return
		}
		unit := quickUnitForNode(n)
		dom, active, _ := quickTunnelState(unit)
		c.ok(map[string]any{"domain": dom, "active": active, "reachable": quickTunnelProbe(dom)})
	default:
		c.fail(http.StatusBadRequest, "未知操作 %q", body.Action)
	}
}
