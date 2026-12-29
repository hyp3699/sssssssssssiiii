package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// 节点扩展元数据（添加节点时填的自定义备注、外部地址、Reality/TLS 链接参数、
// 嗅探、绑定出站等）。
//
// 入站配置文件本身（/etc/sing-box/conf/<类型>-<编号>.json）必须是纯 sing-box
// 配置，不能塞进核心不认识的字段；这些只在面板里起作用的东西单独存到配置
// 目录外的 node-meta/<类型>-<编号>.json（0600），sing-box 的 -C 不会读到它。

type nodeMeta struct {
	Remark        string `json:"remark,omitempty"`
	ExternalHost  string `json:"external_host,omitempty"`
	ExternalPort  int    `json:"external_port,omitempty"`
	TransportHost string `json:"transport_host,omitempty"`
	RealityFP     string `json:"reality_fp,omitempty"`
	DisableSNI    bool   `json:"disable_sni,omitempty"`
	AllowInsecure bool   `json:"allow_insecure,omitempty"`
	ECH           bool   `json:"ech,omitempty"`
	ECHConfigPEM  string `json:"ech_config,omitempty"`
	Sniff         bool   `json:"sniff,omitempty"`
	BoundOutbound string `json:"bound_outbound,omitempty"`
	// HY2 Gecko 客户端包长（链接 min_packet_size/max_packet_size）：服务端包长在入站
	// 配置里，客户端这组只在链接里，另存一份免得链接重建时丢掉。
	Hy2ClientMin int `json:"hy2_client_min,omitempty"`
	Hy2ClientMax int `json:"hy2_client_max,omitempty"`
}

func nodeMetaDir() string {
	return filepath.Join(filepath.Dir(panelPaths().ConfDir), "node-meta")
}

func nodeMetaPath(file string) string {
	return filepath.Join(nodeMetaDir(), strings.TrimSuffix(filepath.Base(file), ".json")+".json")
}

// loadNodeMeta 读一个入站的元数据；没有或读坏了返回零值（不影响主流程）。
func loadNodeMeta(file string) nodeMeta {
	var m nodeMeta
	if !validNodeFile(filepath.Base(file)) {
		return m
	}
	blob, err := os.ReadFile(nodeMetaPath(file))
	if err != nil {
		return m
	}
	_ = json.Unmarshal(blob, &m)
	return m
}

// saveNodeMeta 写元数据；全空就删掉文件，不留空壳。
func saveNodeMeta(file string, m nodeMeta) error {
	if !validNodeFile(filepath.Base(file)) {
		return fmt.Errorf("非法节点文件名 %q", file)
	}
	if m == (nodeMeta{}) {
		return removeNodeMeta(file)
	}
	blob, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(nodeMetaPath(file), append(blob, '\n'), 0600)
}

func removeNodeMeta(file string) error {
	if !validNodeFile(filepath.Base(file)) {
		return nil
	}
	if err := os.Remove(nodeMetaPath(file)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// allNodeMetas 读全部节点元数据（键是入站文件名）。嗅探开关扫这里。
func allNodeMetas() map[string]nodeMeta {
	out := map[string]nodeMeta{}
	entries, err := os.ReadDir(nodeMetaDir())
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name := e.Name()
		if !validNodeFile(name) {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(nodeMetaDir(), name))
		if err != nil {
			continue
		}
		var m nodeMeta
		if json.Unmarshal(blob, &m) == nil {
			out[name] = m
		}
	}
	return out
}

// ---- 建节点参数校验 ----

var tlsVersionOrder = map[string]int{"1.0": 10, "1.1": 11, "1.2": 12, "1.3": 13}

func normalizeTLSVersion(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", true
	}
	v = strings.TrimPrefix(strings.ToLower(v), "tls")
	v = strings.ReplaceAll(v, "v", "")
	if _, ok := tlsVersionOrder[v]; !ok {
		return "", false
	}
	return v, true
}

func parseALPNList(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == ' ' || r == ';' || r == '；'
	})
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if len(p) > 32 || strings.ContainsAny(p, "\\ \"',;") {
			return nil, fmt.Errorf("ALPN 值 %q 不合法", p)
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) > 8 {
		return nil, fmt.Errorf("ALPN 最多填 8 项")
	}
	return out, nil
}

var reShortID = regexp.MustCompile(`^[0-9a-fA-F]{2,16}$`)

// parseRealityShortIDs 解析逗号分隔的 short_id；空则自动生成 6 字节随机。
func parseRealityShortIDs(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{randomHex(6)}, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '，' || r == ' ' || r == ';' })
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !reShortID.MatchString(p) || len(p)%2 != 0 {
			return nil, fmt.Errorf("ShortID %q 必须是 2-16 位偶数个十六进制字符（如 a1b2c3d4）", p)
		}
		out = append(out, strings.ToLower(p))
	}
	if len(out) == 0 {
		return []string{randomHex(6)}, nil
	}
	if len(out) > 16 {
		return nil, fmt.Errorf("ShortID 最多 16 个")
	}
	return out, nil
}

var realityFPChoices = map[string]bool{
	"firefox": true, "chrome": true, "safari": true, "ios": true,
	"android": true, "edge": true, "random": true,
}

func normalizeRealityFP(raw string) (string, error) {
	fp := strings.ToLower(strings.TrimSpace(raw))
	if fp == "" {
		return "firefox", nil
	}
	if !realityFPChoices[fp] {
		return "", fmt.Errorf("不支持的 uTLS 指纹 %q（可选 firefox / chrome / safari / ios / android / edge / random）", raw)
	}
	return fp, nil
}

var reDurationLoose = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h)$`)

func validateMaxTimeDiff(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if !reDurationLoose.MatchString(v) {
		return "", fmt.Errorf("握手时间差容忍格式不对，例如 1m、30s、2h")
	}
	return v, nil
}

// validExternalHost 校验外部代理地址：域名或 IP（IPv6 可以带方括号）。
func validExternalHost(h string) bool {
	h = strings.TrimSpace(h)
	if h == "" || len(h) > 253 {
		return false
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if net.ParseIP(h) != nil {
		return true
	}
	if strings.ContainsAny(h, "/\\ \t\n:?&#{}[]@") {
		return false
	}
	return validDomain(h)
}

func validListenHost(l string) bool {
	l = strings.TrimSpace(l)
	if l == "" {
		return true
	}
	return net.ParseIP(l) != nil
}

// realityPrivateKeyOK 判断是不是合法的 X25519 私钥（base64url 32 字节）。
func realityPrivateKeyOK(priv string) bool {
	priv = strings.TrimSpace(priv)
	if priv == "" {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(priv, "="))
	if err != nil || len(raw) != 32 {
		return false
	}
	_, err = realityPublicKey(priv)
	return err == nil
}

// ---- ECH keypair ----

// echKeypairRun 调 sing-box generate ech-keypair 生成一对 ECH 密钥与配置。
// 做成变量便于单测替换成固定输出 / 真实二进制。
var echKeypairRun = func(publicName string) (string, error) {
	out, err := adminExec(panelPaths().Bin, "generate", "ech-keypair", publicName)
	if err != nil {
		return "", fmt.Errorf("生成 ECH 密钥对失败：%s", trimOut(out))
	}
	return out, nil
}

func extractPEMBlock(out, typ string) string {
	begin := "-----BEGIN " + typ + "-----"
	end := "-----END " + typ + "-----"
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	var b strings.Builder
	inside := false
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == begin {
			inside = true
		}
		if inside {
			b.WriteString(t)
			b.WriteByte('\n')
		}
		if inside && t == end {
			return strings.TrimRight(b.String(), "\n")
		}
	}
	return ""
}

// parseECHKeypairOutput 从 sing-box generate ech-keypair 的输出里分出
// 服务端 ECH KEYS 与客户端 ECH CONFIGS 两个 PEM。
func parseECHKeypairOutput(out string) (configPEM, keyPEM string, err error) {
	configPEM = extractPEMBlock(out, "ECH CONFIGS")
	keyPEM = extractPEMBlock(out, "ECH KEYS")
	if configPEM == "" || keyPEM == "" {
		return "", "", fmt.Errorf("读不出 ECH 密钥对（sing-box generate ech-keypair 输出格式不对）")
	}
	return configPEM, keyPEM, nil
}

func pemToLines(p string) []string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\r\n", "\n"))
	if p == "" {
		return nil
	}
	return strings.Split(p, "\n")
}

// echLinkParam 把 ECH CONFIGS PEM 转成分享链接的 ech= 参数。
// 规范（Xray VLESS 链接 / Hysteria2 URI / s-ui）要的是标准 base64 的
// ECHConfigList：客户端用 base64.StdEncoding 解码，URL 查询串里再由
// 调用方做 %2B / %2F / %3D 转义；URL-safe 无填充那种会被拒。
func echLinkParam(configPEM string) string {
	blk, _ := pem.Decode([]byte(configPEM))
	if blk == nil || len(blk.Bytes) == 0 {
		return ""
	}
	return base64.StdEncoding.EncodeToString(blk.Bytes)
}

// linkMetaSchemes 是 applyNodeLinkMeta 能安全补查询参数的分享链接协议。
// http/https 代理、naive+https、socks、ss、snell、shadowtls 这些链接的查询串
// 不是同一套字段，硬塞 alpn / ech 会把链接弄坏。
var linkMetaSchemes = map[string]bool{
	"vless": true, "trojan": true, "hysteria2": true, "hy2": true, "tuic": true, "anytls": true,
}

func linkMetaSchemeOK(line string) bool {
	i := strings.Index(line, "://")
	if i <= 0 {
		return false
	}
	return linkMetaSchemes[strings.ToLower(line[:i])]
}

// generateECHForCreate 给建节点准备 ECH：返回服务端 key PEM 与客户端 config PEM。
func generateECHForCreate(publicName string) (configPEM, keyPEM string, err error) {
	publicName = strings.TrimSpace(publicName)
	if publicName == "" {
		publicName = "www.bing.com"
	}
	out, err := echKeypairRun(publicName)
	if err != nil {
		return "", "", err
	}
	return parseECHKeypairOutput(out)
}

// ---- 绑定出站 ----

// coreManager 由 main 启动时赋值：建节点绑定出站时要拿现有代理出口列表。
var coreManager *Manager

func currentTunnels() []*Tunnel {
	if coreManager != nil {
		return coreManager.Tunnels()
	}
	return nil
}

// nodeBindOutboundOptions 是添加节点里「绑定出站」可选的目标：
// 已有出站（直连 / WARP 等）+ 当前连通的 fanout 代理出口（exit:<主机名>）。
func nodeBindOutboundOptions() []outboundOption {
	fc := scanForeign(panelPaths().ConfDir)
	out := []outboundOption{}
	for _, o := range fc.Routable() {
		note := ""
		switch {
		case o.Type == "direct":
			note = "直连"
		case o.Tag == "wireguard-out":
			note = "WARP 换出口"
		case o.Tag == warpOutboundTag:
			note = "WARP 节点"
		}
		out = append(out, outboundOption{Tag: o.Tag, Type: o.Type, Note: note})
	}
	if coreManager != nil {
		for _, t := range coreManager.Tunnels() {
			host := t.Node.HostName
			if host == "" {
				continue
			}
			out = append(out, outboundOption{Tag: "exit:" + host, Type: "exit", Note: "代理出口 · " + exitLabel(t)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Type == "direct") != (out[j].Type == "direct") {
			return out[i].Type == "direct"
		}
		return out[i].Tag < out[j].Tag
	})
	return out
}

func nodeBindRuleName(tag string) string {
	return "节点出站 · " + tag
}

// applyNodeBindRule 给一个节点写一条「整节点 inbound:[tag] → 出站」的规则，
// 复用现有分流规则存储与生成逻辑；删节点时按 inbound tag 清理。
func applyNodeBindRule(tag, bound string) error {
	bound = strings.TrimSpace(bound)
	if bound == "" || tag == "" {
		return nil
	}
	p, err := openPanel()
	if err != nil {
		return err
	}
	in := RuleInput{Name: nodeBindRuleName(tag), InboundTags: []string{tag}, All: true}
	if strings.HasPrefix(bound, "exit:") {
		in.Exit = strings.TrimPrefix(bound, "exit:")
	} else {
		in.Outbound = bound
	}
	_, err = p.SaveRule(in, currentTunnels())
	return err
}

// removeNodeBindRules 删节点时清理引用它的规则（按 inbound tag 匹配），
// 顺手重写一次 fanout 配置（apply 里带上当前隧道列表）。
func removeNodeBindRules(tag string) error {
	if tag == "" {
		return nil
	}
	p, err := openPanel()
	if err != nil {
		return nil // 测试 / 面板未起时不拦着删节点
	}
	nv, ok := p.(*Native)
	if !ok {
		return nil
	}
	nv.mu.Lock()
	defer nv.mu.Unlock()
	nv.refreshAdopted()
	changed := false
	kept := nv.store.Rules[:0]
	for _, r := range nv.store.Rules {
		if strIn(r.InboundTags, tag) {
			changed = true
			continue
		}
		kept = append(kept, r)
	}
	if !changed {
		return nil
	}
	nv.store.Rules = kept
	return nv.apply(currentTunnels())
}

// resyncFanoutAfterNodeChange 改了节点元数据（嗅探开关等）后重写 fanout 路由配置。
func resyncFanoutAfterNodeChange() error {
	p, err := openPanel()
	if err != nil {
		return nil
	}
	nv, ok := p.(*Native)
	if !ok {
		return nil
	}
	nv.mu.Lock()
	defer nv.mu.Unlock()
	nv.refreshAdopted()
	return nv.apply(currentTunnels())
}

// ---- 建节点时写入主用户配额 / 到期 ----

// setUserTrafficFn 做成变量，单测里能拦住验证参数。
var setUserTrafficFn = setUserTraffic

func applyCreateQuota(userName string, trafficGB float64, expireDays int) error {
	if userName == "" {
		return nil
	}
	if trafficGB > 0 {
		input := strconv.FormatFloat(trafficGB, 'f', -1, 64) + "GB"
		if err := setUserTrafficFn(userName, input, "none"); err != nil {
			return fmt.Errorf("流量上限写入失败：%w", err)
		}
	}
	if expireDays > 0 {
		exp := timeNow().AddDate(0, 0, expireDays).Format("2006-01-02")
		if err := setUserLimit(userName, exp, 0); err != nil {
			return fmt.Errorf("到期时间写入失败：%w", err)
		}
	}
	return nil
}

// ---- 链接后处理（自定义 Host / XHTTP mode / TLS 开关 / ECH） ----

// setQueryParam 在一条链接的查询串里设参数：已有 key 就改值，没有就补上。
// 不处理 vmess://（base64 JSON，单独处理）。
func setQueryParam(line, key, val string, onlyAdd bool) string {
	frag := ""
	if i := strings.Index(line, "#"); i >= 0 {
		line, frag = line[:i], line[i:]
	}
	qIdx := strings.Index(line, "?")
	if qIdx < 0 {
		return line + "?" + key + "=" + val + frag
	}
	head, query := line[:qIdx], line[qIdx+1:]
	parts := strings.Split(query, "&")
	found := false
	prefix := key + "="
	for i, p := range parts {
		if strings.HasPrefix(p, prefix) {
			found = true
			if !onlyAdd {
				parts[i] = prefix + val
			}
			break
		}
	}
	if !found {
		parts = append(parts, prefix+val)
	}
	return head + "?" + strings.Join(parts, "&") + frag
}

func linkHasParam(line, key string) bool {
	qIdx := strings.Index(line, "?")
	if qIdx < 0 {
		return false
	}
	rest := line[qIdx+1:]
	if i := strings.Index(rest, "#"); i >= 0 {
		rest = rest[:i]
	}
	prefix := key + "="
	for _, p := range strings.Split(rest, "&") {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// applyNodeLinkMeta 把建节点时填的链接相关细项补到生成的链接上：
// 传输 Host、XHTTP mode、disable_sni、allow_insecure、ECH、Reality fp（fp 在模板里换）。
func applyNodeLinkMeta(lines []string, n *node) []string {
	if n == nil || len(lines) == 0 {
		return lines
	}
	c, _ := comboForKind(n.Kind)
	transport := c.Transport
	isXHTTP := transport == "xhttp" || transport == "xhttp-udp"
	hostHdr := strings.TrimSpace(n.TransportHost)
	mode := strings.TrimSpace(n.TransportMode)
	echParam := ""
	if n.ECHEnabled && n.ECHConfigPEM != "" {
		echParam = echLinkParam(n.ECHConfigPEM)
	}
	// 自签证书带 SHA-256 指纹时链接用证书指纹校验（pinSHA256 / pcs），手动勾的 allow_insecure 也不开启。
	allowInsecure := n.AllowInsecure
	if self, pin := nodeSelfSignedPin(n); self && pin != "" {
		allowInsecure = false
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(line, "vmess://") {
			vm, ok := decodeVmess(line)
			if !ok {
				out = append(out, line)
				continue
			}
			changed := false
			if hostHdr != "" && (transport == "ws" || transport == "http" || transport == "httpupgrade" || isXHTTP) {
				vm["host"] = hostHdr
				changed = true
			}
			if mode != "" && isXHTTP {
				vm["mode"] = mode
				changed = true
			}
			if len(n.ALPN) > 0 {
				vm["alpn"] = strings.Join(n.ALPN, ",")
				changed = true
			}
			if echParam != "" {
				vm["ech"] = echParam
				changed = true
			}
			if n.DisableSNI {
				vm["disable_sni"] = true
				changed = true
			}
			if allowInsecure {
				vm["allowInsecure"] = true
				if _, has := vm["insecure"]; !has {
					vm["insecure"] = true
				}
				changed = true
			}
			if changed {
				frag := ""
				if i := strings.Index(line, "#"); i >= 0 {
					frag = line[i:]
				}
				out = append(out, vmessLink(vm)+frag)
			} else {
				out = append(out, line)
			}
			continue
		}
		if !linkMetaSchemeOK(line) {
			out = append(out, line)
			continue
		}
		if hostHdr != "" && (transport == "ws" || transport == "http" || transport == "httpupgrade" || isXHTTP) {
			line = setQueryParam(line, "host", urlEscape(hostHdr), false)
		}
		if mode != "" && isXHTTP && !linkHasParam(line, "mode") {
			line = setQueryParam(line, "mode", mode, true)
		}
		if len(n.ALPN) > 0 && !linkHasParam(line, "alpn") {
			line = setQueryParam(line, "alpn", strings.Join(n.ALPN, ","), true)
		}
		if n.DisableSNI {
			line = setQueryParam(line, "disable_sni", "1", true)
		}
		if allowInsecure {
			line = setQueryParam(line, "allowInsecure", "1", true)
			if !linkHasParam(line, "insecure") {
				line = setQueryParam(line, "insecure", "1", true)
			}
		}
		if echParam != "" {
			line = setQueryParam(line, "ech", urlEscape(echParam), true)
		}
		out = append(out, line)
	}
	return out
}

// buildNodeMetaFromSpec 把建节点表单里只影响链接 / 路由的字段整理成元数据。
func buildNodeMetaFromSpec(spec nodeCreateSpec) nodeMeta {
	m := nodeMeta{
		Remark:        strings.TrimSpace(spec.Remark),
		ExternalHost:  strings.TrimSpace(spec.ExternalHost),
		ExternalPort:  spec.ExternalPort,
		TransportHost: strings.TrimSpace(spec.Host),
		RealityFP:     strings.ToLower(strings.TrimSpace(spec.RealityFP)),
		DisableSNI:    spec.DisableSNI,
		AllowInsecure: spec.AllowInsecure,
		ECH:           spec.ECH,
		ECHConfigPEM:  spec.ECHConfigPEM,
		Sniff:         spec.Sniff,
		BoundOutbound: strings.TrimSpace(spec.BoundOutbound),
	}
	if spec.Obfs == "gecko" {
		pkt, _ := hy2PktSizes{spec.ServerMin, spec.ServerMax, spec.ClientMin, spec.ClientMax}.normalize()
		m.Hy2ClientMin, m.Hy2ClientMax = pkt.ClientMin, pkt.ClientMax
	}
	return m
}

// TLS 细项与 ECH 共用：给 tls 节补 alpn / min_version / max_version / ech。
func applyTLSOptions(tls map[string]any, spec nodeCreateSpec, quicForced bool) error {
	if spec.ALPN != "" {
		if quicForced {
			return fmt.Errorf("该协议 ALPN 固定为 h3，不能自定义 ALPN")
		}
		list, err := parseALPNList(spec.ALPN)
		if err != nil {
			return err
		}
		if len(list) > 0 {
			tls["alpn"] = toAnySlice(list)
		}
	}
	minV, ok := normalizeTLSVersion(spec.TLSMin)
	if !ok {
		return fmt.Errorf("TLS 最低版本只能是 1.0 / 1.1 / 1.2 / 1.3")
	}
	maxV, ok := normalizeTLSVersion(spec.TLSMax)
	if !ok {
		return fmt.Errorf("TLS 最高版本只能是 1.0 / 1.1 / 1.2 / 1.3")
	}
	if (minV != "" || maxV != "") && quicForced {
		return fmt.Errorf("该协议 TLS 版本固定为 1.3，不能改 TLS 版本")
	}
	if minV != "" && maxV != "" && tlsVersionOrder[minV] > tlsVersionOrder[maxV] {
		return fmt.Errorf("TLS 最低版本不能高于最高版本")
	}
	if spec.ECH && quicForced {
		return fmt.Errorf("该协议是原生 QUIC 强制 h3，不支持在这里开 ECH")
	}
	if spec.ECH {
		// ECH 只能跑在 TLS 1.3 上
		if minV != "" && tlsVersionOrder[minV] < 13 {
			return fmt.Errorf("开 ECH 后 TLS 最低版本不能低于 1.3")
		}
		if maxV != "" && tlsVersionOrder[maxV] < 13 {
			return fmt.Errorf("开 ECH 后 TLS 最高版本不能低于 1.3")
		}
		if minV == "" {
			tls["min_version"] = "1.3"
		}
		if maxV == "" {
			tls["max_version"] = "1.3"
		}
	}
	if minV != "" {
		tls["min_version"] = minV
	}
	if maxV != "" {
		tls["max_version"] = maxV
	}
	if spec.ECH {
		keyPEM := spec.ECHKeyPEM
		if strings.TrimSpace(keyPEM) == "" {
			// 直接调 buildInboundDoc 的单测路径：自己现生成一份。
			pub := strings.TrimSpace(spec.Domain)
			if pub == "" {
				pub = strings.TrimSpace(spec.SelfDomain)
			}
			if pub == "" {
				pub = strings.TrimSpace(spec.SNI)
			}
			_, k, err := generateECHForCreate(pub)
			if err != nil {
				return err
			}
			keyPEM = k
		}
		tls["ech"] = map[string]any{
			"enabled": true,
			"key":     toAnySlice(pemToLines(keyPEM)),
		}
	}
	return nil
}

// applyTransportOptions 给 transport 节补 path / host / mode / service_name。
// 返回是否需要把 host 只写进元数据（ws 入站核心不认识 host 字段）。
func transportExtra(spec nodeCreateSpec, transport string, tr map[string]any) error {
	path := strings.TrimSpace(spec.Path)
	if path != "" {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if strings.ContainsAny(path, " \t\r\n") || strings.Contains(path, "?") {
			return fmt.Errorf("传输路径不能带空格或 ? 查询串（只写路径本身，如 /ws）")
		}
		tr["path"] = path
	}
	host := strings.TrimSpace(spec.Host)
	if host != "" {
		if !validExternalHost(host) {
			return fmt.Errorf("传输 Host 格式无效")
		}
		switch transport {
		case "http":
			tr["host"] = []any{host}
		case "httpupgrade", "xhttp", "xhttp-udp":
			tr["host"] = host
		case "ws":
			// sing-box 的 ws 入站没有 host 字段（Host 头是客户端出站参数），只进链接。
		}
	}
	mode := strings.TrimSpace(spec.XHTTPMode)
	if mode != "" {
		if transport != "xhttp" && transport != "xhttp-udp" {
			return fmt.Errorf("只有 XHTTP 传输能选 mode")
		}
		switch mode {
		case "auto", "packet-up", "stream-up":
			tr["mode"] = mode
		default:
			return fmt.Errorf("XHTTP mode 只能是 auto / packet-up / stream-up")
		}
	}
	svc := strings.TrimSpace(spec.ServiceName)
	if svc != "" {
		if transport != "grpc" {
			return fmt.Errorf("只有 gRPC 传输能设 service_name")
		}
		if len(svc) > 64 || strings.ContainsAny(svc, " \t\r\n,&\"'") {
			return fmt.Errorf("service_name 格式无效")
		}
		tr["service_name"] = svc
	}
	return nil
}
