package main

// 节点「链接」弹窗里的 Throne 分片链接（throne://add/<base64url>）。
//
// 依据 hyp3699/ThroneForAndroid（throneproj/ThroneForAndroid v2.1.1 / v2.1.2 的 fork，
// 2026-12-22 HEAD 488ce997）源码：
//
//   - outbound/import/ProfileImport.kt linkBody/jsonLink：`throne://add/<base64>`（标准 base64 或
//     url-safe base64，可无填充）解出 JSON 对象；带 protocol 字段的按 Xray outbound 处理
//     （类型名 "xray" + protocol，即 xrayvless），否则按 type 字段（vless / vmess / trojan /
//     anytls …）走 OutboundFactory.newByType。
//   - outbound/common/Tls.kt：profile 的 TLS JSON 字段 fragment / record_fragment（布尔）经
//     Tls.parseFromJson 读入、Tls.build 写进 sing-box 的 tls.fragment / tls.record_fragment；
//     其余 tls 字段 server_name、disable_sni、insecure、alpn、cipher_suites、
//     certificate_sha256、utls.fingerprint、reality.{public_key,short_id}、ech.{config,query_server_name,
//     resolver} 也照 Tls.exportToJson 的写法。本面板的「分片」用轻量的「记录」档：
//     fragment=false、record_fragment=true（Throne 预设里叫「TLS 记录分片」，路由规则里叫「记录」）。
//   - outbound/OutboundFactory.kt useXrayVless：默认偏好 XhttpAndReality，VLESS+REALITY（raw /
//     xhttp / grpc）、VLESS+XHTTP 以及带 Xray-only 参数（VLESS 加密、cs、vcn、fm、pqv…）的
//     VLESS 导入后是 xrayvless（Xray 内核），其余 VLESS / VMess / Trojan / AnyTLS 走 sing-box。
//     sing-box 侧的 JSON 按 Outbound.parseFromJson + 各类型 parseFromJson 读取（type / tag /
//     server / server_port / tls / transport / uuid / password / flow / security /
//     packet_encoding / alter_id …）。
//   - xrayvless 没有 sing-box 的 tls.fragment，分片写在 streamSettings.finalmask.tcp 的 Xray
//     fragment 掩码（XTLS/Xray-core infra/conf/transport_finalmask.go FragmentMask：
//     settings.packets="tlshello"、length、delay）。
//
// Throne 2.1.1+ 自己也能在普通 vless:// / vmess:// / trojan:// / anytls:// 链接的查询参数里读
// tls_fragment / tls_record_fragment（Tls.parseFromLink），但那是 Throne 自己的扩展、其它客户端
// 不认，且 `vmess://` 的 V2RayN JSON 形式根本带不了这两个参数；所以分片链接统一用 Throne 官方的
// throne://add/ 深链，原链接本身保持原样不动。
//
// 只对 TCP + TLS（含 REALITY）的 vless / vmess / trojan / anytls 链接生成；Hysteria2 / TUIC /
// WireGuard / 明文节点、QUIC 传输（type=quic，以及 alpn=h3 的 xhttp-udp-tls）和 Throne 不支持的
// 传输（VMess、Trojan 的 xhttp）返回空串。

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	throneFragPrefix = "throne://add/"

	// Xray fragment 掩码参数（tlshello：只拆 TLS ClientHello 那几个 TCP 段）。
	xrayFragPackets = "tlshello"
	xrayFragLength  = "100-200"
	xrayFragDelay   = "10-20"
)

// xrayNetworks 是 Throne XrayStreamSetting 认的网络（xrayNetworks）。
var xrayFragNetworks = map[string]bool{
	"raw": true, "xhttp": true, "ws": true, "httpupgrade": true, "grpc": true, "kcp": true, "xdrive": true,
}

// vPacketEncoding 是 Throne Outbound.kt 的 vPacketEncoding。
var vPacketEncodingList = []string{"", "packetaddr", "xudp"}

// vmessSecurityList 是 Throne Vmess.kt 的 vmessSecurity。
var vmessSecurityList = []string{"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb"}

type throneFragParams struct {
	scheme   string // vless / vmess / trojan / anytls
	host     string
	port     int
	tag      string
	user     string // vless uuid / vmess id / trojan 或 anytls 的密码（冒号前）
	password string // trojan 密码冒号后的部分
	alterId  int
	rawHttp  bool              // vmess JSON 的原始 HTTP 头（net=tcp + type=http）
	q        map[string]string // 照 Throne 的链接参数名归一后的参数（已做 %xx 解码）
	has      map[string]bool
}

// throneFragmentLink 把一条分享链接转成带 TLS 记录分片的 Throne 深链；不支持返回 ""。
func throneFragmentLink(line string) string {
	p, ok := parseThroneFragLink(line)
	if !ok || p.host == "" || p.port <= 0 || p.user == "" || !p.tlsEnabled() {
		return ""
	}
	// REALITY 少了公钥（pbk）Throne 直接拒收（Tls.parseFromLink：pbk required）。
	if strings.EqualFold(strings.TrimSpace(p.q["security"]), "reality") && strings.TrimSpace(p.q["pbk"]) == "" {
		return ""
	}
	// 明文 HTTP 头 + TLS：Throne 的 sing-box outbound（VMess / Trojan）会以
	// validation_import_core_http_header_tls 拒收（CoreSupport.transportProblem），不给分片链接。
	if p.scheme != "vless" && p.rawHttpOverTLS() {
		return ""
	}
	alpn := splitThroneList(p.q["alpn"])
	if hasFold(alpn, "h3") {
		// xhttp-udp-tls 这类 HTTP/3 走 QUIC（UDP），没有 TLS ClientHello 的 TCP 段可拆。
		return ""
	}
	if p.scheme == "vless" {
		xnet := normalizeThroneXrayNetwork(p.q["type"])
		if p.useXrayVless(xnet) {
			doc, ok := p.buildXrayVless(xnet)
			if !ok {
				return ""
			}
			return encodeThroneFragDoc(doc)
		}
	}
	typ := p.singboxTransportType()
	if p.scheme == "anytls" {
		typ = "tcp"
	}
	switch typ {
	case "tcp", "ws", "http", "httpupgrade", "grpc":
	default:
		return ""
	}
	doc, ok := p.buildSingBoxOutbound(typ)
	if !ok {
		return ""
	}
	return encodeThroneFragDoc(doc)
}

// throneFragmentLinks 与输入一一对应：能生成的是 throne://add/ 深链，不支持的位是空串；
// 一首都生成不了返回 nil。
func throneFragmentLinks(links []string) []string {
	if len(links) == 0 {
		return nil
	}
	out := make([]string, len(links))
	any := false
	for i, l := range links {
		if s := throneFragmentLink(l); s != "" {
			out[i] = s
			any = true
		}
	}
	if !any {
		return nil
	}
	return out
}

func encodeThroneFragDoc(doc map[string]any) string {
	blob, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	return throneFragPrefix + base64.RawURLEncoding.EncodeToString(blob)
}

// ---- 解析链接 ----

func parseThroneFragLink(line string) (*throneFragParams, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, false
	}
	if strings.HasPrefix(line, "vmess://") {
		if vm, ok := decodeVmess(line); ok {
			return parseThroneVmessJSON(vm)
		}
	}
	u, err := url.Parse(line)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "vless", "vmess", "trojan", "anytls":
	default:
		return nil, false
	}
	p := &throneFragParams{scheme: scheme, host: u.Hostname(), tag: u.Fragment, q: map[string]string{}, has: map[string]bool{}}
	if p.host == "" {
		return nil, false
	}
	p.port = 443
	if ps := u.Port(); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 {
			p.port = n
		}
	}
	if u.User != nil {
		p.user = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			p.password = pw
		}
	}
	// 与 Throne 的 LinkParser 一致：查询串只做 %xx 解码，不把 '+' 当空格。
	for _, kv := range strings.Split(u.RawQuery, "&") {
		if kv == "" {
			continue
		}
		k, v := kv, ""
		if i := strings.IndexByte(kv, '='); i >= 0 {
			k, v = kv[:i], kv[i+1:]
		}
		k = thronePercentDecode(k)
		if k == "" || p.has[k] {
			continue
		}
		p.q[k] = thronePercentDecode(v)
		p.has[k] = true
	}
	if scheme == "vmess" {
		if v := strings.TrimSpace(p.q["alterId"]); v != "" {
			p.alterId = atoiLoose(v)
		}
	}
	return p, true
}

// parseThroneVmessJSON 解析 v2rayN 的 vmess://<base64 JSON>，字段对照 Throne Vmess.parseV2RayN。
func parseThroneVmessJSON(vm map[string]any) (*throneFragParams, bool) {
	p := &throneFragParams{scheme: "vmess", q: map[string]string{}, has: map[string]bool{}}
	p.host = strings.TrimSpace(str(vm["add"]))
	p.tag = str(vm["ps"])
	p.user = strings.TrimSpace(str(vm["id"]))
	p.alterId = num(vm["aid"])
	if p.host == "" {
		return nil, false
	}
	p.port = num(vm["port"])
	if p.port <= 0 {
		p.port = 443
	}
	set := func(k, v string) {
		p.q[k] = v
		p.has[k] = true
	}
	tlsMode := strings.ToLower(strings.TrimSpace(str(vm["tls"])))
	switch tlsMode {
	case "tls", "reality":
		set("security", tlsMode)
	case "", "none":
		set("security", "none")
	default:
		set("security", tlsMode)
	}
	// V2RayN 里这些字段与分享链接参数同名同义。
	for _, k := range []string{"sni", "alpn", "fp", "cs", "pcs", "pinSHA256", "ech", "pbk", "sid", "vcn"} {
		if v := v2rayNValue(vm[k]); v != "" {
			set(k, v)
		}
	}
	insec := ""
	if v, ok := vm["insecure"]; ok {
		insec = v2rayNValue(v)
	} else {
		insec = v2rayNValue(vm["allowInsecure"])
	}
	if insec == "1" || strings.EqualFold(insec, "true") {
		set("insecure", "1")
	}
	if v2rayNValue(vm["disable_sni"]) == "1" || strings.EqualFold(v2rayNValue(vm["disable_sni"]), "true") {
		set("disable_sni", "1")
	}
	if scy := strings.TrimSpace(str(vm["scy"])); scy != "" {
		set("encryption", scy)
	}
	net := strings.ToLower(strings.TrimSpace(str(vm["net"])))
	netType := strings.ToLower(strings.TrimSpace(str(vm["type"])))
	if net == "websocket" {
		net = "ws"
	}
	if net == "raw" {
		net = "tcp"
	}
	rawHttp := (net == "" || net == "tcp") && netType == "http"
	if net == "h2" || rawHttp {
		net = "http"
	}
	if net == "" {
		net = "tcp"
	}
	set("type", net)
	if rawHttp {
		set("method", "GET")
		p.rawHttp = true
	}
	if v := str(vm["host"]); v != "" {
		set("host", v)
	}
	if v := str(vm["path"]); v != "" {
		if net == "grpc" {
			set("serviceName", v)
		} else {
			set("path", v)
		}
	}
	// throneExtra 是 Throne 自己的 vmess 扩展查询串：transport / tls / dial 等，后写覆盖前面。
	if extra := strings.TrimSpace(str(vm["throneExtra"])); extra != "" {
		for _, kv := range strings.Split(extra, "&") {
			if kv == "" {
				continue
			}
			k, v := kv, ""
			if i := strings.IndexByte(kv, '='); i >= 0 {
				k, v = kv[:i], kv[i+1:]
			}
			k = thronePercentDecode(k)
			if k == "" {
				continue
			}
			set(k, thronePercentDecode(v))
		}
	}
	return p, true
}

func v2rayNValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	case bool:
		if x {
			return "1"
		}
		return ""
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			if s := v2rayNValue(e); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	case map[string]any:
		blob, _ := json.Marshal(x)
		return string(blob)
	}
	return ""
}

func (p *throneFragParams) tlsEnabled() bool {
	if p.scheme == "anytls" {
		return true
	}
	sec := strings.ToLower(strings.TrimSpace(p.q["security"]))
	switch sec {
	case "tls", "true", "1", "reality":
		return true
	case "none", "false", "0":
		return false
	}
	// Throne Tls.parseFromLink：security 没明确关掉时，sni / peer / pbk 会把 TLS 打开。
	sni := strings.TrimSpace(p.q["sni"])
	if p.has["peer"] {
		sni = strings.TrimSpace(p.q["peer"])
	}
	return sni != "" || strings.TrimSpace(p.q["pbk"]) != ""
}

// singboxTransportType 照 Throne Transport.parseFromLink 的映射（tcp / ws / http / httpupgrade / grpc / quic / xhttp）。
func (p *throneFragParams) singboxTransportType() string {
	linkType := strings.ToLower(strings.TrimSpace(p.q["type"]))
	if linkType == "websocket" {
		linkType = "ws"
	}
	rawHttp := (linkType == "" || linkType == "tcp" || linkType == "raw") && p.q["headerType"] == "http"
	typ := linkType
	if typ == "" || typ == "raw" {
		typ = "tcp"
	}
	if rawHttp || typ == "h2" {
		typ = "http"
	}
	return typ
}

// rawHttpOverTLS 是原始 HTTP 头（type=tcp/raw/缺省 + headerType=http，或 vmess JSON 的 net=tcp + type=http）+ TLS。
func (p *throneFragParams) rawHttpOverTLS() bool {
	if p.rawHttp {
		return true
	}
	rawType := strings.ToLower(strings.TrimSpace(p.q["type"]))
	return (rawType == "" || rawType == "tcp" || rawType == "raw") && p.q["headerType"] == "http"
}

// normalizeThroneXrayNetwork 照 Throne normalizeXrayNetwork。
func normalizeThroneXrayNetwork(network string) string {
	switch lower := strings.ToLower(strings.TrimSpace(network)); lower {
	case "tcp":
		return "raw"
	case "splithttp":
		return "xhttp"
	case "websocket":
		return "ws"
	case "mkcp":
		return "kcp"
	default:
		return lower
	}
}

// useXrayVless 照 Throne OutboundFactory.useXrayVless（默认偏好 XhttpAndReality）。
func (p *throneFragParams) useXrayVless(xnet string) bool {
	q := p.q
	reality := strings.EqualFold(strings.TrimSpace(q["security"]), "reality")
	enc := q["encryption"]
	xrayOnly := p.has["fm"] || p.has["finalmask"] || p.has["vcn"] || p.has["cs"] ||
		strings.EqualFold(strings.TrimSpace(q["flow"]), "xtls-rprx-vision-udp443") ||
		(enc != "" && enc != "none") ||
		q["extra"] != "" ||
		(reality && strings.TrimSpace(q["pqv"]) != "") ||
		(xnet == "grpc" && strings.HasPrefix(q["serviceName"], "/"))
	if xnet != "" && !xrayFragNetworks[xnet] {
		return xrayOnly
	}
	if xnet == "kcp" {
		return true
	}
	if !xrayOnly && reality && xrayRealityNetworkBad(xnet) {
		return false
	}
	rawHttpOverTls := (xnet == "" || xnet == "raw") && q["headerType"] == "http" && p.tlsEnabled()
	return xrayOnly || rawHttpOverTls || xnet == "xhttp" || xnet == "xdrive" || reality
}

// xrayRealityNetworkBad 照 Throne XrayChecks.xrayRealityNetwork：REALITY 只能跑在 raw / xhttp / grpc。
func xrayRealityNetworkBad(network string) bool {
	t := normalizeThroneXrayNetwork(network)
	return !(t == "" || t == "raw" || t == "xhttp" || t == "grpc")
}

// ---- sing-box outbound（vless / vmess / trojan / anytls） ----

func (p *throneFragParams) buildSingBoxOutbound(typ string) (map[string]any, bool) {
	doc := map[string]any{
		"type":        p.scheme,
		"server":      p.host,
		"server_port": p.port,
	}
	if tag := strings.TrimSpace(p.tag); tag != "" {
		doc["tag"] = tag
	}
	tlsObj, ok := p.singboxTLS()
	if !ok {
		return nil, false
	}
	doc["tls"] = tlsObj
	switch p.scheme {
	case "vless":
		doc["uuid"] = p.user
		if flow := throneVlessFlow(p.q["flow"]); flow != "" {
			doc["flow"] = flow
		}
		doc["packet_encoding"] = thronePacketEncoding(p.q["packetEncoding"], p.has["packetEncoding"])
	case "vmess":
		doc["uuid"] = p.user
		if sec := throneVmessSecurity(p.q["encryption"]); sec != "auto" {
			doc["security"] = sec
		}
		if p.alterId > 0 {
			doc["alter_id"] = p.alterId
		}
		doc["packet_encoding"] = thronePacketEncoding(p.q["packetEncoding"], p.has["packetEncoding"])
	case "trojan":
		doc["password"] = p.trojanPassword()
	case "anytls":
		doc["password"] = p.user
		p.addAnytlsExtras(doc)
	default:
		return nil, false
	}
	if typ != "tcp" && p.scheme != "anytls" {
		if tr := p.singboxTransport(typ); len(tr) > 0 {
			doc["transport"] = tr
		}
	}
	return doc, true
}

func (p *throneFragParams) trojanPassword() string {
	if p.password == "" {
		return p.user
	}
	return p.user + ":" + p.password
}

// addAnytlsExtras 补 AnyTLS 自己的可选参数（Anytls.parseFromLink / exportToJson）。
func (p *throneFragParams) addAnytlsExtras(doc map[string]any) {
	addDur := func(key string) {
		v := strings.TrimSpace(p.q[key])
		if v == "" {
			return
		}
		if _, err := strconv.Atoi(v); err == nil {
			v += "s"
		}
		if _, err := time.ParseDuration(v); err == nil {
			doc[key] = v
		}
	}
	addDur("idle_session_check_interval")
	addDur("idle_session_timeout")
	if v := strings.TrimSpace(p.q["min_idle_session"]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			doc["min_idle_session"] = n
		}
	}
	if v := strings.TrimSpace(p.q["client_metadata"]); v != "" && !strings.ContainsAny(v, "\r\n") {
		doc["client_metadata"] = v
	}
}

// singboxTLS 拼 Throne Tls 的 JSON（Tls.exportToJson / parseFromJson 同款字段名），
// 并固定为「记录分片」：fragment=false、record_fragment=true。
func (p *throneFragParams) singboxTLS() (map[string]any, bool) {
	q := p.q
	tls := map[string]any{"enabled": true}
	if throneFlagOn(q["disable_sni"]) {
		tls["disable_sni"] = true
	}
	sni := strings.TrimSpace(q["sni"])
	if p.has["peer"] {
		sni = strings.TrimSpace(q["peer"])
	}
	if sni != "" {
		tls["server_name"] = sni
	}
	if throneFlagOn(q["allowInsecure"]) || throneFlagOn(q["allow_insecure"]) || throneFlagOn(q["insecure"]) {
		tls["insecure"] = true
	}
	if alpn := splitThroneList(q["alpn"]); len(alpn) > 0 {
		tls["alpn"] = alpn
	}
	if cs := throneSplitCipherSuites(q["cs"]); len(cs) > 0 {
		tls["cipher_suites"] = cs
	}
	if fp := strings.TrimSpace(q["fp"]); fp != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	pcs := strings.TrimSpace(q["pcs"])
	if pcs == "" {
		pcs = strings.TrimSpace(q["pinSHA256"])
	}
	if pcs != "" {
		tls["certificate_sha256"] = []string{pcs}
	}
	pbk := strings.TrimSpace(q["pbk"])
	if strings.EqualFold(strings.TrimSpace(q["security"]), "reality") || pbk != "" {
		r := map[string]any{"enabled": true, "public_key": pbk}
		if sid := strings.TrimSpace(q["sid"]); sid != "" {
			r["short_id"] = sid
		}
		tls["reality"] = r
	}
	if ech := strings.TrimSpace(q["ech"]); ech != "" {
		tls["ech"] = throneSingboxECH(ech)
	}
	tls["fragment"] = false
	tls["record_fragment"] = true
	return tls, true
}

// throneSingboxECH 照 Throne Ech.parseFromLink / exportToJson：配置串（base64）或查询目标。
func throneSingboxECH(ech string) map[string]any {
	obj := map[string]any{"enabled": true}
	if !strings.Contains(ech, "://") && !strings.Contains(ech, ".") {
		obj["config"] = []string{ech}
		return obj
	}
	// Ech.setQueryTarget：<domain>+<resolver>、带 scheme 的 resolver 或裸域名。
	if i := strings.Index(ech, "://"); i >= 0 {
		if plus := strings.Index(ech, "+"); plus > 0 && plus < i {
			obj["query_server_name"] = strings.TrimSpace(ech[:plus])
			obj["resolver"] = strings.TrimSpace(ech[plus+1:])
		} else {
			obj["resolver"] = strings.TrimSpace(ech)
		}
		return obj
	}
	obj["query_server_name"] = ech
	return obj
}

// singboxTransport 拼 Throne Transport 的 JSON（Transport.parseFromLink → takeWsEarlyData →
// exportToJson 的结果），type 是 tcp 时不带 transport 字段（调用方已跳过）。
func (p *throneFragParams) singboxTransport(typ string) map[string]any {
	q := p.q
	obj := map[string]any{"type": typ}
	host := strings.TrimSpace(q["host"])
	path := q["path"]
	method := strings.TrimSpace(q["method"])
	earlyHeader := strings.TrimSpace(q["early_data_header_name"])
	maxEarly := atoiLoose(q["max_early_data"])
	if typ == "http" && method == "" && (q["headerType"] == "http" || strings.EqualFold(strings.TrimSpace(q["type"]), "h2")) {
		method = "GET"
	}
	rawType := strings.ToLower(strings.TrimSpace(q["type"]))
	if (rawType == "" || rawType == "tcp" || rawType == "raw") && q["headerType"] == "http" {
		// Transport.parseFromLink：原始 HTTP 头取逗号分隔的第一个 path。
		if i := strings.IndexByte(path, ','); i >= 0 {
			path = path[:i]
		}
	}
	if typ == "ws" || typ == "httpupgrade" {
		if np, ed, ok := throneCutWSEarlyData(path); ok {
			path = np
			maxEarly = ed
			if ed > 0 {
				earlyHeader = "Sec-WebSocket-Protocol"
			}
		}
	}
	if path != "" {
		obj["path"] = path
	}
	if maxEarly > 0 {
		obj["max_early_data"] = maxEarly
	}
	if earlyHeader != "" {
		obj["early_data_header_name"] = earlyHeader
	}
	if method != "" {
		obj["method"] = method
	}
	headers := throneHeaderPairs(q["headers"])
	if typ == "ws" && host != "" {
		if headers == nil {
			headers = map[string]any{}
		}
		headers["Host"] = host
	}
	if len(headers) > 0 {
		obj["headers"] = headers
	}
	if (typ == "http" || typ == "httpupgrade") && host != "" {
		obj["host"] = host
	}
	if v := strings.TrimSpace(q["idle_timeout"]); v != "" {
		obj["idle_timeout"] = v
	}
	if v := strings.TrimSpace(q["ping_timeout"]); v != "" {
		obj["ping_timeout"] = v
	}
	if typ == "grpc" {
		if sn := strings.TrimSpace(q["serviceName"]); sn != "" {
			obj["service_name"] = sn
		}
	}
	if throneFlagOn(q["permit_without_stream"]) {
		obj["permit_without_stream"] = true
	}
	return obj
}

// throneCutWSEarlyData 照 Throne takePathEarlyData：把 ws / httpupgrade path 查询串里的 ed 拆出来。
func throneCutWSEarlyData(path string) (string, int, bool) {
	mark := strings.IndexByte(path, '?')
	if mark < 0 {
		return path, 0, false
	}
	kept := make([]string, 0)
	edVal := ""
	hasEd := false
	for _, item := range strings.Split(path[mark+1:], "&") {
		if item == "" {
			continue
		}
		k, v := item, ""
		if i := strings.IndexByte(item, '='); i >= 0 {
			k, v = item[:i], item[i+1:]
		}
		if thronePercentDecode(k) != "ed" {
			kept = append(kept, item)
			continue
		}
		if !hasEd {
			hasEd = true
			edVal = thronePercentDecode(v)
		}
	}
	if !hasEd || edVal == "" {
		return path, 0, false
	}
	np := path[:mark]
	if len(kept) > 0 {
		np = path[:mark+1] + strings.Join(kept, "&")
	}
	n := atoiLoose(edVal)
	if n < 0 {
		n = 0
	}
	return np, n, true
}

// throneHeaderPairs 把 headers=a|b|c|d 的成对列表转成 JSON 对象；不成对就丢掉（Throne 会警告并清空）。
func throneHeaderPairs(raw string) map[string]any {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "|")
	if len(parts)%2 != 0 {
		return nil
	}
	out := map[string]any{}
	for i := 0; i+1 < len(parts); i += 2 {
		k := strings.TrimSpace(parts[i])
		if k == "" {
			continue
		}
		out[k] = parts[i+1]
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ---- xrayvless outbound（Throne 把 VLESS+REALITY / XHTTP 等交给 Xray 内核） ----

func (p *throneFragParams) buildXrayVless(xnet string) (map[string]any, bool) {
	if xnet == "" {
		// Throne XrayStreamSetting 的 network 缺省就是 raw。
		xnet = "raw"
	}
	switch xnet {
	case "raw", "xhttp", "ws", "httpupgrade", "grpc":
	default:
		return nil, false
	}
	q := p.q
	secKind := "tls"
	if strings.EqualFold(strings.TrimSpace(q["security"]), "reality") || strings.TrimSpace(q["pbk"]) != "" {
		secKind = "reality"
	}
	if secKind == "reality" && xrayRealityNetworkBad(xnet) {
		return nil, false
	}
	doc := map[string]any{"protocol": "vless"}
	if tag := strings.TrimSpace(p.tag); tag != "" {
		doc["tag"] = tag
	}
	enc := strings.TrimSpace(q["encryption"])
	if enc == "" || strings.EqualFold(enc, "none") {
		enc = "none"
	}
	settings := map[string]any{
		"address":    p.host,
		"port":       p.port,
		"id":         p.user,
		"encryption": enc,
	}
	if flow := strings.ToLower(strings.TrimSpace(q["flow"])); flow != "" && flow != "none" {
		settings["flow"] = flow
	}
	doc["settings"] = settings
	ss := map[string]any{
		"network":  xnet,
		"security": secKind,
		// Xray fragment 掩码：Xray 内核下没有 sing-box 的 tls.fragment，ClientHello 拆分靠它。
		"finalmask": map[string]any{
			"tcp": []any{
				map[string]any{
					"type": "fragment",
					"settings": map[string]any{
						"packets": xrayFragPackets,
						"length":  xrayFragLength,
						"delay":   xrayFragDelay,
					},
				},
			},
		},
	}
	sni := strings.TrimSpace(q["sni"])
	if p.has["peer"] {
		sni = strings.TrimSpace(q["peer"])
	}
	fp := strings.TrimSpace(q["fp"])
	pcs := strings.TrimSpace(q["pcs"])
	if pcs == "" {
		pcs = strings.TrimSpace(q["pinSHA256"])
	}
	switch secKind {
	case "tls":
		ts := map[string]any{"serverName": sni}
		if fp != "" {
			ts["fingerprint"] = fp
		}
		if pcs != "" {
			ts["pinnedPeerCertSha256"] = pcs
		}
		if alpn := splitThroneList(q["alpn"]); len(alpn) > 0 {
			ts["alpn"] = alpn
		}
		if ech := strings.TrimSpace(q["ech"]); ech != "" {
			ts["echConfigList"] = ech
		}
		if vcn := strings.TrimSpace(q["vcn"]); vcn != "" {
			ts["verifyPeerCertByName"] = vcn
		}
		if throneFlagOn(q["allowInsecure"]) || throneFlagOn(q["allow_insecure"]) || throneFlagOn(q["insecure"]) {
			ts["allowInsecure"] = true
		}
		ss["tlsSettings"] = ts
	case "reality":
		rs := map[string]any{"serverName": sni, "password": strings.TrimSpace(q["pbk"])}
		if fp != "" {
			rs["fingerprint"] = fp
		}
		if sid := strings.TrimSpace(q["sid"]); sid != "" {
			rs["shortId"] = sid
		}
		if spx := strings.TrimSpace(q["spx"]); spx != "" {
			rs["spiderX"] = spx
		}
		if pqv := strings.TrimSpace(q["pqv"]); pqv != "" {
			rs["mldsa65Verify"] = pqv
		}
		ss["realitySettings"] = rs
	}
	host := strings.TrimSpace(q["host"])
	path := q["path"]
	mode := strings.TrimSpace(q["mode"])
	ed := atoiLoose(q["ed"])
	withEd := func(s string) string {
		if ed > 0 && s != "" && !strings.Contains(s, "?ed=") {
			return s + "?ed=" + strconv.Itoa(ed)
		}
		return s
	}
	switch xnet {
	case "xhttp":
		x := map[string]any{"mode": "auto"}
		if mode != "" {
			x["mode"] = mode
		}
		if path != "" {
			x["path"] = path
		}
		if host != "" {
			x["host"] = host
		}
		ss["xhttpSettings"] = x
	case "ws":
		w := map[string]any{}
		if path != "" {
			w["path"] = withEd(path)
		}
		if host != "" {
			w["host"] = host
		}
		ss["wsSettings"] = w
	case "grpc":
		g := map[string]any{}
		if sn := strings.TrimSpace(q["serviceName"]); sn != "" {
			g["serviceName"] = sn
		}
		if a := strings.TrimSpace(q["authority"]); a != "" {
			g["authority"] = a
		}
		if mode == "multi" {
			g["multiMode"] = true
		}
		ss["grpcSettings"] = g
	case "httpupgrade":
		h := map[string]any{}
		if path != "" {
			h["path"] = withEd(path)
		}
		if host != "" {
			h["host"] = host
		}
		ss["httpupgradeSettings"] = h
	case "raw":
		if q["headerType"] == "http" {
			header := map[string]any{"type": "http"}
			req := map[string]any{}
			if paths := splitThroneNonEmpty(path, ","); len(paths) > 0 {
				req["path"] = paths
			}
			if hosts := splitThroneNonEmpty(host, ","); len(hosts) > 0 {
				req["headers"] = map[string]any{"Host": hosts}
			}
			if len(req) > 0 {
				header["request"] = req
			}
			ss["rawSettings"] = map[string]any{"header": header}
		}
	}
	doc["streamSettings"] = ss
	return doc, true
}

// ---- 小工具 ----

func thronePercentDecode(s string) string {
	out, _ := unescapePath(s)
	return out
}

func splitThroneNonEmpty(s, sep string) []string {
	out := make([]string, 0)
	for _, p := range strings.Split(s, sep) {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func splitThroneList(s string) []string {
	return splitThroneNonEmpty(s, ",")
}

func hasFold(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

// throneFlagOn 照 Throne tlsLinkFlag：1 / true / yes / on。
func throneFlagOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func atoiLoose(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func throneVlessFlow(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "none" {
		return ""
	}
	return v
}

func throneVmessSecurity(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "auto"
	}
	for _, ok := range vmessSecurityList {
		if v == ok {
			return v
		}
	}
	return "auto"
}

func thronePacketEncoding(raw string, present bool) string {
	if !present {
		return "xudp"
	}
	v := strings.TrimSpace(raw)
	if v == "" || v == "xudp" {
		return "xudp"
	}
	if v == "none" {
		return ""
	}
	for _, ok := range vPacketEncodingList {
		if v == ok {
			return v
		}
	}
	return ""
}

func throneSplitCipherSuites(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return splitThroneNonEmpty(strings.ReplaceAll(raw, ",", ":"), ":")
}
