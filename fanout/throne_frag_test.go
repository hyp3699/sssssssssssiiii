package main

// 对照 hyp3699/ThroneForAndroid（throneproj/ThroneForAndroid v2.1.1 / v2.1.2 fork，2026-12-22
// HEAD 488ce997）的导入逻辑做断言：
//   - ProfileImport.jsonLink：throne://add/<base64url> → JSON 对象；带 protocol 走 xrayvless，
//     否则按 type 走 sing-box outbound。
//   - outbound/common/Tls.kt：fragment / record_fragment / server_name / insecure / alpn /
//     certificate_sha256 / utls.fingerprint / reality.public_key,short_id / ech.config；
//     fragment=false + record_fragment=true 就是「记录分片」。
//   - OutboundFactory.useXrayVless 默认偏好 XhttpAndReality：VLESS+REALITY / XHTTP 走
//     xrayvless（Xray 内核），分片在 streamSettings.finalmask.tcp 的 fragment 掩码。
//   - Transport.kt / Vless.kt / Vmess.kt / Trojan.kt / AnyTls.kt 的字段与校验规则。

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	throneTestUUID = "11111111-2222-3333-4444-555555555555"
	throneTestPass = "p@ssword123"
)

func throneTestPBK() string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i + 1)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Throne Tls.kt SING_BOX_FINGERPRINTS。
var throneSingBoxFingerprints = map[string]bool{
	"chrome": true, "chrome_psk": true, "chrome_psk_shuffle": true, "chrome_padding_psk_shuffle": true,
	"chrome_pq": true, "chrome_pq_psk": true, "firefox": true, "edge": true, "safari": true, "360": true,
	"qq": true, "ios": true, "android": true, "random": true, "randomized": true, "custom": true, "unsafe": true,
}

// Throne Transport.kt SING_BOX_TRANSPORTS。
var throneSingBoxTransports = map[string]bool{
	"": true, "tcp": true, "ws": true, "httpupgrade": true, "http": true, "grpc": true, "quic": true,
}

// Throne XrayStreamSetting.kt XRAY_STREAM_FINGERPRINTS（只列 fanout 会用到的，加上常用几个）。
var throneXrayFingerprints = map[string]bool{
	"chrome": true, "firefox": true, "safari": true, "ios": true, "android": true, "edge": true,
	"360": true, "qq": true, "random": true, "randomized": true, "unsafe": true,
	"hellogolang": true, "hellochrome_120_pq": true, "hellochrome_115_pq": true,
}

func isEvenHex(s string) bool {
	if len(s)%2 != 0 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// throneCheckImport 用 Throne 的 parseFromJson + validate 规则体检生成的 JSON：必填、枚举、
// 分片字段、传输类型、指纹/公钥/shortId 格式。
func throneCheckImport(t *testing.T, doc map[string]any) {
	t.Helper()
	if _, isXray := doc["protocol"]; isXray {
		if doc["protocol"] != "vless" {
			t.Fatalf("xrayvless protocol 应为 vless：%v", doc["protocol"])
		}
		settings := obj(doc["settings"])
		if str(settings["address"]) == "" || num(settings["port"]) <= 0 || str(settings["id"]) == "" {
			t.Fatalf("xrayvless settings 缺字段：%v", settings)
		}
		if str(settings["encryption"]) == "" {
			t.Fatalf("xrayvless settings.encryption 必填（none 或密钥）：%v", settings)
		}
		ss := obj(doc["streamSettings"])
		netw := str(ss["network"])
		if !xrayFragNetworks[netw] {
			t.Fatalf("Throne xrayvless 不认网络 %q", netw)
		}
		sec := str(ss["security"])
		if sec != "tls" && sec != "reality" && sec != "none" {
			t.Fatalf("xrayvless security 非法：%q", sec)
		}
		if sec == "reality" && xrayRealityNetworkBad(netw) {
			t.Fatalf("REALITY 不能跑在 %q（Throne XrayChecks.xrayRealityNetwork）", netw)
		}
		switch sec {
		case "tls":
			ts := obj(ss["tlsSettings"])
			if fp := str(ts["fingerprint"]); fp != "" && !throneXrayFingerprints[strings.ToLower(fp)] {
				t.Fatalf("xray tlsSettings.fingerprint 被拒：%q", fp)
			}
			if pin := str(ts["pinnedPeerCertSha256"]); pin != "" && !isEvenHex(strings.ReplaceAll(pin, ":", "")) {
				t.Fatalf("xray tlsSettings.pinnedPeerCertSha256 应为 hex：%q", pin)
			}
		case "reality":
			rs := obj(ss["realitySettings"])
			raw, err := base64.RawURLEncoding.DecodeString(str(rs["password"]))
			if err != nil || len(raw) != 32 {
				t.Fatalf("realitySettings.password 必须是 32 字节 base64url：%q", rs["password"])
			}
			if fp := str(rs["fingerprint"]); fp != "" && !throneXrayFingerprints[strings.ToLower(fp)] {
				t.Fatalf("realitySettings.fingerprint 被拒：%q", fp)
			}
			if sid := str(rs["shortId"]); sid != "" && (!isEvenHex(sid) || len(sid) > 16) {
				t.Fatalf("realitySettings.shortId 非法：%q", sid)
			}
		}
		fm := obj(ss["finalmask"])
		tcp, _ := fm["tcp"].([]any)
		if len(tcp) != 1 {
			t.Fatalf("xrayvless 分片应写在 finalmask.tcp：%v", fm)
		}
		mask := obj(tcp[0])
		ms := obj(mask["settings"])
		if mask["type"] != "fragment" || ms["packets"] != "tlshello" || str(ms["length"]) == "" || str(ms["delay"]) == "" {
			t.Fatalf("xray fragment 掩码不对：%v", mask)
		}
		return
	}
	typ := str(doc["type"])
	switch typ {
	case "vless", "vmess", "trojan", "anytls":
	default:
		t.Fatalf("sing-box outbound type 非法：%q", typ)
	}
	if str(doc["server"]) == "" || num(doc["server_port"]) <= 0 {
		t.Fatalf("server / server_port 缺失：%v %v", doc["server"], doc["server_port"])
	}
	tlsObj := obj(doc["tls"])
	if tlsObj["enabled"] != true {
		t.Fatalf("tls.enabled 应为 true：%v", tlsObj)
	}
	if v, ok := tlsObj["fragment"]; !ok || v != false {
		t.Fatalf("分片链接的 tls.fragment 必须显式 false（记录分片档）：%v", tlsObj["fragment"])
	}
	if tlsObj["record_fragment"] != true {
		t.Fatalf("分片链接的 tls.record_fragment 必须 true：%v", tlsObj["record_fragment"])
	}
	if ut := obj(tlsObj["utls"]); len(ut) > 0 {
		if fp := str(ut["fingerprint"]); !throneSingBoxFingerprints[fp] {
			t.Fatalf("sing-box utls.fingerprint 被拒：%q", fp)
		}
	}
	if r := obj(tlsObj["reality"]); r["enabled"] == true {
		raw, err := base64.RawURLEncoding.DecodeString(str(r["public_key"]))
		if err != nil || len(raw) != 32 {
			t.Fatalf("reality.public_key 必须是 32 字节 base64url：%q", r["public_key"])
		}
		if echo := obj(tlsObj["ech"]); echo["enabled"] == true {
			t.Fatalf("Tls.validate：REALITY 不能同时开 ECH")
		}
	}
	if tr := obj(doc["transport"]); len(tr) > 0 {
		tt := str(tr["type"])
		if tt == "" || !throneSingBoxTransports[tt] {
			t.Fatalf("sing-box transport.type 被拒：%q", tt)
		}
		if tt == "quic" {
			t.Fatal("QUIC 传输不该生成分片链接")
		}
		if (tt == "ws" || tt == "httpupgrade") && strings.Contains(str(tr["path"]), "?ed=") {
			t.Fatalf("ws/httpupgrade 的 path 应已拆出 ed：%v", tr["path"])
		}
	}
	switch typ {
	case "vless":
		if str(doc["uuid"]) == "" {
			t.Fatal("vless uuid 缺失")
		}
		flow := str(doc["flow"])
		if flow != "" && flow != "xtls-rprx-vision" {
			t.Fatalf("vless flow 被拒：%q", flow)
		}
		if flow == "xtls-rprx-vision" {
			if tt := str(obj(doc["transport"])["type"]); tt != "" && tt != "tcp" {
				t.Fatalf("VlessChecks.vlessFlow：Vision 只能直连 TCP+TLS，不能配 %q", tt)
			}
		}
		if pe := str(doc["packet_encoding"]); pe != "" && pe != "packetaddr" && pe != "xudp" {
			t.Fatalf("packet_encoding 被拒：%q", pe)
		}
	case "vmess":
		if str(doc["uuid"]) == "" {
			t.Fatal("vmess uuid 缺失")
		}
		if sec := str(doc["security"]); sec != "" {
			ok := false
			for _, s := range vmessSecurityList {
				if s == sec {
					ok = true
				}
			}
			if !ok {
				t.Fatalf("vmess security 被拒：%q", sec)
			}
		}
		if pe := str(doc["packet_encoding"]); pe != "" && pe != "packetaddr" && pe != "xudp" {
			t.Fatalf("packet_encoding 被拒：%q", pe)
		}
	case "trojan", "anytls":
		if str(doc["password"]) == "" {
			t.Fatalf("%s password 缺失", typ)
		}
	}
}

// throneFragDoc 解出 throne://add/ 里的 JSON 并做导入体检。
func throneFragDoc(t *testing.T, link string) map[string]any {
	t.Helper()
	out := throneFragmentLink(link)
	if out == "" {
		t.Fatalf("应生成 Throne 分片链接：%s", link)
	}
	if !strings.HasPrefix(out, throneFragPrefix) {
		t.Fatalf("不是 throne://add/ 深链：%s", out)
	}
	payload := strings.TrimPrefix(out, throneFragPrefix)
	if strings.ContainsAny(payload, "+/=") {
		t.Fatalf("payload 必须是无填充 base64url：%s", payload)
	}
	blob, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("payload 不是合法 base64url：%v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(blob, &doc); err != nil {
		t.Fatalf("payload 不是 JSON 对象：%v (%s)", err, blob)
	}
	throneCheckImport(t, doc)
	return doc
}

func throneFragTransport(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	return obj(doc["transport"])
}

func TestThroneFragVLESS(t *testing.T) {
	pbk := throneTestPBK()
	// VLESS TCP+TLS（flow=xtls-rprx-vision）：sing-box vless + tls 记录分片。
	doc := throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=tls&sni=example.com&type=tcp#%E2%9C%A8vless_tcp_tls")
	if doc["type"] != "vless" || doc["server"] != "1.2.3.4" || num(doc["server_port"]) != 443 ||
		doc["uuid"] != throneTestUUID || doc["flow"] != "xtls-rprx-vision" || doc["tag"] != "✨vless_tcp_tls" {
		t.Fatalf("vless tcp+tls 基础字段：%v", doc)
	}
	tlsObj := obj(doc["tls"])
	if tlsObj["enabled"] != true || tlsObj["server_name"] != "example.com" || tlsObj["record_fragment"] != true || tlsObj["fragment"] != false {
		t.Fatalf("vless tcp+tls 的 tls 字段：%v", tlsObj)
	}
	if doc["transport"] != nil {
		t.Fatalf("tcp 不该带 transport：%v", doc["transport"])
	}
	if _, has := tlsObj["utls"]; has {
		t.Fatalf("链接没 fp 不该造 utls：%v", tlsObj)
	}

	// 自签证书指纹 pcs（hex）+ 不开 insecure。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=tls&sni=www.bing.com&type=tcp&pcs="+strings.Repeat("ab", 32)+"#self")
	tlsObj = obj(doc["tls"])
	pins, _ := tlsObj["certificate_sha256"].([]any)
	if len(pins) != 1 || pins[0] != strings.Repeat("ab", 32) {
		t.Fatalf("pcs 应带进 certificate_sha256：%v", tlsObj["certificate_sha256"])
	}
	if _, has := tlsObj["insecure"]; has {
		t.Fatalf("带指纹不该标 insecure：%v", tlsObj)
	}

	// 无指纹自签：allowInsecure=1&insecure=1 → insecure:true。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=tls&sni=www.bing.com&type=tcp&allowInsecure=1&insecure=1#self2")
	if obj(doc["tls"])["insecure"] != true {
		t.Fatalf("allowInsecure 应映射成 tls.insecure：%v", doc["tls"])
	}

	// VLESS WS+TLS：ed 从 path 拆到 max_early_data。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?ed=2048&eh=Sec-WebSocket-Protocol&encryption=none&security=tls&sni=example.com&type=ws&path=/ws?ed=2048#vless_ws")
	tr := throneFragTransport(t, doc)
	if tr["type"] != "ws" || tr["path"] != "/ws" || num(tr["max_early_data"]) != 2048 || tr["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("vless ws 传输字段：%v", tr)
	}
	if obj(doc["tls"])["server_name"] != "example.com" {
		t.Fatalf("vless ws sni：%v", doc["tls"])
	}

	// 传输 Host 头（建节点时填的 TransportHost）。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=tls&sni=example.com&type=ws&host=cdn.example.com&path=/ws#vless_ws_host")
	tr = throneFragTransport(t, doc)
	if obj(tr["headers"])["Host"] != "cdn.example.com" {
		t.Fatalf("vless ws Host 头：%v", tr)
	}

	// VLESS gRPC+TLS。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=tls&sni=example.com&type=grpc&serviceName=grpc#vless_grpc_tls")
	tr = throneFragTransport(t, doc)
	if tr["type"] != "grpc" || tr["service_name"] != "grpc" {
		t.Fatalf("vless grpc 传输字段：%v", tr)
	}

	// VLESS HTTP+TLS（h2）。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=tls&sni=example.com&type=http#vless_http_tls")
	if tr = throneFragTransport(t, doc); tr["type"] != "http" {
		t.Fatalf("vless http 传输字段：%v", tr)
	}

	// VLESS HTTPUpgrade TLS。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=tls&sni=example.com&type=httpupgrade&path=/up#vless_hu_tls")
	if tr = throneFragTransport(t, doc); tr["type"] != "httpupgrade" || tr["path"] != "/up" {
		t.Fatalf("vless httpupgrade 传输字段：%v", tr)
	}

	// VLESS REALITY（TCP）：Throne 默认把 VLESS+REALITY 交给 Xray（xrayvless）。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:23456?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk="+pbk+"&sid=a1b2c3d4&type=tcp&headerType=none#vless_real")
	if doc["protocol"] != "vless" || doc["tag"] != "vless_real" {
		t.Fatalf("reality 应走 xrayvless：%v", doc)
	}
	settings := obj(doc["settings"])
	if settings["address"] != "1.2.3.4" || num(settings["port"]) != 23456 || settings["id"] != throneTestUUID ||
		settings["encryption"] != "none" || settings["flow"] != "xtls-rprx-vision" {
		t.Fatalf("xrayvless settings：%v", settings)
	}
	ss := obj(doc["streamSettings"])
	if ss["network"] != "raw" || ss["security"] != "reality" {
		t.Fatalf("xrayvless streamSettings：%v", ss)
	}
	rs := obj(ss["realitySettings"])
	if rs["serverName"] != "www.iij.ad.jp" || rs["fingerprint"] != "firefox" || rs["password"] != pbk || rs["shortId"] != "a1b2c3d4" {
		t.Fatalf("xrayvless realitySettings：%v", rs)
	}
	if _, has := ss["tlsSettings"]; has {
		t.Fatalf("REALITY 不该带 tlsSettings：%v", ss)
	}

	// VLESS REALITY 不带 type（Throne 默认网络 raw）：仍走 xrayvless，network 写 raw。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk="+pbk+"&sid=a1b2c3d4#no_type")
	if doc["protocol"] != "vless" || obj(doc["streamSettings"])["network"] != "raw" {
		t.Fatalf("reality 缺 type 应补 raw：%v", doc)
	}

	// VLESS REALITY gRPC。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk="+pbk+"&sid=a1b2c3d4&type=grpc&serviceName=grpc#grpc_real")
	ss = obj(doc["streamSettings"])
	if ss["network"] != "grpc" || obj(ss["grpcSettings"])["serviceName"] != "grpc" {
		t.Fatalf("reality grpc：%v", ss)
	}

	// VLESS REALITY XHTTP。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk="+pbk+"&sid=a1b2c3d4&type=xhttp&path=/xyz&mode=auto#xhttp_real")
	ss = obj(doc["streamSettings"])
	xs := obj(ss["xhttpSettings"])
	if ss["network"] != "xhttp" || xs["path"] != "/xyz" || xs["mode"] != "auto" {
		t.Fatalf("reality xhttp：%v", ss)
	}

	// VLESS XHTTP + TLS（vless-xhttp 开 TLS / 隧道）。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@cdn.example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=xhttp&path=/x#xhttp_tls")
	ss = obj(doc["streamSettings"])
	ts := obj(ss["tlsSettings"])
	if ss["network"] != "xhttp" || ss["security"] != "tls" || ts["serverName"] != "cdn.example.com" {
		t.Fatalf("xhttp+tls：%v", ss)
	}

	// VLESS HTTP + REALITY（http-reality）：Xray 的 reality 不支持 http，Throne 走 sing-box vless。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@1.2.3.4:443?encryption=none&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk="+pbk+"&sid=a1b2c3d4&type=http#http_real")
	if doc["protocol"] != nil || doc["type"] != "vless" {
		t.Fatalf("http-reality 应走 sing-box vless：%v", doc)
	}
	if tr = throneFragTransport(t, doc); tr["type"] != "http" || obj(obj(doc["tls"])["reality"])["enabled"] != true {
		t.Fatalf("http-reality 字段：transport=%v tls=%v", tr, doc["tls"])
	}

	// 自签 cert 的 xray tlsSettings：pcs + alpn + insecure 都保留。
	doc = throneFragDoc(t, "vless://"+throneTestUUID+"@cdn.example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=xhttp&path=/x&alpn=h2&pcs="+strings.Repeat("cd", 32)+"#xhttp_self")
	ts = obj(obj(doc["streamSettings"])["tlsSettings"])
	if ts["pinnedPeerCertSha256"] != strings.Repeat("cd", 32) || len(strList(ts["alpn"])) != 1 {
		t.Fatalf("xray tlsSettings 丢参数：%v", ts)
	}
}

func TestThroneFragVMessTrojanAnyTLS(t *testing.T) {
	// VMess WS+TLS（fanout 的 vmessLink 模板：注意顶层是 encryption 而不是 scy）。
	vm := map[string]any{
		"v": "2", "ps": "✨vmess_ws", "add": "1.2.3.4", "port": "443", "id": throneTestUUID, "aid": "0",
		"encryption": "auto", "net": "ws", "type": "auto", "path": "/ws?ed=2048",
		"host": "example.com", "tls": "tls", "sni": "example.com", "alpn": "", "fp": "firefox", "allowInsecure": false,
	}
	doc := throneFragDoc(t, vmessLink(vm))
	if doc["type"] != "vmess" || doc["server"] != "1.2.3.4" || num(doc["server_port"]) != 443 || doc["uuid"] != throneTestUUID {
		t.Fatalf("vmess ws 基础字段：%v", doc)
	}
	tlsObj := obj(doc["tls"])
	if tlsObj["server_name"] != "example.com" || obj(tlsObj["utls"])["fingerprint"] != "firefox" ||
		tlsObj["fragment"] != false || tlsObj["record_fragment"] != true {
		t.Fatalf("vmess ws tls：%v", tlsObj)
	}
	if _, has := tlsObj["insecure"]; has {
		t.Fatalf("allowInsecure=false 不该写 insecure：%v", tlsObj)
	}
	tr := throneFragTransport(t, doc)
	if tr["type"] != "ws" || tr["path"] != "/ws" || num(tr["max_early_data"]) != 2048 || obj(tr["headers"])["Host"] != "example.com" {
		t.Fatalf("vmess ws 传输字段：%v", tr)
	}

	// VMess TCP+TLS（streamLink 模板）。
	vm = map[string]any{
		"v": "2", "ps": "vmess_tcp_tls", "add": "1.2.3.4", "port": "443", "id": throneTestUUID, "aid": "0",
		"encryption": "auto", "net": "tcp", "type": "none", "host": "example.com", "tls": "tls",
		"sni": "example.com", "alpn": "", "fp": "firefox", "allowInsecure": false,
	}
	doc = throneFragDoc(t, vmessLink(vm))
	if doc["type"] != "vmess" || doc["transport"] != nil || obj(doc["tls"])["server_name"] != "example.com" {
		t.Fatalf("vmess tcp tls：%v", doc)
	}

	// VMess gRPC+TLS：serviceName 从 path 来。
	vm = map[string]any{
		"v": "2", "ps": "vmess_grpc_tls", "add": "1.2.3.4", "port": "443", "id": throneTestUUID, "aid": "0",
		"encryption": "auto", "net": "grpc", "type": "auto", "path": "grpcsvc", "host": "example.com",
		"tls": "tls", "sni": "example.com", "alpn": "", "fp": "firefox", "allowInsecure": false,
	}
	doc = throneFragDoc(t, vmessLink(vm))
	tr = throneFragTransport(t, doc)
	if tr["type"] != "grpc" || tr["service_name"] != "grpcsvc" {
		t.Fatalf("vmess grpc 传输字段：%v", tr)
	}

	// VMess URL 形式（singbox_adopt 的原生入站链接）。
	doc = throneFragDoc(t, "vmess://"+throneTestUUID+"@1.2.3.4:12345?type=ws&security=tls&path=%2Fws&host=example.com&sni=example.com&encryption=auto#native_vmess")
	if doc["type"] != "vmess" || num(doc["server_port"]) != 12345 || obj(doc["tls"])["server_name"] != "example.com" {
		t.Fatalf("vmess URL 形式：%v", doc)
	}
	if tr = throneFragTransport(t, doc); tr["type"] != "ws" || tr["path"] != "/ws" || obj(tr["headers"])["Host"] != "example.com" {
		t.Fatalf("vmess URL 传输字段：%v", tr)
	}

	// Trojan TCP+TLS。
	doc = throneFragDoc(t, "trojan://"+throneTestPass+"@1.2.3.4:443?security=tls&sni=example.com&type=tcp#trojan_tcp_tls")
	if doc["type"] != "trojan" || doc["password"] != throneTestPass || obj(doc["tls"])["server_name"] != "example.com" ||
		obj(doc["tls"])["record_fragment"] != true {
		t.Fatalf("trojan tcp tls：%v", doc)
	}

	// Trojan REALITY（sing-box 的 trojan 支持 reality，不换 Xray）。
	doc = throneFragDoc(t, "trojan://"+throneTestPass+"@1.2.3.4:443?security=reality&sni=www.iij.ad.jp&fp=firefox&pbk="+throneTestPBK()+"&sid=a1b2c3d4&type=tcp#trojan_real")
	if doc["type"] != "trojan" {
		t.Fatalf("trojan reality 应走 sing-box trojan：%v", doc)
	}
	if obj(obj(doc["tls"])["reality"])["public_key"] != throneTestPBK() {
		t.Fatalf("trojan reality 公钥：%v", doc["tls"])
	}

	// Trojan WS+TLS。
	doc = throneFragDoc(t, "trojan://"+throneTestPass+"@1.2.3.4:443?ed=2048&eh=Sec-WebSocket-Protocol&security=tls&sni=example.com&type=ws&host=example.com&path=/trojan?ed=2048#trojan_ws")
	tr = throneFragTransport(t, doc)
	if tr["type"] != "ws" || tr["path"] != "/trojan" || num(tr["max_early_data"]) != 2048 || obj(tr["headers"])["Host"] != "example.com" {
		t.Fatalf("trojan ws 传输字段：%v", tr)
	}

	// Trojan gRPC+TLS。
	doc = throneFragDoc(t, "trojan://"+throneTestPass+"@1.2.3.4:443?security=tls&sni=example.com&type=grpc&serviceName=grpc#trojan_grpc")
	if tr = throneFragTransport(t, doc); tr["type"] != "grpc" || tr["service_name"] != "grpc" {
		t.Fatalf("trojan grpc 传输字段：%v", tr)
	}

	// AnyTLS：始终 TLS，pinSHA256（冒号 hex）进 certificate_sha256。
	doc = throneFragDoc(t, "anytls://"+throneTestPass+"@1.2.3.4:4443?sni=example.com&pinSHA256=AB%3ACD%3A"+strings.Repeat("EF%3A", 29)+"EF#anytls")
	if doc["type"] != "anytls" || doc["password"] != throneTestPass || obj(doc["tls"])["server_name"] != "example.com" ||
		obj(doc["tls"])["record_fragment"] != true {
		t.Fatalf("anytls：%v", doc)
	}
	pins, _ := obj(doc["tls"])["certificate_sha256"].([]any)
	if len(pins) != 1 || !strings.HasPrefix(pins[0].(string), "AB:CD:") {
		t.Fatalf("anytls pinSHA256：%v", obj(doc["tls"])["certificate_sha256"])
	}
	// AnyTLS 的标准形式（无 pin、只有 sni）。
	doc = throneFragDoc(t, "anytls://"+throneTestPass+"@1.2.3.4:4443?sni=example.com#anytls2")
	if obj(doc["tls"])["server_name"] != "example.com" {
		t.Fatalf("anytls2：%v", doc)
	}
}

func TestThroneFragSkipsUnsupported(t *testing.T) {
	cases := []struct{ name, link string }{
		{"hysteria2", "hysteria2://pw@1.2.3.4:8443/?sni=example.com&alpn=h3#hy2"},
		{"tuic", "tuic://uuid:pw@1.2.3.4:9443/?congestion_control=bbr&alpn=h3#tuic"},
		{"wireguard", "wg://203.0.113.9:51820?private_key=AAA%3D&local_address=10.66.66.2/32&public_key=BBB%3D#wg"},
		{"shadowsocks", "ss://YWVzLTI1Ni1nY206cA@1.2.3.4:8388#ss"},
		{"snell", "snell://psk@1.2.3.4:6000?version=6&mode=default#sn"},
		{"shadowtls", "shadowtls://pw@1.2.3.4:443?version=3&sni=www.bing.com#st"},
		{"socks5", "socks://u:p@1.2.3.4:1080#s"},
		{"http-proxy", "http://u:p@1.2.3.4:8080#h"},
		{"https-proxy", "https://u:p@proxy.example.com:443#hs"},
		{"naive", "naive+https://u:p@www.bing.com:443?security=tls&sni=www.bing.com&insecure=0#n"},
		{"vless plaintext tcp", "vless://" + throneTestUUID + "@1.2.3.4:443?encryption=none&security=none&type=tcp#plain"},
		{"vless plaintext ws", "vless://" + throneTestUUID + "@1.2.3.4:443?encryption=none&security=none&type=ws&path=/ws#plainws"},
		{"vless quic", "vless://" + throneTestUUID + "@1.2.3.4:443?encryption=none&security=tls&sni=example.com&type=quic#quic"},
		{"vless xhttp h3 (udp)", "vless://" + throneTestUUID + "@1.2.3.4:443?encryption=none&security=tls&sni=example.com&type=xhttp&alpn=h3&path=/x#xh3"},
		{"vless reality without pbk", "vless://" + throneTestUUID + "@1.2.3.4:443?encryption=none&security=reality&sni=www.iij.ad.jp&type=tcp#nopbk"},
		{"vmess plaintext ws", vmessLink(map[string]any{"v": "2", "ps": "vm", "add": "1.2.3.4", "port": "80", "id": throneTestUUID, "net": "ws", "path": "/ws"})},
		{"vmess xhttp tls", vmessLink(map[string]any{"v": "2", "ps": "vm", "add": "1.2.3.4", "port": "443", "id": throneTestUUID, "net": "xhttp", "path": "/x", "tls": "tls", "sni": "example.com"})},
		{"vmess quic tls", vmessLink(map[string]any{"v": "2", "ps": "vm", "add": "1.2.3.4", "port": "443", "id": throneTestUUID, "net": "quic", "tls": "tls", "sni": "example.com"})},
		{"trojan plaintext tcp", "trojan://pw@1.2.3.4:8080?security=none&type=tcp#plain"},
		{"trojan xhttp tls", "trojan://pw@1.2.3.4:443?security=tls&sni=example.com&type=xhttp&path=/x#tx"},
		{"trojan quic tls", "trojan://pw@1.2.3.4:443?security=tls&sni=example.com&type=quic#tq"},
		{"vmess raw http header + tls", "vmess://" + throneTestUUID + "@1.2.3.4:443?type=tcp&headerType=http&security=tls&sni=example.com#mj"},
		{"trojan raw http header + tls", "trojan://pw@1.2.3.4:443?type=tcp&headerType=http&security=tls&sni=example.com#tj"},
		{"garbage", "not a link"},
		{"empty", ""},
	}
	for _, c := range cases {
		if got := throneFragmentLink(c.link); got != "" {
			t.Errorf("%s 不该生成分片链接，得到 %s", c.name, got)
		}
	}
}

func TestThroneFragLinksAlignedAndIPv6(t *testing.T) {
	// 本机有全局 IPv6：v6 孪生链接照样能生成分片链接，地址是 v6。
	twin, ok := linkIPv6Twin("vless://"+throneTestUUID+"@1.2.3.4:23456?encryption=none&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk="+throneTestPBK()+"&sid=a1b2c3d4&type=tcp#t", tV6)
	if !ok {
		t.Fatal("v6 twin")
	}
	doc := throneFragDoc(t, twin)
	if obj(doc["settings"])["address"] != tV6 {
		t.Fatalf("v6 分片链接地址应为 %s：%v", tV6, doc["settings"])
	}

	links := []string{
		"vless://" + throneTestUUID + "@1.2.3.4:443?encryption=none&security=tls&sni=example.com&type=tcp#a",
		"hysteria2://pw@1.2.3.4:8443/?sni=example.com#b",
		"anytls://pw@1.2.3.4:4443?sni=example.com#c",
	}
	frags := throneFragmentLinks(links)
	if len(frags) != 3 || frags[0] == "" || frags[1] != "" || frags[2] == "" {
		t.Fatalf("links_frag 对齐不对：%d %q", len(frags), frags)
	}
	if got := throneFragmentLinks([]string{"hysteria2://pw@1.2.3.4:8443/?sni=x#b"}); got != nil {
		t.Fatalf("全不支持应返回 nil：%q", got)
	}
	if throneFragmentLinks(nil) != nil {
		t.Fatal("空列表应返回 nil")
	}
}

func TestNodeDetailLinksFrag(t *testing.T) {
	old := hostIPv6Fn
	defer func() {
		hostIPv6Fn = old
		hostIPv6Mu.Lock()
		hostIPv6At = time.Time{}
		hostIPv6Mu.Unlock()
	}()
	hostIPv6Fn = func() string { return tV6 }
	hostIPv6Mu.Lock()
	hostIPv6At = time.Time{}
	hostIPv6Mu.Unlock()
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	link4 := "vless://" + throneTestUUID + "@1.2.3.4:23456?encryption=none&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk=" + throneTestPBK() + "&sid=a1b2c3d4&type=tcp#t"
	linkCDN := "vless://" + throneTestUUID + "@cdn.example.com:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&path=/ws#c"
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-reality-1.txt"), []byte(link4+"\n"+linkCDN+"\n"), 0644)
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodGet, "/api/nodes/detail?file=vless-reality-1.json", "")
	frag, _ := out["links_frag"].([]any)
	frag6, _ := out["links_v6_frag"].([]any)
	if len(frag) != 2 || len(frag6) != 2 {
		t.Fatalf("detail links_frag / links_v6_frag 缺失或长度不对：frag=%v v6=%v", out["links_frag"], out["links_v6_frag"])
	}
	f0, _ := frag[0].(string)
	f1, _ := frag[1].(string)
	g0, _ := frag6[0].(string)
	if !strings.HasPrefix(f0, throneFragPrefix) || !strings.HasPrefix(f1, throneFragPrefix) || !strings.HasPrefix(g0, throneFragPrefix) || frag6[1] != "" {
		t.Fatalf("links_frag 内容不对：%v / %v", frag, frag6)
	}
	// 原链接字段保持原样（弹窗里原卡不动）。
	links, _ := out["node"].(map[string]any)["links"].([]any)
	if len(links) != 2 || links[0] != link4 {
		t.Fatalf("node.links 被改了：%v", links)
	}
}
