package main

// 照 Throne for Android v2.1.1（throneproj/ThroneForAndroid）的导入逻辑移植，
// 保证 WARP 分享链接在 Throne 里能导入：
//   - ui/SubscribeFlows.kt importText/openDeepLink：throne:// 且 host=add 才进导入
//   - outbound/import/ProfileImport.kt linkBody/jsonLink：throne://add/ → path 去掉首个 '/'，
//     先标准 base64（Base64Strict 严格字母表）后 base64url，JSON 对象，type 决定类型
//   - outbound/OutboundFactory.kt PROTOCOLS：wg:// 等前缀区分大小写；masque 无 scheme（v2.1.1）
//   - outbound/types/Masque.kt parseFromJson/validate、WireGuard.kt parseFromLink

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func testMasquePriv(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func testMasquePub(t *testing.T) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// throneSchemes 是 v2.1.1 OutboundFactory.PROTOCOLS 里所有链接前缀。
var throneSchemes = []string{"socks5://", "socks4://", "socks4a://", "socks://", "http://", "https://", "ss://",
	"vmess://", "vless://", "trojan://", "anytls://", "mierus://", "mieru://", "snell://", "hysteria://",
	"hysteria2://", "hy2://", "tuic://", "tt://", "shadowtls://", "awg://", "wg://", "wireguard://", "ssh://",
	"naive+https://", "naive+quic://", "dnst://"}

// throneBase64Strict 移植 Base64Strict.decode：字母表外的字符直接失败。
func throneBase64Strict(in string, urlSafe bool) []byte {
	var out []byte
	buf, nbits := 0, 0
	for i := 0; i < len(in); i++ {
		ch := in[i]
		var d int
		switch {
		case ch >= 'A' && ch <= 'Z':
			d = int(ch - 'A')
		case ch >= 'a' && ch <= 'z':
			d = int(ch-'a') + 26
		case ch >= '0' && ch <= '9':
			d = int(ch-'0') + 52
		case ch == '+' && !urlSafe:
			d = 62
		case ch == '-' && urlSafe:
			d = 62
		case ch == '/' && !urlSafe:
			d = 63
		case ch == '_' && urlSafe:
			d = 63
		case ch == '=':
			if len(in)%4 != 0 {
				return nil
			}
			if i == len(in)-1 || (i == len(in)-2 && in[i+1] == '=') {
				return out
			}
			return nil
		default:
			return nil
		}
		buf = buf<<6 | d
		nbits += 6
		if nbits >= 8 {
			nbits -= 8
			out = append(out, byte(buf>>nbits))
			buf &= (1 << nbits) - 1
		}
	}
	return out
}

// throneMasqueKeyOK 移植 MasqueChecks.masqueKey（Go StdEncoding 严格带填充）。
func throneMasqueKeyOK(k string) bool {
	k = strings.TrimSpace(k)
	if len(k)%4 != 0 {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(k)
	return err == nil
}

type throneMasque struct {
	Name, Server, PrivateKey, PeerPublicKey, SNI string
	Port, MTU, HTTPVersion                       int
	Address                                      []string
	NoFallback, TLS                              bool
}

// throneImportMasque 走一遍 Throne Android 剪贴板/扫码导入 throne://add/ 的路径。
func throneImportMasque(link string) (*throneMasque, error) {
	if !strings.HasPrefix(link, "throne://") {
		return nil, errors.New("不是 throne:// 深链")
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Host, "add") || !strings.HasPrefix(strings.ToLower(link), "throne://add/") {
		return nil, fmt.Errorf("未知深链 %q", u.Host)
	}
	payload := strings.TrimPrefix(u.Path, "/")
	data := throneBase64Strict(payload, false)
	if len(data) == 0 {
		data = throneBase64Strict(payload, true)
	}
	if len(data) == 0 {
		return nil, errors.New("payload 不是合法 base64")
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil || len(obj) == 0 {
		return nil, errors.New("payload 不是 JSON 对象")
	}
	if _, ok := obj["protocol"]; ok {
		return nil, errors.New("被当成 xray 配置")
	}
	if obj["type"] != "masque" {
		return nil, fmt.Errorf("type=%v 不是 masque", obj["type"])
	}
	str := func(k string) string { s, _ := obj[k].(string); return s }
	num := func(k string) int { f, _ := obj[k].(float64); return int(f) }
	m := &throneMasque{Name: str("tag"), Server: str("server"), Port: num("server_port"),
		PrivateKey: str("private_key"), PeerPublicKey: str("peer_public_key"),
		MTU: 1280, SNI: "consumer-masque.cloudflareclient.com", TLS: true}
	if _, ok := obj["mtu"]; ok {
		m.MTU = num("mtu")
	}
	if _, ok := obj["http_version"]; ok {
		m.HTTPVersion = num("http_version")
	}
	m.NoFallback, _ = obj["disable_version_fallback"].(bool)
	switch a := obj["address"].(type) {
	case string:
		m.Address = []string{a}
	case []any:
		for _, x := range a {
			s, _ := x.(string)
			m.Address = append(m.Address, s)
		}
	}
	for i, a := range m.Address { // masque::HostPrefixed
		if !strings.Contains(a, "/") {
			if strings.Contains(a, ":") {
				m.Address[i] = a + "/128"
			} else {
				m.Address[i] = a + "/32"
			}
		}
	}
	if tls, ok := obj["tls"].(map[string]any); ok {
		sn, has := tls["server_name"].(string)
		if !has {
			sn = "" // 没写 server_name 就是用服务器地址
		}
		m.SNI = sn
	}
	// masque::Validate
	if !throneMasqueKeyOK(m.PrivateKey) {
		return nil, errors.New("private_key 不是 WARP 注册的 base64 密钥")
	}
	if m.PeerPublicKey != "" && !throneMasqueKeyOK(m.PeerPublicKey) {
		return nil, errors.New("peer_public_key 格式不对")
	}
	if len(m.Address) == 0 {
		return nil, errors.New("缺 address")
	}
	for _, a := range m.Address {
		if _, err := netip.ParsePrefix(a); err != nil {
			return nil, fmt.Errorf("address %q 不是 CIDR", a)
		}
	}
	if m.HTTPVersion != 0 && m.HTTPVersion != 2 && m.HTTPVersion != 3 {
		return nil, errors.New("http_version 只能 0/2/3")
	}
	if net.ParseIP(m.Server) == nil && m.Server == "" {
		return nil, errors.New("缺 server")
	}
	return m, nil
}

type throneWG struct {
	Name, Server, PrivateKey, PublicKey, Keepalive string
	Port, MTU                                      int
	Address                                        []string
	Reserved                                       []int
}

// throneImportWG 移植 v2.1.1 linkBody → typeForScheme → WireGuard.parseFromLink。
func throneImportWG(link string) (*throneWG, error) {
	matched := ""
	for _, p := range throneSchemes {
		if strings.HasPrefix(link, p) {
			matched = p
			break
		}
	}
	if matched != "awg://" && matched != "wg://" && matched != "wireguard://" {
		return nil, fmt.Errorf("不支持的链接类型 %q", strings.SplitN(link, "://", 2)[0]+"://")
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, err
	}
	q := u.Query() // valueFully：完整百分号解码
	w := &throneWG{Name: u.Fragment, Server: u.Hostname(), MTU: 1420}
	w.Port, _ = strconv.Atoi(u.Port())
	if w.Port == 0 {
		w.Port = 51820
	}
	first := func(keys ...string) string {
		for _, k := range keys {
			if q.Has(k) {
				return q.Get(k)
			}
		}
		return ""
	}
	w.PrivateKey = first("private_key", "privatekey")
	w.PublicKey = first("public_key", "publickey", "peer_public_key")
	if q.Has("local_address") {
		for _, a := range strings.Split(strings.ReplaceAll(q.Get("local_address"), "-", ","), ",") {
			if a != "" {
				w.Address = append(w.Address, a)
			}
		}
	}
	if q.Has("mtu") {
		w.MTU, _ = strconv.Atoi(q.Get("mtu"))
	}
	if r := q.Get("reserved"); r != "" {
		for _, p := range strings.Split(strings.ReplaceAll(r, "-", ","), ",") {
			v, err := strconv.Atoi(p)
			if err != nil || v < 0 || v > 255 {
				return nil, errors.New("reserved 不对")
			}
			w.Reserved = append(w.Reserved, v)
		}
		if len(w.Reserved) != 3 {
			return nil, errors.New("reserved 要 3 个字节")
		}
	}
	w.Keepalive = first("persistent_keepalive_interval", "persistent_keepalive", "keepalive")
	for _, k := range []string{w.PrivateKey, w.PublicKey} {
		if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) != 32 {
			return nil, fmt.Errorf("WireGuard 密钥 %q 不对", k)
		}
	}
	return w, nil
}

func TestWarpLinksImportInThrone(t *testing.T) {
	// 已发布的 Throne 不认 masque://（用户实际报错的那条）
	if _, err := throneImportWG("masque://abc@162.159.198.2:443?transport=h3#WARP-MASQUE"); err == nil ||
		!strings.Contains(err.Error(), `"masque://"`) {
		t.Fatalf("masque:// 在 Throne v2.1.1 应报不支持：%v", err)
	}

	mq := &warpIdentity{Name: "WARP-MASQUE-2", Type: "masque", PrivateKey: testMasquePriv(t),
		PeerPublicKey: testMasquePub(t), IPv4: "172.16.0.2", IPv6: "2606:4700:110:8aea::1",
		Endpoint: warpMasqueEndpoint}
	m, err := throneImportMasque(mq.throneMasqueLink())
	if err != nil {
		t.Fatalf("MASQUE 链接 Throne 导入失败: %v\n%s", err, mq.throneMasqueLink())
	}
	if m.Name != mq.Name || m.Server != "162.159.198.2" || m.Port != 443 || m.PrivateKey != mq.PrivateKey ||
		m.PeerPublicKey != mq.PeerPublicKey || m.SNI != warpMasqueSNI || m.HTTPVersion != 3 || !m.NoFallback ||
		len(m.Address) != 2 || m.Address[1] != "2606:4700:110:8aea::1/128" {
		t.Fatalf("MASQUE 导入字段不对: %+v", m)
	}
	// 只有 IPv4、中文名也照样导入
	mq.IPv6, mq.Name = "", "WARP 香港"
	if m, err = throneImportMasque(mq.throneMasqueLink()); err != nil || m.Name != "WARP 香港" || len(m.Address) != 1 {
		t.Fatalf("MASQUE 仅 v4/中文名导入不对: %v %+v", err, m)
	}
	if strings.ContainsAny(strings.TrimPrefix(mq.throneMasqueLink(), "throne://add/"), "+/=") {
		t.Fatalf("payload 应为无填充 base64url：%s", mq.throneMasqueLink())
	}

	if !strings.HasPrefix(mq.link(), "masque://") {
		t.Fatalf("masque:// 链接应保留：%s", mq.link())
	}

	priv := make([]byte, 32)
	pub := make([]byte, 32)
	rand.Read(priv)
	rand.Read(pub)
	wg := &warpIdentity{Name: "WARP", Type: "wireguard", PrivateKey: base64.StdEncoding.EncodeToString(priv),
		PeerPublicKey: base64.StdEncoding.EncodeToString(pub), IPv4: "172.16.0.2",
		IPv6: "2606:4700:110:8aea::2", Endpoint: "162.159.192.6:2408", Reserved: [3]int{230, 114, 151}}
	w, err := throneImportWG(wg.link())
	if err != nil {
		t.Fatalf("wg:// Throne 导入失败: %v\n%s", err, wg.link())
	}
	if w.Server != "162.159.192.6" || w.Port != 2408 || w.PrivateKey != wg.PrivateKey ||
		w.PublicKey != wg.PeerPublicKey || w.MTU != 1280 || len(w.Address) != 2 ||
		w.Address[1] != "2606:4700:110:8aea::2/128" || fmt.Sprint(w.Reserved) != "[230 114 151]" ||
		w.Keepalive != "30" || w.Name != "WARP" {
		t.Fatalf("wg:// 导入字段不对: %+v", w)
	}
}
