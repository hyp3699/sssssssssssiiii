package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	stdhash "hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

// WARP 节点生成（v1.7.29，Throne 式）：面板调 Cloudflare 客户端注册接口
// 拿一个 WARP 身份，拼成 wg:// 分享链接发给客户端导入。流量是客户端直连
// Cloudflare，服务器只负责生成和保存身份，不建入站、不建出站、不改路由，
// 不中继任何流量。
//
// 注册流程照 Throne 的 core（core/internal/warp/register.go），此前已移植
// 进 Exclave（ui/warp/WarpClient.kt），这里是同一套：本地生成 X25519
// 密钥对，公钥 POST 到 api.cloudflareclient.com 的 reg 端点，回答里的
// peer 公钥、endpoint、分配的内网地址、client_id（reserved 三字节）
// 填进身份。注册接口是 Cloudflare 私有 API，可能变动或限流；429 时
// 立即停下报错，不去挨个敲其他 host。
//
// 身份存 /etc/sing-box/warp-nodes.json（0600），含私钥；接口都在登录
// 中间件之后、仅管理员可见；私钥不进日志、不进订阅。device token
// 与注册成功的 host/版本一并落盘（与私钥同级敏感，不进前端返回），
// 删除/重新生成时先用它调 DELETE /reg/{id} 注销注册，客户端链接
// 随之失效；注销失败不拦删除，toast 明示链接仍可用。存量身份没存
// token，作废不了，删除后 toast 同样明示。

var (
	// 注册接口 host / 版本按 Throne 的顺序挨个试。Cloudflare 隔段时间
	// 就换这个路径，不认的客户端回 429/404；注册全挂时先更新这里。
	warpAPIHosts    = []string{"api.cloudflareclient.com", "api.devices.cloudflare.com"}
	warpAPIVersions = []string{"v0a2158", "v0a2483"}
	// 注册接口的基地址，单测里指向本地假服务器。
	warpAPIBase = "" // 非空时覆盖 host 列表（形如 http://127.0.0.1:port）
	warpHTTP    = &http.Client{Timeout: 20 * time.Second}
)

// warpIdentity 是一条已生成的 WARP 身份（落盘形态，含私钥）。
type warpIdentity struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"` // wireguard / masque
	CreatedAt     string `json:"created_at"`
	PrivateKey    string `json:"private_key"`
	PeerPublicKey string `json:"peer_public_key"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6,omitempty"`
	Endpoint      string `json:"endpoint"`
	Transport     string `json:"transport,omitempty"` // MASQUE 传输：auto（缺省）/ h3 / h2
	ZeroTrust     bool   `json:"zerotrust,omitempty"` // ZeroTrust 团队身份（SNI/端点池与普通 WARP 不同）
	Team          string `json:"team,omitempty"`      // ZeroTrust 团队名
	ZTAuth        string `json:"zt_auth,omitempty"`   // ZeroTrust 注册方式：paste / service-token（只记方式，不存凭证）
	Reserved      [3]int `json:"reserved"`
	License       string `json:"license,omitempty"`
	AccountType   string `json:"account_type,omitempty"` // free / unlimited（绑定 license 后）
	DeviceID      string `json:"device_id,omitempty"`
	// 注销注册用（DELETE /reg/{device_id}）：token 与私钥同级敏感，
	// 只落盘、绝不进前端返回/日志/订阅。存量身份这三项为空，作废不了。
	DeviceToken string `json:"device_token,omitempty"`
	APIHost     string `json:"api_host,omitempty"`    // 注册成功的接口 host
	APIVersion  string `json:"api_version,omitempty"` // 注册成功的接口版本路径
}

// revocable 表示这条身份能注销作废（存了 device_id + token）。
func (w *warpIdentity) revocable() bool {
	return w.DeviceID != "" && w.DeviceToken != ""
}

// link 拼 wg:// 分享链接，格式与 Throne 生成的一致：
// wg://{endpoint}?private_key=..&local_address={v4}/32-{v6}/128&mtu=1280
//
//	&public_key=..&reserved={r0}-{r1}-{r2}&persistent_keepalive_interval=30#{名称}
//
// MASQUE 默认参数（Throne/Exclave 同款）：endpoint 默认 162.159.198.2:443
// （注册回答给的 162.159.198.1 是普通 CDN 边缘，跑不了 MASQUE），
// SNI consumer-masque.cloudflareclient.com。传输三档：auto（默认，
// HTTP/3 优先、失败落 HTTP/2）/ h3（只走 QUIC）/ h2（只走 TCP）。
// WARP 的 H2 是普通 CONNECT + cf-connect-proto: cf-connect-ip 方言，
// 不是 RFC extended CONNECT（边缘不声明 ENABLE_CONNECT_PROTOCOL），
// sing-box 1.15 warp 模式与 Throne 都认；H2 端点是 162.159.198.0/24
// 整段 :443（.1 除外），H3 只有 .1/.2 与 2606:4700:103::1/::2。
const (
	warpMasqueEndpoint   = "162.159.198.2:443"
	warpMasqueSNI        = "consumer-masque.cloudflareclient.com"
	warpZTMasqueEndpoint = "162.159.197.2:443"
	warpZTMasqueSNI      = "zt-masque.cloudflareclient.com"
	// MASQUE 边缘证书 CN，H2 优选探针据此认端点（.1 的证书是
	// cloudflareclient.com，不是 MASQUE 边缘）。
	warpMasqueCertCN = "masque.cloudflareclient.com"
)

// warpMasquePresets 是改 endpoint 时的预设备选（官方端点 + .2 的
// 备用端口 + IPv6 端点），前端与探针全灭时候选共用。
var warpMasquePresets = []string{
	"162.159.198.2:443", "162.159.198.2:8443", "162.159.198.2:4443",
	"162.159.198.2:8095", "[2606:4700:103::2]:443",
}

// masqueTransport 归一化传输档位：老身份没存字段或存了怪值都按 auto。
func (w *warpIdentity) masqueTransport() string {
	switch strings.TrimSpace(w.Transport) {
	case "h3", "h2":
		return strings.TrimSpace(w.Transport)
	default:
		return "auto"
	}
}

// masqueSNI 按身份类型选 SNI：ZeroTrust 身份走 zt-masque，普通走 consumer-masque。
func (w *warpIdentity) masqueSNI() string {
	if w.ZeroTrust {
		return warpZTMasqueSNI
	}
	return warpMasqueSNI
}

func (w *warpIdentity) link() string {
	if w.Type == "masque" {
		// Throne 的 MASQUE 没有标准分享链接（分享走 throne:// 深链）；
		// 这里用 MahsaNG 的 masque:// 格式（MahsaNG / xray-knife /
		// Hiddify / Shadowrocket 都读）：私钥放 userinfo，peer 公钥
		// 不带——MASQUE 边缘是固定自签证书，读链接的客户端内置其
		// 公钥或靠 insecure=1 跳过校验。完整字段在 JSON 里给。
		// MahsaNG 格式的 transport 只见过 h3/h2，没查到 auto 的可靠
		// 依据：auto 在这条链接里出 h3，回退靠 Throne 链接/JSON 那两条。
		transport := "h3"
		if w.masqueTransport() == "h2" {
			transport = "h2"
		}
		return "masque://" + url.QueryEscape(w.PrivateKey) + "@" + w.Endpoint +
			"?transport=" + transport + "&address=" + w.IPv4 + "/32&mtu=1280&sni=" + w.masqueSNI() +
			"&insecure=1&keepalive=5#" + w.Name
	}
	local := w.IPv4 + "/32"
	if w.IPv6 != "" {
		local += "-" + w.IPv6 + "/128"
	}
	return "wg://" + w.Endpoint +
		"?private_key=" + url.QueryEscape(w.PrivateKey) +
		"&local_address=" + local +
		"&mtu=1280" +
		"&public_key=" + url.QueryEscape(w.PeerPublicKey) +
		"&reserved=" + fmt.Sprintf("%d-%d-%d", w.Reserved[0], w.Reserved[1], w.Reserved[2]) +
		"&persistent_keepalive_interval=30" +
		"#" + w.Name
}

// throneMasqueLink 拼 Throne 的 MASQUE 分享链接：throne://add/ + base64url
// （无填充）的 Throne masque 配置 JSON——即 Throne 自己 ExportJsonLink 的格式，
// Throne Android 2.0.0+ / 桌面 1.4.x 都认（已发布版本不认 masque://），
// 与 masque:// 并列给出。
// 字段照 Throne masque::ParseFromJson：private_key 为 SEC1 DER base64，
// peer_public_key 为 SPKI DER base64（钉住边缘证书）。传输档位映射：
// auto=http_version 3 且允许回退 H2，h3=3 且禁止回退，h2=2。
func (w *warpIdentity) throneMasqueLink() string {
	host, portStr, err := net.SplitHostPort(w.Endpoint)
	if err != nil {
		host, portStr = w.Endpoint, "443"
	}
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 443
	}
	addrs := []string{w.IPv4 + "/32"}
	if w.IPv6 != "" {
		addrs = append(addrs, w.IPv6+"/128")
	}
	httpVersion := 3
	if w.masqueTransport() == "h2" {
		httpVersion = 2
	}
	doc := map[string]any{
		"type":                     "masque",
		"tag":                      w.Name,
		"server":                   host,
		"server_port":              port,
		"private_key":              w.PrivateKey,
		"address":                  addrs,
		"mtu":                      1280,
		"http_version":             httpVersion,
		"disable_version_fallback": w.masqueTransport() != "auto",
		"tls":                      map[string]any{"enabled": true, "server_name": w.masqueSNI()},
	}
	if w.PeerPublicKey != "" {
		doc["peer_public_key"] = w.PeerPublicKey
	}
	blob, _ := json.Marshal(doc)
	return "throne://add/" + base64.RawURLEncoding.EncodeToString(blob)
}

// masqueJSON 是 sing-box masque-client endpoint 片段（warp 模式），
// 字段对齐 sing-box-ut（10ta/sing-box-ut docs/warp.md）的 warp 对象：
//   - warp.private_key：enroll 的 P-256 私钥（SEC1 DER base64）
//   - warp.public_key：边缘证书公钥（SPKI DER base64），服务端证书须带它
//   - warp.address：静态内网地址，最多一 v4 一 v6；顶层 address 在 warp
//     模式下会被拒，所以不写顶层
//
// warp 模式只认 HTTP/3：version 固定 3 并锁 disable_version_fallback
// （写 2 会加载失败），面板里的 H2/auto 档位只影响 Throne/masque 链接。
// tls 在 warp 模式下恒开，server_name 给伪装 SNI（ZeroTrust 与普通不同）。
func (w *warpIdentity) masqueJSON() string {
	host, portStr, err := net.SplitHostPort(w.Endpoint)
	if err != nil {
		host, portStr = w.Endpoint, "443"
	}
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 443
	}
	addrs := []string{w.IPv4 + "/32"}
	if w.IPv6 != "" {
		addrs = append(addrs, w.IPv6+"/128")
	}
	doc := map[string]any{
		"type":                     "masque-client",
		"tag":                      w.Name,
		"server":                   host,
		"server_port":              port,
		"version":                  3,
		"disable_version_fallback": true,
		"mtu":                      1280,
		"warp": map[string]any{
			"private_key": w.PrivateKey,
			"public_key":  w.PeerPublicKey,
			"address":     addrs,
		},
		"tls": map[string]any{"enabled": true, "server_name": w.masqueSNI()},
	}
	blob, _ := json.MarshalIndent(doc, "", "  ")
	return string(blob)
}

// wireguardJSON 是 sing-box（1.11+）wireguard endpoint 片段，与 wg:// 链接
// 同一份参数：reserved 三字节、keepalive 30、MTU 1280。
func (w *warpIdentity) wireguardJSON() string {
	host, portStr, err := net.SplitHostPort(w.Endpoint)
	if err != nil {
		host, portStr = w.Endpoint, "2408"
	}
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 2408
	}
	addrs := []string{w.IPv4 + "/32"}
	if w.IPv6 != "" {
		addrs = append(addrs, w.IPv6+"/128")
	}
	doc := map[string]any{
		"type":        "wireguard",
		"tag":         w.Name,
		"mtu":         1280,
		"address":     addrs,
		"private_key": w.PrivateKey,
		"peers": []any{map[string]any{
			"address":                       host,
			"port":                          port,
			"public_key":                    w.PeerPublicKey,
			"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
			"persistent_keepalive_interval": 30,
			"reserved":                      w.Reserved[:],
		}},
	}
	blob, _ := json.MarshalIndent(doc, "", "  ")
	return string(blob)
}

// warpPublic 是给前端看的身份条目：带完整链接（含私钥，管理员导入要用），
// 但不带 license 原文，只给是否已绑定与账号类型。
type warpPublic struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	CreatedAt   string `json:"created_at"`
	Endpoint    string `json:"endpoint"`
	Transport   string `json:"transport,omitempty"` // MASQUE 传输档位 auto/h3/h2
	ZeroTrust   bool   `json:"zerotrust,omitempty"`
	Team        string `json:"team,omitempty"`
	ZTAuth      string `json:"zt_auth,omitempty"`
	IPv4        string `json:"ipv4"`
	IPv6        string `json:"ipv6,omitempty"`
	AccountType string `json:"account_type,omitempty"`
	HasLicense  bool   `json:"has_license"`
	Revocable   bool   `json:"revocable"` // 删除时能注销作废（存量旧身份为 false）
	Link        string `json:"link"`
	JSON        string `json:"json,omitempty"`   // sing-box endpoint 片段（wireguard / masque-client）
	Throne      string `json:"throne,omitempty"` // MASQUE 的 throne://add/ 链接
}

func (w *warpIdentity) public() warpPublic {
	p := warpPublic{
		ID: w.ID, Name: w.Name, Type: w.Type, CreatedAt: w.CreatedAt, Endpoint: w.Endpoint,
		IPv4: w.IPv4, IPv6: w.IPv6, AccountType: w.AccountType,
		ZeroTrust: w.ZeroTrust, Team: w.Team, ZTAuth: w.ZTAuth,
		HasLicense: w.boundLicense() != "", Revocable: w.revocable(), Link: w.link(),
	}
	if p.Type == "" {
		p.Type = "wireguard"
	}
	if w.Type == "masque" {
		p.Transport = w.masqueTransport()
		p.JSON = w.masqueJSON()
		p.Throne = w.throneMasqueLink()
	} else {
		p.JSON = w.wireguardJSON()
	}
	return p
}

// boundLicense 返回用户自己绑上的 license。v1.7.36 之前的身份把注册回答
// 里的免费 license 也存进了 License，那种账号类型是 free，按没绑处理。
func (w *warpIdentity) boundLicense() string {
	if w.License == "" || w.AccountType == "free" {
		return ""
	}
	return w.License
}

// ---- 存储 ----

var warpStoreMu sync.Mutex

type warpStore struct {
	Nodes []*warpIdentity `json:"nodes"`
}

func warpFilePath() string {
	lp := panelPaths()
	if lp.WarpFile != "" {
		return lp.WarpFile
	}
	// 老单测的 layout 没这个字段时退回与 cf-creds.json 同目录。
	if lp.CFCredsFile != "" {
		return strings.TrimSuffix(lp.CFCredsFile, "cf-creds.json") + "warp-nodes.json"
	}
	return ""
}

// loadWarpStore 读身份列表；文件不存在或损坏返回空表。
// 调用方须已持有 warpStoreMu（或只读快照时自行加锁，见 warpList）。
func loadWarpStoreLocked() *warpStore {
	s := &warpStore{}
	path := warpFilePath()
	if path == "" {
		return s
	}
	if blob, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(blob, s)
	}
	if s.Nodes == nil {
		s.Nodes = []*warpIdentity{}
	}
	return s
}

func saveWarpStoreLocked(s *warpStore) error {
	path := warpFilePath()
	if path == "" {
		return fmt.Errorf("找不到 WARP 身份存储路径")
	}
	blob, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(blob, '\n'), 0600)
}

func warpList() []warpPublic {
	warpStoreMu.Lock()
	defer warpStoreMu.Unlock()
	s := loadWarpStoreLocked()
	out := make([]warpPublic, 0, len(s.Nodes))
	for _, n := range s.Nodes {
		out = append(out, n.public())
	}
	return out
}

// warpNextName 给新身份起名：WireGuard 版 WARP、WARP-2…，
// MASQUE 版 WARP-MASQUE、WARP-MASQUE-2…（链接 fragment 用）。
func warpNextName(s *warpStore, typ string) string {
	base := "WARP"
	if typ == "masque" {
		base = "WARP-MASQUE"
	}
	if typ == "zerotrust" {
		base = "WARP-ZT"
	}
	used := map[string]bool{}
	for _, n := range s.Nodes {
		used[n.Name] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		name := fmt.Sprintf("%s-%d", base, i)
		if !used[name] {
			return name
		}
	}
}

// sanitizeWarpName 清洗用户给的名字：链接 fragment 里不能有 # ? & 空格，
// 统一换成连字符；限长 32。空着返回空（调用方用默认名）。
func sanitizeWarpName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '#' || r == '?' || r == '&' || r == '%' || r == '/' || r == '\\' || r == ' ' || r == '\t':
			b.WriteByte('-')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-")
	if len([]rune(out)) > 32 {
		out = string([]rune(out)[:32])
	}
	return out
}

// ---- 注册 ----

// warpDevice 是注册接口返回的设备对象（只取用得上的字段）。
type warpDevice struct {
	ID            string
	Token         string
	License       string
	AccountType   string
	IPv4          string
	IPv6          string
	PeerPublicKey string
	EndpointHost  string
	EndpointV4    string
	EndpointV6    string
	ClientID      string
}

type warpRateLimited struct{ msg string }

func (e *warpRateLimited) Error() string { return e.msg }

// warpRegister 注册一个新 WARP 身份。tunnelType 为 wireguard / masque：
// MASQUE 先按 WireGuard 注册设备，再 enroll 一把 P-256 密钥（见
// warpEnrollMasque）。license 非空时顺带绑定 WARP+（绑定失败不毁身份：
// 身份照常返回，bindErr 说明失败原因，免费版可用）。
func warpRegister(ctx context.Context, tunnelType, license string) (*warpIdentity, error, error) {
	if tunnelType != "wireguard" && tunnelType != "masque" {
		return nil, nil, fmt.Errorf("未知 WARP 类型 %q", tunnelType)
	}
	priv, pub, err := warpGenKeyPair()
	if err != nil {
		return nil, nil, err
	}
	installID, err := warpUUID()
	if err != nil {
		return nil, nil, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(map[string]any{
		"install_id":    installID,
		"fcm_token":     "",
		"tos":           time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"key":           pub,
		"type":          "Android",
		"model":         "PC",
		"serial_number": hex.EncodeToString(serial),
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
		"locale":        "en_US",
	})

	hosts := warpAPIHosts
	if warpAPIBase != "" {
		hosts = []string{warpAPIBase}
	}
	var lastErr error
	for _, host := range hosts {
		for _, version := range warpAPIVersions {
			dev, err := warpRegRequest(ctx, host, version, body)
			if err != nil {
				if _, ok := err.(*warpRateLimited); ok {
					return nil, nil, err // 限流就停，不挨个敲其他 host
				}
				lastErr = err
				continue
			}
			id := &warpIdentity{
				Type:          tunnelType,
				PrivateKey:    priv,
				PeerPublicKey: dev.PeerPublicKey,
				IPv4:          dev.IPv4,
				IPv6:          dev.IPv6,
				Endpoint:      warpPickEndpoint(dev),
				Reserved:      warpReserved(dev.ClientID),
				// License 只记用户自己绑上的：注册回答里的 account.license 是
				// Cloudflare 给每台设备发的免费 license，记下来会被当成「已绑
				// license」，重新生成时还会拿它去绑新设备。
				AccountType: dev.AccountType,
				DeviceID:    dev.ID,
			}
			if tunnelType == "masque" {
				enrolled, err := warpEnrollMasque(ctx, host, version, dev, id)
				if err != nil {
					if _, ok := err.(*warpRateLimited); ok {
						return nil, nil, err
					}
					lastErr = err
					continue
				}
				dev = enrolled
			}
			// 注销凭据落盘：token 取 enroll 后的设备对象（MASQUE 与
			// WireGuard 是同一注册，注销注册两种链接一并失效）。
			id.DeviceID = dev.ID
			id.DeviceToken = dev.Token
			id.APIHost = host
			id.APIVersion = version
			var bindErr error
			if license != "" {
				acct, err := warpBindLicense(ctx, host, version, dev, license)
				if err != nil {
					bindErr = err
				} else {
					id.License = license
					if acct != "" {
						id.AccountType = acct
					}
				}
			}
			return id, bindErr, nil
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("WARP 注册失败")
	}
	return nil, nil, lastErr
}

// warpEnrollMasque 给已注册设备 enroll 一把 P-256 ECDSA 密钥
// （PATCH /reg/{id}，key_type secp256r1、tunnel_type masque，
// Bearer token 认证），照 Throne core 的 enrollMASQUE：身份私钥是
// P-256 私钥的 SEC1 DER，peer 公钥是回答里 PEM 的 SPKI DER，
// endpoint 固定 162.159.198.2:443。返回 enroll 后的设备对象
// （绑定 license 要用它的 id/token）。
func warpEnrollMasque(ctx context.Context, host, version string, dev *warpDevice, id *warpIdentity) (*warpDevice, error) {
	if dev.ID == "" || dev.Token == "" {
		return nil, fmt.Errorf("注册回答里没有设备 id/token，enroll 不了 MASQUE")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]any{
		"key":         base64.StdEncoding.EncodeToString(pubDER),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	})
	blob, err := warpDo(ctx, http.MethodPatch,
		warpAPIURL(host, version, "/reg/"+url.PathEscape(dev.ID)), body, dev.Token)
	if err != nil {
		return nil, err
	}
	enrolled, err := warpParseDevice(blob)
	if err != nil {
		return nil, err
	}
	// enroll 是同一注册换密钥，回答不带 id/token 时沿用注册时的
	// （注销、绑 license 都靠它们）。
	if enrolled.ID == "" {
		enrolled.ID = dev.ID
	}
	if enrolled.Token == "" {
		enrolled.Token = dev.Token
	}
	peerPub, err := warpParsePeerPublicKey(enrolled.PeerPublicKey)
	if err != nil {
		return nil, err
	}
	id.PrivateKey = base64.StdEncoding.EncodeToString(privDER)
	id.PeerPublicKey = peerPub
	id.Endpoint = warpMasqueEndpoint
	id.Reserved = [3]int{0, 0, 0}
	if enrolled.IPv4 != "" {
		id.IPv4 = enrolled.IPv4
	}
	if enrolled.IPv6 != "" {
		id.IPv6 = enrolled.IPv6
	}
	if enrolled.AccountType != "" {
		id.AccountType = enrolled.AccountType
	}
	id.DeviceID = enrolled.ID
	return enrolled, nil
}

// warpParsePeerPublicKey 把 enroll 回答里的 PEM 公钥剥成 SPKI DER 的
// base64，并确认是 ECDSA 密钥。
func warpParsePeerPublicKey(pemText string) (string, error) {
	body := strings.NewReplacer(
		"-----BEGIN PUBLIC KEY-----", "",
		"-----END PUBLIC KEY-----", "",
		"\n", "", "\r", "", " ", "",
	).Replace(pemText)
	der, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return "", fmt.Errorf("MASQUE peer 公钥解析不了：%v", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", fmt.Errorf("MASQUE peer 公钥解析不了：%v", err)
	}
	if _, ok := pub.(*ecdsa.PublicKey); !ok {
		return "", fmt.Errorf("MASQUE peer 公钥不是 ECDSA 密钥")
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

func warpGenKeyPair() (privB64, pubB64 string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(key.Bytes()),
		base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

func warpUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// warpReserved 把 config.client_id（base64 的 3 字节）转成 reserved 三字节。
func warpReserved(clientID string) [3]int {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(clientID))
	if err != nil || len(raw) != 3 {
		return [3]int{0, 0, 0}
	}
	return [3]int{int(raw[0]), int(raw[1]), int(raw[2])}
}

// warpPickEndpoint 选 endpoint：回答里的 host 是 engage.cloudflareclient.com，
// 有些网络解析/路由不通，优先用同回答给的 v4 字面 IP；端口恒为 2408
// （回答里带的 :0 没有意义）。都没有就退回域名。
func warpPickEndpoint(dev *warpDevice) string {
	if v4 := strings.Split(dev.EndpointV4, ":")[0]; v4 != "" {
		return v4 + ":2408"
	}
	host := strings.Split(dev.EndpointHost, ":")[0]
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return host + ":2408"
	}
	return "engage.cloudflareclient.com:2408"
}

func warpAPIURL(host, version, path string) string {
	if strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://") {
		return host + "/" + version + path
	}
	return "https://" + host + "/" + version + path
}

// warpDo 发一次注册接口请求，请求头照 wgcf/Throne 的样子
// （接口只认它认识的客户端）。
func warpDo(ctx context.Context, method, url string, body []byte, token string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	req.Header.Set("CF-Client-Version", "a-6.30-3596")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := warpHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连不上 Cloudflare 注册接口：%v", err)
	}
	defer resp.Body.Close()
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &warpRateLimited{msg: "Cloudflare 限流了请求（HTTP 429），等一会儿再试；一直这样可能是注册接口版本变了"}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("Cloudflare 接口请求失败（HTTP %d）：%s", resp.StatusCode, trimOut(string(blob)))
	}
	return blob, nil
}

func warpRegRequest(ctx context.Context, host, version string, body []byte) (*warpDevice, error) {
	blob, err := warpDo(ctx, http.MethodPost, warpAPIURL(host, version, "/reg"), body, "")
	if err != nil {
		return nil, err
	}
	return warpParseDevice(blob)
}

func warpParseDevice(blob []byte) (*warpDevice, error) {
	var root struct {
		ID      string `json:"id"`
		Token   string `json:"token"`
		Account struct {
			License     string `json:"license"`
			AccountType string `json:"account_type"`
		} `json:"account"`
		Config *struct {
			ClientID  string `json:"client_id"`
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
					V6 string `json:"v6"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host string `json:"host"`
					V4   string `json:"v4"`
					V6   string `json:"v6"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(blob, &root); err != nil {
		return nil, fmt.Errorf("WARP 注册回答解析不了：%v", err)
	}
	if root.Config == nil {
		return nil, fmt.Errorf("WARP 注册回答里没有 config")
	}
	dev := &warpDevice{
		ID: root.ID, Token: root.Token,
		License: root.Account.License, AccountType: root.Account.AccountType,
		IPv4:     root.Config.Interface.Addresses.V4,
		IPv6:     root.Config.Interface.Addresses.V6,
		ClientID: root.Config.ClientID,
	}
	if len(root.Config.Peers) > 0 {
		p := root.Config.Peers[0]
		dev.PeerPublicKey = p.PublicKey
		dev.EndpointHost = p.Endpoint.Host
		dev.EndpointV4 = p.Endpoint.V4
		dev.EndpointV6 = p.Endpoint.V6
	}
	if dev.IPv4 == "" && dev.IPv6 == "" {
		return nil, fmt.Errorf("WARP 注册回答里没有分配地址")
	}
	if dev.PeerPublicKey == "" {
		return nil, fmt.Errorf("WARP 注册回答里没有 peer 公钥")
	}
	return dev, nil
}

// warpBindLicense 把 WARP+ license 绑到刚注册的设备上
// （PUT /reg/{id}/account，wgcf 的做法）。返回账号类型。
func warpBindLicense(ctx context.Context, host, version string, dev *warpDevice, license string) (string, error) {
	if dev.ID == "" || dev.Token == "" {
		return "", fmt.Errorf("注册回答里没有设备 id/token，绑不了 license")
	}
	body, _ := json.Marshal(map[string]any{"license": license})
	blob, err := warpDo(ctx, http.MethodPut,
		warpAPIURL(host, version, "/reg/"+url.PathEscape(dev.ID)+"/account"), body, dev.Token)
	if err != nil {
		// 错误里绝不能带 license 原文（会进操作日志）。
		return "", fmt.Errorf("%s", strings.ReplaceAll(err.Error(), license, "***"))
	}
	var acct struct {
		AccountType string `json:"account_type"`
		License     string `json:"license"`
	}
	_ = json.Unmarshal(blob, &acct)
	return acct.AccountType, nil
}

// warpRevoke 注销一条身份的 Cloudflare 注册（DELETE /reg/{device_id}，
// Bearer token 认证，请求头与注册时一致），成功后客户端链接立即失效。
// host/版本用注册成功时存下的，存量缺失时退回当前首选。调用方须先
// 确认 id.revocable()；失败返回错误，调用方照样删记录并明示链接仍可用。
func warpRevoke(ctx context.Context, id *warpIdentity) error {
	if !id.revocable() {
		return fmt.Errorf("这条身份没存注销凭据，作废不了")
	}
	host := id.APIHost
	if host == "" {
		host = warpAPIHosts[0]
		if warpAPIBase != "" {
			host = warpAPIBase
		}
	}
	version := id.APIVersion
	if version == "" {
		version = warpAPIVersions[0]
	}
	_, err := warpDo(ctx, http.MethodDelete,
		warpAPIURL(host, version, "/reg/"+url.PathEscape(id.DeviceID)), nil, id.DeviceToken)
	if err != nil {
		// 错误里绝不能带 token 原文（会进操作日志）。
		return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), id.DeviceToken, "***"))
	}
	return nil
}

// ---- endpoint 优选（服务器侧探针） ----

// 已知 WARP endpoint 网段与常用端口（Throne WarpPresets）。
var (
	warpEndpointRanges = []string{
		"162.159.192.0/24",
		"162.159.193.0/24",
		"162.159.195.0/24",
		"188.114.96.0/22",
	}
	warpEndpointPorts = []int{2408, 500, 1701, 4500}
	// 常用端口全测不到时第二阶段扩的全部已知端口（Throne WarpPresets 54 个）。
	warpEndpointAllPorts = []int{
		500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934,
		939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014,
		1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138,
		3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152,
		7156, 7281, 7559, 8319, 8742, 8854, 8886,
	}
	// 探针全灭时仍给用户手动点选的常用 endpoint。
	warpEndpointCandidates = []string{
		"162.159.192.1:2408", "162.159.193.1:2408", "162.159.195.1:2408",
		"188.114.96.1:2408", "188.114.97.1:2408", "188.114.98.1:2408",
		"188.114.99.1:2408", "engage.cloudflareclient.com:2408",
	}
)

type warpProbeResult struct {
	Endpoint string `json:"endpoint"`
	MS       int    `json:"ms"`
}

// warpProbeStats 是探针的错误分类计数，界面据此说清失败原因，
// 不再一律归因「UDP 可能被拦」。
type warpProbeStats struct {
	Tried       int `json:"tried"`       // 试过的 endpoint 数
	Answered    int `json:"answered"`    // 有回包的
	SendErrors  int `json:"send_errors"` // 本地发送失败（dial/write 报错）
	NoReply     int `json:"no_reply"`    // 发出去了、超时没回包
	Unreachable int `json:"unreachable"` // 收到 ICMP 不可达一类读错误
}

type warpProbeOutcome struct {
	Results    []warpProbeResult `json:"results"`
	Candidates []string          `json:"candidates"` // 全灭时手动点选的常用 endpoint
	Message    string            `json:"message,omitempty"`
	Stats      warpProbeStats    `json:"stats"`
}

type warpProbeStatus int

const (
	warpProbeAnswered warpProbeStatus = iota
	warpProbeNoReply
	warpProbeSendError
	warpProbeUnreachable
	warpProbeBadReply
)

// warpProbeEndpoints 从服务器侧对候选 endpoint 发真实 WireGuard
// 握手 initiation（必须用身份自己的私钥，endpoint 不回陌生静态密钥的
// initiation），量往返时间。结果只是服务器网络的参考，客户端网络
// 以客户端实测为准，界面上要注明。两阶段照 Throne/Exclave finder：
// 先常用端口（每目标先 plain、没回包再带 AmneziaWG junk 重试），
// 全灭再扩到全部已知端口。无论成败都返回 outcome（全灭时带候选
// 列表与分类统计），error 只留给身份本身的问题。
func warpProbeEndpoints(ctx context.Context, id *warpIdentity) (*warpProbeOutcome, error) {
	priv, err := base64.StdEncoding.DecodeString(id.PrivateKey)
	if err != nil || len(priv) != 32 {
		return nil, fmt.Errorf("身份私钥格式不对，测不了")
	}
	peerPub, err := base64.StdEncoding.DecodeString(id.PeerPublicKey)
	if err != nil || len(peerPub) != 32 {
		return nil, fmt.Errorf("peer 公钥格式不对，测不了")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out := &warpProbeOutcome{Candidates: warpCandidates(id.Endpoint)}

	type target struct {
		ip   string
		port int
	}
	sample := func(perRange int, ports []int) []target {
		var targets []target
		seen := map[string]bool{}
		for _, cidr := range warpEndpointRanges {
			_, ipnet, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			base := ipnet.IP.To4()
			ones, _ := ipnet.Mask.Size()
			size := 1 << (32 - ones)
			hosts := map[int]bool{}
			for len(hosts) < perRange {
				var rb [2]byte
				if _, err := rand.Read(rb[:]); err != nil {
					break
				}
				off := int(binary.BigEndian.Uint16(rb[:])) % size
				if off == 0 || off == size-1 || hosts[off] {
					continue
				}
				hosts[off] = true
				ip := make(net.IP, 4)
				binary.BigEndian.PutUint32(ip, binary.BigEndian.Uint32(base)+uint32(off))
				for _, port := range ports {
					key := ip.String() + ":" + strconv.Itoa(port)
					if !seen[key] {
						seen[key] = true
						targets = append(targets, target{ip.String(), port})
					}
				}
			}
		}
		return targets
	}

	run := func(targets []target, attempts int, timeout time.Duration, concurrency int) {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, concurrency)
		for _, t := range targets {
			wg.Add(1)
			go func(t target) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				best := -1
				var last warpProbeStatus = warpProbeNoReply
				for attempt := 0; attempt < attempts; attempt++ {
					ms, st := warpProbeOne(ctx, priv, peerPub, id.Reserved, t.ip, t.port, attempt > 0, timeout)
					last = st
					if st == warpProbeAnswered && (best < 0 || ms < best) {
						best = ms
						break // 有回包就够了，不必再试
					}
				}
				mu.Lock()
				out.Stats.Tried++
				if best >= 0 {
					out.Stats.Answered++
					out.Results = append(out.Results, warpProbeResult{
						Endpoint: net.JoinHostPort(t.ip, strconv.Itoa(t.port)), MS: best})
				} else {
					switch last {
					case warpProbeSendError:
						out.Stats.SendErrors++
					case warpProbeUnreachable:
						out.Stats.Unreachable++
					default:
						out.Stats.NoReply++
					}
				}
				mu.Unlock()
			}(t)
		}
		wg.Wait()
	}

	// 阶段一：常用端口；当前 endpoint 也放进候选，方便对比。
	phase1 := sample(16, warpEndpointPorts)
	if host, port, err := net.SplitHostPort(id.Endpoint); err == nil {
		if p, err := strconv.Atoi(port); err == nil {
			phase1 = append(phase1, target{host, p})
		}
	}
	run(phase1, 2, 1100*time.Millisecond, 64)
	// 阶段二：全灭才扩到全部已知端口（新抽样、带 junk、单次尝试）。
	if len(out.Results) == 0 && ctx.Err() == nil {
		run(sample(3, warpEndpointAllPorts), 1, 900*time.Millisecond, 96)
	}

	sort.Slice(out.Results, func(i, j int) bool { return out.Results[i].MS < out.Results[j].MS })
	// 同一 IP 多个端口都通时只留最快的那个端口，列表别太长。
	seenIP := map[string]bool{}
	kept := out.Results[:0]
	for _, r := range out.Results {
		host, _, _ := net.SplitHostPort(r.Endpoint)
		if seenIP[host] {
			continue
		}
		seenIP[host] = true
		kept = append(kept, r)
		if len(kept) >= 10 {
			break
		}
	}
	out.Results = kept
	if out.Results == nil {
		out.Results = []warpProbeResult{}
	}
	out.Message = warpProbeMessage(out.Stats)
	return out, nil
}

// warpCandidates 是全灭时给手动点选的常用 endpoint（当前 endpoint 排第一）。
func warpCandidates(current string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, ep := range append([]string{current}, warpEndpointCandidates...) {
		ep = strings.TrimSpace(ep)
		if ep == "" || seen[ep] {
			continue
		}
		seen[ep] = true
		out = append(out, ep)
	}
	return out
}

// warpProbeMessage 按分类统计生成失败说明；有结果时返回空串。
func warpProbeMessage(st warpProbeStats) string {
	if st.Answered > 0 {
		return ""
	}
	switch {
	case st.Tried > 0 && st.SendErrors == st.Tried:
		return fmt.Sprintf("探针包没发出去（发送失败 %d 次），服务器出站 UDP 有问题", st.SendErrors)
	case st.Unreachable > 0 && st.NoReply == 0 && st.SendErrors == 0:
		return fmt.Sprintf("试了 %d 个，全部不可达，服务器到 WARP 网段 UDP 不通", st.Tried)
	default:
		return fmt.Sprintf("试了 %d 个，握手都没回包（Cloudflare 不回或出站被拦）", st.Tried)
	}
}

// ---- MASQUE H2 endpoint 优选（服务器侧 TCP+TLS 探针） ----

// warpMasqueProbeCandidates 组装 H2 探针候选：当前 endpoint、官方
// .2/.3、.2 的备用端口，再加 sampled 个 162.159.198.0/24 内随机
// 抽的 :443（排除 .0/.1/.255，.1 不是 MASQUE 边缘）。去重保序。
// sampled 由调用方抽好传入，方便单测。
func warpMasqueProbeCandidates(current string, sampled []string) []string {
	base := []string{current, "162.159.198.2:443", "162.159.198.3:443",
		"162.159.198.2:8443", "162.159.198.2:4443", "162.159.198.2:8095"}
	out := []string{}
	seen := map[string]bool{}
	for _, ep := range append(base, sampled...) {
		ep = strings.TrimSpace(ep)
		if ep == "" || seen[ep] {
			continue
		}
		if _, _, err := net.SplitHostPort(ep); err != nil {
			continue
		}
		seen[ep] = true
		out = append(out, ep)
	}
	return out
}

// warpMasqueSampleHosts 从 162.159.198.2–.254 随机抽 n 个不重复的
// :443 endpoint。
func warpMasqueSampleHosts(n int) []string {
	hosts := map[int]bool{}
	out := []string{}
	for len(out) < n {
		var rb [1]byte
		if _, err := rand.Read(rb[:]); err != nil {
			break
		}
		off := 2 + int(rb[0])%253 // .2–.254
		if hosts[off] {
			continue
		}
		hosts[off] = true
		out = append(out, fmt.Sprintf("162.159.198.%d:443", off))
	}
	return out
}

// warpMasqueCertOK 判定 TLS 应答是不是 MASQUE 边缘：ALPN 协商到
// h2 且证书 CN 是 masque.cloudflareclient.com。边缘证书是自签的，
// 探针不做链校验，靠 CN 认（.1 那类普通边缘 CN 不同，会被排除）。
func warpMasqueCertOK(cert *x509.Certificate, alpn string) bool {
	return cert != nil && alpn == "h2" && cert.Subject.CommonName == warpMasqueCertCN
}

// warpProbeMasqueOne 对一个 endpoint 做一次 TCP+TLS 握手（SNI 用
// consumer-masque、ALPN 只报 h2），量握手耗时。不带客户端证书、
// 不用身份私钥：边缘在 mTLS 之前就出示自己的证书，够认端点了。
func warpProbeMasqueOne(ctx context.Context, endpoint string, timeout time.Duration) (int, warpProbeStatus) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	d := &net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		if ctx.Err() != nil {
			return 0, warpProbeNoReply
		}
		return 0, warpProbeUnreachable
	}
	defer raw.Close()
	tlsConf := &tls.Config{
		ServerName:         warpMasqueSNI,
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true, // 自签证书，靠 warpMasqueCertOK 认 CN
		MinVersion:         tls.VersionTLS12,
	}
	conn := tls.Client(raw, tlsConf)
	if err := conn.HandshakeContext(ctx); err != nil {
		if ctx.Err() != nil {
			return 0, warpProbeNoReply
		}
		return 0, warpProbeBadReply
	}
	st := conn.ConnectionState()
	if len(st.PeerCertificates) == 0 || !warpMasqueCertOK(st.PeerCertificates[0], st.NegotiatedProtocol) {
		return 0, warpProbeBadReply
	}
	return int(time.Since(start).Milliseconds()), warpProbeAnswered
}

// warpMasqueProbeTargets 是探针候选来源，单测里换成本地假服务器。
var warpMasqueProbeTargets = func(current string) []string {
	return warpMasqueProbeCandidates(current, warpMasqueSampleHosts(24))
}

// warpProbeMasqueEndpoints 服务器侧扫 MASQUE H2 endpoint：候选约
// 30 个（当前 endpoint + 官方/备用端口 + 24 个随机抽样），并发
// 16、单次握手超时 2 秒，整轮有界在几秒内。结果只是服务器网络
// 的参考（anycast 落点随客户端网络变），界面上要注明。全灭时
// 候选回预设列表供手动点选。
func warpProbeMasqueEndpoints(ctx context.Context, id *warpIdentity) (*warpProbeOutcome, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out := &warpProbeOutcome{Candidates: warpMasquePresets}
	targets := warpMasqueProbeTargets(id.Endpoint)

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, ep := range targets {
		wg.Add(1)
		go func(ep string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			ms, st := warpProbeMasqueOne(ctx, ep, 2*time.Second)
			mu.Lock()
			out.Stats.Tried++
			switch st {
			case warpProbeAnswered:
				out.Stats.Answered++
				out.Results = append(out.Results, warpProbeResult{Endpoint: ep, MS: ms})
			case warpProbeUnreachable:
				out.Stats.Unreachable++
			default:
				out.Stats.NoReply++
			}
			mu.Unlock()
		}(ep)
	}
	wg.Wait()

	sort.Slice(out.Results, func(i, j int) bool { return out.Results[i].MS < out.Results[j].MS })
	if len(out.Results) > 10 {
		out.Results = out.Results[:10]
	}
	if out.Results == nil {
		out.Results = []warpProbeResult{}
	}
	if out.Stats.Answered == 0 {
		out.Message = fmt.Sprintf("试了 %d 个，TLS 握手都没通过（服务器出站 TCP 可能被拦，或端点无应答）", out.Stats.Tried)
	}
	return out, nil
}

// warpProbeOne 对一个 endpoint 发一次握手 initiation 并等回包。
// junk=true 时先发 4 个 AmneziaWG 式随机包（Throne WarpPresets
// Jc=4/Jmin=40/Jmax=70），绕开只认 WireGuard 特征的 DPI。
func warpProbeOne(ctx context.Context, priv, peerPub []byte, reserved [3]int, ip string, port int, junk bool, timeout time.Duration) (int, warpProbeStatus) {
	pkt, err := warpHandshakeInitiation(priv, peerPub, reserved)
	if err != nil {
		return 0, warpProbeSendError
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return 0, warpProbeSendError
	}
	defer conn.Close()
	start := time.Now()
	_ = conn.SetDeadline(start.Add(timeout))
	if junk {
		for i := 0; i < 4; i++ {
			var rb [1]byte
			_, _ = rand.Read(rb[:])
			junkPkt := make([]byte, 40+int(rb[0])%31)
			_, _ = rand.Read(junkPkt)
			_, _ = conn.Write(junkPkt)
		}
	}
	if _, err := conn.Write(pkt); err != nil {
		return 0, warpProbeSendError
	}
	sender := binary.LittleEndian.Uint32(pkt[4:8])
	buf := make([]byte, 256)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if os.IsTimeout(err) {
				return 0, warpProbeNoReply
			}
			return 0, warpProbeUnreachable
		}
		if n < 8 {
			continue
		}
		// 握手 response（type 2，92 字节：type|sender|receiver|…）或
		// cookie reply（type 3，64 字节：type|receiver|…）都算 endpoint
		// 活着；其中的 receiver index 必须对上本次 sender。
		var recv uint32
		switch buf[0] {
		case 2:
			if n < 12 {
				continue
			}
			recv = binary.LittleEndian.Uint32(buf[8:12])
		case 3:
			recv = binary.LittleEndian.Uint32(buf[4:8])
		default:
			continue
		}
		if recv != sender {
			continue
		}
		return int(time.Since(start).Milliseconds()), warpProbeAnswered
	}
}

// warpHandshakeInitiation 构造 WireGuard 握手 initiation 包
// （Noise_IKpsk2，与 wireguard-go 的 CreateMessageInitiation 一致；
// initiation 不混 preshared key）。reserved 三字节写进消息头。
func warpHandshakeInitiation(priv, peerPub []byte, reserved [3]int) ([]byte, error) {
	const (
		construction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
		identifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
		labelMAC1    = "mac1----"
	)
	hash := func(parts ...[]byte) []byte {
		h, _ := blake2s.New256(nil)
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	kdf := func(chaining, input []byte, n int) [][]byte {
		// HKDF-BLAKE2s：temp = HMAC(chaining, input)，
		// out1 = HMAC(temp, 0x01)，out2 = HMAC(temp, out1 || 0x02)
		hmac := func(key, data []byte) []byte {
			return warpHMAC(key, data)
		}
		temp := hmac(chaining, input)
		outs := make([][]byte, 0, n)
		var prev []byte
		for i := 1; i <= n; i++ {
			prev = hmac(temp, append(append([]byte{}, prev...), byte(i)))
			outs = append(outs, prev)
		}
		return outs
	}
	aeadSeal := func(key, plaintext, ad []byte) ([]byte, error) {
		c, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		return c.Seal(nil, make([]byte, chacha20poly1305.NonceSize), plaintext, ad), nil
	}

	chaining := hash([]byte(construction))
	h := hash(chaining, []byte(identifier))
	h = hash(h, peerPub)

	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephPub := eph.PublicKey().Bytes()
	chaining = kdf(chaining, ephPub, 1)[0]
	h = hash(h, ephPub)

	dh1, err := curve25519.X25519(eph.Bytes(), peerPub)
	if err != nil {
		return nil, err
	}
	keys := kdf(chaining, dh1, 2)
	chaining = keys[0]
	staticPub, err := curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	encStatic, err := aeadSeal(keys[1], staticPub, h)
	if err != nil {
		return nil, err
	}
	h = hash(h, encStatic)

	dh2, err := curve25519.X25519(priv, peerPub)
	if err != nil {
		return nil, err
	}
	keys = kdf(chaining, dh2, 2)
	chaining = keys[0]
	encTS, err := aeadSeal(keys[1], warpTAI64N(time.Now()), h)
	if err != nil {
		return nil, err
	}

	msg := make([]byte, 0, 148)
	// 消息头先按标准 WireGuard 写 type=1 + reserved 三字节为零；
	// mac1 必须在这个形态上算（wireguard-go marshal 后 AddMacs，
	// sing-box 的 ClientBind 是在 mac 算完之后才把 reserved 盖到
	// buf[1:4] 上，Cloudflare 验 mac1 时也按 reserved 为零验）。
	// 先写 reserved 再算 mac1 会让 mac1 对不上、被边缘静默丢弃。
	msg = append(msg, 1, 0, 0, 0)
	var senderIdx [4]byte
	for binary.LittleEndian.Uint32(senderIdx[:]) == 0 {
		if _, err := rand.Read(senderIdx[:]); err != nil {
			return nil, err
		}
	}
	msg = append(msg, senderIdx[:]...)
	msg = append(msg, ephPub...)
	msg = append(msg, encStatic...)
	msg = append(msg, encTS...)
	// mac1 = BLAKE2s-128(key = HASH("mac1----" || peerPub), msg)
	macKey := hash([]byte(labelMAC1), peerPub)
	mac, _ := blake2s.New128(macKey)
	mac.Write(msg)
	msg = append(msg, mac.Sum(nil)...)
	msg = append(msg, make([]byte, 16)...) // mac2 留空（无 cookie 时为全零）
	// mac 算完再盖 reserved 三字节（同 sing-box ClientBind.Send）。
	msg[1] = byte(reserved[0])
	msg[2] = byte(reserved[1])
	msg[3] = byte(reserved[2])
	return msg, nil
}

// warpHMAC 是 WireGuard KDF 用的 HMAC-BLAKE2s-256（RFC 2104 HMAC，
// 不是 BLAKE2s 的 keyed 模式；keyed BLAKE2s 只用于 mac1/mac2）。
func warpHMAC(key, data []byte) []byte {
	m := hmac.New(func() stdhash.Hash { h, _ := blake2s.New256(nil); return h }, key)
	m.Write(data)
	return m.Sum(nil)
}

// warpTAI64N 是 WireGuard 握手里的时间戳（TAI64N，12 字节）。
func warpTAI64N(t time.Time) []byte {
	// TAI64 标签：2^62 + unix 秒 + 10（TAI 与 UTC 的固定偏移近似，
	// wireguard-go 用 tai64n.Now 同样做法）；纳秒部分 4 字节。
	sec := uint64(t.Unix()) + (1 << 62) + 10
	out := make([]byte, 12)
	binary.BigEndian.PutUint64(out[:8], sec)
	binary.BigEndian.PutUint32(out[8:], uint32(t.Nanosecond()))
	return out
}

// ---- 接口（都在登录中间件之后） ----

func handleWarpList(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	c.ok(map[string]any{"nodes": warpList()})
}

type warpGenReq struct {
	Name    string `json:"name"`
	Type    string `json:"type"` // wireguard（默认）/ masque
	License string `json:"license"`
}

func handleWarpGenerate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpGenReq
	if !c.decode(&req) {
		return
	}
	typ := strings.TrimSpace(req.Type)
	if typ == "" {
		typ = "wireguard"
	}
	id, bindErr, err := warpRegister(r.Context(), typ, strings.TrimSpace(req.License))
	if err != nil {
		recordOp("生成 WARP 节点", "", err)
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	warpStoreMu.Lock()
	s := loadWarpStoreLocked()
	if name := sanitizeWarpName(req.Name); name != "" {
		id.Name = name
	} else {
		id.Name = warpNextName(s, typ)
	}
	uid, err := warpUUID()
	if err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "生成 id 失败：%v", err)
		return
	}
	id.ID = uid
	id.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	s.Nodes = append(s.Nodes, id)
	err = saveWarpStoreLocked(s)
	warpStoreMu.Unlock()
	if err != nil {
		recordOp("生成 WARP 节点", id.Name, err)
		c.fail(http.StatusOK, "身份生成了但保存失败：%v", err)
		return
	}
	recordOp("生成 WARP 节点", id.Name, bindErr)
	resp := map[string]any{"ok": true, "node": id.public(), "nodes": warpList()}
	if bindErr != nil {
		resp["license_error"] = "license 绑定失败，身份按免费版保存：" + bindErr.Error()
	}
	c.ok(resp)
}

type warpIDReq struct {
	ID        string `json:"id"`
	Endpoint  string `json:"endpoint"`
	Transport string `json:"transport"`
	License   string `json:"license"`
}

func warpFindLocked(s *warpStore, id string) *warpIdentity {
	for _, n := range s.Nodes {
		if n.ID == id {
			return n
		}
	}
	return nil
}

func handleWarpDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpIDReq
	if !c.decode(&req) {
		return
	}
	warpStoreMu.Lock()
	s := loadWarpStoreLocked()
	found := warpFindLocked(s, req.ID)
	if found == nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	name := found.Name
	revoked := false
	revokeErr := ""
	if found.revocable() {
		// 删除默认作废：先注销注册再删记录；注销失败也继续删记录
		// （不拦，免得节点永远删不掉），结果在回答里带 revoke_error，
		// 前端 toast 明示链接仍可用。持锁注销，防并发重新生成把
		// 身份换掉后删错。
		if err := warpRevoke(r.Context(), found); err != nil {
			revokeErr = err.Error()
			recordOp("删除 WARP 节点注销", name, err)
		} else {
			revoked = true
		}
	}
	kept := s.Nodes[:0]
	for _, n := range s.Nodes {
		if n.ID != req.ID {
			kept = append(kept, n)
		}
	}
	s.Nodes = kept
	err := saveWarpStoreLocked(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "删除保存失败：%v", err)
		return
	}
	recordOp("删除 WARP 节点", name, nil)
	resp := map[string]any{"ok": true, "revoked": revoked, "nodes": warpList()}
	if revokeErr != "" {
		resp["revoke_error"] = revokeErr
	}
	c.ok(resp)
}

// handleWarpEndpoint 手动改 endpoint（IP:端口或域名:端口）。
func handleWarpEndpoint(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpIDReq
	if !c.decode(&req) {
		return
	}
	ep := strings.TrimSpace(req.Endpoint)
	host, portStr, err := net.SplitHostPort(ep)
	port, perr := strconv.Atoi(portStr)
	if err != nil || perr != nil || host == "" || !validPort(port) ||
		strings.ContainsAny(host, " \t/?#@") {
		c.fail(http.StatusOK, "endpoint 格式不对，要 IP:端口 或 域名:端口")
		return
	}
	warpStoreMu.Lock()
	s := loadWarpStoreLocked()
	n := warpFindLocked(s, req.ID)
	if n == nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	n.Endpoint = ep
	err = saveWarpStoreLocked(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败：%v", err)
		return
	}
	recordOp("改 WARP endpoint", n.Name+" "+ep, nil)
	c.ok(map[string]any{"ok": true, "node": n.public(), "nodes": warpList()})
}

// handleWarpRegen 重新注册一个身份替换旧的（id 与名字不变，链接全换）。
func handleWarpRegen(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpIDReq
	if !c.decode(&req) {
		return
	}
	warpStoreMu.Lock()
	s := loadWarpStoreLocked()
	found := warpFindLocked(s, req.ID)
	var old *warpIdentity
	if found != nil {
		cp := *found
		old = &cp
	}
	warpStoreMu.Unlock()
	if old == nil {
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	if old.ZeroTrust {
		// ZeroTrust 身份不能静默重新生成：要重新登录团队粘贴 token，
		// 走 /api/warp/zerotrust 的 replace_id 流程。
		c.fail(http.StatusOK, "ZeroTrust 身份重新生成需要重新登录团队粘贴 token，请用「ZeroTrust 注册」流程")
		return
	}
	license := strings.TrimSpace(req.License)
	if license == "" {
		license = old.boundLicense() // 原来绑过 license 的，重新生成时带上
	}
	oldEndpoint := old.Endpoint
	typ := old.Type
	if typ == "" {
		typ = "wireguard"
	}
	// 先注销旧身份再生成新身份；注销失败也继续（不拦），结果带
	// revoke_error，前端 toast 明示旧链接仍可用。存量无 token 的
	// 旧身份作废不了，直接换新。
	revoked := false
	revokeErr := ""
	if old.revocable() {
		if err := warpRevoke(r.Context(), old); err != nil {
			revokeErr = err.Error()
			recordOp("重新生成 WARP 节点注销旧身份", old.Name, err)
		} else {
			revoked = true
		}
	}
	fresh, bindErr, err := warpRegister(r.Context(), typ, license)
	if err != nil {
		recordOp("重新生成 WARP 节点", old.Name, err)
		if revoked {
			c.fail(http.StatusOK, "%s（旧身份已注销作废，旧链接已失效，请再点一次重新生成）", err.Error())
		} else {
			c.fail(http.StatusOK, "%s（旧身份没动）", err.Error())
		}
		return
	}
	warpStoreMu.Lock()
	s = loadWarpStoreLocked()
	n := warpFindLocked(s, req.ID)
	if n == nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	fresh.ID = n.ID
	fresh.Name = n.Name
	// endpoint 与身份无关（WARP endpoint 是公共 anycast），手动改过/优选过的保留。
	if oldEndpoint != "" {
		fresh.Endpoint = oldEndpoint
	}
	fresh.Transport = old.Transport // 传输档位与身份无关，一并保留
	fresh.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	*n = *fresh
	err = saveWarpStoreLocked(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败：%v", err)
		return
	}
	recordOp("重新生成 WARP 节点", n.Name, bindErr)
	resp := map[string]any{"ok": true, "revoked": revoked, "node": n.public(), "nodes": warpList()}
	if revokeErr != "" {
		resp["revoke_error"] = revokeErr
	}
	if bindErr != nil {
		resp["license_error"] = "license 绑定失败，身份按免费版保存：" + bindErr.Error()
	}
	c.ok(resp)
}

// handleWarpTransport 改 MASQUE 传输档位（auto/h3/h2），落盘后
// 三种导出随之变化；WireGuard 身份没有这个概念。
func handleWarpTransport(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpIDReq
	if !c.decode(&req) {
		return
	}
	transport := strings.TrimSpace(req.Transport)
	if transport != "auto" && transport != "h3" && transport != "h2" {
		c.fail(http.StatusOK, "传输只能是 auto、h3 或 h2")
		return
	}
	warpStoreMu.Lock()
	s := loadWarpStoreLocked()
	n := warpFindLocked(s, req.ID)
	if n == nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	if n.Type != "masque" {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "只有 MASQUE 节点能改传输")
		return
	}
	n.Transport = transport
	err := saveWarpStoreLocked(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败：%v", err)
		return
	}
	recordOp("改 MASQUE 传输", n.Name+" "+transport, nil)
	c.ok(map[string]any{"ok": true, "node": n.public(), "nodes": warpList()})
}

// handleWarpProbe 服务器侧 endpoint 优选（结果仅供参考）。
func handleWarpProbe(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpIDReq
	if !c.decode(&req) {
		return
	}
	warpStoreMu.Lock()
	s := loadWarpStoreLocked()
	n := warpFindLocked(s, req.ID)
	var cp *warpIdentity
	if n != nil {
		v := *n
		cp = &v
	}
	warpStoreMu.Unlock()
	if cp == nil {
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	var outcome *warpProbeOutcome
	var err error
	if cp.Type == "masque" {
		outcome, err = warpProbeMasqueEndpoints(r.Context(), cp)
	} else {
		outcome, err = warpProbeEndpoints(r.Context(), cp)
	}
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(map[string]any{"ok": true, "results": outcome.Results,
		"candidates": outcome.Candidates, "message": outcome.Message,
		"stats": outcome.Stats})
}
