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
	"errors"
	"fmt"
	stdhash "hash"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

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
	// 注册/注销/绑 license 请求绝不跟随重定向：Authorization/JWT 头
	// 不能被 302 带到别的 host。3xx 按失败处理（warpDo 只认 2xx）。
	warpHTTP = &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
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
	LicenseRetry  bool   `json:"license_retry,omitempty"` // license 绑定失败但保留记录，下次 regen/补绑重试
	AccountType   string `json:"account_type,omitempty"`  // free / unlimited（绑定 license 后）
	DeviceID      string `json:"device_id,omitempty"`
	// 注销注册用（DELETE /reg/{device_id}）：token 与私钥同级敏感，
	// 只落盘、绝不进前端返回/日志/订阅。存量身份这三项为空，作废不了。
	DeviceToken string `json:"device_token,omitempty"`
	APIHost     string `json:"api_host,omitempty"`    // 注册成功的接口 host
	APIVersion  string `json:"api_version,omitempty"` // 注册成功的接口版本路径

	// extra 透传本版本不认识的 JSON 字段：降级运行时保存不能把
	// 新版本写的字段（如 device_token/ZT 标记的后继字段）剥掉。
	extra map[string]json.RawMessage
}

var warpIdentityKnownKeys = map[string]bool{
	"id": true, "name": true, "type": true, "created_at": true,
	"private_key": true, "peer_public_key": true, "ipv4": true, "ipv6": true,
	"endpoint": true, "transport": true, "zerotrust": true, "team": true,
	"zt_auth": true, "reserved": true, "license": true, "license_retry": true,
	"account_type": true, "device_id": true, "device_token": true,
	"api_host": true, "api_version": true,
}

func (w *warpIdentity) UnmarshalJSON(blob []byte) error {
	type alias warpIdentity
	var a alias
	if err := json.Unmarshal(blob, &a); err != nil {
		return err
	}
	*w = warpIdentity(a)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(blob, &raw); err != nil {
		return err
	}
	for k := range raw {
		// 已知键的大小写变体（如 LICENSE）也丢弃：透传回去会与
		// 规范键并存，别的读取方可能读到变体里的旧值。
		if warpIdentityKnownKeys[k] || warpKnownKeyFold(k) {
			delete(raw, k)
		}
	}
	if len(raw) > 0 {
		w.extra = raw
	}
	return nil
}

func warpKnownKeyFold(k string) bool {
	for known := range warpIdentityKnownKeys {
		if strings.EqualFold(k, known) {
			return true
		}
	}
	return false
}

func (w *warpIdentity) MarshalJSON() ([]byte, error) {
	type alias warpIdentity
	blob, err := json.Marshal((*alias)(w))
	if err != nil {
		return nil, err
	}
	if len(w.extra) == 0 {
		return blob, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(blob, &raw); err != nil {
		return nil, err
	}
	for k, v := range w.extra {
		if _, ok := raw[k]; !ok && !warpKnownKeyFold(k) {
			raw[k] = v
		}
	}
	return json.Marshal(raw)
}

// 注意：regen/ZT 替换是新身份，不带旧记录的 extra 未知字段——
// 那些字段属于旧注册，带过去可能让新身份背上旧状态。同一记录的
// 编辑保存仍透传 extra（降级运行不剥新版本字段）。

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
// 整段 :443（.1 除外），H3 只有 .2（.1 证书不是 MASQUE 边缘）与 2606:4700:103::1/::2。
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

// ZeroTrust MASQUE 预设走 197 段（与普通 198 段不互通，混用连不上）。
// 只留证书 CN=masque.cloudflareclient.com 的 .2；197.3 与 .1 一样是普通 CDN 边缘
// （证书 CN=cloudflareclient.com），已剔除。
var warpZTMasquePresets = []string{
	"162.159.197.2:443", "162.159.197.2:8443",
	"162.159.197.2:4443", "162.159.197.2:8095",
}

func warpMasquePresetsFor(zeroTrust bool) []string {
	if zeroTrust {
		return warpZTMasquePresets
	}
	return warpMasquePresets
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
	LicensePend bool   `json:"license_pending,omitempty"` // 有 license 记录但绑定未成功（free）
	Revocable   bool   `json:"revocable"`                 // 删除时能注销作废（存量旧身份为 false）
	Link        string `json:"link"`
	JSON        string `json:"json,omitempty"`   // sing-box endpoint 片段（wireguard / masque-client）
	Throne      string `json:"throne,omitempty"` // MASQUE 的 throne://add/ 链接
}

func (w *warpIdentity) public() warpPublic {
	p := warpPublic{
		ID: w.ID, Name: w.Name, Type: w.Type, CreatedAt: w.CreatedAt, Endpoint: w.Endpoint,
		IPv4: w.IPv4, IPv6: w.IPv6, AccountType: w.AccountType,
		ZeroTrust: w.ZeroTrust, Team: w.Team, ZTAuth: w.ZTAuth,
		HasLicense:  w.boundLicense() != "" && w.AccountType != "free",
		LicensePend: w.License != "" && w.LicenseRetry,
		Revocable:   w.revocable(), Link: w.link(),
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
	if w.License == "" {
		return ""
	}
	// LicenseRetry 是用户 license 绑定失败后明确保留的记录，要重试；
	// 没有这个标记且账号 free 的是老数据里 Cloudflare 发的免费 license。
	if w.AccountType == "free" && !w.LicenseRetry {
		return ""
	}
	return w.License
}

// ---- 存储 ----

var warpStoreMu sync.Mutex

type warpStore struct {
	Nodes []*warpIdentity `json:"nodes"`
	extra map[string]json.RawMessage
}

func (s *warpStore) UnmarshalJSON(blob []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(blob, &raw); err != nil {
		return err
	}
	if nodes, ok := raw["nodes"]; ok {
		if err := json.Unmarshal(nodes, &s.Nodes); err != nil {
			return err
		}
		delete(raw, "nodes")
	}
	for k := range raw {
		if strings.EqualFold(k, "nodes") {
			delete(raw, k)
		}
	}
	if len(raw) > 0 {
		s.extra = raw
	}
	return nil
}

func (s *warpStore) MarshalJSON() ([]byte, error) {
	raw := map[string]json.RawMessage{}
	for k, v := range s.extra {
		if !strings.EqualFold(k, "nodes") {
			raw[k] = v
		}
	}
	nodes := s.Nodes
	if nodes == nil {
		nodes = []*warpIdentity{}
	}
	blob, err := json.Marshal(nodes)
	if err != nil {
		return nil, err
	}
	raw["nodes"] = blob
	return json.Marshal(raw)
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

// warpTmpCleanupLast 记录每个目录上次清理时间（调用方持 warpStoreMu）：
// 清理降频到每目录 10 分钟一次，不在每次读存储时扫目录。
var warpTmpCleanupLast = map[string]time.Time{}

// cleanupWarpTmpLocked 清掉 warp 自有临时文件（.warp-tmp-*，含私钥，
// 不能长期躺在目录里）崩溃残留。只删超过 10 分钟的，免得误删正在
// 并发写的临时文件；共享目录里其他组件的 .fanout-tmp-* 不碰。
// 调用方持 warpStoreMu。
func cleanupWarpTmpLocked(dir string) {
	now := time.Now()
	if last, ok := warpTmpCleanupLast[dir]; ok && now.Sub(last) < 10*time.Minute {
		return
	}
	warpTmpCleanupLast[dir] = now
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := now.Add(-10 * time.Minute)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, ".warp-tmp-") {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

// loadWarpStoreLocked 读身份列表。文件不存在 = 首装，返回空表；
// 读失败/解析失败返回错误——绝不能当空表，否则下一次保存会把
// 全部身份（含私钥与 device token）覆盖掉。调用方须持 warpStoreMu。
func loadWarpStoreLocked() (*warpStore, error) {
	path := warpFilePath()
	if path == "" {
		return nil, fmt.Errorf("找不到 WARP 身份存储路径")
	}
	cleanupWarpTmpLocked(filepath.Dir(path))
	blob, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &warpStore{Nodes: []*warpIdentity{}}, nil
		}
		return nil, fmt.Errorf("读 WARP 身份文件失败（已拒绝继续，免得覆盖现有身份）：%v", err)
	}
	// 存量文件权限过宽（0644）顺手收紧：里面有私钥与 device token。
	if st, serr := os.Stat(path); serr == nil && st.Mode().Perm()&0077 != 0 {
		_ = os.Chmod(path, 0600)
	}
	trimmed := strings.TrimSpace(string(blob))
	var rawMap map[string]json.RawMessage
	isEmptyObj := json.Unmarshal(blob, &rawMap) == nil && len(rawMap) == 0
	if trimmed == "" || trimmed == "null" || isEmptyObj {
		// {} 不是首装（首装是文件不存在），是损坏/被截断的形态，
		// 当空表继续会在下次保存时覆盖掉可能还在的身份。
		return nil, fmt.Errorf("WARP 身份文件是空的或损坏（已拒绝继续，免得覆盖现有身份），请检查 %s", path)
	}
	s := &warpStore{}
	if err := json.Unmarshal(blob, s); err != nil {
		return nil, fmt.Errorf("WARP 身份文件解析失败（已拒绝继续，免得覆盖现有身份）：%v", err)
	}
	if s.Nodes == nil {
		s.Nodes = []*warpIdentity{}
	}
	for _, n := range s.Nodes {
		if n == nil {
			return nil, fmt.Errorf("WARP 身份文件里有空记录（已拒绝继续，免得覆盖现有身份）")
		}
	}
	return s, nil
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
	return writeFileAtomicTmpPrefix(path, append(blob, '\n'), 0600, ".warp-tmp-*")
}

// warpPublicList 把存储快照转前端列表（不重新读盘）。
func warpPublicList(s *warpStore) []warpPublic {
	out := make([]warpPublic, 0, len(s.Nodes))
	for _, n := range s.Nodes {
		out = append(out, n.public())
	}
	return out
}

func warpList() ([]warpPublic, error) {
	warpStoreMu.Lock()
	defer warpStoreMu.Unlock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		return nil, err
	}
	return warpPublicList(s), nil
}

// ---- per-id 在途锁 ----
//
// regen/ZT 替换/删除/改 endpoint/传输/license 补绑对同一 id 互斥：
// 双击或两个标签页并发时后到者直接报错，不排队等几十秒注册，
// 也不互相覆盖。生成新节点用全局生成键防重复提交。
var (
	warpOpMu        sync.Mutex
	warpOpsInFlight = map[string]bool{}
)

const (
	warpOpGenerate   = "\x00generate"
	warpOpZTGenerate = "\x00zt-generate"
	warpOpZTAny      = "\x00zt-any" // 任一 ZT 注册在途（saved 删除与之互斥）
)

// tryWarpOp 抢占一个在途键；抢不到返回 ok=false。release 幂等。
func tryWarpOp(key string) (release func(), ok bool) {
	warpOpMu.Lock()
	defer warpOpMu.Unlock()
	if warpOpsInFlight[key] {
		return nil, false
	}
	warpOpsInFlight[key] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			warpOpMu.Lock()
			delete(warpOpsInFlight, key)
			warpOpMu.Unlock()
		})
	}, true
}

func warpOpBusyError(key string) string {
	if key == warpOpGenerate || key == warpOpZTGenerate {
		return "已有 WARP 生成正在进行，等它完成再试（不要重复点击）"
	}
	return "这个 WARP 节点正在处理中（重新生成/删除/修改等），等它完成再试"
}

// warpNoStore 给含私钥的列表/节点响应加 Cache-Control: no-store。
func warpNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

// warpWorkCtx 给关键写操作一个与请求断连无关、但有总上限的 context：
// 用户关掉页面/断网时注册链仍跑完并落盘，不留半途孤儿。
// 注销清理（warpCleanupDevice/warpRevokeIdentity）走 WithoutCancel
// 独立短超时，可超出这里的 deadline，这是防孤儿的有意口径。
func warpWorkCtx(r *http.Request, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), timeout)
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

// validWarpNameInput 校验用户给的名字：控制字符与引号/尖括号拒绝
// （会进链接 fragment 与前端渲染），其余仍走 sanitizeWarpName 清洗。
func validWarpNameInput(name string) error {
	for _, r := range name {
		if unicode.IsControl(r) || r == '"' || r == '\'' || r == '`' ||
			r == '<' || r == '>' {
			return fmt.Errorf("名字里不能有控制字符或引号")
		}
	}
	return nil
}

// warpNameTaken 名字查重（不分大小写）；exceptID 是改名/替换时排除自己。
func warpNameTaken(s *warpStore, name, exceptID string) bool {
	for _, n := range s.Nodes {
		if n.ID != exceptID && strings.EqualFold(n.Name, name) {
			return true
		}
	}
	return false
}

// warpEndpointSegment 判定官方 MASQUE 段：197=ZeroTrust，198/199=普通。
// 只认 IPv4 字面量；第三方 NAT64 的 IPv6 嵌套地址与域名不判。
// 前导零形态（162.159.198.02）也规范化后判段，防旧数据绕过串段校验
// （新写入在 validateWarpEndpoint 直接拒绝这种形态）。
func warpEndpointSegment(host string) string {
	v4 := parseDottedIPv4Loose(host)
	if v4 == nil || v4[0] != 162 || v4[1] != 159 {
		return ""
	}
	switch v4[2] {
	case 197:
		return "zerotrust"
	case 198, 199:
		return "ordinary"
	}
	return ""
}

// parseDottedIPv4Loose 解析四段点分十进制（允许前导零），返回 4 字节。
func parseDottedIPv4Loose(host string) []byte {
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4()
	}
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return nil
	}
	out := make([]byte, 4)
	for i, part := range parts {
		if part == "" || len(part) > 3 {
			return nil
		}
		n := 0
		for _, r := range part {
			if r < '0' || r > '9' {
				return nil
			}
			n = n*10 + int(r-'0')
		}
		if n > 255 {
			return nil
		}
		out[i] = byte(n)
	}
	return out
}

// isDottedNumericHost 判断 host 是不是纯数字点分形态
// （162.159.198.02、162.159.198、2130706433 一类 inet_aton 形态）。
func isDottedNumericHost(host string) bool {
	if host == "" {
		return false
	}
	for _, r := range host {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}

// validWarpEndpointHost 校验 endpoint 主机名：标签允许下划线
// （恢复旧行为，如 my_relay.example.com），单标签也允许。
func validWarpEndpointHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, r := range label {
			ok := r == '_' || r == '-' ||
				(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
				(r >= '0' && r <= '9')
			if !ok || (i == 0 && r == '-') || (i == len(label)-1 && r == '-') {
				return false
			}
		}
	}
	return true
}

// validateWarpEndpoint 校验手动 endpoint：格式、控制字符/引号/zone，
// 以及官方段与身份类型匹配（ZT 不能用 198/199，普通不能用 197）。
func validateWarpEndpoint(ep string, zeroTrust bool) error {
	for _, r := range ep {
		if unicode.IsControl(r) {
			return fmt.Errorf("endpoint 格式不对，要 IP:端口 或 域名:端口")
		}
	}
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return fmt.Errorf("endpoint 格式不对，要 IP:端口 或 域名:端口")
	}
	for _, r := range ep {
		if unicode.IsControl(r) || unicode.IsSpace(r) ||
			strings.ContainsRune(`"'`+"`"+`<>/?#@\`, r) {
			return fmt.Errorf("endpoint 格式不对，要 IP:端口 或 域名:端口")
		}
	}
	host, portStr, err := net.SplitHostPort(ep)
	port, perr := strconv.Atoi(portStr)
	if err != nil || perr != nil || host == "" || !validPort(port) {
		return fmt.Errorf("endpoint 格式不对，要 IP:端口 或 域名:端口")
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("endpoint 不能带 zone（%%eth0 一类）")
	}
	if isDottedNumericHost(host) && net.ParseIP(host) == nil {
		// 前导零/非四段的数字形态在不同解析器里含义不一
		// （162.159.198.02 可能被当八进制），直接拒绝。
		return fmt.Errorf("endpoint 格式不对，要 IP:端口 或 域名:端口（IP 不要带前导零）")
	}
	if net.ParseIP(host) == nil && !validWarpEndpointHost(host) {
		return fmt.Errorf("endpoint 格式不对，要 IP:端口 或 域名:端口")
	}
	switch warpEndpointSegment(host) {
	case "zerotrust":
		if !zeroTrust {
			return fmt.Errorf("162.159.197 段是 ZeroTrust 专用 endpoint，普通 WARP 身份用不了")
		}
	case "ordinary":
		if zeroTrust {
			return fmt.Errorf("162.159.198/199 段是普通 WARP endpoint，ZeroTrust 身份要用 162.159.197 段")
		}
	}
	return nil
}

// warpEndpointMatchesIdentity regen/ZT 替换保留旧 endpoint 前校验：
// 与新身份类型不匹配（官方段串段/格式坏）时不保留，用默认 endpoint。
func warpEndpointMatchesIdentity(ep string, zeroTrust bool) bool {
	return validateWarpEndpoint(ep, zeroTrust) == nil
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

// warpHTTPError 是注册接口失败分类：maybeCreated 表示请求可能已在
// 服务端创建了设备（网络错误/超时/5xx/3xx/解析失败），调用方不许
// 盲重试换 host 再建一个。
type warpHTTPError struct {
	status       int
	msg          string
	maybeCreated bool
}

func (e *warpHTTPError) Error() string { return e.msg }

func warpMaybeCreated(err error) bool {
	if he, ok := err.(*warpHTTPError); ok {
		return he.maybeCreated
	}
	return false
}

// warpCleanupDevice 注销刚建但没能保存/用上的设备，防孤儿注册。
// 用独立短超时 context（WithoutCancel + 15 秒）：主链 deadline
// 到期/请求断连也不能挡注销，所以注销可以超出 handler 的总
// deadline——这是有意的，宁可多等 15 秒也不留孤儿注册。
func warpCleanupDevice(ctx context.Context, host, version, deviceID, token string) error {
	if deviceID == "" || token == "" {
		return fmt.Errorf("没有设备 id/token，注销不了")
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	_, err := warpDo(cctx, http.MethodDelete,
		warpAPIURL(host, version, "/reg/"+url.PathEscape(deviceID)), nil, token)
	if err != nil {
		return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), token, "***"))
	}
	return nil
}

// warpRegister 注册一个新 WARP 身份。tunnelType 为 wireguard / masque：
// MASQUE 先按 WireGuard 注册设备，再 enroll 一把 P-256 密钥（见
// warpEnrollMasque）。license 非空时顺带绑定 WARP+（绑定失败不毁身份：
// 身份照常返回，bindErr 说明失败原因，license 记录保留待重试）。
//
// 孤儿防护：每次尝试都用新密钥对；只有明确没创建的失败（4xx 拒绝、
// host/版本不对）才换下一个 host/版本重试。超时/网络错误/5xx/解析
// 失败都可能已经创建了设备——不盲重试，能注销的先注销刚建设备。
// 429 立即停。
func warpRegister(ctx context.Context, tunnelType, license string) (*warpIdentity, error, error) {
	if tunnelType != "wireguard" && tunnelType != "masque" {
		return nil, nil, fmt.Errorf("未知 WARP 类型 %q", tunnelType)
	}
	// 总上限 120 秒：host/版本 fallback（发送前失败换下一个）+
	// enroll + 绑 license 每步单请求上限 20 秒，慢网络正常注册
	// 可能超过 90 秒，截断会把已建设备变孤儿。注销清理走独立
	// context（见 warpCleanupDevice），可超出这个 deadline。
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	hosts := warpAPIHosts
	if warpAPIBase != "" {
		hosts = []string{warpAPIBase}
	}
	var lastErr error
	for _, host := range hosts {
		for _, version := range warpAPIVersions {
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
			dev, err := warpRegRequest(ctx, host, version, body, tunnelType == "masque")
			if err != nil {
				if _, ok := err.(*warpRateLimited); ok {
					return nil, nil, err // 限流就停，不挨个敲其他 host
				}
				if warpMaybeCreated(err) {
					// 可能已创建：不盲重试；解析出了 id/token 就先注销。
					if dev != nil && dev.ID != "" && dev.Token != "" {
						if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
							return nil, nil, fmt.Errorf("%v（刚建的设备注销也失败，可能留了个孤儿注册，链接未保存）", err)
						}
						return nil, nil, fmt.Errorf("%v（刚建的设备已注销）", err)
					}
					return nil, nil, err
				}
				lastErr = err
				continue
			}
			// MASQUE 先注册后 enroll 换 P-256 密钥：注册回答的
			// reserved/WG peer 公钥 enroll 后都会换掉，不要求；
			// 只验 enroll 真正需要的 id/token，地址在 enroll
			// 回答里再验。WireGuard 则全验。
			var reserved [3]int
			if tunnelType == "masque" {
				if dev.ID == "" || dev.Token == "" {
					verr := fmt.Errorf("WARP 注册回答里没有设备 id/token（这种身份作废不了，已拒绝保存）")
					if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
						return nil, nil, fmt.Errorf("%v（刚建的设备注销也失败，可能留了个孤儿注册，链接未保存）", verr)
					}
					return nil, nil, fmt.Errorf("%v（刚建的设备已注销）", verr)
				}
			} else {
				if verr := validateWarpDevice(dev, true); verr != nil {
					if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
						return nil, nil, fmt.Errorf("%v（刚建的设备注销也失败，可能留了个孤儿注册，链接未保存）", verr)
					}
					return nil, nil, fmt.Errorf("%v（刚建的设备已注销）", verr)
				}
				var verr error
				reserved, verr = warpReservedChecked(dev.ClientID)
				if verr != nil {
					if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
						return nil, nil, fmt.Errorf("%v（刚建的设备注销也失败）", verr)
					}
					return nil, nil, fmt.Errorf("%v（刚建的设备已注销）", verr)
				}
			}
			id := &warpIdentity{
				Type:          tunnelType,
				PrivateKey:    priv,
				PeerPublicKey: dev.PeerPublicKey,
				IPv4:          dev.IPv4,
				IPv6:          dev.IPv6,
				Endpoint:      warpPickEndpoint(dev),
				Reserved:      reserved,
				// License 只记用户自己绑上的：注册回答里的 account.license 是
				// Cloudflare 给每台设备发的免费 license，记下来会被当成「已绑
				// license」，重新生成时还会拿它去绑新设备。
				AccountType: dev.AccountType,
				DeviceID:    dev.ID,
			}
			if tunnelType == "masque" {
				enrolled, err := warpEnrollMasque(ctx, host, version, dev, id)
				if err != nil {
					// enroll 失败设备已经建了：注销它，不换 host 重注册
					// （重试只会再建一个孤儿）。429 也一样先注销再报。
					if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
						return nil, nil, fmt.Errorf("%v（刚建的设备注销也失败，可能留了个孤儿注册，链接未保存）", err)
					}
					return nil, nil, fmt.Errorf("%v（刚建的设备已注销）", err)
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
					// 保留 license 记录待补绑/regen 重试，不静默丢。
					id.License = license
					id.LicenseRetry = true
				} else {
					id.License = license
					id.LicenseRetry = false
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
	enrolled, err := warpParseDeviceOpts(blob, true, false)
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
	if ip := net.ParseIP(id.IPv4); ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("MASQUE enroll 回答里没有合法的 IPv4 内网地址")
	}
	if id.IPv6 != "" {
		if ip := net.ParseIP(id.IPv6); ip == nil || ip.To4() != nil {
			return nil, fmt.Errorf("MASQUE enroll 回答里的 IPv6 内网地址不合法")
		}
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
	res, err := warpReservedChecked(clientID)
	if err != nil {
		return [3]int{0, 0, 0}
	}
	return res
}

// warpReservedChecked 同 warpReserved，但非法 client_id 报错——
// 注册落盘前用它，不能静默存 0-0-0（链接连不上还查不出原因）。
func warpReservedChecked(clientID string) ([3]int, error) {
	// 标准 base64 与 base64url、带/不带 padding 都接受
	// （上游不同版本/路径给的形态不一）。
	s := strings.TrimSpace(clientID)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == 3 {
			return [3]int{int(raw[0]), int(raw[1]), int(raw[2])}, nil
		}
	}
	return [3]int{}, fmt.Errorf("WARP 注册回答里的 client_id 不合法")
}

// warpPickEndpoint 选 endpoint：回答里的 host 是 engage.cloudflareclient.com，
// 有些网络解析/路由不通，优先用同回答给的 v4 字面 IP；端口恒为 2408
// （回答里带的 :0 没有意义）。都没有就退回域名。
func warpPickEndpoint(dev *warpDevice) string {
	if v4 := strings.Split(dev.EndpointV4, ":")[0]; v4 != "" {
		if ip := net.ParseIP(v4); ip != nil && ip.To4() != nil {
			return v4 + ":2408"
		}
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

// warpPreSendFailure 判断网络错误是不是发生在请求发出之前
// （DNS 解析失败、连接被拒/不可达、TLS 握手失败一类）：这类
// 明确没有创建设备，调用方可以换 host/版本重试。wrote 表示
// httptrace 已确认请求头/体写出——写出后的读超时/连接中断
// 一律不算发送前失败（可能已创建）。
func warpPreSendFailure(err error, wrote bool) bool {
	if err == nil || wrote {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	// TLS 握手阶段错误：证书校验、记录头不对、握手超时/告警。
	// 握手在 HTTP 请求写出之前，失败即没发送。
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return true
	}
	var recErr tls.RecordHeaderError
	if errors.As(err, &recErr) {
		return true
	}
	var hostErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	var unknownErr x509.UnknownAuthorityError
	if errors.As(err, &hostErr) || errors.As(err, &invalidErr) ||
		errors.As(err, &unknownErr) {
		return true
	}
	msg := err.Error()
	for _, frag := range []string{
		"tls:", "TLS handshake", "first record does not look like a TLS handshake",
		"certificate", "handshake failure", "protocol version",
		"server gave HTTP response to HTTPS client",
	} {
		if strings.Contains(msg, frag) {
			return true
		}
	}
	return false
}

// warpDo 发一次注册接口请求，请求头照 wgcf/Throne 的样子
// （接口只认它认识的客户端）。错误分类：发送前失败
// （maybeCreated=false，可换 host/版本重试）与发送后失败
// （超时/中断/5xx/3xx/408/425，maybeCreated=true，不盲重试）。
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
	// httptrace 记录请求是否已写出：写出后的任何网络错误都可能
	// 已在服务端创建设备，不能误判为可重试。
	wrote := false
	trace := &httptrace.ClientTrace{
		WroteHeaders: func() { wrote = true },
		WroteRequest: func(httptrace.WroteRequestInfo) { wrote = true },
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := warpHTTP.Do(req)
	if err != nil {
		maybe := true
		if ctx.Err() == nil && warpPreSendFailure(err, wrote) {
			maybe = false
		}
		return nil, &warpHTTPError{maybeCreated: maybe,
			msg: fmt.Sprintf("连不上 Cloudflare 注册接口：%v", err)}
	}
	defer resp.Body.Close()
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &warpRateLimited{msg: "Cloudflare 限流了请求（HTTP 429），等一会儿再试；一直这样可能是注册接口版本变了"}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// 不回显上游正文（可能带凭证回显）；5xx/3xx 可能已创建设备；
		// 408（请求超时）/425（太早，服务端可能已处理）同样不换
		// host 重建；其余 4xx 是明确拒绝、可以换 host/版本重试。
		return nil, &warpHTTPError{status: resp.StatusCode,
			maybeCreated: resp.StatusCode >= 500 || resp.StatusCode < 400 ||
				resp.StatusCode == http.StatusRequestTimeout ||
				resp.StatusCode == http.StatusTooEarly,
			msg: fmt.Sprintf("Cloudflare 接口请求失败（HTTP %d）", resp.StatusCode)}
	}
	return blob, nil
}

// warpRegRequest 发注册请求。masque=true 时注册回答不要求
// peer 公钥/分配地址（enroll 后换密钥、地址以 enroll 回答为准）。
func warpRegRequest(ctx context.Context, host, version string, body []byte, masque bool) (*warpDevice, error) {
	blob, err := warpDo(ctx, http.MethodPost, warpAPIURL(host, version, "/reg"), body, "")
	if err != nil {
		return nil, err
	}
	if masque {
		return warpParseDeviceOpts(blob, false, false)
	}
	return warpParseDevice(blob)
}

func warpParseDevice(blob []byte) (*warpDevice, error) {
	return warpParseDeviceOpts(blob, true, true)
}

// warpParseDeviceOpts 解析设备对象；requirePeer/requireAddr
// 控制 peer 公钥与分配地址是否必须有（MASQUE 注册阶段不要求，
// enroll/ZT 阶段要求 peer，地址最终在身份校验里把关）。
func warpParseDeviceOpts(blob []byte, requirePeer, requireAddr bool) (*warpDevice, error) {
	var root struct {
		ID          string `json:"id"`
		Token       string `json:"token"`
		AccountType string `json:"account_type"`
		Account     struct {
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
		return nil, &warpHTTPError{maybeCreated: true,
			msg: fmt.Sprintf("WARP 注册回答解析不了：%v", err)}
	}
	if root.Config == nil {
		dev := &warpDevice{ID: root.ID, Token: root.Token,
			License: root.Account.License, AccountType: root.Account.AccountType}
		if dev.AccountType == "" {
			dev.AccountType = root.AccountType
		}
		dev.AccountType = strings.ToLower(strings.TrimSpace(dev.AccountType))
		if !requirePeer && !requireAddr {
			return dev, nil
		}
		return dev, &warpHTTPError{maybeCreated: true, msg: "WARP 注册回答里没有 config"}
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
	// 地址可能带 /32、/128 后缀，归一化成裸 IP 再落盘拼链接。
	dev.IPv4 = strings.Split(dev.IPv4, "/")[0]
	dev.IPv6 = strings.Split(dev.IPv6, "/")[0]
	if dev.AccountType == "" {
		dev.AccountType = root.AccountType
	}
	dev.AccountType = strings.ToLower(strings.TrimSpace(dev.AccountType))
	if requireAddr && dev.IPv4 == "" && dev.IPv6 == "" {
		// 带回已解析的 id/token，调用方能注销刚建的设备防孤儿。
		return dev, &warpHTTPError{maybeCreated: true,
			msg: "WARP 注册回答里没有分配地址"}
	}
	if requirePeer && dev.PeerPublicKey == "" {
		return dev, &warpHTTPError{maybeCreated: true,
			msg: "WARP 注册回答里没有 peer 公钥"}
	}
	return dev, nil
}

// validateWarpDevice 落盘前校验注册回答：id/token 必须有（没有就
// 作废不了，直接失败并注销）、IPv4 必须合法（IPv6-only 回答拼不出
// 可用链接，报错不存坏链接）、IPv6 若有须合法、WG peer 公钥须是
// 32 字节 base64。MASQUE/ZT 的 peer 是 PEM，由 warpParsePeerPublicKey 验。
func validateWarpDevice(dev *warpDevice, wgPeer bool) error {
	if dev == nil {
		return fmt.Errorf("WARP 注册回答为空")
	}
	if dev.ID == "" || dev.Token == "" {
		return fmt.Errorf("WARP 注册回答里没有设备 id/token（这种身份作废不了，已拒绝保存）")
	}
	if ip := net.ParseIP(dev.IPv4); ip == nil || ip.To4() == nil {
		if dev.IPv6 != "" {
			return fmt.Errorf("WARP 注册回答只给了 IPv6 地址、没有 IPv4，拼不出可用链接，已拒绝保存")
		}
		return fmt.Errorf("WARP 注册回答里的 IPv4 内网地址不合法")
	}
	if dev.IPv6 != "" {
		if ip := net.ParseIP(dev.IPv6); ip == nil || ip.To4() != nil {
			return fmt.Errorf("WARP 注册回答里的 IPv6 内网地址不合法")
		}
	}
	if wgPeer {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(dev.PeerPublicKey))
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("WARP 注册回答里的 peer 公钥不合法（应为 32 字节 base64）")
		}
	}
	return nil
}

// warpLicenseAccountType 从绑定回答里找 account_type，兼容
// 顶层、account.account_type、result(.account).account_type
// 等嵌套形态；找不到返回空。
func warpLicenseAccountType(blob []byte) string {
	var root map[string]any
	if err := json.Unmarshal(blob, &root); err != nil {
		return ""
	}
	var find func(m map[string]any) string
	find = func(m map[string]any) string {
		if v, ok := m["account_type"].(string); ok && strings.TrimSpace(v) != "" {
			return strings.ToLower(strings.TrimSpace(v))
		}
		for _, key := range []string{"account", "result"} {
			if sub, ok := m[key].(map[string]any); ok {
				if v := find(sub); v != "" {
					return v
				}
			}
		}
		return ""
	}
	return find(root)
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
	acctType := warpLicenseAccountType(blob)
	// 只看 HTTP 状态不够：2xx 但账号仍是 free 说明 license 没绑上
	// （无效/已被别的设备占用），必须明示未绑。空体/无字段时
	// 同样按未确认处理（可能是上游回答形态变化），license 记录
	// 保留待重试，绝不把明确 free 或未知形态判成功。
	if acctType == "" {
		return "", fmt.Errorf("license 绑定回答里没有 account_type，无法确认是否绑上（可能是上游回答形态变化），未确认绑定，可稍后重试补绑")
	}
	if acctType == "free" {
		return "", fmt.Errorf("license 绑定后账号仍是 free，license 可能无效或已被占用，未绑上")
	}
	return acctType, nil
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

// warpProbeSem 是探针全局并发上限：优选很吃出站，多人/多标签页
// 同时扫会互相干扰结果，最多同时跑 2 轮。
var warpProbeSem = make(chan struct{}, 2)

func acquireWarpProbe(ctx context.Context) (func(), error) {
	select {
	case warpProbeSem <- struct{}{}:
		return func() { <-warpProbeSem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("已有 endpoint 优选在跑，等它完成再试")
	case <-time.After(5 * time.Second):
		return nil, fmt.Errorf("已有 endpoint 优选在跑，等它完成再试")
	}
}

// warpEndpointPrivateIP 判断 IP 是不是内网/环回/链路本地/组播。
func warpEndpointPrivateIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// warpProbeCurrentCheck 检查当前 endpoint 能不能进探针候选：
// 指向内网/环回/链路本地/组播的只排除当前这一项，优选照常跑
// （探针不该被拿去扫内网，但也不该整轮拒绝）；域名解析到内网
// 同样只排除，解析失败也只是不带当前 endpoint 测。
// 返回 resolved 是域名解析出的 IP（优先 IPv4），WG 探针直接
// 用它拨号，避免查一次、拨号再解析一次。
func warpProbeCurrentCheck(ctx context.Context, endpoint string) (include bool, resolved string, err error) {
	host, _, serr := net.SplitHostPort(endpoint)
	if serr != nil || host == "" {
		return false, "", nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return !warpEndpointPrivateIP(ip), host, nil
	}
	ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if lerr != nil || len(ips) == 0 {
		return false, "", nil
	}
	for _, ip := range ips {
		if warpEndpointPrivateIP(ip) {
			return false, "", nil
		}
		if resolved == "" || (ip.To4() != nil && net.ParseIP(resolved).To4() == nil) {
			resolved = ip.String()
		}
	}
	return true, resolved, nil
}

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
	release, err := acquireWarpProbe(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	// 当前 endpoint 只查一次（域名不重复解析）：内网/环回只排除
	// 当前项，优选照常跑，手动候选也不带它。
	includeCurrent, resolvedCurrent, _ := warpProbeCurrentCheck(ctx, id.Endpoint)
	candCurrent := ""
	if includeCurrent {
		candCurrent = id.Endpoint
	}
	out := &warpProbeOutcome{Candidates: warpCandidates(candCurrent)}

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
	if includeCurrent {
		if _, port, err := net.SplitHostPort(id.Endpoint); err == nil {
			if p, err := strconv.Atoi(port); err == nil && resolvedCurrent != "" {
				phase1 = append(phase1, target{resolvedCurrent, p})
			}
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
	if !includeCurrent && id.Endpoint != "" {
		note := "当前 endpoint 是内网/环回或解析不了，已排除，只测优选候选"
		if out.Message != "" {
			out.Message = note + "；" + out.Message
		} else {
			out.Message = note
		}
	}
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

// warpMasqueProbeCandidates 组装普通 MASQUE H2 探针候选。
func warpMasqueProbeCandidates(current string, sampled []string) []string {
	return warpMasqueProbeCandidatesFor(current, sampled, false)
}

// warpMasqueProbeCandidatesFor 按身份类型分流：ZeroTrust 只测
// 162.159.197 段，普通只测 198 段；当前 endpoint 若是串段的官方
// 地址（旧数据/手改错）直接剔除，免得测出结果应用后连不上。
// NAT64 IPv6 当前 endpoint 不判段，照常带上测。
func warpMasqueProbeCandidatesFor(current string, sampled []string, zeroTrust bool) []string {
	base := []string{current, "162.159.198.2:443", "162.159.198.3:443",
		"162.159.198.2:8443", "162.159.198.2:4443", "162.159.198.2:8095"}
	if zeroTrust {
		base = []string{current, "162.159.197.2:443",
			"162.159.197.2:8443", "162.159.197.2:4443", "162.159.197.2:8095"}
	}
	out := []string{}
	seen := map[string]bool{}
	for _, ep := range append(base, sampled...) {
		ep = strings.TrimSpace(ep)
		if ep == "" || seen[ep] {
			continue
		}
		host, _, err := net.SplitHostPort(ep)
		if err != nil {
			continue
		}
		// 当前 endpoint 是内网/环回字面量只排除它，优选照常跑。
		if ep == current {
			if ip := net.ParseIP(host); ip != nil && warpEndpointPrivateIP(ip) {
				continue
			}
		}
		switch warpEndpointSegment(host) {
		case "zerotrust":
			if !zeroTrust {
				continue
			}
		case "ordinary":
			if zeroTrust {
				continue
			}
		}
		seen[ep] = true
		out = append(out, ep)
	}
	return out
}

// warpMasqueSampleHosts 从 162.159.198.2–.254 随机抽 n 个不重复的 :443。
func warpMasqueSampleHosts(n int) []string {
	return warpMasqueSampleHostsFor(n, false)
}

// warpMasqueSampleHostsFor 按身份类型抽段：ZT 抽 197 段，普通抽 198 段。
func warpMasqueSampleHostsFor(n int, zeroTrust bool) []string {
	seg := 198
	if zeroTrust {
		seg = 197
	}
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
		out = append(out, fmt.Sprintf("162.159.%d.%d:443", seg, off))
	}
	return out
}

// warpMasqueCertOK 判定 TLS 应答是不是普通 MASQUE 边缘。
func warpMasqueCertOK(cert *x509.Certificate, alpn string) bool {
	return warpMasqueCertOKFor(cert, alpn, false, nil)
}

// warpMasqueCertOKFor 按身份类型认边缘：ALPN 须 h2；身份存了 peer
// 公钥时优先比对证书公钥（SPKI DER）——对不上说明这个 endpoint 的
// 证书不是身份钉住的那把，应用了也连不上。没存 peer 时靠 CN：
// 普通 masque.cloudflareclient.com，ZT 接受 zt-masque 或 masque CN
// （.1 那类普通边缘 CN=cloudflareclient.com 两种都被排除）。
func warpMasqueCertOKFor(cert *x509.Certificate, alpn string, zeroTrust bool, peerDER []byte) bool {
	if cert == nil || alpn != "h2" {
		return false
	}
	if len(peerDER) > 0 {
		der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		return err == nil && bytes.Equal(der, peerDER)
	}
	if zeroTrust {
		return cert.Subject.CommonName == warpZTMasqueSNI ||
			cert.Subject.CommonName == warpMasqueCertCN
	}
	return cert.Subject.CommonName == warpMasqueCertCN
}

// warpProbeMasqueOne 对一个 endpoint 做一次 TCP+TLS 握手（SNI 按
// 身份类型：普通 consumer-masque / ZT zt-masque，ALPN 只报 h2），
// 量握手耗时。不带客户端证书、不用身份私钥：边缘在 mTLS 之前就
// 出示自己的证书，够认端点了（peer 公钥比对见 warpMasqueCertOKFor）。
func warpProbeMasqueOne(ctx context.Context, endpoint string, timeout time.Duration, zeroTrust bool, peerDER []byte) (int, warpProbeStatus) {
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
	sni := warpMasqueSNI
	if zeroTrust {
		sni = warpZTMasqueSNI
	}
	tlsConf := &tls.Config{
		ServerName:         sni,
		NextProtos:         []string{"h2"},
		InsecureSkipVerify: true, // 自签证书，靠 warpMasqueCertOKFor 认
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
	if len(st.PeerCertificates) == 0 ||
		!warpMasqueCertOKFor(st.PeerCertificates[0], st.NegotiatedProtocol, zeroTrust, peerDER) {
		return 0, warpProbeBadReply
	}
	return int(time.Since(start).Milliseconds()), warpProbeAnswered
}

// warpMasqueProbeTargets 是探针候选来源，单测里换成本地假服务器。
var warpMasqueProbeTargets = func(id *warpIdentity) []string {
	return warpMasqueProbeCandidatesFor(id.Endpoint,
		warpMasqueSampleHostsFor(24, id.ZeroTrust), id.ZeroTrust)
}

// warpProbeMasqueEndpoints 服务器侧扫 MASQUE H2 endpoint：候选约
// 30 个（当前 endpoint + 官方/备用端口 + 24 个随机抽样，段与 SNI
// 按身份类型分流），并发 16、单次握手超时 2 秒。结果只是服务器
// 网络的参考（anycast 落点随客户端网络变），界面上要注明。
// 全灭时按身份类型给预设候选供手动点选。
func warpProbeMasqueEndpoints(ctx context.Context, id *warpIdentity) (*warpProbeOutcome, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	release, err := acquireWarpProbe(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	includeCurrent, _, _ := warpProbeCurrentCheck(ctx, id.Endpoint)
	out := &warpProbeOutcome{Candidates: warpMasquePresetsFor(id.ZeroTrust)}
	targets := warpMasqueProbeTargets(id)
	if !includeCurrent {
		kept := targets[:0]
		for _, ep := range targets {
			if ep != id.Endpoint {
				kept = append(kept, ep)
			}
		}
		targets = kept
	}
	// 身份的 peer 公钥（SPKI DER）用来比对探针证书；解不开就不比对、靠 CN。
	peerDER, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(id.PeerPublicKey))
	if _, err := x509.ParsePKIXPublicKey(peerDER); err != nil {
		peerDER = nil
	}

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
			ms, st := warpProbeMasqueOne(ctx, ep, 2*time.Second, id.ZeroTrust, peerDER)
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
	if !includeCurrent && id.Endpoint != "" {
		note := "当前 endpoint 是内网/环回或解析不了，已排除，只测优选候选"
		if out.Message != "" {
			out.Message = note + "；" + out.Message
		} else {
			out.Message = note
		}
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
	warpNoStore(w)
	nodes, err := warpList()
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(map[string]any{"nodes": nodes})
}

type warpGenReq struct {
	Name    string `json:"name"`
	Type    string `json:"type"` // wireguard（默认）/ masque
	License string `json:"license"`
}

// warpSaveNewIdentity 把新注册身份落盘（生成/ZT 新建共用）：
// 名字查重、id/时间补齐。落盘失败返回错误，调用方负责注销新身份。
// name 为空用默认名。返回落盘后的列表快照。
func warpSaveNewIdentity(id *warpIdentity, name, typ string) ([]warpPublic, error) {
	warpStoreMu.Lock()
	defer warpStoreMu.Unlock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		return nil, err
	}
	if name != "" {
		if warpNameTaken(s, name, "") {
			return nil, fmt.Errorf("已经有叫「%s」的 WARP 节点了，换个名字", name)
		}
		id.Name = name
	} else {
		id.Name = warpNextName(s, typ)
	}
	uid, err := warpUUID()
	if err != nil {
		return nil, fmt.Errorf("生成 id 失败：%v", err)
	}
	id.ID = uid
	id.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	s.Nodes = append(s.Nodes, id)
	if err := saveWarpStoreLocked(s); err != nil {
		return nil, err
	}
	return warpPublicList(s), nil
}

// warpRevokeIdentity 注销一条已保存身份（删除/regen/ZT 替换在
// 新身份落盘后调用）。不可注销返回明确标记，不假装成功。
func warpRevokeIdentity(ctx context.Context, id *warpIdentity) (revoked bool, revokeErr string) {
	if !id.revocable() {
		return false, "这条旧身份没存注销凭据，作废不了，旧链接仍可用"
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
	defer cancel()
	if err := warpRevoke(rctx, id); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// warpDiscardFresh 落盘失败时注销刚注册的新身份；注销也失败时
// 把链接随错误一起返回，用户还能手动保存，不至于身份两头丢。
func warpDiscardFresh(c *apiCtx, ctx context.Context, fresh *warpIdentity, saveErr error) {
	if fresh.Name == "" {
		fresh.Name = "WARP"
	}
	if fresh.revocable() {
		if err := warpCleanupDevice(ctx, fresh.APIHost, fresh.APIVersion,
			fresh.DeviceID, fresh.DeviceToken); err == nil {
			c.fail(http.StatusOK, "身份生成了但保存失败，刚注册的身份已注销：%v", saveErr)
			return
		}
	}
	// 注销不了：把节点（含链接）带回，前端弹窗显示截断预览+
	// 复制按钮，用户手动保存后还能用。
	writeJSON(c.w, http.StatusOK, map[string]any{
		"error": fmt.Sprintf("身份生成了但保存失败、注销也失败，链接已弹窗显示请点复制手动保存：%v", saveErr),
		"node":  fresh.public(),
	})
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
	warpNoStore(w)
	typ := strings.TrimSpace(req.Type)
	if typ == "" {
		typ = "wireguard"
	}
	if typ != "wireguard" && typ != "masque" {
		c.fail(http.StatusOK, "未知 WARP 类型 %q", typ)
		return
	}
	if err := validWarpNameInput(req.Name); err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	name := sanitizeWarpName(req.Name)
	release, ok := tryWarpOp(warpOpGenerate)
	if !ok {
		c.fail(http.StatusOK, "%s", warpOpBusyError(warpOpGenerate))
		return
	}
	defer release()
	// 注册前先确认存储可读、名字不重，免得注册完才发现存不下留孤儿。
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	if name != "" && warpNameTaken(s, name, "") {
		c.fail(http.StatusOK, "已经有叫「%s」的 WARP 节点了，换个名字", name)
		return
	}
	ctx, cancel := warpWorkCtx(r, 120*time.Second)
	defer cancel()
	id, bindErr, err := warpRegister(ctx, typ, strings.TrimSpace(req.License))
	if err != nil {
		recordOp("生成 WARP 节点", "", err)
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	nodes, err := warpSaveNewIdentity(id, name, typ)
	if err != nil {
		recordOp("生成 WARP 节点", name, err)
		warpDiscardFresh(c, ctx, id, err)
		return
	}
	recordOp("生成 WARP 节点", id.Name, bindErr)
	resp := map[string]any{"ok": true, "node": id.public(), "nodes": nodes}
	if bindErr != nil {
		resp["license_error"] = "license 绑定失败，身份按免费版保存（license 记录已保留，可在管理里补绑）：" + bindErr.Error()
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
	warpNoStore(w)
	release, ok := tryWarpOp(req.ID)
	if !ok {
		c.fail(http.StatusOK, "%s", warpOpBusyError(req.ID))
		return
	}
	defer release()
	// 锁内摘出+落盘，放锁后再网络注销：注销慢/失败不堵其他 WARP 接口，
	// 也不拦删除。per-id 锁保证注销期间没人对同一 id 做别的操作。
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	found := warpFindLocked(s, req.ID)
	if found == nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	removed := *found
	kept := make([]*warpIdentity, 0, len(s.Nodes)-1)
	ztLeft := 0
	for _, n := range s.Nodes {
		if n.ID != req.ID {
			kept = append(kept, n)
			if n.ZeroTrust {
				ztLeft++
			}
		}
	}
	s.Nodes = kept
	err = saveWarpStoreLocked(s)
	nodes := warpPublicList(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "删除保存失败：%v", err)
		return
	}
	ctx, cancel := warpWorkCtx(r, 30*time.Second)
	defer cancel()
	revoked, revokeErr := warpRevokeIdentity(ctx, &removed)
	if revokeErr != "" && removed.revocable() {
		recordOp("删除 WARP 节点注销", removed.Name, fmt.Errorf("%s", revokeErr))
	}
	recordOp("删除 WARP 节点", removed.Name, nil)
	resp := map[string]any{"ok": true, "revoked": revoked,
		"revocable": removed.revocable(), "nodes": nodes}
	if revokeErr != "" {
		resp["revoke_error"] = revokeErr
	}
	// 删掉最后一个 ZT 身份时提醒：saved 服务令牌还在，不会随身份删。
	if removed.ZeroTrust && ztLeft == 0 {
		if sv := loadWarpZTSaved(); sv != nil && sv.SecretEnc != "" {
			resp["message"] = "已保存的 ZeroTrust 服务令牌仍在面板里（不会随节点删除），不用了请在 ZeroTrust 注册弹窗里删除保存"
			resp["zt_saved_secret_remains"] = true
		}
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
	warpNoStore(w)
	ep := strings.TrimSpace(req.Endpoint)
	release, ok := tryWarpOp(req.ID)
	if !ok {
		c.fail(http.StatusOK, "%s", warpOpBusyError(req.ID))
		return
	}
	defer release()
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	n := warpFindLocked(s, req.ID)
	if n == nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	if err := validateWarpEndpoint(ep, n.ZeroTrust); err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	n.Endpoint = ep
	err = saveWarpStoreLocked(s)
	node := n.public()
	nodes := warpPublicList(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败：%v", err)
		return
	}
	recordOp("改 WARP endpoint", node.Name+" "+ep, nil)
	c.ok(map[string]any{"ok": true, "node": node, "nodes": nodes})
}

// handleWarpRegen 重新注册一个身份替换旧的（id 与名字不变，链接全换）。
// 顺序：先注册新身份并落盘，成功后才注销旧身份——注册/落盘失败时
// 旧身份原样保留、旧链接还能用。
func handleWarpRegen(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpIDReq
	if !c.decode(&req) {
		return
	}
	warpNoStore(w)
	release, ok := tryWarpOp(req.ID)
	if !ok {
		c.fail(http.StatusOK, "%s", warpOpBusyError(req.ID))
		return
	}
	defer release()
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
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
	typ := old.Type
	if typ == "" {
		typ = "wireguard"
	}
	ctx, cancel := warpWorkCtx(r, 120*time.Second)
	defer cancel()
	fresh, bindErr, err := warpRegister(ctx, typ, license)
	if err != nil {
		recordOp("重新生成 WARP 节点", old.Name, err)
		c.fail(http.StatusOK, "%s（旧身份没动，旧链接还能用）", err.Error())
		return
	}
	if bindErr != nil && license != "" {
		// 绑定失败保留 license 记录（warpRegister 已存 LicenseRetry），明示。
		fresh.License = license
		fresh.LicenseRetry = true
	}
	fresh.ID = old.ID
	fresh.Name = old.Name
	endpointNote := ""
	warpStoreMu.Lock()
	s, err = loadWarpStoreLocked()
	if err == nil {
		n := warpFindLocked(s, req.ID)
		if n == nil {
			err = fmt.Errorf("这个 WARP 节点不在了")
		} else {
			fresh.ID = n.ID
			fresh.Name = n.Name
			// endpoint 与身份无关（公共 anycast），手动改过/优选过的保留，
			// 但先校验与新身份类型匹配，串段就用新身份默认 endpoint，
			// 并在响应里说明丢弃了旧 endpoint。
			if warpEndpointMatchesIdentity(old.Endpoint, fresh.ZeroTrust) {
				fresh.Endpoint = old.Endpoint
			} else if old.Endpoint != "" {
				endpointNote = fmt.Sprintf("旧 endpoint %s 与新身份不匹配，已改用默认 endpoint %s",
					old.Endpoint, fresh.Endpoint)
			}
			fresh.Transport = old.Transport // 传输档位与身份无关，一并保留
			fresh.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
			*n = *fresh
			err = saveWarpStoreLocked(s)
		}
	}
	var nodes []warpPublic
	var node warpPublic
	if err == nil {
		nodes = warpPublicList(s)
		node = fresh.public()
	}
	warpStoreMu.Unlock()
	if err != nil {
		recordOp("重新生成 WARP 节点", old.Name, err)
		warpDiscardFresh(c, ctx, fresh, err)
		return
	}
	// 新身份已落盘，这才注销旧身份；结果如实带回。
	revoked, revokeErr := warpRevokeIdentity(ctx, old)
	if revokeErr != "" && old.revocable() {
		recordOp("重新生成 WARP 节点注销旧身份", old.Name, fmt.Errorf("%s", revokeErr))
	}
	recordOp("重新生成 WARP 节点", node.Name, bindErr)
	resp := map[string]any{"ok": true, "revoked": revoked,
		"revocable": old.revocable(), "node": node, "nodes": nodes}
	if revokeErr != "" {
		resp["revoke_error"] = revokeErr
	}
	if bindErr != nil {
		resp["license_error"] = "license 绑定失败，新身份按免费版保存（license 记录已保留，可在管理里补绑）：" + bindErr.Error()
	}
	if endpointNote != "" {
		resp["endpoint_note"] = endpointNote
	}
	c.ok(resp)
}

// handleWarpLicense 给现有身份补绑 WARP+ license：POST /api/warp/license
// {id, license}。响应口径与生成接口一致：ok + node + nodes，
// 绑定失败带 license_error（不算接口错误，前端据此提示并刷新列表）。
func handleWarpLicense(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpIDReq
	if !c.decode(&req) {
		return
	}
	warpNoStore(w)
	license := strings.TrimSpace(req.License)
	if license == "" {
		c.fail(http.StatusOK, "先填 license")
		return
	}
	release, ok := tryWarpOp(req.ID)
	if !ok {
		c.fail(http.StatusOK, "%s", warpOpBusyError(req.ID))
		return
	}
	defer release()
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	found := warpFindLocked(s, req.ID)
	var cur *warpIdentity
	if found != nil {
		cp := *found
		cur = &cp
	}
	warpStoreMu.Unlock()
	if cur == nil {
		c.fail(http.StatusOK, "这个 WARP 节点不在了")
		return
	}
	if cur.ZeroTrust {
		c.fail(http.StatusOK, "ZeroTrust 身份不能绑 WARP+ license")
		return
	}
	if !cur.revocable() {
		c.fail(http.StatusOK, "这条身份没存设备凭据（老身份），补绑不了 license，重新生成时填 license 即可")
		return
	}
	host := cur.APIHost
	if host == "" {
		host = warpAPIHosts[0]
		if warpAPIBase != "" {
			host = warpAPIBase
		}
	}
	version := cur.APIVersion
	if version == "" {
		version = warpAPIVersions[0]
	}
	ctx, cancel := warpWorkCtx(r, 30*time.Second)
	defer cancel()
	dev := &warpDevice{ID: cur.DeviceID, Token: cur.DeviceToken}
	acct, bindErr := warpBindLicense(ctx, host, version, dev, license)
	if bindErr != nil {
		recordOp("WARP 补绑 license", cur.Name, bindErr)
		// 补绑失败也落 LicenseRetry（与生成/regen 一致），
		// regen 时自动带上重试，不静默丢 license 记录。
		warpStoreMu.Lock()
		s, serr := loadWarpStoreLocked()
		if serr == nil {
			if n := warpFindLocked(s, req.ID); n != nil && n.DeviceID == cur.DeviceID {
				n.License = license
				n.LicenseRetry = true
				serr = saveWarpStoreLocked(s)
				if serr == nil {
					cur = n
				}
			}
		}
		warpStoreMu.Unlock()
		nodes, lerr := warpList()
		if lerr != nil {
			c.fail(http.StatusOK, "%s", lerr.Error())
			return
		}
		msg := "license 绑定失败（记录已保留，可重试补绑）：" + bindErr.Error()
		if serr != nil {
			msg += "；保留记录也保存失败：" + serr.Error()
		}
		c.ok(map[string]any{"ok": true, "node": cur.public(), "nodes": nodes,
			"license_error": msg})
		return
	}
	warpStoreMu.Lock()
	s, err = loadWarpStoreLocked()
	if err == nil {
		n := warpFindLocked(s, req.ID)
		if n == nil || n.DeviceID != cur.DeviceID {
			err = fmt.Errorf("这个 WARP 节点不在了或已被替换")
		} else {
			n.License = license
			n.LicenseRetry = false
			n.AccountType = acct
			err = saveWarpStoreLocked(s)
		}
	}
	var nodes []warpPublic
	var node warpPublic
	if err == nil {
		nodes = warpPublicList(s)
		node = warpFindLocked(s, req.ID).public()
	}
	warpStoreMu.Unlock()
	if err != nil {
		// 上游已绑上但本地没存下：明示，可再补绑同一 license 补记。
		recordOp("WARP 补绑 license", cur.Name, err)
		nodes, _ := warpList()
		c.ok(map[string]any{"ok": true, "node": cur.public(), "nodes": nodes,
			"license_error": fmt.Sprintf("license 已在 Cloudflare 绑上，但保存记录失败，再点一次补绑即可补记：%v", err)})
		return
	}
	recordOp("WARP 补绑 license", node.Name, nil)
	c.ok(map[string]any{"ok": true, "node": node, "nodes": nodes,
		"account_type": acct})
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
	warpNoStore(w)
	transport := strings.TrimSpace(req.Transport)
	if transport != "auto" && transport != "h3" && transport != "h2" {
		c.fail(http.StatusOK, "传输只能是 auto、h3 或 h2")
		return
	}
	release, ok := tryWarpOp(req.ID)
	if !ok {
		c.fail(http.StatusOK, "%s", warpOpBusyError(req.ID))
		return
	}
	defer release()
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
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
	err = saveWarpStoreLocked(s)
	node := n.public()
	nodes := warpPublicList(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败：%v", err)
		return
	}
	recordOp("改 MASQUE 传输", node.Name+" "+transport, nil)
	c.ok(map[string]any{"ok": true, "node": node, "nodes": nodes})
}

// handleWarpProbe 服务器侧 endpoint 优选（结果仅供参考）。
// 响应带 id，前端据此确认结果属于当前节点再渲染/应用。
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
	s, err := loadWarpStoreLocked()
	if err != nil {
		warpStoreMu.Unlock()
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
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
	if cp.Type == "masque" {
		outcome, err = warpProbeMasqueEndpoints(r.Context(), cp)
	} else {
		outcome, err = warpProbeEndpoints(r.Context(), cp)
	}
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(map[string]any{"ok": true, "id": req.ID, "results": outcome.Results,
		"candidates": outcome.Candidates, "message": outcome.Message,
		"stats": outcome.Stats})
}
