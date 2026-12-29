package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// 这里处理 sing-box-08.sh 建的入站：读写 /etc/sing-box/conf/{类型}-{编号}.json。
//
// 与脚本的分工保持不变：fanout 自己的 fanout-outbounds.json / fanout-route.json 不碰，
// 别的文件按脚本的约定原样读写。每次写盘都先 `sing-box check -C`，不过就回滚。

// nodeUser 是入站里的一个用户，字段跟 sing-box 的 users[] 对齐。
type nodeUser struct {
	Name     string `json:"name"`
	UUID     string `json:"uuid,omitempty"`
	Password string `json:"password,omitempty"`
	Username string `json:"username,omitempty"`
	Flow     string `json:"flow,omitempty"`
}

// masqueradeSpec 是 Hysteria2 伪装（masquerade）的面板表示，照 s-ui 的
// 设计：默认关（nil，入站配置里不写 masquerade 字段）；打开后四种类型，
// Type="" 是 Simple（配置里写裸字符串 URL），file/proxy/string 写对象
// 形式。不跟证书域名联动、不校验填的内容与证书是否一致，用户填什么写什么。
type masqueradeSpec struct {
	Type        string              `json:"type"` // "" = Simple；file / proxy / string
	URL         string              `json:"url,omitempty"`
	Directory   string              `json:"directory,omitempty"`
	RewriteHost bool                `json:"rewrite_host,omitempty"`
	StatusCode  int                 `json:"status_code,omitempty"`
	Content     string              `json:"content,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
}

// UnmarshalJSON 接受两种传法：对象形式（新界面）和裸字符串 URL
// （v1.7.11 的旧传法，按 Simple 处理）。
func (m *masqueradeSpec) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		m.Type = ""
		m.URL = strings.TrimSpace(s)
		return nil
	}
	type alias masqueradeSpec
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*m = masqueradeSpec(a)
	m.Type = strings.TrimSpace(m.Type)
	m.URL = strings.TrimSpace(m.URL)
	m.Directory = strings.TrimSpace(m.Directory)
	return nil
}

// validate 按 sing-box 核心的接受范围校验（字符串只认 file/http/https
// 三种 scheme，对象只认 file/proxy/string 三种 type），免得写进配置
// 后 sing-box check 才报错、错误信息还看不懂。
func (m *masqueradeSpec) validate() error {
	if m == nil {
		return nil
	}
	switch m.Type {
	case "":
		if m.URL == "" {
			return fmt.Errorf("伪装站点 URL 不能空（不想开伪装就关掉开关）")
		}
		u, err := url.Parse(m.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "file") {
			return fmt.Errorf("伪装站点 URL 只支持 http://、https://、file://")
		}
	case "file":
		if m.Directory == "" {
			return fmt.Errorf("伪装站点目录不能空")
		}
	case "proxy":
		u, err := url.Parse(m.URL)
		if m.URL == "" || err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("伪装反向代理目标要是 http:// 或 https:// 地址")
		}
	case "string":
		if m.StatusCode != 0 && (m.StatusCode < 100 || m.StatusCode > 599) {
			return fmt.Errorf("伪装固定响应状态码要在 100-599 之间")
		}
	default:
		return fmt.Errorf("不支持的伪装类型 %q", m.Type)
	}
	return nil
}

// inboundValue 是写进 sing-box 入站配置的形态：Simple 写裸字符串，
// 其余写对象（与 s-ui 写入形态一致，核心原样接受）。
func (m *masqueradeSpec) inboundValue() any {
	switch m.Type {
	case "file":
		return map[string]any{"type": "file", "directory": m.Directory}
	case "proxy":
		out := map[string]any{"type": "proxy", "url": m.URL}
		if m.RewriteHost {
			out["rewrite_host"] = true
		}
		return out
	case "string":
		out := map[string]any{"type": "string", "content": m.Content}
		if m.StatusCode != 0 {
			out["status_code"] = m.StatusCode
		}
		if len(m.Headers) > 0 {
			out["headers"] = m.Headers
		}
		return out
	default:
		return m.URL
	}
}

// parseMasqueradeValue 把入站配置里的 masquerade（字符串或对象）读回
// 面板表示，界面按形态回显为已开启的对应类型。没有/空 = 未开启（nil）。
func parseMasqueradeValue(v any) *masqueradeSpec {
	switch t := v.(type) {
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		return &masqueradeSpec{URL: strings.TrimSpace(t)}
	case map[string]any:
		m := &masqueradeSpec{
			Type:        str(t["type"]),
			URL:         str(t["url"]),
			Directory:   str(t["directory"]),
			RewriteHost: t["rewrite_host"] == true,
			StatusCode:  num(t["status_code"]),
			Content:     str(t["content"]),
		}
		if h := obj(t["headers"]); h != nil {
			m.Headers = map[string][]string{}
			for k, val := range h {
				if vs := strList(val); len(vs) > 0 {
					m.Headers[k] = vs
				} else if s := str(val); s != "" {
					m.Headers[k] = []string{s}
				}
			}
			if len(m.Headers) == 0 {
				m.Headers = nil
			}
		}
		return m
	}
	return nil
}

// parseMasqueradeOption 解析 /api/nodes/options 的 masquerade 字段：
// 没传 = 不动；null / 空字符串 = 关闭（删字段）；字符串 = Simple；
// 对象 = 对应类型。返回 (是否传了, 规格或 nil=关闭, 错误)。
func parseMasqueradeOption(raw json.RawMessage) (bool, *masqueradeSpec, error) {
	if len(raw) == 0 {
		return false, nil, nil
	}
	if string(raw) == "null" {
		return true, nil, nil
	}
	var m masqueradeSpec
	if err := json.Unmarshal(raw, &m); err != nil {
		return true, nil, fmt.Errorf("masquerade 格式不对")
	}
	if m.Type == "" && m.URL == "" {
		return true, nil, nil // 旧传法空字符串 = 关闭
	}
	if err := m.validate(); err != nil {
		return true, nil, err
	}
	return true, &m, nil
}

// node 是配置目录里的一个入站（脚本一个文件一条入站）。
type node struct {
	File     string     `json:"file"`     // vless-reality-1.json
	Kind     string     `json:"kind"`     // 文件名里的类型，如 vless-reality
	Number   int        `json:"number"`   // 文件名里的编号
	Tag      string     `json:"tag"`      // 入站 tag
	Protocol string     `json:"protocol"` // sing-box type：vless / hysteria2 / ...
	Port     int        `json:"port"`
	Listen   string     `json:"listen"`
	Users    []nodeUser `json:"users"`

	Transport string `json:"transport,omitempty"` // ws / http / grpc / xhttp
	Path      string `json:"path,omitempty"`
	Host      string `json:"host,omitempty"`
	TLS       bool   `json:"tls"`
	Reality   bool   `json:"reality"`
	SelfSteal bool   `json:"self_steal,omitempty"` // Reality 偷自己（handshake 指本机伪装站）
	// SNI 分流时入站只听回环 Port，对外/链接端口是 PublicPort（443）。
	PublicPort    int    `json:"public_port,omitempty"`
	SelfStealMode string `json:"self_steal_mode,omitempty"` // direct / sni
	EncOn         bool   `json:"enc_on"`                    // VLESS 入站开了加密（decryption 字段在）
	encKey        string `json:"-"`                         // 客户端 encryption 密钥，由 decryption 推导，只放内存
	SNI           string `json:"sni,omitempty"`
	Handshake     string `json:"handshake,omitempty"`
	CertPath      string `json:"cert_path,omitempty"`
	KeyPath       string `json:"key_path,omitempty"`
	Method        string `json:"method,omitempty"`
	Psk           string `json:"psk,omitempty"`           // Snell：顶层共享密钥（没有 users 数组）
	SnellMode     string `json:"snell_mode,omitempty"`    // Snell v6：default / unshaped / unsafe-raw
	WGSubnet      string `json:"wg_subnet,omitempty"`     // WireGuard：隧道网段，如 10.66.66.0/24
	WGMTU         int    `json:"wg_mtu,omitempty"`        // WireGuard：MTU
	WGServerPub   string `json:"wg_server_pub,omitempty"` // WireGuard：服务端公钥（私钥只在配置里，不下发）

	// 协议可选参数（v1.7.11 放开编辑；没设时为零值，界面按默认值显示）
	Congestion     string          `json:"congestion,omitempty"`       // TUIC：cubic / new_reno / bbr
	Masquerade     *masqueradeSpec `json:"masquerade,omitempty"`       // Hysteria2 伪装（默认关，nil = 未开启）
	BBRProfile     string          `json:"bbr_profile,omitempty"`      // Hysteria2：standard / aggressive / conservative
	UpMbps         int             `json:"up_mbps,omitempty"`          // Hysteria2 上行带宽（0 = 不限）
	DownMbps       int             `json:"down_mbps,omitempty"`        // Hysteria2 下行带宽（0 = 不限）
	IgnoreClientBW bool            `json:"ignore_client_bw,omitempty"` // Hysteria2 忽略客户端带宽
	FallbackServer string          `json:"fallback_server,omitempty"`  // Trojan fallback 地址
	FallbackPort   int             `json:"fallback_port,omitempty"`    // Trojan fallback 端口

	// 节点元数据（建节点时填的扩展项，存在配置目录外的 node-meta/*.json，见 nodes_meta.go）
	CustomRemark       string   `json:"custom_remark,omitempty"`     // 自定义备注（链接 / 卡片显示，空则用默认）
	ExternalHost       string   `json:"external_host,omitempty"`     // 链接 / 原生配置对外地址（中转 / CDN）
	ExternalPort       int      `json:"external_port,omitempty"`     // 链接 / 原生配置对外端口
	TransportHost      string   `json:"transport_host,omitempty"`    // 传输 Host 头（WS 入站配置里放不下，链接用）
	TransportService   string   `json:"service_name,omitempty"`      // gRPC service_name（链接用）
	TransportMode      string   `json:"xhttp_mode,omitempty"`        // XHTTP mode（链接用）
	TFO                bool     `json:"tcp_fast_open,omitempty"`     // 入站开了 tcp_fast_open
	RealityFP          string   `json:"reality_fp,omitempty"`        // Reality 链接 uTLS 指纹
	RealityPub         string   `json:"reality_pub,omitempty"`       // Reality 公钥（由私钥推导，展示 / 校验用）
	RealityShortIDs    []string `json:"reality_short_ids,omitempty"` // Reality short_id 列表
	RealityMaxTimeDiff string   `json:"reality_max_time_diff,omitempty"`
	DisableSNI         bool     `json:"disable_sni,omitempty"`
	AllowInsecure      bool     `json:"allow_insecure,omitempty"`
	ECHEnabled         bool     `json:"ech,omitempty"`
	ECHConfigPEM       string   `json:"ech_config,omitempty"`
	ALPN               []string `json:"alpn,omitempty"`
	Sniff              bool     `json:"sniff,omitempty"`
	BoundOutbound      string   `json:"bound_outbound,omitempty"`

	// 证书绑定（节点入站管理“添加证书”用，见 nodes_cert.go）
	CertDomain      string `json:"cert_domain"`                 // 当前绑的证书域名；自签时为 "自签证书"；无证书时 ""
	CertKind        string `json:"cert_kind"`                   // self / domain / ip；无证书时 ""
	CertEligible    bool   `json:"cert_eligible"`               // 能不能换证书
	CertSHA256      string `json:"cert_sha256,omitempty"`       // 自签证书：整证 SHA-256 小写 hex
	CertSHA256Colon string `json:"cert_sha256_colon,omitempty"` // 自签证书：整证 SHA-256 大写冒号
	CertPinSHA256   string `json:"cert_pin_sha256,omitempty"`   // 自签证书：pinSHA256（冒号 %3A）
	CertSPKISHA256  string `json:"cert_spki_sha256,omitempty"`  // 自签证书：SPKI Base64 SHA-256

	// 运行态，读取时现查
	Quick         bool     `json:"quick"`                    // 临时隧道专用入站
	QuickUnit     string   `json:"quick_unit"`               // cf-quick-… 服务名
	QuickOn       bool     `json:"quick_on"`                 // 隧道进程是否在跑
	QuickDomain   string   `json:"quick_domain"`             // 当前 trycloudflare 域名
	QuickLastFail string   `json:"quick_last_fail"`          // 最后一次启动失败的原因（.lastfail）；没有为空
	CDNDomains    []string `json:"cdn_domains"`              // CDN 链接行（备注见 isCDNRemark）的域名
	IPLimit       int      `json:"ip_limit,omitempty"`       // 节点总 IP 上限（全节点合计），0 = 不限
	IPLimitBlock  string   `json:"ip_limit_block,omitempty"` // 不能设 IP 限制的原因，空 = 可以设
	IPLimitWarn   string   `json:"ip_limit_warn,omitempty"`  // 能设但有风险的警告（旧内核 XFF 可伪造），空 = 无
	ConnIPLimit   bool     `json:"conn_ip_limit,omitempty"`  // 内核支持连接时拒绝（false = 3 秒轮询踢兜底）
	TrustedRules  bool     `json:"trusted_rules,omitempty"`  // 内核支持三家 CDN 节点层规则（trusted_source_rules）
	// 连接限制（中国省份白名单，见 node_province.go）
	AllowedProvinces   []string        `json:"allowed_provinces,omitempty"`    // 允许的中国省份简称，空 = 不限
	ProvinceLimitBlock string          `json:"province_limit_block,omitempty"` // 不能设连接限制的原因，空 = 可以设
	ProvinceLimitWarn  string          `json:"province_limit_warn,omitempty"`  // 存量省份限制不生效/只剩轮询的警告，空 = 无
	PortOK             map[string]bool `json:"port_ok"`                        // tcp/udp 是否已放行
	HopOn              bool            `json:"hop_on"`
	HopRange           string          `json:"hop_range,omitempty"` // 端口跳跃区间 min-max
	ObfsOn             bool            `json:"obfs_on"`
	ObfsType           string          `json:"obfs_type,omitempty"` // salamander / gecko
	ObfsServerMin      int             `json:"obfs_server_min,omitempty"`
	ObfsServerMax      int             `json:"obfs_server_max,omitempty"`
	ObfsClientMin      int             `json:"obfs_client_min,omitempty"`
	ObfsClientMax      int             `json:"obfs_client_max,omitempty"`
	Remark             string          `json:"remark,omitempty"`
	Links              []string        `json:"links,omitempty"`
}

// nodeRemarkEmoji 是链接备注前的国旗。取不到国家时用地球，
// 脚本 generate_vars 的做法一样。单测里可以固定成空串。
var nodeRemarkEmoji = "🌐"

// nodeKinds 是脚本支持的 14 种普通入站，顺序与选项 9 的菜单一致；
// 后面是 v1.5.17 组合式添加入站新增的类型（只在面板里建，脚本菜单没有）。
var nodeKinds = []string{
	"vless-reality", "hysteria2", "tuic", "http-reality", "grpc-reality",
	"anytls", "socks5", "xhttp-reality", "vless-xhttp", "xhttp-udp-tls",
	"vless-tcp-tls", "naiveproxy", "vmess-ws", "vless-ws",
	"vless-tcp", "vless-http", "vless-http-tls", "vless-grpc", "vless-grpc-tls",
	"vless-quic-tls", "vless-httpupgrade", "vless-httpupgrade-tls",
	"vmess-tcp", "vmess-tcp-tls", "vmess-http", "vmess-http-tls",
	"vmess-grpc", "vmess-grpc-tls", "vmess-quic-tls",
	"vmess-httpupgrade", "vmess-httpupgrade-tls", "vmess-xhttp",
	"trojan-tcp", "trojan-tcp-tls", "trojan-reality", "trojan-ws",
	"trojan-http", "trojan-http-tls", "trojan-grpc", "trojan-grpc-tls",
	"trojan-quic-tls", "trojan-httpupgrade", "trojan-httpupgrade-tls", "trojan-xhttp",
	"shadowsocks", "shadowtls", "snell",
	// v1.7.11 补齐的类型
	"http-proxy", "mixed",
	"trojan-http-reality", "trojan-grpc-reality", "trojan-xhttp-reality",
	// WireGuard 入站（endpoint，见 wireguard.go）
	"wireguard",
}

// nodeKindInfo 描述一种入站：文件前缀、tag 前缀、协议、默认自签证书。
type nodeKindInfo struct {
	Kind     string // 菜单里的类型（也是文件名前缀）
	TagBase  string // tag 前缀
	UserBase string // 默认用户名前缀
	Proto    string // sing-box type
	Net      string // tcp / udp
	TLS      string // none / self / domain / optional
}

var nodeKindInfos = map[string]nodeKindInfo{
	"vless-reality": {"vless-reality", "vless-reality", "vless-reality-user", "vless", "tcp", "reality"},
	"hysteria2":     {"hysteria2", "hysteria2", "hysteria2-user", "hysteria2", "udp", "self"},
	"tuic":          {"tuic", "tuic", "tuic-user", "tuic", "udp", "self"},
	"http-reality":  {"http-reality", "http-reality", "http-reality-user", "vless", "tcp", "reality"},
	"grpc-reality":  {"grpc-reality", "grpc-reality", "grpc-reality-user", "vless", "tcp", "reality"},
	"anytls":        {"anytls", "anytls", "anytls-user", "anytls", "tcp", "self"},
	"socks5":        {"socks5", "socks", "socks", "socks", "tcp", "none"},
	"xhttp-reality": {"xhttp-reality", "xhttp-reality", "xhttp-reality-user", "vless", "tcp", "reality"},
	"vless-xhttp":   {"vless-xhttp", "vless-xhttp", "vless-xhttp-user", "vless", "tcp", "optional"},
	"xhttp-udp-tls": {"xhttp-udp-tls", "vless-xhttp-udptls", "vless-xhttp-udptls-user", "vless", "tcp", "domain"},
	"vless-tcp-tls": {"vless-tcp-tls", "vless-tcp-tls", "vless-tcp-tls-user", "vless", "tcp", "self"},
	"naiveproxy":    {"naiveproxy", "naive", "naive-user", "naive", "tcp", "domain"},
	"vmess-ws":      {"vmess-ws", "vmess-ws", "vmess-ws-user", "vmess", "tcp", "optional"},
	"vless-ws":      {"vless-ws", "vless-ws", "vless-ws-user", "vless", "tcp", "optional"},
	// v1.5.17 组合式添加入站新增的类型
	"vless-tcp":              {"vless-tcp", "vless-tcp", "vless-tcp-user", "vless", "tcp", "none"},
	"vless-http":             {"vless-http", "vless-http", "vless-http-user", "vless", "tcp", "none"},
	"vless-http-tls":         {"vless-http-tls", "vless-http-tls", "vless-http-tls-user", "vless", "tcp", "domain"},
	"vless-grpc":             {"vless-grpc", "vless-grpc", "vless-grpc-user", "vless", "tcp", "none"},
	"vless-grpc-tls":         {"vless-grpc-tls", "vless-grpc-tls", "vless-grpc-tls-user", "vless", "tcp", "domain"},
	"vless-quic-tls":         {"vless-quic-tls", "vless-quic-tls", "vless-quic-tls-user", "vless", "udp", "domain"},
	"vless-httpupgrade":      {"vless-httpupgrade", "vless-httpupgrade", "vless-httpupgrade-user", "vless", "tcp", "none"},
	"vless-httpupgrade-tls":  {"vless-httpupgrade-tls", "vless-httpupgrade-tls", "vless-httpupgrade-tls-user", "vless", "tcp", "domain"},
	"vmess-tcp":              {"vmess-tcp", "vmess-tcp", "vmess-tcp-user", "vmess", "tcp", "none"},
	"vmess-tcp-tls":          {"vmess-tcp-tls", "vmess-tcp-tls", "vmess-tcp-tls-user", "vmess", "tcp", "domain"},
	"vmess-http":             {"vmess-http", "vmess-http", "vmess-http-user", "vmess", "tcp", "none"},
	"vmess-http-tls":         {"vmess-http-tls", "vmess-http-tls", "vmess-http-tls-user", "vmess", "tcp", "domain"},
	"vmess-grpc":             {"vmess-grpc", "vmess-grpc", "vmess-grpc-user", "vmess", "tcp", "none"},
	"vmess-grpc-tls":         {"vmess-grpc-tls", "vmess-grpc-tls", "vmess-grpc-tls-user", "vmess", "tcp", "domain"},
	"vmess-quic-tls":         {"vmess-quic-tls", "vmess-quic-tls", "vmess-quic-tls-user", "vmess", "udp", "domain"},
	"vmess-httpupgrade":      {"vmess-httpupgrade", "vmess-httpupgrade", "vmess-httpupgrade-user", "vmess", "tcp", "none"},
	"vmess-httpupgrade-tls":  {"vmess-httpupgrade-tls", "vmess-httpupgrade-tls", "vmess-httpupgrade-tls-user", "vmess", "tcp", "domain"},
	"vmess-xhttp":            {"vmess-xhttp", "vmess-xhttp", "vmess-xhttp-user", "vmess", "tcp", "optional"},
	"trojan-tcp":             {"trojan-tcp", "trojan-tcp", "trojan-tcp-user", "trojan", "tcp", "none"},
	"trojan-tcp-tls":         {"trojan-tcp-tls", "trojan-tcp-tls", "trojan-tcp-tls-user", "trojan", "tcp", "domain"},
	"trojan-reality":         {"trojan-reality", "trojan-reality", "trojan-reality-user", "trojan", "tcp", "reality"},
	"trojan-ws":              {"trojan-ws", "trojan-ws", "trojan-ws-user", "trojan", "tcp", "optional"},
	"trojan-http":            {"trojan-http", "trojan-http", "trojan-http-user", "trojan", "tcp", "none"},
	"trojan-http-tls":        {"trojan-http-tls", "trojan-http-tls", "trojan-http-tls-user", "trojan", "tcp", "domain"},
	"trojan-grpc":            {"trojan-grpc", "trojan-grpc", "trojan-grpc-user", "trojan", "tcp", "none"},
	"trojan-grpc-tls":        {"trojan-grpc-tls", "trojan-grpc-tls", "trojan-grpc-tls-user", "trojan", "tcp", "domain"},
	"trojan-quic-tls":        {"trojan-quic-tls", "trojan-quic-tls", "trojan-quic-tls-user", "trojan", "udp", "domain"},
	"trojan-httpupgrade":     {"trojan-httpupgrade", "trojan-httpupgrade", "trojan-httpupgrade-user", "trojan", "tcp", "none"},
	"trojan-httpupgrade-tls": {"trojan-httpupgrade-tls", "trojan-httpupgrade-tls", "trojan-httpupgrade-tls-user", "trojan", "tcp", "domain"},
	"trojan-xhttp":           {"trojan-xhttp", "trojan-xhttp", "trojan-xhttp-user", "trojan", "tcp", "optional"},
	"shadowsocks":            {"shadowsocks", "shadowsocks", "shadowsocks-user", "shadowsocks", "tcp", "none"},
	"shadowtls":              {"shadowtls", "shadowtls", "shadowtls-user", "shadowtls", "tcp", "none"},
	// Snell 只做 v6：没有 users 数组，psk 是顶层共享密钥。
	"snell": {"snell", "snell", "snell-user", "snell", "tcp", "none"},
	// v1.7.11 补齐：HTTP 代理 / Mixed 可选 TLS（域名证书）；Trojan Reality 三传输。
	"http-proxy":           {"http-proxy", "http", "http-user", "http", "tcp", "optional"},
	"mixed":                {"mixed", "mixed", "mixed-user", "mixed", "tcp", "optional"},
	"trojan-http-reality":  {"trojan-http-reality", "trojan-http-reality", "trojan-http-reality-user", "trojan", "tcp", "reality"},
	"trojan-grpc-reality":  {"trojan-grpc-reality", "trojan-grpc-reality", "trojan-grpc-reality-user", "trojan", "tcp", "reality"},
	"trojan-xhttp-reality": {"trojan-xhttp-reality", "trojan-xhttp-reality", "trojan-xhttp-reality-user", "trojan", "tcp", "reality"},
	// WireGuard：endpoint 入站，UDP，用户即 peer（见 wireguard.go）
	"wireguard": {"wireguard", "wireguard", "wireguard-user", "wireguard", "udp", "none"},
}

// knownNodeFile 判断文件名是不是脚本会建的入站文件（config.json 等不算）。
func knownNodeFile(name string) bool {
	if !validNodeFile(name) {
		return false
	}
	kind, _, ok := splitNodeFile(name)
	if !ok {
		return false
	}
	if _, ok := nodeKindInfos[kind]; ok {
		return true
	}
	// trojan-ws 之类历史类型也允许管理，只要不是 fanout / 脚本的公共文件
	switch kind {
	case "trojan-ws", "ss", "shadowsocks", "vmess", "vless":
		return true
	}
	return false
}

// listNodes 列出配置目录里脚本建的入站，附上端口放行、临时隧道、CDN 等运行态。
func listNodes() ([]*node, error) {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []*node{}, nil
		}
		return nil, fmt.Errorf("读取配置目录失败: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || isManagedFile(e.Name()) {
			continue
		}
		if !knownNodeFile(e.Name()) {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	out := make([]*node, 0, len(names))
	for _, name := range names {
		doc, err := readNodeDoc(name)
		if err != nil {
			continue
		}
		n := describeNode(name, doc)
		if n == nil {
			continue
		}
		out = append(out, n)
	}
	fillNodeRuntime(out)
	return out, nil
}

// errNodeGone 是“入站文件不存在”的哨兵：切换删掉旧文件后，旧弹窗/旧列表
// 再对旧文件发任何操作都会走到这里。界面上只显示人话，不许把裸的
// open /etc/sing-box/conf/…: no such file or directory 抛给用户
// （v1.5.29 图 2 的报错就是这么漏出去的）。
var errNodeGone = errors.New("不存在，可能已被删除或切换过")

// isNodeGoneErr 判断错误是不是“入站文件不存在”。
func isNodeGoneErr(err error) bool {
	return err != nil && errors.Is(err, errNodeGone)
}

// readNodeDoc 读一个入站文件；文件名先过校验，挡住 ../。
func readNodeDoc(file string) (map[string]any, error) {
	if !validNodeFile(file) {
		return nil, fmt.Errorf("非法配置文件名 %q", file)
	}
	lp := panelPaths()
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, file))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("入站 %s %w", file, errNodeGone)
		}
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(blob, &doc); err != nil {
		return nil, fmt.Errorf("%s 解析失败: %w", file, err)
	}
	return doc, nil
}

// userDisplayName 取用户在面板里的名字：配置里的 name，没有就回落到
// username。socks5 / naive 的用户结构没有 name 字段，登录账号就是
// username，显示名、限速键、轮换/删除匹配都用它（限速的 auth_user
// 匹配的也是登录账号，去掉 name 后限速反而能真正生效）。
func userDisplayName(m map[string]any) string {
	if s := str(m["name"]); s != "" {
		return s
	}
	return str(m["username"])
}

// describeNode 把入站 JSON 摊平成界面用的结构。
func describeNode(file string, doc map[string]any) *node {
	if isWGDoc(doc) {
		return describeWGNode(file, doc)
	}
	ib := firstInbound(doc)
	if ib == nil {
		return nil
	}
	kind, number, _ := splitNodeFile(file)
	n := &node{
		File:     file,
		Kind:     kind,
		Number:   number,
		Tag:      str(ib["tag"]),
		Protocol: str(ib["type"]),
		Port:     num(ib["listen_port"]),
		Listen:   str(ib["listen"]),
		Method:   str(ib["method"]),
		PortOK:   map[string]bool{},
	}
	for _, u := range inboundUserMaps(ib) {
		nu := nodeUser{
			Name:     userDisplayName(u),
			UUID:     str(u["uuid"]),
			Password: str(u["password"]),
			Username: str(u["username"]),
			Flow:     str(u["flow"]),
		}
		if nu.Name == "" && nu.UUID == "" && nu.Password == "" {
			continue
		}
		n.Users = append(n.Users, nu)
	}
	// Snell 入站没有 users 数组：psk 是顶层共享密钥，界面上合成一个用户
	// （名字按 UserBase+编号），换凭据 / 链接都走这个合成用户。
	if n.Protocol == "snell" {
		n.Psk = str(ib["psk"])
		n.SnellMode = str(ib["mode"])
		if n.Psk != "" {
			n.Users = []nodeUser{{Name: fmt.Sprintf("%s%d", nodeKindInfos["snell"].UserBase, number), Password: n.Psk}}
		}
	}
	// SS 单用户方法（none / 2022-chacha）没有 users 数组：合成一个用户
	// （名字按 UserBase+编号，凭据为顶层 password），与 Snell 同款。
	if n.Protocol == "shadowsocks" && ssSingleUserMethod(n.Method) && len(n.Users) == 0 {
		if pw := str(ib["password"]); pw != "" {
			n.Users = []nodeUser{{Name: fmt.Sprintf("%s%d", nodeKindInfos["shadowsocks"].UserBase, number), Password: pw}}
		}
	}
	// 协议可选参数（v1.7.11）：界面编辑与链接生成都要读当前值。
	n.Congestion = str(ib["congestion_control"])
	n.Masquerade = parseMasqueradeValue(ib["masquerade"])
	n.BBRProfile = str(ib["bbr_profile"])
	n.UpMbps = num(ib["up_mbps"])
	n.DownMbps = num(ib["down_mbps"])
	n.IgnoreClientBW = ib["ignore_client_bandwidth"] == true
	if fb := obj(ib["fallback"]); fb != nil {
		n.FallbackServer = str(fb["server"])
		n.FallbackPort = num(fb["server_port"])
	}
	if tr := obj(ib["transport"]); tr != nil {
		n.Transport = str(tr["type"])
		n.Path = str(tr["path"])
		n.Host = str(tr["host"])
		if n.Host == "" {
			if h := strList(tr["host"]); len(h) > 0 {
				n.Host = h[0]
			}
		}
		if n.Host == "" {
			if h := obj(tr["headers"]); h != nil {
				if v := strList(h["Host"]); len(v) > 0 {
					n.Host = v[0]
				}
			}
		}
		n.TransportService = str(tr["service_name"])
		n.TransportMode = str(tr["mode"])
	}
	n.TFO = ib["tcp_fast_open"] == true
	// VLESS 加密：decryption 在就表示开了，客户端密钥从它推导出来。
	// 推导失败（手改的陌生格式）时只标记开启，链接保持 encryption=none。
	if dec := str(ib["decryption"]); dec != "" && dec != "none" {
		n.EncOn = true
		n.encKey, _ = encClientKeyFromDecryption(dec)
		if n.encKey == "" {
			// 推导不出来（脚本生成的陌生格式）：用脚本存的客户端密钥标记
			n.encKey = readEncMarker(file, dec)
		}
	}
	if tls := obj(ib["tls"]); tls != nil && tls["enabled"] == true {
		n.TLS = true
		n.SNI = str(tls["server_name"])
		n.CertPath = str(tls["certificate_path"])
		n.KeyPath = str(tls["key_path"])
		n.ALPN = strList(tls["alpn"])
		if r := obj(tls["reality"]); r != nil && r["enabled"] == true {
			n.Reality = true
			if hs := obj(r["handshake"]); hs != nil {
				n.Handshake = str(hs["server"])
				// handshake 指本机 = 偷自己伪装站（v1.7.38）
				n.SelfSteal = n.Handshake == "127.0.0.1"
			}
			if n.SNI == "" {
				n.SNI = n.Handshake
			}
			n.RealityShortIDs = strList(r["short_id"])
			n.RealityMaxTimeDiff = str(r["max_time_difference"])
			if priv := str(r["private_key"]); priv != "" {
				n.RealityPub, _ = realityPublicKey(priv)
			}
		}
		if e := obj(tls["ech"]); e != nil && e["enabled"] == true {
			n.ECHEnabled = true
		}
	}
	if n.SelfSteal {
		// SNI 分流的入站只听回环后端端口，对外仍是 443；直连的
		// 对外端口就是监听端口。状态里记的 RealityPort 对上才算分流，
		// 免得把手改的回环入站误认成 443 节点。
		st := loadSelfStealState()
		if (n.Listen == "127.0.0.1" || n.Listen == "::1") &&
			st.RealityPort > 0 && n.Port == st.RealityPort &&
			(st.Domain == "" || n.SNI == st.Domain) {
			n.PublicPort = 443
			n.SelfStealMode = selfStealModeSNI
		} else if n.Port == 443 {
			n.SelfStealMode = selfStealModeDirect
		}
	}
	// ShadowTLS 的握手域名在入站顶层 handshake 节里（不是 tls 里）。
	if n.Handshake == "" {
		if hs := obj(ib["handshake"]); hs != nil {
			n.Handshake = str(hs["server"])
		}
	}
	// 建节点时填的扩展项（备注、外部地址、Reality 指纹、ECH、嗅探、绑定出站）。
	meta := loadNodeMeta(file)
	n.CustomRemark = meta.Remark
	n.ExternalHost = meta.ExternalHost
	n.ExternalPort = meta.ExternalPort
	if meta.TransportHost != "" {
		n.Host = meta.TransportHost
	}
	if meta.TransportHost != "" {
		n.TransportHost = meta.TransportHost
	} else {
		n.TransportHost = n.Host
	}
	n.RealityFP = meta.RealityFP
	n.DisableSNI = meta.DisableSNI
	n.AllowInsecure = meta.AllowInsecure
	if meta.ECH {
		n.ECHEnabled = true
	}
	n.ECHConfigPEM = meta.ECHConfigPEM
	n.Sniff = meta.Sniff
	n.BoundOutbound = meta.BoundOutbound
	n.Remark = nodeRemark(n)
	return n
}

func realityFPOf(n *node) string {
	if n != nil {
		if fp := strings.ToLower(strings.TrimSpace(n.RealityFP)); fp != "" {
			return fp
		}
	}
	return "firefox"
}

func nodeServiceName(n *node) string {
	if n != nil {
		if s := strings.TrimSpace(n.TransportService); s != "" {
			return s
		}
	}
	return "grpc"
}

func nodeXHTTPMode(n *node) string {
	if n != nil {
		if s := strings.TrimSpace(n.TransportMode); s != "" {
			return s
		}
	}
	return "auto"
}

func nodeRemark(n *node) string {
	if n.CustomRemark != "" {
		return n.CustomRemark
	}
	switch {
	case n.Reality:
		return n.SNI
	case n.TLS && n.SNI != "":
		return n.SNI
	}
	return ""
}

// fillNodeRuntime 补上运行态：端口放行、临时隧道、CDN、hy2 跳跃/混淆。
func fillNodeRuntime(nodes []*node) {
	lp := panelPaths()
	chain := nftChain("inet filter script_input")
	corrected := false
	// configMigrated：有入站配置被迁移过（Snell psk / socks5-naive name），
	// 循环结束要 reload 一次 sing-box 让新配置生效。
	configMigrated := false
	for _, n := range nodes {
		if n.Port > 0 {
			// SNI 分流入站只听回环，放行看对外 443，不看后端端口。
			fwPort := n.Port
			if n.PublicPort > 0 {
				fwPort = n.PublicPort
			}
			n.PortOK["tcp"] = nftPortOpen(chain, fwPort, "tcp")
			n.PortOK["udp"] = nftPortOpen(chain, fwPort, "udp")
		}
		unit := quickUnitForNode(n)
		n.QuickUnit = unit
		dom, on, exists := quickTunnelState(unit)
		n.QuickOn = on
		n.QuickDomain = dom
		// 专用临时隧道：脚本的标记文件为准；老安装没有标记时看「只听 127.0.0.1 且有隧道服务」
		if pathExists(filepath.Join(lp.QuickDir, fmt.Sprintf("%s-%d.dedicated", n.Kind, n.Number))) ||
			(exists && n.Listen == "127.0.0.1") {
			n.Quick = true
		}
		if n.Quick {
			n.QuickLastFail = quickReadFail(unit)
			// 临时隧道端口默认不放行（v1.5.27）：隧道入站只听 127.0.0.1，
			// cloudflared 连本机，防火墙端口用不上。老版本建入站时放行过
			// 的，这里自愈关掉（只关这条隧道自己的端口，不动别的入站）；
			// xhttp-udp-tls 的 TCP+UDP 两个都关。普通入站不动。
			if n.Port > 0 {
				for _, proto := range []string{"tcp", "udp"} {
					if n.PortOK[proto] {
						if _, err := deletePortProtoRules(n.Port, proto); err == nil {
							n.PortOK[proto] = false
						}
					}
				}
			}
		}
		fillNodeCertFields(n)
		if n.Kind == "hysteria2" {
			n.HopOn = hy2HopEnabled(n.Number)
			if n.HopOn {
				if lo, hi, ok := hy2HopRange(n); ok {
					n.HopRange = fmt.Sprintf("%d-%d", lo, hi)
				}
			}
			n.ObfsOn = hy2ObfsEnabled(n)
			if n.ObfsOn {
				n.ObfsType = hy2ObfsType(n)
			}
			pkt := hy2ObfsSizes(n)
			n.ObfsServerMin, n.ObfsServerMax = pkt.ServerMin, pkt.ServerMax
			n.ObfsClientMin, n.ObfsClientMax = pkt.ClientMin, pkt.ClientMax
		}
		links := readNodeLinks(n)
		// 链接文件可能是老脚本留下的，WS 路径还是写死的旧值：改成配置里的真实路径，
		// 只在真改了的时候写回文件（一次修复，之后不再动）。
		if n.Path != "" && len(links) > 0 {
			joined := strings.Join(links, "\n")
			if fixed := fixWSPathInLinks(joined, n.Path); fixed != joined+"\n" {
				var fl []string
				for _, l := range strings.Split(fixed, "\n") {
					if s := strings.TrimSpace(l); s != "" {
						fl = append(fl, s)
					}
				}
				if len(fl) == len(links) {
					changed := false
					for i := range links {
						if links[i] != fl[i] {
							changed = true
							break
						}
					}
					if changed {
						_ = writeNodeLinks(n, fl)
						links = fl
						corrected = true
					}
				}
			}
		}
		// Snell 链接的 psk 是标准 base64，含 +、/、= 会打断 URI 解析
		// （Throne 导入失败：找不到 server_port 和 psk）：转成 base64url
		// 形式，只在真改了的时候写回文件（一次修复，之后不再动）。
		if n.Kind == "snell" && len(links) > 0 {
			fixed := make([]string, len(links))
			changed := false
			for i, l := range links {
				fixed[i] = fixSnellPSKInLink(l)
				if fixed[i] != l {
					changed = true
				}
			}
			if changed {
				_ = writeNodeLinks(n, fixed)
				links = fixed
				corrected = true
			}
		}
		// HY2 Gecko 包长参数名迁移（v1.10.10）：旧链接写 obfs-min/obfs-max，
		// Throne 不认，只认 min_packet_size/max_packet_size。面板加载时把存量
		// 链接就地改名（数值不变），只在真改了的时候写回（一次迁移）。
		if n.Kind == "hysteria2" && len(links) > 0 {
			fixed := make([]string, len(links))
			changed := false
			for i, l := range links {
				fixed[i] = migrateHy2PktLinkParams(l)
				if fixed[i] != l {
					changed = true
				}
			}
			if changed {
				_ = writeNodeLinks(n, fixed)
				links = fixed
				corrected = true
			}
		}
		// Snell 配置迁移（v1.5.23）：老入站的 ib["psk"] 还是标准 base64，
		// 链接却是 base64url，sing-box 把 psk 当原样字符串做密钥，
		// 两边不一致就全连不上。把配置里的 psk 也转成 base64url，
		// 与链接保持同一个字符串；只在真改了的时候写回（一次迁移）。
		if n.Kind == "snell" && n.Psk != "" {
			if urlPSK := snellLinkPSK(n.Psk); urlPSK != n.Psk {
				if doc, err := readNodeDoc(n.File); err == nil {
					if ib := firstInbound(doc); ib != nil {
						ib["psk"] = urlPSK
						if err := saveNodeDoc(n.File, doc); err == nil {
							n.Psk = urlPSK
							if len(n.Users) > 0 {
								n.Users[0].Password = urlPSK
							}
							configMigrated = true
						}
					}
				}
			}
		}
		// socks5 / naive 配置迁移（v1.5.23）：sing-box 这两种入站的用户结构
		// 只有 username + password，没有 name 字段，配置里带 name 会导致
		// check 报 unknown field "name"，入站建不出来。 strip 掉 name；
		// 占位用户（name "tttttt"）：socks5 空 users 能起，直接删；
		// naive 空 users 起不来（missing users），换成无 name 的占位用户
		//（username "tttttt"，isPlaceholderUser 同款判断）。
		if (n.Protocol == "socks" || n.Protocol == "naive") && n.File != "" {
			if doc, err := readNodeDoc(n.File); err == nil {
				if ib := firstInbound(doc); ib != nil {
					if users, ok := ib["users"].([]any); ok {
						var cleaned []any
						changed := false
						for _, u := range users {
							m := obj(u)
							if m == nil {
								cleaned = append(cleaned, u)
								continue
							}
							if str(m["name"]) == placeholderUser || strings.HasPrefix(str(m["name"]), placeholderUser+"-") {
								changed = true
								if n.Protocol == "naive" {
									pw := str(m["password"])
									if pw == "" {
										pw = randomAPIKey(24)
									}
									cleaned = append(cleaned, map[string]any{"username": placeholderUser, "password": pw})
								}
								continue
							}
							if _, hasName := m["name"]; hasName {
								delete(m, "name")
								changed = true
							}
							cleaned = append(cleaned, m)
						}
						if changed {
							ib["users"] = cleaned
							if err := saveNodeDoc(n.File, doc); err == nil {
								configMigrated = true
							}
						}
					}
				}
			}
		}
		// ShadowTLS 内层 SS 自愈（v1.5.24）：裸 ShadowTLS 入站（没有 detour
		// 或没有内层文件、users 对不上）补内层 SS + detour；只在真改了的
		// 时候写回（一次迁移），之后不再动。
		if n.Protocol == "shadowtls" && n.File != "" {
			if changed, err := ensureInnerSS(n); err == nil && changed {
				configMigrated = true
			}
		}
		n.Links = links
		// v1.5.33：CDNDomains 必须在 Links 赋值之后算——nodeCDNDomains 读
		// n.Links；以前这行在上面（Links 还是空），列表与详情返回的
		// cdn_domains 永远是空，节点卡片上从不显示 CDN 标签、CDN 弹窗
		// “已开的 CDN”也永远是“还没有开 CDN”。
		n.CDNDomains = nodeCDNDomains(n)
		n.IPLimit = nodeIPLimitOf(n.File)
		n.IPLimitBlock = nodeIPLimitBlockReason(n)
		n.IPLimitWarn = nodeIPLimitWarn(n)
		n.ConnIPLimit = connIPLimitReady()
		n.TrustedRules = trustedRulesReady()
		n.AllowedProvinces = nodeAllowedProvincesOf(n.File)
		n.ProvinceLimitBlock = nodeProvinceLimitBlockReason(n)
		n.ProvinceLimitWarn = nodeProvinceLimitWarn(n)
	}
	// 有链接被纠正了路径，订阅文件也跟着重建一次。
	if corrected {
		_ = rebuildSubFile()
		_ = refreshUserSubs()
	}
	// 有入站配置被迁移过，reload 一次 sing-box 让新配置生效（只 reload 不重启）。
	if configMigrated {
		_ = applySingboxReload()
	}
}

// ---- JSON 小工具 ----

// firstInbound 取文件里的第一条入站。脚本一个文件只写一条。
func firstInbound(doc map[string]any) map[string]any {
	inbounds, _ := doc["inbounds"].([]any)
	if len(inbounds) == 0 {
		return nil
	}
	return obj(inbounds[0])
}

// cloneMap 深拷贝一份 map（JSON 来回一次）：dry-run 时在副本上试操作，
// 不动原件。
func cloneMap(m map[string]any) map[string]any {
	blob, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(blob, &out); err != nil {
		return nil
	}
	return out
}

func inboundUserMaps(ib map[string]any) []map[string]any {
	users, _ := ib["users"].([]any)
	out := make([]map[string]any, 0, len(users))
	for _, u := range users {
		if m := obj(u); m != nil && !isPlaceholderUser(m) {
			out = append(out, m)
		}
	}
	return out
}

// nodeExists 判断文件在不在。
func nodeExists(file string) bool {
	if !validNodeFile(file) {
		return false
	}
	return pathExists(filepath.Join(panelPaths().ConfDir, file))
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// nextNodeNumber 找该类型下一个没占用的编号（与脚本 get_next_inbound_number 一致）。
func nextNodeNumber(kind string) int {
	lp := panelPaths()
	for i := 1; i < 1000; i++ {
		if pathExists(filepath.Join(lp.ConfDir, fmt.Sprintf("%s-%d.json", kind, i))) {
			continue
		}
		// 这个编号的临时隧道单元还在服务别的入站（切换协议后留在旧名上），
		// 不能复用，否则新入站删除/切换时会连带拆掉那条隧道。
		if quickUnitTaken(kind, i) {
			continue
		}
		return i
	}
	return 0
}

// confMu 包住改入站集合的整段流程：选编号 → 写文件 → sing-box check → 重载
// （新建、删除、切换协议）。否则两个请求会抢到同一个编号，或者一个的 check
// 撞上另一个写了一半的配置、把自己没问题的改动误回滚（v1.5.37）。
var confMu sync.Mutex

// sbWriteMu 让「写一个配置文件 + 整目录 sing-box check + 失败回滚」原子化，
// 所有写 sing-box 配置目录的地方都过它（saveNodeDoc、cloudflared 入站）。
var sbWriteMu sync.Mutex

// writeSingboxConf 写 sing-box 配置目录里的一个文件并校验整个目录，失败回滚。
func writeSingboxConf(path string, blob []byte, mode os.FileMode) error {
	sbWriteMu.Lock()
	defer sbWriteMu.Unlock()
	return writeVerified(path, blob, mode, checkWithLimiterSync)
}

// checkWithLimiterSync 先按目录现状重建限速文件再整目录 check；check 不过把限速文件也恢复。
func checkWithLimiterSync() error {
	restore, _, err := syncLimiterFile(panelPaths().ConfDir)
	if err != nil {
		restore()
		return err
	}
	if err := singboxCheck(); err != nil {
		restore()
		return err
	}
	return nil
}

// saveNodeDoc 写回入站文件：先 check 再落盘，失败自动回滚。
func saveNodeDoc(file string, doc map[string]any) error {
	lp := panelPaths()
	blob, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	blob = append(blob, '\n')
	return writeSingboxConf(filepath.Join(lp.ConfDir, file), blob, 0600)
}

// singboxCheck 用 sing-box 自己的校验器检查整个配置目录。
func singboxCheck() error {
	lp := panelPaths()
	if !haveCmd(lp.Bin) {
		return fmt.Errorf("找不到 sing-box 可执行文件 %s", lp.Bin)
	}
	out, err := adminExec(lp.Bin, "check", "-C", lp.ConfDir)
	if err != nil {
		return fmt.Errorf("sing-box 配置校验失败：%s", trimOut(out))
	}
	return nil
}

// applySingboxReload 把重载排队后立刻返回（v1.8.7 面板先刷新、
// 服务器再重载，见 reload_defer.go）。调用方此时配置已写盘并通过
// sing-box check；真正的重载等面板刷新完 ack 后立即执行，ack 没到
// 则超时兜底。重载失败不再同步返回，记在重载状态里由面板轮询提示。
func applySingboxReload() error {
	scheduleSingboxReload()
	return nil
}

// applySingboxReloadNow 立即让 sing-box 用上新配置（排队机制的执行端）。
// 服务模式走 reloadSingboxService（systemctl reload 不行就直接 SIGHUP，
// 进程没在跑时才 start），绝不重启正在跑的进程。
// 托管模式（没有服务）时用面板后端那个 runner 重拉一次：子进程归它管，
// 另起一个 runner 不认识旧进程；入站还在就 restart，没入站了就停掉，
// 口径与 Native.apply 的 needsRunning 一致。
func applySingboxReloadNow() error {
	if initSys := detectService(singbox.Service); initSys != "" {
		return reloadSingboxService(singbox.Service, initSys)
	}
	// 后端打不开时（比如单测里没配面板）退回旧行为：只打日志，不算失败。
	// 生产环境 main 启动时已经打开过面板，这里基本走不到。
	p, err := openPanel()
	if err != nil {
		log.Printf("本机没有 sing-box 服务；配置已写入并通过校验，重启 fanout 后生效（打不开面板后端：%v）", err)
		return nil
	}
	n, ok := p.(*Native)
	if !ok {
		log.Printf("本机没有 sing-box 服务；配置已写入并通过校验，重启 fanout 后生效（后端不是 Native）")
		return nil
	}
	// 与 Native.apply 同一把锁：重载期间不许别的改动同时动 runner。
	n.mu.Lock()
	defer n.mu.Unlock()
	n.refreshAdopted()
	return n.runner.reload(n.needsRunning())
}

// ---- 创建入站 ----

// nodeCreateSpec 是网页上「添加入站」的表单。
// v1.5.17 起用三项组合：Protocol / Transport / Security；Kind 为空时按组合解析。
// Security 一栏对 Shadowsocks 是加密方法，对 ShadowTLS 是版本号（v1/v2/v3）。
type nodeCreateSpec struct {
	Kind       string `json:"kind"`
	Protocol   string `json:"protocol"`
	Transport  string `json:"transport"`
	Security   string `json:"security"`
	Handshake  string `json:"handshake"`   // ShadowTLS 握手域名
	Port       int    `json:"port"`        // 0 = 自动挑一个空闲端口
	CertMode   string `json:"cert_mode"`   // self / domain（TLS 类入站）
	Domain     string `json:"domain"`      // CertMode=domain 时用它的证书
	SelfDomain string `json:"self_domain"` // 自签证书域名（自签且未选域名证书时；默认 www.bing.com）
	Enc        bool   `json:"enc"`         // 新建 VLESS 入站时开启 VLESS 加密
	AddTLS     bool   `json:"add_tls"`     // ws / xhttp 类可选加证书
	SNI        string `json:"sni"`         // Reality 伪装域名
	Quick      bool   `json:"quick"`       // 建完立刻开临时隧道（脚本「添加临时隧道」那一项）
	HopMin     int    `json:"hop_min"`     // Hysteria2 端口跳跃区间（两个都填才开）
	HopMax     int    `json:"hop_max"`
	Obfs       string `json:"obfs"` // Hysteria2 混淆：salamander / gecko，空 = 不开
	// Gecko 包长（两组都为 0 = 默认 512/1200；只填一半报错）
	ServerMin int `json:"server_min"`
	ServerMax int `json:"server_max"`
	ClientMin int `json:"client_min"`
	ClientMax int `json:"client_max"`

	// v1.7.11 放开的协议可选参数（空/零 = 用默认值，与存量行为一致）
	Congestion     string          `json:"congestion"`       // TUIC：cubic / new_reno / bbr，空 = bbr
	Masquerade     *masqueradeSpec `json:"masquerade"`       // Hysteria2 伪装，nil = 不开（不写字段）
	BBRProfile     string          `json:"bbr_profile"`      // Hysteria2：standard / aggressive / conservative，空 = standard
	UpMbps         int             `json:"up_mbps"`          // Hysteria2 上行带宽 Mbps，0 = 不限
	DownMbps       int             `json:"down_mbps"`        // Hysteria2 下行带宽 Mbps，0 = 不限
	IgnoreClientBW bool            `json:"ignore_client_bw"` // Hysteria2 忽略客户端带宽
	Flow           string          `json:"flow"`             // VLESS 流控（v1.7.27）：xtls-rprx-vision / none；空 = 该类型默认（Reality+TCP vision，TCP+TLS 无）
	FallbackServer string          `json:"fallback_server"`  // Trojan fallback 地址，空 = 不开
	FallbackPort   int             `json:"fallback_port"`    // Trojan fallback 端口
	MTU            int             `json:"mtu"`              // WireGuard MTU，0 = 默认 1280

	// v1.7.63 添加节点缺项补齐
	Remark             string  `json:"remark"`                // 自定义备注（链接 / 卡片显示，空 = 默认）
	ExternalHost       string  `json:"external_host"`         // 外部代理地址（链接 / 原生配置用）
	ExternalPort       int     `json:"external_port"`         // 外部代理端口（0 = 与监听端口一致）
	Path               string  `json:"path"`                  // 传输路径（ws / httpupgrade / http / xhttp）
	Host               string  `json:"host"`                  // 传输 Host 头
	XHTTPMode          string  `json:"xhttp_mode"`            // XHTTP mode：auto / packet-up / stream-up
	ServiceName        string  `json:"service_name"`          // gRPC service_name
	TFO                bool    `json:"tcp_fast_open"`         // tcp_fast_open 开关
	ALPN               string  `json:"alpn"`                  // TLS ALPN（逗号分隔 / 预设）
	TLSMin             string  `json:"tls_min"`               // TLS 最低版本 1.0-1.3
	TLSMax             string  `json:"tls_max"`               // TLS 最高版本 1.0-1.3
	DisableSNI         bool    `json:"disable_sni"`           // 链接带 disable_sni
	AllowInsecure      bool    `json:"allow_insecure"`        // 链接带 allowInsecure/insecure
	ECH                bool    `json:"ech"`                   // 开 ECH，自动生成密钥对
	ECHConfigPEM       string  `json:"-"`                     // 内部：本次生成的 ECH CONFIGS PEM
	ECHKeyPEM          string  `json:"-"`                     // 内部：本次生成的 ECH KEYS PEM
	RealityFP          string  `json:"reality_fp"`            // Reality uTLS 指纹（默认 firefox）
	RealityPrivateKey  string  `json:"reality_private_key"`   // Reality 私钥（空 = 自动生成）
	RealityShortIDs    string  `json:"reality_short_ids"`     // Reality ShortID（多个逗号分隔，空 = 自动）
	RealityMaxTimeDiff string  `json:"reality_max_time_diff"` // Reality max_time_difference（如 1m）
	Sniff              bool    `json:"sniff"`                 // 开流量嗅探（route action sniff）
	BoundOutbound      string  `json:"bound_outbound"`        // 创建后绑定出站（已有出站 tag 或 exit:<主机名>）
	TrafficGB          float64 `json:"traffic_gb"`            // 主用户流量上限（GB，0 = 不限）
	ExpireDays         int     `json:"expire_days"`           // 主用户到期天数（0 = 不限期）

	// v1.7.38 Reality 偷自己：SNI 用自己域名（Domain 的证书），
	// handshake 目标指本机 nginx 伪装站（127.0.0.1:8443 一带），
	// 不再借第三方站点的脸。SelfStealService 是伪装站三选一
	// （speedtest/filebrowser/cloudreve），建入站前先把伪装站开好。
	SelfSteal        bool   `json:"self_steal"`
	SelfStealService string `json:"self_steal_service"`

	// 监听地址：界面可选 / 填（默认 ::）；偷自己 SNI 分流时也用它存回环地址。
	Listen string `json:"listen"`
	// 内部字段（不收界面 JSON）：SNI 分流时链接对外端口（443）。
	PublicPort int `json:"-"`

	// WireGuard 内部字段（createNode 分配好再传给 buildInboundDoc）：
	// 网段、服务端私钥、主用户 peer。为空时 buildInboundDoc 自己生成
	// 一套临时的（组合矩阵单测直接调 buildInboundDoc 走这条）。
	WGSubnet     *net.IPNet `json:"-"`
	WGServerPriv string     `json:"-"`
	WGMainPeer   *wgPeer    `json:"-"`
}

// quickKindAlias 把界面上的「CF 临时隧道」映射成它实际的入站类型。
// 脚本的做法是建一条 127.0.0.1:8101 的 VMess WS，再挂 cf-quick-* 服务。
const quickKindAlias = "cf-quick"

// realitySites 是脚本内置的伪装域名，第 1 个是默认值。
var realitySites = []string{
	"www.joom.com", "www.stengg.com", "www.wedgehr.com", "www.cerebrium.ai",
	"www.nazhumi.com", "addons.mozilla.org", "www.iij.ad.jp",
}

// defaultRealitySNI 返回脚本默认伪装域名。
func defaultRealitySNI() string { return realitySites[6] }

// realityHandshake 是 Reality 的 handshake 目标：普通模式借第三方
// 站点（目标就是 SNI 本身）；偷自己模式指本机 nginx 伪装站，
// 探测连接整条转给自己的真网站。
func realityHandshake(spec nodeCreateSpec, sni string) map[string]any {
	if spec.SelfSteal {
		return map[string]any{
			"server":      "127.0.0.1",
			"server_port": selfStealHandshakePort(),
		}
	}
	return map[string]any{
		"server":      sni,
		"server_port": 443,
	}
}

// newRealitySection 生成 Reality 的 tls 节：私钥可手填或自动生成，
// ShortID 支持逗号分隔多个（留空自动），握手时间差容忍写 max_time_difference。
func newRealitySection(spec nodeCreateSpec, sni string) (map[string]any, error) {
	priv := strings.TrimSpace(spec.RealityPrivateKey)
	if priv == "" {
		p, _, err := newRealityKeyPair()
		if err != nil {
			return nil, err
		}
		priv = p
	} else if !realityPrivateKeyOK(priv) {
		return nil, fmt.Errorf("Reality 私钥无效（要 32 字节 base64url）")
	} else {
		// sing-box 按无填充 base64url 解私钥，手填带 = 的也归一化掉
		priv = strings.TrimRight(priv, "=")
	}
	shortIDs, err := parseRealityShortIDs(spec.RealityShortIDs)
	if err != nil {
		return nil, err
	}
	maxTD, err := validateMaxTimeDiff(spec.RealityMaxTimeDiff)
	if err != nil {
		return nil, err
	}
	r := map[string]any{
		"enabled":     true,
		"handshake":   realityHandshake(spec, sni),
		"private_key": priv,
		"short_id":    toAnySlice(shortIDs),
	}
	if maxTD != "" {
		r["max_time_difference"] = maxTD
	}
	return map[string]any{
		"enabled":     true,
		"server_name": sni,
		"reality":     r,
	}, nil
}

// buildInboundDoc 按脚本的模板生成一份入站配置。
// 返回的 user 是主用户（脚本里第一个用户），链接就用它。
func buildInboundDoc(spec nodeCreateSpec, number, port int) (map[string]any, nodeUser, error) {
	if spec.Kind == quickKindAlias {
		spec.Kind = "vmess-ws"
		spec.Quick = true
	}
	// v1.5.17 组合式添加：Kind 为空时按三项选择解析；不合法直接报错。
	if spec.Kind == "" {
		kind, addTLS, err := resolveCombo(spec.Protocol, spec.Transport, spec.Security)
		if err != nil {
			return nil, nodeUser{}, err
		}
		spec.Kind = kind
		if addTLS {
			spec.AddTLS = true
		}
	}
	info, ok := nodeKindInfos[spec.Kind]
	if !ok {
		return nil, nodeUser{}, fmt.Errorf("不支持的入站类型 %q", spec.Kind)
	}
	if spec.Kind != "hysteria2" && (spec.Obfs != "" || spec.HopMin != 0 || spec.HopMax != 0 ||
		spec.ServerMin != 0 || spec.ServerMax != 0 || spec.ClientMin != 0 || spec.ClientMax != 0 ||
		spec.Masquerade != nil || spec.BBRProfile != "" || spec.UpMbps != 0 || spec.DownMbps != 0 || spec.IgnoreClientBW) {
		return nil, nodeUser{}, fmt.Errorf("只有 Hysteria2 能开端口跳跃 / 混淆 / 伪装站点等参数")
	}
	if spec.Congestion != "" && spec.Kind != "tuic" {
		return nil, nodeUser{}, fmt.Errorf("只有 TUIC 能选拥塞控制")
	}
	createFlow, err := resolveCreateFlow(spec.Kind, spec.Flow, spec.Enc)
	if err != nil {
		return nil, nodeUser{}, err
	}
	if (spec.FallbackServer != "" || spec.FallbackPort != 0) && info.Proto != "trojan" {
		return nil, nodeUser{}, fmt.Errorf("只有 Trojan 能设 fallback")
	}
	if spec.MTU != 0 && spec.Kind != wgKind {
		return nil, nodeUser{}, fmt.Errorf("只有 WireGuard 能设 MTU")
	}
	// v1.7.63 添加节点缺项校验（都先用真 sing-box check 实测过字段合法性）。
	if strings.TrimSpace(spec.Remark) != "" && len([]rune(strings.TrimSpace(spec.Remark))) > 64 {
		return nil, nodeUser{}, fmt.Errorf("自定义备注最多 64 个字")
	}
	if !validListenHost(spec.Listen) {
		return nil, nodeUser{}, fmt.Errorf("监听地址要是合法 IP（如 :: / 0.0.0.0 / 127.0.0.1 / 本机公网 IP）")
	}
	if strings.TrimSpace(spec.ExternalHost) != "" && !validExternalHost(spec.ExternalHost) {
		return nil, nodeUser{}, fmt.Errorf("外部代理地址格式无效（填域名或 IP）")
	}
	if spec.ExternalPort != 0 && !validPort(spec.ExternalPort) {
		return nil, nodeUser{}, fmt.Errorf("外部代理端口必须在 1-65535 之间")
	}
	if spec.TrafficGB < 0 {
		return nil, nodeUser{}, fmt.Errorf("流量上限不能为负数")
	}
	if spec.ExpireDays < 0 {
		return nil, nodeUser{}, fmt.Errorf("到期天数不能为负数")
	}
	realityKind := info.TLS == "reality"
	if !realityKind {
		if strings.TrimSpace(spec.RealityFP) != "" || strings.TrimSpace(spec.RealityPrivateKey) != "" ||
			strings.TrimSpace(spec.RealityShortIDs) != "" || strings.TrimSpace(spec.RealityMaxTimeDiff) != "" {
			return nil, nodeUser{}, fmt.Errorf("只有 Reality 入站能设 uTLS 指纹 / 密钥对 / ShortID / 握手时间差")
		}
	} else {
		if _, err := normalizeRealityFP(spec.RealityFP); err != nil {
			return nil, nodeUser{}, err
		}
		if spec.RealityPrivateKey != "" && !realityPrivateKeyOK(spec.RealityPrivateKey) {
			return nil, nodeUser{}, fmt.Errorf("Reality 私钥无效（要 32 字节 base64url，可用「重新生成」或留空自动生成）")
		}
		if _, err := parseRealityShortIDs(spec.RealityShortIDs); err != nil {
			return nil, nodeUser{}, err
		}
		if _, err := validateMaxTimeDiff(spec.RealityMaxTimeDiff); err != nil {
			return nil, nodeUser{}, err
		}
		if spec.ECH || strings.TrimSpace(spec.ALPN) != "" || spec.TLSMin != "" || spec.TLSMax != "" {
			return nil, nodeUser{}, fmt.Errorf("Reality 不使用证书，ALPN / TLS 版本 / ECH 不适用")
		}
	}
	if spec.Kind == wgKind {
		if spec.TFO {
			return nil, nodeUser{}, fmt.Errorf("WireGuard 不支持 tcp_fast_open")
		}
		if spec.TrafficGB > 0 || spec.ExpireDays > 0 {
			return nil, nodeUser{}, fmt.Errorf("WireGuard 没有用户名身份，不支持流量上限 / 到期天数（限额只支持有 auth_user 的协议）")
		}
		if l := strings.TrimSpace(spec.Listen); l != "" && l != "::" {
			return nil, nodeUser{}, fmt.Errorf("WireGuard endpoint 不支持 listen 字段，固定监听 ::（仅支持外部代理地址 / 端口）")
		}
		return buildWGInboundDoc(spec, number, port)
	}
	// Snell 与 Shadowsocks 单用户方法（none / 2022-blake3-chacha20-poly1305）
	// 没有 users[]，分不清用户、无法按用户统计流量：流量上限不支持（到期时间仍支持，
	// 到期时替换顶层共享密钥并在续期/取消后恢复）。
	if spec.TrafficGB > 0 && (spec.Kind == "snell" ||
		(spec.Kind == "shadowsocks" && ssSingleUserMethod(strings.TrimSpace(spec.Security)))) {
		return nil, nodeUser{}, fmt.Errorf("Snell 和 Shadowsocks 单用户方法（none / 2022-blake3-chacha20-poly1305）没有用户数组，无法按用户统计流量，不支持流量上限（到期时间仍可用）")
	}
	uuid := newUUID()
	password := randomAPIKey(24)
	userName := fmt.Sprintf("%s%d", info.UserBase, number)
	tag := fmt.Sprintf("%s-%d", info.TagBase, number)

	listen := "::"
	if strings.TrimSpace(spec.Listen) != "" {
		listen = strings.TrimSpace(spec.Listen)
	}
	if spec.Quick {
		// 只给本机的 cloudflared 用，不对外暴露（传了 listen 也不放行）
		listen = "127.0.0.1"
	}
	ib := map[string]any{
		"type":        info.Proto,
		"tag":         tag,
		"listen":      listen,
		"listen_port": port,
	}
	if spec.TFO {
		// sing-box 1.14.9 实测全部非 WireGuard 入站都认这个顶层字段
		ib["tcp_fast_open"] = true
	}
	user := nodeUser{Name: userName, UUID: uuid, Password: password}

	var certPath, keyPath, sni string
	useTLS := false
	switch info.TLS {
	case "self":
		// v1.5.18：hy2/tuic/anytls 创建时也能选域名/IP 证书（不填就用共享自签证书）。
		// v1.5.19：自签证书可以填域名（默认 www.bing.com）：该域名已有自签证书就复用，
		// 没有就新生成一张；链接里的 sni 就是这个域名（走指纹分支，
		// 与「更换证书」里绑指定域名自签同款）。
		// v1.10.4：VLESS TCP+TLS 也走这里（支持自签证书 + pcs 指纹）。
		if strings.TrimSpace(spec.Domain) != "" {
			c, k := certPathsFor(spec.Domain)
			if !pathExists(c) || !pathExists(k) {
				return nil, user, fmt.Errorf("没有找到 %s 的证书（%s），请先在「证书」里申请", spec.Domain, c)
			}
			certPath, keyPath, sni, useTLS = c, k, spec.Domain, true
		} else if strings.TrimSpace(spec.SelfDomain) != "" {
			selfDomain := strings.TrimSpace(spec.SelfDomain)
			c, k, err := ensureSelfSignedCertForDomain(selfDomain)
			if err != nil {
				return nil, user, err
			}
			certPath, keyPath, sni, useTLS = c, k, selfDomain, true
		} else {
			c, k, err := ensureSelfSignedCert()
			if err != nil {
				return nil, user, err
			}
			certPath, keyPath, useTLS = c, k, true
		}
	case "domain":
		if !validDomain(spec.Domain) {
			return nil, user, fmt.Errorf("这类入站必须有域名证书，请先在「证书」里申请，或选择一个已有证书的域名")
		}
		c, k := certPathsFor(spec.Domain)
		if !pathExists(c) || !pathExists(k) {
			return nil, user, fmt.Errorf("没有找到 %s 的证书（%s），请先在「证书」里申请", spec.Domain, c)
		}
		certPath, keyPath, sni, useTLS = c, k, spec.Domain, true
	case "reality":
		if spec.SelfSteal {
			// 偷自己：SNI 必须是自己域名且有真证书（nginx 伪装站
			// 拿它跟探测者握手），handshake 目标在下面改指本机。
			sni = strings.TrimSpace(spec.Domain)
			if !validDomain(sni) {
				return nil, user, fmt.Errorf("偷自己要选一个已有域名证书的域名（先在「Nginx与证书」申请）")
			}
			c, k := certPathsFor(sni)
			if !pathExists(c) || !pathExists(k) {
				return nil, user, fmt.Errorf("没有找到 %s 的证书（%s），请先在「Nginx与证书」申请", sni, c)
			}
			break
		}
		sni = strings.TrimSpace(spec.SNI)
		if sni == "" {
			sni = defaultRealitySNI()
		}
		if !validDomain(sni) {
			return nil, user, fmt.Errorf("Reality 伪装域名格式无效")
		}
	case "optional":
		if spec.AddTLS {
			if !validDomain(spec.Domain) {
				return nil, user, fmt.Errorf("勾选了添加 TLS，就要选择一个证书域名")
			}
			c, k := certPathsFor(spec.Domain)
			if !pathExists(c) || !pathExists(k) {
				return nil, user, fmt.Errorf("没有找到 %s 的证书，请先在「证书」里申请", spec.Domain)
			}
			certPath, keyPath, sni, useTLS = c, k, spec.Domain, true
		}
	}

	switch spec.Kind {
	case "vless-reality", "http-reality", "grpc-reality", "xhttp-reality":
		rNode, err := newRealitySection(spec, sni)
		if err != nil {
			return nil, user, err
		}
		user.Flow = ""
		if spec.Kind == "vless-reality" {
			user.Flow = createFlow
		}
		ib["users"] = []any{userMap(user)}
		ib["tls"] = rNode
		switch spec.Kind {
		case "http-reality":
			tr := map[string]any{"type": "http"}
			if err := transportExtra(spec, "http", tr); err != nil {
				return nil, user, err
			}
			ib["transport"] = tr
			ib["multiplex"] = map[string]any{
				"enabled": true, "padding": true,
				"brutal": map[string]any{"enabled": true, "up_mbps": 1000, "down_mbps": 1000},
			}
		case "grpc-reality":
			tr := map[string]any{"type": "grpc", "service_name": "grpc"}
			if err := transportExtra(spec, "grpc", tr); err != nil {
				return nil, user, err
			}
			ib["transport"] = tr
			ib["multiplex"] = map[string]any{
				"enabled": true, "padding": true,
				"brutal": map[string]any{"enabled": true, "up_mbps": 200, "down_mbps": 200},
			}
		case "xhttp-reality":
			tr := map[string]any{"type": "xhttp", "mode": "auto", "path": "/sssisuiu-xhttp"}
			if err := transportExtra(spec, "xhttp", tr); err != nil {
				return nil, user, err
			}
			ib["transport"] = tr
		}
	case "hysteria2":
		// v1.7.11：bbr_profile / 带宽 / 忽略客户端带宽可填，不填与旧版
		// 写死值一致。伪装站点 v1.7.12 起照 s-ui：默认关，不填不写
		// masquerade 字段（旧版默认写 https://bing.com 已去掉）。
		bbrProfile := strings.TrimSpace(spec.BBRProfile)
		if bbrProfile == "" {
			bbrProfile = "standard"
		}
		switch bbrProfile {
		case "standard", "aggressive", "conservative":
		default:
			return nil, user, fmt.Errorf("不支持的 bbr_profile %q", bbrProfile)
		}
		if err := spec.Masquerade.validate(); err != nil {
			return nil, user, err
		}
		if spec.UpMbps < 0 || spec.DownMbps < 0 {
			return nil, user, fmt.Errorf("带宽不能为负数")
		}
		ib["bbr_profile"] = bbrProfile
		ib["ignore_client_bandwidth"] = spec.IgnoreClientBW
		if spec.Masquerade != nil {
			ib["masquerade"] = spec.Masquerade.inboundValue()
		}
		if spec.UpMbps > 0 {
			ib["up_mbps"] = spec.UpMbps
		}
		if spec.DownMbps > 0 {
			ib["down_mbps"] = spec.DownMbps
		}
		ib["users"] = []any{map[string]any{"name": user.Name, "password": password}}
		tlsHy2 := map[string]any{
			"enabled": true, "alpn": []any{"h3"},
			"min_version": "1.3", "max_version": "1.3",
			"certificate_path": certPath, "key_path": keyPath,
		}
		// 选了域名/IP 证书时写 server_name，链接里的 sni 才对得上（自签时不写，走 insecure+指纹分支）。
		if sni != "" {
			tlsHy2["server_name"] = sni
		}
		if err := applyTLSOptions(tlsHy2, spec, true); err != nil {
			return nil, user, err
		}
		ib["tls"] = tlsHy2
		pkt := hy2PktSizes{spec.ServerMin, spec.ServerMax, spec.ClientMin, spec.ClientMax}
		if spec.Obfs == "gecko" {
			var err error
			if pkt, err = pkt.normalize(); err != nil {
				return nil, nodeUser{}, err
			}
		} else if pkt.anySet() {
			return nil, nodeUser{}, fmt.Errorf("只有 Gecko 混淆能设包长")
		}
		if spec.Obfs != "" {
			o, err := hy2ObfsConfig(spec.Obfs, "", pkt)
			if err != nil {
				return nil, nodeUser{}, err
			}
			ib["obfs"] = o
		}
	case "tuic":
		ib["users"] = []any{map[string]any{"name": user.Name, "uuid": uuid, "password": password}}
		// v1.7.11：拥塞控制可选，不选保持 bbr（与旧版一致）。
		congestion := strings.TrimSpace(spec.Congestion)
		if congestion == "" {
			congestion = "bbr"
		}
		switch congestion {
		case "cubic", "new_reno", "bbr":
		default:
			return nil, user, fmt.Errorf("不支持的拥塞控制 %q", congestion)
		}
		ib["congestion_control"] = congestion
		tlsTuic := map[string]any{
			"enabled": true, "alpn": []any{"h3"},
			"certificate_path": certPath, "key_path": keyPath,
		}
		if sni != "" {
			tlsTuic["server_name"] = sni
		}
		if err := applyTLSOptions(tlsTuic, spec, true); err != nil {
			return nil, user, err
		}
		ib["tls"] = tlsTuic
	case "anytls":
		ib["users"] = []any{map[string]any{"name": user.Name, "password": password}}
		ib["padding_scheme"] = []any{
			"stop=6", "0=30-50", "1=80-400",
			"2=400-500,c,500-1000,c,500-1000", "3=9-9,500-1000",
			"4=500-1000", "5=500-1000",
		}
		tlsAny := map[string]any{"enabled": true, "certificate_path": certPath, "key_path": keyPath}
		if sni != "" {
			tlsAny["server_name"] = sni
		}
		if err := applyTLSOptions(tlsAny, spec, false); err != nil {
			return nil, user, err
		}
		ib["tls"] = tlsAny
	case "socks5":
		su := randomAPIKey(15)
		user = nodeUser{Name: userName, Username: su, Password: password}
		// v1.5.23：socks 用户结构只有 username + password，没有 name 字段，
		// 写了会被 sing-box check 以 unknown field "name" 拒绝，入站建不出来。
		ib["users"] = []any{map[string]any{"username": su, "password": password}}
	case "http-proxy", "mixed":
		// v1.7.11：HTTP 代理 / Mixed（同端口 SOCKS5+HTTP），照 socks5 模板：
		// 用户只有 username + password。可选 TLS 走域名证书（客户端校验证书，
		// 自签不给）；info.TLS=optional，useTLS 由组合的 security 决定。
		su := randomAPIKey(15)
		user = nodeUser{Name: userName, Username: su, Password: password}
		ib["users"] = []any{map[string]any{"username": su, "password": password}}
		if useTLS {
			tlsMap := map[string]any{
				"enabled": true, "server_name": sni,
				"certificate_path": certPath, "key_path": keyPath,
			}
			if err := applyTLSOptions(tlsMap, spec, false); err != nil {
				return nil, user, err
			}
			ib["tls"] = tlsMap
		}
	case "vless-xhttp":
		path := "/" + randomHex(6) + "-xhttp"
		tr := map[string]any{"type": "xhttp", "path": path}
		if err := transportExtra(spec, "xhttp", tr); err != nil {
			return nil, user, err
		}
		ib["users"] = []any{userMap(user)}
		ib["transport"] = tr
		if useTLS {
			tlsMap := map[string]any{
				"enabled": true, "server_name": sni,
				"certificate_path": certPath, "key_path": keyPath,
			}
			if err := applyTLSOptions(tlsMap, spec, false); err != nil {
				return nil, user, err
			}
			ib["tls"] = tlsMap
		}
	case "xhttp-udp-tls":
		path := "/" + randomHex(6) + "-xhttp"
		tr := map[string]any{"type": "xhttp", "path": path}
		if err := transportExtra(spec, "xhttp", tr); err != nil {
			return nil, user, err
		}
		ib["users"] = []any{userMap(user)}
		tlsUDP := map[string]any{
			"enabled": true, "certificate_path": certPath, "key_path": keyPath,
			"alpn": []any{"h3"},
		}
		if err := applyTLSOptions(tlsUDP, spec, true); err != nil {
			return nil, user, err
		}
		ib["tls"] = tlsUDP
		ib["transport"] = tr
	case "vless-tcp-tls":
		// v1.7.11：TCP+TLS 可选 xtls-rprx-vision；v1.7.27 起与 Reality+TCP 同走 resolveCreateFlow。
		// v1.10.4：域名证书与自签证书都支持（自签走 pcs 指纹校验）。
		user.Flow = createFlow
		ib["users"] = []any{userMap(user)}
		tlsMap := map[string]any{
			"enabled":          true,
			"certificate_path": certPath, "key_path": keyPath,
		}
		if sni != "" {
			tlsMap["server_name"] = sni
		}
		if err := applyTLSOptions(tlsMap, spec, false); err != nil {
			return nil, user, err
		}
		ib["tls"] = tlsMap
	case "naiveproxy":
		nuser := randomAPIKey(16)
		user = nodeUser{Name: userName, Username: nuser, Password: nuser}
		// v1.5.23：naive 用户结构只有 username + password，没有 name 字段，
		// 写了会被 sing-box check 以 unknown field "name" 拒绝，入站建不出来。
		ib["users"] = []any{map[string]any{"username": nuser, "password": nuser}}
		tlsNaive := map[string]any{"enabled": true, "certificate_path": certPath, "key_path": keyPath}
		if sni != "" {
			tlsNaive["server_name"] = sni
		}
		if err := applyTLSOptions(tlsNaive, spec, false); err != nil {
			return nil, user, err
		}
		ib["tls"] = tlsNaive
	case "vmess-ws", "vless-ws":
		path := "/" + randomHex(6) + "-ws"
		tr := map[string]any{
			"type": "ws", "path": path,
			"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol",
		}
		if err := transportExtra(spec, "ws", tr); err != nil {
			return nil, user, err
		}
		ib["users"] = []any{userMap(user)}
		ib["transport"] = tr
		if useTLS {
			tlsMap := map[string]any{
				"enabled": true, "server_name": sni,
				"certificate_path": certPath, "key_path": keyPath,
			}
			if err := applyTLSOptions(tlsMap, spec, false); err != nil {
				return nil, user, err
			}
			ib["tls"] = tlsMap
		}
	case "trojan-reality", "trojan-http-reality", "trojan-grpc-reality", "trojan-xhttp-reality":
		// Trojan + Reality：与 vless-reality 同款 reality 节，没有 flow。
		// v1.7.11 补 http / grpc / xhttp 三档传输（v1.14.9 带补丁构建实测连通，
		// 与 VLESS 对应组合同款 transport / multiplex 写法）。
		rNode, err := newRealitySection(spec, sni)
		if err != nil {
			return nil, user, err
		}
		user = nodeUser{Name: userName, Password: password}
		ib["users"] = []any{map[string]any{"name": user.Name, "password": password}}
		ib["tls"] = rNode
		switch spec.Kind {
		case "trojan-http-reality":
			tr := map[string]any{"type": "http"}
			if err := transportExtra(spec, "http", tr); err != nil {
				return nil, user, err
			}
			ib["transport"] = tr
			ib["multiplex"] = map[string]any{
				"enabled": true, "padding": true,
				"brutal": map[string]any{"enabled": true, "up_mbps": 1000, "down_mbps": 1000},
			}
		case "trojan-grpc-reality":
			tr := map[string]any{"type": "grpc", "service_name": "grpc"}
			if err := transportExtra(spec, "grpc", tr); err != nil {
				return nil, user, err
			}
			ib["transport"] = tr
			ib["multiplex"] = map[string]any{
				"enabled": true, "padding": true,
				"brutal": map[string]any{"enabled": true, "up_mbps": 200, "down_mbps": 200},
			}
		case "trojan-xhttp-reality":
			tr := map[string]any{"type": "xhttp", "mode": "auto", "path": "/sssisuiu-xhttp"}
			if err := transportExtra(spec, "xhttp", tr); err != nil {
				return nil, user, err
			}
			ib["transport"] = tr
		}
	case "shadowsocks":
		// 顶层 method + password 与 users[] 各一份、口令相同（实测 check 通过；
		// users[] 让面板的用户模型能正常加人；占位用户不给 ss 加，见 addPlaceholderUser）。
		method := strings.TrimSpace(spec.Security)
		if method == "" {
			return nil, user, fmt.Errorf("请选择 Shadowsocks 加密方法")
		}
		if !contains(ssMethods, method) {
			return nil, user, fmt.Errorf("不支持的 Shadowsocks 方法 %q", method)
		}
		pw := ssPasswordForMethod(method)
		user = nodeUser{Name: userName, Password: pw}
		ib["method"] = method
		ib["password"] = pw
		// none / 2022-chacha 只能单用户：带 users[] 会被 sing-box check
		// 拒绝，只留顶层 password，界面合成用户显示（见 ssSingleUserMethod）。
		if !ssSingleUserMethod(method) {
			ib["users"] = []any{map[string]any{"name": userName, "password": pw}}
		}
	case "shadowtls":
		ver := 0
		switch strings.TrimSpace(spec.Security) {
		case "v1":
			ver = 1
		case "v2":
			ver = 2
		case "v3":
			ver = 3
		default:
			return nil, user, fmt.Errorf("请选择 ShadowTLS 版本（v1/v2/v3）")
		}
		hs := strings.TrimSpace(spec.Handshake)
		if hs == "" {
			hs = "www.bing.com"
		}
		if !validDomain(hs) {
			return nil, user, fmt.Errorf("ShadowTLS 握手域名格式无效")
		}
		user = nodeUser{Name: userName, Password: password}
		ib["version"] = ver
		ib["password"] = password
		ib["handshake"] = map[string]any{"server": hs, "server_port": 443}
		ib["users"] = []any{map[string]any{"name": userName, "password": password}}
	case "snell":
		// Snell 只做 v6：v1–v4 入站核心报 unsupported version，
		// v5 入站能跑但 sing-box 出站与 Throne 都不支持 v5。
		// 入站没有 users 数组，psk 是顶层字段（带 users 数组初始化会报 bad user key）。
		mode := strings.TrimSpace(spec.Security)
		switch mode {
		case "default", "unshaped", "unsafe-raw":
		case "":
			mode = "default"
		default:
			return nil, user, fmt.Errorf("不支持的 Snell 模式 %q", mode)
		}
		pskBytes := make([]byte, 32)
		if _, err := rand.Read(pskBytes); err != nil {
			return nil, user, err
		}
		// v1.5.23：psk 全程用 base64url（与链接一致）。v1.5.21 只改了链接，
		// 配置里还是标准 base64，sing-box 把 psk 当原样字符串做密钥，
		// 两边不一致就报 cipher: message authentication failed，全连不上。
		psk := base64.RawURLEncoding.EncodeToString(pskBytes)
		user = nodeUser{Name: userName, Password: psk}
		ib["version"] = 6
		ib["psk"] = psk
		ib["mode"] = mode
	case "vless-tcp", "vless-http", "vless-grpc", "vless-httpupgrade",
		"vmess-tcp", "vmess-http", "vmess-grpc", "vmess-httpupgrade",
		"trojan-tcp", "trojan-http", "trojan-grpc", "trojan-httpupgrade",
		"vless-http-tls", "vless-grpc-tls", "vless-httpupgrade-tls",
		"vmess-tcp-tls", "vmess-http-tls", "vmess-grpc-tls", "vmess-httpupgrade-tls",
		"trojan-tcp-tls", "trojan-http-tls", "trojan-grpc-tls", "trojan-httpupgrade-tls",
		"vless-quic-tls", "vmess-quic-tls", "trojan-quic-tls",
		"trojan-ws", "vmess-xhttp", "trojan-xhttp":
		// 组合式新建的流式入站（v1.5.17）：传输与 TLS 按类型名派生，
		// 与 14 种老类型同款写法。
		if err := buildStreamInbound(ib, spec, &user, certPath, keyPath, sni, useTLS); err != nil {
			return nil, user, err
		}
	default:
		return nil, user, fmt.Errorf("这个入站类型网页暂不支持：%s", spec.Kind)
	}
	// v1.7.11：Trojan fallback（认证失败时转发到指定地址，常见是本机网站）。
	if info.Proto == "trojan" && (spec.FallbackServer != "" || spec.FallbackPort != 0) {
		fbServer := strings.TrimSpace(spec.FallbackServer)
		if fbServer == "" || !validPort(spec.FallbackPort) {
			return nil, user, fmt.Errorf("Trojan fallback 要同时填地址和端口（1-65535）")
		}
		ib["fallback"] = map[string]any{"server": fbServer, "server_port": spec.FallbackPort}
	}
	addPlaceholderUser(ib)
	// v1.5.19：新建 VLESS 入站时勾选“开启 VLESS 加密”，直接写 decryption；
	// 链接里的 encryption 由 describeNode 从它推导（与节点管理里的 enc 开关同款机制）。
	if spec.Enc {
		if info.Proto != "vless" {
			return nil, user, fmt.Errorf("只有 VLESS 入站能开加密")
		}
		dec, _, err := generateVLESSEncKeys()
		if err != nil {
			return nil, user, err
		}
		ib["decryption"] = dec
	}
	return map[string]any{"inbounds": []any{ib}}, user, nil
}

// buildStreamInbound 给组合式新建的流式入站（VLESS / VMess / Trojan）
// 补 users / transport / tls 三节。QUIC 必须配 TLS（不配时 sing-box 报
// "quic: TLS required"，矩阵里本来就不给 quic 配 none）。
func buildStreamInbound(ib map[string]any, spec nodeCreateSpec, user *nodeUser, certPath, keyPath, sni string, useTLS bool) error {
	c, ok := comboForKind(spec.Kind)
	if !ok {
		return fmt.Errorf("这个入站类型网页暂不支持：%s", spec.Kind)
	}
	if c.Protocol == "trojan" {
		// sing-box 的 trojan 用户只有 name + password，uuid 字段会被 check 拒绝
		// （unknown field "uuid"），所以这里把 UUID 丢掉。
		*user = nodeUser{Name: user.Name, Password: user.Password}
		ib["users"] = []any{map[string]any{"name": user.Name, "password": user.Password}}
	} else {
		ib["users"] = []any{userMap(*user)}
	}
	switch c.Transport {
	case "tcp":
		// 明文 TCP：没有 transport 节
		if strings.TrimSpace(spec.Path) != "" || strings.TrimSpace(spec.Host) != "" ||
			strings.TrimSpace(spec.XHTTPMode) != "" || strings.TrimSpace(spec.ServiceName) != "" {
			return fmt.Errorf("TCP 传输不支持 path / host / mode / service_name")
		}
	case "ws":
		path := "/" + randomHex(6) + "-ws"
		tr := map[string]any{
			"type": "ws", "path": path,
			"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol",
		}
		if err := transportExtra(spec, "ws", tr); err != nil {
			return err
		}
		ib["transport"] = tr
	case "http":
		tr := map[string]any{"type": "http"}
		if err := transportExtra(spec, "http", tr); err != nil {
			return err
		}
		ib["transport"] = tr
	case "grpc":
		tr := map[string]any{"type": "grpc", "service_name": "grpc"}
		if err := transportExtra(spec, "grpc", tr); err != nil {
			return err
		}
		ib["transport"] = tr
	case "quic":
		if strings.TrimSpace(spec.Path) != "" || strings.TrimSpace(spec.Host) != "" ||
			strings.TrimSpace(spec.XHTTPMode) != "" || strings.TrimSpace(spec.ServiceName) != "" {
			return fmt.Errorf("QUIC 传输不支持 path / host / mode / service_name")
		}
		ib["transport"] = map[string]any{"type": "quic"}
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade", "path": "/" + randomHex(6) + "-hu"}
		if err := transportExtra(spec, "httpupgrade", tr); err != nil {
			return err
		}
		ib["transport"] = tr
	case "xhttp":
		tr := map[string]any{"type": "xhttp", "path": "/" + randomHex(6) + "-xhttp"}
		if err := transportExtra(spec, "xhttp", tr); err != nil {
			return err
		}
		ib["transport"] = tr
	default:
		return fmt.Errorf("不支持的传输 %q", c.Transport)
	}
	if useTLS {
		tlsMap := map[string]any{
			"enabled": true, "server_name": sni,
			"certificate_path": certPath, "key_path": keyPath,
		}
		// quic 传输的 TLS 是 QUIC 强制 1.3（不能自定义 ALPN / 版本）
		if err := applyTLSOptions(tlsMap, spec, c.Transport == "quic"); err != nil {
			return err
		}
		ib["tls"] = tlsMap
	}
	return nil
}

// placeholderUser 是脚本在每个入站里放的占位用户：真实用户到量被停用后
// 入站也不会变成空用户（有的协议空 users 起不来，也没法再把人加回去）。
// 网页上一律隐藏它。
const placeholderUser = "tttttt"

// isPlaceholderUserName 判断用户名是不是占位用户：老式是固定 "tttttt"，
// 用户到期停用时补的随机占位用户是 "tttttt-<随机>"（见 randomPlaceholderName）。
func isPlaceholderUserName(name string) bool {
	return name == placeholderUser || strings.HasPrefix(name, placeholderUser+"-")
}

func isPlaceholderUser(m map[string]any) bool {
	// name "tttttt" 是老式占位用户；naive 的用户结构没有 name 字段，
	// 占位用户改用 username "tttttt" 标识（见 addPlaceholderUser）。
	return isPlaceholderUserName(str(m["name"])) || isPlaceholderUserName(str(m["username"]))
}

// addPlaceholderUser 照第一个用户的字段形状补一个占位用户，凭据全部新生成。
func addPlaceholderUser(ib map[string]any) {
	// v1.5.23：socks 空 users 能起（实测 check 通过），不用占位用户，
	// 与 shadowsocks 同款处理；naive 空 users 起不来（missing users），
	// 仍要占位用户，但 naive 的用户结构没有 name 字段，占位用户只写
	// username "tttttt" + password，不写 name。
	// v1.7.11：http / mixed 空 users 能起但等于无认证开放代理，必须留占位
	// 用户兜底；用户结构同为 username + password，占位写法与 naive 一致。
	if ib == nil || str(ib["type"]) == "shadowsocks" || str(ib["type"]) == "socks" {
		return
	}
	users, _ := ib["users"].([]any)
	if len(users) == 0 {
		return
	}
	for _, u := range users {
		if m := obj(u); m != nil && isPlaceholderUser(m) {
			return
		}
	}
	first := obj(users[0])
	if first == nil {
		return
	}
	// username + password 结构、没有 name 字段的协议（naive / http / mixed）：
	// 占位用户只写 username "tttttt"。
	noNameUser := str(ib["type"]) == "naive" || str(ib["type"]) == "http" || str(ib["type"]) == "mixed"
	p := map[string]any{}
	if noNameUser {
		p["username"] = placeholderUser
	} else {
		p["name"] = placeholderUser
	}
	for k, v := range first {
		switch k {
		case "name":
			// 占位用户的 name 已在上面定好（无 name 字段的协议不复制）。
		case "uuid":
			p[k] = newUUID()
		case "password":
			p[k] = randomAPIKey(24)
		case "username":
			// 无 name 字段的协议占位 username 就是 "tttttt"，不随机；其余协议随机。
			if !noNameUser {
				p[k] = "t" + randomHex(6)
			}
		default:
			p[k] = v
		}
	}
	ib["users"] = append(users, p)
}

func userMap(u nodeUser) map[string]any {
	m := map[string]any{"name": u.Name}
	if u.UUID != "" {
		m["uuid"] = u.UUID
	}
	if u.Flow != "" {
		m["flow"] = u.Flow
	}
	if u.Password != "" && u.UUID == "" {
		m["password"] = u.Password
	}
	if u.Username != "" {
		m["username"] = u.Username
	}
	return m
}

// kindNetProtos 返回某类型入站要放行的协议：Net 是 udp 的放 UDP
// （hysteria2 / tuic / QUIC 类），xhttp-udp-tls / naiveproxy 两个都放，其余 TCP。
func kindNetProtos(kind string) []string {
	switch kind {
	case "xhttp-udp-tls", "naiveproxy":
		return []string{"tcp", "udp"}
	}
	if info, ok := nodeKindInfos[kind]; ok && info.Net == "udp" {
		return []string{"udp"}
	}
	return []string{"tcp"}
}

// createNode 建入站：写配置 → 放行端口 → 写链接 → 重建订阅 → 重载。
func createNode(spec nodeCreateSpec) (retNode *node, retErr error) {
	// v1.7.40：偷自己建节点自包含（自动装伪装站网站、写 nginx 配置），
	// 任一步失败把伪装站回滚到建节点前状态，不留半成品入站/半装的服务。
	var ssPrior selfStealState
	var ssTouched bool
	defer func() {
		if retErr == nil || retNode != nil || !ssTouched {
			return
		}
		rollbackSelfStealCreate(ssPrior)
	}()
	if spec.Kind == quickKindAlias {
		spec.Kind = "vmess-ws"
		spec.Quick = true
		if spec.Port == 0 {
			spec.Port = 8101
		}
	}
	// v1.5.17 组合式添加：Kind 为空时按三项选择解析；不合法直接报错。
	if spec.Kind == "" {
		kind, addTLS, err := resolveCombo(spec.Protocol, spec.Transport, spec.Security)
		if err != nil {
			return nil, err
		}
		spec.Kind = kind
		if addTLS {
			spec.AddTLS = true
		}
	}
	// v1.5.32：临时隧道只剩 3 种 WS——新建 XHTTP 类隧道已下线
	// （免费 cf 隧道边缘不支持 XHTTP 流式响应）；已有的 XHTTP 隧道入站
	// 不受影响，照常管理、切回 WS。
	if spec.Quick && !isQuickKind(spec.Kind) {
		return nil, fmt.Errorf("cf隧道只支持 vless-ws、vmess-ws、trojan-ws（XHTTP 类已下线）")
	}
	if spec.Quick && spec.Port == 0 {
		// 临时隧道默认端口 8101（新建弹窗留空即此口径）；被占时下面
		// portInUse 明确报错，不静默改用别的端口。
		spec.Port = 8101
	}
	info, ok := nodeKindInfos[spec.Kind]
	if !ok {
		return nil, fmt.Errorf("不支持的入站类型 %q", spec.Kind)
	}
	actualPort := 0
	if spec.SelfSteal {
		// 偷自己只对 Reality 入站有意义；先把伪装站开好（装选中的
		// 服务、写 nginx 站点），入站 handshake 才有地方指。
		// 下载网盘二进制可能要一会儿，放在 confMu 外面，别堵别的入站操作。
		if info.TLS != "reality" {
			return nil, fmt.Errorf("偷自己只能用在 Reality 入站上")
		}
		desiredPort := spec.Port
		if desiredPort == 0 {
			// 正常 HTTPS 站都在 443，Reality 站 443 伪装最完整。
			desiredPort = 443
		}
		if desiredPort == 443 {
			// 同一域名 443 只能路由一个偷自己入站（直连或 SNI 分流都一样）。
			for _, existing := range scanSelfStealNodes() {
				if existing.PublicPort == 443 ||
					(existing.Port == 443 && existing.Listen != "127.0.0.1" && existing.Listen != "::1") ||
					((existing.Listen == "127.0.0.1" || existing.Listen == "::1") && existing.SNI == strings.TrimSpace(spec.Domain)) {
					return nil, fmt.Errorf("已经有偷自己 443 节点 %s，同一域名只能路由一个；第二个请填非 443 端口，或先删旧节点", existing.File)
				}
			}
		}
		service := strings.TrimSpace(spec.SelfStealService)
		if service == "" {
			if cur := loadSelfStealState(); cur.Enabled && cur.Domain == strings.TrimSpace(spec.Domain) {
				service = cur.Service
			} else {
				service = selfStealSpeedtest
			}
		}
		ssPrior = loadSelfStealState()
		ssTouched = true
		st, err := enableSelfStealForPort(spec.Domain, service, desiredPort)
		if err != nil {
			return nil, fmt.Errorf("伪装站没开起来：%w", err)
		}
		spec.Port = desiredPort
		actualPort = desiredPort
		if desiredPort == 443 && st.Mode == selfStealModeSNI {
			// SNI 分流：入站只听回环后端端口，链接对外仍 443。
			actualPort = st.RealityPort
			spec.Listen = "127.0.0.1"
			spec.PublicPort = 443
		}
	}
	confMu.Lock()
	defer confMu.Unlock()
	number := nextNodeNumber(info.Kind)
	if number == 0 {
		return nil, fmt.Errorf("编号用完了，先清理一些旧入站")
	}
	port := spec.Port
	if actualPort > 0 {
		port = actualPort
	}
	if port == 0 {
		// 临时隧道专用入站固定 8101（脚本也是这样），别的类型随机挑空闲端口
		p, err := pickFreePort(info.Net)
		if err != nil {
			return nil, err
		}
		port = p
	}
	if !validPort(port) {
		return nil, fmt.Errorf("端口必须在 1-65535 之间")
	}
	if portInUse(port, info.Net) {
		return nil, fmt.Errorf("端口 %d 已被占用", port)
	}
	if spec.Quick {
		if tag := quickPortConflict(port, ""); tag != "" {
			return nil, fmt.Errorf("端口 %d 已被入站 %s 占用，换一个端口", port, tag)
		}
	}
	hop := spec.HopMin != 0 || spec.HopMax != 0
	if hop {
		if spec.Kind != "hysteria2" {
			return nil, fmt.Errorf("只有 Hysteria2 能开端口跳跃")
		}
		if err := validateHy2HopRange(spec.HopMin, spec.HopMax); err != nil {
			return nil, err
		}
		if !haveCmd("nft") {
			return nil, fmt.Errorf("没有 nft 命令，开不了端口跳跃")
		}
	}

	// WireGuard：先分配不冲突的隧道网段、生成服务端密钥与主用户 peer，
	// 身份在配置落盘成功后写进 peer 存储（0600），失败整体回滚。
	if spec.Kind == wgKind {
		subnet, err := allocWGSubnet()
		if err != nil {
			return nil, err
		}
		serverPriv, _, err := newWGKeyPair()
		if err != nil {
			return nil, err
		}
		priv, pub, err := newWGKeyPair()
		if err != nil {
			return nil, err
		}
		base := subnet.IP.To4()
		spec.WGSubnet = subnet
		spec.WGServerPriv = serverPriv
		spec.WGMainPeer = &wgPeer{
			Name:       fmt.Sprintf("%s%d", info.UserBase, number),
			PrivateKey: priv, PublicKey: pub,
			Address: net.IPv4(base[0], base[1], base[2], 2).String(),
		}
	}

	// ECH：真正开 TLS 的入站才能开；建前先生成一对密钥，服务端写进 tls.ech，
	// 客户端配置存进 node-meta 用于链接 ech= 参数。
	if spec.ECH {
		tlsOn := info.TLS == "self" || info.TLS == "domain" || info.TLS == "tls" || (info.TLS == "optional" && spec.AddTLS)
		if !tlsOn || info.TLS == "reality" {
			return nil, fmt.Errorf("只有启用 TLS（证书）的入站能开 ECH")
		}
		if strings.TrimSpace(spec.ECHKeyPEM) == "" {
			pubName := strings.TrimSpace(spec.Domain)
			if pubName == "" {
				pubName = strings.TrimSpace(spec.SelfDomain)
			}
			if pubName == "" {
				pubName = strings.TrimSpace(spec.SNI)
			}
			cfgPEM, keyPEM, eerr := generateECHForCreate(pubName)
			if eerr != nil {
				return nil, eerr
			}
			spec.ECHConfigPEM, spec.ECHKeyPEM = cfgPEM, keyPEM
		}
	}
	doc, user, err := buildInboundDoc(spec, number, port)
	if err != nil {
		return nil, err
	}
	// 真实 IP 还原字段建节点时就下发对，别等分钟对账：专用
	// Quick 隧道 cloudflared 本机回源，peers=回环（旧内核退
	// 旧布尔）；SNI 分流偷自己新内核入站收 PROXY 头（stream
	// 已按同一探针渲染直连形态，见 defaultSelfStealRealityProxy）。
	if spec.Quick {
		applyTrustedSource(doc, nodeTrustedSourcePlan(&node{Quick: true}), true)
	}
	if spec.SelfSteal && spec.PublicPort == 443 && spec.Listen == "127.0.0.1" &&
		proxyProtocolReady() {
		if ib := firstInbound(doc); ib != nil {
			ib["proxy_protocol"] = true
		}
	}
	file := fmt.Sprintf("%s-%d.json", info.Kind, number)
	lp := panelPaths()
	if pathExists(filepath.Join(lp.ConfDir, file)) {
		return nil, fmt.Errorf("配置文件 %s 已存在", file)
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return nil, err
	}
	syncEncMarker(file)
	// 自签证书带 SHA-256 指纹时链接用 pinSHA256 校验，不记录 allow_insecure。
	if spec.AllowInsecure {
		if self, pin := docSelfSignedPin(doc); self && pin != "" {
			spec.AllowInsecure = false
		}
	}
	if err := saveNodeMeta(file, buildNodeMetaFromSpec(spec)); err != nil {
		_ = os.Remove(filepath.Join(lp.ConfDir, file))
		return nil, fmt.Errorf("保存节点扩展参数失败: %w", err)
	}
	cleanup := func() {
		_ = os.Remove(filepath.Join(lp.ConfDir, file))
		removeEncMarker(file)
		_ = removeNodeMeta(file)
		if spec.Kind == wgKind {
			_ = purgeWGNode(fmt.Sprintf("%s-%d", info.TagBase, number))
		}
	}
	if spec.Kind == wgKind {
		// 配置已过 sing-box check 并落盘，主用户身份写进 peer 存储；
		// 写不进去就整个回滚，不留一个没人能连的节点。
		wgStoreMu.Lock()
		s, err := loadWGStore()
		if err == nil {
			s.Nodes[fmt.Sprintf("%s-%d", info.TagBase, number)] = []wgPeer{*spec.WGMainPeer}
			err = saveWGStore(s)
		}
		wgStoreMu.Unlock()
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("保存 WireGuard 用户身份失败: %w", err)
		}
	}
	// ShadowTLS 入站裸着走不通：建站时就配好内层 SS + detour
	// （v1.5.24；内层文件只听 127.0.0.1，不对外放行）。
	// 内层配不出来就整个回滚，不留一个裸的 ShadowTLS 入站。
	if info.Proto == "shadowtls" {
		if _, err := ensureInnerSS(describeNode(file, doc)); err != nil {
			_ = removeInnerSS(&node{File: file, Kind: info.Kind, Number: number, Protocol: "shadowtls"})
			cleanup()
			return nil, fmt.Errorf("配内层 SS 失败: %w", err)
		}
		// detour 是 ensureInnerSS 后写的，重读一份，后面链接与返回都用它。
		if d2, err := readNodeDoc(file); err == nil {
			doc = d2
		}
	}

	// 与脚本一致：TCP 一律放行，UDP 类协议放 UDP；xhttp-udp-tls / naive 两个都放。
	// 临时隧道端口默认不放行（v1.5.27）：隧道入站只听 127.0.0.1，
	// cloudflared 连本机，防火墙端口用不上。
	protos := kindNetProtos(spec.Kind)
	if !spec.Quick {
		fwPort := port
		if spec.PublicPort > 0 {
			fwPort = spec.PublicPort
		}
		for _, proto := range protos {
			if err := allowPort(fwPort, proto); err != nil {
				cleanup()
				return nil, fmt.Errorf("放行端口失败: %w", err)
			}
		}
	}

	n := describeNode(file, doc)
	fillNodeCertFields(n)
	n.PortOK["tcp"] = !spec.Quick && contains(protos, "tcp")
	n.PortOK["udp"] = !spec.Quick && contains(protos, "udp")

	links := buildNodeLinks(n, user, nil)
	// Hysteria2 混淆：链接带上 obfs 参数（与脚本 modify_hy2_obfs 同格式）
	if n.Kind == "hysteria2" && len(links) > 0 {
		if o := obj(firstInbound(doc)["obfs"]); o != nil {
			pkt := hy2PktSizes{spec.ServerMin, spec.ServerMax, spec.ClientMin, spec.ClientMax}
			pkt, _ = pkt.normalize()
			body := addQueryParams(strings.Join(links, "\n"), hy2ObfsLinkParams(str(o["type"]), str(o["password"]), pkt)...)
			links = splitLinkLines(body)
		}
	}
	if spec.Quick {
		// 专用临时隧道入站只听 127.0.0.1，直连链接客户端连不上，
		// 只留隧道链接（脚本 add_quick_tunnel_inbound 也是这样，先清空再写隧道链接）
		links = nil
		if err := writeFileAtomic(nodeURLFile(n), []byte(""), 0644); err != nil {
			cleanup()
			return nil, err
		}
	} else if err := writeNodeLinks(n, links); err != nil {
		cleanup()
		return nil, err
	}
	// WireGuard 没有 auth_user，流量统计按用户名匹配不到，不进统计名单。
	if spec.Kind != wgKind {
		_ = addV2RayUser(user.Name)
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	if err := applySingboxReloadSync(); err != nil {
		// 配置已经写好、check 通过，重载失败不算致命：把原因带回去让界面显示
		n.Remark = err.Error()
	}
	n.Links = links
	if hop {
		if err := applyHy2HopRules(n.Number, port, spec.HopMin, spec.HopMax); err != nil {
			return n, fmt.Errorf("入站已创建（%s），但端口跳跃没开：%v", n.File, err)
		}
		if err := setHy2LinkMport(n, port, spec.HopMin, spec.HopMax); err != nil {
			return n, err
		}
		n.HopOn, n.HopRange = true, fmt.Sprintf("%d-%d", spec.HopMin, spec.HopMax)
		n.Links = readNodeLinks(n)
		_ = rebuildSubFile()
		_ = refreshUserSubs()
	}
	if o := obj(firstInbound(doc)["obfs"]); o != nil {
		n.ObfsOn, n.ObfsType = true, str(o["type"])
	}
	if n.Kind == "hysteria2" {
		pkt := hy2PktSizes{spec.ServerMin, spec.ServerMax, spec.ClientMin, spec.ClientMax}
		pkt, _ = pkt.normalize()
		n.ObfsServerMin, n.ObfsServerMax = pkt.ServerMin, pkt.ServerMax
		n.ObfsClientMin, n.ObfsClientMax = pkt.ClientMin, pkt.ClientMax
	}

	if spec.Quick {
		// 与脚本 add_quick_tunnel_inbound 一样：写 dedicated 标记，直接把隧道拉起来
		_ = os.MkdirAll(lp.QuickDir, 0755)
		_ = writeFileAtomic(filepath.Join(lp.QuickDir, fmt.Sprintf("%s-%d.dedicated", n.Kind, n.Number)), nil, 0644)
		started, err := quickStart(file)
		if err != nil {
			// 入站已经建好，隧道没起来也要能用（用户可以稍后在面板里再启动）
			return n, fmt.Errorf("入站已创建（%s），但 cf隧道没起来：%v", n.File, err)
		}
		return started, nil
	}
	// v1.7.63：建节点时顺带填的主用户配额 / 到期，创建后写入现有机制。
	// 只有 username 的协议（socks5 / http / mixed / naive）在统计里按 username 认人，
	// 限额文件要用它，用合成的 name 写进去不会生效。
	if spec.TrafficGB > 0 || spec.ExpireDays > 0 {
		quotaName := user.Name
		if user.Username != "" {
			quotaName = user.Username
		}
		if err := applyCreateQuota(quotaName, spec.TrafficGB, spec.ExpireDays); err != nil {
			return n, fmt.Errorf("入站已创建（%s），但配额没写成：%v", n.File, err)
		}
	}
	// 绑定出站：写入一条「整节点 inbound:[tag] → 出站」的分流规则（走现有规则存储）。
	if strings.TrimSpace(spec.BoundOutbound) != "" {
		if err := applyNodeBindRule(n.Tag, spec.BoundOutbound); err != nil {
			return n, fmt.Errorf("入站已创建（%s），但绑定出站失败：%v", n.File, err)
		}
	} else if spec.Sniff {
		// 嗅探规则写在 fanout-route.json 里，要重写一次配置。
		_ = resyncFanoutAfterNodeChange()
	}
	return n, nil
}

// ---- 生成链接 ----

// snellLinkPSK 把 psk 转成链接里用的 base64url 形式。
// v1.5.23 起入站配置里的 psk 本身就是 base64url，这里是恒等；
// 老入站（v1.5.21/22 建的，配置里是标准 base64）仍会转一次，
// 迁移完成前链接与配置可能暂时不一致，见 fillNodeRuntime。
// 标准 base64 的 +、/、= 在 URI userinfo 里会打断解析：Throne 把第一个 / 之前
// 当成 host，既找不到 server_port 也找不到 psk，导入失败。
// 解不出来（已是 base64url 或手改的陌生值）就原样返回，不破坏现有链接。
func snellLinkPSK(psk string) string {
	raw, err := base64.StdEncoding.DecodeString(psk)
	if err != nil {
		return psk
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// fixSnellPSKInLink 把一条 snell 链接 userinfo 里的 psk 转成 base64url；
// 不是 snell 链接、或 psk 已经是 base64url、或解不出来，原样返回。
func fixSnellPSKInLink(line string) string {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "snell://") {
		return line
	}
	rest := line[len("snell://"):]
	at := strings.Index(rest, "@")
	if at < 0 {
		return line
	}
	if fixed := snellLinkPSK(rest[:at]); fixed != rest[:at] {
		return "snell://" + fixed + rest[at:]
	}
	return line
}

// buildNodeLinks 生成一个入站的分享链接（脚本的格式，含自签证书指纹）。
// shadow 用于给用户生成链接时借用原链接的 Host/SNI（比如 CDN、隧道链接）。
// 建节点时填的自定义备注、外部地址端口、TLS/Reality/ECH 链接开关统一在
// applyNodeLinkMeta 里补上；基础模板不动。
func buildNodeLinks(n *node, user nodeUser, shadow []string) []string {
	if len(shadow) > 0 {
		return shadow
	}
	lines := buildNodeLinksBase(n, user, shadow)
	return applyNodeLinkMeta(lines, n)
}

func buildNodeLinksBase(n *node, user nodeUser, shadow []string) []string {
	if len(shadow) > 0 {
		return shadow
	}
	if n.Kind == wgKind {
		// WG 链接带该用户自己的私钥：只能从 peer 存储取，存储里没有
		// 这个用户就不生成（绝不拿别人的私钥拼链接）。
		peer, ok := wgPeerOf(n.Tag, user.Name)
		if !ok {
			return nil
		}
		host := hostPublicIP()
		if host == "" {
			host = "<本机IP>"
		}
		if strings.TrimSpace(n.ExternalHost) != "" {
			host = strings.TrimSpace(n.ExternalHost)
		}
		port := n.Port
		if n.ExternalPort > 0 {
			port = n.ExternalPort
		}
		mtu := n.WGMTU
		if mtu == 0 {
			mtu = wgDefaultMTU
		}
		return []string{wgLink(host, port, mtu, peer, n.WGServerPub, nodeLinkRemark(n))}
	}
	host := hostPublicIP()
	if host == "" {
		host = "<本机IP>"
	}
	if n.SelfSteal && n.SNI != "" {
		// 偷自己链接地址直接用域名（DNS 本来就指这台服务器），
		// 地址/SNI/证书全对得上。
		host = n.SNI
	}
	if strings.TrimSpace(n.ExternalHost) != "" {
		host = strings.TrimSpace(n.ExternalHost)
	}
	port := n.Port
	if n.PublicPort > 0 {
		port = n.PublicPort
	}
	if n.ExternalPort > 0 {
		port = n.ExternalPort
	}
	path := n.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	// 自签证书要带指纹，客户端才肯连（v1.7.63 与 openssl 同款大写冒号 + %3A 编码）。
	// 有 SHA-256 指纹时链接用 pinSHA256 校验，不再自动开启 insecure=1（允许不安全连接）；
	// 只有读不出指纹的自签证书才退回旧的 insecure=1。
	selfSigned, fingerprint := nodeSelfSignedPin(n)
	insecure := selfSigned && fingerprint == ""
	certHex := ""
	if selfSigned && fingerprint != "" {
		certHex = certFingerprints(n.CertPath).SHA256
	}
	// 自签证书的链接 SNI：绑了指定域名的自签证书就用那个域名，
	// 共享自签证书（没写 server_name）才回退到 www.bing.com。
	selfSNI := n.SNI
	if selfSNI == "" {
		selfSNI = "www.bing.com"
	}
	remark := nodeLinkRemark(n)
	eq := urlEscape(remark)

	switch n.Kind {
	case "trojan-reality", "trojan-http-reality", "trojan-grpc-reality", "trojan-xhttp-reality":
		priv := realityPrivateKeyOf(n)
		pub, _ := realityPublicKey(priv)
		sid := realityShortIDOf(n)
		sni := n.SNI
		if sni == "" {
			sni = n.Handshake
			if sni == "" {
				sni = defaultRealitySNI()
			}
		}
		q := "security=reality&sni=" + sni + "&fp=" + realityFPOf(n) + "&pbk=" + pub + "&sid=" + sid
		switch n.Kind {
		case "trojan-reality":
			q += "&type=tcp"
		case "trojan-http-reality":
			q += "&type=http"
		case "trojan-grpc-reality":
			q += "&type=grpc&serviceName=" + nodeServiceName(n)
		case "trojan-xhttp-reality":
			q += "&type=xhttp&path=" + path + "&mode=" + nodeXHTTPMode(n)
		}
		return []string{fmt.Sprintf("trojan://%s@%s:%d?%s#%s", user.Password, bracketIPv6(host), port, q, eq)}
	case "vless-reality", "http-reality", "grpc-reality", "xhttp-reality":
		priv := realityPrivateKeyOf(n)
		pub, _ := realityPublicKey(priv)
		sid := realityShortIDOf(n)
		sni := n.SNI
		if sni == "" {
			sni = n.Handshake
			if sni == "" {
				sni = defaultRealitySNI()
			}
		}
		fp := realityFPOf(n)
		q := vlessEncParam(n) + "&security=reality&sni=" + sni + "&fp=" + fp + "&pbk=" + pub + "&sid=" + sid
		switch n.Kind {
		case "vless-reality":
			// v1.7.27：flow 跟主用户走（可选无）；与脚本模板同序。
			q = vlessEncParam(n) + "&flow=" + user.Flow + "&security=reality&sni=" + sni + "&fp=" + fp + "&pbk=" + pub + "&sid=" + sid + "&type=tcp&headerType=none"
			if user.Flow == "" {
				q = vlessEncParam(n) + "&security=reality&sni=" + sni + "&fp=" + fp + "&pbk=" + pub + "&sid=" + sid + "&type=tcp&headerType=none"
			}
		case "http-reality":
			q += "&type=http"
		case "grpc-reality":
			q += "&type=grpc&serviceName=" + nodeServiceName(n)
		case "xhttp-reality":
			q += "&type=xhttp&path=" + path + "&mode=" + nodeXHTTPMode(n)
		}
		return []string{fmt.Sprintf("vless://%s@%s:%d?%s#%s", user.UUID, bracketIPv6(host), port, q, eq)}
	case "vless-tcp-tls":
		sni := n.SNI
		if sni == "" {
			if selfSigned {
				sni = selfSNI
			} else {
				sni = host
			}
		}
		q := fmt.Sprintf("%s&security=tls&sni=%s&type=tcp", vlessEncParam(n), sni)
		if user.Flow != "" {
			q = fmt.Sprintf("%s&flow=%s&security=tls&sni=%s&type=tcp", vlessEncParam(n), user.Flow, sni)
		}
		// 自签证书：有 SHA-256 指纹时带 Xray/v2rayN/Throne 标准的 pcs 固定校验，不开 allowInsecure；
		// 读不出指纹才退回 allowInsecure=1。
		if selfSigned && certHex != "" {
			q += "&pcs=" + certHex
		} else if insecure {
			q += "&allowInsecure=1&insecure=1"
		}
		return []string{fmt.Sprintf("vless://%s@%s:%d?%s#%s", user.UUID, bracketIPv6(host), port, q, eq)}
	case "hysteria2":
		q := "alpn=h3"
		if selfSigned && fingerprint != "" {
			q = "sni=" + selfSNI + "&pinSHA256=" + fingerprint + "&alpn=h3"
		} else if insecure {
			q = "insecure=1&sni=" + selfSNI + "&pinSHA256=" + fingerprint + "&alpn=h3"
		} else if n.SNI != "" {
			q = "sni=" + n.SNI + "&alpn=h3"
		}
		return []string{fmt.Sprintf("hysteria2://%s@%s:%d/?%s#%s", user.Password, bracketIPv6(host), port, q, eq)}
	case "tuic":
		congestion := n.Congestion
		if congestion == "" {
			congestion = "bbr"
		}
		q := "congestion_control=" + congestion + "&udp_relay_mode=native&alpn=h3"
		if selfSigned && fingerprint != "" {
			q = "sni=" + selfSNI + "&pinSHA256=" + fingerprint + "&congestion_control=" + congestion + "&udp_relay_mode=native&alpn=h3"
		} else if insecure {
			// v1.7.63 补全 tuic 自签证书链接指纹（与 hysteria2 / anytls 一致）
			q = "insecure=1&sni=" + selfSNI + "&pinSHA256=" + fingerprint + "&congestion_control=" + congestion + "&udp_relay_mode=native&alpn=h3"
		} else if n.SNI != "" {
			q = "sni=" + n.SNI + "&congestion_control=" + congestion + "&udp_relay_mode=native&alpn=h3"
		}
		return []string{fmt.Sprintf("tuic://%s:%s@%s:%d/?%s#%s", user.UUID, user.Password, bracketIPv6(host), port, q, eq)}
	case "anytls":
		q := ""
		if selfSigned && fingerprint != "" {
			q = "sni=" + selfSNI + "&pinSHA256=" + fingerprint
		} else if insecure {
			q = "insecure=1&sni=" + selfSNI + "&pinSHA256=" + fingerprint
		} else if n.SNI != "" {
			q = "sni=" + n.SNI
		}
		return []string{fmt.Sprintf("anytls://%s@%s:%d?%s#%s", user.Password, bracketIPv6(host), port, q, eq)}
	case "socks5":
		return []string{fmt.Sprintf("socks://%s:%s@%s:%d#%s", user.Username, user.Password, bracketIPv6(host), port, eq)}
	case "http-proxy":
		// TLS 时链接走 https，主机写证书域名（客户端按域名校验证书）。
		if n.TLS {
			sni := n.SNI
			if sni == "" {
				sni = host
			}
			return []string{fmt.Sprintf("https://%s:%s@%s:%d#%s", user.Username, user.Password, sni, port, eq)}
		}
		return []string{fmt.Sprintf("http://%s:%s@%s:%d#%s", user.Username, user.Password, bracketIPv6(host), port, eq)}
	case "mixed":
		// 无 TLS 时同端口两种用法各一条链接：SOCKS5 与 HTTP 代理。
		// 带 TLS 时只给 HTTPS 代理链接：SOCKS 出站没有 TLS 字段（sing-box
		// 客户端 check 直接报 unknown field "tls"），明文 socks:// 链接连不上，
		// 给出去只会误导；HTTP 代理走 TLS 是实测可用的那条路。
		if n.TLS {
			sni := n.SNI
			if sni == "" {
				sni = host
			}
			return []string{fmt.Sprintf("https://%s:%s@%s:%d#%s", user.Username, user.Password, sni, port, eq)}
		}
		socks := fmt.Sprintf("socks://%s:%s@%s:%d#%s", user.Username, user.Password, bracketIPv6(host), port, eq)
		return []string{socks, fmt.Sprintf("http://%s:%s@%s:%d#%s", user.Username, user.Password, bracketIPv6(host), port, eq)}
	case "naiveproxy":
		sni := n.SNI
		if sni == "" {
			sni = host
		}
		h2 := fmt.Sprintf("naive+https://%s:%s@%s:%d?security=tls&sni=%s&insecure=0#%s", user.Username, user.Password, sni, port, sni, eq)
		h3 := fmt.Sprintf("naive+quic://%s:%s@%s:%d?congestion_control=bbr&security=tls&sni=%s&insecure=0#%s", user.Username, user.Password, sni, port, sni, eq)
		return []string{h2, h3}
	case "vless-xhttp":
		sec := "none"
		q := ""
		if n.TLS {
			sec = "tls"
			q = "&sni=" + n.SNI
		}
		return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=%s%s&type=xhttp&path=%s#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), sec, q, path, eq)}
	case "xhttp-udp-tls":
		sni := n.SNI
		if sni == "" {
			sni = host
		}
		return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=tls&sni=%s&type=xhttp&alpn=h3&path=%s#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), sni, path, eq)}
	case "vmess-ws", "vless-ws":
		tls := "none"
		if n.TLS {
			tls = "tls"
		}
		if n.Kind == "vmess-ws" {
			vm := map[string]any{
				"v": "2", "ps": remark, "add": host, "port": strconv.Itoa(port),
				"id": user.UUID, "aid": "0", "encryption": "auto",
				"net": "ws", "type": "auto", "path": path + "?ed=2048",
			}
			if n.TLS {
				vm["host"] = n.SNI
				vm["tls"] = "tls"
				vm["sni"] = n.SNI
				vm["alpn"] = ""
				vm["fp"] = "firefox"
				vm["allowInsecure"] = false
			}
			return []string{vmessLink(vm)}
		}
		q := "ed=2048&eh=Sec-WebSocket-Protocol&" + vlessEncParam(n) + "&security=" + tls
		if n.TLS {
			q += "&sni=" + n.SNI
		}
		q += "&type=ws&path=" + path + "?ed=2048"
		return []string{fmt.Sprintf("vless://%s@%s:%d?%s#%s", user.UUID, bracketIPv6(host), port, q, eq)}
	case "vless-tcp", "vless-http", "vless-http-tls", "vless-grpc", "vless-grpc-tls",
		"vless-quic-tls", "vless-httpupgrade", "vless-httpupgrade-tls",
		"vmess-tcp", "vmess-tcp-tls", "vmess-http", "vmess-http-tls",
		"vmess-grpc", "vmess-grpc-tls", "vmess-quic-tls",
		"vmess-httpupgrade", "vmess-httpupgrade-tls", "vmess-xhttp",
		"trojan-tcp", "trojan-tcp-tls", "trojan-ws",
		"trojan-http", "trojan-http-tls", "trojan-grpc", "trojan-grpc-tls",
		"trojan-quic-tls", "trojan-httpupgrade", "trojan-httpupgrade-tls", "trojan-xhttp":
		return streamLink(n, user, host, port, path, remark, eq)
	case "shadowsocks":
		// ss 链接用第二种写法（只有 userinfo 部分 base64），host:port 在外面，
		// 改端口、订阅取凭据才能直接解析。
		ui := base64.RawURLEncoding.EncodeToString([]byte(n.Method + ":" + user.Password))
		return []string{fmt.Sprintf("ss://%s@%s:%d#%s", ui, bracketIPv6(host), port, eq)}
	case "snell":
		// snell://<psk>@<host>:<port>?version=6&mode=<mode>#<remark>
		// （Throne 只认 v4/v6，v6 链接同款格式；psk 是合成用户的 Password）。
		mode := n.SnellMode
		if mode == "" {
			mode = "default"
		}
		return []string{fmt.Sprintf("snell://%s@%s:%d?version=6&mode=%s#%s", snellLinkPSK(user.Password), bracketIPv6(host), port, mode, eq)}
	case "shadowtls":
		q := fmt.Sprintf("version=%d", shadowtlsVersionOf(n))
		if n.Handshake != "" {
			q += "&sni=" + n.Handshake
		}
		return []string{fmt.Sprintf("shadowtls://%s@%s:%d?%s#%s", user.Password, bracketIPv6(host), port, q, eq)}
	}
	if len(n.Links) > 0 {
		return n.Links
	}
	return nil
}

// linkSNI 取链接里的 sni：入站有 server_name 就用它，没有用本机 IP。
func linkSNI(n *node, host string) string {
	if n.SNI != "" {
		return n.SNI
	}
	return host
}

// shadowtlsVersionOf 从入站配置里读 ShadowTLS 版本（链接 version 参数用）。
func shadowtlsVersionOf(n *node) int {
	doc, err := readNodeDoc(n.File)
	if err != nil {
		return 3
	}
	ib := firstInbound(doc)
	if ib == nil {
		return 3
	}
	if v := num(ib["version"]); v >= 1 && v <= 3 {
		return int(v)
	}
	return 3
}

// streamLink 给组合式新建的流式入站（VLESS / VMess / Trojan）生成直连链接。
// 只给新类型用；14 种老类型的链接格式一字不动。
func streamLink(n *node, user nodeUser, host string, port int, path, remark, eq string) []string {
	c, ok := comboForKind(n.Kind)
	if !ok {
		return nil
	}
	switch c.Protocol {
	case "vless":
		sec := "none"
		q := ""
		if n.TLS {
			sec = "tls"
			q = "&sni=" + linkSNI(n, host)
		}
		switch c.Transport {
		case "tcp":
			return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=%s%s&type=tcp#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), sec, q, eq)}
		case "http":
			return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=%s%s&type=http#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), sec, q, eq)}
		case "grpc":
			return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=%s%s&type=grpc&serviceName=%s#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), sec, q, nodeServiceName(n), eq)}
		case "quic":
			return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=tls&sni=%s&type=quic#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), linkSNI(n, host), eq)}
		case "httpupgrade":
			return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=%s%s&type=httpupgrade&path=%s#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), sec, q, path, eq)}
		case "xhttp":
			return []string{fmt.Sprintf("vless://%s@%s:%d?%s&security=%s%s&type=xhttp&path=%s#%s", user.UUID, bracketIPv6(host), port, vlessEncParam(n), sec, q, path, eq)}
		}
	case "vmess":
		vm := map[string]any{
			"v": "2", "ps": remark, "add": host, "port": strconv.Itoa(port),
			"id": user.UUID, "aid": "0", "encryption": "auto",
			"net": c.Transport, "type": "auto",
		}
		switch c.Transport {
		case "tcp":
			vm["type"] = "none"
		case "grpc":
			vm["path"] = nodeServiceName(n)
		case "httpupgrade", "xhttp":
			vm["path"] = path
		}
		if n.TLS {
			hostHdr := n.SNI
			if strings.TrimSpace(n.TransportHost) != "" {
				hostHdr = strings.TrimSpace(n.TransportHost)
			}
			vm["host"] = hostHdr
			vm["tls"] = "tls"
			vm["sni"] = n.SNI
			vm["alpn"] = ""
			vm["fp"] = realityFPOf(n)
			vm["allowInsecure"] = false
		}
		return []string{vmessLink(vm)}
	case "trojan":
		sec := "none"
		q := ""
		if n.TLS {
			sec = "tls"
			q = "&sni=" + linkSNI(n, host)
		}
		switch c.Transport {
		case "tcp":
			return []string{fmt.Sprintf("trojan://%s@%s:%d?security=%s%s&type=tcp#%s", user.Password, bracketIPv6(host), port, sec, q, eq)}
		case "ws":
			// 与脚本 trojan-ws 的 CDN 链接同款格式；明文时没有 sni/host。
			if n.TLS {
				return []string{fmt.Sprintf("trojan://%s@%s:%d?ed=2048&eh=Sec-WebSocket-Protocol&security=tls&sni=%s&type=ws&host=%s&path=%s?ed=2048#%s", user.Password, bracketIPv6(host), port, n.SNI, n.SNI, path, eq)}
			}
			return []string{fmt.Sprintf("trojan://%s@%s:%d?ed=2048&eh=Sec-WebSocket-Protocol&security=none&type=ws&path=%s?ed=2048#%s", user.Password, bracketIPv6(host), port, path, eq)}
		case "http":
			return []string{fmt.Sprintf("trojan://%s@%s:%d?security=%s%s&type=http#%s", user.Password, bracketIPv6(host), port, sec, q, eq)}
		case "grpc":
			return []string{fmt.Sprintf("trojan://%s@%s:%d?security=%s%s&type=grpc&serviceName=%s#%s", user.Password, bracketIPv6(host), port, sec, q, nodeServiceName(n), eq)}
		case "quic":
			return []string{fmt.Sprintf("trojan://%s@%s:%d?security=tls&sni=%s&type=quic#%s", user.Password, bracketIPv6(host), port, linkSNI(n, host), eq)}
		case "httpupgrade":
			return []string{fmt.Sprintf("trojan://%s@%s:%d?security=%s%s&type=httpupgrade&path=%s#%s", user.Password, bracketIPv6(host), port, sec, q, path, eq)}
		case "xhttp":
			return []string{fmt.Sprintf("trojan://%s@%s:%d?security=%s%s&type=xhttp&path=%s#%s", user.Password, bracketIPv6(host), port, sec, q, path, eq)}
		}
	}
	return nil
}

// nodeLinkRemark 跟脚本一样带国旗：取不到国家时退回国旗以外的固定文案。
func nodeLinkRemark(n *node) string {
	if n.CustomRemark != "" {
		return n.CustomRemark
	}
	emoji := nodeRemarkEmoji
	switch n.Kind {
	case "vless-reality":
		return emoji + "vless_tcp_reality"
	case "hysteria2":
		return emoji + "hysteria2"
	case "tuic":
		return emoji + "tuic"
	case "http-reality":
		return emoji + "http_reality"
	case "grpc-reality":
		return emoji + "grpc_reality"
	case "anytls":
		return emoji + "anytls"
	case "socks5":
		return emoji + "socks_port"
	case "xhttp-reality":
		return emoji + "vless_xhttp_reality"
	case "vless-xhttp":
		return emoji + "xhttp"
	case "xhttp-udp-tls":
		return emoji + "xhttp-udptsl"
	case "vless-tcp-tls":
		return emoji + "vless_tcp_tls"
	case "naiveproxy":
		return emoji + "naive_h2"
	case "vmess-ws":
		return emoji + "vmess_ws"
	case "vless-ws":
		return emoji + "vless_ws"
	case "vless-tcp":
		return emoji + "vless_tcp"
	case "vless-http":
		return emoji + "vless_http"
	case "vless-http-tls":
		return emoji + "vless_http_tls"
	case "vless-grpc":
		return emoji + "vless_grpc"
	case "vless-grpc-tls":
		return emoji + "vless_grpc_tls"
	case "vless-quic-tls":
		return emoji + "vless_quic_tls"
	case "vless-httpupgrade":
		return emoji + "vless_httpupgrade"
	case "vless-httpupgrade-tls":
		return emoji + "vless_httpupgrade_tls"
	case "vmess-tcp":
		return emoji + "vmess_tcp"
	case "vmess-tcp-tls":
		return emoji + "vmess_tcp_tls"
	case "vmess-http":
		return emoji + "vmess_http"
	case "vmess-http-tls":
		return emoji + "vmess_http_tls"
	case "vmess-grpc":
		return emoji + "vmess_grpc"
	case "vmess-grpc-tls":
		return emoji + "vmess_grpc_tls"
	case "vmess-quic-tls":
		return emoji + "vmess_quic_tls"
	case "vmess-httpupgrade":
		return emoji + "vmess_httpupgrade"
	case "vmess-httpupgrade-tls":
		return emoji + "vmess_httpupgrade_tls"
	case "vmess-xhttp":
		return emoji + "vmess_xhttp"
	case "trojan-tcp":
		return emoji + "trojan_tcp"
	case "trojan-tcp-tls":
		return emoji + "trojan_tcp_tls"
	case "trojan-reality":
		return emoji + "trojan_reality"
	case "trojan-ws":
		return emoji + "trojan_ws"
	case "trojan-http":
		return emoji + "trojan_http"
	case "trojan-http-tls":
		return emoji + "trojan_http_tls"
	case "trojan-grpc":
		return emoji + "trojan_grpc"
	case "trojan-grpc-tls":
		return emoji + "trojan_grpc_tls"
	case "trojan-quic-tls":
		return emoji + "trojan_quic_tls"
	case "trojan-httpupgrade":
		return emoji + "trojan_httpupgrade"
	case "trojan-httpupgrade-tls":
		return emoji + "trojan_httpupgrade_tls"
	case "trojan-xhttp":
		return emoji + "trojan_xhttp"
	case "shadowsocks":
		return emoji + "shadowsocks"
	case "shadowtls":
		return emoji + "shadowtls"
	case "snell":
		return emoji + "snell"
	case "http-proxy":
		if n.TLS {
			return emoji + "https_proxy"
		}
		return emoji + "http_proxy"
	case "mixed":
		return emoji + "mixed"
	case "trojan-http-reality":
		return emoji + "trojan_http_reality"
	case "trojan-grpc-reality":
		return emoji + "trojan_grpc_reality"
	case "trojan-xhttp-reality":
		return emoji + "trojan_xhttp_reality"
	}
	return emoji + n.Kind
}

func vmessLink(vm map[string]any) string {
	blob, _ := json.Marshal(vm)
	return "vmess://" + base64.StdEncoding.EncodeToString(blob)
}

// writeNodeLinks 写 /etc/sing-box/url/{类型}-{编号}.txt。
func writeNodeLinks(n *node, links []string) error {
	lp := panelPaths()
	if len(links) == 0 {
		return nil
	}
	path := filepath.Join(lp.URLDir, n.File[:len(n.File)-len(".json")]+".txt")
	body := strings.Join(links, "\n") + "\n"
	return writeFileAtomic(path, []byte(body), 0644)
}

// readNodeLinks 读一个入站自己的链接文件。
func readNodeLinks(n *node) []string {
	lp := panelPaths()
	path := filepath.Join(lp.URLDir, fmt.Sprintf("%s-%d.txt", n.Kind, n.Number))
	blob, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(blob), "\n") {
		if s := strings.TrimSpace(line); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// isCDNRemark 链接备注是不是 CDN 变体行。脚本 enable_ws_cdn 与面板
// enableCDN 都写「…_cdn」结尾（脚本 get_inbound_cdn_domain 同款判断），
// 但用户改过备注、别的脚本/手工生成的链接常写成「xx-cdn」「CDN-xx」
// 「xx CDN」：备注先按 %xx 解码，含大写 CDN，或按非字母数字切开后
// 有一段（不分大小写）就是 cdn，都算。隧道行（Tunnel- / 临时隧道 /
// QuickTunnel-）不算，免得把隧道域名当 CDN 域名去删回源规则。
func isCDNRemark(remark string) bool {
	if u, err := unescapePath(remark); err == nil {
		remark = u
	}
	if remark == "" || strings.Contains(remark, "Tunnel-") || strings.Contains(remark, "临时隧道") {
		return false
	}
	if isCDNNegated(remark) {
		return false
	}
	if strings.Contains(remark, "CDN") {
		return true
	}
	for _, tok := range strings.FieldsFunc(strings.ToLower(remark), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if tok == "cdn" {
			return true
		}
	}
	return false
}

// cdnNegRe 备注里「不是 CDN」的写法：nocdn / no-cdn / no_cdn / non-cdn /
// not cdn / without cdn / w/o cdn，以及 非CDN / 无CDN / 不走CDN / 不用CDN /
// 不经CDN / 未走CDN / 没走CDN / 没有CDN / 免CDN（中间可夹空格、-、_、括号）。
// 按小写匹配。
var cdnNegRe = regexp.MustCompile(`(?:(?:^|[^a-z0-9])(?:no|non|not|without|w/o)|非|无|不走|不用|不经|不过|未走|未用|没走|没用|没有|免)[\s_\-()（）\[\]【】]*cdn`)

// isCDNNegated 备注明说不走 CDN（「HK-noCDN」「NoCDN」「非CDN」「不走CDN」
// 「直连(无CDN)」）：只看「CDN 子串」会误判成 CDN 行，删节点时把直连域名
// 的 DNS 记录当 CDN 删掉。备注同时带「直连」与 CDN 字样也按直连算。
func isCDNNegated(remark string) bool {
	l := strings.ToLower(remark)
	if !strings.Contains(l, "cdn") {
		return false
	}
	if strings.Contains(l, "直连") {
		return true
	}
	return cdnNegRe.MatchString(l)
}

// cdnLinkDomain 判断一行分享链接是不是 CDN 变体行（与 nodeCDNDomains 同一套
// 口径：非 vmess 看 fragment 备注，vmess 解 base64 看 ps），是就返回它的 CDN
// 域名（sni 优先，为空退回 host；多 host 取第一个）。enableCDN 去重旧行、
// disableCDN 删除对应行与 nodeCDNDomains 共用它，避免备注写法/ vmess 编码
// 让「关掉 CDN 却删不掉链接行」。
func cdnLinkDomain(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	var dom string
	if strings.HasPrefix(line, "vmess://") {
		if vm, ok := decodeVmess(line); ok {
			if ps, _ := vm["ps"].(string); isCDNRemark(ps) {
				dom, _ = vm["sni"].(string)
				if strings.TrimSpace(dom) == "" {
					dom, _ = vm["host"].(string)
				}
			}
		}
	} else if isCDNRemark(fragmentOf(line)) {
		dom = queryValue(line, "sni")
		if strings.TrimSpace(dom) == "" {
			dom = queryValue(line, "host")
		}
	}
	if u, err := unescapePath(dom); err == nil {
		dom = u
	}
	// host 可能写成逗号分隔多个（ws 多 Host），取第一个。
	if i := strings.IndexByte(dom, ','); i >= 0 {
		dom = dom[:i]
	}
	return strings.TrimSpace(dom)
}

// nodeCDNDomains 找 CDN 链接行里的域名（与脚本 get_inbound_cdn_domain 一致，
// 但备注认得更宽，见 isCDNRemark）。域名取 sni；sni 为空（Cloudflare 非 TLS
// 端口 80/8080/2052… 的 security=none 链接只带 host=）退回 host 参数，vmess
// 同理 sni 空取 "host"。
func nodeCDNDomains(n *node) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range n.Links {
		dom := cdnLinkDomain(line)
		if dom != "" && !seen[dom] {
			seen[dom] = true
			out = append(out, dom)
		}
	}
	return out
}

// realityPrivateKeyOf 从入站配置里取 Reality 私钥。
func realityPrivateKeyOf(n *node) string {
	doc, err := readNodeDoc(n.File)
	if err != nil {
		return ""
	}
	ib := firstInbound(doc)
	if ib == nil {
		return ""
	}
	if tls := obj(ib["tls"]); tls != nil {
		if r := obj(tls["reality"]); r != nil {
			return str(r["private_key"])
		}
	}
	return ""
}

func realityShortIDOf(n *node) string {
	doc, err := readNodeDoc(n.File)
	if err != nil {
		return ""
	}
	ib := firstInbound(doc)
	if ib == nil {
		return ""
	}
	if tls := obj(ib["tls"]); tls != nil {
		if r := obj(tls["reality"]); r != nil {
			if ids := strList(r["short_id"]); len(ids) > 0 {
				return ids[0]
			}
		}
	}
	return ""
}

// newRealityKeyPair 生成 X25519 密钥对（base64url，无填充，与 sing-box 一致）。
func newRealityKeyPair() (priv string, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	priv = base64.RawURLEncoding.EncodeToString(k.Bytes())
	pub = base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	return priv, pub, nil
}

// newUUID 生成 v4 UUID。
func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// randomHex 生成随机十六进制串（WS 路径、Reality short_id）。
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// randomAPIKey 生成 [A-Za-z0-9] 口令，长度与脚本一致（15/16/24）。
func randomAPIKey(n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	for i := range b {
		b[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(b)
}

// freePort 让内核给一个空闲端口。
func pickFreePort(proto string) (int, error) {
	switch proto {
	case "udp":
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return 0, fmt.Errorf("找不到空闲 UDP 端口: %w", err)
		}
		defer pc.Close()
		return pc.LocalAddr().(*net.UDPAddr).Port, nil
	default:
		l, err := net.Listen("tcp", ":0")
		if err != nil {
			return 0, fmt.Errorf("找不到空闲 TCP 端口: %w", err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port, nil
	}
}

// portInUse 检查端口有没有被别的东西占着。
func portInUse(port int, proto string) bool {
	if proto == "udp" {
		pc, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
		if err != nil {
			return true
		}
		_ = pc.Close()
		return false
	}
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		// 没权限绑低端口（非 root 跑）不等于被占：没人听就算空闲。
		if errors.Is(err, syscall.EACCES) {
			c, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
			if derr != nil {
				return false
			}
			_ = c.Close()
		}
		return true
	}
	_ = l.Close()
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// urlEscape 按 @uri 的规则转义备注（空格→%20，中文保留）。
func urlEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~', c >= 0x80:
			b.WriteByte(c)
		default:
			b.WriteString(fmt.Sprintf("%%%02X", c))
		}
	}
	return b.String()
}

func queryValue(link, key string) string {
	i := strings.Index(link, "?")
	if i < 0 {
		return ""
	}
	rest := link[i+1:]
	if j := strings.Index(rest, "#"); j >= 0 {
		rest = rest[:j]
	}
	pat := regexp.MustCompile(`(^|&)` + regexp.QuoteMeta(key) + `=([^&]*)`)
	if m := pat.FindStringSubmatch(rest); m != nil {
		return m[2]
	}
	return ""
}

func fragmentOf(link string) string {
	i := strings.LastIndex(link, "#")
	if i < 0 {
		return ""
	}
	return link[i+1:]
}
