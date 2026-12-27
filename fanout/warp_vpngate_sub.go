package main

// WARP 订阅（v1.7.84 起，v1.7.87 拆成两组独立订阅）。
//
// 同一路径前缀 /sub-warp/<token> 由两组独立令牌/状态区分：
//   - vpngate：WARP 直连 + 全部 VPN Gate 出口（OpenVPN 配置档 JSON）；
//   - endpoints：WARP 直连 + 官方端点批量展开（普通 WARP 身份：WG 网段
//     ×端口 64 条 / MASQUE H2 14 + H3 28 条，同一身份复制换 endpoint；
//     ZeroTrust 身份不加官方段）+ 当前 WARP 身份对应的第三方端点池
//     （普通 WARP 身份只取 WarpIPv6+WarpIPv4 两组，ZeroTrust 身份只取
//     ZTIPv6+ZTIPv4 两组，各自按 endpoint 去重，两种端点不混用）。
// 两组都不包含任何面板节点，也不按国家/地区过滤（固定全部）。
//
// 形态（查 Throne 源码定的，不是猜的）：
//   - sing-box JSON 订阅里的 detour、Clash 的 dialer-proxy，Throne 导入时
//     都明确丢弃并警告（src/configs/common/DialFields.cpp、
//     SubscriptionParser.cpp），链式配置档只存本机内部 ID 且拒绝导入
//     （chain.h、Protocols.cpp 的 foreignRefusal）。所以订阅本身表达
//     不了「出口 detour 到 WARP」。
//   - Throne 的真链式入口是分组「前置代理」：设备 → 前置代理 → 分组内
//     配置档 → 互联网（官方文档 advanced/chains）。订阅把 WARP 前置档
//     和全部出口档放进同一个订阅分组，用户在 Throne 里把该分组的前置
//     代理设为 WARP 档一次，之后所有出口都经 WARP 出去，订阅更新不
//     影响这个设置（前置档在订阅里、身份不变时对账保留）。
//   - 没设前置代理时出口是直连的，UI 必须把这一步写清楚，不能装链式。
//
// 订阅是逐行链接：WARP 直连（wg:// / throne://add/）+ 各出口/端点链接。
// 服务器不开任何出口隧道，面板只在订阅被请求时拉 VPN Gate 列表生成链接，
// 流量手机→WARP→出口→网站。
//
// 安全：订阅含 WARP 私钥，路径带随机令牌
// /sub-warp/<token>，令牌存 warp-vpngate-sub.json / warp-endpoints-sub.json
// （0600），可分别重置，无令牌/错令牌/关闭状态 403，私钥不进日志。

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 两组独立订阅的种类标识。
const (
	warpSubKindVPNGate   = "vpngate"
	warpSubKindEndpoints = "endpoints"
)

// normalizeWarpSubKind 把外部传入的 kind 归一化；省略或未知一律按 vpngate
// （兼容旧接口调用）。
func normalizeWarpSubKind(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case warpSubKindEndpoints:
		return warpSubKindEndpoints
	}
	return warpSubKindVPNGate
}

// vpngateSubMinInterval 是订阅触发拉取的最小间隔：距上次成功拉取不足
// 这么久就用缓存，避免客户端频繁更新把 VPN Gate 镜像打到 429。
const vpngateSubMinInterval = 5 * time.Minute

// vpngateSubFetch 拉 VPN Gate 全部节点，测试里可替换。
var vpngateSubFetch = func() ([]Node, error) { return fetchNodes(30 * time.Second) }

// vpngateSubNode 是缓存里的一个出口（Node 的 Config 不进 JSON，单独存）。
type vpngateSubNode struct {
	HostName    string  `json:"hostname"`
	IP          string  `json:"ip"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Ping        int     `json:"ping"`
	SpeedMbps   float64 `json:"speed_mbps"`
	Sessions    int     `json:"sessions"`
	Residential bool    `json:"residential"`
	Config      string  `json:"config"`
}

type vpngateSubState struct {
	Token       string           `json:"token"`
	Enabled     bool             `json:"enabled"` // 订阅开关，默认关闭；关闭时请求一律 403 且不拉取
	WarpID      string           `json:"warp_id,omitempty"`
	Domain      string           `json:"domain,omitempty"` // 订阅链接用的域名
	Nodes       []vpngateSubNode `json:"nodes,omitempty"`  // vpngate 缓存出口（endpoints 文件不存）
	Skipped     int              `json:"skipped,omitempty"`
	FetchedAt   string           `json:"fetched_at,omitempty"`   // vpngate 上次成功拉取
	LastTryAt   string           `json:"last_try_at,omitempty"`  // 上次尝试（含失败）
	LastError   string           `json:"last_error,omitempty"`   // 上次拉取/刷新失败原因
	SubBytes    int              `json:"sub_bytes,omitempty"`    // 上次生成订阅大小
	GeneratedAt string           `json:"generated_at,omitempty"` // 上次生成订阅时间
}

var vpngateSubMu sync.Mutex

// warpSubPathForKind 按种类返回状态文件路径：vpngate 沿用旧文件名（兼容
// 已保存的令牌/开关/域名/WARP 身份），endpoints 存独立文件。
func warpSubPathForKind(kind string) string {
	p := warpFilePath()
	if p == "" {
		return ""
	}
	name := "warp-vpngate-sub.json"
	if normalizeWarpSubKind(kind) == warpSubKindEndpoints {
		name = "warp-endpoints-sub.json"
	}
	return filepath.Join(filepath.Dir(p), name)
}

func vpngateSubPath() string { return warpSubPathForKind(warpSubKindVPNGate) }

func loadWarpSubLocked(kind string) *vpngateSubState {
	st := &vpngateSubState{}
	if p := warpSubPathForKind(kind); p != "" {
		if blob, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(blob, st)
		}
	}
	return st
}

func saveWarpSubLocked(kind string, st *vpngateSubState) error {
	p := warpSubPathForKind(kind)
	if p == "" {
		return fmt.Errorf("找不到订阅存储路径")
	}
	blob, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomicTmpPrefix(p, append(blob, '\n'), 0600, ".warp-tmp-*")
}

func loadVPNGateSubLocked() *vpngateSubState { return loadWarpSubLocked(warpSubKindVPNGate) }

func saveVPNGateSubLocked(st *vpngateSubState) error {
	return saveWarpSubLocked(warpSubKindVPNGate, st)
}

// ensureVPNGateSubTokenLocked 没有令牌就生成一个（32 字符随机）。
func ensureVPNGateSubTokenLocked(st *vpngateSubState) {
	if st.Token == "" {
		st.Token = randomAPIKey(32)
	}
}

// refreshVPNGateSub 拉最新全部出口进缓存。force=false 时距上次成功拉取
// 不足最小间隔直接用缓存；并发请求在锁上排队，进去后复查间隔，天然
// 合并为一次拉取。拉取失败保留旧缓存并记状态，返回的 err 只在
// 「无缓存且拉取失败」时非空（订阅没法生成）。
func refreshVPNGateSub(force bool) (*vpngateSubState, error) {
	vpngateSubMu.Lock()
	defer vpngateSubMu.Unlock()
	st := loadVPNGateSubLocked()
	if !force && len(st.Nodes) > 0 && st.FetchedAt != "" {
		if t, err := time.Parse(time.RFC3339, st.FetchedAt); err == nil &&
			time.Since(t) < vpngateSubMinInterval {
			_ = saveVPNGateSubLocked(st)
			return st, nil
		}
	}
	st.LastTryAt = time.Now().Format(time.RFC3339)
	nodes, err := vpngateSubFetch()
	if err != nil {
		st.LastError = err.Error()
		_ = saveVPNGateSubLocked(st)
		if len(st.Nodes) == 0 {
			return st, fmt.Errorf("拉取 VPN Gate 出口失败且没有缓存: %w", err)
		}
		return st, nil
	}
	kept, skipped := dedupeVPNGateNodes(nodes)
	st.Nodes = kept
	st.Skipped = skipped
	st.FetchedAt = time.Now().Format(time.RFC3339)
	st.LastError = ""
	if err := saveVPNGateSubLocked(st); err != nil {
		return st, err
	}
	return st, nil
}

// dedupeVPNGateNodes 去重（同 hostname+IP 只留一条）并剔除转不了的
// 配置，返回保留列表与跳过数。顺序保持入参的速度降序。
func dedupeVPNGateNodes(nodes []Node) ([]vpngateSubNode, int) {
	seen := map[string]bool{}
	var out []vpngateSubNode
	skipped := 0
	for _, n := range nodes {
		key := strings.ToLower(n.HostName) + "|" + n.IP
		if seen[key] {
			skipped++
			continue
		}
		seen[key] = true
		if _, err := ovpnToThroneProfile(n.Config, "x"); err != nil {
			skipped++
			continue
		}
		out = append(out, vpngateSubNode{
			HostName: n.HostName, IP: n.IP, Country: n.Country,
			CountryCode: n.CountryCode, Ping: n.Ping, SpeedMbps: n.SpeedMbps,
			Sessions: n.Sessions, Residential: n.Residential, Config: n.Config,
		})
	}
	return out, skipped
}

// ovpnToThroneProfile 把 .ovpn 原文转成 Throne OpenVPN 配置档 JSON
// （throne://add/ 的载荷）。字段照 Throne openvpn::ParseFromJson 与
// vpnFileImport.cpp 的指令映射；只处理 VPN Gate 配置里出现的指令，
// 缺 remote 或证书块不完整就报错（调用方跳过计数）。
func ovpnToThroneProfile(raw, name string) (map[string]any, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n")
	var remotes []map[string]any
	network := ""
	cipher, auth := "", ""
	var dataCiphers []string
	compLzo, compression := "", ""
	keyDirection := ""
	username, password := "vpn", "vpn"
	tls := map[string]any{}
	var controlWrap map[string]any
	inBlock := ""
	var blockBody []string
	flushBlock := func(tag string, body []string) {
		trimmed := make([]string, 0, len(body))
		for _, l := range body {
			if t := strings.TrimSpace(l); t != "" {
				trimmed = append(trimmed, t)
			}
		}
		switch tag {
		case "ca":
			tls["certificate"] = trimmed
		case "cert":
			tls["client_certificate"] = trimmed
		case "key":
			tls["client_key"] = trimmed
		case "tls-auth", "tls-crypt", "tls-crypt-v2":
			controlWrap = map[string]any{
				"type": strings.ReplaceAll(tag, "-", "_"),
				"key":  trimmed,
			}
		case "auth-user-pass":
			if len(trimmed) > 0 {
				username = trimmed[0]
			}
			if len(trimmed) > 1 {
				password = trimmed[1]
			}
		}
	}
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if inBlock != "" {
			if t == "</"+inBlock+">" {
				flushBlock(inBlock, blockBody)
				inBlock, blockBody = "", nil
			} else {
				blockBody = append(blockBody, ln)
			}
			continue
		}
		if tag, ok := inlineOpenTag(t); ok {
			inBlock = tag
			continue
		}
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		f := strings.Fields(t)
		switch f[0] {
		case "remote":
			if len(f) < 2 {
				continue
			}
			port := 1194
			if len(f) > 2 {
				if p, err := strconv.Atoi(f[2]); err == nil && p > 0 {
					port = p
				}
			}
			r := map[string]any{"server": f[1], "server_port": port}
			if len(f) > 3 {
				if nw := ovpnNetwork(f[3]); nw != "" {
					r["network"] = nw
				}
			}
			remotes = append(remotes, r)
		case "proto":
			if len(f) > 1 {
				network = ovpnNetwork(f[1])
			}
		case "cipher":
			if len(f) > 1 {
				cipher = strings.ToUpper(f[1])
			}
		case "data-ciphers", "ncp-ciphers":
			if len(f) > 1 {
				for _, c := range strings.Split(f[1], ":") {
					if c = strings.ToUpper(strings.TrimSpace(c)); c != "" {
						dataCiphers = append(dataCiphers, c)
					}
				}
			}
		case "auth":
			if len(f) > 1 {
				auth = strings.ToUpper(f[1])
			}
		case "comp-lzo":
			compLzo = "adaptive"
			if len(f) > 1 {
				compLzo = strings.ToLower(f[1])
			}
		case "compress":
			if len(f) > 1 {
				if strings.ToLower(f[1]) == "lzo" {
					compLzo = "yes"
				} else {
					compression = strings.ToLower(f[1])
				}
			} else {
				compression = "stub"
			}
		case "key-direction":
			if len(f) > 1 {
				switch f[1] {
				case "1":
					keyDirection = "client"
				case "0":
					keyDirection = "server"
				}
			}
		case "tls-auth", "tls-crypt", "tls-crypt-v2":
			// 内嵌块在 flushBlock 处理；这里只认 key-direction 参数。
			if f[0] == "tls-auth" && len(f) > 2 {
				switch f[2] {
				case "1":
					keyDirection = "client"
				case "0":
					keyDirection = "server"
				}
			}
		case "remote-cert-tls":
			if len(f) > 1 {
				tls["remote_certificate_tls"] = f[1]
			}
		case "verify-x509-name":
			if len(f) > 1 {
				tls["server_name"] = f[1]
				tls["server_name_type"] = "subject"
				if len(f) > 2 {
					tls["server_name_type"] = f[2]
				}
			}
		}
	}
	if len(remotes) == 0 {
		return nil, fmt.Errorf("ovpn 没有 remote")
	}
	if _, ok := tls["certificate"]; !ok {
		return nil, fmt.Errorf("ovpn 没有 <ca> 证书块")
	}
	// data-ciphers 必须带上 cipher 的老算法（VPN Gate 是 AES-128-CBC，
	// 不带 OpenVPN 2.6 内核协商失败，与 buildExportOVPN 同一处理）。
	if cipher != "" {
		found := false
		for _, c := range dataCiphers {
			if c == cipher {
				found = true
			}
		}
		if !found {
			dataCiphers = append(dataCiphers, cipher)
		}
	}
	if controlWrap != nil {
		if keyDirection != "" {
			controlWrap["direction"] = keyDirection
		}
		tls["control_wrap"] = controlWrap
	}
	doc := map[string]any{
		"type":     "openvpn",
		"tag":      name,
		"servers":  remotes,
		"username": username,
		"password": password,
		"tls":      tls,
	}
	if network != "" {
		doc["network"] = network
	}
	// 不写 doc["cipher"]：上面要求必须有 <ca>，生成的都是 TLS 模式；
	// Throne 的校验只允许静态密钥模式用 Cipher，TLS 模式必须列在
	// data_ciphers（否则导入报「只有静态密钥模式使用 Cipher」）。
	if len(dataCiphers) > 0 {
		doc["data_ciphers"] = dataCiphers
	}
	if auth != "" {
		doc["auth"] = auth
	}
	if compLzo != "" {
		doc["compression_lzo"] = compLzo
	}
	if compression != "" {
		doc["compression"] = compression
	}
	return doc, nil
}

func ovpnNetwork(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "udp", "udp4", "udp6":
		return "udp"
	case "tcp", "tcp4", "tcp6", "tcp-client", "tcp4-client", "tcp6-client":
		return "tcp"
	}
	return ""
}

// exitProfileName 出口命名：出口-<国家码>-<IP>-家宽/机房，能区分三组
// 且唯一（IP 不同名就不同；同 IP 不同端口靠序号兜底）。
func exitProfileName(n vpngateSubNode) string {
	kind := "机房"
	if n.Residential {
		kind = "家宽"
	}
	cc := strings.ToUpper(strings.TrimSpace(n.CountryCode))
	if cc == "" {
		cc = "??"
	}
	return fmt.Sprintf("出口-%s-%s-%s", cc, n.IP, kind)
}

// newSubUniqueNamer 生成订阅内唯一的显示名（重名追加 -2、-3…）。
func newSubUniqueNamer() func(string) string {
	used := map[string]bool{}
	return func(name string) string {
		if !used[name] {
			used[name] = true
			return name
		}
		for i := 2; ; i++ {
			cand := fmt.Sprintf("%s-%d", name, i)
			if !used[cand] {
				used[cand] = true
				return cand
			}
		}
	}
}

// buildVPNGateSubLines 生成 VPN Gate 订阅全部行：WARP 直连 + 全部 VPN Gate
// 出口。只放这两类，不含任何面板节点，也不按国家/地区过滤（固定全部出口）。
func buildVPNGateSubLines(warp *warpIdentity, exits []vpngateSubNode) []string {
	var lines []string
	unique := newSubUniqueNamer()

	// 1) WARP 直连：同一身份单独成节点，也是分组前置代理要选的那档。
	direct := *warp
	direct.Name = unique("WARP直连-" + warp.Name)
	if direct.Type == "masque" {
		lines = append(lines, direct.throneMasqueLink())
	} else {
		lines = append(lines, direct.link())
	}

	// 2) VPN Gate 全部出口：每条一个 OpenVPN 配置档，靠分组前置代理
	// （选上面的 WARP 直连档）链式出去。
	for _, ex := range exits {
		name := unique(exitProfileName(ex))
		doc, err := ovpnToThroneProfile(ex.Config, name)
		if err != nil {
			continue // 入缓存前已过滤，这里只是兜底
		}
		blob, err := json.Marshal(doc)
		if err != nil {
			continue
		}
		lines = append(lines, "throne://add/"+base64.RawURLEncoding.EncodeToString(blob))
	}
	return lines
}

// warpEndpointSubLabels 与 warpEndpointGroups.lists() 的四组一一对应。
var warpEndpointSubLabels = []string{"WARP-IPv6", "WARP-IPv4", "ZeroTrust-IPv6", "ZeroTrust-IPv4"}

var warpEndpointSubGroupKeys = []string{"warp_ipv6", "warp_ipv4", "zt_ipv6", "zt_ipv4"}

type warpEndpointSubItem struct {
	Endpoint string
	Country  string
	Group    string
	GroupKey string
}

// warpEndpointPoolGroupIndices 返回当前 WARP 身份对应端点池在
// warpEndpointGroups.lists() 里的两组下标：ZeroTrust 只取 ZTIPv6+ZTIPv4
// （2、3），普通 WARP 只取 WarpIPv6+WarpIPv4（0、1）。
func warpEndpointPoolGroupIndices(zeroTrust bool) []int {
	if zeroTrust {
		return []int{2, 3}
	}
	return []int{0, 1}
}

// warpEndpointPoolKey / warpEndpointPoolLabel 标识端点池种类（payload 与 UI 用）。
func warpEndpointPoolKey(zeroTrust bool) string {
	if zeroTrust {
		return "zerotrust"
	}
	return "warp"
}

func warpEndpointPoolLabel(zeroTrust bool) string {
	if zeroTrust {
		return "ZeroTrust 端点"
	}
	return "普通 WARP 端点"
}

// warpEndpointSubItems 按 WARP 身份取对应端点池：ZeroTrust 身份只取
// ZTIPv6+ZTIPv4，普通 WARP 身份只取 WarpIPv6+WarpIPv4，池内按 endpoint
// 字符串去重，两种身份的端点绝不混在一起。
func warpEndpointSubItems(warp *warpIdentity, g *warpEndpointGroups) []warpEndpointSubItem {
	if g == nil {
		return nil
	}
	zeroTrust := warp != nil && warp.ZeroTrust
	lists := g.lists()
	seen := map[string]bool{}
	var out []warpEndpointSubItem
	for _, i := range warpEndpointPoolGroupIndices(zeroTrust) {
		if i < 0 || i >= len(lists) || lists[i] == nil {
			continue
		}
		label, key := warpEndpointSubLabels[i], warpEndpointSubGroupKeys[i]
		for _, it := range *lists[i] {
			ep := strings.TrimSpace(it.Endpoint)
			if ep == "" || seen[ep] {
				continue
			}
			seen[ep] = true
			country := strings.TrimSpace(it.Country)
			if country == "" {
				country = "其他"
			}
			out = append(out, warpEndpointSubItem{Endpoint: ep, Country: country, Group: label, GroupKey: key})
		}
	}
	return out
}

// 官方端点批量展开（v1.8.4 起）：同一份 WARP 身份复制到 Cloudflare 官方
// 接入网段 × 常用端口，入口多、某个 IP/端口被封或限速时客户端里换一个
// 就能用。网段/端口表参考公开的 WARP endpoint 清单（CMToolbox/WARP.yaml
// 的 ips.json 同款）；/24 网段每次生成订阅时随机抽主机位，避免所有订阅
// 都挤在同一个 IP 上。出口仍由 Cloudflare 按客户端源 IP 分配，展开的
// 只是接入点，不增加出口。
var (
	// WG 官方网段（15 个 /24）+ engage 域名，× 4 个端口 = 64 条。
	warpOfficialWGRanges = []string{
		"8.6.112", "8.34.70", "8.34.146", "8.35.211",
		"8.39.125", "8.39.204", "8.39.214", "8.47.69",
		"162.159.192", "162.159.193", "162.159.195",
		"188.114.96", "188.114.97", "188.114.98", "188.114.99",
	}
	warpOfficialWGPorts = []int{2408, 500, 1701, 4500}
	// MASQUE H2 官方网段（198/199 两段随机抽主机位，避开 .1——.1 是普通
	// CDN 边缘、H2 不可用）× 7 个端口 = 14 条。
	warpOfficialMasqueH2Ranges = []string{"162.159.198", "162.159.199"}
	// MASQUE H3 官方地址（只留服务 masque.cloudflareclient.com 证书的 .2；.1 是
	// 普通 CDN 边缘，证书 CN=cloudflareclient.com，跑不了 MASQUE）× 7 个端口 = 14 条。
	warpOfficialMasqueH3Hosts = []string{
		"162.159.198.2", "162.159.199.2",
	}
	warpOfficialMasquePorts = []int{443, 500, 1701, 4500, 4443, 8443, 8095}
)

// warpOfficialEndpointCount 当前身份官方展开的条数（payload 计数与 UI 用）：
// ZeroTrust 身份不加普通 WARP 官方段（接入点是另一套），为 0。
func warpOfficialEndpointCount(warp *warpIdentity) int {
	if warp == nil || warp.ZeroTrust {
		return 0
	}
	if warp.Type == "masque" {
		return len(warpOfficialMasqueH2Ranges)*len(warpOfficialMasquePorts) +
			len(warpOfficialMasqueH3Hosts)*len(warpOfficialMasquePorts)
	}
	return (len(warpOfficialWGRanges) + 1) * len(warpOfficialWGPorts)
}

// warpRandHostByte 在 [lo, hi] 内随机抽一个主机位（crypto/rand，拒绝采样
// 避免取模偏差；随机源失败时退回 lo，不阻断订阅生成）。
func warpRandHostByte(lo, hi int) int {
	span := hi - lo + 1
	if span <= 1 {
		return lo
	}
	limit := 256 - 256%span
	var b [1]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return lo
		}
		if int(b[0]) < limit {
			return lo + int(b[0])%span
		}
	}
}

// buildWarpOfficialSubLines 生成官方展开行：复制身份、换 endpoint（MASQUE
// 再锁定 transport），走现有 link() / throneMasqueLink()。条目外层、端口
// 内层；网段条目先随机抽一个主机位再展开端口。
func buildWarpOfficialSubLines(warp *warpIdentity, unique func(string) string) []string {
	if warp == nil || warp.ZeroTrust {
		return nil
	}
	var lines []string
	if warp.Type == "masque" {
		n := 0
		for _, prefix := range warpOfficialMasqueH2Ranges {
			host := fmt.Sprintf("%s.%d", prefix, warpRandHostByte(2, 254))
			for _, port := range warpOfficialMasquePorts {
				n++
				ep := *warp
				ep.Endpoint = net.JoinHostPort(host, strconv.Itoa(port))
				ep.Transport = "h2"
				ep.Name = unique(fmt.Sprintf("WARP官方-MASQUE-H2-%02d", n))
				lines = append(lines, ep.throneMasqueLink())
			}
		}
		n = 0
		for _, host := range warpOfficialMasqueH3Hosts {
			for _, port := range warpOfficialMasquePorts {
				n++
				ep := *warp
				ep.Endpoint = net.JoinHostPort(host, strconv.Itoa(port))
				ep.Transport = "h3"
				ep.Name = unique(fmt.Sprintf("WARP官方-MASQUE-H3-%02d", n))
				lines = append(lines, ep.throneMasqueLink())
			}
		}
		return lines
	}
	hosts := make([]string, 0, len(warpOfficialWGRanges)+1)
	for _, prefix := range warpOfficialWGRanges {
		hosts = append(hosts, fmt.Sprintf("%s.%d", prefix, warpRandHostByte(1, 254)))
	}
	hosts = append(hosts, "engage.cloudflareclient.com")
	n := 0
	for _, host := range hosts {
		for _, port := range warpOfficialWGPorts {
			n++
			ep := *warp
			ep.Endpoint = net.JoinHostPort(host, strconv.Itoa(port))
			ep.Name = unique(fmt.Sprintf("WARP官方-WG-%02d", n))
			lines = append(lines, ep.link())
		}
	}
	return lines
}

// buildWarpEndpointsSubLines 生成 WARP端点 订阅全部行：WARP 直连 + 官方
// 端点展开（普通 WARP 身份 WG 64 / MASQUE H2+H3 42，ZeroTrust 不加）+
// 当前 WARP 身份对应第三方端点池（普通 WARP 或 ZeroTrust 两组，按
// endpoint 去重），不含面板节点、不混用两种端点。
func buildWarpEndpointsSubLines(warp *warpIdentity, groups *warpEndpointGroups) []string {
	var lines []string
	unique := newSubUniqueNamer()
	direct := *warp
	direct.Name = unique("WARP直连-" + warp.Name)
	if direct.Type == "masque" {
		lines = append(lines, direct.throneMasqueLink())
	} else {
		lines = append(lines, direct.link())
	}
	lines = append(lines, buildWarpOfficialSubLines(warp, unique)...)
	for _, item := range warpEndpointSubItems(warp, groups) {
		ep := *warp
		ep.Endpoint = item.Endpoint
		ep.Name = unique(fmt.Sprintf("端点-%s-%s-%s", item.Country, item.Group, item.Endpoint))
		if ep.Type == "masque" {
			lines = append(lines, ep.throneMasqueLink())
		} else {
			lines = append(lines, ep.link())
		}
	}
	return lines
}

// selectedWarpIdentity 取订阅选中的 WARP 身份：存了 ID 用存的，
// 否则第一个。没有身份返回 nil；身份文件读/解析失败返回错误，
// 订阅生成必须报错，不能出空订阅把客户端配置冲掉。
func selectedWarpIdentity(st *vpngateSubState) (*warpIdentity, error) {
	warpStoreMu.Lock()
	defer warpStoreMu.Unlock()
	s, err := loadWarpStoreLocked()
	if err != nil {
		return nil, err
	}
	if len(s.Nodes) == 0 {
		return nil, nil
	}
	if st != nil && st.WarpID != "" {
		if n := warpFindLocked(s, st.WarpID); n != nil {
			cp := *n
			return &cp, nil
		}
	}
	cp := *s.Nodes[0]
	return &cp, nil
}

// matchWarpSubToken 按令牌找对应的订阅种类；未开启/错令牌返回空。
func matchWarpSubToken(token string) string {
	if token == "" {
		return ""
	}
	vpngateSubMu.Lock()
	defer vpngateSubMu.Unlock()
	if st := loadWarpSubLocked(warpSubKindVPNGate); st.Enabled && st.Token != "" && eqConst(token, st.Token) {
		return warpSubKindVPNGate
	}
	if st := loadWarpSubLocked(warpSubKindEndpoints); st.Enabled && st.Token != "" && eqConst(token, st.Token) {
		return warpSubKindEndpoints
	}
	return ""
}

// handleVPNGateSub 订阅入口 GET /sub-warp/<token>。同一路径按令牌区分两组独立
// 订阅：vpngate 请求即触发拉取 VPN Gate（最小间隔内用缓存，失败降级旧缓存，
// 无缓存且拉取失败才 502）；endpoints 直接用端点缓存（缺失/损坏自动用内置
// 快照），不阻塞上游。令牌错或对应订阅关闭一律 403。
func handleVPNGateSub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	token := strings.Trim(strings.TrimPrefix(r.URL.Path, "/sub-warp/"), "/")
	kind := matchWarpSubToken(token)
	if kind == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "订阅未开启或令牌不对"})
		return
	}
	if kind == warpSubKindEndpoints {
		handleWarpEndpointsSub(w)
		return
	}
	st, err := refreshVPNGateSub(false)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	warp, werr := selectedWarpIdentity(st)
	if werr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": werr.Error()})
		return
	}
	if warp == nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "面板还没有 WARP 节点，先生成一个再订阅"})
		return
	}
	lines := buildVPNGateSubLines(warp, st.Nodes)
	body := strings.Join(lines, "\n") + "\n"

	vpngateSubMu.Lock()
	cur := loadVPNGateSubLocked()
	cur.SubBytes = len(body)
	cur.GeneratedAt = time.Now().Format(time.RFC3339)
	_ = saveVPNGateSubLocked(cur)
	vpngateSubMu.Unlock()

	writeWarpSubBody(w, body, "WARP+VPN Gate 出口")
}

// handleWarpEndpointsSub 生成 endpoints 订阅：WARP 直连 + 全部去重后的 WARP 端点。
func handleWarpEndpointsSub(w http.ResponseWriter) {
	vpngateSubMu.Lock()
	st := loadWarpSubLocked(warpSubKindEndpoints)
	vpngateSubMu.Unlock()
	warp, werr := selectedWarpIdentity(st)
	if werr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": werr.Error()})
		return
	}
	if warp == nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "面板还没有 WARP 节点，先生成一个再订阅"})
		return
	}
	cache := loadWarpEndpoints()
	lines := buildWarpEndpointsSubLines(warp, &cache.Groups)
	body := strings.Join(lines, "\n") + "\n"

	vpngateSubMu.Lock()
	cur := loadWarpSubLocked(warpSubKindEndpoints)
	cur.SubBytes = len(body)
	cur.GeneratedAt = time.Now().Format(time.RFC3339)
	_ = saveWarpSubLocked(warpSubKindEndpoints, cur)
	vpngateSubMu.Unlock()

	writeWarpSubBody(w, body, "WARP 端点")
}

func writeWarpSubBody(w http.ResponseWriter, body, title string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Profile-Title", title)
	_, _ = w.Write([]byte(body))
}

// vpngateSubPayload 是 UI 弹窗要的状态（不含出口配置原文）；kind 区分两组
// 独立订阅（vpngate / endpoints）。
func vpngateSubPayload(r *http.Request, kind string) map[string]any {
	return vpngateSubPayloadWithWarpID(r, kind, "")
}

// vpngateSubPayloadWithWarpID 同 vpngateSubPayload，但可用 warpID 作为只读
// 预览身份（GET ?warp_id= 按用户进入的节点立刻算端点池/身份，不写回状态文件）。
func vpngateSubPayloadWithWarpID(r *http.Request, kind, warpID string) map[string]any {
	kind = normalizeWarpSubKind(kind)
	vpngateSubMu.Lock()
	stored := loadWarpSubLocked(kind)
	vpngateSubMu.Unlock()
	hasToken := stored.Token != ""
	canDelete := hasToken || stored.Enabled || stored.Domain != "" || stored.WarpID != ""
	st := *stored
	if wid := strings.TrimSpace(warpID); wid != "" {
		st.WarpID = wid
	}
	warp, warpErr := selectedWarpIdentity(&st)
	warpErrText := ""
	if warpErr != nil {
		warpErrText = warpErr.Error()
	}
	warpZT := warp != nil && warp.ZeroTrust
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		// 面板在 nginx 后面时 Host 是面板域名；本地直连调试才走 http。
		if strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost") {
			scheme = "http"
		}
	}
	certs := listCerts()
	domains := vpngateSubDomainsWithCerts(r, certs)
	if cur := strings.ToLower(strings.TrimSpace(st.Domain)); cur != "" && validDomain(cur) {
		found := false
		for _, d := range domains {
			if d == cur {
				found = true
				break
			}
		}
		if !found {
			domains = append(domains, cur)
			sort.Strings(domains)
		}
	}
	domainInfo := make([]warpSubDomainInfo, 0, len(domains))
	for _, d := range domains {
		domainInfo = append(domainInfo, classifyWarpSubDomain(d, r, certs))
	}
	domain := st.Domain
	if domain == "" && len(domains) > 0 {
		domain = domains[0]
	}
	subHost := r.Host
	if domain != "" {
		subHost = domain
	}
	// 未生成过令牌（从未开启 / 刚删除）时只读返回空链接，不新建令牌。
	url := ""
	if hasToken {
		url = scheme + "://" + subHost + "/sub-warp/" + st.Token
	}
	payload := map[string]any{
		"kind":           kind,
		"enabled":        st.Enabled,
		"has_token":      hasToken,
		"can_delete":     canDelete,
		"domains":        domains,
		"domain_info":    domainInfo,
		"nginx_action":   "",
		"nginx_message":  "",
		"domain":         domain,
		"url":            url,
		"warp_id":        st.WarpID,
		"warp_name":      warpNameOf(warp),
		"warp_zerotrust": warpZT,
		"has_warp":       warp != nil,
		"warp_error":     warpErrText,
		"sub_bytes":      st.SubBytes,
		"last_error":     st.LastError,
		"generated_at":   st.GeneratedAt,
	}
	if kind == warpSubKindEndpoints {
		cache := loadWarpEndpoints()
		items := warpEndpointSubItems(warp, &cache.Groups)
		counts := map[string]int{"warp_ipv6": 0, "warp_ipv4": 0, "zt_ipv6": 0, "zt_ipv4": 0}
		for _, it := range items {
			counts[it.GroupKey]++
		}
		fetchedAt := ""
		if cache.UpdatedAt > 0 {
			fetchedAt = time.Unix(cache.UpdatedAt, 0).Format(time.RFC3339)
		}
		official := warpOfficialEndpointCount(warp)
		counts["official"] = official
		payload["endpoints"] = len(items) + official
		payload["official_endpoints"] = official
		payload["pool_endpoints"] = len(items)
		payload["endpoint_groups"] = counts
		payload["endpoint_pool"] = warpEndpointPoolKey(warpZT)
		payload["endpoint_pool_label"] = warpEndpointPoolLabel(warpZT)
		payload["endpoint_zt"] = warpZT
		payload["fetched_at"] = fetchedAt
		payload["builtin"] = cache.UpdatedAt == 0
	} else {
		countries := map[string]int{}
		for _, n := range st.Nodes {
			countries[strings.ToUpper(n.CountryCode)]++
		}
		payload["exits"] = len(st.Nodes)
		payload["countries"] = len(countries)
		payload["skipped"] = st.Skipped
		payload["fetched_at"] = st.FetchedAt
	}
	return payload
}

func warpNameOf(w *warpIdentity) string {
	if w == nil {
		return ""
	}
	return w.Name
}

func handleVPNGateSubStatus(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	q := r.URL.Query()
	c.ok(vpngateSubPayloadWithWarpID(r, normalizeWarpSubKind(q.Get("kind")), q.Get("warp_id")))
}

// readWarpSubKindBody 读可选 JSON 体里的 kind 与 warp_id（空体允许，默认
// vpngate；也认查询参数 ?kind=）。warp_id 请求里带上了才返回非 nil。
func readWarpSubKindBody(c *apiCtx) (string, *string, bool) {
	kind := normalizeWarpSubKind(c.r.URL.Query().Get("kind"))
	if c.r.Body == nil {
		return kind, nil, true
	}
	blob, err := io.ReadAll(io.LimitReader(c.r.Body, 4096))
	if err != nil {
		c.fail(http.StatusBadRequest, "读取请求失败：%v", err)
		return "", nil, false
	}
	if len(strings.TrimSpace(string(blob))) == 0 {
		return kind, nil, true
	}
	var req struct {
		Kind   string  `json:"kind"`
		WarpID *string `json:"warp_id"`
	}
	if err := json.Unmarshal(blob, &req); err != nil {
		c.fail(http.StatusBadRequest, "请求格式不对：%v", err)
		return "", nil, false
	}
	if strings.TrimSpace(req.Kind) != "" {
		kind = normalizeWarpSubKind(req.Kind)
	}
	return kind, req.WarpID, true
}

type vpngateSubReq struct {
	Kind   string `json:"kind"`
	WarpID string `json:"warp_id"`
}

// handleVPNGateSubRefresh 手动刷新：vpngate 强制拉 VPN Gate（仍合并并发）；
// endpoints 走双源更新（失败保留旧端点并记 LastError）。
func handleVPNGateSubRefresh(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	kind, warpID, ok := readWarpSubKindBody(c)
	if !ok {
		return
	}
	if kind == warpSubKindEndpoints {
		ctx, cancel := context.WithTimeout(r.Context(), warpEndpointTimeout)
		defer cancel()
		_, err := updateWarpEndpoints(ctx)
		vpngateSubMu.Lock()
		st := loadWarpSubLocked(warpSubKindEndpoints)
		if warpID != nil {
			st.WarpID = strings.TrimSpace(*warpID)
		}
		if err != nil {
			st.LastError = err.Error()
		} else {
			st.LastError = ""
		}
		_ = saveWarpSubLocked(warpSubKindEndpoints, st)
		vpngateSubMu.Unlock()
		if err != nil {
			c.fail(http.StatusOK, "%s（已保留旧端点）", err.Error())
			return
		}
		c.ok(vpngateSubPayload(r, warpSubKindEndpoints))
		return
	}
	_, err := refreshVPNGateSub(true)
	if warpID != nil {
		vpngateSubMu.Lock()
		st := loadVPNGateSubLocked()
		st.WarpID = strings.TrimSpace(*warpID)
		_ = saveVPNGateSubLocked(st)
		vpngateSubMu.Unlock()
	}
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(vpngateSubPayload(r, warpSubKindVPNGate))
}

// handleVPNGateSubSelect 选做前置/直连的 WARP 身份（只改当前 kind）。
func handleVPNGateSubSelect(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req vpngateSubReq
	if !c.decode(&req) {
		return
	}
	kind := normalizeWarpSubKind(req.Kind)
	if strings.TrimSpace(req.Kind) == "" {
		kind = normalizeWarpSubKind(r.URL.Query().Get("kind"))
	}
	vpngateSubMu.Lock()
	st := loadWarpSubLocked(kind)
	st.WarpID = strings.TrimSpace(req.WarpID)
	err := saveWarpSubLocked(kind, st)
	vpngateSubMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败: %s", err.Error())
		return
	}
	c.ok(vpngateSubPayload(r, kind))
}

// handleVPNGateSubResetToken 只重置当前 kind 的订阅令牌，旧链接立即失效。
func handleVPNGateSubResetToken(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	kind, warpID, ok := readWarpSubKindBody(c)
	if !ok {
		return
	}
	vpngateSubMu.Lock()
	st := loadWarpSubLocked(kind)
	var err error
	changed := false
	if warpID != nil {
		st.WarpID = strings.TrimSpace(*warpID)
		changed = true
	}
	// 从未开启/已删除（无令牌且关闭）时没有可重置的令牌，不凭空生成新令牌。
	if st.Token != "" || st.Enabled {
		st.Token = randomAPIKey(32)
		changed = true
	}
	if changed {
		err = saveWarpSubLocked(kind, st)
	}
	vpngateSubMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败: %s", err.Error())
		return
	}
	c.ok(vpngateSubPayload(r, kind))
}

// otherWarpSubDomain 返回另一组订阅当前配置的域名（未配置为空）。
func otherWarpSubDomain(kind string) string {
	other := warpSubKindVPNGate
	if normalizeWarpSubKind(kind) == warpSubKindVPNGate {
		other = warpSubKindEndpoints
	}
	vpngateSubMu.Lock()
	defer vpngateSubMu.Unlock()
	return strings.TrimSpace(loadWarpSubLocked(other).Domain)
}

// handleVPNGateSubDelete 只删当前 kind 的状态（该组旧令牌立即失效、域名等
// 清空）；另一组订阅仍配置了域名时保留共享的 /sub-warp/ Nginx 挂接，另一组
// 也没用域名时才清理 Nginx。最后返回该 kind 全新的默认状态。
func handleVPNGateSubDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	kind, _, ok := readWarpSubKindBody(c)
	if !ok {
		return
	}
	nginxMessage := ""
	keepNginx := false
	if otherDomain := otherWarpSubDomain(kind); otherDomain != "" {
		keepNginx = true
		nginxMessage = "另一组订阅仍在使用域名 " + otherDomain + "，已保留 Nginx /sub-warp/ 配置"
	} else if changed, msg, err := cleanupWarpSubNginx(); err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	} else if changed {
		nginxMessage = msg
	}
	vpngateSubMu.Lock()
	if p := warpSubPathForKind(kind); p != "" {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			vpngateSubMu.Unlock()
			c.fail(http.StatusOK, "删除订阅状态失败：%s", err.Error())
			return
		}
	}
	vpngateSubMu.Unlock()
	payload := vpngateSubPayload(r, kind)
	payload["nginx_message"] = nginxMessage
	payload["nginx_kept"] = keepNginx
	c.ok(payload)
}

// sortVPNGateSubNodes 按速度降序（缓存写入前已是，留作测试/兜底）。
func sortVPNGateSubNodes(nodes []vpngateSubNode) {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].SpeedMbps > nodes[j].SpeedMbps })
}

// vpngateSubDomains 面板已有域名：证书域名（非自签）+ 节点 SNI/Host +
// 当前面板域名，去重排序。只有一个也返回，UI 第一步照常显示。
func vpngateSubDomains(r *http.Request) []string {
	return vpngateSubDomainsWithCerts(r, listCerts())
}

// vpngateSubDomainsWithCerts 同 vpngateSubDomains，证书列表由调用方传入，
// 避免一次请求里反复扫证书目录。
func vpngateSubDomainsWithCerts(r *http.Request, certs []certItem) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))
		if d == "" || seen[d] || !validDomain(d) {
			return
		}
		seen[d] = true
		out = append(out, d)
	}
	if r != nil {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		add(host)
	}
	for _, c := range certs {
		if !c.SelfSign {
			add(c.Domain)
		}
	}
	nodes, _ := listNodes()
	for _, n := range nodes {
		add(n.SNI)
		add(n.Host)
		add(n.ExternalHost)
		for _, d := range n.CDNDomains {
			add(d)
		}
	}
	sort.Strings(out)
	return out
}

type vpngateSubConfigReq struct {
	Kind    string  `json:"kind"`
	Enabled *bool   `json:"enabled"`
	WarpID  *string `json:"warp_id"`
	Domain  *string `json:"domain"`
}

// handleVPNGateSubConfig 保存当前 kind 的设置（开关、域名、WARP 身份），
// 订阅更新时按此生成。只更新请求里带上的字段：开关单独切换或切标签时不能把
// 已选的域名/WARP 身份重置掉。两组订阅互不影响。
func handleVPNGateSubConfig(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req vpngateSubConfigReq
	if !c.decode(&req) {
		return
	}
	kind := normalizeWarpSubKind(req.Kind)
	if strings.TrimSpace(req.Kind) == "" {
		kind = normalizeWarpSubKind(r.URL.Query().Get("kind"))
	}
	domain := ""
	if req.Domain != nil {
		domain = strings.ToLower(strings.TrimSpace(*req.Domain))
		if domain != "" && !validDomain(domain) {
			c.fail(http.StatusOK, "域名格式不对")
			return
		}
	}
	// 保存域名时按该域名在本机的状态处理 Nginx：面板域名/已挂接不改，已有站点
	// 挂接 /sub-warp/，只有证书的新建仅 /sub-warp/ 站点，无证书直接报错不保存。
	nginxAction, nginxMessage := "", ""
	if req.Domain != nil && domain != "" {
		action, msg, err := applyWarpSubNginx(domain, r)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		nginxAction, nginxMessage = action, msg
	}
	vpngateSubMu.Lock()
	st := loadWarpSubLocked(kind)
	if req.Enabled != nil {
		st.Enabled = *req.Enabled
	}
	// 只有开启订阅时才生成令牌；关闭状态下保存域名/身份不会静默创建令牌。
	if req.Enabled != nil && *req.Enabled {
		ensureVPNGateSubTokenLocked(st)
	}
	if req.WarpID != nil {
		st.WarpID = strings.TrimSpace(*req.WarpID)
	}
	if req.Domain != nil {
		st.Domain = domain
	}
	err := saveWarpSubLocked(kind, st)
	vpngateSubMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败: %s", err.Error())
		return
	}
	payload := vpngateSubPayload(r, kind)
	payload["nginx_action"] = nginxAction
	payload["nginx_message"] = nginxMessage
	c.ok(payload)
}
