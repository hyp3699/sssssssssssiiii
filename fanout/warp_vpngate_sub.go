package main

// WARP + VPN Gate 全部出口链式订阅（v1.7.84）。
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
// 订阅是逐行链接：WARP 直连（wg:// / throne://add/）+ 面板节点现有
// 分享链接 + 每个 VPN Gate 出口一条 throne://add/（OpenVPN 配置档 JSON，
// 字段照 Throne openvpn::ParseFromJson）。服务器不开任何出口隧道，面板
// 只在订阅被请求时拉 VPN Gate 列表生成链接，流量手机→WARP→出口→网站。
//
// 安全：订阅含 WARP 私钥和面板节点凭据，路径带随机令牌
// /sub-warp/<token>，令牌存 warp-vpngate-sub.json（0600），可重置，
// 无令牌/错令牌 403，私钥不进日志。

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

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
	Token         string           `json:"token"`
	Enabled       bool             `json:"enabled"` // 订阅开关，默认关闭；关闭时请求一律 403 且不拉取
	WarpID        string           `json:"warp_id,omitempty"`
	Domain        string           `json:"domain,omitempty"`         // 订阅链接与面板节点端点用的域名
	PanelMode     string           `json:"panel_mode,omitempty"`     // all（默认）/ custom / none
	PanelKeys     []string         `json:"panel_keys,omitempty"`     // custom 时选中的节点文件
	ExitMode      string           `json:"exit_mode,omitempty"`      // all（默认）/ custom / none
	ExitCountries []string         `json:"exit_countries,omitempty"` // custom 时选中的国家码
	Nodes         []vpngateSubNode `json:"nodes,omitempty"`
	Skipped       int              `json:"skipped,omitempty"`
	FetchedAt     string           `json:"fetched_at,omitempty"`   // 上次成功拉取
	LastTryAt     string           `json:"last_try_at,omitempty"`  // 上次尝试（含失败）
	LastError     string           `json:"last_error,omitempty"`   // 上次拉取失败原因
	SubBytes      int              `json:"sub_bytes,omitempty"`    // 上次生成订阅大小
	PanelNodes    int              `json:"panel_nodes,omitempty"`  // 上次生成时面板节点条数
	PanelSkip     []string         `json:"panel_skip,omitempty"`   // 上次生成时跳过的面板节点
	GeneratedAt   string           `json:"generated_at,omitempty"` // 上次生成订阅时间
}

var vpngateSubMu sync.Mutex

func vpngateSubPath() string {
	p := warpFilePath()
	if p == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p), "warp-vpngate-sub.json")
}

func loadVPNGateSubLocked() *vpngateSubState {
	st := &vpngateSubState{}
	if p := vpngateSubPath(); p != "" {
		if blob, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(blob, st)
		}
	}
	return st
}

func saveVPNGateSubLocked(st *vpngateSubState) error {
	p := vpngateSubPath()
	if p == "" {
		return fmt.Errorf("找不到订阅存储路径")
	}
	blob, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(p, append(blob, '\n'), 0600)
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
	ensureVPNGateSubTokenLocked(st)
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

// renameLinkFragment 把分享链接的 #备注 换成新名字（面板节点组前缀）。
func renameLinkFragment(link, name string) string {
	base := link
	if i := strings.LastIndex(link, "#"); i >= 0 {
		base = link[:i]
	}
	return base + "#" + url.PathEscape(name)
}

// linkFragmentName 取分享链接现有备注名，没有就空。
func linkFragmentName(link string) string {
	i := strings.LastIndex(link, "#")
	if i < 0 || i == len(link)-1 {
		return ""
	}
	name, err := url.PathUnescape(link[i+1:])
	if err != nil {
		return link[i+1:]
	}
	return name
}

// panelNodeSubLines 面板节点组：复用现有分享链接（对外地址、偷自己
// 域名:443 都已在链接里）。ShadowTLS 单链接表达不了内层 SS，跳过并
// 列明；没有链接的节点同样列明，不静默丢。
func panelNodeSubLines(nodes []*node, unique func(string) string) ([]string, []string) {
	var lines, skipped []string
	seenLink := map[string]bool{}
	for _, n := range nodes {
		label := n.Remark
		if label == "" {
			label = n.Kind
		}
		if n.Protocol == "shadowtls" {
			skipped = append(skipped, label+"（ShadowTLS 单链接表达不了内层 SS，走原 JSON 订阅）")
			continue
		}
		if len(n.Links) == 0 {
			skipped = append(skipped, label+"（没有分享链接）")
			continue
		}
		for _, link := range n.Links {
			if seenLink[link] {
				continue
			}
			seenLink[link] = true
			name := linkFragmentName(link)
			if name == "" {
				name = label
			}
			lines = append(lines, renameLinkFragment(link, unique("面板节点-"+name)))
		}
	}

	return lines, skipped
}

// buildVPNGateSubLines 生成订阅全部行：WARP 直连 + 面板节点 + 出口。
// 返回行、跳过的面板节点说明。warp 为选中的身份（不能为 nil）。
func buildVPNGateSubLines(warp *warpIdentity, exits []vpngateSubNode, sel *vpngateSubState) ([]string, []string) {
	var lines []string
	used := map[string]bool{}
	unique := func(name string) string {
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

	// 1) WARP 直连：同一身份单独成节点，也是分组前置代理要选的那档。
	direct := *warp
	direct.Name = unique("WARP直连-" + warp.Name)
	if direct.Type == "masque" {
		lines = append(lines, direct.throneMasqueLink())
	} else {
		lines = append(lines, direct.link())
	}

	// 2) 面板全部节点。
	nodes, _ := listNodes()
	if sel != nil && sel.PanelMode == "custom" {
		keep := map[string]bool{}
		for _, k := range sel.PanelKeys {
			keep[k] = true
		}
		var filtered []*node
		for _, n := range nodes {
			if keep[n.File] {
				filtered = append(filtered, n)
			}
		}
		nodes = filtered
	}
	if sel != nil && sel.PanelMode == "none" {
		nodes = nil
	}
	panelLines, skipped := panelNodeSubLines(nodes, unique)
	if sel != nil && sel.Domain != "" {
		for i, l := range panelLines {
			panelLines[i] = subReplaceLinkHost(l, sel.Domain)
		}
	}
	lines = append(lines, panelLines...)

	// 3) VPN Gate 全部出口：每条一个 OpenVPN 配置档，靠分组前置代理
	// （选上面的 WARP 直连档）链式出去。
	if sel != nil && sel.ExitMode == "none" {
		exits = nil
	}
	if sel != nil && sel.ExitMode == "custom" {
		keep := map[string]bool{}
		for _, c := range sel.ExitCountries {
			keep[strings.ToUpper(c)] = true
		}
		var filtered []vpngateSubNode
		for _, ex := range exits {
			if keep[strings.ToUpper(ex.CountryCode)] {
				filtered = append(filtered, ex)
			}
		}
		exits = filtered
	}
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
	return lines, skipped
}

// selectedWarpIdentity 取订阅选中的 WARP 身份：存了 ID 用存的，
// 否则第一个。没有身份返回 nil。
func selectedWarpIdentity(st *vpngateSubState) *warpIdentity {
	warpStoreMu.Lock()
	defer warpStoreMu.Unlock()
	s := loadWarpStoreLocked()
	if len(s.Nodes) == 0 {
		return nil
	}
	if st != nil && st.WarpID != "" {
		if n := warpFindLocked(s, st.WarpID); n != nil {
			cp := *n
			return &cp
		}
	}
	cp := *s.Nodes[0]
	return &cp
}

// handleVPNGateSub 订阅入口 GET /sub-warp/<token>。请求即触发拉取
// （最小间隔内用缓存），失败降级旧缓存；无缓存且拉取失败才 502。
func handleVPNGateSub(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	token := strings.Trim(strings.TrimPrefix(r.URL.Path, "/sub-warp/"), "/")
	vpngateSubMu.Lock()
	st := loadVPNGateSubLocked()
	ok := st.Enabled && st.Token != "" && eqConst(token, st.Token)
	vpngateSubMu.Unlock()
	if !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "订阅未开启或令牌不对"})
		return
	}
	st, err := refreshVPNGateSub(false)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	warp := selectedWarpIdentity(st)
	if warp == nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "面板还没有 WARP 节点，先生成一个再订阅"})
		return
	}
	lines, skipped := buildVPNGateSubLines(warp, st.Nodes, st)
	body := strings.Join(lines, "\n") + "\n"

	vpngateSubMu.Lock()
	cur := loadVPNGateSubLocked()
	cur.SubBytes = len(body)
	cur.PanelSkip = skipped
	cur.GeneratedAt = time.Now().Format(time.RFC3339)
	_ = saveVPNGateSubLocked(cur)
	vpngateSubMu.Unlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Profile-Title", "WARP+VPN Gate 出口")
	_, _ = w.Write([]byte(body))
}

// vpngateSubPayload 是 UI 弹窗要的状态（不含出口配置原文）。
func vpngateSubPayload(r *http.Request) map[string]any {
	vpngateSubMu.Lock()
	st := loadVPNGateSubLocked()
	ensureVPNGateSubTokenLocked(st)
	_ = saveVPNGateSubLocked(st)
	vpngateSubMu.Unlock()

	warp := selectedWarpIdentity(st)
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		// 面板在 nginx 后面时 Host 是面板域名；本地直连调试才走 http。
		if strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost") {
			scheme = "http"
		}
	}
	countries := map[string]int{}
	for _, n := range st.Nodes {
		countries[strings.ToUpper(n.CountryCode)]++
	}
	type ccCount struct {
		Code  string `json:"code"`
		Count int    `json:"count"`
	}
	var exitCountries []ccCount
	for code, cnt := range countries {
		exitCountries = append(exitCountries, ccCount{code, cnt})
	}
	sort.Slice(exitCountries, func(i, j int) bool {
		if exitCountries[i].Count != exitCountries[j].Count {
			return exitCountries[i].Count > exitCountries[j].Count
		}
		return exitCountries[i].Code < exitCountries[j].Code
	})
	type panelItem struct {
		Key      string `json:"key"`
		Label    string `json:"label"`
		Protocol string `json:"protocol"`
		Links    int    `json:"links"`
		Skip     string `json:"skip,omitempty"`
	}
	var panelItems []panelItem
	nodes, _ := listNodes()
	for _, n := range nodes {
		label := n.Remark
		if label == "" {
			label = n.Kind
		}
		item := panelItem{Key: n.File, Label: label, Protocol: n.Protocol, Links: len(n.Links)}
		if n.Protocol == "shadowtls" {
			item.Skip = "ShadowTLS 单链接表达不了内层 SS"
		} else if len(n.Links) == 0 {
			item.Skip = "没有分享链接"
		}
		panelItems = append(panelItems, item)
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
	modeOrAll := func(m string) string {
		if m == "custom" || m == "none" {
			return m
		}
		return "all"
	}
	return map[string]any{
		"enabled":            st.Enabled,
		"domains":            domains,
		"domain_info":        domainInfo,
		"nginx_action":       "",
		"nginx_message":      "",
		"domain":             domain,
		"panel_mode":         modeOrAll(st.PanelMode),
		"panel_keys":         st.PanelKeys,
		"panel_items":        panelItems,
		"exit_mode":          modeOrAll(st.ExitMode),
		"exit_countries_sel": st.ExitCountries,
		"exit_countries":     exitCountries,
		"url":                scheme + "://" + subHost + "/sub-warp/" + st.Token,
		"warp_id":            st.WarpID,
		"warp_name":          warpNameOf(warp),
		"has_warp":           warp != nil,
		"exits":              len(st.Nodes),
		"countries":          len(countries),
		"skipped":            st.Skipped,
		"fetched_at":         st.FetchedAt,
		"last_error":         st.LastError,
		"sub_bytes":          st.SubBytes,
		"panel_skip":         st.PanelSkip,
		"generated_at":       st.GeneratedAt,
	}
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
	c.ok(vpngateSubPayload(r))
}

type vpngateSubReq struct {
	WarpID string `json:"warp_id"`
}

// handleVPNGateSubRefresh 手动刷新：强制拉 VPN Gate（仍合并并发）。
func handleVPNGateSubRefresh(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	if _, err := refreshVPNGateSub(true); err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(vpngateSubPayload(r))
}

// handleVPNGateSubSelect 选做前置/直连的 WARP 身份。
func handleVPNGateSubSelect(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req vpngateSubReq
	if !c.decode(&req) {
		return
	}
	vpngateSubMu.Lock()
	st := loadVPNGateSubLocked()
	st.WarpID = strings.TrimSpace(req.WarpID)
	err := saveVPNGateSubLocked(st)
	vpngateSubMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败: %s", err.Error())
		return
	}
	c.ok(vpngateSubPayload(r))
}

// handleVPNGateSubResetToken 重置订阅令牌，旧链接立即失效。
func handleVPNGateSubResetToken(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	vpngateSubMu.Lock()
	st := loadVPNGateSubLocked()
	st.Token = randomAPIKey(32)
	err := saveVPNGateSubLocked(st)
	vpngateSubMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败: %s", err.Error())
		return
	}
	c.ok(vpngateSubPayload(r))
}

// handleVPNGateSubDelete 删除订阅（v1.7.86）：先清理我们加的 Nginx 配置
// （失败回滚并返回错误，不动状态），再删 warp-vpngate-sub.json（旧令牌立即
// 失效、域名与勾选清空），最后返回一份全新的默认状态（新令牌 + 开关关闭）。
func handleVPNGateSubDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	nginxMessage := ""
	if changed, msg, err := cleanupWarpSubNginx(); err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	} else if changed {
		nginxMessage = msg
	}
	vpngateSubMu.Lock()
	if p := vpngateSubPath(); p != "" {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			vpngateSubMu.Unlock()
			c.fail(http.StatusOK, "删除订阅状态失败：%s", err.Error())
			return
		}
	}
	vpngateSubMu.Unlock()
	payload := vpngateSubPayload(r)
	payload["nginx_message"] = nginxMessage
	c.ok(payload)
}

// sortVPNGateSubNodes 按速度降序（缓存写入前已是，留作测试/兜底）。
func sortVPNGateSubNodes(nodes []vpngateSubNode) {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].SpeedMbps > nodes[j].SpeedMbps })
}

// subReplaceLinkHost 把分享链接的连接主机换成所选域名，端口与参数不动
// （偷自己节点链接本来就是域名:443，换成同机域名仍可达）。
func subReplaceLinkHost(link, domain string) string {
	u, err := url.Parse(link)
	if err != nil || u.Host == "" || domain == "" {
		return link
	}
	if port := u.Port(); port != "" {
		u.Host = domain + ":" + port
	} else {
		u.Host = domain
	}
	return u.String()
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
	Enabled       *bool    `json:"enabled"`
	WarpID        *string  `json:"warp_id"`
	Domain        *string  `json:"domain"`
	PanelMode     *string  `json:"panel_mode"`
	PanelKeys     []string `json:"panel_keys"`
	ExitMode      *string  `json:"exit_mode"`
	ExitCountries []string `json:"exit_countries"`
}

// handleVPNGateSubConfig 保存页面上的设置（开关、域名、WARP 身份、内容范围），
// 订阅更新时按此生成。只更新请求里带上的字段：开关单独切换时不能把已选的
// 域名/内容重置掉。默认全选由前端预选、后端空值按 all 处理。
func handleVPNGateSubConfig(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req vpngateSubConfigReq
	if !c.decode(&req) {
		return
	}
	mode := func(m string) string {
		switch m {
		case "custom", "none":
			return m
		}
		return "all"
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
	st := loadVPNGateSubLocked()
	ensureVPNGateSubTokenLocked(st)
	if req.Enabled != nil {
		st.Enabled = *req.Enabled
	}
	if req.WarpID != nil {
		st.WarpID = strings.TrimSpace(*req.WarpID)
	}
	if req.Domain != nil {
		st.Domain = domain
	}
	if req.PanelMode != nil {
		st.PanelMode = mode(*req.PanelMode)
		st.PanelKeys = req.PanelKeys
	}
	if req.ExitMode != nil {
		st.ExitMode = mode(*req.ExitMode)
		st.ExitCountries = req.ExitCountries
	}
	err := saveVPNGateSubLocked(st)
	vpngateSubMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败: %s", err.Error())
		return
	}
	payload := vpngateSubPayload(r)
	payload["nginx_action"] = nginxAction
	payload["nginx_message"] = nginxMessage
	c.ok(payload)
}
