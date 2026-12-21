package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// MASQUE 第三方端点预设（v1.7.79）：masque.pages.dev 维护的四份端点
// 列表（WARP/ZeroTrust × IPv4/IPv6）。IPv6 组是各国公共 NAT64 网关
// 前缀嵌套官方端点，流量先到该国网关再进 Cloudflare，出口大致落在
// 该国；IPv4 组是网友投稿的中继。面板内置一份快照兜底，可手动/自动
// 从 masque.pages.dev 拉取更新并缓存到 warp-endpoints.json（与
// warp-nodes.json 同目录，0600）。更新只访问固定 URL，不接受用户
// 输入地址；远程数据只接受 IP 字面量端点，防 SSRF 与前端注入。
// ZeroTrust 两组需要 ZeroTrust 身份，面板生成的是普通 WARP 身份，
// 前端只展示并禁用。

type warpEndpointItem struct {
	Endpoint string `json:"endpoint"`
	Country  string `json:"country"`
}

type warpEndpointGroups struct {
	WarpIPv6 []warpEndpointItem `json:"warp_ipv6"`
	WarpIPv4 []warpEndpointItem `json:"warp_ipv4"`
	ZTIPv6   []warpEndpointItem `json:"zt_ipv6"`
	ZTIPv4   []warpEndpointItem `json:"zt_ipv4"`
}

func (g *warpEndpointGroups) total() int {
	return len(g.WarpIPv6) + len(g.WarpIPv4) + len(g.ZTIPv6) + len(g.ZTIPv4)
}

type warpEndpointCache struct {
	UpdatedAt int64              `json:"updated_at"` // unix 秒；0 = 内置快照
	Groups    warpEndpointGroups `json:"groups"`
}

var (
	// 上游基地址，单测里指向 httptest 服务器；生产固定 masque.pages.dev。
	warpEndpointBase = "https://masque.pages.dev"
	warpEndpointMu   sync.Mutex
)

const (
	warpEndpointMaxBytes = 256 << 10
	warpEndpointMaxItems = 200
	warpEndpointTimeout  = 10 * time.Second
	warpEndpointStaleSec = 24 * 3600
)

// 四份列表的相对路径与目标分组（ipv6 标记做地址族校验）。
var warpEndpointSources = []struct {
	path string
	ipv6 bool
	dst  func(*warpEndpointGroups) *[]warpEndpointItem
}{
	{"/endpoint/3rd/warp-ipv6.txt", true, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.WarpIPv6 }},
	{"/endpoint/3rd/warp-ipv4.txt", false, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.WarpIPv4 }},
	{"/endpoint/3rd/zt-ipv6.txt", true, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.ZTIPv6 }},
	{"/endpoint/3rd/zt-ipv4.txt", false, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.ZTIPv4 }},
}

// 内置快照：2026-12-21 从 masque.pages.dev 四份 txt 原样抄录。
var warpEndpointSnapshot = map[string]string{
	"/endpoint/3rd/warp-ipv6.txt": `[2602:fc59:b0:64::a29f:c602]:443@🇺🇸 美国 US IPv6 | 2602:fc59:b0:64::a29f:c602 | 443 | WARP IPv6
[2602:fc59:b0:64::a29f:c702]:443@🇺🇸 美国 US IPv6 | 2602:fc59:b0:64::a29f:c702 | 443 | MASQUE导航
[2a14:7583:f764:64::a29f:c602]:443@🇺🇸 美国 US IPv6 | 2a14:7583:f764:64::a29f:c602 | 443 | MASQUE导航
[2a14:7583:f764:64::a29f:c702]:443@🇺🇸 美国 US IPv6 | 2a14:7583:f764:64::a29f:c702 | 443 | MASQUE导航
[2602:fc59:11:64::a29f:c602]:443@🇺🇸 美国 US IPv6 | 2602:fc59:11:64::a29f:c602 | 443 | MASQUE导航
[2602:fc59:11:64::a29f:c702]:443@🇺🇸 美国 US IPv6 | 2602:fc59:11:64::a29f:c702 | 443 | MASQUE导航
[2602:fc59:20:64::a29f:c602]:443@🇺🇸 美国 US IPv6 | 2602:fc59:20:64::a29f:c602 | 443 | MASQUE导航
[2602:fc59:20:64::a29f:c702]:443@🇺🇸 美国 US IPv6 | 2602:fc59:20:64::a29f:c702 | 443 | MASQUE导航
[2001:67c:2b0:db32::a29f:c602]:443@🇫🇮 芬兰 FI IPv6 | 2001:67c:2b0:db32::a29f:c602 | 443 | MASQUE导航
[2001:67c:2b0:db32::a29f:c702]:443@🇫🇮 芬兰 FI IPv6 | 2001:67c:2b0:db32::a29f:c702 | 443 | MASQUE导航
[2001:67c:2b0:db32:0:1:a29f:c602]:443@🇫🇮 芬兰 FI IPv6 | 2001:67c:2b0:db32:0:1:a29f:c602 | 443 | MASQUE导航
[2001:67c:2b0:db32:0:1:a29f:c702]:443@🇫🇮 芬兰 FI IPv6 | 2001:67c:2b0:db32:0:1:a29f:c702 | 443 | MASQUE导航
[2a01:4f9:c010:3f02:64::a29f:c602]:443@🇫🇮 芬兰 FI IPv6 | 2a01:4f9:c010:3f02:64::a29f:c602 | 443 | MASQUE导航
[2a01:4f9:c010:3f02:64::a29f:c702]:443@🇫🇮 芬兰 FI IPv6 | 2a01:4f9:c010:3f02:64::a29f:c702 | 443 | MASQUE导航
[2001:67c:2960:6464::a29f:c602]:443@🇩🇪 德国 DE IPv6 | 2001:67c:2960:6464::a29f:c602 | 443 | MASQUE导航
[2001:67c:2960:6464::a29f:c702]:443@🇩🇪 德国 DE IPv6 | 2001:67c:2960:6464::a29f:c702 | 443 | MASQUE导航
[2a01:4f8:c2c:123f:64:5:a29f:c602]:443@🇩🇪 德国 DE IPv6 | 2a01:4f8:c2c:123f:64:5:a29f:c602 | 443 | MASQUE导航
[2a01:4f8:c2c:123f:64:5:a29f:c702]:443@🇩🇪 德国 DE IPv6 | 2a01:4f8:c2c:123f:64:5:a29f:c702 | 443 | MASQUE导航
[2a00:1098:2c::5:a29f:c602]:443@🇬🇧 英国 GB IPv6 | 2a00:1098:2c::5:a29f:c602 | 443 | MASQUE导航
[2a00:1098:2c::5:a29f:c702]:443@🇬🇧 英国 GB IPv6 | 2a00:1098:2c::5:a29f:c702 | 443 | MASQUE导航
[2a00:1098:2b::1:a29f:c602]:443@🇳🇱 荷兰 NL IPv6 | 2a00:1098:2b::1:a29f:c602 | 443 | MASQUE导航
[2a00:1098:2b::1:a29f:c702]:443@🇳🇱 荷兰 NL IPv6 | 2a00:1098:2b::1:a29f:c702 | 443 | MASQUE导航网
[2402:4e20:b00b:7fff:64:ff9b:a29f:c602]:443@🇲🇾 大马 MY IPv6 | 2402:4e20:b00b:7fff:64:ff9b:a29f:c602 | 443 | masque.pages.dev
[2402:4e20:b00b:7fff:64:ff9b:a29f:c702]:443@🇲🇾 大马 MY IPv6 | 2402:4e20:b00b:7fff:64:ff9b:a29f:c702 | 443 | 转载需注明
`,
	"/endpoint/3rd/warp-ipv4.txt": `47.236.6.10:8883@🇸🇬 新加坡 SG | 47.236.6.10 | 8883 | WARP 12-18 11:09
`,
	"/endpoint/3rd/zt-ipv6.txt": `[2602:fc59:b0:64::a29f:c502]:443@🇺🇸 美国 US IPv6 | 2602:fc59:b0:64::a29f:c502 | 443 | ZeroTrust IPv6
[2a14:7583:f764:64::a29f:c502]:443@🇺🇸 美国 US IPv6 | 2a14:7583:f764:64::a29f:c502 | 443 | MASQUE导航
[2602:fc59:11:64::a29f:c502]:443@🇺🇸 美国 US IPv6 | 2602:fc59:11:64::a29f:c502 | 443 | MASQUE导航
[2602:fc59:20:64::a29f:c502]:443@🇺🇸 美国 US IPv6 | 2602:fc59:20:64::a29f:c502 | 443 | MASQUE导航
[2001:67c:2b0:db32::a29f:c502]:443@🇫🇮 芬兰 FI IPv6 | 2001:67c:2b0:db32::a29f:c502 | 443 | MASQUE导航
[2001:67c:2b0:db32:0:1:a29f:c502]:443@🇫🇮 芬兰 FI IPv6 | 2001:67c:2b0:db32:0:1:a29f:c502 | 443 | MASQUE导航
[2a01:4f9:c010:3f02:64::a29f:c502]:443@🇫🇮 芬兰 FI IPv6 | 2a01:4f9:c010:3f02:64::a29f:c502 | 443 | MASQUE导航
[2001:67c:2960:6464::a29f:c502]:443@🇩🇪 德国 DE IPv6 | 2001:67c:2960:6464::a29f:c502 | 443 | MASQUE导航
[2a01:4f8:c2c:123f:64:5:a29f:c502]:443@🇩🇪 德国 DE IPv6 | 2a01:4f8:c2c:123f:64:5:a29f:c502 | 443 | MASQUE导航
[2a00:1098:2c::5:a29f:c502]:443@🇬🇧 英国 GB IPv6 | 2a00:1098:2c::5:a29f:c502 | 443 | MASQUE导航网
[2a00:1098:2b::1:a29f:c502]:443@🇳🇱 荷兰 NL IPv6 | 2a00:1098:2b::1:a29f:c502 | 443 | masque.pages.dev
[2402:4e20:b00b:7fff:64:ff9b:a29f:c502]:443@🇲🇾 大马 MY IPv6 | 2402:4e20:b00b:7fff:64:ff9b:a29f:c502 | 443 | 转载需注明
`,
	"/endpoint/3rd/zt-ipv4.txt": `103.192.212.176:443@🇯🇵 日本 JP | 103.192.212.176 | 443 | ZeroTrust 12-21 16:12
158.101.89.186:443@🇯🇵 日本 JP | 158.101.89.186 | 443 | MASQUE导航网
152.175.4.12:65534@🇭🇰 香港 HK | 152.175.4.12 | 65534 | masque.pages.dev
152.175.4.12:65535@🇭🇰 香港 HK | 152.175.4.12 | 65535 | 分享给你的朋友
`,
}

// parseWarpEndpointList 解析一份 txt：每行「地址:端口@标签」。
// 只接受 IP 字面量 + 合法端口且地址族与分组一致，主机名/畸形行
// 直接丢弃；国家名从标签里取第一个含汉字的词并清洗限长；去重、限量。
func parseWarpEndpointList(body string, ipv6 bool) []warpEndpointItem {
	out := []warpEndpointItem{}
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		if len(out) >= warpEndpointMaxItems {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		ep, label, _ := strings.Cut(line, "@")
		ep = strings.TrimSpace(ep)
		host, portStr, err := net.SplitHostPort(ep)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue // 主机名不接受
		}
		if (ip.To4() == nil) != ipv6 {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		ep = net.JoinHostPort(ip.String(), strconv.Itoa(port))
		if seen[ep] {
			continue
		}
		seen[ep] = true
		out = append(out, warpEndpointItem{Endpoint: ep, Country: warpEndpointCountry(label)})
	}
	return out
}

// warpEndpointCountry 从「🇺🇸 美国 US IPv6 | …」里取国家名；
// 只保留汉字/字母/数字，限 8 个字，取不到回「其他」。
func warpEndpointCountry(label string) string {
	head, _, _ := strings.Cut(label, "|")
	for _, field := range strings.Fields(head) {
		var b []rune
		hasHan := false
		for _, r := range field {
			if unicode.Is(unicode.Han, r) {
				hasHan = true
				b = append(b, r)
			} else if unicode.IsLetter(r) || unicode.IsDigit(r) {
				b = append(b, r)
			}
		}
		if hasHan && len(b) > 0 {
			if len(b) > 8 {
				b = b[:8]
			}
			return string(b)
		}
	}
	return "其他"
}

func warpEndpointBuiltin() warpEndpointCache {
	c := warpEndpointCache{UpdatedAt: 0}
	for _, src := range warpEndpointSources {
		*src.dst(&c.Groups) = parseWarpEndpointList(warpEndpointSnapshot[src.path], src.ipv6)
	}
	return c
}

func warpEndpointCachePath() string {
	p := warpFilePath()
	if p == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p), "warp-endpoints.json")
}

// loadWarpEndpoints 读缓存；不存在/损坏/为空回内置快照。
func loadWarpEndpoints() warpEndpointCache {
	path := warpEndpointCachePath()
	if path != "" {
		if blob, err := os.ReadFile(path); err == nil {
			var c warpEndpointCache
			if json.Unmarshal(blob, &c) == nil && c.Groups.total() > 0 {
				return c
			}
		}
	}
	return warpEndpointBuiltin()
}

func saveWarpEndpoints(c warpEndpointCache) error {
	path := warpEndpointCachePath()
	if path == "" {
		return fmt.Errorf("找不到端点缓存存储路径")
	}
	blob, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(blob, '\n'), 0600)
}

// fetchWarpEndpointList 拉一份 txt：固定上游、限大小、重定向不离开
// 上游主机（生产即 masque.pages.dev 且必须 https）。
func fetchWarpEndpointList(ctx context.Context, path string) (string, error) {
	base, err := url.Parse(warpEndpointBase)
	if err != nil || base.Host == "" {
		return "", fmt.Errorf("上游地址配置不对")
	}
	if base.Host == "masque.pages.dev" && base.Scheme != "https" {
		return "", fmt.Errorf("上游必须 https")
	}
	client := &http.Client{
		Timeout: warpEndpointTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("重定向太多")
			}
			if req.URL.Host != base.Host || req.URL.Scheme != base.Scheme {
				return fmt.Errorf("重定向离开上游主机")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, warpEndpointBase+path, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "fanout-warp-endpoints")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	blob, err := io.ReadAll(io.LimitReader(resp.Body, warpEndpointMaxBytes+1))
	if err != nil {
		return "", err
	}
	if len(blob) > warpEndpointMaxBytes {
		return "", fmt.Errorf("响应过大")
	}
	return string(blob), nil
}

// updateWarpEndpoints 拉四份列表；任一失败或解析为空则整体放弃、
// 保留旧数据（不写缓存）。
func updateWarpEndpoints(ctx context.Context) (warpEndpointCache, error) {
	warpEndpointMu.Lock()
	defer warpEndpointMu.Unlock()
	var groups warpEndpointGroups
	for _, src := range warpEndpointSources {
		body, err := fetchWarpEndpointList(ctx, src.path)
		if err != nil {
			return warpEndpointCache{}, fmt.Errorf("拉取 %s 失败：%v", src.path, err)
		}
		items := parseWarpEndpointList(body, src.ipv6)
		if len(items) == 0 {
			return warpEndpointCache{}, fmt.Errorf("%s 没有可用端点", src.path)
		}
		*src.dst(&groups) = items
	}
	c := warpEndpointCache{UpdatedAt: time.Now().Unix(), Groups: groups}
	if err := saveWarpEndpoints(c); err != nil {
		return warpEndpointCache{}, fmt.Errorf("保存端点缓存失败：%v", err)
	}
	return c, nil
}

func warpEndpointsPayload(c warpEndpointCache) map[string]any {
	return map[string]any{
		"groups":     c.Groups,
		"updated_at": c.UpdatedAt,
		"total":      c.Groups.total(),
		"builtin":    c.UpdatedAt == 0,
		"stale":      c.UpdatedAt == 0 || time.Now().Unix()-c.UpdatedAt > warpEndpointStaleSec,
	}
}

func handleWarpEndpoints(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	c.ok(warpEndpointsPayload(loadWarpEndpoints()))
}

func handleWarpEndpointsUpdate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), warpEndpointTimeout)
	defer cancel()
	cache, err := updateWarpEndpoints(ctx)
	if err != nil {
		recordOp("更新 WARP 第三方端点", "", err)
		c.fail(http.StatusOK, "%s（已保留旧端点）", err.Error())
		return
	}
	c.ok(warpEndpointsPayload(cache))
}
