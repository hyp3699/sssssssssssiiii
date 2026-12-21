package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// MASQUE 第三方端点预设（v1.7.79 起，v1.7.80 双源整合）：
// IPv6 组是各国公共 NAT64 网关前缀嵌套官方端点，流量先到该国网关
// 再进 Cloudflare，出口大致落在该国；IPv4 组是网友投稿的中继。
// 更新时双源拉取再整合：
//   - masque.pages.dev 四份 txt（人工维护，国家标注准，含大马与
//     IPv4 中继这些源头没有的条目）；
//   - nat64.net 公共 NAT64 服务商清单（源头）：解析清单拿到各服务商
//     DNS64 地址，逐个按 RFC 7050 查询 ipv4only.arpa 的 AAAA 反推
//     NAT64 前缀，再自己拼官方端点生成 IPv6 组。清单第二表没列
//     ZTVI 的 DNS64 地址，补它官网公布的三个主机名。
// 合并按组去重，同一 endpoint 只留一条，国家冲突以 masque 标注
// 为准。单源失败用另一源结果 + 该源旧缓存部分，两源都失败才报错
// 保留旧数据。缓存 warp-endpoints.json（与 warp-nodes.json 同目录，
// 0600）分开存两源部分。更新只访问固定 URL 与清单里的 DNS64，
// 不接受用户输入地址；远程数据只接受 IP 字面量，防 SSRF 与注入。
// ZeroTrust 两组需要 ZeroTrust 身份，前端按身份类型启用/禁用。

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

func (g *warpEndpointGroups) lists() []*[]warpEndpointItem {
	return []*[]warpEndpointItem{&g.WarpIPv6, &g.WarpIPv4, &g.ZTIPv6, &g.ZTIPv4}
}

type warpEndpointCache struct {
	UpdatedAt int64              `json:"updated_at"` // 最近一次任一源更新成功；0 = 内置快照
	Groups    warpEndpointGroups `json:"groups"`     // 双源合并结果（前端用）
	// 两源各自的部分与更新时间，单源失败时保留该源旧部分。
	MasqueGroups warpEndpointGroups `json:"masque_groups"`
	MasqueAt     int64              `json:"masque_at"`
	Nat64Groups  warpEndpointGroups `json:"nat64_groups"`
	Nat64At      int64              `json:"nat64_at"`
}

var (
	// 上游基地址，单测里指向 httptest 服务器；生产固定两个源头域名。
	warpMasqueBase = "https://masque.pages.dev"
	warpNat64Base  = "https://nat64.net"
	warpEndpointMu sync.Mutex
	// DNS64 查询与主机名解析，单测里替换为 mock。
	warpDNS64Query  = dns64QueryPrefixes
	warpResolveAAAA = func(ctx context.Context, host string) ([]net.IP, error) {
		addrs, err := net.DefaultResolver.LookupIP(ctx, "ip6", host)
		return addrs, err
	}
)

const (
	warpEndpointMaxBytes = 256 << 10
	warpEndpointMaxItems = 200
	warpEndpointTimeout  = 20 * time.Second
	warpEndpointStaleSec = 24 * 3600
)

// masque 四份列表的相对路径与目标分组（ipv6 标记做地址族校验）。
var warpMasqueSources = []struct {
	path string
	ipv6 bool
	dst  func(*warpEndpointGroups) *[]warpEndpointItem
}{
	{"/endpoint/3rd/warp-ipv6.txt", true, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.WarpIPv6 }},
	{"/endpoint/3rd/warp-ipv4.txt", false, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.WarpIPv4 }},
	{"/endpoint/3rd/zt-ipv6.txt", true, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.ZTIPv6 }},
	{"/endpoint/3rd/zt-ipv4.txt", false, func(g *warpEndpointGroups) *[]warpEndpointItem { return &g.ZTIPv4 }},
}

// 内置快照（masque 部分）：2026-12-21 从 masque.pages.dev 四份 txt 抄录。
var warpMasqueSnapshot = map[string]string{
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

// parseWarpEndpointList 解析一份 masque txt：每行「地址:端口@标签」。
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

// ---- nat64.net 源头：服务商清单 → DNS64 查询反推前缀 → 拼端点 ----

// nat64Prefix 是 /96 NAT64 前缀（前 12 字节）+ 国家归属。
type nat64Prefix struct {
	prefix  [12]byte
	country string
}

func nat64PrefixFromString(s, country string) nat64Prefix {
	ip := net.ParseIP(s).To16()
	var p nat64Prefix
	copy(p.prefix[:], ip[:12])
	p.country = country
	return p
}

func (p nat64Prefix) endpoint(ipv4 string) string {
	ip := make(net.IP, 16)
	copy(ip, p.prefix[:])
	copy(ip[12:], net.ParseIP(ipv4).To4())
	return net.JoinHostPort(ip.String(), "443")
}

// 内置 nat64 部分的前缀：2026-12-21 按 nat64.net 清单服务商的已知
// 前缀抄录（大马不在清单里，只在 masque 部分有）。
var warpNat64BuiltinPrefixes = []nat64Prefix{
	nat64PrefixFromString("2602:fc59:b0:64::", "美国"),
	nat64PrefixFromString("2a14:7583:f764:64::", "美国"),
	nat64PrefixFromString("2602:fc59:11:64::", "美国"),
	nat64PrefixFromString("2602:fc59:20:64::", "美国"),
	nat64PrefixFromString("2001:67c:2b0:db32::", "芬兰"),
	nat64PrefixFromString("2001:67c:2b0:db32:0:1::", "芬兰"),
	nat64PrefixFromString("2a01:4f9:c010:3f02:64::", "芬兰"),
	nat64PrefixFromString("2001:67c:2960:6464::", "德国"),
	nat64PrefixFromString("2a01:4f8:c2c:123f:64:5::", "德国"),
	nat64PrefixFromString("2a00:1098:2c::5:0:0", "英国"),
	nat64PrefixFromString("2a00:1098:2b::1:0:0", "荷兰"),
}

// 已知前缀的国家归属（DNS64 返回的冗余前缀可能在其他国家，
// 不能按被查 DNS64 的地点归属，先查这张表）。
var warpNat64KnownCountry = func() map[[12]byte]string {
	m := map[[12]byte]string{}
	for _, p := range warpNat64BuiltinPrefixes {
		m[p.prefix] = p.country
	}
	m[nat64PrefixFromString("2402:4e20:b00b:7fff:64:ff9b::", "大马").prefix] = "大马"
	return m
}()

// nat64.net 清单 Location → 国家；表外地点清洗后原样作国家名。
var warpNat64LocationCountry = map[string]string{
	"Amsterdam": "荷兰", "Ashburn": "美国", "Helsinki": "芬兰",
	"London": "英国", "Nuremberg": "德国", "Tampere": "芬兰",
	"Germany": "德国", "Fremont": "美国", "Chicago": "美国",
	"Albuquerque": "美国", "Champaign": "美国",
}

// ZTVI 在 nat64.net 清单第一表里，但第二表没给 DNS64 地址；
// 补它官网（ztvi.org）公布的三个 DNS64 主机名。
var warpNat64ExtraHosts = []struct{ host, country string }{
	{"dns64.fm2.ztvi.org", "美国"},
	{"dns64.abq.ztvi.org", "美国"},
	{"dns64.cmi.ztvi.org", "美国"},
}

type nat64Provider struct {
	server  net.IP
	country string
}

var (
	warpHTMLRowRe  = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	warpHTMLCellRe = regexp.MustCompile(`(?is)<t[dh][^>]*>(.*?)</t[dh]>`)
	warpHTMLTagRe  = regexp.MustCompile(`(?is)<[^>]+>`)
)

// parseNat64Providers 解析 nat64.net/public-providers 第二张表
// （Provider | Location | DNS64 address | NAT64 prefixes）：
// 只取前缀数 >0 且 DNS64 地址是 IPv6 字面量的行（0 的是
// 64:ff9b::/96 well-known 前缀、需自备网关，不能直接用）。
func parseNat64Providers(body string) []nat64Provider {
	var out []nat64Provider
	seen := map[string]bool{}
	for _, row := range warpHTMLRowRe.FindAllStringSubmatch(body, -1) {
		cells := warpHTMLCellRe.FindAllStringSubmatch(row[1], -1)
		if len(cells) != 4 {
			continue
		}
		text := make([]string, 4)
		for i, c := range cells {
			text[i] = strings.TrimSpace(html.UnescapeString(warpHTMLTagRe.ReplaceAllString(c[1], "")))
		}
		count, err := strconv.Atoi(text[3])
		if err != nil || count <= 0 {
			continue
		}
		ip := net.ParseIP(text[2])
		if ip == nil || ip.To4() != nil {
			continue
		}
		if seen[ip.String()] {
			continue
		}
		seen[ip.String()] = true
		country := warpNat64LocationCountry[text[1]]
		if country == "" {
			country = cleanNat64Label(text[1])
		}
		if country == "" {
			continue
		}
		out = append(out, nat64Provider{server: ip, country: country})
		if len(out) >= 32 {
			break
		}
	}
	return out
}

// cleanNat64Label 清洗远程地点文本：只留字母/数字/汉字/空格，限长。
func cleanNat64Label(s string) string {
	var b []rune
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ' {
			b = append(b, r)
		}
	}
	out := strings.TrimSpace(string(b))
	if len([]rune(out)) > 16 {
		out = string([]rune(out)[:16])
	}
	return out
}

// dns64BuildQuery 构造 ipv4only.arpa AAAA 查询（RFC 7050）。
func dns64BuildQuery(id uint16) []byte {
	q := make([]byte, 0, 32)
	q = binary.BigEndian.AppendUint16(q, id)
	q = binary.BigEndian.AppendUint16(q, 0x0100) // RD
	q = binary.BigEndian.AppendUint16(q, 1)      // QDCOUNT
	q = binary.BigEndian.AppendUint16(q, 0)
	q = binary.BigEndian.AppendUint16(q, 0)
	q = binary.BigEndian.AppendUint16(q, 0)
	for _, part := range []string{"ipv4only", "arpa"} {
		q = append(q, byte(len(part)))
		q = append(q, part...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, 28) // AAAA
	q = binary.BigEndian.AppendUint16(q, 1)  // IN
	return q
}

// dns64ParsePrefixes 解析 DNS 响应，取尾巴是 192.0.0.170/171 的
// AAAA 记录前 12 字节作 NAT64 前缀。校验 id/QR/rcode 与长度，
// 只接受全球单播（2000::/3）前缀，拒绝 well-known 64:ff9b::/96。
func dns64ParsePrefixes(resp []byte, id uint16) ([][12]byte, error) {
	if len(resp) < 12 {
		return nil, fmt.Errorf("DNS 响应太短")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != id {
		return nil, fmt.Errorf("DNS 响应 id 不对")
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	if flags&0x8000 == 0 {
		return nil, fmt.Errorf("不是 DNS 响应")
	}
	if flags&0x000f != 0 {
		return nil, fmt.Errorf("DNS rcode %d", flags&0x000f)
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	skipName := func() error {
		for {
			if off >= len(resp) {
				return fmt.Errorf("DNS 名字越界")
			}
			l := int(resp[off])
			if l == 0 {
				off++
				return nil
			}
			if l&0xc0 == 0xc0 {
				off += 2
				return nil
			}
			off += 1 + l
		}
	}
	for i := 0; i < qd; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		off += 4
	}
	var out [][12]byte
	seen := map[[12]byte]bool{}
	for i := 0; i < an; i++ {
		if err := skipName(); err != nil {
			return nil, err
		}
		if off+10 > len(resp) {
			return nil, fmt.Errorf("DNS 记录越界")
		}
		typ := binary.BigEndian.Uint16(resp[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(resp[off+8 : off+10]))
		off += 10
		if off+rdlen > len(resp) {
			return nil, fmt.Errorf("DNS rdata 越界")
		}
		if typ == 28 && rdlen == 16 {
			rdata := resp[off : off+16]
			tail := rdata[12:]
			if (tail[0] == 192 && tail[1] == 0 && tail[2] == 0 && (tail[3] == 170 || tail[3] == 171)) &&
				rdata[0]&0xe0 == 0x20 { // 2000::/3 全球单播，排除 64:ff9b::/96
				var p [12]byte
				copy(p[:], rdata[:12])
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
		}
		off += rdlen
		if len(out) >= 16 {
			break
		}
	}
	return out, nil
}

// dns64QueryPrefixes 向一个 DNS64 服务器查询 NAT64 前缀（UDP，
// 失败回退 TCP）。服务器是 IPv6 地址，面板服务器需有 IPv6 出口。
func dns64QueryPrefixes(ctx context.Context, server net.IP) ([][12]byte, error) {
	id := uint16(time.Now().UnixNano() & 0xffff)
	query := dns64BuildQuery(id)
	addr := net.JoinHostPort(server.String(), "53")
	d := net.Dialer{Timeout: 4 * time.Second}
	var lastErr error
	for _, network := range []string{"udp", "tcp"} {
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			lastErr = err
			continue
		}
		deadline := time.Now().Add(4 * time.Second)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		_ = conn.SetDeadline(deadline)
		var resp []byte
		if network == "tcp" {
			var framed []byte
			framed = binary.BigEndian.AppendUint16(framed, uint16(len(query)))
			framed = append(framed, query...)
			if _, err = conn.Write(framed); err == nil {
				var lb [2]byte
				if _, err = io.ReadFull(conn, lb[:]); err == nil {
					resp = make([]byte, binary.BigEndian.Uint16(lb[:]))
					if len(resp) > 4096 {
						err = fmt.Errorf("DNS TCP 响应过大")
					} else {
						_, err = io.ReadFull(conn, resp)
					}
				}
			}
		} else {
			if _, err = conn.Write(query); err == nil {
				buf := make([]byte, 4096)
				var n int
				n, err = conn.Read(buf)
				resp = buf[:n]
			}
		}
		conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		return dns64ParsePrefixes(resp, id)
	}
	return nil, lastErr
}

// nat64GroupsFromPrefixes 按前缀生成 IPv6 两组：WARP 嵌
// 162.159.198.2/199.2，ZeroTrust 嵌 162.159.197.2。国家顺序按
// 常用顺序排，表外国家按首次出现排后面。
func nat64GroupsFromPrefixes(prefixes []nat64Prefix) warpEndpointGroups {
	order := map[string]int{"美国": 0, "芬兰": 1, "德国": 2, "英国": 3, "荷兰": 4, "大马": 5}
	sort.SliceStable(prefixes, func(i, j int) bool {
		oi, oki := order[prefixes[i].country]
		oj, okj := order[prefixes[j].country]
		if oki && okj {
			return oi < oj
		}
		return oki && !okj
	})
	var g warpEndpointGroups
	for _, p := range prefixes {
		for _, v4 := range []string{"162.159.198.2", "162.159.199.2"} {
			g.WarpIPv6 = append(g.WarpIPv6, warpEndpointItem{Endpoint: p.endpoint(v4), Country: p.country})
		}
		g.ZTIPv6 = append(g.ZTIPv6, warpEndpointItem{Endpoint: p.endpoint("162.159.197.2"), Country: p.country})
	}
	return g
}

// fetchNat64Groups 拉 nat64.net 清单 + 查各 DNS64，生成 IPv6 两组。
// 单个 DNS64 查失败只跳过它；一个前缀都没拿到才整体报错。
func fetchNat64Groups(ctx context.Context) (warpEndpointGroups, error) {
	body, err := fetchWarpUpstream(ctx, warpNat64Base, "/public-providers")
	if err != nil {
		return warpEndpointGroups{}, fmt.Errorf("拉取 nat64.net 清单失败：%v", err)
	}
	providers := parseNat64Providers(body)
	for _, extra := range warpNat64ExtraHosts {
		addrs, err := warpResolveAAAA(ctx, extra.host)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.To4() == nil {
				providers = append(providers, nat64Provider{server: a, country: extra.country})
				break
			}
		}
	}
	if len(providers) == 0 {
		return warpEndpointGroups{}, fmt.Errorf("nat64.net 清单没解析出 DNS64 服务商")
	}
	type result struct {
		country  string
		prefixes [][12]byte
	}
	results := make(chan result, len(providers))
	for _, p := range providers {
		go func(p nat64Provider) {
			prefixes, err := warpDNS64Query(ctx, p.server)
			if err == nil {
				results <- result{p.country, prefixes}
			} else {
				results <- result{p.country, nil}
			}
		}(p)
	}
	byPrefix := map[[12]byte]string{}
	var order [][12]byte
	for range providers {
		r := <-results
		for _, p := range r.prefixes {
			if _, ok := byPrefix[p]; ok {
				continue
			}
			country := warpNat64KnownCountry[p]
			if country == "" {
				country = r.country
			}
			byPrefix[p] = country
			order = append(order, p)
		}
	}
	if len(order) == 0 {
		return warpEndpointGroups{}, fmt.Errorf("DNS64 查询全失败（面板服务器可能没有 IPv6 出口）")
	}
	prefixes := make([]nat64Prefix, 0, len(order))
	for _, p := range order {
		prefixes = append(prefixes, nat64Prefix{prefix: p, country: byPrefix[p]})
	}
	return nat64GroupsFromPrefixes(prefixes), nil
}

// ---- 双源整合 ----

// mergeWarpEndpointGroups 合并两源：masque 在前（国家标注优先），
// nat64 独有条目补后面；按 endpoint 去重。
func mergeWarpEndpointGroups(masque, nat64 warpEndpointGroups) warpEndpointGroups {
	var out warpEndpointGroups
	ml, nl, ol := masque.lists(), nat64.lists(), out.lists()
	for i := range ol {
		seen := map[string]bool{}
		for _, src := range [][]warpEndpointItem{*ml[i], *nl[i]} {
			for _, it := range src {
				if seen[it.Endpoint] {
					continue
				}
				seen[it.Endpoint] = true
				*ol[i] = append(*ol[i], it)
			}
		}
	}
	return out
}

func warpMasqueBuiltinGroups() warpEndpointGroups {
	var g warpEndpointGroups
	for _, src := range warpMasqueSources {
		*src.dst(&g) = parseWarpEndpointList(warpMasqueSnapshot[src.path], src.ipv6)
	}
	return g
}

func warpEndpointBuiltin() warpEndpointCache {
	masque := warpMasqueBuiltinGroups()
	nat64 := nat64GroupsFromPrefixes(append([]nat64Prefix{}, warpNat64BuiltinPrefixes...))
	return warpEndpointCache{
		Groups:       mergeWarpEndpointGroups(masque, nat64),
		MasqueGroups: masque,
		Nat64Groups:  nat64,
	}
}

func warpEndpointCachePath() string {
	p := warpFilePath()
	if p == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(p), "warp-endpoints.json")
}

// loadWarpEndpoints 读缓存；不存在/损坏/为空回内置快照。
// v1.7.79 旧缓存只有合并 groups（当时只有 masque 一源），
// 当作 masque 部分读入。
func loadWarpEndpoints() warpEndpointCache {
	path := warpEndpointCachePath()
	if path != "" {
		if blob, err := os.ReadFile(path); err == nil {
			var c warpEndpointCache
			if json.Unmarshal(blob, &c) == nil && c.Groups.total() > 0 {
				if c.MasqueGroups.total() == 0 && c.Nat64Groups.total() == 0 {
					c.MasqueGroups = c.Groups
					c.MasqueAt = c.UpdatedAt
					c.Nat64Groups = warpEndpointBuiltin().Nat64Groups
					c.Groups = mergeWarpEndpointGroups(c.MasqueGroups, c.Nat64Groups)
				}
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

// fetchWarpUpstream 拉固定上游的一个路径：限大小、重定向不离开
// 上游主机（生产域名必须 https）。
func fetchWarpUpstream(ctx context.Context, base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("上游地址配置不对")
	}
	if (u.Host == "masque.pages.dev" || u.Host == "nat64.net") && u.Scheme != "https" {
		return "", fmt.Errorf("上游必须 https")
	}
	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("重定向太多")
			}
			if req.URL.Host != u.Host || req.URL.Scheme != u.Scheme {
				return fmt.Errorf("重定向离开上游主机")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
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

// fetchMasqueGroups 拉 masque 四份列表；任一失败或为空整体报错。
func fetchMasqueGroups(ctx context.Context) (warpEndpointGroups, error) {
	var groups warpEndpointGroups
	for _, src := range warpMasqueSources {
		body, err := fetchWarpUpstream(ctx, warpMasqueBase, src.path)
		if err != nil {
			return warpEndpointGroups{}, fmt.Errorf("拉取 %s 失败：%v", src.path, err)
		}
		items := parseWarpEndpointList(body, src.ipv6)
		if len(items) == 0 {
			return warpEndpointGroups{}, fmt.Errorf("%s 没有可用端点", src.path)
		}
		*src.dst(&groups) = items
	}
	return groups, nil
}

// updateWarpEndpoints 双源更新：两源都试，成功的替换对应部分，
// 失败的保留旧部分；两源都失败报错且不写缓存。
func updateWarpEndpoints(ctx context.Context) (warpEndpointCache, error) {
	warpEndpointMu.Lock()
	defer warpEndpointMu.Unlock()
	c := loadWarpEndpoints()
	masque, masqueErr := fetchMasqueGroups(ctx)
	nat64, nat64Err := fetchNat64Groups(ctx)
	if masqueErr != nil && nat64Err != nil {
		return warpEndpointCache{}, fmt.Errorf("masque 源失败（%v）；nat64.net 源失败（%v）", masqueErr, nat64Err)
	}
	now := time.Now().Unix()
	if masqueErr == nil {
		c.MasqueGroups = masque
		c.MasqueAt = now
	}
	if nat64Err == nil {
		c.Nat64Groups = nat64
		c.Nat64At = now
	}
	c.UpdatedAt = now
	c.Groups = mergeWarpEndpointGroups(c.MasqueGroups, c.Nat64Groups)
	if err := saveWarpEndpoints(c); err != nil {
		return warpEndpointCache{}, fmt.Errorf("保存端点缓存失败：%v", err)
	}
	return c, nil
}

func warpEndpointsPayload(c warpEndpointCache) map[string]any {
	return map[string]any{
		"groups":       c.Groups,
		"updated_at":   c.UpdatedAt,
		"total":        c.Groups.total(),
		"builtin":      c.UpdatedAt == 0,
		"stale":        c.UpdatedAt == 0 || time.Now().Unix()-c.UpdatedAt > warpEndpointStaleSec,
		"masque_total": c.MasqueGroups.total(),
		"masque_at":    c.MasqueAt,
		"nat64_total":  c.Nat64Groups.total(),
		"nat64_at":     c.Nat64At,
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
