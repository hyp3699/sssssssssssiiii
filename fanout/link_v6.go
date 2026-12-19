package main

import (
	"encoding/base64"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// v1.7.15：入站「链接」弹窗给 IP 直连的节点多一条 IPv6 链接。
// 只在本机（处理这个请求的那台 VPS：本机面板或子机 agent）有全局 IPv6 时给；
// 链接主机是域名（CDN、隧道、临时隧道、证书域名）的不给。订阅内容不变。

const hostIPv6TTL = 10 * time.Minute

var (
	hostIPv6Mu sync.Mutex
	hostIPv6At time.Time
	hostIPv6V  string
)

// hostIPv6Fn 单测里换掉。
var hostIPv6Fn = detectGlobalIPv6

// hostGlobalIPv6 本机全局 IPv6（缓存 10 分钟）；没有返回空串。
func hostGlobalIPv6() string {
	hostIPv6Mu.Lock()
	defer hostIPv6Mu.Unlock()
	if !hostIPv6At.IsZero() && time.Since(hostIPv6At) < hostIPv6TTL {
		return hostIPv6V
	}
	hostIPv6V = hostIPv6Fn()
	hostIPv6At = time.Now()
	return hostIPv6V
}

// globalIPv6 是不是能对外的 IPv6：全局单播，排除 ULA（fc00::/7）、文档段、链路本地、映射的 IPv4。
func globalIPv6(ip net.IP) bool {
	if ip == nil || ip.To4() != nil || len(ip) != net.IPv6len {
		return false
	}
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 { // 2001:db8::/32
		return false
	}
	return true
}

// detectGlobalIPv6 同脚本 optimize_dns 的思路：先看去 2001:4860:4860::8888 的出口地址
// （UDP connect 不发包），不行再扫 /proc/net/if_inet6 里 scope 为全局的地址。
func detectGlobalIPv6() string {
	if c, err := net.DialTimeout("udp6", "[2001:4860:4860::8888]:53", 2*time.Second); err == nil {
		a, _ := c.LocalAddr().(*net.UDPAddr)
		c.Close()
		if a != nil && globalIPv6(a.IP) {
			return a.IP.String()
		}
	}
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return ""
	}
	return pickIfInet6(string(b))
}

// pickIfInet6 解析 /proc/net/if_inet6：地址 32 位十六进制、ifindex、前缀长、scope、flags、网卡名。
// 只要 scope 00（全局），跳过临时（0x01）、DAD 失败（0x08）、已弃用（0x20）、待定（0x40）的地址。
func pickIfInet6(s string) string {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || len(f[0]) != 32 || f[3] != "00" {
			continue
		}
		var flags int
		for _, c := range f[4] {
			flags <<= 4
			switch {
			case c >= '0' && c <= '9':
				flags |= int(c - '0')
			case c >= 'a' && c <= 'f':
				flags |= int(c-'a') + 10
			}
		}
		if flags&(0x01|0x08|0x20|0x40) != 0 {
			continue
		}
		var sb strings.Builder
		for i := 0; i < 32; i += 4 {
			if i > 0 {
				sb.WriteByte(':')
			}
			sb.WriteString(f[0][i : i+4])
		}
		ip := net.ParseIP(sb.String())
		if globalIPv6(ip) {
			return ip.String()
		}
	}
	return ""
}

// isIPv4Literal 主机是不是 IPv4 字面量。
func isIPv4Literal(h string) bool {
	ip := net.ParseIP(h)
	return ip != nil && ip.To4() != nil && !strings.Contains(h, ":")
}

const linkV6Suffix = "-v6"

// linkIPv6Twin 主机是 IPv4 的链接换成 v6 主机（URI 里加 []，vmess JSON 的 add 不加），
// 备注后加 -v6；主机不是 IPv4（域名、IPv6、解析不了）返回 false。其余部分原样保留。
func linkIPv6Twin(line, v6 string) (string, bool) {
	line = strings.TrimSpace(line)
	ip := net.ParseIP(strings.Trim(v6, "[]"))
	if line == "" || !globalIPv6(ip) {
		return "", false
	}
	v6 = ip.String()
	if strings.HasPrefix(line, "vmess://") {
		vm, ok := decodeVmess(line)
		if !ok {
			return "", false
		}
		add, _ := vm["add"].(string)
		if !isIPv4Literal(strings.TrimSpace(add)) {
			return "", false
		}
		vm["add"] = v6
		if ps, ok := vm["ps"].(string); ok && ps != "" {
			vm["ps"] = ps + linkV6Suffix
		}
		return vmessLink(vm), true
	}
	i := strings.Index(line, "://")
	if i <= 0 {
		return "", false
	}
	scheme, rest := line[:i], line[i+3:]
	// 用户信息里可能有 base64 的 /，主机从 ? / # 之前最后一个 @ 之后算起
	pre := rest
	if q := strings.IndexAny(rest, "?#"); q >= 0 {
		pre = rest[:q]
	}
	var newAuth, tail string
	if at := strings.LastIndex(pre, "@"); at >= 0 {
		end := len(rest)
		if e := strings.IndexAny(rest[at+1:], "/?#"); e >= 0 {
			end = at + 1 + e
		}
		hp, ok := swapHostPort(rest[at+1:end], v6)
		if !ok {
			return "", false
		}
		newAuth, tail = rest[:at+1]+hp, rest[end:]
	} else if scheme == "ss" {
		// ss://BASE64(method:password@host:port)#备注 这种整段 base64 的写法
		na, ok := swapSSBlob(pre, v6)
		if !ok {
			return "", false
		}
		newAuth, tail = na, rest[len(pre):]
	} else {
		end := len(rest)
		if e := strings.IndexAny(rest, "/?#"); e >= 0 {
			end = e
		}
		hp, ok := swapHostPort(rest[:end], v6)
		if !ok {
			return "", false
		}
		newAuth, tail = hp, rest[end:]
	}
	if h := strings.Index(tail, "#"); h >= 0 && h < len(tail)-1 {
		tail += linkV6Suffix
	}
	return scheme + "://" + newAuth + tail, true
}

func swapHostPort(hp, v6 string) (string, bool) {
	host, port, err := net.SplitHostPort(hp)
	if err != nil || port == "" || !isIPv4Literal(host) {
		return "", false
	}
	return "[" + v6 + "]:" + port, true
}

func swapSSBlob(blob, v6 string) (string, bool) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		raw, err := enc.DecodeString(blob)
		if err != nil {
			continue
		}
		s := string(raw)
		at := strings.LastIndex(s, "@")
		if at < 0 {
			return "", false
		}
		hp, ok := swapHostPort(s[at+1:], v6)
		if !ok {
			return "", false
		}
		return enc.EncodeToString([]byte(s[:at+1] + hp)), true
	}
	return "", false
}

// nodeLinksV6 与 links 一一对应：能给 IPv6 的是 v6 链接，不能的是空串；本机没有全局 IPv6 返回 nil。
func nodeLinksV6(links []string, v6 string) []string {
	if v6 == "" || len(links) == 0 {
		return nil
	}
	out := make([]string, len(links))
	any := false
	for i, l := range links {
		if t, ok := linkIPv6Twin(l, v6); ok {
			out[i] = t
			any = true
		}
	}
	if !any {
		return nil
	}
	return out
}
