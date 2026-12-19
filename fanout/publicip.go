package main

import (
	"encoding/json"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// publicIPSources 是几个只回一行纯 IPv4 的接口，任意一个先返回就用它。
var publicIPSources = []string{
	"https://api.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://ifconfig.me/ip",
}

var (
	publicIPMu       sync.Mutex
	publicIPOverride string    // 由 -ip / FANOUT_PUBLIC_IP 显式指定，优先级最高
	publicIPCache    string    // 上一次探测成功的结果
	publicIPAt       time.Time // 上次探测时间，用于 TTL
)

const publicIPTTL = 30 * time.Minute

// setPublicIPOverride 记录用户显式指定的母机公网地址，空值表示不覆盖。
func setPublicIPOverride(ip string) {
	publicIPMu.Lock()
	publicIPOverride = strings.TrimSpace(ip)
	publicIPMu.Unlock()
}

// hostPublicIP 返回跑 fanout 这台母机的公网 IPv4。
// 优先用显式覆盖值；否则用缓存（未过期）；再否则对外探测一次。
// 探测不到就返回空串，由调用方决定兜底。
func hostPublicIP() string {
	publicIPMu.Lock()
	if publicIPOverride != "" {
		ip := publicIPOverride
		publicIPMu.Unlock()
		return ip
	}
	if publicIPCache != "" && time.Since(publicIPAt) < publicIPTTL {
		ip := publicIPCache
		publicIPMu.Unlock()
		return ip
	}
	publicIPMu.Unlock()

	ip := probePublicIP()
	if ip == "" {
		// 探测失败时退回上一次的结果，比直接空着强
		publicIPMu.Lock()
		ip = publicIPCache
		publicIPMu.Unlock()
		return ip
	}

	publicIPMu.Lock()
	publicIPCache = ip
	publicIPAt = time.Now()
	publicIPMu.Unlock()
	return ip
}

// probePublicIP 逐个问外部接口，拿到第一个合法的 IPv4 就返回。
func probePublicIP() string {
	for _, url := range publicIPSources {
		// 必须从母机探：落在隧道里会拿到那条出口的 IP，分享链接就全写错了
		out, err := cmdOutput(exec.Command("curl", "-4", "-s", "--max-time", "5", url))
		if err != nil {
			continue
		}
		ip := strings.TrimSpace(string(out))
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
			return ip
		}
	}
	return ""
}

// geoipSources 是查服务器国家码的接口（与脚本 generate_vars 的三源一致），
// 返回的 JSON 里 country_code（api.ip.sb / ipapi.co）或 country（ipinfo.io）。
var geoipSources = []string{
	"https://api.ip.sb/geoip",
	"https://ipapi.co/json/",
	"https://ipinfo.io/json",
}

var (
	geoipMu    sync.Mutex
	geoipCache string
	geoipAt    time.Time
)

const geoipTTL = 24 * time.Hour

// probeCountryCodeFunc 查一次服务器国家码（单测可替换）；查不到返回 ""。
var probeCountryCodeFunc = probeCountryCode

// probeCountryCode 逐个问 geoip 接口，拿到第一个合法的两字母国家码就返回。
func probeCountryCode() string {
	for _, url := range geoipSources {
		// 必须从母机探：落在隧道里会拿到那条出口的国家，分享链接的国旗就全错了
		out, err := cmdOutput(exec.Command("curl", "-s", "--max-time", "5", url))
		if err != nil {
			continue
		}
		var g struct {
			CountryCode string `json:"country_code"`
			Country     string `json:"country"`
		}
		if err := json.Unmarshal(out, &g); err != nil {
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(g.CountryCode))
		if code == "" {
			code = strings.ToUpper(strings.TrimSpace(g.Country))
		}
		if flagOf(code) != "" {
			return code
		}
	}
	return ""
}

// hostCountryCode 返回母机所在的国家码（带 24 小时缓存）；查不到返回 ""。
func hostCountryCode() string {
	geoipMu.Lock()
	if geoipCache != "" && time.Since(geoipAt) < geoipTTL {
		code := geoipCache
		geoipMu.Unlock()
		return code
	}
	geoipMu.Unlock()
	code := probeCountryCodeFunc()
	geoipMu.Lock()
	geoipCache = code
	geoipAt = time.Now()
	geoipMu.Unlock()
	return code
}

// refreshRemarkEmoji 按服务器国家码刷新链接备注前的国旗：
// 查到就换成该国国旗，查不到保持原来的 🌐。启动时后台跑一次，
// 探测慢也不阻塞启动；国家码一天只查一次（hostCountryCode 的缓存）。
// 已建入站的旧链接不动（备注还是 🌐），只影响之后新建的链接。
func refreshRemarkEmoji() {
	if flag := flagOf(hostCountryCode()); flag != "" {
		nodeRemarkEmoji = flag
	}
}

// localIPAddrs 是 net.InterfaceAddrs 的薄包装，单测可替换成假网卡数据。
var localIPAddrs = net.InterfaceAddrs

// filterLocalIPs 从网卡地址里挑出能用的地址：IPv4 与全局单播 IPv6 都要；
// 回环（127.0.0.1/::1）、链路本地（fe80::/10、169.254/16）与多播不要——
// IP 证书签了这些也用不上，还会干扰选择。去重；IPv4 在前、IPv6 在后。
func filterLocalIPs(addrs []net.Addr) []string {
	var v4, v6 []string
	seen := map[string]bool{}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP
		if ip == nil || ip.IsUnspecified() || ip.IsLoopback() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		if ip.To4() != nil {
			v4 = append(v4, s)
		} else if ip.To16() != nil {
			v6 = append(v6, s)
		}
	}
	return append(v4, v6...)
}

// localIPs 返回本机全部网卡上的可用地址（IPv4 + 全局 IPv6）。
func localIPs() []string {
	addrs, err := localIPAddrs()
	if err != nil {
		return nil
	}
	return filterLocalIPs(addrs)
}

// isPublicIP 判断一个地址是不是可公开路由的地址：私有（10/8、172.16/12、
// 192.168/16、fc00::/7）、回环、链路本地、未指定、多播都不要。
// 只给申请 IP 证书的列表用——内网 IP 拿不到公开可信的证书，列出来只会让人选错。
func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsPrivate() {
		return false
	}
	return true
}

// certIPOptions 是申请 IP 证书下拉的候选：只列公网 IP（公网 IPv4 在最前，
// 后面是本机网卡上的公网 IPv4/IPv6，去重）。内网/私有地址（10/172.16/192.168、
// fc00::/7 等）拿不到公开可信的证书，不列；一个都没有就返回空，由前端提示。
func certIPOptions() []string {
	out := []string{}
	seen := map[string]bool{}
	if pub := hostPublicIP(); pub != "" {
		if pip := net.ParseIP(pub); pip != nil && isPublicIP(pip) {
			out = append(out, pub)
			seen[pub] = true
		}
	}
	for _, ip := range localIPs() {
		if seen[ip] {
			continue
		}
		if pip := net.ParseIP(ip); pip == nil || !isPublicIP(pip) {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	return out
}
