package main

// 三家 CDN（Cloudflare / AWS CloudFront / Gcore）真实客户端 IP 还原的
// 统一数据与判定 helper（v1.10.0）。
//
// 边沿段来源（与 cdn_sync.go 同一批同步数据源）：
//   - Cloudflare：cf-ip-ranges.json 缓存（cdn_sync 拉到时落盘），没有可用
//     缓存时退回内置快照（cloudflareRangesBuiltinV4/V6）；
//   - AWS CloudFront：aws-ip-ranges.json，只含 CLOUDFRONT_ORIGIN_FACING
//     （CloudFront 回源时对端会出现的段，不是全部 AWS 段）；
//   - Gcore：gcore-ip-ranges.json，api.gcore.com/cdn/public-ip-list。
// 后两家没有内置快照：本机还没同步过段文件时安全返回空列表（不 panic、
// 不影响 Cloudflare 段），后台对账会按需拉取落盘。
//
// 解析结果（[]netip.Prefix）按文件路径 + mtime + size 缓存，并发安全；
// 非法 CIDR 一律过滤、去重、IPv4 映射 IPv6 归一成 IPv4。
//
// 真实 IP 还原口径（严格按对端所属厂商选头，直连伪造头一律不认）：
//   - Cloudflare：对端在 CF 段内 → CF-Connecting-IP（单 IP）；
//   - AWS CloudFront：对端在 AWS 段内 → CloudFront-Viewer-Address
//     （"IP:port" 或 "[IPv6]:port"，剥端口），没有/无效则 X-Forwarded-For
//     最右一个合法非边缘 IP（CloudFront 会把真实客户端 IP 追加在末尾）；
//   - Gcore：对端在 Gcore 段内 → X-Real-IP（单 IP，优先），没有/无效则
//     X-Forwarded-For 最右一个合法非边缘 IP（Gcore 同样追加在末尾）；
//   - 其他对端（直连）：不信任何头，直接用连接对端地址。

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// cdnRangeFilePath 某家厂商的段缓存文件路径（与 CF 段缓存同目录）。
func cdnRangeFilePath(key string) string {
	lp := panelPaths()
	base := ""
	if lp.CFIPRangesFile != "" {
		base = filepath.Dir(lp.CFIPRangesFile)
	} else {
		base = filepath.Dir(lp.CDNCountsFile)
	}
	if key == "cloudflare" {
		if lp.CFIPRangesFile != "" {
			return lp.CFIPRangesFile
		}
		return filepath.Join(base, "cf-ip-ranges.json")
	}
	return filepath.Join(base, key+"-ip-ranges.json")
}

// parseCDNPrefixOrIP 解析一条 CIDR（或单个 IP，补成 /32 /128）成规范
// netip.Prefix：IPv4 映射 IPv6 归一成 IPv4，网络地址（Masked）。
func parseCDNPrefixOrIP(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, false
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		addr, bits := p.Addr(), p.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				return netip.Prefix{}, false
			}
			addr, bits = addr.Unmap(), bits-96
		}
		addr = addr.Unmap().WithZone("")
		if bits < 0 || bits > addr.BitLen() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, bits).Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// cdnRangeFileEntry 一份段文件解析后的缓存。
type cdnRangeFileEntry struct {
	cidrs     []string
	prefixes  []netip.Prefix
	fetchedAt time.Time
	ok        bool
}

var cdnRangeFileCache struct {
	sync.Mutex
	m map[string]cdnRangeFileEntry
}

// cdnRangeFileFingerprint 文件指纹：路径 + mtime + size（缺失也是稳定指纹）。
func cdnRangeFileFingerprint(path string) string {
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
		return path + "|" + fi.ModTime().UTC().Format(time.RFC3339Nano) + "|" + strconv.FormatInt(fi.Size(), 10)
	}
	return path + "|missing"
}

// cdnRangeFileCached 读并解析某家厂商的段文件（按指纹缓存）。
func cdnRangeFileCached(key string) cdnRangeFileEntry {
	path := cdnRangeFilePath(key)
	fp := cdnRangeFileFingerprint(path)
	cdnRangeFileCache.Lock()
	if e, ok := cdnRangeFileCache.m[fp]; ok {
		cdnRangeFileCache.Unlock()
		return e
	}
	cdnRangeFileCache.Unlock()
	e := cdnRangeFileEntry{}
	if blob, err := os.ReadFile(path); err == nil {
		var f cloudflareRangesFile
		if json.Unmarshal(blob, &f) == nil {
			seen := map[string]bool{}
			for _, s := range append(append([]string{}, f.IPv4...), f.IPv6...) {
				p, ok := parseCDNPrefixOrIP(s)
				if !ok {
					continue
				}
				id := p.String()
				if seen[id] {
					continue
				}
				seen[id] = true
				e.cidrs = append(e.cidrs, id)
				e.prefixes = append(e.prefixes, p)
			}
			if len(e.cidrs) > 0 {
				e.ok = true
			}
			e.fetchedAt, _ = time.Parse(time.RFC3339, f.FetchedAt)
		}
	}
	cdnRangeFileCache.Lock()
	if cdnRangeFileCache.m == nil {
		cdnRangeFileCache.m = map[string]cdnRangeFileEntry{}
	}
	if len(cdnRangeFileCache.m) > 64 {
		// 旧指纹条目堆积时清掉，按需重建。
		cdnRangeFileCache.m = map[string]cdnRangeFileEntry{}
	}
	cdnRangeFileCache.m[fp] = e
	cdnRangeFileCache.Unlock()
	return e
}

var cfBuiltinEdge struct {
	once     sync.Once
	cidrs    []string
	prefixes []netip.Prefix
}

func cfBuiltinEdgeRanges() ([]string, []netip.Prefix) {
	cfBuiltinEdge.once.Do(func() {
		seen := map[string]bool{}
		for _, s := range append(append([]string{}, cloudflareRangesBuiltinV4...), cloudflareRangesBuiltinV6...) {
			p, ok := parseCDNPrefixOrIP(s)
			if !ok || seen[p.String()] {
				continue
			}
			seen[p.String()] = true
			cfBuiltinEdge.cidrs = append(cfBuiltinEdge.cidrs, p.String())
			cfBuiltinEdge.prefixes = append(cfBuiltinEdge.prefixes, p)
		}
	})
	return cfBuiltinEdge.cidrs, cfBuiltinEdge.prefixes
}

// cdnVendorEdgeRanges 某家厂商当前生效的边沿段（cidrs 与解析好的 prefixes）。
// 尚无同步数据的厂商（aws/gcore）返回空列表。
func cdnVendorEdgeRanges(key string) ([]string, []netip.Prefix) {
	if key == "cloudflare" {
		if e := cdnRangeFileCached("cloudflare"); e.ok {
			// 与 loadCloudflareRanges 同口径：比内置快照还旧的缓存不盖快照。
			if snap, err := time.Parse("2006-01-02", cloudflareRangesSnapshotDate); err != nil || !e.fetchedAt.Before(snap) {
				return e.cidrs, e.prefixes
			}
		}
		return cfBuiltinEdgeRanges()
	}
	if key != "aws" && key != "gcore" {
		return nil, nil
	}
	if e := cdnRangeFileCached(key); e.ok {
		return e.cidrs, e.prefixes
	}
	return nil, nil
}

// currentCFEdgeCIDRs Cloudflare 边沿段（IPv4+IPv6，规范化去重）。
func currentCFEdgeCIDRs() []string {
	cidrs, _ := cdnVendorEdgeRanges("cloudflare")
	return append([]string(nil), cidrs...)
}

// currentAWSEdgeCIDRs AWS CloudFront 回源边沿段（没同步过返回空切片）。
func currentAWSEdgeCIDRs() []string {
	cidrs, _ := cdnVendorEdgeRanges("aws")
	return append([]string(nil), cidrs...)
}

// currentGcoreEdgeCIDRs Gcore 边沿段（没同步过返回空切片）。
func currentGcoreEdgeCIDRs() []string {
	cidrs, _ := cdnVendorEdgeRanges("gcore")
	return append([]string(nil), cidrs...)
}

// cdnEdgeVendorOf 来源 IP 属于哪家 CDN 边沿段（cloudflare / aws / gcore），
// 不在任何一家返回空。IPv4 映射 IPv6 会先 Unmap。
func cdnEdgeVendorOf(ip string) string {
	a, ok := parseSourceIP(ip)
	if !ok {
		return ""
	}
	for _, key := range []string{"cloudflare", "aws", "gcore"} {
		_, prefixes := cdnVendorEdgeRanges(key)
		for _, p := range prefixes {
			if p.Contains(a) {
				return key
			}
		}
	}
	return ""
}

// isCloudflareEdgeIP 来源是不是 Cloudflare 官方段内的边缘地址。
func isCloudflareEdgeIP(ip string) bool { return cdnEdgeVendorOf(ip) == "cloudflare" }

// isCloudFrontEdgeIP 来源是不是 AWS CloudFront 回源段内的边缘地址。
func isCloudFrontEdgeIP(ip string) bool { return cdnEdgeVendorOf(ip) == "aws" }

// isGcoreEdgeIP 来源是不是 Gcore 段内的边缘地址。
func isGcoreEdgeIP(ip string) bool { return cdnEdgeVendorOf(ip) == "gcore" }

// isAnyCDNEdgeIP 来源是不是三家任一家的 CDN 边缘地址。
func isAnyCDNEdgeIP(ip string) bool { return cdnEdgeVendorOf(ip) != "" }

// saveCDNVendorRanges 把一家拉到的段严格校验后落盘（垃圾不落）。
func saveCDNVendorRanges(key string, v4, v6 []string) error {
	cv4, err := validateCIDRs(v4, false)
	if err != nil {
		return err
	}
	cv6, err := validateCIDRs(v6, true)
	if err != nil {
		return err
	}
	blob, err := json.MarshalIndent(cloudflareRangesFile{
		FetchedAt: time.Now().Format(time.RFC3339),
		IPv4:      cv4,
		IPv6:      cv6,
	}, "", "  ")
	if err != nil {
		return err
	}
	path := cdnRangeFilePath(key)
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	return writeFileAtomic(path, append(blob, '\n'), 0644)
}

// cdnHeaderGetter 取请求头的函数（http.Header.Get 或测试桩）。
type cdnHeaderGetter func(string) string

// parseCDNHeaderSingleIP 解析单值 IP 头：必须是单个合法 IP（列表、带端口、
// 垃圾都不认），返回规范化字符串；无效返回空。
func parseCDNHeaderSingleIP(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, ", \t") {
		return ""
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.Unmap().String()
}

// parseCloudFrontViewerAddress 解析 CloudFront-Viewer-Address
// （"1.2.3.4:56789" 或 "[2001:db8::1]:443"），剥掉端口返回纯 IP；
// 也接受不带端口的纯 IP。无效返回空。
func parseCloudFrontViewerAddress(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(v); err == nil {
		if ap.Addr().Zone() != "" {
			return ""
		}
		return ap.Addr().Unmap().String()
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		return a.Unmap().String()
	}
	return ""
}

// parseXFFEntryIP 解析 X-Forwarded-For 里的一段（纯 IP，或带端口的写法）。
func parseXFFEntryIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return a.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap().String()
	}
	return ""
}

// xffRightmostClientIP 从 X-Forwarded-For 取最右一个合法且不是任何 CDN
// 边缘的 IP：CDN 会把真实客户端 IP 追加到列表末尾，本机 nginx 会在其后
// 再追加边缘 IP；跳过边缘段拿到的就是 CDN 追加的真实 IP（左边形同虚设，
// 伪造不了）。都找不到非边缘时退回最右一个合法 IP；没有合法 IP 返回空。
func xffRightmostClientIP(xff string) string {
	if strings.TrimSpace(xff) == "" {
		return ""
	}
	parts := strings.Split(xff, ",")
	rightmost := ""
	for i := len(parts) - 1; i >= 0; i-- {
		ip := parseXFFEntryIP(parts[i])
		if ip == "" {
			continue
		}
		if rightmost == "" {
			rightmost = ip
		}
		if !isAnyCDNEdgeIP(ip) {
			return ip
		}
	}
	return rightmost
}

// resolveCDNClientIP 按对端所属 CDN 厂商选可信头还原真实客户端 IP。
// isCDN=false 表示对端不在任何一家 CDN 段内（直连/回环），调用方按原对端处理；
// isCDN=true 但 ip 为空表示对端是 CDN 边缘却没带可用头，调用方也按原对端处理。
// origRealIPHeader：Gcore 的 X-Real-IP 经本机 nginx 反代会被
// proxy_set_header X-Real-IP $remote_addr 覆盖，nginx 用
// X-Fanout-Orig-Real-IP 透传原始 $http_x_real_ip；直连时传 "X-Real-IP"。
func resolveCDNClientIP(peer string, get cdnHeaderGetter, origRealIPHeader string) (ip string, isCDN bool) {
	vendor := cdnEdgeVendorOf(peer)
	if vendor == "" {
		return "", false
	}
	switch vendor {
	case "cloudflare":
		if ip := parseCDNHeaderSingleIP(get("CF-Connecting-IP")); ip != "" {
			return ip, true
		}
	case "aws":
		if ip := parseCloudFrontViewerAddress(get("CloudFront-Viewer-Address")); ip != "" && !isAnyCDNEdgeIP(ip) {
			return ip, true
		}
		if ip := xffRightmostClientIP(get("X-Forwarded-For")); ip != "" {
			return ip, true
		}
	case "gcore":
		if origRealIPHeader != "" {
			if ip := parseCDNHeaderSingleIP(get(origRealIPHeader)); ip != "" && !isAnyCDNEdgeIP(ip) {
				return ip, true
			}
		}
		if ip := xffRightmostClientIP(get("X-Forwarded-For")); ip != "" {
			return ip, true
		}
	}
	return "", true
}
