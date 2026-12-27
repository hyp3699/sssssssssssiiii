package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// CDN 回源 IP 自动同步。与 sing-box-08.sh 菜单里的 CDN IP 同步同一套数据源
// 与过滤口径、同一批 nft 集合（cf_ipv4 等 6 个），面板保存「仅 CDN IP」
// 限制时后台把 Cloudflare / Gcore / AWS 三家一起同步，不用再去脚本菜单手动同步。
// 脚本的定时同步（cdn-ip-update）照常可用，两边写同一批集合、同一份计数文件，
// 谁后跑谁覆盖，口径一致不打架。

// cdnSourceURLs 三家数据源（与脚本完全一致）。
var cdnSourceURLs = struct{ cf4, cf6, gcore, aws string }{
	cf4:   "https://www.cloudflare.com/ips-v4",
	cf6:   "https://www.cloudflare.com/ips-v6",
	gcore: "https://api.gcore.com/cdn/public-ip-list",
	aws:   "https://ip-ranges.amazonaws.com/ip-ranges.json",
}

// cdnFetch 拉一个数据源（单测里替换成固定样本，不依赖真网络）。
var cdnFetch = func(url string) ([]byte, error) {
	client := &http.Client{Timeout: 60 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "fanout-cdn-sync")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		return body, nil
	}
	return nil, lastErr
}

// validateCIDRs 严格校验一批 CIDR：每条都得是合法的对应族 CIDR，
// 有一条垃圾就整批拒绝，绝不把垃圾写进 nft 集合。返回去重排序后的列表。
func validateCIDRs(list []string, v6 bool) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		ip, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("非法 CIDR %q", s)
		}
		if (ip.To4() == nil) != v6 {
			return nil, fmt.Errorf("CIDR %q 地址族不对", s)
		}
		norm := ipnet.String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("数据为空")
	}
	sort.Strings(out)
	return out, nil
}

// parseCloudflareIPs 解析 cloudflare.com/ips-v4、ips-v6 的纯文本行。
func parseCloudflareIPs(body []byte, v6 bool) ([]string, error) {
	return validateCIDRs(strings.Split(string(body), "\n"), v6)
}

// parseGcoreIPs 解析 api.gcore.com/cdn/public-ip-list 的 JSON。
func parseGcoreIPs(body []byte) (v4, v6 []string, err error) {
	var data struct {
		Addresses   []string `json:"addresses"`
		AddressesV6 []string `json:"addresses_v6"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, nil, fmt.Errorf("Gcore 数据解析失败: %v", err)
	}
	if v4, err = validateCIDRs(data.Addresses, false); err != nil {
		return nil, nil, fmt.Errorf("Gcore IPv4 %v", err)
	}
	if v6, err = validateCIDRs(data.AddressesV6, true); err != nil {
		return nil, nil, fmt.Errorf("Gcore IPv6 %v", err)
	}
	return v4, v6, nil
}

// parseAWSIPs 解析 ip-ranges.json，只取 CLOUDFRONT_ORIGIN_FACING（与脚本一致，
// 是 CloudFront 回源段，不是全部 AWS 段）。
func parseAWSIPs(body []byte) (v4, v6 []string, err error) {
	var data struct {
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Service  string `json:"service"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Service    string `json:"service"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, nil, fmt.Errorf("AWS 数据解析失败: %v", err)
	}
	var raw4, raw6 []string
	for _, p := range data.Prefixes {
		if p.Service == "CLOUDFRONT_ORIGIN_FACING" && p.IPPrefix != "" {
			raw4 = append(raw4, p.IPPrefix)
		}
	}
	for _, p := range data.IPv6Prefixes {
		if p.Service == "CLOUDFRONT_ORIGIN_FACING" && p.IPv6Prefix != "" {
			raw6 = append(raw6, p.IPv6Prefix)
		}
	}
	if v4, err = validateCIDRs(raw4, false); err != nil {
		return nil, nil, fmt.Errorf("AWS CloudFront IPv4 %v", err)
	}
	if v6, err = validateCIDRs(raw6, true); err != nil {
		return nil, nil, fmt.Errorf("AWS CloudFront IPv6 %v", err)
	}
	return v4, v6, nil
}

// fetchCDNVendor 拉一家厂商的 v4/v6 段。
func fetchCDNVendor(key string) (v4, v6 []string, err error) {
	switch key {
	case "cloudflare":
		body4, err := cdnFetch(cdnSourceURLs.cf4)
		if err != nil {
			return nil, nil, fmt.Errorf("Cloudflare IPv4 下载失败: %v", err)
		}
		if v4, err = parseCloudflareIPs(body4, false); err != nil {
			return nil, nil, fmt.Errorf("Cloudflare IPv4 %v", err)
		}
		body6, err := cdnFetch(cdnSourceURLs.cf6)
		if err != nil {
			return nil, nil, fmt.Errorf("Cloudflare IPv6 下载失败: %v", err)
		}
		if v6, err = parseCloudflareIPs(body6, true); err != nil {
			return nil, nil, fmt.Errorf("Cloudflare IPv6 %v", err)
		}
		return v4, v6, nil
	case "gcore":
		body, err := cdnFetch(cdnSourceURLs.gcore)
		if err != nil {
			return nil, nil, fmt.Errorf("Gcore 下载失败: %v", err)
		}
		return parseGcoreIPs(body)
	case "aws":
		body, err := cdnFetch(cdnSourceURLs.aws)
		if err != nil {
			return nil, nil, fmt.Errorf("AWS 下载失败: %v", err)
		}
		return parseAWSIPs(body)
	}
	return nil, nil, fmt.Errorf("CDN 厂商无效: %s", key)
}

// cdnFetched 是一家厂商拉回来的段。
type cdnFetched struct {
	key    string
	v4, v6 []string
	err    error
}

// cdnSyncResult 是一次三家同步的结果（回给前端拼 toast）。
type cdnSyncResult struct {
	Counts  map[string][2]int `json:"counts"`             // 同步成功的厂商 -> [IPv4 段数, IPv6 段数]
	Failed  map[string]string `json:"failed,omitempty"`   // 同步失败的厂商 -> 原因
	KeptOld map[string]bool   `json:"kept_old,omitempty"` // 失败厂商集合里是否还有旧数据可用
}

// syncCDNIPs 把三家回源 IP 一起同步进 nft 集合。
//
// 部分失败不连累其他家：成功的厂商 flush+add 更新集合，失败的厂商集合原样
// 保留旧数据。全部下载/解析都在动 nft 之前完成；nft 应用走一个事务文件
// （先 nft -c 校验再 nft -f），失败时集合保持原样。
func syncCDNIPs() *cdnSyncResult {
	res := &cdnSyncResult{
		Counts:  map[string][2]int{},
		Failed:  map[string]string{},
		KeptOld: map[string]bool{},
	}
	if err := ensureCDNSets(); err != nil {
		for _, v := range cdnVendors {
			res.Failed[v.key] = err.Error()
		}
		return res
	}
	ch := make(chan cdnFetched, len(cdnVendors))
	var wg sync.WaitGroup
	for _, v := range cdnVendors {
		wg.Add(1)
		go func(key string) {
			defer wg.Done()
			v4, v6, err := fetchCDNVendor(key)
			ch <- cdnFetched{key, v4, v6, err}
		}(v.key)
	}
	wg.Wait()
	close(ch)
	ok := map[string]cdnFetched{}
	savedRanges := false
	for f := range ch {
		if f.err != nil {
			res.Failed[f.key] = f.err.Error()
		} else {
			ok[f.key] = f
			// 拉到的官方段顺手落盘：CF 段给 CDN 节点 trusted_source_peers
			// 与面板/nginx 层真实 IP 还原，AWS/Gcore 段给面板/nginx 层
			// 真实 IP 还原（见 cdn_edge.go）。nft 应用成败不影响这份数据
			// 本身的对错，校验已在解析时做过。
			if err := saveCDNVendorRanges(f.key, f.v4, f.v6); err == nil {
				savedRanges = true
			}
		}
	}
	if savedRanges {
		refreshNginxAfterCDNRanges()
	}
	if len(ok) > 0 {
		if err := applyCDNSets(ok); err != nil {
			// nft 事务失败：集合保持原样，成功的也算没同步上。
			for key := range ok {
				res.Failed[key] = err.Error()
			}
			ok = map[string]cdnFetched{}
		} else {
			for key, f := range ok {
				res.Counts[key] = [2]int{len(f.v4), len(f.v6)}
			}
		}
	}
	// 失败厂商还有没有旧数据（决定保存时能不能用旧数据继续）。
	st := cdnSetsStatus()
	for key := range res.Failed {
		for _, v := range cdnVendors {
			if v.key == key {
				res.KeptOld[key] = st.Sets[v.set4]+st.Sets[v.set6] > 0
			}
		}
	}
	if len(ok) > 0 {
		writeCDNCountsFile(st)
		if len(res.Failed) == 0 {
			// 上次同步时间只在三家全成功时更新（与脚本口径一致）。
			_ = writeFileAtomic(panelPaths().CDNLastUpdateFile,
				[]byte(time.Now().Format("2006-01-02 15:04:05")+"\n"), 0644)
		}
	}
	return res
}

// applyCDNSets 把同步成功的厂商集合写进 nft（flush + add，一个事务文件）。
func applyCDNSets(ok map[string]cdnFetched) error {
	var b strings.Builder
	for _, v := range cdnVendors {
		f, has := ok[v.key]
		if !has {
			continue
		}
		fmt.Fprintf(&b, "flush set inet filter %s\n", v.set4)
		fmt.Fprintf(&b, "add element inet filter %s { %s }\n", v.set4, strings.Join(f.v4, ", "))
		fmt.Fprintf(&b, "flush set inet filter %s\n", v.set6)
		fmt.Fprintf(&b, "add element inet filter %s { %s }\n", v.set6, strings.Join(f.v6, ", "))
	}
	tmp, err := os.CreateTemp("", "fanout-cdn-*.nft")
	if err != nil {
		return fmt.Errorf("写 nft 事务文件失败: %v", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		return fmt.Errorf("写 nft 事务文件失败: %v", err)
	}
	tmp.Close()
	if out, err := adminExec("nft", "-c", "-f", tmp.Name()); err != nil {
		return fmt.Errorf("nft 校验 CDN 集合失败，未更新: %s", trimOut(out))
	}
	if out, err := adminExec("nft", "-f", tmp.Name()); err != nil {
		return fmt.Errorf("nft 更新 CDN 集合失败，集合保持原样: %s", trimOut(out))
	}
	return nil
}

// writeCDNCountsFile 把当前集合段数写进脚本共用的计数文件（格式与脚本一致）。
func writeCDNCountsFile(st cdnStatus) {
	body := fmt.Sprintf("CF4=%d\nCF6=%d\nGC4=%d\nGC6=%d\nAWS4=%d\nAWS6=%d\n",
		st.Sets["cf_ipv4"], st.Sets["cf_ipv6"],
		st.Sets["gcore_ipv4"], st.Sets["gcore_ipv6"],
		st.Sets["aws_ipv4"], st.Sets["aws_ipv6"])
	path := panelPaths().CDNCountsFile
	_ = os.MkdirAll(filepath.Dir(path), 0755)
	_ = writeFileAtomic(path, []byte(body), 0644)
}

// cdnLastUpdate 读上次三家全同步成功的时间（脚本与面板共用同一文件）。
func cdnLastUpdate() string {
	blob, err := os.ReadFile(panelPaths().CDNLastUpdateFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(blob))
}

// ---- Cloudflare 官方 IP 段（CDN 节点 trusted_source_peers）----
//
// CDN 节点下发 trusted_source_header=CF-Connecting-IP 时必须同时
// 下发 trusted_source_peers=Cloudflare 官方回源段，内核只对对端
// 落在段内的连接采信头值，直连流量伪造头没用。段的来源按新旧：
//  1. cf-ip-ranges.json 缓存：cdn_sync 三家同步拉到 Cloudflare
//     段时落盘（syncCDNIPs），或后台刷新拉到时落盘；
//  2. 内置快照（下方两表）：2026-12-24 从
//     https://www.cloudflare.com/ips-v4 与 ips-v6 原样抄录。
// 更新方式：缓存超过 24 小时且有 CDN 节点在用新字段时，对账
// 后台异步重拉官方两表刷新缓存（maybeRefreshCloudflareRanges），
// 拉不到就继续用旧缓存/内置快照，不挡对账；保存「仅 CDN IP」
// 触发三家同步时也会顺手刷新。内置快照只在从没拉到过时兜底，
// 发版时顺手核对官方两表更新快照日期。

const cloudflareRangesSnapshotDate = "2026-12-24"

var cloudflareRangesBuiltinV4 = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
	"103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
	"198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

var cloudflareRangesBuiltinV6 = []string{
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
	"2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
	"2c0f:f248::/32",
}

// cloudflareRangesFile 是落盘缓存的格式。
type cloudflareRangesFile struct {
	FetchedAt string   `json:"fetched_at"` // RFC3339
	IPv4      []string `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
}

func cloudflareRangesPath() string {
	lp := panelPaths()
	if lp.CFIPRangesFile != "" {
		return lp.CFIPRangesFile
	}
	// 老布局（单测手工拼的）没这个字段：落在计数文件同目录。
	return filepath.Join(filepath.Dir(lp.CDNCountsFile), "cf-ip-ranges.json")
}

// saveCloudflareRanges 把拉到的 CF 官方段落盘（先严格校验，垃圾不落）
// 并异步刷新 nginx 真实 IP 还原 / 判定 / 特定 IP 端口防火墙。
func saveCloudflareRanges(v4, v6 []string) error {
	if err := saveCDNVendorRanges("cloudflare", v4, v6); err != nil {
		return err
	}
	refreshNginxAfterCDNRanges()
	return nil
}

// cdnRangeRefreshAfterSave CDN 段文件更新后是否后台刷新 nginx 配置。
// 单测关掉（TestMain）：后台协程会在 TempDir 清理时写 nginx 目录。
var cdnRangeRefreshAfterSave = true

// refreshNginxAfterCDNRanges 三家任一家的段文件更新后，异步刷新 nginx
// 真实 IP 还原片段、geo 判定（含 AWS/Gcore 段）、stream/http 来源段与
// 特定 IP 端口防火墙「特定 IP ∪ 三家 CDN 段」。
func refreshNginxAfterCDNRanges() {
	if !cdnRangeRefreshAfterSave {
		return
	}
	go refreshNginxAfterCDNRangesSync()
}

func refreshNginxAfterCDNRangesSync() {
	if err := ensureNginxRealIP(); err != nil {
		log.Printf("CDN 段更新后刷新 nginx 真实 IP 还原配置失败: %v", err)
	}
	if len(nginxProvincePorts()) > 0 || len(nginxCustomPorts()) > 0 {
		if err := syncNginxProvince(); err != nil {
			log.Printf("CDN 段更新后重建 nginx 层判定失败: %v", err)
		}
	}
	if len(nginxCustomPorts()) > 0 && haveCmd("nft") {
		if err := ensureNginxCustomCDNSets(); err != nil {
			log.Printf("CDN 段更新后补齐 nginx 特定 IP 端口 CDN 集合失败: %v", err)
		}
	}
	for port, ips := range nginxCustomPorts() {
		if err := ensureNginxCustomFirewall(port, ips); err != nil {
			log.Printf("CDN 段更新后刷新端口 %d 防火墙放行失败: %v", port, err)
		}
	}
}

// loadCloudflareRanges 读落盘缓存；没有/坏了/比内置快照还旧都
// 返回 ok=false，调用方用内置快照。
func loadCloudflareRanges() (v4, v6 []string, fetchedAt time.Time, ok bool) {
	blob, err := os.ReadFile(cloudflareRangesPath())
	if err != nil {
		return nil, nil, time.Time{}, false
	}
	var f cloudflareRangesFile
	if json.Unmarshal(blob, &f) != nil {
		return nil, nil, time.Time{}, false
	}
	if v4, err = validateCIDRs(f.IPv4, false); err != nil {
		return nil, nil, time.Time{}, false
	}
	if v6, err = validateCIDRs(f.IPv6, true); err != nil {
		return nil, nil, time.Time{}, false
	}
	fetchedAt, _ = time.Parse(time.RFC3339, f.FetchedAt)
	if snap, err := time.Parse("2006-01-02", cloudflareRangesSnapshotDate); err == nil &&
		fetchedAt.Before(snap) {
		// 面板升级带了更新的内置快照，旧缓存别盖住它。
		return nil, nil, time.Time{}, false
	}
	return v4, v6, fetchedAt, true
}

// cloudflareTrustedPeers 返回 CDN 节点要下发的 peers（v4+v6）。
// 统一走 cdn_edge.go 的段缓存（文件 mtime/size 缓存，坏缓存/比内置快照旧
// 回退内置快照）。
func cloudflareTrustedPeers() []string {
	return currentCFEdgeCIDRs()
}

// cloudflareRangesStale 缓存是否该刷新：没有可用缓存，或拉取
// 时间超过 24 小时。
func cloudflareRangesStale(now time.Time) bool {
	_, _, fetchedAt, ok := loadCloudflareRanges()
	if !ok {
		return true
	}
	return now.Sub(fetchedAt) > 24*time.Hour
}

var cloudflareRefreshGate struct {
	sync.Mutex
	running     bool
	lastAttempt time.Time
}

// cdnAuxRangesRefreshOnReconcile 分钟对账里是否后台刷新 AWS/Gcore 段
// 文件。单测关掉（TestMain），避免后台协程干扰。
var cdnAuxRangesRefreshOnReconcile = true

// cdnAuxRangesInUse 有没有功能在用 AWS/Gcore 段（nginx 层判定、面板
// 访问地区）。只开防火墙 CDN 集合限制不需要这份文件（nft 集合自己判）。
func cdnAuxRangesInUse() bool {
	if len(nginxProvincePorts()) > 0 || len(nginxCustomPorts()) > 0 {
		return true
	}
	return len(cleanProvinceNames(loadUserLimits().PanelProvinces)) > 0
}

// cdnAuxRangesStale AWS 或 Gcore 段文件还没有，或超过 24 小时没更新。
func cdnAuxRangesStale(now time.Time) bool {
	for _, key := range []string{"aws", "gcore"} {
		e := cdnRangeFileCached(key)
		if !e.ok || e.fetchedAt.IsZero() || now.Sub(e.fetchedAt) > 24*time.Hour {
			return true
		}
	}
	return false
}

var cdnAuxRefreshGate struct {
	sync.Mutex
	running     bool
	lastAttempt time.Time
}

// maybeRefreshAuxCDNRanges AWS/Gcore 段文件缺失或过期时后台异步重拉
// （复用 syncCDNIPs 同一套 fetchCDNVendor 数据源与严格校验）。单飞 + 失败
// 后 1 小时内不重试，绝不挡对账本身；仅 cdnAuxRangesInUse 为真时触发。
func maybeRefreshAuxCDNRanges() {
	maybeRefreshAuxCDNRangesIf(cdnAuxRangesInUse())
}

// maybeRefreshAuxCDNRangesIf 同 maybeRefreshAuxCDNRanges，但由调用方
// 直接声明用不用得到（节点层 trusted_source_rules 三家规则用得到
// AWS/Gcore 段时由 syncTrustedSource 传 true，不必等 nginx/面板地区
// 功能也开启）。
func maybeRefreshAuxCDNRangesIf(needed bool) {
	if !cdnAuxRangesRefreshOnReconcile || !needed {
		return
	}
	now := time.Now()
	if !cdnAuxRangesStale(now) {
		return
	}
	cdnAuxRefreshGate.Lock()
	if cdnAuxRefreshGate.running || now.Sub(cdnAuxRefreshGate.lastAttempt) < time.Hour {
		cdnAuxRefreshGate.Unlock()
		return
	}
	cdnAuxRefreshGate.running = true
	cdnAuxRefreshGate.lastAttempt = now
	cdnAuxRefreshGate.Unlock()
	go func() {
		defer func() {
			cdnAuxRefreshGate.Lock()
			cdnAuxRefreshGate.running = false
			cdnAuxRefreshGate.Unlock()
		}()
		changed := false
		for _, key := range []string{"aws", "gcore"} {
			e := cdnRangeFileCached(key)
			if e.ok && !e.fetchedAt.IsZero() && now.Sub(e.fetchedAt) <= 24*time.Hour {
				continue
			}
			v4, v6, err := fetchCDNVendor(key)
			if err != nil {
				continue
			}
			if err := saveCDNVendorRanges(key, v4, v6); err == nil {
				changed = true
			}
		}
		if changed {
			refreshNginxAfterCDNRanges()
		}
	}()
}

// maybeRefreshCloudflareRanges 缓存过期时后台异步重拉官方段。
// 只在真有 CDN 节点要用 peers 时由对账调用；单飞 + 失败后 1 小时
// 内不重试，绝不挡对账本身（拉取最长要等网络超时）。
func maybeRefreshCloudflareRanges() {
	now := time.Now()
	if !cloudflareRangesStale(now) {
		return
	}
	cloudflareRefreshGate.Lock()
	if cloudflareRefreshGate.running ||
		now.Sub(cloudflareRefreshGate.lastAttempt) < time.Hour {
		cloudflareRefreshGate.Unlock()
		return
	}
	cloudflareRefreshGate.running = true
	cloudflareRefreshGate.lastAttempt = now
	cloudflareRefreshGate.Unlock()
	go func() {
		defer func() {
			cloudflareRefreshGate.Lock()
			cloudflareRefreshGate.running = false
			cloudflareRefreshGate.Unlock()
		}()
		v4, v6, err := fetchCDNVendor("cloudflare")
		if err != nil {
			return
		}
		_ = saveCloudflareRanges(v4, v6)
	}()
}
