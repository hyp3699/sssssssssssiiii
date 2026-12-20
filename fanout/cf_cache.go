package main

// CF 管理列表查询加速（v1.7.49）：隧道管理与回源管理原来逐个串行查
// Cloudflare API，隧道/域名一多就要等好几秒。改法三件套：
//   - 有界并发：逐隧道查 ingress、逐域名查回源规则同时发多个请求；
//   - 短时缓存：同一凭证 3 分钟内重复打开直接出缓存，点刷新强制重查；
//   - 写后失效：增删隧道/路由/DNS/回源规则/改 SSL 后清掉对应缓存，
//     不显示旧数据。
// v1.7.59：隧道管理 / DNS 管理 / 回源管理三处列表缓存统一 3 分钟，
// DNS 域名列表与各域名的解析记录也走同一份缓存，切子页 / 重开弹窗秒开。
// 缓存只存界面要的列表视图，不存凭证；缓存键是凭证的哈希。

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// cfListCacheTTL 列表缓存时长（隧道 / DNS / 回源统一）：覆盖「切子页回来」
// 「关掉弹窗再打开」，又不至于让状态旧太久；写操作后立即失效，点刷新随时强制重查。
const cfListCacheTTL = 3 * time.Minute

// cfAccountCacheTTL 账号 id 缓存时长：账号不会变，缓存久一点，
// 省掉隧道列表每次先查一遍 zones 拿 account。
const cfAccountCacheTTL = 10 * time.Minute

// cfDNSCacheEntry 一个域名下的 DNS 解析记录列表缓存。
type cfDNSCacheEntry struct {
	at      time.Time
	records []map[string]any
}

type cfListCacheEntry struct {
	tunnelsAt   time.Time
	tunnels     []map[string]any
	originAt    time.Time
	originRules []map[string]any
	zonesAt     time.Time
	zones       []cfZone
	dnsRecords  map[string]cfDNSCacheEntry // 域名（小写）→ 解析记录列表
	accountAt   time.Time
	account     string
}

var (
	cfListCacheMu sync.Mutex
	cfListCache   = map[string]*cfListCacheEntry{}
)

// cfCredCacheKey 凭证的缓存键：只存哈希，不把 token 本身留在缓存表里。
func cfCredCacheKey(cr *cfCreds) string {
	if cr == nil {
		return ""
	}
	sum := sha256.Sum256([]byte(cr.Kind + "\x00" + cr.Token + "\x00" + cr.Email + "\x00" + cr.Key))
	return hex.EncodeToString(sum[:16])
}

func cfListCacheGet(cr *cfCreds) *cfListCacheEntry {
	key := cfCredCacheKey(cr)
	if key == "" {
		return nil
	}
	cfListCacheMu.Lock()
	defer cfListCacheMu.Unlock()
	e := cfListCache[key]
	if e == nil {
		e = &cfListCacheEntry{}
		cfListCache[key] = e
	}
	// 返回副本：调用方读字段时不与失效/写入抢同一块内存。
	// dnsRecords 是 map，浅拷贝后还要复制一层，避免并发读写 map。
	cp := *e
	if e.dnsRecords != nil {
		cp.dnsRecords = make(map[string]cfDNSCacheEntry, len(e.dnsRecords))
		for k, v := range e.dnsRecords {
			cp.dnsRecords[k] = v
		}
	}
	return &cp
}

func cfListCacheStore(cr *cfCreds, fill func(e *cfListCacheEntry)) {
	key := cfCredCacheKey(cr)
	if key == "" {
		return
	}
	cfListCacheMu.Lock()
	defer cfListCacheMu.Unlock()
	e := cfListCache[key]
	if e == nil {
		e = &cfListCacheEntry{}
		cfListCache[key] = e
	}
	fill(e)
}

// cfZonesCacheGet 读 CF 域名列表缓存（/api/cf/zones 与 CF 管理 DNS 页共用）。
func cfZonesCacheGet(cr *cfCreds) ([]cfZone, bool) {
	e := cfListCacheGet(cr)
	if e == nil || e.zonesAt.IsZero() || time.Since(e.zonesAt) >= cfListCacheTTL {
		return nil, false
	}
	return e.zones, true
}

func cfZonesCacheStore(cr *cfCreds, zones []cfZone) {
	if zones == nil {
		zones = []cfZone{}
	}
	cfListCacheStore(cr, func(e *cfListCacheEntry) {
		e.zones, e.zonesAt = zones, time.Now()
	})
}

// cfFindZoneCached 同 cfFindZone，但优先用已有的域名列表缓存（不主动写缓存，
// 避免影响不走 CF 管理的调用方）。DNS 管理页先读过域名列表后，进域名详情
// 就不用为 SSL / 解析记录各重查一遍 zones。
func cfFindZoneCached(cr *cfCreds, domain string) (cfZone, error) {
	zones, ok := cfZonesCacheGet(cr)
	if !ok {
		var err error
		zones, err = cfZones(cr)
		if err != nil {
			return cfZone{}, err
		}
	}
	best := cfZone{}
	for _, z := range zones {
		if domain == z.Name || strings.HasSuffix(domain, "."+z.Name) {
			if len(z.Name) > len(best.Name) {
				best = z
			}
		}
	}
	if best.ID == "" {
		return cfZone{}, fmt.Errorf("%s 不在当前 Cloudflare 账户下", domain)
	}
	return best, nil
}

// cfDNSRecordsCacheGet 读某个域名的 DNS 解析记录列表缓存。
func cfDNSRecordsCacheGet(cr *cfCreds, zone string) ([]map[string]any, bool) {
	zone = strings.ToLower(strings.TrimSpace(zone))
	if zone == "" {
		return nil, false
	}
	e := cfListCacheGet(cr)
	if e == nil || e.dnsRecords == nil {
		return nil, false
	}
	ent, ok := e.dnsRecords[zone]
	if !ok || ent.records == nil || time.Since(ent.at) >= cfListCacheTTL {
		return nil, false
	}
	return ent.records, true
}

func cfDNSRecordsCacheStore(cr *cfCreds, zone string, recs []map[string]any) {
	zone = strings.ToLower(strings.TrimSpace(zone))
	if zone == "" {
		return
	}
	if recs == nil {
		recs = []map[string]any{}
	}
	cfListCacheStore(cr, func(e *cfListCacheEntry) {
		if e.dnsRecords == nil {
			e.dnsRecords = map[string]cfDNSCacheEntry{}
		}
		e.dnsRecords[zone] = cfDNSCacheEntry{at: time.Now(), records: recs}
	})
}

// cfInvalidateDNSCache 任一 DNS 写操作成功后清该凭证下的解析记录列表缓存
// （所有域名一起清最稳，写操作代价小）。
func cfInvalidateDNSCache(cr *cfCreds) {
	key := cfCredCacheKey(cr)
	if key == "" {
		return
	}
	cfListCacheMu.Lock()
	defer cfListCacheMu.Unlock()
	if e := cfListCache[key]; e != nil {
		e.dnsRecords = nil
	}
}

// cfInvalidateCredCache 删除某凭证在列表缓存里的整条缓存。
// 凭证被修改（改令牌/密钥/类型）后，旧凭证键下的缓存不能再复用，
// 新凭证键也从空缓存开始重拉。
func cfInvalidateCredCache(cr *cfCreds) {
	key := cfCredCacheKey(cr)
	if key == "" {
		return
	}
	cfListCacheMu.Lock()
	defer cfListCacheMu.Unlock()
	delete(cfListCache, key)
}

// cfInvalidateTunnelsCache 隧道/路由有写操作后清隧道列表缓存（所有凭证，
// 写操作不一定知道列表是哪个凭证查的，清全部最稳，代价只是下次重查一次）。
func cfInvalidateTunnelsCache() {
	cfListCacheMu.Lock()
	defer cfListCacheMu.Unlock()
	for _, e := range cfListCache {
		e.tunnels, e.tunnelsAt = nil, time.Time{}
	}
}

// cfInvalidateOriginCache 回源规则/SSL 有写操作后清回源汇总缓存。
func cfInvalidateOriginCache() {
	cfListCacheMu.Lock()
	defer cfListCacheMu.Unlock()
	for _, e := range cfListCache {
		e.originRules, e.originAt = nil, time.Time{}
	}
}

// cfListCacheClearForTest 测试隔离用：每个用例从空缓存开始。
func cfListCacheClearForTest() {
	cfListCacheMu.Lock()
	defer cfListCacheMu.Unlock()
	cfListCache = map[string]*cfListCacheEntry{}
}

// cfAccountIDCached 带缓存的 cfAccountID：隧道列表每次都要账号 id，
// 原来每次先查一遍 zones。账号 id 不会变，缓存 10 分钟。
// 顺手把 zones 写进 3 分钟缓存，隧道列表按 Zone 查 24h 流量时不用再查一遍。
func cfAccountIDCached(cr *cfCreds) (string, error) {
	if e := cfListCacheGet(cr); e != nil && e.account != "" && time.Since(e.accountAt) < cfAccountCacheTTL {
		return e.account, nil
	}
	zones, err := cfZones(cr)
	if err != nil {
		return "", err
	}
	cfZonesCacheStore(cr, zones)
	for _, z := range zones {
		if z.Account != "" {
			acct := z.Account
			cfListCacheStore(cr, func(e *cfListCacheEntry) {
				e.account, e.accountAt = acct, time.Now()
			})
			return acct, nil
		}
	}
	// 账号下还没有 Zone 时（只有 Tunnel），直接问 /accounts 拿第一个。
	m, err := cfCall(cr, "GET", "/accounts?per_page=1", nil)
	if err != nil {
		return "", fmt.Errorf("没有可用的 Cloudflare 账户")
	}
	for _, e := range cfResultList(m) {
		if id := str(obj(e)["id"]); id != "" {
			cfListCacheStore(cr, func(e *cfListCacheEntry) {
				e.account, e.accountAt = id, time.Now()
			})
			return id, nil
		}
	}
	return "", fmt.Errorf("没有可用的 Cloudflare 账户")
}

// cfParallel 有界并发跑 n 个任务，limit 是同时在飞的上限。
func cfParallel(n, limit int, fn func(i int)) {
	if n <= 0 {
		return
	}
	if limit <= 0 || limit > n {
		limit = n
	}
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
}

// ---- 回源规则查询节流 ----
// Cloudflare 规则集接口有单独限流（约每秒 4 次），并发查多个域名时
// 给请求开始时刻排队：突发 4 个，之后每 250ms 放一个。429 时退避重试，
// 不让某个域名因为限流整表失败。

var (
	cfOriginRateMu       sync.Mutex
	cfOriginRateTAT      time.Time                // GCRA 理论到达时刻
	cfOriginRateInterval = 250 * time.Millisecond // 测试里调小
	cfOriginRateBurst    = 4
)

func cfOriginRateWait() {
	cfOriginRateMu.Lock()
	now := time.Now()
	if cfOriginRateTAT.Before(now) {
		cfOriginRateTAT = now
	}
	// 突发额度：前 burst 个不用等，之后每 interval 放一个。
	start := cfOriginRateTAT.Add(-time.Duration(cfOriginRateBurst-1) * cfOriginRateInterval)
	cfOriginRateTAT = cfOriginRateTAT.Add(cfOriginRateInterval)
	cfOriginRateMu.Unlock()
	if d := time.Until(start); d > 0 {
		time.Sleep(d)
	}
}

// cfIsRateLimitErr 判断是不是 Cloudflare 限流（429）。
func cfIsRateLimitErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "429") || strings.Contains(msg, "rate limit") ||
		strings.Contains(msg, "too many requests") || strings.Contains(msg, "rate-limit")
}

// cfGetOriginRulesThrottled 带节流与 429 退避重试的回源规则查询，
// 汇总列表逐域名查时用；单域名查询仍走 cfGetOriginRules。
func cfGetOriginRulesThrottled(cr *cfCreds, zoneID string) ([]any, error) {
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		cfOriginRateWait()
		var rules []any
		rules, err = cfGetOriginRules(cr, zoneID)
		if err == nil {
			return rules, nil
		}
		if !cfIsRateLimitErr(err) {
			return nil, err
		}
		time.Sleep(time.Duration(attempt+1) * 600 * time.Millisecond)
	}
	return nil, err
}
