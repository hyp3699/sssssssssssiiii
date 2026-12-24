package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- 测试辅助 ----

func ip4(a, b, c, d uint32) uint32 {
	return a<<24 | b<<16 | c<<8 | d
}

type xdbTestSeg struct {
	start, end uint32
	region     string
}

// buildTestXDB 按 ip2region v4 xdb v3 的布局拼一个最小可解析的样本：
// 头 256 字节 + 512KiB 向量索引（解析器只校验长度）+ 数据段 + 14 字节段索引。
func buildTestXDB(t *testing.T, segs []xdbTestSeg) []byte {
	t.Helper()
	const vecEnd = 256 + 512*1024
	dataOff := uint32(vecEnd)
	ptrs := map[string]uint32{}
	var data []byte
	for _, s := range segs {
		if _, ok := ptrs[s.region]; !ok {
			ptrs[s.region] = dataOff + uint32(len(data))
			data = append(data, []byte(s.region)...)
		}
	}
	idxOff := dataOff + uint32(len(data))
	blob := make([]byte, int(idxOff)+len(segs)*14)
	binary.LittleEndian.PutUint16(blob[0:2], 3)
	binary.LittleEndian.PutUint16(blob[2:4], 1)
	binary.LittleEndian.PutUint32(blob[4:8], uint32(time.Date(2026, 12, 22, 14, 44, 0, 0, time.UTC).Unix()))
	binary.LittleEndian.PutUint32(blob[8:12], idxOff)
	binary.LittleEndian.PutUint32(blob[12:16], idxOff+uint32((len(segs)-1)*14))
	copy(blob[vecEnd:], data)
	for i, s := range segs {
		off := int(idxOff) + i*14
		binary.LittleEndian.PutUint32(blob[off:], s.start)
		binary.LittleEndian.PutUint32(blob[off+4:], s.end)
		binary.LittleEndian.PutUint16(blob[off+8:], uint16(len(s.region)))
		binary.LittleEndian.PutUint32(blob[off+10:], ptrs[s.region])
	}
	return blob
}

// sampleProvinceXDB 6 条区间：广东（两段相邻合并）、北京、香港、台湾、
// 美国（两段相邻合并成一段境外 FOREIGN）、澳门；另有一条保留段（iso=0，
// 应被跳过）和一条省份为 0 的中国段（应被跳过）。
func sampleProvinceXDB(t *testing.T) []byte {
	return buildTestXDB(t, []xdbTestSeg{
		{ip4(1, 0, 0, 0), ip4(1, 0, 0, 255), "中国|广东省|广州市|电信|CN"},
		{ip4(1, 0, 1, 0), ip4(1, 0, 1, 255), "中国|广东省|深圳市|电信|CN"},
		{ip4(2, 0, 0, 0), ip4(2, 0, 0, 255), "中国|北京市|北京市|联通|CN"},
		{ip4(3, 0, 0, 0), ip4(3, 0, 0, 255), "中国|香港特别行政区|香港|0|CN"},
		{ip4(4, 0, 0, 0), ip4(4, 0, 0, 255), "中国|台湾省|0|0|CN"},
		{ip4(5, 0, 0, 0), ip4(5, 0, 0, 255), "United States|California|San Jose|Google|US"},
		{ip4(5, 0, 1, 0), ip4(5, 0, 1, 255), "United States|California|Los Angeles|Amazon|US"},
		{ip4(6, 0, 0, 0), ip4(6, 0, 0, 255), "中国|0|0|0|CN"},
		{ip4(6, 0, 1, 0), ip4(6, 0, 1, 255), "Reserved|Reserved|Reserved|0|0"},
		{ip4(7, 0, 0, 0), ip4(7, 0, 0, 255), "中国|澳门特别行政区|澳门|0|CN"},
	})
}

// setupProvinceTest 准备临时布局，并把离线库校验阈值调小以接受样本库。
func setupProvinceTest(t *testing.T) panelLayout {
	t.Helper()
	lp, _ := setupPanel(t)
	oldMinR, oldMinP, oldShrink := provinceDBMinRanges, provinceDBMinProvinces, provinceDBMaxShrinkPct
	oldMinF := provinceDBMinForeignRanges
	oldFetch := provinceFetch
	oldOnlineFetch := provinceOnlineFetch
	oldNow := provinceNow
	oldMaxTtl := provinceOnlineCacheTTL
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces, provinceDBMaxShrinkPct = oldMinR, oldMinP, oldShrink
		provinceDBMinForeignRanges = oldMinF
		provinceFetch = oldFetch
		provinceOnlineFetch = oldOnlineFetch
		provinceNow = oldNow
		provinceOnlineCacheTTL = oldMaxTtl
		setProvinceLastErr("")
		invalidateProvinceDBCache()
		resetProvinceOnline()
	})
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	resetProvinceOnline()
	setProvinceLastErr("")
	invalidateProvinceDBCache()
	return lp
}

func resetProvinceOnline() {
	provinceOnline.mu.Lock()
	provinceOnline.entries = nil
	provinceOnline.inflight = nil
	provinceOnline.mu.Unlock()
	provinceOnlinePending.Store(0)
}

func installSampleDB(t *testing.T) {
	t.Helper()
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) { return sampleProvinceXDB(t), nil }
	st, err := refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("装样本离线库失败: %v", err)
	}
	if !st.Loaded || st.Count != 6 || st.ForeignCount != 1 {
		t.Fatalf("样本离线库状态不对: %+v", st)
	}
}

func bumpModTime(t *testing.T, path string) {
	t.Helper()
	now := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, now, now); err != nil {
		t.Fatal(err)
	}
	// 30 秒 stat 节流门槛清零，让下一次 provinceDBCurrent 重新读文件。
	provinceDBReloadGate.mu.Lock()
	provinceDBReloadGate.last = time.Time{}
	provinceDBReloadGate.mu.Unlock()
}

func waitProvinceCond(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("等待条件超时")
}

// ---- 省份规范化 ----

func TestNormalizeCNProvince(t *testing.T) {
	cases := map[string]string{
		"北京": "北京", "北京市": "北京", " 广东 ": "广东", "广东省": "广东",
		"广西壮族自治区": "广西", "广西": "广西", "内蒙古自治区": "内蒙古", "内蒙古": "内蒙古",
		"新疆维吾尔自治区": "新疆", "新疆": "新疆", "宁夏回族自治区": "宁夏", "西藏自治区": "西藏",
		"香港特别行政区": "香港", "香港": "香港", "澳门特别行政区": "澳门", "澳门": "澳门",
		"台湾省": "台湾", "臺灣省": "台湾", "台灣": "台湾", "重慶市": "重庆",
		"Guangdong": "广东", "guangdong": "广东", "Hong Kong": "香港", "hongkong": "香港",
		"Macao": "澳门", "Macau": "澳门", "Taiwan": "台湾", "Inner Mongolia": "内蒙古",
		"Shaanxi": "陕西", "Shanxi": "山西", "Tibet": "西藏", "Xizang": "西藏",
		"0": "", "": "", "火星": "", "Atlantis": "", "臺北市": "",
	}
	for in, want := range cases {
		if got := normalizeCNProvince(in); got != want {
			t.Errorf("normalizeCNProvince(%q)=%q，期望 %q", in, got, want)
		}
	}
}

func TestNormalizeProvinceListStrict(t *testing.T) {
	got, err := normalizeProvinceList([]string{"广东", "北京", "广东", " 广西壮族自治区 ", "Guangdong"})
	if err != nil {
		t.Fatalf("合法省份不应报错: %v", err)
	}
	if strings.Join(got, ",") != "北京,广东,广西" {
		t.Fatalf("应去重并按固定顺序排序，实际 %v", got)
	}
	if got, err := normalizeProvinceList(nil); err != nil || len(got) != 0 {
		t.Fatalf("空数组应表示关闭: %v %v", got, err)
	}
	if _, err := normalizeProvinceList([]string{"广东", "火星"}); err == nil || !strings.Contains(err.Error(), "火星") {
		t.Fatalf("不认识的省份应报错，实际 %v", err)
	}
	// 读存储时宽松：存坏的项忽略、排序去重
	if got := cleanProvinceNames([]string{"广东", "火星", "北京", "广东"}); strings.Join(got, ",") != "北京,广东" {
		t.Fatalf("cleanProvinceNames 不对: %v", got)
	}
}

// ---- 离线库解析 / 加载 / 损坏 ----

func TestProvinceDBParseLookupAndCorruption(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)

	// 相邻同省段合并成一段 1.0.0.0-1.0.1.255，相邻境外段合并成 5.0.0.0-5.0.1.255
	ranges, built, err := parseIP2RegionXDB(sampleProvinceXDB(t))
	if err != nil {
		t.Fatalf("解析样本 xdb 失败: %v", err)
	}
	if len(ranges) != 6 {
		t.Fatalf("应解析出 6 段（保留段与省份 0 段跳过、广东与境外相邻段各合并），实际 %+v", ranges)
	}
	if ranges[4].prov != provinceForeignIdx || ranges[4].start != ip4(5, 0, 0, 0) || ranges[4].end != ip4(5, 0, 1, 255) {
		t.Fatalf("境外段应合并为 5.0.0.0-5.0.1.255 且下标 254: %+v", ranges[4])
	}
	if built.UTC().Year() != 2026 || built.UTC().Month() != 12 {
		t.Fatalf("built 时间不对: %v", built)
	}

	st := provinceDBStatusNow()
	if !st.Loaded || st.Count != 6 || st.ForeignCount != 1 || st.UpdatedAt == "" || st.BuiltAt == "" {
		t.Fatalf("状态摘要不对: %+v", st)
	}
	if _, err := os.Stat(provinceDBPath()); err != nil {
		t.Fatalf("离线库文件应落在 UserManagerDir: %v", err)
	}

	lookups := []struct {
		ip      string
		country string
		prov    string
		ok      bool
	}{
		{"1.0.0.5", "CN", "广东", true}, {"1.0.1.5", "CN", "广东", true}, {"2.0.0.9", "CN", "北京", true},
		{"3.0.0.1", "CN", "香港", true}, {"4.0.0.1", "CN", "台湾", true}, {"7.0.0.1", "CN", "澳门", true},
		{"5.0.0.1", "FOREIGN", "", true}, {"5.0.1.200", "FOREIGN", "", true},
		{"6.0.0.1", "", "", false}, {"6.0.1.1", "", "", false}, {"8.8.8.8", "", "", false},
		{"::ffff:1.0.1.5", "CN", "广东", true}, {"::ffff:5.0.0.7", "FOREIGN", "", true},
		{"240e::1", "", "", false}, {"127.0.0.1", "", "", false},
	}
	for _, c := range lookups {
		a := mustAddr(t, c.ip)
		country, prov, ok := lookupProvinceOffline(a)
		if ok != c.ok || prov != c.prov || country != c.country {
			t.Errorf("lookup(%s)=%q,%q,%v，期望 %q,%q,%v", c.ip, country, prov, ok, c.country, c.prov, c.ok)
		}
	}

	// 坏文件（改一个字节 → CRC 不过）不加载，不影响查询返回未命中
	blob, err := os.ReadFile(provinceDBPath())
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 0xff
	if err := os.WriteFile(provinceDBPath(), bad, 0600); err != nil {
		t.Fatal(err)
	}
	bumpModTime(t, provinceDBPath())
	if cur := provinceDBCurrent(); cur.loaded || cur.loadErr == "" {
		t.Fatalf("校验和不对的库不应加载: %+v", cur)
	}
	if _, _, ok := lookupProvinceOffline(mustAddr(t, "1.0.0.5")); ok {
		t.Fatal("坏库不应命中")
	}
	// 截断同样拒绝
	if err := os.WriteFile(provinceDBPath(), blob[:len(blob)-3], 0600); err != nil {
		t.Fatal(err)
	}
	bumpModTime(t, provinceDBPath())
	if cur := provinceDBCurrent(); cur.loaded {
		t.Fatal("截断的库不应加载")
	}
	// 解码器自身拒绝重叠段 / 越界省份下标
	overlap := encodeProvinceDB(time.Now(), time.Now(), []provinceRange{
		{start: ip4(1, 0, 0, 0), end: ip4(1, 0, 1, 255), prov: 0},
		{start: ip4(1, 0, 1, 0), end: ip4(1, 0, 2, 255), prov: 1},
	})
	if _, _, _, err := decodeProvinceDB(overlap); err == nil {
		t.Error("重叠段应被拒绝")
	}
	badProv := encodeProvinceDB(time.Now(), time.Now(), []provinceRange{{start: 1, end: 2, prov: 250}})
	if _, _, _, err := decodeProvinceDB(badProv); err == nil {
		t.Error("越界省份下标应被拒绝")
	}
	// FCPDB2 允许 254（境外下标）
	foreign := encodeProvinceDB(time.Now(), time.Now(), []provinceRange{{start: 1, end: 2, prov: provinceForeignIdx}})
	if _, _, rr, err := decodeProvinceDB(foreign); err != nil || len(rr) != 1 || rr[0].prov != provinceForeignIdx {
		t.Fatalf("FCPDB2 应接受 254 境外下标: %v %+v", err, rr)
	}
	// 旧 FCPDB1 魔数只允许 0..33：CN 段能读，含 254 的旧库拒绝
	legacyCN := append([]byte(nil), encodeProvinceDB(time.Now(), time.Now(), []provinceRange{{start: 1, end: 2, prov: 3}})...)
	copy(legacyCN, provinceDBMagicLegacy)
	if _, _, rr, err := decodeProvinceDB(legacyCN); err != nil || len(rr) != 1 || rr[0].prov != 3 {
		t.Fatalf("旧 FCPDB1 应兼容解码: %v %+v", err, rr)
	}
	legacyForeign := append([]byte(nil), foreign...)
	copy(legacyForeign, provinceDBMagicLegacy)
	if _, _, _, err := decodeProvinceDB(legacyForeign); err == nil {
		t.Error("旧 FCPDB1 不应接受 254 下标")
	}
	// 未知魔数拒绝
	badMagic := append([]byte(nil), legacyCN...)
	copy(badMagic, "FCPDB9\n")
	if _, _, _, err := decodeProvinceDB(badMagic); err == nil {
		t.Error("未知魔数应被拒绝")
	}
}

// ---- 手动刷新：坏数据保留旧文件、防骤降、多源回退 ----

func TestProvinceDBRefreshRejectsBadData(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	good, _ := os.ReadFile(provinceDBPath())

	// 1) 坏数据（HTML / 垃圾）→ 报错，旧文件保留
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		return []byte("<html>not xdb</html>"), nil
	}
	if _, err := refreshProvinceDB(context.Background()); err == nil {
		t.Fatal("垃圾数据应刷新失败")
	}
	after, _ := os.ReadFile(provinceDBPath())
	if string(after) != string(good) {
		t.Fatal("刷新失败不应改动旧库文件")
	}
	if st := provinceDBStatusNow(); !st.Loaded || st.LastError == "" {
		t.Fatalf("失败后旧库仍应可用并记录 last_error: %+v", st)
	}
	if cur := provinceDBCurrent(); !cur.loaded || len(cur.ranges) != 6 {
		t.Fatalf("旧库应继续加载: %+v", cur)
	}

	// 2) 覆盖省份过少（阈值调回 30 个省份）→ 拒绝
	provinceDBMinProvinces, provinceDBMinRanges = 30, 1
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) { return sampleProvinceXDB(t), nil }
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "省份过少") {
		t.Fatalf("省份过少应被拒绝，实际 %v", err)
	}
	provinceDBMinProvinces = 1

	// 2b) 境外段过少 → 拒绝（防止上游只给中国段把境外门控弄失效）
	provinceDBMinForeignRanges = 2
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "境外段过少") {
		t.Fatalf("境外段过少应被拒绝，实际 %v", err)
	}
	provinceDBMinForeignRanges = 1

	// 3) 段数骤降（新 < 旧 70%）→ 拒绝，保留旧库
	bigRanges := make([]provinceRange, 0, 10)
	for i := uint32(0); i < 10; i++ {
		bigRanges = append(bigRanges, provinceRange{start: 100 + i*2, end: 101 + i*2, prov: 0})
	}
	if err := os.WriteFile(provinceDBPath(), encodeProvinceDB(time.Now(), time.Now(), bigRanges), 0600); err != nil {
		t.Fatal(err)
	}
	bumpModTime(t, provinceDBPath())
	if cur := provinceDBCurrent(); !cur.loaded || len(cur.ranges) != 10 {
		t.Fatalf("自定义旧库应加载: %+v", cur)
	}
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "明显变少") {
		t.Fatalf("段数骤降应被拒绝，实际 %v", err)
	}
	if cur := provinceDBCurrent(); len(cur.ranges) != 10 {
		t.Fatalf("骤降被拒后应保留旧库 10 段，实际 %d", len(cur.ranges))
	}

	// 4) 多源回退：第一个源失败，第二个源成功
	calls := 0
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, fmt.Errorf("boom")
		}
		return sampleProvinceXDB(t), nil
	}
	// 旧库 10 段 → 样本 5 段 会被骤降校验拒绝；第一源数据被拒后
	// 会继续试下一个源，三个源都拒后报错，旧库保留。
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "明显变少") {
		t.Fatalf("应报骤降: %v", err)
	}
	if calls != len(provinceDBSources) {
		t.Fatalf("被拒后应继续尝试后续源，实际 calls=%d", calls)
	}
	// 清掉旧库后再试多源回退
	_ = os.Remove(provinceDBPath())
	invalidateProvinceDBCache()
	calls = 0
	st, err := refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("多源回退应成功: %v", err)
	}
	if calls != 2 || !st.Loaded || st.Count != 6 {
		t.Fatalf("应第二源成功且 6 段: calls=%d st=%+v", calls, st)
	}
}

// ---- 在线兜底：异步缓存、fail-open、跳过私网、港澳台、TTL、去重 ----

func TestProvinceOnlineFallbackAndCache(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)

	var mu sync.Mutex
	clock := time.Date(2026, 12, 24, 22, 0, 0, 0, time.Local)
	provinceNow = func() time.Time { return clock }
	var whoCalls, apiCalls int
	provinceOnlineFetch = func(ctx context.Context, u string) ([]byte, error) {
		switch {
		case strings.Contains(u, "ipwho.is/9.9.9.9"):
			mu.Lock()
			whoCalls++
			mu.Unlock()
			return []byte(`{"success":true,"country_code":"CN","region":"浙江省"}`), nil
		case strings.Contains(u, "ipwho.is/5.5.5.5"):
			mu.Lock()
			whoCalls++
			mu.Unlock()
			return []byte(`{"success":true,"country_code":"US","region":"California"}`), nil
		case strings.Contains(u, "ipwho.is/6.6.6.6"):
			mu.Lock()
			whoCalls++
			mu.Unlock()
			return []byte(`{"success":false}`), nil
		case strings.Contains(u, "ip-api.com/json/6.6.6.6"):
			mu.Lock()
			apiCalls++
			mu.Unlock()
			return []byte(`{"status":"success","countryCode":"CN","regionName":"广东"}`), nil
		case strings.Contains(u, "ipwho.is/8.8.4.4"):
			mu.Lock()
			whoCalls++
			mu.Unlock()
			return []byte(`garbage`), nil
		case strings.Contains(u, "ip-api.com/json/8.8.4.4"):
			mu.Lock()
			apiCalls++
			mu.Unlock()
			return nil, fmt.Errorf("timeout")
		case strings.Contains(u, "ipwho.is/8.8.8.8"):
			time.Sleep(30 * time.Millisecond)
			mu.Lock()
			whoCalls++
			mu.Unlock()
			return []byte(`{"success":true,"country_code":"JP","region":"Tokyo"}`), nil
		default:
			return nil, fmt.Errorf("unexpected url %s", u)
		}
	}

	// 离线命中：直接按允许列表判定
	if kick, _ := provinceVerdict("1.0.1.5", []string{"广东"}); kick {
		t.Fatal("广东 IP 在允许列表里不应踢")
	}
	if kick, reason := provinceVerdict("1.0.1.5", []string{"北京"}); !kick || !strings.Contains(reason, "广东") {
		t.Fatalf("广东 IP 不允许应踢: %v %q", kick, reason)
	}
	// 港澳台
	if kick, _ := provinceVerdict("3.0.0.1", []string{"香港"}); kick {
		t.Fatal("香港 IP 勾选香港应放行")
	}
	if kick, _ := provinceVerdict("3.0.0.1", []string{"广东"}); !kick {
		t.Fatal("香港 IP 未勾选香港应踢")
	}
	if kick, _ := provinceVerdict("4.0.0.1", []string{"台湾"}); kick {
		t.Fatal("台湾 IP 勾选台湾应放行")
	}

	// 离线命中境外段：直接踢（就算勾满 34 省也踢），不触发在线查询
	mu.Lock()
	whoBefore, apiBeforeForeign := whoCalls, apiCalls
	mu.Unlock()
	if kick, reason := provinceVerdict("5.0.0.7", []string{"广东"}); !kick || reason != "FOREIGN" {
		t.Fatalf("境外段应离线直接踢: %v %q", kick, reason)
	}
	if kick, _ := provinceVerdict("5.0.1.7", cnProvinces); !kick {
		t.Fatal("境外段就算勾满 34 省也应踢")
	}
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if whoCalls != whoBefore || apiCalls != apiBeforeForeign {
		t.Fatalf("离线 FOREIGN 不应触发在线查询: who %d→%d api %d→%d", whoBefore, whoCalls, apiBeforeForeign, apiCalls)
	}
	mu.Unlock()

	// 跳过不判定：无效 / 回环 / 私网 / 链路本地 / 未指定 / 组播 / IPv6 本地，且不发起在线查询
	skipIPs := []string{"", "not-an-ip", "127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.9",
		"169.254.1.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd12::1"}
	for _, ip := range skipIPs {
		if kick, _ := provinceVerdict(ip, []string{"广东"}); kick {
			t.Errorf("跳过 IP %q 不应踢", ip)
		}
	}
	if whoCalls != 0 || apiCalls != 0 {
		t.Fatalf("跳过 IP 不应触发在线查询: who=%d api=%d", whoCalls, apiCalls)
	}

	// 离线未命中：首轮放行 + 异步查询；缓存后按结果判定
	if kick, _ := provinceVerdict("9.9.9.9", []string{"广东"}); kick {
		t.Fatal("离线未命中首轮应放行（异步查询）")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("9.9.9.9", clock); return hit })
	if kick, reason := provinceVerdict("9.9.9.9", []string{"广东"}); !kick || !strings.Contains(reason, "浙江") {
		t.Fatalf("在线查出浙江、允许广东应踢: %v %q", kick, reason)
	}
	if kick, _ := provinceVerdict("9.9.9.9", []string{"浙江"}); kick {
		t.Fatal("在线查出浙江、允许浙江应放行")
	}

	// 明确非 CN/HK/MO/TW → 踢（就算勾了全部 34 个省也踢）
	if kick, _ := provinceVerdict("5.5.5.5", []string{"广东"}); kick {
		t.Fatal("未命中首轮应放行")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("5.5.5.5", clock); return hit })
	if kick, reason := provinceVerdict("5.5.5.5", cnProvinces); !kick || reason != "US" {
		t.Fatalf("美国 IP 就算勾满 34 省也应踢: %v %q", kick, reason)
	}

	// 第一个源失败 → 第二个源（ip-api.com）兜底成功
	if kick, _ := provinceVerdict("6.6.6.6", []string{"广东"}); kick {
		t.Fatal("未命中首轮应放行")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("6.6.6.6", clock); return hit })
	if kick, _ := provinceVerdict("6.6.6.6", []string{"广东"}); kick {
		t.Fatal("ip-api 兜底查出广东、允许广东应放行")
	}
	if kick, _ := provinceVerdict("6.6.6.6", []string{"北京"}); !kick {
		t.Fatal("ip-api 兜底查出广东、允许北京应踢")
	}

	// 在线失败：fail-open 放行，失败缓存 5 分钟（期间不重复查），过期后再查
	if kick, _ := provinceVerdict("8.8.4.4", []string{"广东"}); kick {
		t.Fatal("未命中首轮应放行")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("8.8.4.4", clock); return hit })
	mu.Lock()
	apiBefore := apiCalls
	mu.Unlock()
	if kick, _ := provinceVerdict("8.8.4.4", []string{"广东"}); kick {
		t.Fatal("在线失败应放行（fail-open）")
	}
	if kick, _ := provinceVerdict("8.8.4.4", []string{"北京"}); kick {
		t.Fatal("在线失败不论允许列表都应放行（fail-open）")
	}
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if apiCalls != apiBefore {
		t.Fatalf("失败缓存 5 分钟内不应重复查询: %d → %d", apiBefore, apiCalls)
	}
	mu.Unlock()
	clock = clock.Add(6 * time.Minute)
	if kick, _ := provinceVerdict("8.8.4.4", []string{"广东"}); kick {
		t.Fatal("失败缓存过期后这一轮仍放行")
	}
	waitProvinceCond(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return apiCalls > apiBefore
	})
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("8.8.4.4", clock); return hit })

	// 成功缓存 TTL 24h：过期前不重查，过期后重查；in-flight 去重只查一次
	mu.Lock()
	beforeWho := whoCalls
	mu.Unlock()
	c0 := clock
	if kick, _ := provinceVerdict("8.8.8.8", []string{"广东"}); kick {
		t.Fatal("首轮应放行")
	}
	// 同一个 IP 并发多次查询，in-flight 去重只打一次上游
	for i := 0; i < 5; i++ {
		queueOnlineProvinceLookup("8.8.8.8")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("8.8.8.8", c0); return hit })
	mu.Lock()
	if whoCalls != beforeWho+1 {
		mu.Unlock()
		t.Fatalf("in-flight 去重应只查一次: %d → %d", beforeWho, whoCalls)
	}
	mu.Unlock()
	if kick, _ := provinceVerdict("8.8.8.8", []string{"广东"}); !kick {
		t.Fatal("JP 应踢")
	}
	// 24h 内仍命中缓存不重查
	clock = c0.Add(12 * time.Hour)
	if kick, _ := provinceVerdict("8.8.8.8", []string{"广东"}); !kick {
		t.Fatal("24h 内仍应按缓存踢")
	}
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if whoCalls != beforeWho+1 {
		mu.Unlock()
		t.Fatalf("成功缓存 24h 内不应重查: %d", whoCalls)
	}
	mu.Unlock()
	// 超过 24h：缓存失效，首轮放行并重新入队
	clock = c0.Add(25 * time.Hour)
	if kick, _ := provinceVerdict("8.8.8.8", []string{"广东"}); kick {
		t.Fatal("缓存过期后首轮应放行（重新查询中）")
	}
	waitProvinceCond(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return whoCalls == beforeWho+2
	})
	_ = apiBefore

	// 缓存上限淘汰：最旧到期的一条被删
	oldMax := provinceOnlineCacheMax
	provinceOnlineCacheMax = 2
	defer func() { provinceOnlineCacheMax = oldMax }()
	resetProvinceOnline()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	onlineCachePut("1.1.1.1", onlineProvinceResult{ok: true, country: "US"}, t0)
	onlineCachePut("2.2.2.2", onlineProvinceResult{ok: true, country: "US"}, t0.Add(time.Hour))
	onlineCachePut("3.3.3.3", onlineProvinceResult{ok: true, country: "US"}, t0.Add(2*time.Hour))
	if _, hit := onlineCacheGet("1.1.1.1", t0); hit {
		t.Fatal("超过上限应淘汰最早到期的一条")
	}
	if _, hit := onlineCacheGet("2.2.2.2", t0); !hit {
		t.Fatal("未淘汰的条目应保留")
	}
	if _, hit := onlineCacheGet("3.3.3.3", t0); !hit {
		t.Fatal("新条目应保留")
	}
}

func TestProvinceLimitKicks(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	conns := []clashConn{
		{ID: "a", Node: "vless-1", SourceIP: "1.0.1.5"},
		{ID: "b", Node: "vless-1", SourceIP: "2.0.0.9"},
		{ID: "c", Node: "vless-1", SourceIP: "127.0.0.1"},
		{ID: "d", Node: "tuic-1", SourceIP: "2.0.0.9"},
		{ID: "e", Node: "vless-1", SourceIP: "9.9.9.9"}, // 离线未命中 → 本轮放行
		{ID: "f", Node: "", SourceIP: "2.0.0.9"},
		{ID: "g", Node: "vless-1", SourceIP: "3.0.0.1"},
		{ID: "h", Node: "vless-1", SourceIP: "5.0.0.1"}, // 离线 FOREIGN → 直接踢
	}
	kick := provinceLimitKicks(conns, map[string][]string{"vless-1": {"广东"}})
	if strings.Join(kick, ",") != "b,g,h" {
		t.Fatalf("应只踢 b（北京）、g（香港）、h（境外），实际 %v", kick)
	}
	if kick := provinceLimitKicks(conns, map[string][]string{"vless-1": {"广东", "北京", "香港"}}); strings.Join(kick, ",") != "h" {
		t.Fatalf("境外段不在允许省份里，应只踢 h: %v", kick)
	}
	if kick := provinceLimitKicks(conns, nil); len(kick) != 0 {
		t.Fatalf("没配置不应踢: %v", kick)
	}
}

// ---- limiter 对齐：省份节点只进 inbound 规则和占位名单 ----

func TestLimiterDocProvinceOnly(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-1.json",
		`{"inbounds":[{"type":"vless","tag":"vless-1","listen":"::","listen_port":23456,`+
			`"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}]}]}`)
	writeTestNode(t, lp, "snell-1.json",
		`{"inbounds":[{"type":"snell","tag":"snell-1","listen":"::","listen_port":23458,"psk":"test-psk","version":6}]}`)
	writeTestNode(t, lp, "route-test.json",
		`{"outbounds":[{"type":"direct","tag":"direct"}],`+
			`"route":{"rules":[{"inbound":["snell-1"],"domain_suffix":["example.com"],"outbound":"direct"}],"final":"direct"}}`)

	st := &userLimitStore{
		Users: map[string]*userLimitEntry{},
		Nodes: map[string]int{},
		NodeProvinces: map[string][]string{
			"vless-1.json": {"广东"},
			"snell-1.json": {"北京"},
		},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)

	doc := buildLimiterDoc(lp.ConfDir, nil)
	if doc == nil {
		t.Fatal("只有省份白名单时 limiter 文档不应为空")
	}
	blob, _ := json.Marshal(doc)
	s := string(blob)
	for _, want := range []string{
		`"name":"alice"`, `"name":""`,
		`"action":"sniff","inbound":["snell-1","vless-1"]`,
		`"inbound":["snell-1","vless-1"],"outbound":"limit-users"`,
		`"domain_suffix":["example.com"]`, `"final":"direct"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("省份白名单 limiter 文档缺 %s: %s", want, s)
		}
	}
	if strings.Contains(s, "inbound_ip_limits") {
		t.Errorf("只开省份白名单不应写入 inbound_ip_limits: %s", s)
	}
	if strings.Contains(s, "inbound_province_db") || strings.Contains(s, "inbound_allowed_provinces") {
		t.Errorf("离线库文件不存在时不应下发省份门控字段: %s", s)
	}
	if strings.Contains(s, `"auth_user":[""]`) {
		t.Errorf("空名占位不应进 auth_user 规则: %s", s)
	}

	// 与节点 IP 上限叠加：inbound_ip_limits 只含真正设了上限的节点
	st.Nodes = map[string]int{"vless-1.json": 2}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	doc = buildLimiterDoc(lp.ConfDir, nil)
	blob, _ = json.Marshal(doc)
	s = string(blob)
	if !strings.Contains(s, `"inbound_ip_limits":{"vless-1":2}`) {
		t.Errorf("inbound_ip_limits 应只含 vless-1: %s", s)
	}
	if strings.Contains(s, `"inbound_ip_limits":{"snell-1"`) {
		t.Errorf("省份节点不应写进 inbound_ip_limits: %s", s)
	}
	if !strings.Contains(s, `"inbound":["snell-1","vless-1"],"outbound":"limit-users"`) {
		t.Errorf("叠加后两个节点都应进 inbound 规则: %s", s)
	}

	// 关闭后回到 nil
	_ = os.Remove(userLimitsPath())
	if doc := buildLimiterDoc(lp.ConfDir, nil); doc != nil {
		t.Fatalf("无限制时应返回 nil: %v", doc)
	}
}

// ---- setNodeProvinces：校验、落盘、limiter 生成、回滚、API ----

func setupProvinceNodeTest(t *testing.T) (panelLayout, *fakeExec) {
	t.Helper()
	lp, fake := setupPanel(t)
	writeTestNode(t, lp, "vless-1.json", expiryVlessNode)
	writeTestNode(t, lp, "tuic-1.json", expiryTuicNode)
	dir := filepath.Join(lp.URLDir, "alice")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "alice"), []byte("vless://11111111-2222-3333-4444-555555555555@example.com:23456#vless-1\n"), 0644)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-1.txt"),
		[]byte("vless://22222222-3333-4444-5555-666666666666@example.com:23456#vless-1\n"), 0644)
	// config.json 预置 clash_api：避免 ensureClashAPI 改写配置文件。
	if err := os.WriteFile(lp.MainConfig,
		[]byte(`{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9095","secret":"s"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	return lp, fake
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		t.Fatalf("IP %q 无效: %v", s, err)
	}
	return a
}

func TestSetNodeProvincesGuardsAndRollback(t *testing.T) {
	lp, fake := setupProvinceNodeTest(t)
	// 设置测试阈值与在线缓存隔离（避免后台刷新真去联网）
	oldMinR, oldMinP := provinceDBMinRanges, provinceDBMinProvinces
	oldMinF := provinceDBMinForeignRanges
	oldFetch := provinceFetch
	oldOnlineFetch := provinceOnlineFetch
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) { return sampleProvinceXDB(t), nil }
	provinceOnlineFetch = func(ctx context.Context, u string) ([]byte, error) {
		return []byte(`{"success":false}`), nil
	}
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces = oldMinR, oldMinP
		provinceDBMinForeignRanges = oldMinF
		provinceFetch = oldFetch
		provinceOnlineFetch = oldOnlineFetch
		invalidateProvinceDBCache()
	})

	// 不认识的省份 → 校验报错、不落盘
	if err := setNodeProvinces("vless-1.json", []string{"火星"}); err == nil || !strings.Contains(err.Error(), "火星") {
		t.Fatalf("不认识的省份应报错: %v", err)
	}
	if got := nodeAllowedProvincesOf("vless-1.json"); len(got) != 0 {
		t.Fatalf("报错不应落盘: %v", got)
	}
	// 节点不存在
	if err := setNodeProvinces("nope-1.json", []string{"广东"}); err == nil {
		t.Fatal("节点不存在应报错")
	}
	// 无 limiter 内核 → 报错且不落盘
	if err := setNodeProvinces("vless-1.json", []string{"广东"}); err == nil || !strings.Contains(err.Error(), "bandwidth-limiter") {
		t.Fatalf("无 limiter 内核应报错，实际 %v", err)
	}
	if got := nodeAllowedProvincesOf("vless-1.json"); len(got) != 0 {
		t.Fatalf("内核不支持不应落盘: %v", got)
	}

	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	// 启用：去重、按固定顺序排序
	if err := setNodeProvinces("vless-1.json", []string{"广东", "北京", "广东"}); err != nil {
		t.Fatalf("启用连接限制失败: %v", err)
	}
	if got := nodeAllowedProvincesOf("vless-1.json"); strings.Join(got, ",") != "北京,广东" {
		t.Fatalf("应存 北京,广东，实际 %v", got)
	}
	if m := nodeAllowedProvinces(); m["vless-1.json"] == nil || strings.Join(m["vless-1.json"], ",") != "北京,广东" {
		t.Fatalf("nodeAllowedProvinces 不对: %v", m)
	}
	// 启了省份白名单后 00-limiter.json 应生成：含 inbound 规则与空名占位、不含标识
	lb, err := os.ReadFile(lp.ConfDir + "/00-limiter.json")
	if err != nil {
		t.Fatalf("应生成 00-limiter.json: %v", err)
	}
	var lbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
		Route     struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(lb, &lbDoc); err != nil {
		t.Fatalf("00-limiter.json 解析失败: %v", err)
	}
	if len(lbDoc.Outbounds) != 1 || lbDoc.Outbounds[0]["inbound_ip_limits"] != nil {
		t.Fatalf("省份白名单不应写 inbound_ip_limits: %s", lb)
	}
	inboundRuleOK := false
	for _, r := range lbDoc.Route.Rules {
		if r["outbound"] == limiterTag {
			if arr, _ := r["inbound"].([]any); len(arr) == 1 && arr[0] == "vless-1" {
				inboundRuleOK = true
			}
		}
	}
	if !inboundRuleOK {
		t.Fatalf("00-limiter.json 应有 inbound vless-1 → limit-users 规则: %s", lb)
	}
	// 节点列表与详情返回 allowed_provinces / province_limit_block / province_db
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodGet, "/api/nodes", "")
	if code != 200 || out["error"] != nil {
		t.Fatalf("列出节点失败: %d %+v", code, out)
	}
	if _, ok := out["province_db"]; !ok {
		t.Fatalf("/api/nodes 应返回 province_db: %+v", out)
	}
	nodes := out["nodes"].([]any)
	var found bool
	for _, raw := range nodes {
		m := raw.(map[string]any)
		if m["file"] == "vless-1.json" {
			found = true
			pv, _ := m["allowed_provinces"].([]any)
			if len(pv) != 2 || pv[0] != "北京" || pv[1] != "广东" {
				t.Fatalf("节点 allowed_provinces 不对: %v", m["allowed_provinces"])
			}
			if _, ok := m["province_limit_block"]; ok && m["province_limit_block"] != "" {
				t.Fatalf("vless-1 不应有 block: %v", m["province_limit_block"])
			}
		}
	}
	if !found {
		t.Fatal("列表里没有 vless-1.json")
	}
	_, detail := callAPI(t, mux, http.MethodGet, "/api/nodes/detail?file=vless-1.json", "")
	if _, ok := detail["province_db"]; !ok {
		t.Fatalf("详情应返回 province_db: %+v", detail)
	}
	dn := detail["node"].(map[string]any)
	if pv, _ := dn["allowed_provinces"].([]any); len(pv) != 2 {
		t.Fatalf("详情节点 allowed_provinces 不对: %v", dn["allowed_provinces"])
	}

	// 回滚：sing-box check 失败时应把 user_limits.json 恢复成旧值
	fake.fail = []string{lp.Bin + " check"}
	if err := setNodeProvinces("vless-1.json", []string{"北京"}); err == nil {
		t.Fatal("check 失败应报错")
	}
	fake.fail = nil
	if got := nodeAllowedProvincesOf("vless-1.json"); strings.Join(got, ",") != "北京,广东" {
		t.Fatalf("失败后应回滚为 北京,广东，实际 %v", got)
	}

	// 关闭（空数组）：删除记录，limiter 文件随之清掉
	if err := setNodeProvinces("vless-1.json", []string{}); err != nil {
		t.Fatalf("关闭连接限制应允许: %v", err)
	}
	if got := nodeAllowedProvincesOf("vless-1.json"); len(got) != 0 {
		t.Fatalf("关闭后应为空: %v", got)
	}
	if _, err := os.Stat(lp.ConfDir + "/00-limiter.json"); !os.IsNotExist(err) {
		t.Fatalf("关闭后 00-limiter.json 应删除: %v", err)
	}

	// WireGuard 节点禁用
	writeTestNode(t, lp, "wireguard-1.json",
		`{"endpoints":[{"type":"wireguard","tag":"wireguard-1","listen_port":51820,"address":["10.66.66.1/24"],"private_key":"x","peers":[]}]}`)
	if err := setNodeProvinces("wireguard-1.json", []string{"广东"}); err == nil || !strings.Contains(err.Error(), "WireGuard") {
		t.Fatalf("WG 节点应报错，实际 %v", err)
	}

	// API 保存（strict JSON via handler）+ 刷新接口
	reqBody := `{"file":"vless-1.json","provinces":["上海","广东","上海"]}`
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces", reqBody)
	if code != 200 || out["error"] != nil || out["ok"] != true {
		t.Fatalf("保存接口失败: %d %+v", code, out)
	}
	if _, ok := out["province_db"]; !ok {
		t.Fatalf("保存接口应返回 province_db: %+v", out)
	}
	if got := nodeAllowedProvincesOf("vless-1.json"); strings.Join(got, ",") != "上海,广东" {
		t.Fatalf("保存后应为 上海,广东，实际 %v", got)
	}
	// 保存失败返回 400 + error
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces", `{"file":"vless-1.json","provinces":["火星"]}`)
	if code != 400 || out["error"] == nil {
		t.Fatalf("坏省份应 400: %d %+v", code, out)
	}
	// 刷新离线库：好数据成功
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces/refresh", `{}`)
	if code != 200 || out["ok"] != true {
		t.Fatalf("刷新接口失败: %d %+v", code, out)
	}
	db := out["province_db"].(map[string]any)
	if db["loaded"] != true || db["count"].(float64) != 6 || db["foreign_count"].(float64) != 1 {
		t.Fatalf("刷新后 province_db 不对: %+v", db)
	}
	// 刷新离线库：坏数据 400 且保留旧库
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) { return []byte("bad"), nil }
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces/refresh", `{}`)
	if code != 400 || out["error"] == nil {
		t.Fatalf("坏数据刷新应 400: %d %+v", code, out)
	}
	if st := provinceDBStatusNow(); !st.Loaded || st.Count != 6 {
		t.Fatalf("坏数据后应保留旧库: %+v", st)
	}
	// 删除节点时清理省份记录
	purgeNodeIPLimit("vless-1.json")
	if got := nodeAllowedProvincesOf("vless-1.json"); len(got) != 0 {
		t.Fatalf("purge 后应清掉 node_provinces: %v", got)
	}
}

// ---- 内核省份门控字段的下发（能力门控，兼容旧内核不 FATAL）----

func TestLimiterDocProvinceGateFields(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-1.json",
		`{"inbounds":[{"type":"vless","tag":"vless-1","listen":"::","listen_port":23456,`+
			`"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}]}]}`)
	st := &userLimitStore{
		Users:         map[string]*userLimitEntry{},
		Nodes:         map[string]int{},
		NodeProvinces: map[string][]string{"vless-1.json": {"广东", "北京"}},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}

	// 新内核 + 离线库存在：下发 db 路径与按 tag 的允许列表
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	if err := os.WriteFile(provinceDBPath(), []byte("FCPDB2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	doc := buildLimiterDoc(lp.ConfDir, nil)
	blob, _ := json.Marshal(doc)
	s := string(blob)
	if !strings.Contains(s, `"inbound_province_db":"`+provinceDBPath()+`"`) {
		t.Errorf("新内核应下发 inbound_province_db: %s", s)
	}
	if !strings.Contains(s, `"inbound_allowed_provinces":{"vless-1":["北京","广东"]}`) {
		t.Errorf("新内核应下发按 tag 的允许省份: %s", s)
	}

	// 旧内核（无 inbound_allowed_provinces 标记）：不下发（unknown field FATAL），
	// inbound 规则与占位名单照常（轮询踢兜底）
	writeFakeKernel(t, lp, "bandwidth-limiter", "inbound_ip_limits")
	doc = buildLimiterDoc(lp.ConfDir, nil)
	blob, _ = json.Marshal(doc)
	s = string(blob)
	if strings.Contains(s, "inbound_province_db") || strings.Contains(s, "inbound_allowed_provinces") {
		t.Errorf("旧内核不应下发省份门控字段: %s", s)
	}
	if !strings.Contains(s, `"inbound":["vless-1"],"outbound":"limit-users"`) {
		t.Errorf("旧内核 inbound 规则应照常: %s", s)
	}

	// 新内核但离线库不存在：不下发，等库拉下来重载后再带上
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	_ = os.Remove(provinceDBPath())
	doc = buildLimiterDoc(lp.ConfDir, nil)
	blob, _ = json.Marshal(doc)
	s = string(blob)
	if strings.Contains(s, "inbound_province_db") || strings.Contains(s, "inbound_allowed_provinces") {
		t.Errorf("离线库不存在时不应下发省份门控字段: %s", s)
	}
}

// Python 同步脚本同口径：新内核+有库才下发，旧内核/无库不下发，
// inbound 规则照常。
func TestPythonSyncProvinceGateFields(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("没有 python3")
	}
	lp := setupExpiryUser(t)
	st := &userLimitStore{
		Users:         map[string]*userLimitEntry{},
		Nodes:         map[string]int{},
		NodeProvinces: map[string][]string{"vless-1.json": {"广东"}},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	run := func() string {
		cmd := exec.Command("python3", "speed_limit_sync.py", "--no-check")
		cmd.Env = append(os.Environ(),
			"SB_CONF_DIR="+lp.ConfDir,
			"SB_SPEED_STORE="+filepath.Join(lp.UserManagerDir, "speed_limits.json"),
			"SB_USER_LIMITS="+userLimitsPath(),
			"SB_BIN="+lp.Bin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("python 同步失败: %s", out)
		}
		blob, err := os.ReadFile(filepath.Join(lp.ConfDir, limiterFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(blob)
	}
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	if err := os.WriteFile(provinceDBPath(), []byte("FCPDB2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := run()
	if !strings.Contains(s, `"inbound_province_db": "`+provinceDBPath()+`"`) ||
		!strings.Contains(s, `"inbound_allowed_provinces": {`) ||
		!strings.Contains(s, `"vless-1": [`) || !strings.Contains(s, `"广东"`) {
		t.Errorf("python 新内核应生成省份门控字段: %s", s)
	}
	// 库不存在 → 不下发
	_ = os.Remove(provinceDBPath())
	s = run()
	if strings.Contains(s, "inbound_province_db") || strings.Contains(s, "inbound_allowed_provinces") {
		t.Errorf("python 离线库不存在时不应生成省份门控字段: %s", s)
	}
	if !strings.Contains(s, `"inbound": [`) {
		t.Errorf("python inbound 规则应照常: %s", s)
	}
	// 旧内核（有库）→ 不下发
	if err := os.WriteFile(provinceDBPath(), []byte("FCPDB2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	writeFakeKernel(t, lp, "bandwidth-limiter")
	s = run()
	if strings.Contains(s, "inbound_province_db") || strings.Contains(s, "inbound_allowed_provinces") {
		t.Errorf("python 旧内核不应生成省份门控字段: %s", s)
	}
}

// 离线库更新成功后：已有节点开省份限制 + 新内核 → 自动重建 limiter 并 reload，
// 00-limiter.json 马上带上门控字段。
func TestRefreshProvinceDBTriggersLimiterReload(t *testing.T) {
	lp, fake := setupProvinceNodeTest(t)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	oldMinR, oldMinP, oldMinF := provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges
	oldFetch := provinceFetch
	oldOnlineFetch := provinceOnlineFetch
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) { return sampleProvinceXDB(t), nil }
	provinceOnlineFetch = func(ctx context.Context, u string) ([]byte, error) {
		return []byte(`{"success":false}`), nil
	}
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = oldMinR, oldMinP, oldMinF
		provinceFetch = oldFetch
		provinceOnlineFetch = oldOnlineFetch
		invalidateProvinceDBCache()
	})
	st := &userLimitStore{
		Users:         map[string]*userLimitEntry{},
		Nodes:         map[string]int{},
		NodeProvinces: map[string][]string{"vless-1.json": {"广东"}},
	}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	// 没有离线库：先建一次，00-limiter.json 不带门控字段
	if err := syncLimiterAndReload(); err != nil {
		t.Fatalf("初始同步失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.ConfDir, limiterFile))
	if strings.Contains(string(blob), "inbound_province_db") {
		t.Fatalf("离线库不存在时不应带门控字段: %s", blob)
	}
	// 刷新离线库：应自动重建并 reload（带上门控字段）
	if _, err := refreshProvinceDB(context.Background()); err != nil {
		t.Fatalf("刷新离线库失败: %v", err)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.ConfDir, limiterFile))
	if !strings.Contains(string(blob), `"inbound_province_db"`) ||
		!strings.Contains(string(blob), `"inbound_allowed_provinces"`) {
		t.Fatalf("离线库更新后应自动重载并带上门控字段: %s", blob)
	}
	if !fake.has(lp.Bin + " check") {
		t.Error("重建后应跑 sing-box check 再 reload")
	}
}
