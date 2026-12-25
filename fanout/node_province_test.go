package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	binary.LittleEndian.PutUint16(blob[16:18], 4) // ip_version = 4
	binary.LittleEndian.PutUint16(blob[18:20], 4) // runtime_ptr_bytes = 4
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

type xdb6TestSeg struct {
	start, end [16]byte
	region     string
}

func ip6(s string) [16]byte {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a.As16()
}

// buildTestXDB6 按 ip2region v6 xdb v3 的布局拼一个最小可解析的样本：
// 头 256 字节（含 ip_version=6）+ 512KiB 向量索引 + 数据段 + 38 字节段索引
// （start [16]byte | end [16]byte 网络字节序 | dataLen u16 | dataPtr u32 小端）。
func buildTestXDB6(t *testing.T, segs []xdb6TestSeg) []byte {
	t.Helper()
	const vecEnd = 256 + 512*1024
	const segSize = 38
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
	blob := make([]byte, int(idxOff)+len(segs)*segSize)
	binary.LittleEndian.PutUint16(blob[0:2], 3)
	binary.LittleEndian.PutUint16(blob[2:4], 1)
	binary.LittleEndian.PutUint32(blob[4:8], uint32(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC).Unix()))
	binary.LittleEndian.PutUint32(blob[8:12], idxOff)
	binary.LittleEndian.PutUint32(blob[12:16], idxOff+uint32((len(segs)-1)*segSize))
	binary.LittleEndian.PutUint16(blob[16:18], 6) // ip_version = 6
	binary.LittleEndian.PutUint16(blob[18:20], 4) // runtime_ptr_bytes = 4
	copy(blob[vecEnd:], data)
	for i, s := range segs {
		off := int(idxOff) + i*segSize
		copy(blob[off:off+16], s.start[:])
		copy(blob[off+16:off+32], s.end[:])
		binary.LittleEndian.PutUint16(blob[off+32:], uint16(len(s.region)))
		binary.LittleEndian.PutUint32(blob[off+34:], ptrs[s.region])
	}
	return blob
}

// sampleProvinceXDB6 10 条 IPv6 区间：广东两段相邻（/32 相接）合并、境外两段
// 相邻合并；中国|0 与 Reserved（iso=0）各一条应被跳过。合并后 6 段（境外 2 段）。
func sampleProvinceXDB6(t *testing.T) []byte {
	return buildTestXDB6(t, []xdb6TestSeg{
		{ip6("2001:4860:4860::"), ip6("2001:4860:4860:ffff:ffff:ffff:ffff:ffff"), "United States|California|Mountain View|Google|US"},
		{ip6("2408::"), ip6("2408::ffff"), "中国|香港特别行政区|香港|0|CN"},
		{ip6("2408:8::"), ip6("2408:8::ffff"), "中国|澳门特别行政区|澳门|0|CN"},
		{ip6("2409::"), ip6("2409::ffff"), "中国|北京市|北京市|移动|CN"},
		{ip6("2409:9::"), ip6("2409:9::ffff"), "中国|0|0|0|CN"},
		{ip6("240e:1::"), ip6("240e:1:ffff:ffff:ffff:ffff:ffff:ffff"), "中国|广东省|广州市|电信|CN"},
		{ip6("240e:2::"), ip6("240e:2:ffff:ffff:ffff:ffff:ffff:ffff"), "中国|广东省|深圳市|电信|CN"},
		{ip6("2606:4700::"), ip6("2606:4700:ffff:ffff:ffff:ffff:ffff:ffff"), "United States|California|San Francisco|Cloudflare|US"},
		{ip6("2606:4701::"), ip6("2606:4701:ffff:ffff:ffff:ffff:ffff:ffff"), "United States|California|San Francisco|Cloudflare|US"},
		{ip6("fe80::"), ip6("fe80::ffff"), "Reserved|Reserved|Reserved|0|0"},
	})
}

// sampleProvinceFetch 按 URL 区分 IPv4 / IPv6 源，返回对应样本。
func sampleProvinceFetch(t *testing.T) func(context.Context, string) ([]byte, error) {
	t.Helper()
	v4, v6 := sampleProvinceXDB(t), sampleProvinceXDB6(t)
	return func(ctx context.Context, src string) ([]byte, error) {
		if strings.Contains(src, "_v6") {
			return v6, nil
		}
		return v4, nil
	}
}

// encodeProvinceDBLegacy 拼旧 FCPDB2 / FCPDB1 布局（31 字节头，无 IPv6 段表）。
func encodeProvinceDBLegacy(magic string, updated, built time.Time, ranges []provinceRange) []byte {
	entries := make([]byte, len(ranges)*provinceEntrySize)
	for i, r := range ranges {
		off := i * provinceEntrySize
		binary.BigEndian.PutUint32(entries[off:], r.start)
		binary.BigEndian.PutUint32(entries[off+4:], r.end)
		entries[off+8] = r.prov
	}
	out := append([]byte(nil), magic...)
	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], uint64(updated.Unix()))
	out = append(out, b8[:]...)
	binary.BigEndian.PutUint64(b8[:], uint64(built.Unix()))
	out = append(out, b8[:]...)
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], uint32(len(ranges)))
	out = append(out, b4[:]...)
	binary.BigEndian.PutUint32(b4[:], crc32.ChecksumIEEE(entries))
	out = append(out, b4[:]...)
	return append(out, entries...)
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
	oldMinR6, oldMinF6 := provinceDBMinRangesV6, provinceDBMinForeignRangesV6
	oldFetch := provinceFetch
	oldOnlineFetch := provinceOnlineFetch
	oldNow := provinceNow
	oldMaxTtl := provinceOnlineCacheTTL
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces, provinceDBMaxShrinkPct = oldMinR, oldMinP, oldShrink
		provinceDBMinForeignRanges = oldMinF
		provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = oldMinR6, oldMinF6
		provinceFetch = oldFetch
		provinceOnlineFetch = oldOnlineFetch
		provinceNow = oldNow
		provinceOnlineCacheTTL = oldMaxTtl
		setProvinceLastErr("")
		setProvinceLastWarn("")
		resetProvinceLastSource()
		invalidateProvinceDBCache()
		resetProvinceOnline()
	})
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = 1, 1
	resetProvinceOnline()
	setProvinceLastErr("")
	setProvinceLastWarn("")
	resetProvinceLastSource()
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
	provinceFetch = sampleProvinceFetch(t)
	st, err := refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("装样本离线库失败: %v", err)
	}
	if !st.Loaded || st.Count != 6 || st.ForeignCount != 1 || st.CountV6 != 6 || st.ForeignCountV6 != 2 {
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

	// IPv6 xdb 解析：广东两段相邻合并、境外两段相邻合并，中国|0 与 Reserved 跳过
	ranges6, built6, err := parseIP2RegionXDB6(sampleProvinceXDB6(t))
	if err != nil {
		t.Fatalf("解析 IPv6 样本 xdb 失败: %v", err)
	}
	if len(ranges6) != 6 {
		t.Fatalf("IPv6 应解析出 6 段，实际 %d: %+v", len(ranges6), ranges6)
	}
	if ranges6[4].prov != cnProvinceIndex["广东"] || ranges6[4].start != ip6("240e:1::") || ranges6[4].end != ip6("240e:2:ffff:ffff:ffff:ffff:ffff:ffff") {
		t.Fatalf("IPv6 广东段应合并为 240e:1:: - 240e:2:ffff:...: %+v", ranges6[4])
	}
	if ranges6[5].prov != provinceForeignIdx || ranges6[5].start != ip6("2606:4700::") || ranges6[5].end != ip6("2606:4701:ffff:ffff:ffff:ffff:ffff:ffff") {
		t.Fatalf("IPv6 境外段应合并为 2606:4700:: - 2606:4701:ffff:...: %+v", ranges6[5])
	}
	if built6.UTC().Year() != 2026 || built6.UTC().Month() != 12 {
		t.Fatalf("IPv6 built 时间不对: %v", built6)
	}
	// 把 v4 样本当 v6 解析、把 v6 样本当 v4 解析都应报错
	if _, _, err := parseIP2RegionXDB6(sampleProvinceXDB(t)); err == nil {
		t.Error("v4 xdb 不应被当成 IPv6 xdb")
	}
	if _, _, err := parseIP2RegionXDB(sampleProvinceXDB6(t)); err == nil {
		t.Error("v6 xdb 不应被当成 IPv4 xdb")
	}

	st := provinceDBStatusNow()
	if !st.Loaded || st.Count != 6 || st.ForeignCount != 1 || st.CountV6 != 6 || st.ForeignCountV6 != 2 ||
		st.UpdatedAt == "" || st.BuiltAt == "" || st.BuiltAtV6 == "" {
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
		// IPv6 离线表（IPv4-mapped 先 Unmap 走 v4 表，不查 v6 表）
		{"240e:1::5", "CN", "广东", true}, {"240e:2::5", "CN", "广东", true},
		{"2409::5", "CN", "北京", true}, {"2408::5", "CN", "香港", true}, {"2408:8::5", "CN", "澳门", true},
		{"2606:4700::1111", "FOREIGN", "", true}, {"2606:4701::5", "FOREIGN", "", true},
		{"2001:4860:4860::8888", "FOREIGN", "", true},
		{"2409:9::1", "", "", false}, {"fe80::1", "", "", false}, {"240e:3::1", "", "", false},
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
	overlap := encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{
			{start: ip4(1, 0, 0, 0), end: ip4(1, 0, 1, 255), prov: 0},
			{start: ip4(1, 0, 1, 0), end: ip4(1, 0, 2, 255), prov: 1},
		},
	})
	if _, err := decodeProvinceDB(overlap); err == nil {
		t.Error("重叠段应被拒绝")
	}
	badProv := encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{{start: 1, end: 2, prov: 250}},
	})
	if _, err := decodeProvinceDB(badProv); err == nil {
		t.Error("越界省份下标应被拒绝")
	}
	// FCPDB3 允许 254（境外下标），也允许 IPv6 段表为空（count6=0）
	foreign := encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{{start: 1, end: 2, prov: provinceForeignIdx}},
	})
	if c, err := decodeProvinceDB(foreign); err != nil || len(c.ranges4) != 1 || c.ranges4[0].prov != provinceForeignIdx || len(c.ranges6) != 0 {
		t.Fatalf("FCPDB3 应接受 254 境外下标与空 IPv6 表: %v %+v", err, c)
	}
	// IPv6 表校验：越界下标 / start>end / 重叠都应拒绝，境外 254 允许
	badV6Prov := encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{{start: 1, end: 2, prov: 0}},
		ranges6: []provinceRangeV6{{start: ip6("240e:1::"), end: ip6("240e:1::ffff"), prov: 250}},
	})
	if _, err := decodeProvinceDB(badV6Prov); err == nil {
		t.Error("IPv6 越界下标应被拒绝")
	}
	badV6Range := encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{{start: 1, end: 2, prov: 0}},
		ranges6: []provinceRangeV6{{start: ip6("240e:2::"), end: ip6("240e:1::"), prov: 0}},
	})
	if _, err := decodeProvinceDB(badV6Range); err == nil {
		t.Error("IPv6 start>end 应被拒绝")
	}
	v6Overlap := encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{{start: 1, end: 2, prov: 0}},
		ranges6: []provinceRangeV6{
			{start: ip6("240e:1::"), end: ip6("240e:1::ffff"), prov: 0},
			{start: ip6("240e:1::ffff"), end: ip6("240e:2::ffff"), prov: 1},
		},
	})
	if _, err := decodeProvinceDB(v6Overlap); err == nil {
		t.Error("IPv6 重叠段应被拒绝")
	}
	v6Foreign := encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{{start: 1, end: 2, prov: 0}},
		ranges6: []provinceRangeV6{{start: ip6("2606:4700::"), end: ip6("2606:4700::ffff"), prov: provinceForeignIdx}},
	})
	if c, err := decodeProvinceDB(v6Foreign); err != nil || len(c.ranges6) != 1 || c.ranges6[0].prov != provinceForeignIdx {
		t.Fatalf("FCPDB3 IPv6 应接受 254 境外下标: %v %+v", err, c)
	}
	// 旧 FCPDB2 魔数：允许 254，无 IPv6 表（ranges6 为空）
	legacyCN := encodeProvinceDBLegacy(provinceDBMagicV2, time.Now(), time.Now(), []provinceRange{{start: 1, end: 2, prov: 3}})
	if c, err := decodeProvinceDB(legacyCN); err != nil || len(c.ranges4) != 1 || c.ranges4[0].prov != 3 || len(c.ranges6) != 0 {
		t.Fatalf("旧 FCPDB2 应兼容解码: %v %+v", err, c)
	}
	legacyForeign := encodeProvinceDBLegacy(provinceDBMagicV2, time.Now(), time.Now(), []provinceRange{{start: 1, end: 2, prov: provinceForeignIdx}})
	if c, err := decodeProvinceDB(legacyForeign); err != nil || len(c.ranges4) != 1 || c.ranges4[0].prov != provinceForeignIdx {
		t.Fatalf("旧 FCPDB2 应接受 254 境外下标: %v %+v", err, c)
	}
	// 旧 FCPDB1 魔数只允许 0..33：CN 段能读，含 254 的旧库拒绝
	legacy1CN := encodeProvinceDBLegacy(provinceDBMagicLegacy, time.Now(), time.Now(), []provinceRange{{start: 1, end: 2, prov: 3}})
	if c, err := decodeProvinceDB(legacy1CN); err != nil || len(c.ranges4) != 1 || c.ranges4[0].prov != 3 {
		t.Fatalf("旧 FCPDB1 应兼容解码: %v %+v", err, c)
	}
	legacy1Foreign := encodeProvinceDBLegacy(provinceDBMagicLegacy, time.Now(), time.Now(), []provinceRange{{start: 1, end: 2, prov: provinceForeignIdx}})
	if _, err := decodeProvinceDB(legacy1Foreign); err == nil {
		t.Error("旧 FCPDB1 不应接受 254 下标")
	}
	// 未知魔数拒绝
	badMagic := append([]byte(nil), legacyCN...)
	copy(badMagic, "FCPDB9\n")
	if _, err := decodeProvinceDB(badMagic); err == nil {
		t.Error("未知魔数应被拒绝")
	}
}

// ---- 手动刷新：坏数据保留旧文件、防骤降、多源回退、IPv6 部分更新 ----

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
	if st := provinceDBStatusNow(); !st.Loaded || st.LastError == "" || st.Count != 6 || st.CountV6 != 6 {
		t.Fatalf("失败后旧库（含 IPv6）仍应可用并记录 last_error: %+v", st)
	}
	if cur := provinceDBCurrent(); !cur.loaded || len(cur.ranges) != 6 || len(cur.rangesV6) != 6 {
		t.Fatalf("旧库应继续加载: %+v", cur)
	}

	// 2) 覆盖省份过少（阈值调回 30 个省份）→ 拒绝
	provinceDBMinProvinces, provinceDBMinRanges = 30, 1
	provinceFetch = sampleProvinceFetch(t)
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "省份过少") {
		t.Fatalf("省份过少应被拒绝，实际 %v", err)
	}
	provinceDBMinProvinces = 1

	// 2b) 境外段过少 → IPv4 拒绝（防止上游只给中国段把境外门控弄失效）
	provinceDBMinForeignRanges = 2
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "境外段过少") {
		t.Fatalf("境外段过少应被拒绝，实际 %v", err)
	}
	provinceDBMinForeignRanges = 1

	// 2c) IPv6 境外段过少：IPv4 成功 + IPv6 被拒 → 刷新成功但带 warning，
	// 旧 IPv6 段表原样沿用（绝不覆盖成空表）
	provinceDBMinForeignRangesV6 = 3
	st, err := refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("IPv6 阈值拒绝时 IPv4 成功应部分刷新成功: %v", err)
	}
	if !strings.Contains(st.Warning, "IPv6 更新失败，沿用旧 IPv6 段表") {
		t.Fatalf("应带沿用旧 IPv6 表的 warning: %+v", st)
	}
	if st.Count != 6 || st.CountV6 != 6 || st.ForeignCountV6 != 2 {
		t.Fatalf("旧 IPv6 段表应完整保留: %+v", st)
	}
	if cur := provinceDBCurrent(); len(cur.rangesV6) != 6 || cur.rangesV6[4].prov != cnProvinceIndex["广东"] {
		t.Fatalf("旧 IPv6 段表内容不对: %+v", cur.rangesV6)
	}
	provinceDBMinForeignRangesV6 = 1

	// 2d) IPv6 拉取失败（网络错）但 IPv4 成功 → 成功 + warning + 保留旧 IPv6
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		if strings.Contains(src, "_v6") {
			return nil, fmt.Errorf("boom")
		}
		return sampleProvinceXDB(t), nil
	}
	st, err = refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("IPv6 网络失败时 IPv4 成功应部分刷新成功: %v", err)
	}
	if !strings.Contains(st.Warning, "沿用旧 IPv6 段表") || st.CountV6 != 6 || st.Count != 6 {
		t.Fatalf("IPv6 失败应保留旧 IPv6 表并给 warning: %+v", st)
	}
	// 完全成功后 warning 应清空
	provinceFetch = sampleProvinceFetch(t)
	st, err = refreshProvinceDB(context.Background())
	if err != nil || st.Warning != "" || st.CountV6 != 6 || st.Count != 6 {
		t.Fatalf("全量成功后应清空 warning: %v %+v", err, st)
	}

	// 2e) 旧库是 FCPDB2（无 IPv6 表）且 IPv6 拉取失败 → 成功，IPv6 表为空（
	// IPv6 暂走在线复核）并带 warning
	legacy2 := encodeProvinceDBLegacy(provinceDBMagicV2, time.Now(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), []provinceRange{
		{start: ip4(1, 0, 0, 0), end: ip4(1, 0, 0, 255), prov: 0},
		{start: ip4(2, 0, 0, 0), end: ip4(2, 0, 0, 255), prov: 1},
	})
	if err := os.WriteFile(provinceDBPath(), legacy2, 0600); err != nil {
		t.Fatal(err)
	}
	bumpModTime(t, provinceDBPath())
	if cur := provinceDBCurrent(); !cur.loaded || len(cur.rangesV6) != 0 {
		t.Fatalf("旧 FCPDB2 应能加载且无 IPv6 表: %+v", cur)
	}
	if _, _, ok := lookupProvinceOffline(mustAddr(t, "1.0.0.5")); !ok {
		t.Fatal("旧 FCPDB2 的 IPv4 应仍可离线命中")
	}
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		if strings.Contains(src, "_v6") {
			return nil, fmt.Errorf("boom")
		}
		return sampleProvinceXDB(t), nil
	}
	st, err = refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("旧 FCPDB2 + IPv6 失败应成功: %v", err)
	}
	if !strings.Contains(st.Warning, "IPv6 暂走在线复核") || st.CountV6 != 0 || st.Count != 6 {
		t.Fatalf("无旧 IPv6 表时应退化为空表并 warning: %+v", st)
	}
	if cur := provinceDBCurrent(); len(cur.rangesV6) != 0 {
		t.Fatalf("写入后 IPv6 表应为空: %d", len(cur.rangesV6))
	}

	// 3) 段数骤降（新 < 旧 70%）→ IPv4 拒绝，保留旧库（含旧 IPv6）
	installSampleDB(t)
	bigRanges := make([]provinceRange, 0, 10)
	for i := uint32(0); i < 10; i++ {
		bigRanges = append(bigRanges, provinceRange{start: 100 + i*2, end: 101 + i*2, prov: 0})
	}
	if err := os.WriteFile(provinceDBPath(), encodeProvinceDB(provinceDBContent{
		updated: time.Now(), built4: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), ranges4: bigRanges,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	bumpModTime(t, provinceDBPath())
	if cur := provinceDBCurrent(); !cur.loaded || len(cur.ranges) != 10 {
		t.Fatalf("自定义旧库应加载: %+v", cur)
	}
	provinceFetch = sampleProvinceFetch(t)
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "明显变少") {
		t.Fatalf("段数骤降应被拒绝，实际 %v", err)
	}
	if cur := provinceDBCurrent(); len(cur.ranges) != 10 {
		t.Fatalf("骤降被拒后应保留旧库 10 段，实际 %d", len(cur.ranges))
	}

	// 4) 多源回退：IPv4 / IPv6 第一个源失败，第二个源成功
	v4Calls, v6Calls := 0, 0
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		if strings.Contains(src, "_v6") {
			v6Calls++
			if v6Calls == 1 {
				return nil, fmt.Errorf("boom")
			}
			return sampleProvinceXDB6(t), nil
		}
		v4Calls++
		if v4Calls == 1 {
			return nil, fmt.Errorf("boom")
		}
		return sampleProvinceXDB(t), nil
	}
	// 旧库 10 段 → 样本 6 段 会被骤降校验拒绝；第一源失败/数据被拒后会
	// 继续试下一个源，全部失败后报错，旧库保留。
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "明显变少") {
		t.Fatalf("应报骤降: %v", err)
	}
	if v4Calls != len(provinceDBSources) {
		t.Fatalf("被拒后应继续尝试后续 IPv4 源，实际 v4Calls=%d", v4Calls)
	}
	if v6Calls != 0 {
		t.Fatalf("IPv4 未通过时不应再拉 IPv6，实际 v6Calls=%d", v6Calls)
	}
	// 清掉旧库后再试多源回退
	_ = os.Remove(provinceDBPath())
	invalidateProvinceDBCache()
	v4Calls, v6Calls = 0, 0
	st, err = refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("多源回退应成功: %v", err)
	}
	if v4Calls != 2 || v6Calls != 2 || !st.Loaded || st.Count != 6 || st.CountV6 != 6 || st.Warning != "" {
		t.Fatalf("应第二源成功且 IPv4 6 段 / IPv6 6 段: v4Calls=%d v6Calls=%d st=%+v", v4Calls, v6Calls, st)
	}
}

// ---- 在线兜底：异步缓存、fail-open、跳过私网、港澳台、TTL、去重 ----

func TestProvinceOnlineFallbackAndCache(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	oldAllowAPI := provinceOnlineAllowHTTPIPAPI
	provinceOnlineAllowHTTPIPAPI = false
	t.Cleanup(func() { provinceOnlineAllowHTTPIPAPI = oldAllowAPI })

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
		case strings.Contains(u, "ipwho.is/240e:3::1"):
			mu.Lock()
			whoCalls++
			mu.Unlock()
			return []byte(`{"success":true,"country_code":"CN","region":"浙江省"}`), nil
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

	// IPv6 离线命中：允许省份放行，非允许省份与境外直接踢（不触发在线查询）
	if kick, _ := provinceVerdict("240e:1::5", []string{"广东"}); kick {
		t.Fatal("广东 IPv6 在允许列表里不应踢")
	}
	if kick, _ := provinceVerdict("240e:2::5", []string{"广东"}); kick {
		t.Fatal("合并后的广东 IPv6 段不应踢")
	}
	if kick, reason := provinceVerdict("2409::5", []string{"广东"}); !kick || !strings.Contains(reason, "北京") {
		t.Fatalf("北京 IPv6 不允许应踢: %v %q", kick, reason)
	}
	if kick, _ := provinceVerdict("2408::5", []string{"香港"}); kick {
		t.Fatal("香港 IPv6 勾选香港应放行")
	}
	mu.Lock()
	whoBeforeV6, apiBeforeV6 := whoCalls, apiCalls
	mu.Unlock()
	if kick, reason := provinceVerdict("2001:4860:4860::8888", []string{"广东"}); !kick || reason != "FOREIGN" {
		t.Fatalf("境外 IPv6 应离线直接踢: %v %q", kick, reason)
	}
	if kick, _ := provinceVerdict("2606:4700::1111", cnProvinces); !kick {
		t.Fatal("境外 IPv6 就算勾满 34 省也应踢")
	}
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if whoCalls != whoBeforeV6 || apiCalls != apiBeforeV6 {
		t.Fatalf("IPv6 离线 FOREIGN 不应触发在线查询: who %d→%d api %d→%d", whoBeforeV6, whoCalls, apiBeforeV6, apiCalls)
	}
	mu.Unlock()

	// IPv6 离线未命中：首轮放行 + 异步在线查询，缓存后按结果判定
	if kick, _ := provinceVerdict("240e:3::1", []string{"广东"}); kick {
		t.Fatal("IPv6 离线未命中首轮应放行（异步查询）")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("240e:3::1", clock); return hit })
	if kick, reason := provinceVerdict("240e:3::1", []string{"广东"}); !kick || !strings.Contains(reason, "浙江") {
		t.Fatalf("在线查出浙江、允许广东应踢: %v %q", kick, reason)
	}
	if kick, _ := provinceVerdict("240e:3::1", []string{"浙江"}); kick {
		t.Fatal("在线查出浙江、允许浙江应放行")
	}

	// 跳过不判定：无效 / 回环 / 私网 / 链路本地 / 未指定 / 组播 / IPv6 本地，且不发起在线查询
	skipIPs := []string{"", "not-an-ip", "127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.9",
		"169.254.1.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd12::1"}
	mu.Lock()
	whoBeforeSkip, apiBeforeSkip := whoCalls, apiCalls
	mu.Unlock()
	for _, ip := range skipIPs {
		if kick, _ := provinceVerdict(ip, []string{"广东"}); kick {
			t.Errorf("跳过 IP %q 不应踢", ip)
		}
	}
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if whoCalls != whoBeforeSkip || apiCalls != apiBeforeSkip {
		t.Fatalf("跳过 IP 不应触发在线查询: who %d→%d api %d→%d", whoBeforeSkip, whoCalls, apiBeforeSkip, apiCalls)
	}
	mu.Unlock()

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

	// 6.6.6.6：第一个源 ipwho.is 返回 success=false → 默认关闭的 ip-api.com 不请求，
	// 在线复核失败按 fail-open 放行（不把客户端公网 IP 明文发给 http 源）。
	mu.Lock()
	apiBefore66, whoBefore66 := apiCalls, whoCalls
	mu.Unlock()
	if kick, _ := provinceVerdict("6.6.6.6", []string{"广东"}); kick {
		t.Fatal("未命中首轮应放行")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("6.6.6.6", clock); return hit })
	if kick, _ := provinceVerdict("6.6.6.6", []string{"北京"}); kick {
		t.Fatal("默认不启用 ip-api.com：ipwho 无结果应 fail-open 放行")
	}
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if apiCalls != apiBefore66 {
		t.Fatalf("默认不应请求明文 http://ip-api.com: apiCalls %d → %d", apiBefore66, apiCalls)
	}
	if whoCalls != whoBefore66+1 {
		t.Fatalf("默认应只请求一次 https ipwho.is: whoCalls %d → %d", whoBefore66, whoCalls)
	}
	mu.Unlock()
	// 显式开启 FANOUT_PROVINCE_ALLOW_HTTP_IPAPI 后，ipwho 失败才由 ip-api.com 兜底。
	provinceOnlineAllowHTTPIPAPI = true
	resetProvinceOnline()
	clock = clock.Add(time.Minute)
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
	mu.Lock()
	if apiCalls != apiBefore66+1 {
		mu.Unlock()
		t.Fatalf("显式开启后应请求 ip-api 兜底一次: apiCalls=%d", apiCalls)
	}
	mu.Unlock()
	provinceOnlineAllowHTTPIPAPI = false
	resetProvinceOnline()

	// 在线失败：fail-open 放行，失败缓存 5 分钟（期间不重复查），过期后再查
	mu.Lock()
	whoBeforeFail := whoCalls
	mu.Unlock()
	if kick, _ := provinceVerdict("8.8.4.4", []string{"广东"}); kick {
		t.Fatal("未命中首轮应放行")
	}
	waitProvinceCond(t, func() bool { _, hit := onlineCacheGet("8.8.4.4", clock); return hit })
	if kick, _ := provinceVerdict("8.8.4.4", []string{"广东"}); kick {
		t.Fatal("在线失败应放行（fail-open）")
	}
	if kick, _ := provinceVerdict("8.8.4.4", []string{"北京"}); kick {
		t.Fatal("在线失败不论允许列表都应放行（fail-open）")
	}
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	if whoCalls != whoBeforeFail+1 {
		mu.Unlock()
		t.Fatalf("失败缓存 5 分钟内不应重复查询: whoCalls %d → %d", whoBeforeFail, whoCalls)
	}
	mu.Unlock()
	clock = clock.Add(6 * time.Minute)
	if kick, _ := provinceVerdict("8.8.4.4", []string{"广东"}); kick {
		t.Fatal("失败缓存过期后这一轮仍放行")
	}
	waitProvinceCond(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return whoCalls > whoBeforeFail+1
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
		{ID: "h", Node: "vless-1", SourceIP: "5.0.0.1"},              // 离线 FOREIGN → 直接踢
		{ID: "i", Node: "vless-1", SourceIP: "240e:1::5"},            // IPv6 广东 → 放行
		{ID: "j", Node: "vless-1", SourceIP: "2409::5"},              // IPv6 北京 → 不勾就踢
		{ID: "k", Node: "vless-1", SourceIP: "2001:4860:4860::8888"}, // IPv6 FOREIGN → 直接踢
		{ID: "l", Node: "vless-1", SourceIP: "240e::1"},              // IPv6 未命中 → 本轮放行
	}
	kick := provinceLimitKicks(conns, map[string][]string{"vless-1": {"广东"}})
	if strings.Join(kick, ",") != "b,g,h,j,k" {
		t.Fatalf("应只踢 b（北京）、g（香港）、h（境外）、j（IPv6 北京）、k（IPv6 境外），实际 %v", kick)
	}
	if kick := provinceLimitKicks(conns, map[string][]string{"vless-1": {"广东", "北京", "香港"}}); strings.Join(kick, ",") != "h,k" {
		t.Fatalf("境外段不在允许省份里，应只踢 h、k: %v", kick)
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
	oldMinR6, oldMinF6 := provinceDBMinRangesV6, provinceDBMinForeignRangesV6
	oldFetch := provinceFetch
	oldOnlineFetch := provinceOnlineFetch
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = 1, 1
	provinceFetch = sampleProvinceFetch(t)
	provinceOnlineFetch = func(ctx context.Context, u string) ([]byte, error) {
		return []byte(`{"success":false}`), nil
	}
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces = oldMinR, oldMinP
		provinceDBMinForeignRanges = oldMinF
		provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = oldMinR6, oldMinF6
		provinceFetch = oldFetch
		provinceOnlineFetch = oldOnlineFetch
		setProvinceLastWarn("")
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
	if db["loaded"] != true || db["count"].(float64) != 6 || db["foreign_count"].(float64) != 1 ||
		db["count_v6"].(float64) != 6 || db["foreign_count_v6"].(float64) != 2 {
		t.Fatalf("刷新后 province_db 不对: %+v", db)
	}
	// 刷新离线库：坏数据 400 且保留旧库
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) { return []byte("bad"), nil }
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces/refresh", `{}`)
	if code != 400 || out["error"] == nil {
		t.Fatalf("坏数据刷新应 400: %d %+v", code, out)
	}
	if st := provinceDBStatusNow(); !st.Loaded || st.Count != 6 || st.CountV6 != 6 {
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
		Users: map[string]*userLimitEntry{},
		Nodes: map[string]int{},
		// 手改过的写法也要规范化：广东省/guangdong → 广东，火星丢弃，
		// 按固定顺序排序（与 Go cleanProvinceNames 同口径）。
		NodeProvinces: map[string][]string{"vless-1.json": {"广东省", "guangdong", "火星", "北京"}},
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
	if strings.Contains(s, "广东省") || strings.Contains(s, "guangdong") || strings.Contains(s, "火星") ||
		strings.Index(s, `"北京"`) > strings.Index(s, `"广东"`) {
		t.Errorf("python 应规范化省份名（去重/别名/后缀/排序/丢未知）: %s", s)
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
	oldMinR6, oldMinF6 := provinceDBMinRangesV6, provinceDBMinForeignRangesV6
	oldFetch := provinceFetch
	oldOnlineFetch := provinceOnlineFetch
	oldReload := singboxReloadCall
	reloadCalls := 0
	singboxReloadCall = func() error { reloadCalls++; return nil }
	provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = 1, 1, 1
	provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = 1, 1
	provinceFetch = sampleProvinceFetch(t)
	provinceOnlineFetch = func(ctx context.Context, u string) ([]byte, error) {
		return []byte(`{"success":false}`), nil
	}
	t.Cleanup(func() {
		provinceDBMinRanges, provinceDBMinProvinces, provinceDBMinForeignRanges = oldMinR, oldMinP, oldMinF
		provinceDBMinRangesV6, provinceDBMinForeignRangesV6 = oldMinR6, oldMinF6
		provinceFetch = oldFetch
		provinceOnlineFetch = oldOnlineFetch
		singboxReloadCall = oldReload
		setProvinceLastWarn("")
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
	if reloadCalls == 0 {
		t.Fatal("离线库首次生效（门控字段新增）应触发 reload")
	}
	// 回归：00-limiter.json 内容未变（文件路径字符串相同，changed==false）时，
	// 只更新 cn_province_db.bin 也必须 reload，否则内核继续用旧库。
	reloadCalls = 0
	mark := fake.snapshot()
	if _, err := refreshProvinceDB(context.Background()); err != nil {
		t.Fatalf("第二次刷新离线库失败: %v", err)
	}
	if reloadCalls != 1 {
		t.Fatalf("00-limiter.json 内容未变时刷新离线库也必须 reload（实际 %d 次）", reloadCalls)
	}
	if !fake.hasSince(mark, lp.Bin+" check") {
		t.Error("强制重载前仍应跑 sing-box check")
	}
	// 重载失败透传：check 失败导致 syncLimiterAndReload 报错时，刷新本身
	// 仍成功（文件已更新），但 status.warning 要带上重载失败原因。
	fake.fail = []string{lp.Bin + " check"}
	reloadCalls = 0
	st2, err := refreshProvinceDB(context.Background())
	fake.fail = nil
	if err != nil {
		t.Fatalf("重载失败不应把已更新的文件判成刷新失败: %v", err)
	}
	if reloadCalls != 0 {
		t.Fatalf("check 失败时不应 reload（实际 %d 次）", reloadCalls)
	}
	if !strings.Contains(st2.Warning, "离线库已更新，但重载内核失败") {
		t.Fatalf("warning 应透传重载失败: %+v", st2)
	}
	if !strings.Contains(getProvinceLastWarn(), "重载内核失败") {
		t.Fatalf("provinceLastWarn 应保留重载失败信息: %q", getProvinceLastWarn())
	}
}

// 下载源清单体检：URL 指向正确文件名、无重复、域名数量足够（多备几个不同
// 域名/线路的镜像）。
func TestProvinceDBSourcesSanity(t *testing.T) {
	check := func(name string, list []string, wantFile string, minHosts int) {
		seen := map[string]bool{}
		hosts := map[string]bool{}
		for _, raw := range list {
			if !strings.HasSuffix(raw, "/"+wantFile) {
				t.Errorf("%s 源 %q 不是 %s", name, raw, wantFile)
			}
			if seen[raw] {
				t.Errorf("%s 源 %q 重复", name, raw)
			}
			seen[raw] = true
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" || u.Scheme != "https" {
				t.Errorf("%s 源 %q 必须是 https:// 且域名有效", name, raw)
				continue
			}
			hosts[u.Host] = true
		}
		if len(hosts) < minHosts {
			t.Errorf("%s 源只有 %d 个不同域名，至少需要 %d 个", name, len(hosts), minHosts)
		}
	}
	check("IPv4", provinceDBSources, "ip2region_v4.xdb", 8)
	check("IPv6", provinceDBSourcesV6, "ip2region_v6.xdb", 6)
}

// 畸形/截断输入：解析与解码只返回 error，绝不 panic。覆盖 endPtr == len-1、
// startPtr == len-2、超大 dptr、dlen=0、截断、非法 ip_version 等。
func TestProvinceDBMalformedInputsNoPanic(t *testing.T) {
	v4 := sampleProvinceXDB(t)
	idxOff4 := int(binary.LittleEndian.Uint32(v4[8:12]))
	v6 := sampleProvinceXDB6(t)
	idxOff6 := int(binary.LittleEndian.Uint32(v6[8:12]))
	mut4 := func(f func(b []byte)) []byte {
		b := append([]byte(nil), v4...)
		f(b)
		return b
	}
	mut6 := func(f func(b []byte)) []byte {
		b := append([]byte(nil), v6...)
		f(b)
		return b
	}
	cases4 := []struct {
		name string
		blob []byte
	}{
		{"v4 endPtr=len-1", mut4(func(b []byte) {
			// startPtr 与 endPtr 差 14（段大小），count=2，最后一段从 len-1 开始
			binary.LittleEndian.PutUint32(b[12:16], uint32(len(b)-1))
			binary.LittleEndian.PutUint32(b[8:12], uint32(len(b)-15))
		})},
		{"v4 startPtr=len-2", mut4(func(b []byte) {
			binary.LittleEndian.PutUint32(b[8:12], uint32(len(b)-2))
			binary.LittleEndian.PutUint32(b[12:16], uint32(len(b)-1))
		})},
		{"v4 dptr huge", mut4(func(b []byte) { binary.LittleEndian.PutUint32(b[idxOff4+10:], 0xfffffff0) })},
		{"v4 dlen zero", mut4(func(b []byte) { binary.LittleEndian.PutUint16(b[idxOff4+8:], 0) })},
		{"v4 endPtr wrap", mut4(func(b []byte) { binary.LittleEndian.PutUint32(b[12:16], 0xffffffff) })},
		{"v4 startPtr zero", mut4(func(b []byte) { binary.LittleEndian.PutUint32(b[8:12], 0) })},
		{"v4 startPtr huge", mut4(func(b []byte) { binary.LittleEndian.PutUint32(b[8:12], 0xffffffff) })},
		{"v4 truncated last byte", v4[:len(v4)-1]},
		{"v4 truncated half", v4[:len(v4)/2]},
		{"v4 empty", []byte{}},
		{"v4 ip_version 6", mut4(func(b []byte) { binary.LittleEndian.PutUint16(b[16:18], 6) })},
		{"v4 ip_version 5", mut4(func(b []byte) { binary.LittleEndian.PutUint16(b[16:18], 5) })},
		{"v4 version 9", mut4(func(b []byte) { binary.LittleEndian.PutUint16(b[0:2], 9) })},
	}
	for _, c := range cases4 {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: parseIP2RegionXDB 不应 panic: %v", c.name, r)
				}
			}()
			if r, _, err := parseIP2RegionXDB(c.blob); err == nil {
				t.Errorf("%s: 应返回 error，实际 ranges=%d", c.name, len(r))
			}
		}()
	}
	cases6 := []struct {
		name string
		blob []byte
	}{
		{"v6 endPtr=len-1", mut6(func(b []byte) {
			// 差 38（段大小），count=2，最后一段从 len-1 开始
			binary.LittleEndian.PutUint32(b[12:16], uint32(len(b)-1))
			binary.LittleEndian.PutUint32(b[8:12], uint32(len(b)-39))
		})},
		{"v6 startPtr=len-2", mut6(func(b []byte) {
			binary.LittleEndian.PutUint32(b[8:12], uint32(len(b)-2))
			binary.LittleEndian.PutUint32(b[12:16], uint32(len(b)-1))
		})},
		{"v6 dptr huge", mut6(func(b []byte) { binary.LittleEndian.PutUint32(b[idxOff6+34:], 0xfffffff0) })},
		{"v6 dlen zero", mut6(func(b []byte) { binary.LittleEndian.PutUint16(b[idxOff6+32:], 0) })},
		{"v6 endPtr wrap", mut6(func(b []byte) { binary.LittleEndian.PutUint32(b[12:16], 0xffffffff) })},
		{"v6 startPtr huge", mut6(func(b []byte) { binary.LittleEndian.PutUint32(b[8:12], 0xffffffff) })},
		{"v6 truncated last byte", v6[:len(v6)-1]},
		{"v6 truncated half", v6[:len(v6)/2]},
		{"v6 empty", []byte{}},
		{"v6 ip_version 4", mut6(func(b []byte) { binary.LittleEndian.PutUint16(b[16:18], 4) })},
		{"v6 ip_version 0", mut6(func(b []byte) { binary.LittleEndian.PutUint16(b[16:18], 0) })},
		{"v6 version 9", mut6(func(b []byte) { binary.LittleEndian.PutUint16(b[0:2], 9) })},
	}
	for _, c := range cases6 {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: parseIP2RegionXDB6 不应 panic: %v", c.name, r)
				}
			}()
			if r, _, err := parseIP2RegionXDB6(c.blob); err == nil {
				t.Errorf("%s: 应返回 error，实际 ranges=%d", c.name, len(r))
			}
		}()
	}
	// 索引尾部附近的每一种截断长度都只能报错/返回，不能 panic。
	for n := len(v4) - 30; n <= len(v4); n++ {
		if n < 0 {
			continue
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("v4 截断到 %d 不应 panic: %v", n, r)
				}
			}()
			_, _, _ = parseIP2RegionXDB(v4[:n])
		}()
	}
	for n := len(v6) - 50; n <= len(v6); n++ {
		if n < 0 {
			continue
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("v6 截断到 %d 不应 panic: %v", n, r)
				}
			}()
			_, _, _ = parseIP2RegionXDB6(v6[:n])
		}()
	}

	// 离线库解码：任意截断/计数异常只能报错，不能 panic。
	base := encodeProvinceDB(provinceDBContent{updated: time.Now(), built4: time.Now(),
		ranges4: []provinceRange{{start: 1, end: 2, prov: 0}},
		ranges6: []provinceRangeV6{{start: ip6("240e::"), end: ip6("240e::ffff"), prov: 0}}})
	for n := 0; n <= len(base); n++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("decodeProvinceDB 截断到 %d 不应 panic: %v", n, r)
				}
			}()
			_, _ = decodeProvinceDB(base[:n])
		}()
	}
	dbCases := []struct {
		name string
		blob []byte
	}{
		{"db count4 zero", func() []byte { b := append([]byte(nil), base...); binary.BigEndian.PutUint32(b[31:35], 0); return b }()},
		{"db count4 huge", func() []byte {
			b := append([]byte(nil), base...)
			binary.BigEndian.PutUint32(b[31:35], 0xffffffff)
			return b
		}()},
		{"db count6 huge", func() []byte {
			b := append([]byte(nil), base...)
			binary.BigEndian.PutUint32(b[35:39], 0xffffffff)
			return b
		}()},
		{"db count4 over max", func() []byte {
			b := append([]byte(nil), base...)
			binary.BigEndian.PutUint32(b[31:35], provinceDBMaxCount+1)
			return b
		}()},
	}
	for _, c := range dbCases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: decodeProvinceDB 不应 panic: %v", c.name, r)
				}
			}()
			if _, err := decodeProvinceDB(c.blob); err == nil {
				t.Errorf("%s: 应返回 error", c.name)
			}
		}()
	}
}

// built 防回滚：IPv4 新库旧超过 1 天→拒绝替换、旧文件不动；IPv6 回滚→
// 保留旧 IPv6 段表并记 warning，不清楚掉旧表。
func TestProvinceDBRollbackRejected(t *testing.T) {
	setupProvinceTest(t)
	newer := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	writeOld := func(built4, built6 time.Time) {
		t.Helper()
		blob := encodeProvinceDB(provinceDBContent{updated: newer, built4: built4, built6: built6,
			ranges4: []provinceRange{{start: ip4(1, 0, 0, 0), end: ip4(1, 0, 0, 255), prov: 0}},
			ranges6: []provinceRangeV6{{start: ip6("240e:1::"), end: ip6("240e:1::ffff"), prov: 0}}})
		if err := os.WriteFile(provinceDBPath(), blob, 0600); err != nil {
			t.Fatal(err)
		}
		bumpModTime(t, provinceDBPath())
		if cur := provinceDBCurrent(); !cur.loaded || len(cur.ranges) != 1 || len(cur.rangesV6) != 1 {
			t.Fatalf("旧库应加载: %+v", cur)
		}
	}
	provinceFetch = sampleProvinceFetch(t)

	// IPv4 回滚：旧库 built4 = 2026-12-25，样本 built4 = 2026-12-22，早超过 1 天。
	writeOld(newer, newer)
	before, err := os.ReadFile(provinceDBPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := refreshProvinceDB(context.Background()); err == nil || !strings.Contains(err.Error(), "回滚") {
		t.Fatalf("IPv4 回滚应被拒绝，实际 %v", err)
	}
	after, _ := os.ReadFile(provinceDBPath())
	if !bytes.Equal(before, after) {
		t.Fatal("回滚被拒后旧库文件不应改动")
	}
	if cur := provinceDBCurrent(); len(cur.ranges) != 1 || len(cur.rangesV6) != 1 {
		t.Fatalf("旧库应保留: %+v", cur)
	}

	// IPv6 回滚：旧库 v4 较旧（接受样本 12-22），旧库 v6 较新（样本 12-17 回滚）→
	// 刷新成功，IPv4 更新，IPv6 保留旧表并记 warning。
	writeOld(time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC), newer)
	st, err := refreshProvinceDB(context.Background())
	if err != nil {
		t.Fatalf("仅 IPv6 回滚应部分刷新成功: %v", err)
	}
	if !strings.Contains(st.Warning, "回滚") || !strings.Contains(st.Warning, "沿用旧 IPv6 段表") {
		t.Fatalf("IPv6 回滚应记 warning 并沿用旧表: %+v", st)
	}
	if st.Count != 6 || st.CountV6 != 1 || st.ForeignCountV6 != 0 {
		t.Fatalf("IPv4 应更新为样本 6 段、IPv6 应保留旧 1 段: %+v", st)
	}
	if cur := provinceDBCurrent(); len(cur.rangesV6) != 1 || compareIP16(cur.rangesV6[0].start, ip6("240e:1::")) != 0 {
		t.Fatalf("旧 IPv6 表应原样保留: %+v", cur.rangesV6)
	}
	if st.SourceV4 == "" || st.SourceV6 != "" {
		t.Fatalf("来源记录不对: %+v", st)
	}
}

// 下载源强制 https：非 https 源不进入 fetch，明确报错。
func TestProvinceDBSourcesHTTPSOnlyRejected(t *testing.T) {
	setupProvinceTest(t)
	oldSources4, oldSources6 := provinceDBSources, provinceDBSourcesV6
	oldFetch := provinceFetch
	oldAllowAPI := provinceOnlineAllowHTTPIPAPI
	t.Cleanup(func() {
		provinceDBSources, provinceDBSourcesV6 = oldSources4, oldSources6
		provinceFetch = oldFetch
		provinceOnlineAllowHTTPIPAPI = oldAllowAPI
	})
	called := 0
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		called++
		return nil, fmt.Errorf("不应被调用")
	}
	provinceDBSources = []string{"http://example.com/ip2region_v4.xdb"}
	provinceDBSourcesV6 = []string{"http://example.com/ip2region_v6.xdb"}
	if _, _, _, err := fetchProvinceRangesV4(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("非 HTTPS IPv4 源应被拒绝，实际 %v", err)
	}
	if _, _, _, err := fetchProvinceRangesV6(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("非 HTTPS IPv6 源应被拒绝，实际 %v", err)
	}
	if called != 0 {
		t.Fatalf("非 HTTPS 源不应进入 fetch（called=%d）", called)
	}
	if _, err := defaultProvinceFetch(context.Background(), "http://example.com/x.xdb"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("defaultProvinceFetch 应拒绝非 HTTPS: %v", err)
	}
	provinceOnlineAllowHTTPIPAPI = false
	if _, err := defaultProvinceOnlineFetch(context.Background(), "http://ip-api.com/json/1.1.1.1"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("默认应拒绝明文 ip-api: %v", err)
	}
	// http:// 但目标不是 ip-api 的也不允（即使开了开关）。
	provinceOnlineAllowHTTPIPAPI = true
	if _, err := defaultProvinceOnlineFetch(context.Background(), "http://example.com/geo"); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("开启开关也只应放行 ip-api.com: %v", err)
	}
}

// 成功刷新后状态记录来源域名（source_v4 / source_v6）。
func TestProvinceDBSourceStatus(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	st := provinceDBStatusNow()
	if st.SourceV4 != "raw.githubusercontent.com" || st.SourceV6 != "raw.githubusercontent.com" {
		t.Fatalf("应记录首选源域名: %+v", st)
	}
	_, out := callAPI(t, newAdminMux(), http.MethodGet, "/api/nodes", "")
	db, _ := out["province_db"].(map[string]any)
	if db["source_v4"] != "raw.githubusercontent.com" || db["source_v6"] != "raw.githubusercontent.com" {
		t.Fatalf("/api/nodes 的 province_db 应含来源域名: %+v", db)
	}
}

// 纯离线模式：离线库未命中时不调用在线接口（不向 ipwho.is 等外发），
// 直接 fail-open 放行；离线命中的判定照旧。
func TestProvinceOfflineOnlySkipsOnlineLookup(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	oldOnlineFetch := provinceOnlineFetch
	var onlineCalls atomic.Int32
	provinceOnlineFetch = func(ctx context.Context, u string) ([]byte, error) {
		onlineCalls.Add(1)
		return []byte(`{"success":true,"country_code":"CN","region":"浙江省"}`), nil
	}
	t.Cleanup(func() { provinceOnlineFetch = oldOnlineFetch })
	st := &userLimitStore{Users: map[string]*userLimitEntry{}, Nodes: map[string]int{},
		NodeProvinces: map[string][]string{}, ProvinceOfflineOnly: true}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	// 离线未命中（样本库里没有 9.9.9.10）：不查在线、不入队、直接放行
	if kick, _ := provinceVerdict("9.9.9.10", []string{"广东"}); kick {
		t.Fatal("纯离线模式离线未命中应直接放行")
	}
	if kick, _ := provinceVerdict("9.9.9.10", []string{"广东"}); kick {
		t.Fatal("纯离线模式第二轮仍应放行")
	}
	time.Sleep(40 * time.Millisecond)
	if onlineCalls.Load() != 0 {
		t.Fatalf("纯离线模式不应调用在线接口（实际 %d 次）", onlineCalls.Load())
	}
	if provinceOnlinePending.Load() != 0 {
		t.Fatalf("纯离线模式不应入队在线查询（pending=%d）", provinceOnlinePending.Load())
	}
	if _, hit := onlineCacheGet("9.9.9.10", provinceNow()); hit {
		t.Fatal("纯离线模式不应写入在线缓存")
	}
	// 离线命中仍照常判定：允许省份放行，非允许省份/境外照旧踢
	if kick, _ := provinceVerdict("1.0.1.5", []string{"广东"}); kick {
		t.Fatal("离线命中广东且在允许列表应放行")
	}
	if kick, _ := provinceVerdict("1.0.1.5", []string{"北京"}); !kick {
		t.Fatal("离线命中广东但只允许北京应踢")
	}
	if kick, _ := provinceVerdict("5.0.0.7", []string{"广东"}); !kick {
		t.Fatal("离线命中境外段应踢")
	}
	if kick, _ := provinceVerdict("240e:1::5", []string{"广东"}); kick {
		t.Fatal("离线命中广东 IPv6 且允许应放行")
	}
	// 关掉开关恢复在线复核
	st.ProvinceOfflineOnly = false
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if kick, _ := provinceVerdict("9.9.9.10", []string{"广东"}); kick {
		t.Fatal("关闭纯离线后首轮应放行（异步查询）")
	}
	waitProvinceCond(t, func() bool {
		return onlineCalls.Load() > 0 && func() bool { _, hit := onlineCacheGet("9.9.9.10", provinceNow()); return hit }()
	})
	if kick, reason := provinceVerdict("9.9.9.10", []string{"广东"}); !kick || !strings.Contains(reason, "浙江") {
		t.Fatalf("关闭纯离线后在线查出浙江、允许广东应踢: %v %q", kick, reason)
	}
}

// 仅官方 GitHub 源：开启后只尝试 raw.githubusercontent.com / github.com/raw，
// 不碰 jsDelivr、gh-proxy 等第三方镜像；关闭时保持旧的首选顺序。
func TestProvinceOfficialSourcesOnly(t *testing.T) {
	setupProvinceTest(t)
	oldFetch := provinceFetch
	base := sampleProvinceFetch(t)
	var got []string
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		got = append(got, src)
		return base(ctx, src)
	}
	t.Cleanup(func() { provinceFetch = oldFetch })
	// 判断函数本身
	for _, u := range []string{
		"https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
		"https://github.com/lionsoul2014/ip2region/raw/master/data/ip2region_v4.xdb",
	} {
		if !provinceOfficialSource(u) {
			t.Fatalf("应认作官方源: %s", u)
		}
	}
	for _, u := range []string{
		"https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
		"https://gh-proxy.org/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
		"https://ghfile.geekertao.top/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
		"https://github.com/lionsoul2014/ip2region",
	} {
		if provinceOfficialSource(u) {
			t.Fatalf("不应认作官方源: %s", u)
		}
	}
	// 默认关闭：首选也是官方源（官方优先，镜像只作回退）
	if _, _, src4, err := fetchProvinceRangesV4(context.Background()); err != nil || src4 != "raw.githubusercontent.com" {
		t.Fatalf("默认应官方优先走 raw.githubusercontent.com: %q %v", src4, err)
	}
	st := &userLimitStore{Users: map[string]*userLimitEntry{}, Nodes: map[string]int{},
		NodeProvinces: map[string][]string{}, ProvinceOfficialSourcesOnly: true}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	got = nil
	r4, _, src4, err := fetchProvinceRangesV4(context.Background())
	if err != nil || src4 != "raw.githubusercontent.com" || len(r4) == 0 {
		t.Fatalf("仅官方源时 IPv4 应走 raw.githubusercontent.com: %q %d %v", src4, len(r4), err)
	}
	for _, u := range got {
		if !provinceOfficialSource(u) {
			t.Fatalf("仅官方源模式不应请求第三方镜像: %s", u)
		}
	}
	got = nil
	r6, _, src6, err := fetchProvinceRangesV6(context.Background())
	if err != nil || src6 != "raw.githubusercontent.com" || len(r6) == 0 {
		t.Fatalf("仅官方源时 IPv6 应走 raw.githubusercontent.com: %q %d %v", src6, len(r6), err)
	}
	for _, u := range got {
		if !provinceOfficialSource(u) {
			t.Fatalf("仅官方源模式 IPv6 不应请求第三方镜像: %s", u)
		}
	}
	// 官方源全失败：只尝试官方源（数量等于清单里的官方源条目），不回落第三方
	got = nil
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		got = append(got, src)
		return nil, fmt.Errorf("blocked")
	}
	if _, _, _, err := fetchProvinceRangesV4(context.Background()); err == nil {
		t.Fatal("官方源全失败应报错")
	}
	want := 0
	for _, u := range provinceDBSources {
		if provinceOfficialSource(u) {
			want++
		}
	}
	if len(got) != want {
		t.Fatalf("仅官方源失败后应只尝试 %d 个官方源，实际 %d: %v", want, len(got), got)
	}
	for _, u := range got {
		if !provinceOfficialSource(u) {
			t.Fatalf("失败重试也不应碰第三方镜像: %s", u)
		}
	}
}

// 连接限制设置接口：GET 默认都关（旧配置缺字段向后兼容），POST 只改
// 给定字段并落盘，/api/nodes 与 /api/nodes/detail 都带 province_settings。
func TestProvinceSettingsAPI(t *testing.T) {
	lp := setupProvinceTest(t)
	writeTestNode(t, lp, "vless-1.json", expiryVlessNode)
	if err := saveUserLimits(&userLimitStore{Users: map[string]*userLimitEntry{}, Nodes: map[string]int{},
		NodeProvinces: map[string][]string{"vless-1.json": {"广东"}}}); err != nil {
		t.Fatal(err)
	}
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodGet, "/api/nodes/provinces/settings", "")
	if code != 200 || out["error"] != nil {
		t.Fatalf("读取设置失败: %d %+v", code, out)
	}
	set, _ := out["settings"].(map[string]any)
	if set["offline_only"] != false || set["official_sources_only"] != false {
		t.Fatalf("默认两个开关都应关闭: %+v", set)
	}
	// 只开纯离线：另一个保持关闭
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces/settings", `{"offline_only":true}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("保存设置失败: %d %+v", code, out)
	}
	set, _ = out["settings"].(map[string]any)
	if set["offline_only"] != true || set["official_sources_only"] != false {
		t.Fatalf("应只开启纯离线: %+v", set)
	}
	// 再开官方源：纯离线保持开启（部分更新不要覆盖另一个字段）
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces/settings", `{"official_sources_only":true}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("保存官方源设置失败: %d %+v", code, out)
	}
	set, _ = out["settings"].(map[string]any)
	if set["offline_only"] != true || set["official_sources_only"] != true {
		t.Fatalf("两个开关都应开启: %+v", set)
	}
	if !loadProvinceSettings().OfflineOnly || !loadProvinceSettings().OfficialSourcesOnly {
		t.Fatalf("设置应落盘: %+v", loadProvinceSettings())
	}
	// 原节点省份白名单不能被写没
	if got := nodeAllowedProvincesOf("vless-1.json"); len(got) != 1 || got[0] != "广东" {
		t.Fatalf("保存设置不应丢 node_provinces: %v", got)
	}
	// /api/nodes 与 /api/nodes/detail 都带 province_settings
	_, out = callAPI(t, mux, http.MethodGet, "/api/nodes", "")
	ps, _ := out["province_settings"].(map[string]any)
	if ps["offline_only"] != true || ps["official_sources_only"] != true {
		t.Fatalf("/api/nodes 应带 province_settings: %+v", out["province_settings"])
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/nodes/detail?file=vless-1.json", "")
	pd, _ := out["province_settings"].(map[string]any)
	if pd["offline_only"] != true || pd["official_sources_only"] != true {
		t.Fatalf("/api/nodes/detail 应带 province_settings: %+v", out["province_settings"])
	}
	// 关掉两个开关
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/provinces/settings", `{"offline_only":false,"official_sources_only":false}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("关闭设置失败: %d %+v", code, out)
	}
	if loadProvinceSettings().OfflineOnly || loadProvinceSettings().OfficialSourcesOnly {
		t.Fatalf("两个开关应已关闭: %+v", loadProvinceSettings())
	}
	// 旧配置没有这两个字段：直接读文件仍是默认关
	if err := os.WriteFile(userLimitsPath(), []byte(`{"users":{},"node_provinces":{"vless-1.json":["广东"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := loadProvinceSettings(); got.OfflineOnly || got.OfficialSourcesOnly {
		t.Fatalf("旧配置缺字段应默认关闭: %+v", got)
	}
}

// 后台自动刷新：panic 被 recover 不会把进程带崩，写入 last_error，
// 失败后至少退避 1 小时（期间不重复拉取），退避过后正常刷新成功。
func TestMaybeAutoRefreshRecoversAndBacksOff(t *testing.T) {
	setupProvinceTest(t)
	provinceAutoRefreshGate.mu.Lock()
	provinceAutoRefreshGate.last = time.Time{}
	provinceAutoRefreshGate.mu.Unlock()
	t.Cleanup(func() {
		provinceAutoRefreshGate.mu.Lock()
		provinceAutoRefreshGate.last = time.Time{}
		provinceAutoRefreshGate.mu.Unlock()
		setProvinceLastErr("")
	})
	st := &userLimitStore{Users: map[string]*userLimitEntry{}, Nodes: map[string]int{},
		NodeProvinces: map[string][]string{"vless-1.json": {"广东"}}}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	provinceFetch = func(ctx context.Context, src string) ([]byte, error) {
		calls.Add(1)
		time.Sleep(15 * time.Millisecond)
		panic("boom-xdb")
	}
	t0 := time.Now()
	maybeAutoRefreshProvinceDB()
	waitProvinceCond(t, func() bool { return strings.Contains(getProvinceLastErr(), "boom-xdb") })
	if !strings.Contains(getProvinceLastErr(), "异常") {
		t.Fatalf("panic 应被恢复并记到 last_error: %q", getProvinceLastErr())
	}
	if calls.Load() != 1 {
		t.Fatalf("应只尝试一个源就 panic: %d", calls.Load())
	}
	provinceAutoRefreshGate.mu.Lock()
	last := provinceAutoRefreshGate.last
	provinceAutoRefreshGate.mu.Unlock()
	if last.Sub(t0) < 10*time.Millisecond || time.Since(last) > time.Second {
		t.Fatalf("失败后应从失败结束时刻重新计退避：t0=%v last=%v", t0, last)
	}
	if pathExists(provinceDBPath()) {
		t.Fatal("panic 后不应写出损坏的离线库")
	}
	maybeAutoRefreshProvinceDB()
	time.Sleep(60 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("退避期内不应重复拉取: calls=%d", calls.Load())
	}
	// 模拟退避 1 小时已到：清零 gate 后正常源刷新成功。
	provinceAutoRefreshGate.mu.Lock()
	provinceAutoRefreshGate.last = time.Time{}
	provinceAutoRefreshGate.mu.Unlock()
	provinceFetch = sampleProvinceFetch(t)
	maybeAutoRefreshProvinceDB()
	waitProvinceCond(t, func() bool {
		cur := provinceDBCurrent()
		return cur.loaded && len(cur.ranges) == 6 && len(cur.rangesV6) == 6
	})
}
