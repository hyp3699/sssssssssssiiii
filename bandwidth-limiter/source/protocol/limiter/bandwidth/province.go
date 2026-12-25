package bandwidth

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
)

// Connection-time province / foreign-IP gate backed by the panel's offline
// province database (cn_province_db.bin, format FCPDB3).
//
// The panel builds the database from the upstream ip2region_v4.xdb and
// ip2region_v6.xdb: ranges 0..33 are the 34 Chinese provincial-level divisions
// (fixed order in cnProvinces, matching fanout/node_province.go) and index 254
// marks ranges of any other country (FOREIGN). The file layout is byte-for-byte
// the panel's, all integers big endian:
//
//	magic "FCPDB3\n" | updated u64 | built4 u64 | built6 u64
//	| count4 u32 | count6 u32 | crc32 u32
//	| count4 * { start u32 | end u32 | idx u8 }                      (IPv4)
//	| count6 * { start [16]byte | end [16]byte | idx u8 }            (IPv6, network order)
//
// sorted by start and non-overlapping, with CRC32 (IEEE) over all entry bytes
// (the IPv4 table followed by the IPv6 table). The older magics "FCPDB2\n" and
// "FCPDB1\n" (IPv4 table only; FCPDB1 without FOREIGN) are still accepted so a
// freshly upgraded kernel keeps enforcing Chinese province lists until the
// panel refreshes the database file; without an IPv6 table IPv6 stays
// fail-open for the panel's online fallback.
//
// A gate is only built when inbound_allowed_provinces configures at least one
// inbound with a recognized province AND inbound_province_db loads and
// validates. Any problem reading the file logs a warning and leaves the gate
// nil: sing-box must still start, and the panel's 3-second polling keeps
// kicking disallowed connections until the database is refreshed and the
// configuration reloaded.
//
// check() is fail-open whenever it cannot decide: unknown inbound, invalid /
// loopback / private / link-local / unspecified / multicast source, an IPv6
// source with no IPv6 table, or an address outside every range of the database
// (newly allocated blocks). IPv4-mapped IPv6 (::ffff:a.b.c.d) is unmapped and
// checked against the IPv4 table. It rejects only when the source is in a
// FOREIGN range or in a Chinese province outside the inbound's allow-list.
// Rejections are throttled per inbound+IP: the first one per
// ipLimitLogInterval is logged as an error, repeats as debug.

const (
	provinceDBMagic       = "FCPDB3\n"
	provinceDBMagicV2     = "FCPDB2\n"
	provinceDBMagicLegacy = "FCPDB1\n"
	provinceDBHeadLen     = 7 + 8 + 8 + 8 + 4 + 4 + 4 // magic + updated + built4 + built6 + count4 + count6 + crc32 = 43
	provinceDBHeadLenV2   = 7 + 8 + 8 + 4 + 4         // = 31
	provinceDBEntrySize   = 9                         // start u32 + end u32 + idx u8
	provinceDBEntrySizeV6 = 33                        // start [16]byte + end [16]byte + idx u8
	provinceDBMaxCount    = 2000000
	provinceDBMaxCountV6  = 2000000
	// provinceForeignIdx marks ranges that belong to a known non-CN/HK/MO/TW
	// country. 0..33 are cnProvinces.
	provinceForeignIdx = 254
)

// cnProvinces is the fixed province order of the panel's database; never
// reorder or rename without updating fanout/cnProvinces and rebuilding it.
var cnProvinces = [34]string{
	"北京", "天津", "河北", "山西", "内蒙古",
	"辽宁", "吉林", "黑龙江",
	"上海", "江苏", "浙江", "安徽", "福建", "江西", "山东",
	"河南", "湖北", "湖南",
	"广东", "广西", "海南",
	"重庆", "四川", "贵州", "云南", "西藏",
	"陕西", "甘肃", "青海", "宁夏", "新疆",
	"香港", "澳门", "台湾",
}

// provinceSuffixes are stripped (longest first) so a hand-written config such
// as "广东省" or "北京市" still matches; the panel always sends the short name.
var provinceSuffixes = []string{
	"维吾尔自治区", "壮族自治区", "回族自治区", "特别行政区", "自治区", "省", "市",
}

func provinceNameIndex(raw string) (int, bool) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return 0, false
	}
	for i, province := range cnProvinces {
		if province == name {
			return i, true
		}
	}
	for _, suffix := range provinceSuffixes {
		if strings.HasSuffix(name, suffix) {
			name = strings.TrimSuffix(name, suffix)
			for i, province := range cnProvinces {
				if province == name {
					return i, true
				}
			}
			return 0, false
		}
	}
	return 0, false
}

type provinceMask [len(cnProvinces)]bool

type provinceGateRange struct {
	start uint32
	end   uint32
	idx   uint8
}

// provinceGateRangeV6 is one IPv6 range (inclusive, network byte order).
type provinceGateRangeV6 struct {
	start [16]byte
	end   [16]byte
	idx   uint8
}

// provinceGateDB is the decoded database: IPv4 table plus the IPv6 table
// (empty for legacy FCPDB2 / FCPDB1 files).
type provinceGateDB struct {
	ranges4 []provinceGateRange
	ranges6 []provinceGateRangeV6
}

func compareProvinceIP16(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }

// provinceGate is immutable once built except for the rejection-log throttle
// map (guarded by mtx), so check() is safe for concurrent use.
type provinceGate struct {
	ranges   []provinceGateRange
	rangesV6 []provinceGateRangeV6
	allowed  map[string]provinceMask
	now      func() time.Time

	mtx          sync.Mutex
	rejectLogged map[string]time.Time
}

// parseProvinceDB strictly decodes FCPDB3 (or legacy FCPDB2 / FCPDB1): header,
// range counts, CRC32, sorted non-overlapping [start, end, idx] entries for
// IPv4 and IPv6.
func parseProvinceDB(blob []byte) (provinceGateDB, error) {
	var db provinceGateDB
	if len(blob) < len(provinceDBMagic) {
		return db, fmt.Errorf("province db too small (%d bytes)", len(blob))
	}
	magic := string(blob[:len(provinceDBMagic)])
	var headLen, count4, count6 int
	var crc uint32
	legacy := false
	switch magic {
	case provinceDBMagic:
		headLen = provinceDBHeadLen
		if len(blob) < headLen {
			return db, fmt.Errorf("province db too small (%d bytes)", len(blob))
		}
		p := len(provinceDBMagic)
		// updated / built4 / built6 timestamps are informational only.
		p += 24
		count4 = int(binary.BigEndian.Uint32(blob[p : p+4]))
		p += 4
		count6 = int(binary.BigEndian.Uint32(blob[p : p+4]))
		p += 4
		crc = binary.BigEndian.Uint32(blob[p : p+4])
	case provinceDBMagicV2, provinceDBMagicLegacy:
		headLen = provinceDBHeadLenV2
		if len(blob) < headLen {
			return db, fmt.Errorf("province db too small (%d bytes)", len(blob))
		}
		legacy = magic == provinceDBMagicLegacy
		p := len(provinceDBMagic)
		p += 16 // updated / built
		count4 = int(binary.BigEndian.Uint32(blob[p : p+4]))
		p += 4
		crc = binary.BigEndian.Uint32(blob[p : p+4])
	default:
		return db, fmt.Errorf("not a province db file")
	}
	if count4 <= 0 || count4 > provinceDBMaxCount {
		return db, fmt.Errorf("invalid province db range count %d", count4)
	}
	if count6 < 0 || count6 > provinceDBMaxCountV6 {
		return db, fmt.Errorf("invalid province db IPv6 range count %d", count6)
	}
	wantLen := headLen + count4*provinceDBEntrySize + count6*provinceDBEntrySizeV6
	if len(blob) != wantLen {
		return db, fmt.Errorf("province db size mismatch: got %d, want %d", len(blob), wantLen)
	}
	entries := blob[headLen:]
	if crc32.ChecksumIEEE(entries) != crc {
		return db, fmt.Errorf("province db checksum mismatch")
	}
	db.ranges4 = make([]provinceGateRange, count4)
	var prevEnd uint32
	for i := 0; i < count4; i++ {
		off := i * provinceDBEntrySize
		start := binary.BigEndian.Uint32(entries[off:])
		end := binary.BigEndian.Uint32(entries[off+4:])
		idx := entries[off+8]
		if start > end {
			return db, fmt.Errorf("province db range %d invalid (start > end)", i)
		}
		if i > 0 && start <= prevEnd {
			return db, fmt.Errorf("province db range %d overlaps previous", i)
		}
		if idx == provinceForeignIdx {
			if legacy {
				return db, fmt.Errorf("province db range %d invalid index %d", i, idx)
			}
		} else if int(idx) >= len(cnProvinces) {
			return db, fmt.Errorf("province db range %d invalid province index %d", i, idx)
		}
		db.ranges4[i] = provinceGateRange{start: start, end: end, idx: idx}
		prevEnd = end
	}
	if count6 > 0 {
		base := count4 * provinceDBEntrySize
		db.ranges6 = make([]provinceGateRangeV6, count6)
		var prevEnd6 [16]byte
		for i := 0; i < count6; i++ {
			off := base + i*provinceDBEntrySizeV6
			var start, end [16]byte
			copy(start[:], entries[off:off+16])
			copy(end[:], entries[off+16:off+32])
			idx := entries[off+32]
			if compareProvinceIP16(start, end) > 0 {
				return db, fmt.Errorf("province db IPv6 range %d invalid (start > end)", i)
			}
			if i > 0 && compareProvinceIP16(start, prevEnd6) <= 0 {
				return db, fmt.Errorf("province db IPv6 range %d overlaps previous", i)
			}
			if idx != provinceForeignIdx && int(idx) >= len(cnProvinces) {
				return db, fmt.Errorf("province db IPv6 range %d invalid province index %d", i, idx)
			}
			db.ranges6[i] = provinceGateRangeV6{start: start, end: end, idx: idx}
			prevEnd6 = end
		}
	}
	return db, nil
}

// newProvinceGate builds the gate from the raw database bytes and the
// per-inbound allow-lists. Inbounds without a recognized province name are
// left ungated (fail-open). It returns (nil, error) on a bad database, and
// (nil, nil) when no inbound has a usable allow-list.
func newProvinceGate(blob []byte, allowed map[string][]string) (*provinceGate, error) {
	db, err := parseProvinceDB(blob)
	if err != nil {
		return nil, err
	}
	masks := make(map[string]provinceMask, len(allowed))
	for inbound, names := range allowed {
		if inbound == "" {
			continue
		}
		var mask provinceMask
		recognized := false
		for _, name := range names {
			if idx, ok := provinceNameIndex(name); ok {
				mask[idx] = true
				recognized = true
			}
		}
		if !recognized {
			continue
		}
		masks[inbound] = mask
	}
	if len(masks) == 0 {
		return nil, nil
	}
	return &provinceGate{
		ranges:       db.ranges4,
		rangesV6:     db.ranges6,
		allowed:      masks,
		now:          time.Now,
		rejectLogged: make(map[string]time.Time),
	}, nil
}

// loadProvinceGate reads InboundProvinceDB and builds the gate. Any problem is
// logged as a warning and returns nil: the outbound must still be created
// (fail-open) even when the database is missing or corrupt; the panel keeps
// polling and reloads once the database is refreshed.
func loadProvinceGate(ctx context.Context, log logger.ContextLogger, dbPath string, allowed map[string][]string) *provinceGate {
	if len(allowed) == 0 {
		return nil
	}
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		log.WarnContext(ctx, "bandwidth-limiter: inbound_allowed_provinces configured but inbound_province_db is empty; province gate disabled")
		return nil
	}
	blob, err := os.ReadFile(dbPath)
	if err != nil {
		log.WarnContext(ctx, "bandwidth-limiter: cannot read province db ", dbPath, ": ", err, "; province gate disabled")
		return nil
	}
	gate, err := newProvinceGate(blob, allowed)
	if err != nil {
		log.WarnContext(ctx, "bandwidth-limiter: invalid province db ", dbPath, ": ", err, "; province gate disabled")
		return nil
	}
	if gate == nil {
		log.WarnContext(ctx, "bandwidth-limiter: inbound_allowed_provinces has no recognized province; province gate disabled")
	}
	return gate
}

// provinceRejectedError is the connection-time rejection returned when the
// source IP is foreign or outside the inbound's allowed provinces.
type provinceRejectedError struct {
	inbound   string
	sourceIP  netip.Addr
	province  string // province name, or "FOREIGN"
	foreign   bool
	throttled bool
}

func (e *provinceRejectedError) Error() string {
	if e.foreign {
		return fmt.Sprintf("province gate rejected foreign source %s on inbound %s", e.sourceIP, e.inbound)
	}
	return fmt.Sprintf("province gate rejected source %s from %s on inbound %s (province not allowed)", e.sourceIP, e.province, e.inbound)
}

func skipProvinceGateSource(a netip.Addr) bool {
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsUnspecified() || a.IsMulticast() || a.IsInterfaceLocalMulticast()
}

// check decides whether the connection described by metadata may proceed.
// A nil gate, unknown inbound, unusable/private source, an IPv6 source with no
// IPv6 table, or an address not present in the database all pass (nil).
// IPv4-mapped IPv6 is unmapped and checked against the IPv4 table. Only
// FOREIGN ranges and provinces outside the inbound's allow-list are rejected.
func (g *provinceGate) check(metadata *adapter.InboundContext) error {
	if g == nil || metadata == nil || metadata.Inbound == "" {
		return nil
	}
	mask, ok := g.allowed[metadata.Inbound]
	if !ok {
		return nil
	}
	sourceIP := metadata.Source.Addr.Unmap().WithZone("")
	if !sourceIP.IsValid() || skipProvinceGateSource(sourceIP) {
		return nil
	}
	if sourceIP.Is4() {
		raw := sourceIP.As4()
		v := binary.BigEndian.Uint32(raw[:])
		ranges := g.ranges
		i := sort.Search(len(ranges), func(i int) bool { return ranges[i].end >= v })
		if i >= len(ranges) || ranges[i].start > v {
			return nil
		}
		r := ranges[i]
		return g.decide(metadata, sourceIP, r.idx, mask)
	}
	if !sourceIP.Is6() || len(g.rangesV6) == 0 {
		return nil
	}
	v := sourceIP.As16()
	ranges := g.rangesV6
	i := sort.Search(len(ranges), func(i int) bool { return compareProvinceIP16(ranges[i].end, v) >= 0 })
	if i >= len(ranges) || compareProvinceIP16(ranges[i].start, v) > 0 {
		return nil
	}
	return g.decide(metadata, sourceIP, ranges[i].idx, mask)
}

// decide applies the allow-list mask to a matched range index.
func (g *provinceGate) decide(metadata *adapter.InboundContext, sourceIP netip.Addr, idx uint8, mask provinceMask) error {
	if idx == provinceForeignIdx {
		return g.reject(metadata, sourceIP, idx)
	}
	if int(idx) >= len(cnProvinces) {
		return nil
	}
	if mask[idx] {
		return nil
	}
	return g.reject(metadata, sourceIP, idx)
}

// reject builds the rejection error and throttles logging: one non-throttled
// rejection per inbound+IP per ipLimitLogInterval, repeats are marked
// throttled so the caller logs them at debug level.
func (g *provinceGate) reject(metadata *adapter.InboundContext, sourceIP netip.Addr, idx uint8) error {
	err := &provinceRejectedError{
		inbound:  metadata.Inbound,
		sourceIP: sourceIP,
		foreign:  idx == provinceForeignIdx,
	}
	if err.foreign {
		err.province = "FOREIGN"
	} else {
		err.province = cnProvinces[idx]
	}
	now := g.now()
	key := metadata.Inbound + "\x00" + sourceIP.String()
	g.mtx.Lock()
	if last, ok := g.rejectLogged[key]; ok && now.Sub(last) < ipLimitLogInterval {
		err.throttled = true
	} else {
		if len(g.rejectLogged) > 4096 {
			for k, loggedAt := range g.rejectLogged {
				if now.Sub(loggedAt) >= ipLimitLogInterval {
					delete(g.rejectLogged, k)
				}
			}
		}
		g.rejectLogged[key] = now
	}
	g.mtx.Unlock()
	return err
}
