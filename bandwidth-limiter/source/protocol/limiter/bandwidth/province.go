package bandwidth

import (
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
// province database (cn_province_db.bin, format FCPDB2).
//
// The panel builds the database from ip2region_v4.xdb: ranges 0..33 are the
// 34 Chinese provincial-level divisions (fixed order in cnProvinces, matching
// fanout/node_province.go) and index 254 marks IPv4 ranges of any other
// country (FOREIGN). The file layout is byte-for-byte the panel's, all
// integers big endian:
//
//	magic "FCPDB2\n" | updated u64 | built u64 | count u32 | crc32 u32
//	| count * { start u32 | end u32 | idx u8 }
//
// sorted by start and non-overlapping, with CRC32 (IEEE) over the entry
// bytes. The legacy magic "FCPDB1\n" (only 0..33, no foreign ranges) is still
// accepted so a freshly upgraded kernel keeps enforcing Chinese province
// lists until the panel refreshes the database file.
//
// A gate is only built when inbound_allowed_provinces configures at least one
// inbound with a recognized province AND inbound_province_db loads and
// validates. Any problem reading the file logs a warning and leaves the gate
// nil: sing-box must still start, and the panel's 3-second polling keeps
// kicking disallowed connections until the database is refreshed and the
// configuration reloaded.
//
// check() is fail-open whenever it cannot decide: unknown inbound, invalid /
// loopback / private / link-local / unspecified / multicast source, IPv6 (the
// panel's online fallback covers it), or an IPv4 outside every range of the
// database (newly allocated blocks). It rejects only when the source is in a
// FOREIGN range or in a Chinese province outside the inbound's allow-list.
// Rejections are throttled per inbound+IP: the first one per
// ipLimitLogInterval is logged as an error, repeats as debug.

const (
	provinceDBMagic       = "FCPDB2\n"
	provinceDBMagicLegacy = "FCPDB1\n"
	provinceDBHeadLen     = 7 + 8 + 8 + 4 + 4 // magic + updated + built + count + crc32 = 31
	provinceDBEntrySize   = 9                 // start u32 + end u32 + idx u8
	provinceDBMaxCount    = 2000000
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

// provinceGate is immutable once built except for the rejection-log throttle
// map (guarded by mtx), so check() is safe for concurrent use.
type provinceGate struct {
	ranges  []provinceGateRange
	allowed map[string]provinceMask
	now     func() time.Time

	mtx          sync.Mutex
	rejectLogged map[string]time.Time
}

// parseProvinceDB strictly decodes FCPDB2 (or legacy FCPDB1): header, range
// count, CRC32, sorted non-overlapping [start, end, idx] entries.
func parseProvinceDB(blob []byte) ([]provinceGateRange, error) {
	if len(blob) < provinceDBHeadLen {
		return nil, fmt.Errorf("province db too small (%d bytes)", len(blob))
	}
	magic := string(blob[:len(provinceDBMagic)])
	legacy := false
	switch magic {
	case provinceDBMagic:
	case provinceDBMagicLegacy:
		legacy = true
	default:
		return nil, fmt.Errorf("not a province db file")
	}
	p := len(provinceDBMagic)
	// updated / built timestamps are informational only.
	p += 16
	count := int(binary.BigEndian.Uint32(blob[p : p+4]))
	p += 4
	crc := binary.BigEndian.Uint32(blob[p : p+4])
	p += 4
	if count <= 0 || count > provinceDBMaxCount {
		return nil, fmt.Errorf("invalid province db range count %d", count)
	}
	if len(blob) != provinceDBHeadLen+count*provinceDBEntrySize {
		return nil, fmt.Errorf("province db size mismatch: got %d, want %d", len(blob), provinceDBHeadLen+count*provinceDBEntrySize)
	}
	entries := blob[provinceDBHeadLen:]
	if crc32.ChecksumIEEE(entries) != crc {
		return nil, fmt.Errorf("province db checksum mismatch")
	}
	ranges := make([]provinceGateRange, count)
	var prevEnd uint32
	for i := 0; i < count; i++ {
		off := i * provinceDBEntrySize
		start := binary.BigEndian.Uint32(entries[off:])
		end := binary.BigEndian.Uint32(entries[off+4:])
		idx := entries[off+8]
		if start > end {
			return nil, fmt.Errorf("province db range %d invalid (start > end)", i)
		}
		if i > 0 && start <= prevEnd {
			return nil, fmt.Errorf("province db range %d overlaps previous", i)
		}
		if idx == provinceForeignIdx {
			if legacy {
				return nil, fmt.Errorf("province db range %d invalid index %d", i, idx)
			}
		} else if int(idx) >= len(cnProvinces) {
			return nil, fmt.Errorf("province db range %d invalid province index %d", i, idx)
		}
		ranges[i] = provinceGateRange{start: start, end: end, idx: idx}
		prevEnd = end
	}
	return ranges, nil
}

// newProvinceGate builds the gate from the raw database bytes and the
// per-inbound allow-lists. Inbounds without a recognized province name are
// left ungated (fail-open). It returns (nil, error) on a bad database, and
// (nil, nil) when no inbound has a usable allow-list.
func newProvinceGate(blob []byte, allowed map[string][]string) (*provinceGate, error) {
	ranges, err := parseProvinceDB(blob)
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
		ranges:       ranges,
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
// A nil gate, unknown inbound, unusable/IPv6/private source or an address not
// present in the database all pass (nil). Only FOREIGN ranges and provinces
// outside the inbound's allow-list are rejected.
func (g *provinceGate) check(metadata *adapter.InboundContext) error {
	if g == nil || metadata == nil || metadata.Inbound == "" {
		return nil
	}
	mask, ok := g.allowed[metadata.Inbound]
	if !ok {
		return nil
	}
	sourceIP := metadata.Source.Addr.Unmap().WithZone("")
	if !sourceIP.IsValid() || !sourceIP.Is4() || skipProvinceGateSource(sourceIP) {
		return nil
	}
	raw := sourceIP.As4()
	v := binary.BigEndian.Uint32(raw[:])
	ranges := g.ranges
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].end >= v })
	if i >= len(ranges) || ranges[i].start > v {
		return nil
	}
	r := ranges[i]
	if r.idx == provinceForeignIdx {
		return g.reject(metadata, sourceIP, r.idx)
	}
	if int(r.idx) >= len(cnProvinces) {
		return nil
	}
	if mask[r.idx] {
		return nil
	}
	return g.reject(metadata, sourceIP, r.idx)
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
