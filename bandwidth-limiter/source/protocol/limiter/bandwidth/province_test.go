package bandwidth

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// ---- helpers ----

func provinceTestIndex(t *testing.T, name string) uint8 {
	t.Helper()
	idx, ok := provinceNameIndex(name)
	if !ok {
		t.Fatalf("provinceNameIndex(%q) not found", name)
	}
	return uint8(idx)
}

// provinceTestRanges: 1.0.0.0-1.0.1.255 广东, 2.0.0.0/24 北京,
// 3.0.0.0/24 香港, 5.0.0.0-5.0.1.255 FOREIGN, 7.0.0.0/24 澳门.
func provinceTestRanges(t *testing.T) []provinceGateRange {
	t.Helper()
	return []provinceGateRange{
		{start: 0x01000000, end: 0x010001FF, idx: provinceTestIndex(t, "广东")},
		{start: 0x02000000, end: 0x020000FF, idx: provinceTestIndex(t, "北京")},
		{start: 0x03000000, end: 0x030000FF, idx: provinceTestIndex(t, "香港")},
		{start: 0x05000000, end: 0x050001FF, idx: provinceForeignIdx},
		{start: 0x07000000, end: 0x070000FF, idx: provinceTestIndex(t, "澳门")},
	}
}

// encodeProvinceTestDB writes the panel's FCPDB2 layout (big endian).
func encodeProvinceTestDB(t *testing.T, ranges []provinceGateRange) []byte {
	t.Helper()
	entries := make([]byte, len(ranges)*provinceDBEntrySize)
	for i, r := range ranges {
		off := i * provinceDBEntrySize
		binary.BigEndian.PutUint32(entries[off:], r.start)
		binary.BigEndian.PutUint32(entries[off+4:], r.end)
		entries[off+8] = r.idx
	}
	out := append([]byte(nil), provinceDBMagic...)
	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], uint64(1_700_000_000))
	out = append(out, b8[:]...)
	out = append(out, b8[:]...)
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], uint32(len(ranges)))
	out = append(out, b4[:]...)
	binary.BigEndian.PutUint32(b4[:], crc32.ChecksumIEEE(entries))
	out = append(out, b4[:]...)
	return append(out, entries...)
}

func provinceWriteTestDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cn_province_db.bin")
	if err := os.WriteFile(path, encodeProvinceTestDB(t, provinceTestRanges(t)), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

type provinceCaptureLogger struct {
	logger.ContextLogger
	mu     sync.Mutex
	warns  []string
	errs   []string
	debugs []string
}

func newProvinceCaptureLogger() *provinceCaptureLogger {
	return &provinceCaptureLogger{ContextLogger: logger.NOP()}
}

func (l *provinceCaptureLogger) WarnContext(ctx context.Context, args ...any) {
	l.mu.Lock()
	l.warns = append(l.warns, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *provinceCaptureLogger) ErrorContext(ctx context.Context, args ...any) {
	l.mu.Lock()
	l.errs = append(l.errs, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *provinceCaptureLogger) DebugContext(ctx context.Context, args ...any) {
	l.mu.Lock()
	l.debugs = append(l.debugs, fmt.Sprint(args...))
	l.mu.Unlock()
}

func (l *provinceCaptureLogger) hasWarn(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, w := range l.warns {
		if strings.Contains(w, substr) {
			return true
		}
	}
	return false
}

func (l *provinceCaptureLogger) counts() (warns, errs, debugs int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.warns), len(l.errs), len(l.debugs)
}

// provinceNewOutbound builds and starts a bandwidth-limiter outbound on a
// fake service context. Strategy defaults to "global" with 10MB when unset.
func provinceNewOutbound(t *testing.T, options option.BandwidthLimiterOutboundOptions, logg logger.ContextLogger) (*Outbound, *recordingConnectionManager, *fakeClock) {
	t.Helper()
	if options.Strategy == "" {
		options.Strategy = "global"
		options.Mode = "bidirectional"
		options.Speed = mustSpeed(t, "10MB")
	}
	if options.Route.Final == "" {
		options.Route.Final = "direct"
	}
	if logg == nil {
		logg = logger.NOP()
	}
	finalOutbound := newFakeOutbound("direct")
	outboundManager := &fakeOutboundManager{
		byTag:           map[string]adapter.Outbound{"direct": finalOutbound},
		defaultOutbound: finalOutbound,
	}
	connectionManager := &recordingConnectionManager{called: make(chan struct{}, 32)}
	ctx := service.ContextWithRegistry(context.Background(), service.NewRegistry())
	ctx = service.ContextWith[adapter.OutboundManager](ctx, outboundManager)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, connectionManager)
	ctx = service.ContextWith[sblog.Factory](ctx, sblog.NewNOPFactory())
	instance, err := NewOutbound(ctx, nil, logg, "limit-users", options)
	if err != nil {
		t.Fatalf("NewOutbound: %v", err)
	}
	limiter := instance.(*Outbound)
	scope := adapter.NewScope(ctx, logger.NOP())
	t.Cleanup(func() { scope.Close() })
	if err := limiter.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	var clock *fakeClock
	if limiter.ipLimits != nil {
		clock = &fakeClock{now: time.Unix(1_700_000_000, 0)}
		limiter.ipLimits.now = clock.Now
	}
	return limiter, connectionManager, clock
}

func provinceConnect(t *testing.T, limiter *Outbound, cm *recordingConnectionManager, inbound, user, sourceIP string) bool {
	t.Helper()
	select {
	case <-cm.called:
	default:
	}
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		clientConn.Close()
		serverConn.Close()
	})
	metadata := adapter.InboundContext{
		Inbound:     inbound,
		User:        user,
		Source:      M.Socksaddr{Addr: netip.MustParseAddr(sourceIP), Port: 12345},
		Destination: M.ParseSocksaddrHostPort("example.com", 443),
	}
	limiter.NewConnection(context.Background(), clientConn, metadata, nil)
	select {
	case <-cm.called:
		return true
	default:
		return false
	}
}

// ---- FCPDB2 parsing ----

func TestProvinceGateParseDB(t *testing.T) {
	ranges := provinceTestRanges(t)
	blob := encodeProvinceTestDB(t, ranges)
	got, err := parseProvinceDB(blob)
	if err != nil {
		t.Fatalf("parseProvinceDB: %v", err)
	}
	if len(got) != len(ranges) {
		t.Fatalf("parsed %d ranges, want %d", len(got), len(ranges))
	}
	for i := range ranges {
		if got[i] != ranges[i] {
			t.Errorf("range %d = %+v, want %+v", i, got[i], ranges[i])
		}
	}

	// bad magic
	bad := append([]byte(nil), blob...)
	bad[0] = 'X'
	if _, err := parseProvinceDB(bad); err == nil {
		t.Error("bad magic accepted")
	}
	// CRC mismatch
	bad = append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 0xff
	if _, err := parseProvinceDB(bad); err == nil {
		t.Error("bad checksum accepted")
	}
	// truncated
	if _, err := parseProvinceDB(blob[:len(blob)-1]); err == nil {
		t.Error("truncated db accepted")
	}
	// too small
	if _, err := parseProvinceDB(blob[:10]); err == nil {
		t.Error("tiny db accepted")
	}
	// count mismatch
	bad = append([]byte(nil), blob...)
	binary.BigEndian.PutUint32(bad[7+16:7+20], 99)
	if _, err := parseProvinceDB(bad); err == nil {
		t.Error("count mismatch accepted")
	}
	// zero count
	if _, err := parseProvinceDB(encodeProvinceTestDB(t, nil)); err == nil {
		t.Error("zero range db accepted")
	}
	// overlap
	overlap := []provinceGateRange{
		{start: 0x01000000, end: 0x01000100, idx: 0},
		{start: 0x01000100, end: 0x01000200, idx: 1},
	}
	if _, err := parseProvinceDB(encodeProvinceTestDB(t, overlap)); err == nil {
		t.Error("overlapping ranges accepted")
	}
	// start > end
	if _, err := parseProvinceDB(encodeProvinceTestDB(t, []provinceGateRange{{start: 2, end: 1, idx: 0}})); err == nil {
		t.Error("reversed range accepted")
	}
	// invalid province index
	if _, err := parseProvinceDB(encodeProvinceTestDB(t, []provinceGateRange{{start: 1, end: 2, idx: 250}})); err == nil {
		t.Error("invalid index 250 accepted")
	}
	// FOREIGN index 254 accepted in FCPDB2
	foreign := []provinceGateRange{{start: 1, end: 2, idx: provinceForeignIdx}}
	if rr, err := parseProvinceDB(encodeProvinceTestDB(t, foreign)); err != nil || len(rr) != 1 || rr[0].idx != provinceForeignIdx {
		t.Fatalf("FOREIGN range rejected: %v %+v", err, rr)
	}
	// legacy FCPDB1 magic accepted for Chinese-only databases
	legacy := append([]byte(nil), encodeProvinceTestDB(t, []provinceGateRange{{start: 1, end: 2, idx: 3}})...)
	copy(legacy, provinceDBMagicLegacy)
	if _, err := parseProvinceDB(legacy); err != nil {
		t.Errorf("legacy FCPDB1 rejected: %v", err)
	}
	// but legacy FCPDB1 cannot carry FOREIGN
	legacyForeign := append([]byte(nil), encodeProvinceTestDB(t, foreign)...)
	copy(legacyForeign, provinceDBMagicLegacy)
	if _, err := parseProvinceDB(legacyForeign); err == nil {
		t.Error("legacy FCPDB1 accepted FOREIGN range")
	}
}

// ---- check(): allow / reject / fail-open ----

func TestProvinceGateCheck(t *testing.T) {
	blob := encodeProvinceTestDB(t, provinceTestRanges(t))
	gate, err := newProvinceGate(blob, map[string][]string{"vless-1": {"广东"}})
	if err != nil || gate == nil {
		t.Fatalf("newProvinceGate = %v, %v", gate, err)
	}
	cases := []struct {
		name     string
		inbound  string
		ip       string
		reject   bool
		foreign  bool
		province string
	}{
		{"allowed province", "vless-1", "1.0.1.5", false, false, ""},
		{"allowed mapped v4", "vless-1", "::ffff:1.0.1.5", false, false, ""},
		{"other province", "vless-1", "2.0.0.9", true, false, "北京"},
		{"other province mapped v4", "vless-1", "::ffff:2.0.0.9", true, false, "北京"},
		{"hong kong not allowed", "vless-1", "3.0.0.1", true, false, "香港"},
		{"macau not allowed", "vless-1", "7.0.0.1", true, false, "澳门"},
		{"foreign", "vless-1", "5.0.0.1", true, true, "FOREIGN"},
		{"foreign merged tail", "vless-1", "5.0.1.254", true, true, "FOREIGN"},
		{"unmatched v4 fail-open", "vless-1", "8.8.8.8", false, false, ""},
		{"ipv6 fail-open", "vless-1", "240e::1", false, false, ""},
		{"loopback", "vless-1", "127.0.0.1", false, false, ""},
		{"private 10", "vless-1", "10.1.2.3", false, false, ""},
		{"private 192", "vless-1", "192.168.1.9", false, false, ""},
		{"link local", "vless-1", "169.254.1.1", false, false, ""},
		{"unspecified", "vless-1", "0.0.0.0", false, false, ""},
		{"multicast", "vless-1", "224.0.0.1", false, false, ""},
		{"unknown inbound", "tuic-1", "2.0.0.9", false, false, ""},
		{"foreign on unknown inbound", "tuic-1", "5.0.0.1", false, false, ""},
		{"empty inbound", "", "2.0.0.9", false, false, ""},
	}
	for _, c := range cases {
		md := ipMetadata("alice", c.inbound, c.ip)
		err := gate.check(md)
		if !c.reject {
			if err != nil {
				t.Errorf("%s: check = %v, want nil (fail-open)", c.name, err)
			}
			continue
		}
		var rejected *provinceRejectedError
		if !errors.As(err, &rejected) {
			t.Errorf("%s: check = %T %v, want *provinceRejectedError", c.name, err, err)
			continue
		}
		if rejected.foreign != c.foreign || rejected.province != c.province {
			t.Errorf("%s: rejection = %+v, want foreign=%v province=%q", c.name, rejected, c.foreign, c.province)
		}
	}

	// nil gate, nil metadata, invalid source
	var nilGate *provinceGate
	if err := nilGate.check(ipMetadata("alice", "vless-1", "5.0.0.1")); err != nil {
		t.Errorf("nil gate check = %v", err)
	}
	if err := gate.check(nil); err != nil {
		t.Errorf("nil metadata check = %v", err)
	}
	if err := gate.check(&adapter.InboundContext{Inbound: "vless-1"}); err != nil {
		t.Errorf("missing source check = %v", err)
	}

	// per-inbound masks + suffix normalization ("广东省")
	multi, err := newProvinceGate(blob, map[string][]string{
		"vless-1": {"广东"},
		"tuic-1":  {"香港"},
		"hy2-1":   {"广东省"},
	})
	if err != nil || multi == nil {
		t.Fatalf("multi gate = %v, %v", multi, err)
	}
	expect := []struct {
		inbound, ip string
		reject      bool
	}{
		{"vless-1", "3.0.0.1", true},
		{"tuic-1", "3.0.0.1", false},
		{"tuic-1", "1.0.1.5", true},
		{"tuic-1", "5.0.0.1", true},
		{"hy2-1", "1.0.0.1", false},
		{"hy2-1", "2.0.0.1", true},
		{"other", "5.0.0.1", false},
	}
	for _, c := range expect {
		err := multi.check(ipMetadata("alice", c.inbound, c.ip))
		if (err != nil) != c.reject {
			t.Errorf("multi check(%s, %s) = %v, want reject=%v", c.inbound, c.ip, err, c.reject)
		}
	}

	// unrecognized province names leave the inbound ungated → gate nil
	if g, err := newProvinceGate(blob, map[string][]string{"vless-1": {"火星"}}); err != nil || g != nil {
		t.Errorf("unknown province gate = %v, %v; want nil, nil", g, err)
	}
	// no allow-list → gate nil
	if g, err := newProvinceGate(blob, nil); err != nil || g != nil {
		t.Errorf("nil allow-list gate = %v, %v; want nil, nil", g, err)
	}
}

// ---- log throttle ----

func TestProvinceGateLogThrottle(t *testing.T) {
	blob := encodeProvinceTestDB(t, provinceTestRanges(t))
	gate, err := newProvinceGate(blob, map[string][]string{
		"vless-1": {"广东"},
		"tuic-1":  {"广东"},
	})
	if err != nil || gate == nil {
		t.Fatalf("newProvinceGate = %v, %v", gate, err)
	}
	clock := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	gate.now = clock.Now
	rejectOf := func(md *adapter.InboundContext) *provinceRejectedError {
		t.Helper()
		err := gate.check(md)
		var rej *provinceRejectedError
		if !errors.As(err, &rej) {
			t.Fatalf("check = %v, want province rejection", err)
		}
		return rej
	}
	md := ipMetadata("alice", "vless-1", "5.0.0.1")
	if r := rejectOf(md); r.throttled {
		t.Error("first rejection must be logged (not throttled)")
	}
	if r := rejectOf(md); !r.throttled {
		t.Error("repeat within a minute must be throttle-marked")
	}
	if r := rejectOf(ipMetadata("bob", "vless-1", "5.0.0.1")); !r.throttled {
		t.Error("same inbound+IP within a minute must be throttle-marked")
	}
	if r := rejectOf(ipMetadata("alice", "vless-1", "5.0.0.2")); r.throttled {
		t.Error("different IP must not be throttled")
	}
	if r := rejectOf(ipMetadata("alice", "tuic-1", "5.0.0.1")); r.throttled {
		t.Error("same IP on a different inbound must not be throttled")
	}
	clock.Advance(59 * time.Second)
	if r := rejectOf(md); !r.throttled {
		t.Error("still within a minute: must stay throttled")
	}
	clock.Advance(2 * time.Second)
	if r := rejectOf(md); r.throttled {
		t.Error("after a minute the rejection must be logged again")
	}
}

func TestLogConnectionErrorProvinceThrottle(t *testing.T) {
	cap := newProvinceCaptureLogger()
	h := &Outbound{logger: cap}
	throttled := &provinceRejectedError{
		inbound: "vless-1", sourceIP: netip.MustParseAddr("5.0.0.1"), province: "FOREIGN", foreign: true, throttled: true,
	}
	h.logConnectionError(context.Background(), throttled)
	if warns, errs, debugs := cap.counts(); errs != 0 || debugs != 1 || warns != 0 {
		t.Fatalf("throttled rejection: warns=%d errs=%d debugs=%d, want 0/0/1", warns, errs, debugs)
	}
	fresh := &provinceRejectedError{
		inbound: "vless-1", sourceIP: netip.MustParseAddr("5.0.0.1"), province: "FOREIGN", foreign: true,
	}
	h.logConnectionError(context.Background(), fresh)
	if _, errs, _ := cap.counts(); errs != 1 {
		t.Fatalf("fresh rejection errors=%d, want 1", errs)
	}
}

// ---- missing/corrupt database fails open ----

func TestProvinceGateMissingOrBadDBFailsOpen(t *testing.T) {
	dir := t.TempDir()
	badDB := filepath.Join(dir, "bad.bin")
	if err := os.WriteFile(badDB, []byte("FCPDB2\n"+strings.Repeat("x", 40)), 0600); err != nil {
		t.Fatal(err)
	}
	validDB := provinceWriteTestDB(t)
	cases := []struct {
		name    string
		path    string
		allowed map[string][]string
		warn    string
	}{
		{"missing", filepath.Join(dir, "nope.bin"), map[string][]string{"vless-1": {"广东"}}, "cannot read province db"},
		{"empty path", "", map[string][]string{"vless-1": {"广东"}}, "inbound_province_db is empty"},
		{"corrupt", badDB, map[string][]string{"vless-1": {"广东"}}, "invalid province db"},
		{"no recognized province", validDB, map[string][]string{"vless-1": {"火星"}}, "no recognized province"},
	}
	for _, c := range cases {
		cap := newProvinceCaptureLogger()
		limiter, cm, _ := provinceNewOutbound(t, option.BandwidthLimiterOutboundOptions{
			InboundProvinceDB:       c.path,
			InboundAllowedProvinces: c.allowed,
		}, cap)
		if limiter.provinceGate != nil {
			t.Errorf("%s: gate must be nil (fail open)", c.name)
		}
		if !cap.hasWarn(c.warn) {
			t.Errorf("%s: expect warn containing %q, got %v", c.name, c.warn, cap.warns)
		}
		// Fail open: a foreign connection must still be forwarded.
		if !provinceConnect(t, limiter, cm, "vless-1", "alice", "5.0.0.1") {
			t.Errorf("%s: foreign connection not forwarded (gate must fail open)", c.name)
		}
	}

	// Valid db + recognized province builds the gate.
	cap := newProvinceCaptureLogger()
	limiter, cm, _ := provinceNewOutbound(t, option.BandwidthLimiterOutboundOptions{
		InboundProvinceDB:       validDB,
		InboundAllowedProvinces: map[string][]string{"vless-1": {"广东"}},
	}, cap)
	if limiter.provinceGate == nil {
		t.Fatal("valid db: gate is nil")
	}
	if warns, _, _ := cap.counts(); warns != 0 {
		t.Errorf("valid db: unexpected warnings %v", cap.warns)
	}
	if provinceConnect(t, limiter, cm, "vless-1", "alice", "5.0.0.1") {
		t.Error("valid db: foreign connection forwarded")
	}
	if !provinceConnect(t, limiter, cm, "vless-1", "alice", "1.0.1.5") {
		t.Error("valid db: allowed connection not forwarded")
	}
}

// ---- wiring: connection time, before ipLimits.acquire ----

func TestProvinceGateWithoutIPLimits(t *testing.T) {
	dbPath := provinceWriteTestDB(t)
	limiter, cm, _ := provinceNewOutbound(t, option.BandwidthLimiterOutboundOptions{
		InboundProvinceDB:       dbPath,
		InboundAllowedProvinces: map[string][]string{"vless-1": {"广东"}},
	}, nil)
	if limiter.ipLimits != nil {
		t.Fatal("ipLimits should be nil without ip_limit / inbound_ip_limits")
	}
	if limiter.provinceGate == nil {
		t.Fatal("provinceGate should be non-nil")
	}
	if provinceConnect(t, limiter, cm, "vless-1", "", "5.0.0.1") {
		t.Fatal("foreign connection forwarded")
	}
	if provinceConnect(t, limiter, cm, "vless-1", "", "2.0.0.9") {
		t.Fatal("non-allowed province forwarded")
	}
	if !provinceConnect(t, limiter, cm, "vless-1", "", "1.0.1.5") {
		t.Fatal("allowed province not forwarded")
	}
	if !provinceConnect(t, limiter, cm, "vless-1", "", "8.8.8.8") {
		t.Fatal("unmatched source should fail open")
	}
}

func TestProvinceGateBeforeIPLimitAcquire(t *testing.T) {
	dbPath := provinceWriteTestDB(t)
	limiter, cm, _ := provinceNewOutbound(t, option.BandwidthLimiterOutboundOptions{
		Strategy: "users",
		Users: []option.BandwidthLimiterUser{
			{Name: "alice", Strategy: "global", Mode: "bidirectional", Speed: mustSpeed(t, "10MB"), IPLimit: 1},
		},
		InboundIPLimits:         map[string]int{"vless-1": 1},
		InboundProvinceDB:       dbPath,
		InboundAllowedProvinces: map[string][]string{"vless-1": {"广东"}},
	}, nil)

	// Foreign IP rejected before acquire: no forwarding, no ipLimits slot.
	if provinceConnect(t, limiter, cm, "vless-1", "alice", "5.0.0.1") {
		t.Fatal("foreign connection forwarded")
	}
	limiter.ipLimits.mtx.Lock()
	for _, group := range limiter.ipLimits.groups {
		if _, ok := group[netip.MustParseAddr("5.0.0.1")]; ok {
			limiter.ipLimits.mtx.Unlock()
			t.Fatal("rejected foreign IP claimed an ipLimits slot")
		}
	}
	limiter.ipLimits.mtx.Unlock()

	// The single node slot is still free: an allowed Guangdong IP gets it.
	if !provinceConnect(t, limiter, cm, "vless-1", "alice", "1.0.1.5") {
		t.Fatal("allowed connection not forwarded (slot must not have been consumed by the rejected foreign IP)")
	}
	// Another foreign rejection must not disturb the held slot.
	if provinceConnect(t, limiter, cm, "vless-1", "alice", "5.0.0.2") {
		t.Fatal("foreign connection forwarded")
	}
	// A second allowed Guangdong IP is over the node total (limit 1).
	if provinceConnect(t, limiter, cm, "vless-1", "alice", "1.0.0.9") {
		t.Fatal("second allowed IP should be rejected by inbound_ip_limits=1")
	}

	// UDP twin: foreign packet connection closed, allowed one forwarded.
	select {
	case <-cm.called:
	default:
	}
	foreignUDP := &fakePacketConn{}
	limiter.NewPacketConnection(context.Background(), foreignUDP, adapter.InboundContext{
		Inbound: "vless-1", User: "alice",
		Source: M.Socksaddr{Addr: netip.MustParseAddr("5.0.0.3"), Port: 1},
	}, nil)
	select {
	case <-cm.called:
		t.Fatal("foreign UDP connection forwarded")
	default:
	}
	if !foreignUDP.closed {
		t.Fatal("foreign UDP connection not closed")
	}
	okUDP := &fakePacketConn{}
	limiter.NewPacketConnection(context.Background(), okUDP, adapter.InboundContext{
		Inbound: "vless-1", User: "alice",
		Source: M.Socksaddr{Addr: netip.MustParseAddr("1.0.1.5"), Port: 2},
	}, nil)
	select {
	case <-cm.called:
	default:
		t.Fatal("allowed UDP connection was not forwarded")
	}
}

// ---- wiring: DialContext / ListenPacket detour paths ----

type provinceStubDetour struct {
	*fakeOutbound
	dialCalls   int
	listenCalls int
	lastConn    net.Conn
	lastPacket  net.PacketConn
}

func newProvinceStubDetour() *provinceStubDetour {
	return &provinceStubDetour{fakeOutbound: newFakeOutbound("direct")}
}

func (s *provinceStubDetour) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	s.dialCalls++
	client, server := net.Pipe()
	s.lastConn = server
	return client, nil
}

func (s *provinceStubDetour) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s.listenCalls++
	s.lastPacket = &provinceNoopPacketConn{}
	return s.lastPacket, nil
}

type provinceNoopPacketConn struct{}

func (*provinceNoopPacketConn) ReadFrom(p []byte) (int, net.Addr, error)     { return 0, nil, io.EOF }
func (*provinceNoopPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) { return len(p), nil }
func (*provinceNoopPacketConn) Close() error                                 { return nil }
func (*provinceNoopPacketConn) LocalAddr() net.Addr                          { return nil }
func (*provinceNoopPacketConn) SetDeadline(t time.Time) error                { return nil }
func (*provinceNoopPacketConn) SetReadDeadline(t time.Time) error            { return nil }
func (*provinceNoopPacketConn) SetWriteDeadline(t time.Time) error           { return nil }

func TestProvinceGateDialAndListenPacket(t *testing.T) {
	dbPath := provinceWriteTestDB(t)
	limiter, _, _ := provinceNewOutbound(t, option.BandwidthLimiterOutboundOptions{
		InboundProvinceDB:       dbPath,
		InboundAllowedProvinces: map[string][]string{"vless-1": {"广东"}},
	}, nil)
	detour := newProvinceStubDetour()
	limiter.detour = detour
	baseCtx := context.Background()

	dial := func(ip string) (net.Conn, error) {
		md := adapter.InboundContext{
			Inbound: "vless-1",
			Source:  M.Socksaddr{Addr: netip.MustParseAddr(ip), Port: 1234},
		}
		return limiter.DialContext(adapter.WithContext(baseCtx, &md), "tcp", M.ParseSocksaddrHostPort("example.com", 443))
	}
	if conn, err := dial("5.0.0.1"); err == nil {
		conn.Close()
		t.Fatal("foreign DialContext must be rejected")
	} else {
		var rej *provinceRejectedError
		if !errors.As(err, &rej) || !rej.foreign {
			t.Fatalf("foreign DialContext error = %T %v, want *provinceRejectedError", err, err)
		}
	}
	if conn, err := dial("2.0.0.9"); err == nil {
		conn.Close()
		t.Fatal("non-allowed province DialContext must be rejected")
	}
	if detour.dialCalls != 0 {
		t.Fatalf("rejected DialContext reached detour %d times", detour.dialCalls)
	}
	conn, err := dial("1.0.1.5")
	if err != nil {
		t.Fatalf("allowed DialContext: %v", err)
	}
	conn.Close()
	if detour.lastConn != nil {
		detour.lastConn.Close()
	}
	if detour.dialCalls != 1 {
		t.Fatalf("dialCalls = %d, want 1", detour.dialCalls)
	}
	// Internal dial (no inbound metadata) passes the gate.
	internal, err := limiter.DialContext(baseCtx, "tcp", M.ParseSocksaddrHostPort("example.com", 443))
	if err != nil {
		t.Fatalf("internal DialContext: %v", err)
	}
	internal.Close()
	if detour.lastConn != nil {
		detour.lastConn.Close()
	}
	if detour.dialCalls != 2 {
		t.Fatalf("dialCalls after internal dial = %d, want 2", detour.dialCalls)
	}

	listen := func(ip string) (net.PacketConn, error) {
		md := adapter.InboundContext{
			Inbound: "vless-1",
			Source:  M.Socksaddr{Addr: netip.MustParseAddr(ip), Port: 1234},
		}
		return limiter.ListenPacket(adapter.WithContext(baseCtx, &md), M.ParseSocksaddrHostPort("example.com", 53))
	}
	if pc, err := listen("5.0.0.1"); err == nil {
		pc.Close()
		t.Fatal("foreign ListenPacket must be rejected")
	} else {
		var rej *provinceRejectedError
		if !errors.As(err, &rej) || !rej.foreign {
			t.Fatalf("foreign ListenPacket error = %T %v, want *provinceRejectedError", err, err)
		}
	}
	if detour.listenCalls != 0 {
		t.Fatalf("rejected ListenPacket reached detour %d times", detour.listenCalls)
	}
	pc, err := listen("1.0.1.5")
	if err != nil {
		t.Fatalf("allowed ListenPacket: %v", err)
	}
	pc.Close()
	if detour.listenCalls != 1 {
		t.Fatalf("listenCalls = %d, want 1", detour.listenCalls)
	}
}
