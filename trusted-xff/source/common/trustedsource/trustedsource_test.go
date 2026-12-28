package trustedsource

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func newRequest() *http.Request {
	request, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.RemoteAddr = "192.0.2.1:12345"
	request.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.9")
	request.Header.Set("CF-Connecting-IP", "203.0.113.55")
	return request
}

func mustConfig(t *testing.T, xff bool, header string, peers []string) Config {
	t.Helper()
	config, err := NewConfig(xff, header, peers, nil)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func mustRulesConfig(t *testing.T, xff bool, header string, peers []string, rules []option.TrustedSourceRule) Config {
	t.Helper()
	config, err := NewConfig(xff, header, peers, rules)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func ruleRequest(remoteAddr string, headers map[string]string) *http.Request {
	request, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	request.RemoteAddr = remoteAddr
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	return request
}

func TestSourceHTTP(t *testing.T) {
	// Default: everything ignored, source is the TCP peer.
	if got := mustConfig(t, false, "", nil).SourceHTTP(newRequest()).String(); got != "192.0.2.1:12345" {
		t.Errorf("default = %s, want 192.0.2.1:12345", got)
	}
	// Legacy trusted XFF: first XFF entry, peer port kept.
	if got := mustConfig(t, true, "", nil).SourceHTTP(newRequest()).String(); got != "198.51.100.7:12345" {
		t.Errorf("trusted xff = %s, want 198.51.100.7:12345", got)
	}
	// Header mode wins over trusted XFF and ignores XFF entirely.
	if got := mustConfig(t, true, "CF-Connecting-IP", nil).SourceHTTP(newRequest()).String(); got != "203.0.113.55:12345" {
		t.Errorf("header mode = %s, want 203.0.113.55:12345", got)
	}
	// Header name matching is case-insensitive.
	if got := mustConfig(t, false, "cf-connecting-ip", nil).SourceHTTP(newRequest()).String(); got != "203.0.113.55:12345" {
		t.Errorf("lowercase header = %s, want 203.0.113.55:12345", got)
	}
	// Peer inside trusted_source_peers (CIDR): header honoured.
	if got := mustConfig(t, false, "CF-Connecting-IP", []string{"192.0.2.0/24"}).SourceHTTP(newRequest()).String(); got != "203.0.113.55:12345" {
		t.Errorf("peer in list = %s, want 203.0.113.55:12345", got)
	}
	// Peer outside the list: header ignored even though present.
	if got := mustConfig(t, false, "CF-Connecting-IP", []string{"10.0.0.0/8", "2001:db8::/32"}).SourceHTTP(newRequest()).String(); got != "192.0.2.1:12345" {
		t.Errorf("peer outside list = %s, want 192.0.2.1:12345", got)
	}
	// Single-IP peer entry.
	if got := mustConfig(t, false, "CF-Connecting-IP", []string{"192.0.2.1"}).SourceHTTP(newRequest()).String(); got != "203.0.113.55:12345" {
		t.Errorf("single ip peer = %s, want 203.0.113.55:12345", got)
	}
}

func TestSourceHTTPHeaderFallbacks(t *testing.T) {
	config := mustConfig(t, true, "CF-Connecting-IP", nil)
	for name, value := range map[string]string{
		"missing":     "",
		"garbage":     "not-an-ip",
		"list":        "203.0.113.55, 198.51.100.7",
		"with port":   "203.0.113.55:443",
		"bracketed":   "[2001:db8::1]",
		"empty space": "   ",
		"zone":        "fe80::1%eth0",
	} {
		request := newRequest()
		if value == "" {
			request.Header.Del("CF-Connecting-IP")
		} else {
			request.Header.Set("CF-Connecting-IP", value)
		}
		// Never falls back to XFF, even with trusted_x_forwarded_for.
		if got := config.SourceHTTP(request).String(); got != "192.0.2.1:12345" {
			t.Errorf("%s: = %s, want peer 192.0.2.1:12345", name, got)
		}
	}
	// IPv6 header value, 4-in-6 unmapped.
	request := newRequest()
	request.Header.Set("CF-Connecting-IP", "::ffff:203.0.113.55")
	if got := config.SourceHTTP(request).String(); got != "203.0.113.55:12345" {
		t.Errorf("4in6 = %s, want 203.0.113.55:12345", got)
	}
	request.Header.Set("CF-Connecting-IP", "2001:db8::9")
	if got := config.SourceHTTP(request).String(); got != "[2001:db8::9]:12345" {
		t.Errorf("ipv6 = %s, want [2001:db8::9]:12345", got)
	}
}

func TestNewConfigValidation(t *testing.T) {
	if _, err := NewConfig(false, "CF-Connecting-IP", []string{"999.0.0.0/8"}, nil); err == nil {
		t.Error("invalid CIDR accepted")
	}
	if _, err := NewConfig(false, "CF-Connecting-IP", []string{"example.com"}, nil); err == nil {
		t.Error("hostname peer accepted")
	}
	if _, err := NewConfig(false, "Bad Header", nil, nil); err == nil {
		t.Error("invalid header name accepted")
	}
	// Peers without a header are accepted and ignored.
	config := mustConfig(t, false, "", []string{"10.0.0.0/8"})
	if config.HeaderMode() {
		t.Error("header mode on without header")
	}
	// Rules: empty peers, blank peers, missing header, invalid header,
	// invalid peer entry are all config errors (fail at startup).
	badRules := []struct {
		name string
		rule option.TrustedSourceRule
	}{
		{"nil peers", option.TrustedSourceRule{Header: "CF-Connecting-IP"}},
		{"empty peers", option.TrustedSourceRule{Header: "CF-Connecting-IP", Peers: []string{}}},
		{"blank peers", option.TrustedSourceRule{Header: "CF-Connecting-IP", Peers: []string{"  ", ""}}},
		{"missing header", option.TrustedSourceRule{Peers: []string{"173.245.48.0/20"}}},
		{"invalid header", option.TrustedSourceRule{Header: "Bad Header", Peers: []string{"173.245.48.0/20"}}},
		{"invalid CIDR", option.TrustedSourceRule{Header: "CF-Connecting-IP", Peers: []string{"999.0.0.0/8"}}},
		{"hostname peer", option.TrustedSourceRule{Header: "CF-Connecting-IP", Peers: []string{"example.com"}}},
	}
	for _, tc := range badRules {
		if _, err := NewConfig(false, "", nil, []option.TrustedSourceRule{tc.rule}); err == nil {
			t.Errorf("%s: accepted", tc.name)
		} else if !strings.Contains(err.Error(), "trusted_source_rules") {
			t.Errorf("%s: error should mention trusted_source_rules: %v", tc.name, err)
		}
	}
	// One blank entry is skipped as long as a valid peer remains.
	config = mustRulesConfig(t, false, "", nil, []option.TrustedSourceRule{{
		Header: "CF-Connecting-IP", Peers: []string{"173.245.48.0/20", " "},
	}})
	if config.RuleCount() != 1 {
		t.Errorf("rule count = %d, want 1", config.RuleCount())
	}
}

// Rules: each vendor's peer list only trusts its own header; another
// vendor's header is never consulted; XFF fallback is right-to-left and
// skips edge addresses; zoned addresses are rejected.
func TestTrustedSourceRules(t *testing.T) {
	cfPeers := []string{"173.245.48.0/20", "2400:cb00::/32"}
	awsPeers := []string{"52.84.0.0/15", "2600:9000::/28"}
	gcorePeers := []string{"92.223.84.0/24", "2a03:90c0:62::/48"}
	rules := []option.TrustedSourceRule{
		{Header: "CF-Connecting-IP", Peers: cfPeers},
		{Header: "CloudFront-Viewer-Address", Peers: awsPeers, StripPort: true, FallbackXFF: true},
		{Header: "X-Real-IP", Peers: gcorePeers, FallbackXFF: true},
	}
	config := mustRulesConfig(t, false, "", nil, rules)
	cfPeer := "173.245.48.10:40000"
	awsPeer := "52.84.1.2:40000"
	awsPeer6 := "[2600:9000::1]:40000"
	gcorePeer := "92.223.84.9:40000"
	gcorePeer6 := "[2a03:90c0:62::72]:40000"

	// --- Cloudflare rule ---
	if got := config.SourceHTTP(ruleRequest(cfPeer, map[string]string{
		"CF-Connecting-IP": "203.0.113.55",
	})).String(); got != "203.0.113.55:40000" {
		t.Errorf("CF rule = %s, want 203.0.113.55:40000", got)
	}
	// CF peer with 4-in-6 / IPv6 sources and mapped peers.
	if got := config.SourceHTTP(ruleRequest("[::ffff:173.245.48.10]:40000", map[string]string{
		"CF-Connecting-IP": "::ffff:203.0.113.55",
	})).String(); got != "203.0.113.55:40000" {
		t.Errorf("CF rule mapped = %s, want 203.0.113.55:40000", got)
	}
	if got := config.SourceHTTP(ruleRequest("[2400:cb00::1]:40000", map[string]string{
		"CF-Connecting-IP": "2001:db8::9",
	})).String(); got != "[2001:db8::9]:40000" {
		t.Errorf("CF rule v6 = %s, want [2001:db8::9]:40000", got)
	}
	// CF header missing/invalid/edge/zoned/non-public: falls back to TCP peer, not XFF.
	for _, value := range []string{"", "garbage", "203.0.113.55, 198.51.100.7", "203.0.113.55:443", "fe80::1%eth0", "173.245.48.99", "10.0.0.1", "127.0.0.1"} {
		request := ruleRequest(cfPeer, map[string]string{"X-Forwarded-For": "198.51.100.7"})
		if value != "" {
			request.Header.Set("CF-Connecting-IP", value)
		}
		if got := config.SourceHTTP(request).String(); got != cfPeer {
			t.Errorf("CF rule value %q = %s, want peer %s", value, got, cfPeer)
		}
	}

	// --- AWS CloudFront rule: IPv4:port, IPv6:port, plain IP, unbracketed IPv6:port ---
	for _, value := range []string{"198.51.100.20:56789", "[2001:db8::20]:443", "198.51.100.20", "2001:db8::20", "2001:db8::20:46532"} {
		want := "198.51.100.20:40000"
		if strings.Contains(value, "::20") {
			want = "[2001:db8::20]:40000"
		}
		if got := config.SourceHTTP(ruleRequest(awsPeer, map[string]string{
			"CloudFront-Viewer-Address": value,
		})).String(); got != want {
			t.Errorf("AWS rule %q = %s, want %s", value, got, want)
		}
	}
	if got := config.SourceHTTP(ruleRequest(awsPeer6, map[string]string{
		"CloudFront-Viewer-Address": "[240e:1::5]:443",
	})).String(); got != "[240e:1::5]:40000" {
		t.Errorf("AWS rule v6 peer = %s, want [240e:1::5]:40000", got)
	}
	// AWS ambiguous unbracketed IPv6:1-4 digit port (valid as both IPv6 and
	// IPv6:port) is rejected and falls back to XFF.
	if got := config.SourceHTTP(ruleRequest(awsPeer, map[string]string{
		"CloudFront-Viewer-Address": "2001:db8::20:443",
		"X-Forwarded-For":           "203.0.113.77, 52.84.5.5",
	})).String(); got != "203.0.113.77:40000" {
		t.Errorf("AWS ambiguous Viewer-Address = %s, want XFF 203.0.113.77:40000", got)
	}
	// AWS private Viewer-Address is invalid → XFF fallback.
	if got := config.SourceHTTP(ruleRequest(awsPeer, map[string]string{
		"CloudFront-Viewer-Address": "10.0.0.5:443",
		"X-Forwarded-For":           "127.0.0.1, 203.0.113.77, 52.84.5.5",
	})).String(); got != "203.0.113.77:40000" {
		t.Errorf("AWS private Viewer-Address = %s, want XFF 203.0.113.77:40000", got)
	}
	// AWS duplicate Viewer-Address lines are invalid → XFF fallback;
	// duplicate X-Forwarded-For lines are combined before the right-to-left scan.
	dupCFVA := ruleRequest(awsPeer, nil)
	dupCFVA.Header.Add("CloudFront-Viewer-Address", "203.0.113.20:443")
	dupCFVA.Header.Add("CloudFront-Viewer-Address", "203.0.113.21:443")
	dupCFVA.Header.Add("X-Forwarded-For", "198.51.100.1")
	dupCFVA.Header.Add("X-Forwarded-For", "203.0.113.66, 52.84.1.1")
	if got := config.SourceHTTP(dupCFVA).String(); got != "203.0.113.66:40000" {
		t.Errorf("AWS duplicate headers = %s, want XFF 203.0.113.66:40000", got)
	}
	// Cloudflare duplicate CF-Connecting-IP lines are invalid → TCP peer.
	dupCF := ruleRequest(cfPeer, nil)
	dupCF.Header.Add("CF-Connecting-IP", "203.0.113.55")
	dupCF.Header.Add("CF-Connecting-IP", "203.0.113.56")
	if got := config.SourceHTTP(dupCF).String(); got != cfPeer {
		t.Errorf("CF duplicate header = %s, want peer %s", got, cfPeer)
	}
	// AWS: broken Viewer-Address (garbage, bracketed without port, list,
	// zoned, an edge address, or missing) falls back to the rightmost
	// valid non-edge XFF entry; the leftmost spoofed entry is ignored.
	for _, value := range []string{"", "garbage", "[2001:db8::20]", "198.51.100.20, 203.0.113.9", "fe80::1%eth0:443", "52.84.9.9:443"} {
		request := ruleRequest(awsPeer, map[string]string{
			"X-Forwarded-For": "198.51.100.1, 203.0.113.77, 52.84.5.5",
		})
		if value != "" {
			request.Header.Set("CloudFront-Viewer-Address", value)
		}
		if got := config.SourceHTTP(request).String(); got != "203.0.113.77:40000" {
			t.Errorf("AWS fallback %q = %s, want 203.0.113.77:40000", value, got)
		}
	}
	// AWS: XFF all-edge returns the rightmost valid (an edge address);
	// no valid XFF returns the peer.
	if got := config.SourceHTTP(ruleRequest(awsPeer, map[string]string{
		"X-Forwarded-For": "92.223.84.9, 52.84.5.5",
	})).String(); got != "52.84.5.5:40000" {
		t.Errorf("AWS all-edge XFF = %s, want 52.84.5.5:40000", got)
	}
	if got := config.SourceHTTP(ruleRequest(awsPeer, map[string]string{
		"X-Forwarded-For": "garbage, fe80::1%eth0",
	})).String(); got != awsPeer {
		t.Errorf("AWS invalid XFF = %s, want peer %s", got, awsPeer)
	}
	// AWS: XFF entries with ports are accepted and unmapped; zoned skipped.
	if got := config.SourceHTTP(ruleRequest(awsPeer, map[string]string{
		"X-Forwarded-For": "[fe80::1%eth0]:443, 198.51.100.30:1234, 52.84.5.5:443",
	})).String(); got != "198.51.100.30:40000" {
		t.Errorf("AWS XFF with ports = %s, want 198.51.100.30:40000", got)
	}

	// --- Gcore rule: X-Real-IP first, then XFF rightmost non-edge ---
	if got := config.SourceHTTP(ruleRequest(gcorePeer, map[string]string{
		"X-Real-IP":       "203.0.113.88",
		"X-Forwarded-For": "198.51.100.1",
	})).String(); got != "203.0.113.88:40000" {
		t.Errorf("Gcore rule = %s, want 203.0.113.88:40000", got)
	}
	if got := config.SourceHTTP(ruleRequest(gcorePeer, map[string]string{
		"X-Real-IP":       "1.2.3.4:443", // X-Real-IP is single IP: port is invalid here
		"X-Forwarded-For": "198.51.100.1, 203.0.113.66, 92.223.84.7",
	})).String(); got != "203.0.113.66:40000" {
		t.Errorf("Gcore XFF fallback = %s, want 203.0.113.66:40000", got)
	}
	if got := config.SourceHTTP(ruleRequest(gcorePeer6, map[string]string{
		"X-Real-IP":       "92.223.84.1", // edge address, not a client
		"X-Forwarded-For": "203.0.113.66, 52.84.1.1",
	})).String(); got != "203.0.113.66:40000" {
		t.Errorf("Gcore edge X-Real-IP = %s, want 203.0.113.66:40000", got)
	}
	if got := config.SourceHTTP(ruleRequest(gcorePeer, map[string]string{
		"X-Real-IP": "fe80::1%eth0",
	})).String(); got != gcorePeer {
		t.Errorf("Gcore zoned X-Real-IP = %s, want peer %s", got, gcorePeer)
	}

	// --- Cross-vendor spoofing is never honoured ---
	// AWS peer presents a forged CF-Connecting-IP (and Gcore X-Real-IP):
	// only the AWS rule applies, so neither is trusted.
	if got := config.SourceHTTP(ruleRequest(awsPeer, map[string]string{
		"CF-Connecting-IP": "203.0.113.99",
		"X-Real-IP":        "203.0.113.98",
	})).String(); got != awsPeer {
		t.Errorf("AWS peer forged CF/Gcore headers = %s, want peer %s", got, awsPeer)
	}
	// Gcore peer presents a forged CF-Connecting-IP / Viewer-Address.
	if got := config.SourceHTTP(ruleRequest(gcorePeer, map[string]string{
		"CF-Connecting-IP":          "203.0.113.99",
		"CloudFront-Viewer-Address": "203.0.113.97:443",
	})).String(); got != gcorePeer {
		t.Errorf("Gcore peer forged CF/AWS headers = %s, want peer %s", got, gcorePeer)
	}
	// A direct peer (inside no rule) forging every header is ignored,
	// even if legacy header mode / trusted XFF are configured alongside.
	directConfig := mustRulesConfig(t, true, "CF-Connecting-IP", []string{"10.0.0.0/8"}, rules)
	directPeers := []*http.Request{}
	directPeers = append(directPeers, ruleRequest("192.0.2.1:12345", map[string]string{
		"CF-Connecting-IP":          "203.0.113.99",
		"CloudFront-Viewer-Address": "203.0.113.97:443",
		"X-Real-IP":                 "203.0.113.96",
	}))
	for _, request := range directPeers {
		if got := directConfig.SourceHTTP(request).String(); got != "192.0.2.1:12345" {
			t.Errorf("direct peer forged headers = %s, want 192.0.2.1:12345", got)
		}
	}
	// Direct peer with trusted_x_forwarded_for alone: stock first-XFF behaviour.
	if got := mustRulesConfig(t, true, "", nil, rules).SourceHTTP(ruleRequest("192.0.2.1:12345", map[string]string{
		"CF-Connecting-IP": "203.0.113.99",
		"X-Forwarded-For":  "198.51.100.7, 203.0.113.9",
	})).String(); got != "198.51.100.7:12345" {
		t.Errorf("direct trusted XFF = %s, want 198.51.100.7:12345", got)
	}

	// --- Rule match beats the legacy header, and never cross-falls-back ---
	legacy := mustRulesConfig(t, false, "CF-Connecting-IP", []string{"52.84.0.0/15", "92.223.84.0/24", "173.245.48.0/20"}, rules)
	// AWS peer with a Viewer-Address missing: the legacy CF header must
	// NOT be consulted (it matches the peer list), peer is returned.
	if got := legacy.SourceHTTP(ruleRequest(awsPeer, map[string]string{
		"CF-Connecting-IP": "203.0.113.99",
	})).String(); got != awsPeer {
		t.Errorf("AWS peer fell through to legacy header = %s, want peer %s", got, awsPeer)
	}
	// Gcore peer with a valid X-Real-IP: the rule wins over CF header.
	if got := legacy.SourceHTTP(ruleRequest(gcorePeer, map[string]string{
		"X-Real-IP":        "203.0.113.88",
		"CF-Connecting-IP": "203.0.113.99",
	})).String(); got != "203.0.113.88:40000" {
		t.Errorf("Gcore rule should beat legacy header = %s", got)
	}
	// Peer inside no rule but inside legacy trusted_source_peers: legacy
	// header mode applies.
	if got := legacy.SourceHTTP(ruleRequest("173.245.48.10:40000", map[string]string{
		"CF-Connecting-IP": "203.0.113.55",
	})).String(); got != "203.0.113.55:40000" {
		t.Errorf("legacy fallthrough = %s, want 203.0.113.55:40000", got)
	}
	// Peer in no rule and not in legacy peers: nothing trusted.
	if got := legacy.SourceHTTP(ruleRequest("192.0.2.1:12345", map[string]string{
		"CF-Connecting-IP": "203.0.113.55",
	})).String(); got != "192.0.2.1:12345" {
		t.Errorf("untrusted peer = %s, want 192.0.2.1:12345", got)
	}
}

// A rule's XFF fallback skips every rule's edge ranges, not only the
// matched rule's own list, matching the panel's xffRightmostClientIP.
func TestTrustedSourceRuleXFFSkipsAllEdgeRanges(t *testing.T) {
	config := mustRulesConfig(t, false, "", nil, []option.TrustedSourceRule{
		{Header: "CF-Connecting-IP", Peers: []string{"173.245.48.0/20"}},
		{Header: "CloudFront-Viewer-Address", Peers: []string{"52.84.0.0/15"}, StripPort: true, FallbackXFF: true},
	})
	if got := config.SourceHTTP(ruleRequest("52.84.1.2:40000", map[string]string{
		"X-Forwarded-For": "203.0.113.10, 173.245.48.7",
	})).String(); got != "203.0.113.10:40000" {
		t.Errorf("XFF should skip another rule's edge range too: %s", got)
	}
}

func TestGate(t *testing.T) {
	peer := M.ParseSocksaddr("192.0.2.1:12345")
	if source, gate := mustConfig(t, true, "", nil).Gate(peer, nil); gate {
		t.Errorf("trusted xff gate = true (%s), want stock passthrough", source)
	}
	if source, gate := mustConfig(t, false, "", nil).Gate(peer, nil); !gate || source.String() != "192.0.2.1:12345" {
		t.Errorf("default gate = %v %s, want true 192.0.2.1:12345", gate, source)
	}
	if source, gate := mustConfig(t, false, "CF-Connecting-IP", nil).Gate(peer, map[string]string{"cf-connecting-ip": "203.0.113.55"}); !gate || source.String() != "203.0.113.55:12345" {
		t.Errorf("header gate = %v %s, want true 203.0.113.55:12345", gate, source)
	}
	if source, gate := mustConfig(t, false, "CF-Connecting-IP", []string{"10.0.0.0/8"}).Gate(peer, map[string]string{"cf-connecting-ip": "203.0.113.55"}); !gate || source.String() != "192.0.2.1:12345" {
		t.Errorf("unlisted peer gate = %v %s, want true 192.0.2.1:12345", gate, source)
	}

	// Rules: the gate is always closed on a matched rule (even when the
	// result is the peer), so the library's XFF-derived source is
	// overridden; the sniffed headers feed the rule.
	rules := []option.TrustedSourceRule{
		{Header: "CloudFront-Viewer-Address", Peers: []string{"52.84.0.0/15"}, StripPort: true, FallbackXFF: true},
	}
	config := mustRulesConfig(t, true, "", nil, rules)
	awsPeer := M.ParseSocksaddr("52.84.1.2:40000")
	names := config.SniffNames(awsPeer)
	if strings.ToLower(strings.Join(names, ",")) != "cloudfront-viewer-address,x-forwarded-for" {
		t.Errorf("SniffNames = %v", names)
	}
	if got := config.SniffNames(peer); len(got) != 0 {
		t.Errorf("SniffNames for unmatched peer = %v, want none", got)
	}
	source, gate := config.Gate(awsPeer, map[string]string{
		"cloudfront-viewer-address": "198.51.100.20:56789",
	})
	if !gate || source.String() != "198.51.100.20:40000" {
		t.Errorf("AWS gate = %v %s, want true 198.51.100.20:40000", gate, source)
	}
	source, gate = config.Gate(awsPeer, map[string]string{
		"cloudfront-viewer-address": "garbage",
		"x-forwarded-for":           "198.51.100.1, 203.0.113.77, 52.84.5.5",
	})
	if !gate || source.String() != "203.0.113.77:40000" {
		t.Errorf("AWS gate XFF fallback = %v %s, want true 203.0.113.77:40000", gate, source)
	}
	// Unmatched peer with trusted_x_forwarded_for: passthrough, and no
	// sniffing needed.
	if source, gate = config.Gate(peer, nil); gate || source.String() != "192.0.2.1:12345" {
		t.Errorf("unmatched peer gate = %v %s, want false 192.0.2.1:12345", gate, source)
	}
	// Legacy header mode still sniffs its single header.
	legacy := mustConfig(t, false, "CF-Connecting-IP", nil)
	if names := legacy.SniffNames(peer); strings.ToLower(strings.Join(names, ",")) != "cf-connecting-ip" {
		t.Errorf("legacy SniffNames = %v", names)
	}
	if source, gate = legacy.Gate(peer, map[string]string{"cf-connecting-ip": "203.0.113.55"}); !gate || source.String() != "203.0.113.55:12345" {
		t.Errorf("legacy gate = %v %s", gate, source)
	}
}

func TestResolveMetadata(t *testing.T) {
	rules := []option.TrustedSourceRule{
		{Header: "CloudFront-Viewer-Address", Peers: []string{"52.84.0.0/15"}, StripPort: true, FallbackXFF: true},
		{Header: "X-Real-IP", Peers: []string{"92.223.84.0/24"}, FallbackXFF: true},
	}
	config := mustRulesConfig(t, true, "", nil, rules)
	lookup := func(headers map[string]string) HeaderLookup {
		return func(name string) string { return headers[strings.ToLower(name)] }
	}
	awsPeer := M.ParseSocksaddr("52.84.1.2:40000")
	source, handled := config.ResolveMetadata(awsPeer, lookup(map[string]string{
		"cloudfront-viewer-address": "198.51.100.20:56789",
	}))
	if !handled || source.String() != "198.51.100.20:40000" {
		t.Errorf("metadata AWS = %v %s", handled, source)
	}
	source, handled = config.ResolveMetadata(awsPeer, lookup(map[string]string{
		"cf-connecting-ip": "203.0.113.99",
	}))
	if !handled || source.String() != "52.84.1.2:40000" {
		t.Errorf("metadata AWS forged CF header = %v %s, want peer", handled, source)
	}
	source, handled = config.ResolveMetadata(awsPeer, lookup(map[string]string{
		"x-forwarded-for": "198.51.100.1, 203.0.113.77, 52.84.5.5",
	}))
	if !handled || source.String() != "203.0.113.77:40000" {
		t.Errorf("metadata AWS XFF = %v %s", handled, source)
	}
	gcorePeer := M.ParseSocksaddr("92.223.84.9:40000")
	source, handled = config.ResolveMetadata(gcorePeer, lookup(map[string]string{
		"x-real-ip": "203.0.113.88",
	}))
	if !handled || source.String() != "203.0.113.88:40000" {
		t.Errorf("metadata Gcore = %v %s", handled, source)
	}
	// Unmatched peer: not handled, caller may apply stock XFF.
	direct := M.ParseSocksaddr("192.0.2.1:12345")
	if _, handled = config.ResolveMetadata(direct, lookup(map[string]string{"x-real-ip": "203.0.113.88"})); handled {
		t.Error("unmatched peer should not be handled")
	}
	// Legacy header mode is handled.
	legacy := mustConfig(t, true, "CF-Connecting-IP", nil)
	source, handled = legacy.ResolveMetadata(direct, lookup(map[string]string{"cf-connecting-ip": "203.0.113.55"}))
	if !handled || source.String() != "203.0.113.55:12345" {
		t.Errorf("legacy metadata = %v %s", handled, source)
	}
	if _, handled = mustConfig(t, true, "", nil).ResolveMetadata(direct, nil); handled {
		t.Error("legacy XFF-only should not be handled by ResolveMetadata")
	}
}

func TestSniffHeader(t *testing.T) {
	raw := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\ncf-connecting-ip: 203.0.113.55\r\nX-Forwarded-For: 198.51.100.7\r\n\r\nPAYLOAD"
	value, replay, err := SniffHeader(strings.NewReader(raw), "CF-Connecting-IP")
	if err != nil {
		t.Fatal(err)
	}
	if value != "203.0.113.55" {
		t.Errorf("value = %q, want 203.0.113.55", value)
	}
	replayed, err := io.ReadAll(replay)
	if err != nil {
		t.Fatal(err)
	}
	if string(replayed) != raw {
		t.Errorf("replay mismatch:\n got %q\nwant %q", replayed, raw)
	}
	// Missing header: empty value, stream intact.
	value, replay, err = SniffHeader(strings.NewReader(raw), "X-Real-IP")
	if err != nil || value != "" {
		t.Errorf("missing header: value=%q err=%v", value, err)
	}
	if replayed, _ := io.ReadAll(replay); string(replayed) != raw {
		t.Error("replay mismatch for missing header")
	}
	// Unterminated head errors instead of buffering forever.
	if _, _, err := SniffHeader(strings.NewReader("GET / HTTP/1.1\r\nHost: x"), "X-Real-IP"); err == nil {
		t.Error("unterminated head accepted")
	}
	if _, _, err := SniffHeader(strings.NewReader(strings.Repeat("A", MaxSniffHeadBytes+1)), "X-Real-IP"); err == nil {
		t.Error("oversized head accepted")
	}
}

func TestSniffHeaders(t *testing.T) {
	raw := "GET / HTTP/1.1\r\nHost: x\r\nCloudFront-Viewer-Address: 198.51.100.20:56789\r\nx-forwarded-for: 198.51.100.1, 203.0.113.2\r\nX-Forwarded-For: 10.0.0.1\r\n\r\nBODY"
	values, replay, err := SniffHeaders(strings.NewReader(raw), []string{"CloudFront-Viewer-Address", "X-Forwarded-For", "X-Real-IP"})
	if err != nil {
		t.Fatal(err)
	}
	if values["cloudfront-viewer-address"] != "198.51.100.20:56789" {
		t.Errorf("viewer = %q", values["cloudfront-viewer-address"])
	}
	// Duplicate header lines are joined with commas (XFF becomes one list;
	// a duplicated single-value header becomes invalid when parsed later).
	if values["x-forwarded-for"] != "198.51.100.1, 203.0.113.2,10.0.0.1" {
		t.Errorf("xff = %q", values["x-forwarded-for"])
	}
	// Duplicate single-value header: joined with comma → strict parse rejects it.
	rawDup := "GET / HTTP/1.1\r\nHost: x\r\nCF-Connecting-IP: 203.0.113.55\r\nCF-Connecting-IP: 203.0.113.66\r\n\r\n"
	dupVals, _, err := SniffHeaders(strings.NewReader(rawDup), []string{"CF-Connecting-IP"})
	if err != nil {
		t.Fatal(err)
	}
	if dupVals["cf-connecting-ip"] != "203.0.113.55,203.0.113.66" {
		t.Errorf("duplicate single header = %q, want comma-joined", dupVals["cf-connecting-ip"])
	}
	if _, ok := values["x-real-ip"]; ok {
		t.Errorf("absent header should not be in map: %v", values)
	}
	replayed, err := io.ReadAll(replay)
	if err != nil {
		t.Fatal(err)
	}
	if string(replayed) != raw {
		t.Errorf("replay mismatch:\n got %q\nwant %q", replayed, raw)
	}
	if _, _, err := SniffHeaders(strings.NewReader("GET / HTTP/1.1\r\nHost: x"), []string{"X-Real-IP"}); err == nil {
		t.Error("unterminated head accepted")
	}
}
