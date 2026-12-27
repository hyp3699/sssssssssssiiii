package xhttp

import (
	"net/http"
	"strings"
	"testing"
)

func TestTrustedXForwardedFor(t *testing.T) {
	newRequest := func() *http.Request {
		r, err := http.NewRequest(http.MethodGet, "http://example.com/xhttp", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.RemoteAddr = "192.0.2.1:12345"
		r.Header.Set("X-Forwarded-For", "198.51.100.7, 203.0.113.9")
		return r
	}

	// Default: XFF ignored, source is the TCP peer.
	untrusted := &Server{}
	if got := untrusted.sourceAddress(newRequest()).String(); got != "192.0.2.1:12345" {
		t.Errorf("untrusted sourceAddress = %s, want 192.0.2.1:12345", got)
	}
	if got := untrusted.parseRemote(newRequest()).String(); got != "192.0.2.1:12345" {
		t.Errorf("untrusted parseRemote = %s, want 192.0.2.1:12345", got)
	}

	// Trusted: first XFF entry wins, peer port kept (stock behaviour).
	trusted := &Server{opts: Options{TrustedXForwardedFor: true}}
	if got := trusted.sourceAddress(newRequest()).String(); got != "198.51.100.7:12345" {
		t.Errorf("trusted sourceAddress = %s, want 198.51.100.7:12345", got)
	}
	if got := trusted.parseRemote(newRequest()).String(); got != "198.51.100.7:0" {
		t.Errorf("trusted parseRemote = %s, want 198.51.100.7:0", got)
	}
}

func TestTrustedSourceHeader(t *testing.T) {
	newRequest := func() *http.Request {
		r, err := http.NewRequest(http.MethodGet, "http://example.com/xhttp", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.RemoteAddr = "192.0.2.1:12345"
		r.Header.Set("X-Forwarded-For", "198.51.100.7")
		r.Header.Set("CF-Connecting-IP", "203.0.113.55")
		return r
	}
	newServer := func(peers []string) *Server {
		parsed, err := parseTrustedSourcePeers(peers)
		if err != nil {
			t.Fatal(err)
		}
		return &Server{
			opts: Options{
				TrustedXForwardedFor: true,
				TrustedSourceHeader:  "CF-Connecting-IP",
				TrustedSourcePeers:   peers,
			},
			trustedSourcePeers: parsed,
		}
	}

	// Header mode wins over XFF; peer port kept in sourceAddress.
	server := newServer(nil)
	if got := server.sourceAddress(newRequest()).String(); got != "203.0.113.55:12345" {
		t.Errorf("header sourceAddress = %s, want 203.0.113.55:12345", got)
	}
	if got := server.parseRemote(newRequest()).String(); got != "203.0.113.55:0" {
		t.Errorf("header parseRemote = %s, want 203.0.113.55:0", got)
	}
	// Peer inside the list: honoured. Outside: ignored, no XFF fallback.
	if got := newServer([]string{"192.0.2.0/24"}).sourceAddress(newRequest()).String(); got != "203.0.113.55:12345" {
		t.Errorf("peer in list = %s, want 203.0.113.55:12345", got)
	}
	if got := newServer([]string{"10.0.0.0/8"}).sourceAddress(newRequest()).String(); got != "192.0.2.1:12345" {
		t.Errorf("peer outside list = %s, want 192.0.2.1:12345", got)
	}
	// Missing/invalid header value falls back to the peer, never XFF.
	for _, value := range []string{"", "garbage", "203.0.113.55, 198.51.100.7"} {
		r := newRequest()
		if value == "" {
			r.Header.Del("CF-Connecting-IP")
		} else {
			r.Header.Set("CF-Connecting-IP", value)
		}
		if got := server.sourceAddress(r).String(); got != "192.0.2.1:12345" {
			t.Errorf("value %q: = %s, want 192.0.2.1:12345", value, got)
		}
	}
	// Invalid peers are a config error at validate time.
	if err := (Options{TrustedSourcePeers: []string{"999.0.0.0/8"}}).Validate(); err == nil {
		t.Error("invalid trusted_source_peers accepted by Validate")
	}
	if err := (Options{TrustedSourceHeader: "Bad Header"}).Validate(); err == nil {
		t.Error("invalid trusted_source_header accepted by Validate")
	}
}

func TestTrustedSourceRules(t *testing.T) {
	ruleReq := func(remoteAddr string, headers map[string]string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, "http://example.com/xhttp", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.RemoteAddr = remoteAddr
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		return r
	}
	newRulesServer := func(rules ...TrustedSourceRule) *Server {
		compiled, err := parseTrustedSourceRules(rules)
		if err != nil {
			t.Fatal(err)
		}
		return &Server{
			opts:               Options{TrustedSourceRules: rules},
			trustedSourceRules: compiled,
		}
	}
	rules := []TrustedSourceRule{
		{Header: "CF-Connecting-IP", Peers: []string{"173.245.48.0/20"}},
		{Header: "CloudFront-Viewer-Address", Peers: []string{"52.84.0.0/15"}, StripPort: true, FallbackXFF: true},
		{Header: "X-Real-IP", Peers: []string{"92.223.84.0/24"}, FallbackXFF: true},
	}
	server := newRulesServer(rules...)

	// Cloudflare rule.
	if got := server.sourceAddress(ruleReq("173.245.48.10:12345", map[string]string{
		"CF-Connecting-IP": "203.0.113.55",
	})).String(); got != "203.0.113.55:12345" {
		t.Errorf("CF rule sourceAddress = %s, want 203.0.113.55:12345", got)
	}
	if got := server.parseRemote(ruleReq("173.245.48.10:12345", map[string]string{
		"CF-Connecting-IP": "203.0.113.55",
	})).String(); got != "203.0.113.55:0" {
		t.Errorf("CF rule parseRemote = %s, want 203.0.113.55:0", got)
	}

	// AWS: IPv4:port, IPv6:port, plain IP.
	for in, want := range map[string]string{
		"198.51.100.20:56789": "198.51.100.20:12345",
		"[240e:1::5]:443":     "[240e:1::5]:12345",
		"198.51.100.20":       "198.51.100.20:12345",
	} {
		if got := server.sourceAddress(ruleReq("52.84.1.2:12345", map[string]string{
			"CloudFront-Viewer-Address": in,
		})).String(); got != want {
			t.Errorf("AWS rule %q = %s, want %s", in, got, want)
		}
	}
	// AWS: missing/broken/edge header falls back to rightmost non-edge XFF.
	for _, in := range []string{"", "garbage", "fe80::1%eth0:443", "52.84.9.9:443"} {
		headers := map[string]string{"X-Forwarded-For": "198.51.100.1, 203.0.113.77, 52.84.5.5"}
		if in != "" {
			headers["CloudFront-Viewer-Address"] = in
		}
		if got := server.sourceAddress(ruleReq("52.84.1.2:12345", headers)).String(); got != "203.0.113.77:12345" {
			t.Errorf("AWS XFF fallback %q = %s, want 203.0.113.77:12345", in, got)
		}
	}

	// Gcore: X-Real-IP first, then XFF rightmost non-edge.
	if got := server.sourceAddress(ruleReq("92.223.84.9:12345", map[string]string{
		"X-Real-IP":       "203.0.113.88",
		"X-Forwarded-For": "198.51.100.1",
	})).String(); got != "203.0.113.88:12345" {
		t.Errorf("Gcore rule = %s, want 203.0.113.88:12345", got)
	}
	if got := server.sourceAddress(ruleReq("92.223.84.9:12345", map[string]string{
		"X-Real-IP":       "fe80::1%eth0",
		"X-Forwarded-For": "198.51.100.1, 203.0.113.66, 92.223.84.7",
	})).String(); got != "203.0.113.66:12345" {
		t.Errorf("Gcore XFF fallback = %s, want 203.0.113.66:12345", got)
	}

	// Cross-vendor spoofing: AWS peer with forged CF/Gcore headers is not trusted.
	if got := server.sourceAddress(ruleReq("52.84.1.2:12345", map[string]string{
		"CF-Connecting-IP": "203.0.113.99",
		"X-Real-IP":        "203.0.113.98",
	})).String(); got != "52.84.1.2:12345" {
		t.Errorf("AWS peer forged CF/Gcore headers = %s, want peer", got)
	}
	if got := server.sourceAddress(ruleReq("92.223.84.9:12345", map[string]string{
		"CF-Connecting-IP":          "203.0.113.99",
		"CloudFront-Viewer-Address": "203.0.113.97:443",
	})).String(); got != "92.223.84.9:12345" {
		t.Errorf("Gcore peer forged CF/AWS headers = %s, want peer", got)
	}
	// Direct peer forging all headers is ignored.
	if got := server.sourceAddress(ruleReq("192.0.2.1:12345", map[string]string{
		"CF-Connecting-IP":          "203.0.113.99",
		"CloudFront-Viewer-Address": "203.0.113.97:443",
		"X-Real-IP":                 "203.0.113.96",
		"X-Forwarded-For":           "203.0.113.95",
	})).String(); got != "192.0.2.1:12345" {
		t.Errorf("direct peer forged headers = %s, want 192.0.2.1:12345", got)
	}
	// Rule match beats the legacy trusted_source_header (no cross-vendor fallback).
	legacy := newRulesServer(rules...)
	legacy.opts.TrustedSourceHeader = "CF-Connecting-IP"
	legacy.opts.TrustedSourcePeers = []string{"52.84.0.0/15", "173.245.48.0/20"}
	legacyPeers, err := parseTrustedSourcePeers(legacy.opts.TrustedSourcePeers)
	if err != nil {
		t.Fatal(err)
	}
	legacy.trustedSourcePeers = legacyPeers
	if got := legacy.sourceAddress(ruleReq("52.84.1.2:12345", map[string]string{
		"CF-Connecting-IP": "203.0.113.99",
	})).String(); got != "52.84.1.2:12345" {
		t.Errorf("AWS peer fell through to legacy header = %s, want peer", got)
	}

	// Validation: empty peers / bad header / bad CIDR are rejected.
	for name, rule := range map[string]TrustedSourceRule{
		"empty peers":    {Header: "CF-Connecting-IP"},
		"blank peers":    {Header: "CF-Connecting-IP", Peers: []string{" "}},
		"missing header": {Peers: []string{"173.245.48.0/20"}},
		"invalid header": {Header: "Bad Header", Peers: []string{"173.245.48.0/20"}},
		"invalid CIDR":   {Header: "CF-Connecting-IP", Peers: []string{"999.0.0.0/8"}},
	} {
		if err := (Options{TrustedSourceRules: []TrustedSourceRule{rule}}).Validate(); err == nil {
			t.Errorf("%s accepted by Validate", name)
		} else if !strings.Contains(err.Error(), "trusted_source_rules") {
			t.Errorf("%s error should mention trusted_source_rules: %v", name, err)
		}
		if _, err := parseTrustedSourceRules([]TrustedSourceRule{rule}); err == nil {
			t.Errorf("%s accepted by parseTrustedSourceRules", name)
		}
	}
	if err := (Options{TrustedSourceRules: rules}).Validate(); err != nil {
		t.Errorf("valid rules rejected by Validate: %v", err)
	}
}
