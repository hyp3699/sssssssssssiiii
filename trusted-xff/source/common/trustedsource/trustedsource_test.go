package trustedsource

import (
	"io"
	"net/http"
	"strings"
	"testing"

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
	config, err := NewConfig(xff, header, peers)
	if err != nil {
		t.Fatal(err)
	}
	return config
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
	if _, err := NewConfig(false, "CF-Connecting-IP", []string{"999.0.0.0/8"}); err == nil {
		t.Error("invalid CIDR accepted")
	}
	if _, err := NewConfig(false, "CF-Connecting-IP", []string{"example.com"}); err == nil {
		t.Error("hostname peer accepted")
	}
	if _, err := NewConfig(false, "Bad Header", nil); err == nil {
		t.Error("invalid header name accepted")
	}
	// Peers without a header are accepted and ignored.
	config := mustConfig(t, false, "", []string{"10.0.0.0/8"})
	if config.HeaderMode() {
		t.Error("header mode on without header")
	}
}

func TestGate(t *testing.T) {
	peer := M.ParseSocksaddr("192.0.2.1:12345")
	if source, gate := mustConfig(t, true, "", nil).Gate(peer, ""); gate {
		t.Errorf("trusted xff gate = true (%s), want stock passthrough", source)
	}
	if source, gate := mustConfig(t, false, "", nil).Gate(peer, "203.0.113.55"); !gate || source.String() != "192.0.2.1:12345" {
		t.Errorf("default gate = %v %s, want true 192.0.2.1:12345", gate, source)
	}
	if source, gate := mustConfig(t, false, "CF-Connecting-IP", nil).Gate(peer, "203.0.113.55"); !gate || source.String() != "203.0.113.55:12345" {
		t.Errorf("header gate = %v %s, want true 203.0.113.55:12345", gate, source)
	}
	if source, gate := mustConfig(t, false, "CF-Connecting-IP", []string{"10.0.0.0/8"}).Gate(peer, "203.0.113.55"); !gate || source.String() != "192.0.2.1:12345" {
		t.Errorf("unlisted peer gate = %v %s, want true 192.0.2.1:12345", gate, source)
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
