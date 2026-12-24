package xhttp

import (
	"net/http"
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
