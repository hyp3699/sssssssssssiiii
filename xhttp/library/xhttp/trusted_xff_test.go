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
