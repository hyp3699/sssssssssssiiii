package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPSOnly(t *testing.T) {
	a, _, err := NewAuth(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := httpsOnly(a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	cases := []struct {
		hdr  map[string]string
		want int
	}{
		{nil, 403},
		{map[string]string{"X-Forwarded-Proto": "http"}, 403},
		// S3：光带 X-Forwarded-Proto: https 不够，必须是可信反代
		// （带 X-Fanout-Proxy 密钥）转来的才放行。
		{map[string]string{"X-Forwarded-Proto": "https"}, 403},
		{map[string]string{"X-Forwarded-Proto": "https", "X-Fanout-Proxy": "wrong-key"}, 403},
		{map[string]string{"X-Fanout-Local": "x"}, 204},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Fatalf("%v: got %d want %d", c.hdr, w.Code, c.want)
		}
	}
	// 可信反代（带对密钥）转来的 https 应放行
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Fanout-Proxy", currentProxyKey())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("可信反代 https 应放行，实际 %d", w.Code)
	}
	if got := (WebSettings{Port: 9}).listenAddrString(); got != "127.0.0.1:9" {
		t.Fatal(got)
	}
}
