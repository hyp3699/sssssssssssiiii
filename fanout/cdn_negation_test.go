package main

import "testing"

// 备注写明不走 CDN 的不能当 CDN 行；常见 CDN 写法照旧认。
func TestIsCDNRemarkNegation(t *testing.T) {
	neg := []string{
		"HK-noCDN", "NoCDN", "nocdn", "HK no-cdn", "JP_no_cdn", "non-CDN", "US NON CDN",
		"非CDN", "无CDN", "不走CDN", "不走 CDN", "直连(无CDN)", "直连-CDN备用", "without CDN",
		"HK-noCDN%20%E7%9B%B4%E8%BF%9E", "%E9%9D%9ECDN",
	}
	for _, r := range neg {
		if isCDNRemark(r) {
			t.Errorf("%q 不该算 CDN", r)
		}
	}
	pos := []string{
		"vless-ws-1_cdn", "HK-cdn", "cdn-hk", "CDN 优选", "Tokyo CDN", "reno-cdn", "HK_CDN",
		"vmess-ws-2_cdn", "CDN%20%E4%BC%98%E9%80%89", "Hong Kong CDN",
	}
	for _, r := range pos {
		if !isCDNRemark(r) {
			t.Errorf("%q 应算 CDN", r)
		}
	}
}

// 删节点「删 CDN」走 CDNDomains = nodeCDNDomains：否定备注的行不出域名。
func TestNodeCDNDomainsSkipsNegated(t *testing.T) {
	n := &node{Links: []string{
		"vless://u@1.2.3.4:443?security=tls&sni=direct.example.com#HK-noCDN",
		"vless://u@1.2.3.4:443?security=tls&sni=direct2.example.com#%E7%9B%B4%E8%BF%9E(%E6%97%A0CDN)",
		"vless://u@cf.ip:443?security=tls&sni=cdn.example.com#vless-ws-1_cdn",
	}}
	got := nodeCDNDomains(n)
	if len(got) != 1 || got[0] != "cdn.example.com" {
		t.Fatalf("got %v", got)
	}
	if isPreservedLinkLine("vless://u@1.2.3.4:443?security=tls&sni=a.example.com#HK_no_cdn") {
		t.Fatal("HK_no_cdn 不该当 CDN 行保留")
	}
	if !isPreservedLinkLine("vless://u@1.2.3.4:443?security=tls&sni=a.example.com#vless-ws-1_cdn") {
		t.Fatal("_cdn 行应保留")
	}
}
