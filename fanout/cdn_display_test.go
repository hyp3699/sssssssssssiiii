package main

// v1.5.33：CDN 显示 bug 回归——fillNodeRuntime 里 CDNDomains 的计算
// 曾经在 n.Links 赋值之前（Links 还是空），列表与详情返回的
// cdn_domains 永远是空，节点卡片上从不显示 CDN 标签、CDN 弹窗
// “已开的 CDN”也永远是“还没有开 CDN”。CDN 本身是开成功了的，
// 只是显示读不到。

import (
	"os"
	"path/filepath"
	"testing"
)

func findTestNode(t *testing.T, nodes []*node, file string) *node {
	t.Helper()
	for _, n := range nodes {
		if n.File == file {
			return n
		}
	}
	t.Fatalf("节点列表里找不到 %s", file)
	return nil
}

func TestCDNDomainsFromLinks(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	// 链接文件里一条直连、一条带 _cdn 备注的 CDN 链接。
	direct := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@1.2.3.4:23457?encryption=none&security=none&type=ws&path=/abcd-ws#vless-ws-1"
	cdn := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cf.877774.xyz:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/abcd-ws#test_cdn"
	if err := os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte(direct+"\n"+cdn+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	nodes, err := listNodes()
	if err != nil {
		t.Fatal(err)
	}
	n := findTestNode(t, nodes, "vless-ws-1.json")
	if len(n.CDNDomains) != 1 || n.CDNDomains[0] != "cdn.example.com" {
		t.Errorf("cdn_domains 应是 [cdn.example.com]，实际 %v", n.CDNDomains)
	}
}

func TestEnableCDNDisplaysDomain(t *testing.T) {
	mock, _ := setupCF(t)
	lp, _ := setupPanel(t)
	cr := setupNamedCredForCF(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	domain, _, err := enableCDN(cr, "vless-ws-1.json", "example.com", "cdn")
	if err != nil {
		t.Fatalf("开启 CDN 应成功，实际 %v", err)
	}
	if domain != "cdn.example.com" {
		t.Fatalf("CDN 域名应是 cdn.example.com，实际 %s", domain)
	}
	nodes, err := listNodes()
	if err != nil {
		t.Fatal(err)
	}
	n := findTestNode(t, nodes, "vless-ws-1.json")
	if len(n.CDNDomains) != 1 || n.CDNDomains[0] != "cdn.example.com" {
		t.Errorf("开启 CDN 后详情里的 cdn_domains 应非空，实际 %v", n.CDNDomains)
	}
	// mock 侧也确实写了 DNS 与回源规则（CDN 本身开成功了）。
	foundDNS := false
	for _, rec := range mock.dns {
		if str(rec["name"]) == "cdn.example.com" {
			foundDNS = true
		}
	}
	if !foundDNS {
		t.Errorf("CDN 的 DNS 解析没写进去，mock DNS=%v", mock.dns)
	}
	// 关掉后 cdn_domains 为空。
	if err := disableCDN(cr, "vless-ws-1.json", "cdn.example.com"); err != nil {
		t.Fatalf("关闭 CDN 应成功，实际 %v", err)
	}
	nodes, err = listNodes()
	if err != nil {
		t.Fatal(err)
	}
	n = findTestNode(t, nodes, "vless-ws-1.json")
	if len(n.CDNDomains) != 0 {
		t.Errorf("关闭 CDN 后 cdn_domains 应为空，实际 %v", n.CDNDomains)
	}
}
