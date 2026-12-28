package main

import (
	"strings"
	"testing"
)

// v1.10.4：自签证书有 SHA-256 指纹时，添加节点生成的链接用 pinSHA256 固定校验，
// 不自动开启 insecure / allow_insecure（客户端「允许不安全的连接」不再被打开）。
func TestV1104SelfSignedPinLinksOmitInsecure(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	pin := certFingerprints(lp.SelfCert).PinSHA256
	if pin == "" {
		t.Fatal("测试自签证书没有指纹")
	}
	for _, tc := range []struct {
		proto, transport, security, scheme string
	}{
		{"hysteria2", "native", "tls", "hysteria2://"},
		{"tuic", "native", "tls", "tuic://"},
		{"anytls", "native", "tls", "anytls://"},
	} {
		n, err := createNode(nodeCreateSpec{
			Protocol: tc.proto, Transport: tc.transport, Security: tc.security,
			// 即使提交时勾了 allow_insecure，自签带指纹也不应开启
			AllowInsecure: true,
		})
		if err != nil {
			t.Fatalf("创建 %s 失败: %v", tc.proto, err)
		}
		links := readNodeLinks(n)
		if len(links) == 0 {
			t.Fatalf("%s 没生成链接", tc.proto)
		}
		found := false
		for _, l := range links {
			if !strings.HasPrefix(l, tc.scheme) {
				continue
			}
			found = true
			if !strings.Contains(l, "pinSHA256="+pin) {
				t.Errorf("%s 链接缺少自签证书指纹: %s", tc.proto, l)
			}
			if strings.Contains(l, "insecure=1") || strings.Contains(l, "allowInsecure=1") || strings.Contains(l, "allow_insecure=1") {
				t.Errorf("%s 自签带指纹链接不应开启不安全连接: %s", tc.proto, l)
			}
		}
		if !found {
			t.Errorf("%s 没生成 %s 链接: %v", tc.proto, tc.scheme, links)
		}
		if meta := loadNodeMeta(n.File); meta.AllowInsecure {
			t.Errorf("%s 自签带指纹节点不应记录 allow_insecure: %+v", tc.proto, meta)
		}
	}
}

// 已有节点 meta 里若带了 allow_insecure：自签带指纹时链接仍不开启；域名证书节点保持手动开关。
func TestV1104AllowInsecureMetaSelfSignedSuppressed(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	pin := certFingerprints(lp.SelfCert).PinSHA256

	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "anytls", Transport: "native", Security: "tls"}, 1, 23456)
	if err != nil {
		t.Fatal(err)
	}
	writeTestNode(t, lp, "anytls-1.json", mustJSON(t, doc))
	if err := saveNodeMeta("anytls-1.json", nodeMeta{AllowInsecure: true}); err != nil {
		t.Fatal(err)
	}
	n, _, err := loadNode("anytls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 || !strings.Contains(links[0], "pinSHA256="+pin) {
		t.Fatalf("自签 anytls 链接应带指纹: %v", links)
	}
	if strings.Contains(links[0], "insecure=1") || strings.Contains(links[0], "allowInsecure=1") {
		t.Errorf("自签带指纹时手动 allow_insecure 也不应写进链接: %s", links[0])
	}

	// 域名证书（非自签）保留手动 allow_insecure 开关
	ddoc, duser, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "node.example.com", AllowInsecure: true,
	}, 1, 24443)
	if err != nil {
		t.Fatal(err)
	}
	writeTestNode(t, lp, "vless-tcp-tls-1.json", mustJSON(t, ddoc))
	if err := saveNodeMeta("vless-tcp-tls-1.json", nodeMeta{AllowInsecure: true}); err != nil {
		t.Fatal(err)
	}
	dn, _, err := loadNode("vless-tcp-tls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	dlinks := buildNodeLinks(dn, duser, nil)
	if len(dlinks) != 1 || !strings.Contains(dlinks[0], "allowInsecure=1") || !strings.Contains(dlinks[0], "insecure=1") {
		t.Errorf("域名证书节点的 allow_insecure 手动开关应保留: %v", dlinks)
	}
}
