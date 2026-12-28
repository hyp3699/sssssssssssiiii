package main

import (
	"strings"
	"testing"
)

// v1.10.4：VLESS + 纯 TCP +（TLS 或 REALITY）都能开 xtls-rprx-vision，
// 且 VLESS TCP+TLS 的正规证书与自签证书都支持（自签链接走 pcs 指纹校验）。
func TestV1104VLESSTCPTLSFlowWithSelfSignedCert(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)
	selfPinHex := certFingerprints(lp.SelfCert).SHA256
	if selfPinHex == "" {
		t.Fatal("测试自签证书没有 SHA256 指纹")
	}

	// 1) 新建：VLESS + TCP + TLS + 自签证书（默认共享自签）+ vision
	n, err := createNode(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls",
		Flow: "xtls-rprx-vision",
	})
	if err != nil {
		t.Fatalf("创建 VLESS TCP+TLS 自签 + vision 失败: %v", err)
	}
	doc, err := readNodeDoc(n.File)
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	tls := obj(ib["tls"])
	if tls == nil || tls["enabled"] != true {
		t.Fatalf("VLESS TCP+TLS 应有 tls 节: %+v", tls)
	}
	if str(tls["certificate_path"]) != lp.SelfCert {
		t.Errorf("应绑共享自签证书 %s，实际 %v", lp.SelfCert, tls["certificate_path"])
	}
	if _, has := tls["server_name"]; has {
		t.Errorf("共享自签证书不应写 server_name: %+v", tls)
	}
	users := inboundUserMaps(ib)
	if len(users) != 1 || str(users[0]["flow"]) != visionFlow {
		t.Fatalf("VLESS 用户 flow 应为 vision: %v", users)
	}
	links := readNodeLinks(n)
	if len(links) != 1 || !strings.HasPrefix(links[0], "vless://") {
		t.Fatalf("应生成 1 条 vless 链接: %v", links)
	}
	for _, want := range []string{"security=tls", "flow=" + visionFlow, "sni=www.bing.com", "pcs=" + selfPinHex, "type=tcp"} {
		if !strings.Contains(links[0], want) {
			t.Errorf("自签 VLESS TCP+TLS 链接缺少 %s: %s", want, links[0])
		}
	}
	for _, bad := range []string{"insecure=1", "allowInsecure=1"} {
		if strings.Contains(links[0], bad) {
			t.Errorf("自签带指纹的 VLESS 链接不应带 %s: %s", bad, links[0])
		}
	}
	checkInboundWithRealBin(t, ib)

	// 2) 新建：VLESS + TCP + TLS + 指定域名自签 + vision
	n2, err := createNode(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls",
		SelfDomain: "self.example.com", Flow: "xtls-rprx-vision",
	})
	if err != nil {
		t.Fatalf("创建 VLESS TCP+TLS 指定域名自签 + vision 失败: %v", err)
	}
	doc2, _ := readNodeDoc(n2.File)
	ib2 := firstInbound(doc2)
	tls2 := obj(ib2["tls"])
	if str(tls2["server_name"]) != "self.example.com" {
		t.Errorf("指定域名自签应写 server_name=self.example.com: %+v", tls2)
	}
	pin2 := certFingerprints(str(tls2["certificate_path"])).SHA256
	links2 := readNodeLinks(n2)
	if len(links2) != 1 || !strings.Contains(links2[0], "pcs="+pin2) || !strings.Contains(links2[0], "sni=self.example.com") ||
		!strings.Contains(links2[0], "flow="+visionFlow) || strings.Contains(links2[0], "insecure=1") {
		t.Errorf("指定域名自签 VLESS 链接不对: %v", links2)
	}
	checkInboundWithRealBin(t, ib2)

	// 3) 正规 CA 域名证书 + vision 仍照旧（默认不带 flow，显式选 vision 才带）
	doc3, user3, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "node.example.com",
		Flow: "xtls-rprx-vision",
	}, 1, 20031)
	if err != nil {
		t.Fatalf("域名证书 + vision 创建失败: %v", err)
	}
	if user3.Flow != visionFlow || str(obj(firstInbound(doc3)["tls"])["server_name"]) != "node.example.com" {
		t.Errorf("域名证书 VLESS flow/server_name 不对: user=%+v tls=%+v", user3, obj(firstInbound(doc3)["tls"]))
	}
	n3 := describeNode("vless-tcp-tls-1.json", doc3)
	n3.TLS = true
	links3 := buildNodeLinks(n3, user3, nil)
	if len(links3) != 1 || !strings.Contains(links3[0], "flow="+visionFlow) || strings.Contains(links3[0], "pcs=") {
		t.Errorf("域名证书 VLESS 链接不应带 pcs，应带 flow: %v", links3)
	}
	checkInboundWithRealBin(t, firstInbound(doc3))

	// 4) 非纯 TCP / 无 TLS：继续禁止 flow
	for _, spec := range []nodeCreateSpec{
		{Protocol: "vless", Transport: "ws", Security: "tls", Domain: "node.example.com", Flow: visionFlow},
		{Protocol: "vless", Transport: "http", Security: "tls", Domain: "node.example.com", Flow: visionFlow},
		{Protocol: "vless", Transport: "grpc", Security: "tls", Domain: "node.example.com", Flow: visionFlow},
		{Protocol: "vless", Transport: "httpupgrade", Security: "tls", Domain: "node.example.com", Flow: visionFlow},
		{Protocol: "vless", Transport: "xhttp", Security: "tls", Domain: "node.example.com", Flow: visionFlow},
		{Protocol: "vless", Transport: "tcp", Security: "none", Flow: visionFlow},
	} {
		if _, _, err := buildInboundDoc(spec, 7, 20032); err == nil {
			t.Errorf("%s/%s/%s 传 vision 应报错", spec.Protocol, spec.Transport, spec.Security)
		}
	}
}

// 已存在的 VLESS TCP+TLS 节点：编辑时可选并保存 flow，链接随 pcs/flow 下发；
// 换证书（绑自签 / 解绑回自签）也能正确重建 pcs 链接。
func TestV1104VLESSTCPTLSEditFlowAndSelfCert(t *testing.T) {
	lp, _ := setupPanel(t)
	certTestSetup(t, lp)

	// 先用域名证书建一条无 flow 的旧 TLS 节点
	doc, user, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "node.example.com",
	}, 1, 20041)
	if err != nil {
		t.Fatal(err)
	}
	writeTestNode(t, lp, "vless-tcp-tls-1.json", mustJSON(t, doc))
	n := describeNode("vless-tcp-tls-1.json", doc)
	v1711WriteNode(t, lp, "vless-tcp-tls-1.json", doc, buildNodeLinks(n, user, nil))

	// 编辑开 flow：旧节点不被强改，显式保存后才生效
	out, err := setNodeOptions("vless-tcp-tls-1.json", nodeOptions{Flow: v1711StrPtr(visionFlow)})
	if err != nil {
		t.Fatalf("编辑 VLESS TCP+TLS flow 失败: %v", err)
	}
	if len(out.Users) == 0 || out.Users[0].Flow != visionFlow {
		t.Errorf("编辑后用户 flow 未生效: %+v", out.Users)
	}
	if len(out.Links) != 1 || !strings.Contains(out.Links[0], "flow="+visionFlow) {
		t.Errorf("编辑后链接没带 flow: %v", out.Links)
	}

	// 绑定自签证书：链接改为 pcs，且不开启 insecure/allowInsecure
	bn, err := setNodeCert("vless-tcp-tls-1.json", "self")
	if err != nil {
		t.Fatalf("VLESS TCP+TLS 绑自签证书失败: %v", err)
	}
	pinHex := certFingerprints(lp.SelfCert).SHA256
	if len(bn.Links) != 1 || !strings.Contains(bn.Links[0], "pcs="+pinHex) ||
		!strings.Contains(bn.Links[0], "flow="+visionFlow) || strings.Contains(bn.Links[0], "insecure=1") ||
		strings.Contains(bn.Links[0], "allowInsecure=1") {
		t.Errorf("绑定自签后链接不对: %v", bn.Links)
	}
	docAfter, _ := readNodeDoc("vless-tcp-tls-1.json")
	ibAfter := firstInbound(docAfter)
	if str(obj(ibAfter["tls"])["certificate_path"]) != lp.SelfCert {
		t.Errorf("绑定后证书路径不对: %+v", obj(ibAfter["tls"]))
	}
	// 编辑保存 flow 后，全部用户都要带 flow（含占位）
	for _, u := range inboundUserMaps(ibAfter) {
		if str(u["flow"]) != visionFlow {
			t.Errorf("绑定后用户 flow 应保留: %v", u)
		}
	}
	checkInboundWithRealBin(t, ibAfter)

	// 解绑：VLESS TCP+TLS 必须保留 TLS，恢复成共享自签证书
	un, err := unbindNodeCert("vless-tcp-tls-1.json")
	if err != nil {
		t.Fatalf("VLESS TCP+TLS 解绑证书应恢复共享自签: %v", err)
	}
	if un.CertKind != "self" || len(un.Links) != 1 || !strings.Contains(un.Links[0], "pcs="+pinHex) {
		t.Errorf("解绑后应为共享自签并带 pcs: kind=%s links=%v", un.CertKind, un.Links)
	}
}
