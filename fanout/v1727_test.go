package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.27：VLESS 流控 Vision。
//   - 能选流控的只有 VLESS TCP+TLS 与 TCP+Reality；Reality 默认 vision（同脚本模板），TLS 默认无；
//   - 开了 VLESS 加密一律无流控（实测 vision 在加密连接上报 not a valid supported TLS connection）；
//   - 全部用户（含占位）同一个 flow，之后加的用户继承；链接带 / 不带 flow 参数跟着变。

func TestV1727ResolveCreateFlow(t *testing.T) {
	cases := []struct {
		kind, raw string
		enc       bool
		want      string
		bad       bool
	}{
		{"vless-reality", "", false, visionFlow, false},
		{"vless-reality", "none", false, "", false},
		{"vless-reality", visionFlow, false, visionFlow, false},
		{"vless-reality", "", true, "", false},
		{"vless-reality", visionFlow, true, "", true},
		{"vless-tcp-tls", "", false, "", false},
		{"vless-tcp-tls", visionFlow, false, visionFlow, false},
		{"vless-tcp-tls", "none", false, "", false},
		{"vless-tcp-tls", visionFlow, true, "", true},
		{"vless-tcp-tls", "xtls-rprx-vision-udp443", false, "", true},
		{"vless-ws", visionFlow, false, "", true},
		{"vless-tcp", visionFlow, false, "", true},
		{"xhttp-reality", visionFlow, false, "", true},
		{"vless-grpc-tls", "none", false, "", true},
		{"vless-ws", "", false, "", false},
		{"grpc-reality", "", false, "", false},
	}
	for _, c := range cases {
		got, err := resolveCreateFlow(c.kind, c.raw, c.enc)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%s raw=%q enc=%v: got %q err=%v, want %q bad=%v", c.kind, c.raw, c.enc, got, err, c.want, c.bad)
		}
	}
}

func v1727Users(t *testing.T, doc map[string]any) []map[string]any {
	t.Helper()
	us := inboundUserMaps(firstInbound(doc))
	if len(us) == 0 {
		t.Fatalf("没有用户: %v", us)
	}
	return us
}

func TestV1727RealityFlowCreate(t *testing.T) {
	setupPanel(t)

	// 默认：vision，主用户与占位用户都带，链接带 flow。
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "tcp", Security: "reality"}, 1, 20101)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range v1727Users(t, doc) {
		if str(u["flow"]) != visionFlow {
			t.Errorf("Reality 默认全部用户应带 vision: %v", u)
		}
	}
	n := describeNode("vless-reality-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 || !strings.Contains(links[0], "flow="+visionFlow) {
		t.Errorf("Reality 默认链接应带 flow: %v", links)
	}
	v1711Check(t, "reality-vision", firstInbound(doc))

	// 选无：用户没有 flow 字段，链接没有 flow 参数。
	doc, user, err = buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "tcp", Security: "reality", Flow: "none"}, 1, 20102)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range v1727Users(t, doc) {
		if _, ok := u["flow"]; ok {
			t.Errorf("Reality 选无不该有 flow 字段: %v", u)
		}
	}
	n = describeNode("vless-reality-1.json", doc)
	links = buildNodeLinks(n, user, nil)
	if len(links) != 1 || strings.Contains(links[0], "flow=") || !strings.Contains(links[0], "security=reality") {
		t.Errorf("Reality 选无链接不该带 flow: %v", links)
	}
	v1711Check(t, "reality-noflow", firstInbound(doc))

	// 开加密：默认自动无流控；显式 vision 报错。
	doc, _, err = buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "tcp", Security: "reality", Enc: true}, 1, 20103)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range v1727Users(t, doc) {
		if _, ok := u["flow"]; ok {
			t.Errorf("Reality + 加密不该带 flow: %v", u)
		}
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "tcp", Security: "reality", Enc: true, Flow: visionFlow}, 1, 20104); err == nil {
		t.Error("加密 + vision 应报错")
	}
	// 有传输层的 Reality 不能带流控。
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "grpc", Security: "reality", Flow: visionFlow}, 1, 20105); err == nil {
		t.Error("gRPC Reality 传流控应报错")
	}
	doc, _, err = buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "xhttp", Security: "reality"}, 1, 20106)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range inboundUserMaps(firstInbound(doc)) {
		if _, ok := u["flow"]; ok {
			t.Errorf("XHTTP Reality 不该带 flow: %v", u)
		}
	}
}

func TestV1727FlowInheritedByNewUsers(t *testing.T) {
	setupPanel(t)
	doc, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "tcp", Security: "reality"}, 1, 20111)
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	if err := addUserToInbound(ib, "alice", newUUID()); err != nil {
		t.Fatal(err)
	}
	for _, u := range inboundUserMaps(ib) {
		if str(u["flow"]) != visionFlow {
			t.Errorf("新加用户应继承 vision: %v", u)
		}
	}
	setInboundFlow(ib, "")
	if err := addUserToInbound(ib, "bob", newUUID()); err != nil {
		t.Fatal(err)
	}
	for _, u := range inboundUserMaps(ib) {
		if _, ok := u["flow"]; ok {
			t.Errorf("改成无后新加用户也应无 flow: %v", u)
		}
	}
	v1711Check(t, "reality-users", ib)
}

func TestV1727RealityFlowEditAndEnc(t *testing.T) {
	lp, _ := setupPanel(t)
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodPost, "/api/nodes/create", `{"protocol":"vless","transport":"tcp","security":"reality"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("建 Reality 失败: %d %+v", code, out)
	}
	file := "vless-reality-1.json"
	urlFile := filepath.Join(lp.URLDir, "vless-reality-1.txt")
	blob, _ := os.ReadFile(urlFile)
	if !strings.Contains(string(blob), "flow="+visionFlow) {
		t.Fatalf("新建 Reality 链接应带 vision: %s", blob)
	}

	// 管理里改成无：全部用户去掉 flow、链接去掉参数。
	n, err := setNodeOptions(file, nodeOptions{Flow: v1711StrPtr("")})
	if err != nil {
		t.Fatalf("Reality 改无失败: %v", err)
	}
	for _, u := range n.Users {
		if u.Flow != "" {
			t.Errorf("改无后用户还带 flow: %+v", u)
		}
	}
	if len(n.Links) != 1 || strings.Contains(n.Links[0], "flow=") {
		t.Errorf("改无后链接还带 flow: %v", n.Links)
	}
	// 再改回 vision。
	n, err = setNodeOptions(file, nodeOptions{Flow: v1711StrPtr(visionFlow)})
	if err != nil {
		t.Fatalf("Reality 改回 vision 失败: %v", err)
	}
	if len(n.Links) != 1 || !strings.Contains(n.Links[0], "flow="+visionFlow) {
		t.Errorf("改回 vision 后链接应带 flow: %v", n.Links)
	}

	// 开加密：flow 自动去掉（配置与链接）；之后再开 vision 被拒。
	if err := setNodeEnc(file, true); err != nil {
		t.Fatalf("开加密失败: %v", err)
	}
	raw, err := readNodeDoc(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range inboundUserMaps(firstInbound(raw)) {
		if _, ok := u["flow"]; ok {
			t.Errorf("开加密后用户还带 flow: %v", u)
		}
	}
	blob, _ = os.ReadFile(urlFile)
	if strings.Contains(string(blob), "flow=") || !strings.Contains(string(blob), "encryption=mlkem768x25519plus") {
		t.Errorf("开加密后链接应去 flow、带密钥: %s", blob)
	}
	if _, err := setNodeOptions(file, nodeOptions{Flow: v1711StrPtr(visionFlow)}); err == nil {
		t.Error("加密开着设 vision 应报错")
	}
	// 非流控类型拒绝。
	code, out = callAPI(t, mux, http.MethodPost, "/api/nodes/create", `{"protocol":"vless","transport":"ws","security":"none"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("建 vless-ws 失败: %d %+v", code, out)
	}
	if _, err := setNodeOptions("vless-ws-1.json", nodeOptions{Flow: v1711StrPtr(visionFlow)}); err == nil {
		t.Error("WS 设流控应报错")
	}
}

func TestV1727StripFlowInLinks(t *testing.T) {
	in := "vless://u@1.2.3.4:1?encryption=none&flow=xtls-rprx-vision&security=reality&sni=a#n\n" +
		"vmess://abc\n" +
		"vless://u@1.2.3.4:2?flow=xtls-rprx-vision#x\n"
	got := stripFlowInLinks(in)
	want := "vless://u@1.2.3.4:1?encryption=none&security=reality&sni=a#n\n" +
		"vmess://abc\n" +
		"vless://u@1.2.3.4:2?#x\n"
	if got != want {
		t.Errorf("stripFlowInLinks:\n got %q\nwant %q", got, want)
	}
}
