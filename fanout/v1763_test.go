package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.63 添加节点缺项、双向证书指纹、ECH、Reality 细项、嗅探、绑定出站与限额。

const testECHPairOutput = `-----BEGIN ECH CONFIGS-----
AEb+DQBCAAAgACBhQv8WqCH14uCmapUf7HkisekEfj4NBlK25kGrnx/JMwAMAAEA
AQABAAIAAQADAAtleGFtcGxlLmNvbQAA
-----END ECH CONFIGS-----
-----BEGIN ECH KEYS-----
ACBdro7wMA4AelxOKxbgoU1WMrySY81lu66G7lm/n7C8GABG/g0AQgAAIAAgYUL/
Fqgh9eLgpmqVH+x5IrHpBH4+DQZStuZBq58fyTMADAABAAEAAQACAAEAAwALZXhh
bXBsZS5jb20AAA==
-----END ECH KEYS-----
`

func stubECHKeypair(t *testing.T) {
	t.Helper()
	old := echKeypairRun
	echKeypairRun = func(publicName string) (string, error) { return testECHPairOutput, nil }
	t.Cleanup(func() { echKeypairRun = old })
}

// fingerprint 计算测试期望值（独立于实现再算一遍）。
func expectedFingerprints(t *testing.T, certPath string) (hexLower, colon, pin, spki string) {
	t.Helper()
	blob, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(blob)
	if blk == nil {
		t.Fatal("证书不是 PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	hexLower = hex.EncodeToString(sum[:])
	up := strings.ToUpper(hexLower)
	var b strings.Builder
	for i := 0; i < len(up); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(up[i : i+2])
	}
	colon = b.String()
	pin = strings.ReplaceAll(colon, ":", "%3A")
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sp := sha256.Sum256(der)
	spki = base64.StdEncoding.EncodeToString(sp[:])
	return
}

func TestV1763CertFingerprints(t *testing.T) {
	lp, _ := setupPanel(t)
	certPEM, keyPEM := makeTestCert(t, "self.example.com")
	writeTestCertDir(t, lp, "self.example.com", certPEM, keyPEM)
	// 共享自签证书
	if err := os.WriteFile(lp.SelfCert, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lp.SelfKey, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	certPath, _ := certPathsFor("self.example.com")
	hexLower, colon, pin, spki := expectedFingerprints(t, certPath)
	fp := certFingerprints(certPath)
	if fp.SHA256 != hexLower || fp.SHA256Colon != colon || fp.PinSHA256 != pin || fp.SPKISHA256 != spki {
		t.Fatalf("双向指纹不对:\n got %+v\nwant hex=%s colon=%s pin=%s spki=%s", fp, hexLower, colon, pin, spki)
	}
	if strings.Contains(fp.SHA256, ":") || !strings.Contains(fp.SHA256Colon, ":") || !strings.Contains(fp.PinSHA256, "%3A") {
		t.Fatalf("指纹格式不对: %+v", fp)
	}
	// 列表接口输出（证书列表页直接展示 / 复制）
	var found *certItem
	for _, it := range listCerts() {
		if it.Domain == "self.example.com" {
			c := it
			found = &c
		}
	}
	if found == nil {
		t.Fatal("listCerts 没列出 self.example.com")
	}
	if found.SHA256 != hexLower || found.SHA256Colon != colon || found.PinSHA256 != pin || found.SPKISHA256 != spki {
		t.Fatalf("listCerts 指纹字段不对: %+v", found)
	}
	// 节点详情 / 节点列表字段：建一个自签节点看 fillNodeCertFields
	doc, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "hysteria2", Transport: "native", Security: "tls"}, 1, 23456)
	if err != nil {
		t.Fatal(err)
	}
	writeTestNode(t, lp, "hysteria2-1.json", mustJSON(t, doc))
	n, _, err := loadNode("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if n.CertKind != "self" || n.CertSHA256 != hexLower || n.CertSHA256Colon != colon ||
		n.CertPinSHA256 != pin || n.CertSPKISHA256 != spki {
		t.Fatalf("节点 JSON 自签指纹字段不对: %+v", n)
	}
	// 链接：hysteria2 与 tuic 的 pinSHA256 都是同一份指纹（URL 编码冒号）
	links := buildNodeLinks(n, n.Users[0], nil)
	if len(links) != 1 || !strings.Contains(links[0], "pinSHA256="+pin) {
		t.Fatalf("hysteria2 自签链接指纹不对: %v", links)
	}
	tuicDoc, tuicUser, err := buildInboundDoc(nodeCreateSpec{Protocol: "tuic", Transport: "native", Security: "tls"}, 2, 23457)
	if err != nil {
		t.Fatal(err)
	}
	writeTestNode(t, lp, "tuic-1.json", mustJSON(t, tuicDoc))
	tn, _, err := loadNode("tuic-1.json")
	if err != nil {
		t.Fatal(err)
	}
	tlinks := buildNodeLinks(tn, tuicUser, nil)
	if len(tlinks) != 1 || !strings.Contains(tlinks[0], "pinSHA256="+pin) {
		t.Fatalf("tuic 自签链接也要带指纹: %v", tlinks)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// checkOutboundWithRealBin 用真实 sing-box 校验带 certificate_public_key_sha256 的客户端出站配置。
func checkOutboundWithRealBin(t *testing.T, outbound map[string]any) {
	t.Helper()
	bin := os.Getenv("FANOUT_SINGBOX_BIN")
	if bin == "" {
		t.Skip("没设 FANOUT_SINGBOX_BIN，跳过真实 sing-box 校验")
	}
	dir := t.TempDir()
	cfg := map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []any{map[string]any{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 24567}},
		"outbounds": []any{outbound, map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	}
	blob, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), blob, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "check", "-c", filepath.Join(dir, "config.json")).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box check 客户端出站失败: %s", out)
	}
}

func TestV1763CreateNodeExtras(t *testing.T) {
	lp, _ := setupPanel(t)
	stubECHKeypair(t)
	// VLESS WS 明文 + 自定义路径 / Host / TFO / 备注 / 外部地址端口 / 嗅探
	n, err := createNode(nodeCreateSpec{
		Protocol: "vless", Transport: "ws", Security: "none",
		Remark: "我的节点", Listen: "0.0.0.0",
		ExternalHost: "relay.example.com", ExternalPort: 8443,
		Path: "/custom-ws", Host: "cdn.example.com", TFO: true, Sniff: true,
		DisableSNI: true, AllowInsecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := readNodeDoc(n.File)
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	if str(ib["listen"]) != "0.0.0.0" || ib["tcp_fast_open"] != true {
		t.Fatalf("监听地址 / tcp_fast_open 没写进配置: %+v", ib)
	}
	tr := obj(ib["transport"])
	if str(tr["type"]) != "ws" || str(tr["path"]) != "/custom-ws" {
		t.Fatalf("WS 自定义 path 没生效: %+v", tr)
	}
	if _, hasHost := tr["host"]; hasHost {
		t.Fatalf("WS 入站配置不应写 host 字段（核心不认）: %+v", tr)
	}
	meta := loadNodeMeta(n.File)
	if meta.Remark != "我的节点" || meta.ExternalHost != "relay.example.com" || meta.ExternalPort != 8443 ||
		meta.TransportHost != "cdn.example.com" || !meta.Sniff || !meta.DisableSNI || !meta.AllowInsecure {
		t.Fatalf("node-meta 没写全: %+v", meta)
	}
	links := readNodeLinks(n)
	if len(links) != 1 {
		t.Fatalf("链接文件应有 1 条: %v", links)
	}
	for _, want := range []string{"@relay.example.com:8443", "host=cdn.example.com", "path=/custom-ws",
		"disable_sni=1", "allowInsecure=1", "#我的节点"} {
		if !strings.Contains(links[0], want) {
			t.Errorf("链接缺少 %s: %s", want, links[0])
		}
	}
	checkInboundWithRealBin(t, ib)
	// 删除节点：元数据一起清理
	if err := deleteNode(n.File, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nodeMetaPath(n.File)); !os.IsNotExist(err) {
		t.Errorf("删节点后 node-meta 没清掉: %v", err)
	}
	_ = lp
}

func TestV1763TransportAndTLSDetails(t *testing.T) {
	lp, _ := setupPanel(t)
	// 必须用 CA 签发的域名证书：假自签证书按新规则会关掉 allow_insecure
	domPEM, domKey := makeCAIssuedCert(t, "example.com", "Test CA")
	writeTestCertDir(t, lp, "example.com", domPEM, domKey)
	stubECHKeypair(t)
	// VLESS TCP+TLS：ALPN / TLS 版本 / ECH / 备注
	doc, user, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "tls", Domain: "example.com",
		ALPN: "h2,http/1.1", TLSMin: "1.3", TLSMax: "1.3", ECH: true,
		Remark: "tls-node", ExternalHost: "edge.example.com", ExternalPort: 443,
		TFO: true, DisableSNI: true, AllowInsecure: true,
	}, 1, 24443)
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	tls := obj(ib["tls"])
	if got := strList(tls["alpn"]); len(got) != 2 || got[0] != "h2" || got[1] != "http/1.1" {
		t.Fatalf("ALPN 没写进去: %+v", tls["alpn"])
	}
	if str(tls["min_version"]) != "1.3" || str(tls["max_version"]) != "1.3" {
		t.Fatalf("TLS 版本没写进去: %+v", tls)
	}
	ech := obj(tls["ech"])
	if ech == nil || ech["enabled"] != true || len(strList(ech["key"])) < 3 {
		t.Fatalf("ECH key 没写进入站 tls.ech: %+v", tls["ech"])
	}
	if ib["tcp_fast_open"] != true {
		t.Fatalf("tcp_fast_open 没写进去")
	}
	writeTestNode(t, lp, "vless-tcp-tls-1.json", mustJSON(t, doc))
	meta := buildNodeMetaFromSpec(nodeCreateSpec{Remark: "tls-node", ExternalHost: "edge.example.com", ExternalPort: 443, DisableSNI: true, AllowInsecure: true})
	meta.ECH = true
	meta.ECHConfigPEM = specECHConfig(t)
	if err := saveNodeMeta("vless-tcp-tls-1.json", meta); err != nil {
		t.Fatal(err)
	}
	n, _, err := loadNode("vless-tcp-tls-1.json")
	if err != nil {
		t.Fatal(err)
	}
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("链接数不对: %v", links)
	}
	for _, want := range []string{"@edge.example.com:443", "alpn=h2,http/1.1", "disable_sni=1", "allowInsecure=1", "ech="} {
		if !strings.Contains(links[0], want) {
			t.Errorf("TLS 链接缺少 %s: %s", want, links[0])
		}
	}
	// ECH 参数必须是标准 base64（按 Xray/Hysteria 链接规范），并在 URL 里把 + / = 转义
	u, err := url.Parse(links[0])
	if err != nil {
		t.Fatal(err)
	}
	echVal := u.Query().Get("ech")
	blk, _ := pem.Decode([]byte(specECHConfig(t)))
	if blk == nil {
		t.Fatal("测试 ECH 配置不是 PEM")
	}
	if want := base64.StdEncoding.EncodeToString(blk.Bytes); echVal != want {
		t.Fatalf("ech 参数应是标准 base64 %q，实际 %q", want, echVal)
	}
	if strings.Contains(links[0], "ech="+echVal) && strings.ContainsAny(echVal, "+/") &&
		strings.Contains(links[0], "+") {
		t.Errorf("链接里的 ech 参数没做 URL 转义（+ 会被解析成空格）: %s", links[0])
	}
	if i := strings.Index(links[0], "ech="); i >= 0 {
		rest := links[0][i+4:]
		if j := strings.IndexAny(rest, "&#"); j >= 0 {
			rest = rest[:j]
		}
		if strings.ContainsAny(rest, "+/=") {
			t.Errorf("链接里的 ech 参数没做 URL 转义（+ / = 必须转成 %%2B / %%2F / %%3D）: %s", rest)
		}
	}
	if !strings.HasPrefix(links[0], "vless://") || !strings.HasSuffix(links[0], "#tls-node") {
		t.Errorf("链接地址或自定义备注不对: %s", links[0])
	}
	checkInboundWithRealBin(t, ib)

	// gRPC service_name
	gdoc, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "grpc", Security: "none", ServiceName: "my-grpc"}, 2, 24444)
	if err != nil {
		t.Fatal(err)
	}
	if str(obj(firstInbound(gdoc)["transport"])["service_name"]) != "my-grpc" {
		t.Fatalf("gRPC service_name 没写进去")
	}
	checkInboundWithRealBin(t, firstInbound(gdoc))

	// HTTP 传输 path/host
	hdr := map[string]any{"type": "vless", "tag": "h", "listen_port": 24445, "users": []any{map[string]any{"name": "u", "uuid": "11111111-1111-4111-8111-111111111111"}}, "transport": map[string]any{"type": "http"}}
	spec := nodeCreateSpec{Path: "/hpath", Host: "h.example.com"}
	if err := transportExtra(spec, "http", obj(hdr["transport"])); err != nil {
		t.Fatal(err)
	}
	htr := obj(hdr["transport"])
	if str(htr["path"]) != "/hpath" || len(strList(htr["host"])) != 1 || strList(htr["host"])[0] != "h.example.com" {
		t.Fatalf("HTTP path/host 没写进去: %+v", htr)
	}
	checkInboundWithRealBin(t, hdr)

	// XHTTP path / host / mode（用带 XHTTP 的 bak 构建才能真 check；这里先验形状）
	xdoc, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "xhttp", Security: "tls", Domain: "example.com", Path: "/x", Host: "x.example.com", XHTTPMode: "packet-up"}, 3, 24446)
	if err != nil {
		t.Fatal(err)
	}
	xtr := obj(firstInbound(xdoc)["transport"])
	if str(xtr["type"]) != "xhttp" || str(xtr["path"]) != "/x" || str(xtr["host"]) != "x.example.com" || str(xtr["mode"]) != "packet-up" {
		t.Fatalf("XHTTP 细项不对: %+v", xtr)
	}
	if bin := os.Getenv("FANOUT_SINGBOX_XHTTP_BIN"); bin != "" {
		dir := t.TempDir()
		cfg, _ := json.Marshal(map[string]any{"log": map[string]any{"level": "error"}, "inbounds": []any{firstInbound(xdoc)},
			"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}, "route": map[string]any{"final": "direct"}})
		if err := os.WriteFile(filepath.Join(dir, "config.json"), cfg, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "-c", filepath.Join(dir, "config.json")).CombinedOutput(); err != nil {
			t.Fatalf("带 XHTTP 的 sing-box check 失败: %s", out)
		}
	}
}

func specECHConfig(t *testing.T) string {
	t.Helper()
	cfg, _, err := parseECHKeypairOutput(testECHPairOutput)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestV1763RealityDetails(t *testing.T) {
	lp, _ := setupPanel(t)
	priv, pub, err := newRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	doc, user, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "reality",
		RealityPrivateKey: priv, RealityShortIDs: "a1b2c3d4, e5f60708", RealityMaxTimeDiff: "1m", RealityFP: "chrome",
	}, 1, 24555)
	if err != nil {
		t.Fatal(err)
	}
	tls := obj(firstInbound(doc)["tls"])
	r := obj(tls["reality"])
	if str(r["private_key"]) != priv || str(r["max_time_difference"]) != "1m" {
		t.Fatalf("私钥 / max_time_difference 不对: %+v", r)
	}
	if ids := strList(r["short_id"]); len(ids) != 2 || ids[0] != "a1b2c3d4" || ids[1] != "e5f60708" {
		t.Fatalf("多个 ShortID 不对: %+v", r["short_id"])
	}
	writeTestNode(t, lp, "vless-reality-1.json", mustJSON(t, doc))
	if err := saveNodeMeta("vless-reality-1.json", nodeMeta{RealityFP: "chrome"}); err != nil {
		t.Fatal(err)
	}
	n, _, err := loadNode("vless-reality-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if n.RealityPub != pub || n.RealityFP != "chrome" || len(n.RealityShortIDs) != 2 || n.RealityMaxTimeDiff != "1m" {
		t.Fatalf("节点 Reality 细项字段不对: %+v", n)
	}
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 || !strings.Contains(links[0], "fp=chrome") || !strings.Contains(links[0], "sid=a1b2c3d4") || !strings.Contains(links[0], "pbk="+pub) {
		t.Fatalf("Reality 链接细项不对: %v", links)
	}
	checkInboundWithRealBin(t, firstInbound(doc))
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "tcp", Security: "reality", RealityShortIDs: "zzzz"}, 2, 24556); err == nil {
		t.Error("非法 ShortID 应被拒绝")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "vless", Transport: "tcp", Security: "reality", RealityMaxTimeDiff: "abc"}, 2, 24557); err == nil {
		t.Error("非法 max_time_diff 应被拒绝")
	}
}

func TestV1763SniffAndBindOutboundRule(t *testing.T) {
	// 1) 嗅探：节点元数据里 Sniff=true → fanout-route 最前面有 inbound sniff 动作
	lp, _ := setupPanel(t)
	conf := lp.ConfDir
	writeTestNode(t, lp, "vless-ws-1.json", `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":24601,"users":[{"name":"u1","uuid":"11111111-1111-4111-8111-111111111111"}]}]}`)
	if err := saveNodeMeta("vless-ws-1.json", nodeMeta{Sniff: true}); err != nil {
		t.Fatal(err)
	}
	existing := scanAdopted(conf)
	if len(existing) == 0 {
		t.Fatal("scanAdopted 没读到入站")
	}
	built := buildFanoutFiles(nil, existing, nil, buildOptions{Foreign: scanForeign(conf)})
	routeDoc := obj(obj(built[fanoutRouteFile])["route"])
	rules, _ := routeDoc["rules"].([]any)
	if len(rules) == 0 {
		t.Fatal("fanout-route 没有规则")
	}
	first := obj(rules[0])
	ins := strList(first["inbound"])
	if first["action"] != "sniff" || len(ins) != 1 || ins[0] != "vless-ws-1" {
		t.Fatalf("嗅探规则没生成在最前面: %+v", rules)
	}

	// 2) 绑定出站：对普通入站 tag 写一条 inbound:[tag] → direct 的规则
	conf2 := t.TempDir()
	for name, body := range map[string]string{
		"outbounds.json":  `{"outbounds":[{"type":"direct","tag":"direct"}]}`,
		"route.json":      `{"route":{"final":"direct"}}`,
		"vless-ws-1.json": `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":24602,"users":[{"name":"u1","uuid":"11111111-1111-4111-8111-111111111111"}]}]}`,
	} {
		if err := os.WriteFile(filepath.Join(conf2, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	useFakeSingBox(t, conf2)
	nv, err := openNative(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer nv.Close()
	if _, err := nv.SaveRule(RuleInput{Name: nodeBindRuleName("vless-ws-1"), InboundTags: []string{"vless-ws-1"}, Outbound: "direct", All: true}, nil); err != nil {
		t.Fatalf("普通入站整节点绑定出站规则保存失败: %v", err)
	}
	blob, err := os.ReadFile(filepath.Join(conf2, fanoutRouteFile))
	if err != nil {
		t.Fatal(err)
	}
	var route struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(blob, &route); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range route.Route.Rules {
		if r["action"] == "route" && r["outbound"] == "direct" {
			if ins := strList(r["inbound"]); len(ins) == 1 && ins[0] == "vless-ws-1" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("绑定出站规则没写进 fanout-route: %s", blob)
	}
	_ = lp
}

func TestV1763QuotaWrittenOnCreate(t *testing.T) {
	lp, _ := setupPanel(t)
	var gotName, gotInput, gotPeriod string
	oldTraffic := setUserTrafficFn
	setUserTrafficFn = func(name, input, period string) error {
		gotName, gotInput, gotPeriod = name, input, period
		return nil
	}
	t.Cleanup(func() { setUserTrafficFn = oldTraffic })
	before := timeNow()
	n, err := createNode(nodeCreateSpec{
		Protocol: "vless", Transport: "tcp", Security: "none",
		TrafficGB: 12.5, ExpireDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotName == "" || gotInput != "12.5GB" || gotPeriod != "none" {
		t.Fatalf("流量上限写入参数不对: name=%q input=%q period=%q", gotName, gotInput, gotPeriod)
	}
	if len(n.Users) == 0 || n.Users[0].Name != gotName {
		t.Fatalf("写入的用户应是主用户: %+v vs %q", n.Users, gotName)
	}
	lim := userLimitOf(gotName)
	wantExp := before.AddDate(0, 0, 30).Format("2006-01-02")
	// 跨午夜极小概率差一天：允许 1 天误差
	if lim.ExpireAt != wantExp && lim.ExpireAt != before.AddDate(0, 0, 31).Format("2006-01-02") {
		t.Fatalf("到期日不对: got %q want %q", lim.ExpireAt, wantExp)
	}
	_ = lp
}

// TestV1763FingerprintOutboundRealCheck 用真 sing-box 校验 certificate_public_key_sha256 出站。
func TestV1763FingerprintOutboundRealCheck(t *testing.T) {
	_, _ = setupPanel(t)
	certPEM, _ := makeTestCert(t, "spki.example.com")
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	fp := certFingerprints(certFile)
	if fp.SPKISHA256 == "" || fp.PinSHA256 == "" {
		t.Fatal("SPKI / pin 指纹为空")
	}
	checkOutboundWithRealBin(t, map[string]any{
		"type": "hysteria2", "tag": "out", "server": "example.com", "server_port": 443, "password": "pw",
		"tls": map[string]any{"enabled": true, "server_name": "spki.example.com",
			"certificate_public_key_sha256": []any{fp.SPKISHA256}},
	})
}

// 建节点限额：只有 username 的协议（socks5 / http / mixed / naive）要按 username 写，
// 用界面合成的 name 写进去流量统计认不到；WireGuard 没有用户身份，直接拒绝。
func TestV1763QuotaUsesLoginName(t *testing.T) {
	lp, _ := setupPanel(t)
	var gotName string
	oldTraffic := setUserTrafficFn
	setUserTrafficFn = func(name, input, period string) error {
		gotName = name
		return nil
	}
	t.Cleanup(func() { setUserTrafficFn = oldTraffic })
	n, err := createNode(nodeCreateSpec{Protocol: "socks5", Transport: "native", Security: "none", TrafficGB: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Users) == 0 || n.Users[0].Username == "" {
		t.Fatalf("socks5 节点应有 username 登录名: %+v", n.Users)
	}
	if gotName != n.Users[0].Username {
		t.Fatalf("socks5 限额应按登录名 %q 写，实际写了 %q", n.Users[0].Username, gotName)
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "wireguard", Transport: "native", Security: "none", TrafficGB: 1}, 1, 51820); err == nil {
		t.Fatal("WireGuard 带流量上限应被拒绝")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Protocol: "wireguard", Transport: "native", Security: "none", ExpireDays: 7}, 1, 51820); err == nil {
		t.Fatal("WireGuard 带到期天数应被拒绝")
	}
	_ = lp
}

// Reality 密钥对接口：生成 / 推算公钥走 POST 请求体，私钥不能进 URL 查询串。
func TestV1763RealityKeypairEndpoint(t *testing.T) {
	_, _ = setupPanel(t)
	priv, pub, err := newRealityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, methodURL, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, methodURL, strings.NewReader(body))
		rec := httptest.NewRecorder()
		handleNodeRealityKeypair(rec, req)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		return rec.Code, m
	}
	code, m := call(http.MethodPost, "/api/nodes/reality-keypair", `{}`)
	if code != 200 || str(m["private_key"]) == "" || str(m["public_key"]) == "" {
		t.Fatalf("POST 生成密钥对失败: %d %v", code, m)
	}
	code, m = call(http.MethodPost, "/api/nodes/reality-keypair", `{"private_key":"`+priv+`"}`)
	if code != 200 || str(m["public_key"]) != pub || str(m["private_key"]) != priv {
		t.Fatalf("POST 推算公钥不对: %d %v want %s", code, m, pub)
	}
	if _, m = call(http.MethodPost, "/api/nodes/reality-keypair", `{"private_key":"not-a-key"}`); str(m["error"]) == "" {
		t.Fatal("非法私钥应返回 error")
	}
	if code, _ = call(http.MethodGet, "/api/nodes/reality-keypair?private_key="+url.QueryEscape(priv), ""); code == 200 {
		t.Fatal("私钥放 URL 查询串应被拒绝")
	}
	if code, m = call(http.MethodGet, "/api/nodes/reality-keypair", ""); code != 200 || str(m["private_key"]) == "" {
		t.Fatalf("GET 无参数生成失败: %d %v", code, m)
	}
}

// 删节点：绑定出站生成的规则要一起清掉，重新生成的 fanout-route 里不留悬空入站。
func TestV1763DeleteNodeCleansBoundRule(t *testing.T) {
	lp, _ := setupPanel(t)
	useFakeSingBox(t, lp.ConfDir)
	if err := os.WriteFile(filepath.Join(lp.ConfDir, "outbounds.json"), []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lp.ConfDir, "route.json"), []byte(`{"route":{"final":"direct"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	writeTestNode(t, lp, "vless-ws-1.json", `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":24611,"users":[{"name":"u1","uuid":"11111111-1111-4111-8111-111111111111"}]}]}`)
	if err := saveNodeMeta("vless-ws-1.json", nodeMeta{BoundOutbound: "direct"}); err != nil {
		t.Fatal(err)
	}
	configurePanel(t.TempDir())
	t.Cleanup(func() {
		closePanel()
		panelState.mu.Lock()
		panelState.current = nil
		panelState.workDir = ""
		panelState.mu.Unlock()
	})
	if err := applyNodeBindRule("vless-ws-1", "direct"); err != nil {
		t.Fatalf("绑定出站规则没写成: %v", err)
	}
	blob, err := os.ReadFile(filepath.Join(lp.ConfDir, fanoutRouteFile))
	if err != nil || !strings.Contains(string(blob), "vless-ws-1") {
		t.Fatalf("绑定规则应在 fanout-route 里: %v %s", err, blob)
	}
	if err := deleteNode("vless-ws-1.json", false); err != nil {
		t.Fatal(err)
	}
	p, err := openPanel()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Rules() {
		if strIn(r.InboundTags, "vless-ws-1") {
			t.Fatalf("删节点后绑定规则还在: %+v", r)
		}
	}
	blob, _ = os.ReadFile(filepath.Join(lp.ConfDir, fanoutRouteFile))
	if strings.Contains(string(blob), "vless-ws-1") {
		t.Fatalf("删节点后 fanout-route 仍引用已删入站: %s", blob)
	}
}

// 多 VPS：老子机不认 v1.7.63 建节点新字段，带非默认值时要报升级，不能悄悄建成默认参数。
func TestV1763ChildVersionGateForCreateExtras(t *testing.T) {
	setupPanel(t)
	defaults := `{"protocol":"vless","transport":"ws","security":"none","remark":"","listen":"::","sniff":false,"external_port":0,"reality_fp":"firefox"}`
	if out, err := rewriteForwardBody("/api/nodes/create", []byte(defaults), "v1.7.62"); err != nil || out != nil {
		t.Fatalf("只有默认值的建节点请求不应拦老子机: %v %s", err, out)
	}
	for _, body := range []string{
		`{"protocol":"vless","transport":"ws","security":"none","remark":"我的节点"}`,
		`{"protocol":"vless","transport":"ws","security":"none","listen":"127.0.0.1"}`,
		`{"protocol":"vless","transport":"ws","security":"none","tcp_fast_open":true}`,
		`{"protocol":"vless","transport":"tcp","security":"reality","reality_private_key":"abc"}`,
		`{"protocol":"vless","transport":"ws","security":"none","bound_outbound":"direct"}`,
		`{"protocol":"vless","transport":"ws","security":"none","traffic_gb":5}`,
	} {
		if _, err := rewriteForwardBody("/api/nodes/create", []byte(body), "v1.7.62"); err == nil || !strings.Contains(err.Error(), "v1.7.63") {
			t.Fatalf("老子机带新选项应报升级: %s -> %v", body, err)
		}
		if _, err := rewriteForwardBody("/api/nodes/create", []byte(body), "v1.7.63"); err != nil {
			t.Fatalf("新子机应原样放行: %s -> %v", body, err)
		}
	}
}
