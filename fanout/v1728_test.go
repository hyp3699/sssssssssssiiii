package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.28：sing-box 新构建（Tags 带 with_vless_vision_encryption）支持 Vision + VLESS 加密。
//   - 只有本机内核带标记才放行 加密 + vision；老内核照旧拒绝 / 开加密去 flow；
//   - 加密时默认仍是无流控（vision 要显式选）；
//   - 链接同时带 encryption=<客户端密钥> 与 flow=xtls-rprx-vision（Xray 写法）。

func v1728VisionEnc(t *testing.T, on bool) {
	t.Helper()
	old := visionEncSupported
	visionEncSupported = func() bool { return on }
	t.Cleanup(func() { visionEncSupported = old })
}

func TestV1728VersionOutTag(t *testing.T) {
	newOut := "sing-box version v1.14.9\n\nEnvironment: go1.27.5 linux/amd64\nTags: with_gvisor,with_quic,with_utls,badlinkname,tfogo_checklinkname0,with_purego,with_v2ray_api,with_vless_vision_encryption\nRevision: x\nCGO: disabled\n"
	oldOut := "sing-box version v1.14.9\n\nEnvironment: go1.27.5 linux/amd64\nTags: with_gvisor,with_quic,with_utls,with_purego,with_v2ray_api\nRevision: x\n"
	if !versionOutHasVisionEnc(newOut) {
		t.Error("新构建应识别为支持")
	}
	if versionOutHasVisionEnc(oldOut) || versionOutHasVisionEnc("") || versionOutHasVisionEnc("Tags: with_vless_vision_encryption_x") {
		t.Error("老构建 / 相似 tag 不应识别为支持")
	}
}

func TestV1728BinProbeCached(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "sing-box")
	script := "#!/bin/sh\necho 'sing-box version v1.14.9'\necho 'Tags: with_utls,with_vless_vision_encryption'\n"
	if err := os.WriteFile(bin, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	if !singboxBinVisionEnc(bin) {
		t.Fatal("带标记的二进制应支持")
	}
	// 换成老内核（大小变了）：重新探测。
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'sing-box version v1.14.9'\necho 'Tags: with_utls'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if singboxBinVisionEnc(bin) {
		t.Fatal("换成老内核后应不支持")
	}
	if singboxBinVisionEnc(filepath.Join(dir, "nope")) {
		t.Fatal("二进制不存在应不支持")
	}
}

func TestV1728ResolveCreateFlow(t *testing.T) {
	v1728VisionEnc(t, true)
	cases := []struct {
		kind, raw string
		enc       bool
		want      string
		bad       bool
	}{
		{"vless-reality", "", true, "", false}, // 加密默认仍无
		{"vless-reality", visionFlow, true, visionFlow, false},
		{"vless-reality", "none", true, "", false},
		{"vless-tcp-tls", visionFlow, true, visionFlow, false},
		{"vless-tcp-tls", "", true, "", false},
		{"vless-reality", "", false, visionFlow, false},
		{"vless-ws", visionFlow, true, "", true},
		{"xhttp-reality", visionFlow, true, "", true},
	}
	for _, c := range cases {
		got, err := resolveCreateFlow(c.kind, c.raw, c.enc)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%s raw=%q enc=%v: got %q err=%v, want %q bad=%v", c.kind, c.raw, c.enc, got, err, c.want, c.bad)
		}
	}
	v1728VisionEnc(t, false)
	if _, err := resolveCreateFlow("vless-reality", visionFlow, true); err != errVisionEncUnsupported {
		t.Errorf("老内核加密 + vision 应报 errVisionEncUnsupported，实际 %v", err)
	}
}

func TestV1728CreateRealityEncVision(t *testing.T) {
	setupPanel(t)
	v1728VisionEnc(t, true)
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodPost, "/api/nodes/create",
		`{"protocol":"vless","transport":"tcp","security":"reality","enc":true,"flow":"xtls-rprx-vision"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("建 Reality + 加密 + vision 失败: %d %+v", code, out)
	}
	raw, err := readNodeDoc("vless-reality-1.json")
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(raw)
	if !strings.HasPrefix(str(ib["decryption"]), "mlkem768x25519plus.") {
		t.Errorf("应开加密: %v", ib["decryption"])
	}
	for _, u := range inboundUserMaps(ib) {
		if str(u["flow"]) != visionFlow {
			t.Errorf("用户应带 vision: %v", u)
		}
	}
	lp := panelPaths()
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-reality-1.txt"))
	link := string(blob)
	if !strings.Contains(link, "encryption=mlkem768x25519plus.") || !strings.Contains(link, "flow="+visionFlow) {
		t.Errorf("链接应同时带 encryption 密钥与 flow: %s", link)
	}
	v1711Check(t, "reality-enc-vision", ib)

	// /api/nodes 回报 vision_enc
	code, out = callAPI(t, mux, http.MethodGet, "/api/nodes", "")
	if code != 200 || out["vision_enc"] != true {
		t.Errorf("/api/nodes 应带 vision_enc=true: %d %v", code, out["vision_enc"])
	}
}

func TestV1728EncKeepsFlowWhenSupported(t *testing.T) {
	setupPanel(t)
	mux := newAdminMux()
	code, out := callAPI(t, mux, http.MethodPost, "/api/nodes/create", `{"protocol":"vless","transport":"tcp","security":"reality"}`)
	if code != 200 || out["error"] != nil {
		t.Fatalf("建 Reality 失败: %d %+v", code, out)
	}
	file := "vless-reality-1.json"
	urlFile := filepath.Join(panelPaths().URLDir, "vless-reality-1.txt")

	v1728VisionEnc(t, true)
	if err := setNodeEnc(file, true); err != nil {
		t.Fatalf("开加密失败: %v", err)
	}
	raw, _ := readNodeDoc(file)
	for _, u := range inboundUserMaps(firstInbound(raw)) {
		if str(u["flow"]) != visionFlow {
			t.Errorf("内核支持时开加密应保留 vision: %v", u)
		}
	}
	blob, _ := os.ReadFile(urlFile)
	if !strings.Contains(string(blob), "flow="+visionFlow) || !strings.Contains(string(blob), "encryption=mlkem768x25519plus.") {
		t.Errorf("开加密后链接应保留 flow 并带密钥: %s", blob)
	}
	// 加密开着改成无、再改回 vision 都行。
	n, err := setNodeOptions(file, nodeOptions{Flow: v1711StrPtr("")})
	if err != nil || len(n.Links) != 1 || strings.Contains(n.Links[0], "flow=") {
		t.Fatalf("加密下改无失败: %v %v", err, n)
	}
	n, err = setNodeOptions(file, nodeOptions{Flow: v1711StrPtr(visionFlow)})
	if err != nil || len(n.Links) != 1 || !strings.Contains(n.Links[0], "flow="+visionFlow) || !strings.Contains(n.Links[0], "encryption=mlkem768x25519plus.") {
		t.Fatalf("加密下改 vision 失败: %v %v", err, n)
	}

	// 老内核：加密开着设 vision 被拒。
	v1728VisionEnc(t, false)
	if _, err := setNodeOptions(file, nodeOptions{Flow: v1711StrPtr(visionFlow)}); err != errVisionEncUnsupported {
		t.Errorf("老内核加密开着设 vision 应报 errVisionEncUnsupported，实际 %v", err)
	}
}

func TestV1728SameVersionRebuildOffered(t *testing.T) {
	lp, fake := setupPanel(t)
	oldAPI := githubAPI
	defer func() { githubAPI = oldAPI }()
	fake.out[lp.Bin+" version"] = "sing-box version v1.14.9\n"
	srv := singboxTestServer(t, []releaseInfo{
		{TagName: "v1.14.9-xhttp-limiter", Body: "Additional build tags:\n- with_vless_vision_encryption (marker)"},
	}, nil)
	githubAPI = srv.URL
	v1728VisionEnc(t, false)
	st, err := checkSingboxUpdate()
	if err != nil {
		t.Fatal(err)
	}
	if !st.HasUpdate {
		t.Error("同版本、本机老构建、Release 带标记：应提示更新")
	}
	// Vision 标记有了、其余标记还缺（同版本重打加的连接时 IP
	// 限制 / 真实 IP 还原 / PROXY protocol）：仍提示重装。
	// 2026-12-24 实测旧逻辑只查 Vision，v1.14.11 重打三次
	// 面板一直报已是最新。
	v1728VisionEnc(t, true)
	if st, _ = checkSingboxUpdate(); !st.HasUpdate {
		t.Error("同版本缺其余能力标记：应提示重装最新包")
	}
	// 标记齐全：不提示更新，但允许手动重装同版本。
	if err := os.WriteFile(lp.Bin, []byte("inbound_ip_limits inbound_allowed_provinces trusted_source_header fanout_proxy_protocol_v1 trusted_source_rules"), 0755); err != nil {
		t.Fatal(err)
	}
	if st, _ = checkSingboxUpdate(); st.HasUpdate || !st.Reinstall {
		t.Errorf("本机已是标记齐全的新构建：不应提示更新且可重装，实际 has=%v reinstall=%v", st.HasUpdate, st.Reinstall)
	}
	fake.out[lp.Bin+" version"] = "sing-box version v1.15.0\n"
	githubAPI = srv.URL
	if st, _ = checkSingboxUpdate(); st.HasUpdate {
		t.Error("本机更新：不应提示更新")
	}
}
