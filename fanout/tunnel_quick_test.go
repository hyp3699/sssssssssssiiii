package main

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const vmessWSSample = `{
  "inbounds": [
    {
      "type": "vmess",
      "tag": "vmess-ws-1",
      "listen": "127.0.0.1",
      "listen_port": 8101,
      "users": [{"name": "vmess-ws-user1", "uuid": "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"}],
      "transport": {"type": "ws", "path": "/qt-ws", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
    }
  ]
}`

func TestQuickUnitNameAndState(t *testing.T) {
	lp, _ := setupPanel(t)
	if got := quickUnitName("vmess-ws", 1); got != "cf-quick-vmess-ws-1" {
		t.Fatalf("单元名不对: %s", got)
	}
	// 没有单元时状态是「不存在」
	domain, active, exists := quickTunnelState("cf-quick-vmess-ws-1")
	if exists || active || domain != "" {
		t.Fatalf("空环境状态不对: %q %v %v", domain, active, exists)
	}
	unit := "cf-quick-vmess-ws-1"
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, unit+".service"), []byte("[Unit]\n"), 0644)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, unit+".log"),
		[]byte("INF |  https://aaa-bbb.trycloudflare.com  |\nINF |  https://ccc-ddd.trycloudflare.com  |\n"), 0644)
	domain, _, exists = quickTunnelState(unit)
	if !exists {
		t.Fatal("单元应该存在")
	}
	if domain != "ccc-ddd.trycloudflare.com" {
		t.Fatalf("应该取最后一个域名: %q", domain)
	}
}

func TestQuickLinkRecognitionAndStrip(t *testing.T) {
	if !isQuickLink("vless://u@1.1.1.1:443?type=ws#🇯🇵临时隧道") {
		t.Error("临时隧道链接没认出来")
	}
	if !isQuickLink("vless://u@1.1.1.1:443?type=ws#QuickTunnel-old") {
		t.Error("旧版 QuickTunnel 备注没认出来")
	}
	if isQuickLink("vless://u@1.1.1.1:443?type=ws#普通节点") {
		t.Error("普通链接被误判")
	}
	vm := vmessLink(map[string]any{"ps": "🇯🇵临时隧道", "add": "1.1.1.1"})
	if !isQuickLink(vm) {
		t.Error("vmess 临时隧道链接没认出来")
	}
}

func TestQuickRefreshLinkVlessWS(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#旧链接\n"+
			"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@1.1.1.1:443?type=ws#旧临时隧道\n"), 0644)
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := quickRefreshLink(n, "abc-def.trycloudflare.com"); err != nil {
		t.Fatalf("刷新链接失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	text := string(blob)
	if !strings.Contains(text, "sni=abc-def.trycloudflare.com") || !strings.Contains(text, "host=abc-def.trycloudflare.com") {
		t.Fatalf("隧道域名没写进链接: %s", text)
	}
	if !strings.Contains(text, cdnPreferredHost+":443") {
		t.Errorf("应该用优选域名做地址: %s", text)
	}
	if strings.Contains(text, "旧临时隧道") {
		t.Errorf("旧的临时隧道链接应该被清掉: %s", text)
	}
	if !strings.Contains(text, "旧链接") {
		t.Errorf("普通链接不该被动: %s", text)
	}
}

// TestQuickRefreshLinkVlessWSWithEnc 临时隧道刷新时，开了 enc 的链接要带密钥，
// 不能写死 encryption=none（服务端开了 decryption，客户端不带密钥握手会失败）。
func TestQuickRefreshLinkVlessWSWithEnc(t *testing.T) {
	lp, _ := setupPanel(t)
	dec, enc, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatal(err)
	}
	nodeJSON := `{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-ws-1",
      "listen": "::",
      "listen_port": 23457,
      "users": [{"name": "vless-ws-user1", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}],
      "decryption": "` + dec + `",
      "transport": {"type": "ws", "path": "/abcd-ws", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
    }
  ]
}`
	writeTestNode(t, lp, "vless-ws-1.json", nodeJSON)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#旧链接\n"), 0644)
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if !n.EncOn {
		t.Fatal("节点应该识别为已开 enc")
	}
	if err := quickRefreshLink(n, "abc-def.trycloudflare.com"); err != nil {
		t.Fatalf("刷新链接失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	text := string(blob)
	if !strings.Contains(text, "encryption="+enc) {
		t.Errorf("临时隧道链接应该带当前 encryption 密钥: %s", text)
	}
	if strings.Contains(text, "encryption=none") {
		t.Errorf("开了 enc，临时隧道链接里不应该有 encryption=none: %s", text)
	}
}

func TestQuickRefreshLinkVmessWS(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"), []byte(""), 0644)
	n, _, err := loadNode("vmess-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := quickRefreshLink(n, "xyz.trycloudflare.com"); err != nil {
		t.Fatalf("刷新失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	vm, ok := decodeVmess(firstLinkLine(string(blob)))
	if !ok {
		t.Fatalf("vmess 链接解不开: %s", blob)
	}
	if str(vm["add"]) != cdnPreferredHost || str(vm["sni"]) != "xyz.trycloudflare.com" || str(vm["port"]) != "443" {
		t.Fatalf("vmess 隧道链接不对: %+v", vm)
	}
	if !strings.Contains(str(vm["ps"]), "临时隧道") {
		t.Errorf("备注应该标出临时隧道: %v", vm["ps"])
	}
}

func TestQuickWriteUnitContent(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := quickWriteUnit(n); err != nil {
		t.Fatalf("写单元失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-ws-1.service"))
	text := string(blob)
	for _, want := range []string{
		"ExecStart=" + lp.QuickBin + " tunnel",
		"--url http://127.0.0.1:23457",
		"--logfile " + lp.QuickDir + "/cf-quick-vless-ws-1.log",
		"Restart=always",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("单元里缺 %q:\n%s", want, text)
		}
	}
}

func TestListQuickTunnels(t *testing.T) {
	lp, _ := setupPanel(t)
	for _, name := range []string{"cf-quick-vmess-ws-1.service", "cf-quick-watchdog.timer", "other.service"} {
		_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, name), []byte("x"), 0644)
	}
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("https://q1.trycloudflare.com\n"), 0644)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	list := listQuickTunnels()
	if len(list) != 1 {
		t.Fatalf("应该只列出一条临时隧道: %+v", list)
	}
	if list[0].Kind != "vmess-ws" || list[0].Number != 1 || list[0].Domain != "q1.trycloudflare.com" {
		t.Fatalf("临时隧道信息不对: %+v", list[0])
	}
	if list[0].Port != 8101 {
		t.Errorf("端口没读出来: %+v", list[0])
	}
}

func TestQuickResetCreds(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	id, path, err := quickResetCreds("vmess-ws-1.json")
	if err != nil {
		t.Fatalf("重置凭据失败: %v", err)
	}
	if len(id) != 36 || !strings.HasSuffix(path, "-ws") {
		t.Fatalf("新凭据不对: %s %s", id, path)
	}
	doc, _ := readNodeDoc("vmess-ws-1.json")
	ib := firstInbound(doc)
	if str(inboundUserMaps(ib)[0]["uuid"]) != id {
		t.Error("UUID 没写进配置")
	}
	if str(obj(ib["transport"])["path"]) != path {
		t.Error("路径没写进配置")
	}
	_ = lp
}

// TestQuickSwitchProtocolSevenKinds v1.5.26：7 种临时隧道协议互切。
// 切到 trojan 时用户字段必须是 password（写 uuid 会被 sing-box check 以
// unknown field 拒掉）；VLESS 之间切 decryption 跟着走，切出 VLESS 时删掉。
// TestQuickSwitchProtocolWsKinds v1.5.32：临时隧道只剩 3 种 WS 互切。
// 源是已有的 vless-xhttp 隧道（遗留入站）：切回 WS 要走通；
// 切到 XHTTP 目标要拒绝。凭据字段映射、decryption 处理、WS early-data
// 仍保留覆盖（原七种互切测试的 WS 部分）。
func TestQuickSwitchProtocolWsKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	dec, _, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatal(err)
	}
	// 带加密的 VLESS XHTTP 专用入站（遗留）
	body := `{"inbounds":[{"type":"vless","tag":"vless-xhttp-1","listen":"127.0.0.1","listen_port":8101,
      "users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],
      "decryption": "` + dec + `",
      "transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`
	writeTestNode(t, lp, "vless-xhttp-1.json", body)
	_ = os.MkdirAll(lp.QuickDir, 0755)
	_ = writeFileAtomic(filepath.Join(lp.QuickDir, "vless-xhttp-1.dedicated"), nil, 0644)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"), []byte(""), 0644)

	// 1) vless-xhttp（带加密）→ trojan-ws：协议与传输都变，用户变 password，decryption 删掉
	n, err := quickSwitchProtocol("vless-xhttp-1.json", "trojan-ws")
	if err != nil {
		t.Fatalf("切到 trojan-ws 失败: %v", err)
	}
	if n.Kind != "trojan-ws" || n.Protocol != "trojan" || n.Transport != "ws" {
		t.Fatalf("切换结果不对: %+v", n)
	}
	if n.Path != "/abc-xhttp" {
		t.Errorf("路径应该保持不变: %s", n.Path)
	}
	doc, _ := readNodeDoc(n.File)
	ib := firstInbound(doc)
	if _, hasDec := ib["decryption"]; hasDec {
		t.Error("切出 VLESS 后 decryption 应该删掉")
	}
	users := inboundUserMaps(ib)
	if len(users) != 1 {
		t.Fatalf("用户数不对: %d", len(users))
	}
	if _, hasUUID := users[0]["uuid"]; hasUUID {
		t.Error("trojan 用户不该有 uuid 字段（sing-box check 会拒掉）")
	}
	if str(users[0]["password"]) != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("trojan 密码应该沿用原 UUID: %+v", users[0])
	}
	if pathExists(filepath.Join(lp.ConfDir, "vless-xhttp-1.json")) {
		t.Error("旧配置文件没删掉")
	}

	// 2) trojan-ws → vmess-ws：密码变回 uuid
	n, err = quickSwitchProtocol(n.File, "vmess-ws")
	if err != nil {
		t.Fatalf("切到 vmess-ws 失败: %v", err)
	}
	if n.Protocol != "vmess" || n.Transport != "ws" {
		t.Fatalf("切换结果不对: %+v", n)
	}
	doc, _ = readNodeDoc(n.File)
	users = inboundUserMaps(firstInbound(doc))
	if str(users[0]["uuid"]) != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("vmess uuid 应该沿用原密码值: %+v", users[0])
	}

	// 3) vmess-ws → vless-ws：回到 VLESS WS，带 early-data
	n, err = quickSwitchProtocol(n.File, "vless-ws")
	if err != nil {
		t.Fatalf("切到 vless-ws 失败: %v", err)
	}
	doc, _ = readNodeDoc(n.File)
	tr := obj(firstInbound(doc)["transport"])
	if str(tr["type"]) != "ws" || num(tr["max_early_data"]) != 2048 {
		t.Errorf("WS 传输应该带 early-data: %+v", tr)
	}

	// 4) 同种拒绝、XHTTP 目标拒绝、非法目标拒绝
	if _, err := quickSwitchProtocol(n.File, "vless-ws"); err == nil {
		t.Error("切到同一种应该拒绝")
	}
	if _, err := quickSwitchProtocol(n.File, "vless-xhttp"); err == nil {
		t.Error("切到 vless-xhttp 应该拒绝（XHTTP 类已下线）")
	}
	if _, err := quickSwitchProtocol(n.File, "vmess-xhttp"); err == nil {
		t.Error("切到 vmess-xhttp 应该拒绝（XHTTP 类已下线）")
	}
	if _, err := quickSwitchProtocol(n.File, "trojan-xhttp"); err == nil {
		t.Error("切到 trojan-xhttp 应该拒绝（XHTTP 类已下线）")
	}
	if _, err := quickSwitchProtocol(n.File, "xhttp-udp-tls"); err == nil {
		t.Error("切到 xhttp-udp-tls 应该拒绝（XHTTP 类已下线）")
	}
	if _, err := quickSwitchProtocol(n.File, "trojan-tcp"); err == nil {
		t.Error("切到临时隧道不支持的协议应该拒绝")
	}
	if _, err := quickSwitchProtocol(n.File, ""); err != nil {
		// 空目标走老默认：VLESS WS 与 VMess WS 互切
		t.Errorf("空目标应该按老默认互切: %v", err)
	}
}

// TestQuickRefreshLinkNewXhttpKinds v1.5.26：新增的 3 种隧道链接格式
// 直接搬 CDN 的 enableCDN（链接格式与 REPORT.md 里实测通过的格式一致）。
func TestQuickRefreshLinkNewXhttpKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	dec, enc, err := generateVLESSEncKeys()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		kind, file, body, want string
	}{
		{"vmess-xhttp", "vmess-xhttp-1.json",
			`{"inbounds":[{"type":"vmess","tag":"vmess-xhttp-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`,
			"vmess://"},
		{"trojan-xhttp", "trojan-xhttp-1.json",
			`{"inbounds":[{"type":"trojan","tag":"trojan-xhttp-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","password":"trojan-pass-1"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`,
			"trojan://trojan-pass-1@" + cdnPreferredHost + ":443?security=tls&sni=xyz.trycloudflare.com&type=xhttp&host=xyz.trycloudflare.com&path=/abc-xhttp"},
		{"xhttp-udp-tls", "xhttp-udp-tls-1.json",
			`{"inbounds":[{"type":"vless","tag":"xhttp-udp-tls-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"decryption":"` + dec + `","transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`,
			"vless://11111111-2222-3333-4444-555555555555@" + cdnPreferredHost + ":443?encryption=" + enc + "&security=tls&sni=xyz.trycloudflare.com&type=xhttp&host=xyz.trycloudflare.com&path=/abc-xhttp"},
	}
	for _, c := range cases {
		writeTestNode(t, lp, c.file, c.body)
		_ = os.WriteFile(filepath.Join(lp.URLDir, strings.TrimSuffix(c.file, ".json")+".txt"), []byte(""), 0644)
		n, _, err := loadNode(c.file)
		if err != nil {
			t.Fatal(err)
		}
		if err := quickRefreshLink(n, "xyz.trycloudflare.com"); err != nil {
			t.Fatalf("%s 刷新链接失败: %v", c.kind, err)
		}
		blob, _ := os.ReadFile(filepath.Join(lp.URLDir, strings.TrimSuffix(c.file, ".json")+".txt"))
		line := firstLinkLine(string(blob))
		if c.kind == "vmess-xhttp" {
			vm, ok := decodeVmess(line)
			if !ok {
				t.Fatalf("vmess 链接解不开: %s", line)
			}
			if str(vm["net"]) != "xhttp" || str(vm["sni"]) != "xyz.trycloudflare.com" || str(vm["path"]) != "/abc-xhttp" {
				t.Fatalf("vmess-xhttp 隧道链接不对: %+v", vm)
			}
			continue
		}
		if !strings.HasPrefix(line, c.want) {
			t.Fatalf("%s 隧道链接不对:\n得到: %s\n想要前缀: %s", c.kind, line, c.want)
		}
		if c.kind == "xhttp-udp-tls" && strings.Contains(line, "encryption=none") {
			t.Errorf("开了 enc，隧道链接里不应该有 encryption=none: %s", line)
		}
	}
}

// TestQuickStartAcceptsWsKinds v1.5.32：quickStart 只接受 3 种 WS 新隧道；
// 已有的 XHTTP 隧道（有 dedicated 标记）启动还要走通；
// 没有标记的 xhttp 入站与非 WS/XHTTP 类在类型检查就被拒。
func TestQuickStartAcceptsWsKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	if systemdAvailable() {
		t.Skip("本机有 systemd，跳过（会真去启动隧道）")
	}
	for _, kind := range quickKinds {
		file := kind + "-1.json"
		writeTestNode(t, lp, file, `{"inbounds":[{"type":"vless","tag":"`+kind+`-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"transport":{"type":"ws","path":"/abc-ws"}}]}`)
		_, err := quickStart(file)
		if err == nil || strings.Contains(err.Error(), "不支持 cf隧道") {
			t.Errorf("%s 应该通过类型检查: %v", kind, err)
		}
	}
	// 没有 dedicated 标记的 xhttp 入站：不是已有的隧道，启动要拒绝。
	for _, kind := range quickKindsLegacy {
		file := kind + "-1.json"
		writeTestNode(t, lp, file, `{"inbounds":[{"type":"vless","tag":"`+kind+`-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`)
		if _, err := quickStart(file); err == nil || !strings.Contains(err.Error(), "不支持 cf隧道") {
			t.Errorf("没有标记的 %s 应该在类型检查被拒: %v", kind, err)
		}
	}
	// 有 dedicated 标记的 xhttp 入站：是已有的隧道，启动要通过类型检查。
	for _, kind := range quickKindsLegacy {
		file := kind + "-1.json"
		_ = os.MkdirAll(lp.QuickDir, 0755)
		_ = writeFileAtomic(filepath.Join(lp.QuickDir, kind+"-1.dedicated"), nil, 0644)
		if _, err := quickStart(file); err == nil || strings.Contains(err.Error(), "不支持 cf隧道") {
			t.Errorf("有标记的 %s 应该通过类型检查: %v", kind, err)
		}
	}
	writeTestNode(t, lp, "trojan-tcp-1.json", `{"inbounds":[{"type":"trojan","tag":"trojan-tcp-1","listen":"::","listen_port":8101,"users":[{"name":"u1","password":"x"}]}]}`)
	if _, err := quickStart("trojan-tcp-1.json"); err == nil || !strings.Contains(err.Error(), "不支持 cf隧道") {
		t.Errorf("trojan-tcp 应该在类型检查被拒: %v", err)
	}
}

// TestCreateQuickTunnelRejectsXhttpKinds v1.5.32：新建临时隧道时 XHTTP 类
// 种类直接拒绝（只剩 3 种 WS）。cf-quick 别名（默认 VMess WS）不受影响，
// 见 setupQuickVmessWS（各切换测试都在用）。
func TestCreateQuickTunnelRejectsXhttpKinds(t *testing.T) {
	_, _ = setupPanel(t)
	for _, kind := range quickKindsLegacy {
		if _, err := createNode(nodeCreateSpec{Kind: kind, Quick: true, Port: 8101}); err == nil || !strings.Contains(err.Error(), "XHTTP 类已下线") {
			t.Errorf("新建 %s 隧道应该拒绝: %v", kind, err)
		}
	}
}

// TestQuickResetCredsAllXhttpKinds 重置凭据时，4 种 xhttp 入站的路径后缀都是 -xhttp。
func TestQuickResetCredsAllXhttpKinds(t *testing.T) {
	lp, _ := setupPanel(t)
	for _, kind := range []string{"vmess-xhttp", "trojan-xhttp", "xhttp-udp-tls"} {
		proto := "vmess"
		if strings.HasPrefix(kind, "trojan") {
			proto = "trojan"
		} else if kind == "xhttp-udp-tls" {
			proto = "vless"
		}
		user := `{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}`
		if proto == "trojan" {
			user = `{"name":"u1","password":"trojan-pass-1"}`
		}
		body := `{"inbounds":[{"type":"` + proto + `","tag":"` + kind + `-1","listen":"127.0.0.1","listen_port":8101,"users":[` + user + `],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`
		writeTestNode(t, lp, kind+"-1.json", body)
		_, path, err := quickResetCreds(kind + "-1.json")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(path, "-xhttp") {
			t.Errorf("%s 重置后的路径后缀应该是 -xhttp: %s", kind, path)
		}
	}
}

// TestNodeEncToggleUpdatesQuickLink VLESS 临时隧道入站开加密后，
// 隧道链接里的 encryption 要跟着换成新密钥（只 reload，不动隧道进程）。
func TestNodeEncToggleUpdatesQuickLink(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-xhttp-1.json", `{"inbounds":[{"type":"vless","tag":"vless-xhttp-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"),
		[]byte("vless://11111111-2222-3333-4444-555555555555@cf.877774.xyz:443?encryption=none&security=tls&sni=abc-def.trycloudflare.com&type=xhttp&host=abc-def.trycloudflare.com&path=/abc-xhttp#%F0%9F%87%AF%E4%B8%B4%E6%97%B6%E9%9A%A7%E9%81%93\n"), 0644)
	if err := setNodeEnc("vless-xhttp-1.json", true); err != nil {
		t.Fatalf("开加密失败: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"))
	text := string(blob)
	if strings.Contains(text, "encryption=none") {
		t.Errorf("开加密后隧道链接里不应该还有 encryption=none: %s", text)
	}
	if !strings.Contains(text, "encryption=mlkem768x25519plus.native.1rtt.") {
		t.Errorf("开加密后隧道链接应该带新密钥: %s", text)
	}
	if !strings.Contains(text, "sni=abc-def.trycloudflare.com") {
		t.Errorf("开加密不该动隧道域名: %s", text)
	}
}

func TestQuickResetCredsUsesXhttpPath(t *testing.T) {
	lp, _ := setupPanel(t)
	body := `{"inbounds":[{"type":"vless","tag":"vless-xhttp-1","listen":"127.0.0.1","listen_port":8101,
      "users":[{"name":"u1","uuid":"11111111-2222-3333-4444-555555555555"}],
      "transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`
	writeTestNode(t, lp, "vless-xhttp-1.json", body)
	_, path, err := quickResetCreds("vless-xhttp-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, "-xhttp") {
		t.Errorf("XHTTP 入站的路径后缀应该是 -xhttp: %s", path)
	}
}

func TestCreateQuickTunnelInbound(t *testing.T) {
	lp, fake := setupPanel(t)
	// 假装 cloudflared 已装、systemd 可用、隧道已经拿到域名
	_ = os.WriteFile(lp.QuickBin, []byte("#!/bin/sh\n"), 0755)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("INF |  https://qt-test.trycloudflare.com  |\n"), 0644)
	oldSystemd := systemdAvailable
	systemdAvailable = func() bool { return true }
	t.Cleanup(func() { systemdAvailable = oldSystemd })
	fake.out["systemctl is-active"] = "active"

	n, err := createNode(nodeCreateSpec{Kind: quickKindAlias, Quick: true})
	if err != nil {
		t.Fatalf("建临时隧道入站失败: %v", err)
	}
	if n.File != "vmess-ws-1.json" || n.Kind != "vmess-ws" {
		t.Fatalf("应该建一条 vmess-ws 入站: %+v", n)
	}
	if n.Port != 8101 {
		t.Errorf("临时隧道专用入站默认端口应该是 8101: %d", n.Port)
	}
	doc, _ := readNodeDoc(n.File)
	if listen := str(firstInbound(doc)["listen"]); listen != "127.0.0.1" {
		t.Errorf("只应监听本机: %q", listen)
	}
	if !pathExists(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")) {
		t.Error("应该写 dedicated 标记")
	}
	if !pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")) {
		t.Error("应该写 cf-quick 单元")
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	lines := strings.Fields(strings.TrimSpace(string(blob)))
	if len(lines) != 1 {
		t.Fatalf("专用隧道入站只该有一条隧道链接，实际 %d 条:\n%s", len(lines), blob)
	}
	vm, ok := decodeVmess(lines[0])
	if !ok || str(vm["sni"]) != "qt-test.trycloudflare.com" || str(vm["port"]) != "443" {
		t.Fatalf("隧道链接不对: %s", lines[0])
	}
	if n.QuickDomain != "qt-test.trycloudflare.com" {
		t.Errorf("返回的节点应该带上隧道域名: %+v", n)
	}
	if !fake.has("systemctl restart cf-quick-vmess-ws-1") {
		t.Error("应该启动隧道服务")
	}
}

// TestQuickSwitchVmessWsToTrojanWsRealCreated v1.5.30：切换协议不重启隧道——
// 旧单元进程不动、域名保持原来那个，链接按新协议格式重写（域名还是旧的）。
// 源是面板真实创建的专用 VMess WS 入站（不是手写最小配置），切到 trojan-ws。
// 全流程走真实代码，只 stub systemd/cloudflared/域名。
// 真实 trycloudflare 隧道本机建不出（出口 IP 被封 403）；联通实测见
// TestQuickSwitchTrojanWsLiveConnect。
func TestQuickSwitchVmessWsToTrojanWsRealCreated(t *testing.T) {
	lp, fake := setupPanel(t)
	_ = os.WriteFile(lp.QuickBin, []byte("#!/bin/sh\n"), 0755)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("INF |  https://qt-test.trycloudflare.com  |\n"), 0644)
	oldSystemd := systemdAvailable
	systemdAvailable = func() bool { return true }
	t.Cleanup(func() { systemdAvailable = oldSystemd })
	fake.out["systemctl is-active"] = "active"

	n0, err := createNode(nodeCreateSpec{Kind: quickKindAlias, Quick: true})
	if err != nil {
		t.Fatalf("建临时隧道入站失败: %v", err)
	}
	if n0.File != "vmess-ws-1.json" || n0.Kind != "vmess-ws" || n0.Port != 8101 {
		t.Fatalf("源入站不对: %+v", n0)
	}
	uuid0 := ""
	if len(n0.Users) > 0 {
		uuid0 = n0.Users[0].UUID
	}
	if uuid0 == "" {
		t.Fatal("源入站应该有用户 UUID")
	}
	oldUnitBlob, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service"))
	if len(oldUnitBlob) == 0 {
		t.Fatal("建站时应该写出旧单元文件")
	}
	mark := fake.snapshot()

	n1, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err != nil {
		t.Fatalf("vmess-ws → trojan-ws 切换失败: %v", err)
	}
	if n1.Kind != "trojan-ws" || n1.File != "trojan-ws-1.json" {
		t.Fatalf("切换结果不对: %+v", n1)
	}
	if n1.Port != 8101 {
		t.Errorf("端口应该保持 8101: %d", n1.Port)
	}
	if n1.Path != n0.Path {
		t.Errorf("路径应该保持不变: %q → %q", n0.Path, n1.Path)
	}
	if len(n1.Users) == 0 || n1.Users[0].Password != uuid0 {
		t.Errorf("用户密码应该沿用原 UUID: %+v", n1.Users)
	}
	if pathExists(filepath.Join(lp.ConfDir, "vmess-ws-1.json")) {
		t.Error("旧入站文件应该删掉")
	}
	// v1.5.30：隧道进程不动——旧单元文件还在且内容原样，不建新单元文件，
	// 切换路径上没有 disable / restart 旧单元（域名就是这么保住的）。
	if got, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")); string(got) != string(oldUnitBlob) {
		t.Error("旧单元文件应该原样不动（切换不重启隧道）")
	}
	if pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-trojan-ws-1.service")) {
		t.Error("不该新建单元文件（切换不重启隧道）")
	}
	if fake.hasSince(mark, "systemctl disable --now cf-quick-vmess-ws-1") {
		t.Error("切换时不该停掉旧单元")
	}
	if fake.hasSince(mark, "systemctl restart cf-quick-vmess-ws-1") {
		t.Error("切换时不该重启旧单元")
	}
	if fake.hasSince(mark, "systemctl restart cf-quick-trojan-ws-1") {
		t.Error("切换时不该拉新隧道")
	}
	// 绑定关系存在新标记的内容里：新入站绑的还是旧单元。
	if got, _ := os.ReadFile(filepath.Join(lp.QuickDir, "trojan-ws-1.dedicated")); string(got) != "cf-quick-vmess-ws-1" {
		t.Errorf("新标记应该绑定旧单元名，实际 %q", string(got))
	}
	if pathExists(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")) {
		t.Error("旧标记应该删掉（绑定已移到新入站）")
	}
	// 域名保持原来那个：链接按新协议格式重写，sni 还是旧域名。
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "trojan-ws-1.txt"))
	if !strings.Contains(string(linkBlob), "type=ws") || !strings.Contains(string(linkBlob), "sni=qt-test.trycloudflare.com") {
		t.Errorf("隧道链接应该按新协议重写、域名保持旧的:\n%s", linkBlob)
	}
	if n1.QuickDomain != "qt-test.trycloudflare.com" {
		t.Errorf("域名应该保持原来那个，实际 %+v", n1)
	}
	if !n1.QuickOn {
		t.Errorf("切换后隧道应该显示运行中: %+v", n1)
	}
	// 卡片上新入站一行：新 kind-number + 旧单元 + 旧域名 + 运行中，
	// 旧单元不被误标成孤儿行。
	rows := listQuickTunnels()
	if len(rows) != 1 {
		t.Fatalf("切换后卡片应该只有一行，实际 %d 行: %+v", len(rows), rows)
	}
	if rows[0].File != "trojan-ws-1.json" || rows[0].Unit != "cf-quick-vmess-ws-1" ||
		rows[0].Domain != "qt-test.trycloudflare.com" || !rows[0].Active || rows[0].Orphan {
		t.Errorf("卡片行不对: %+v", rows[0])
	}
	doc, _ := readNodeDoc(n1.File)
	ib := firstInbound(doc)
	if str(ib["type"]) != "trojan" || str(obj(ib["transport"])["type"]) != "ws" {
		t.Errorf("新入站类型/传输不对: %+v", ib)
	}
	// 切换产物过真实 sing-box check（FANOUT_SINGBOX_BIN 指向带补丁的构建）。
	// 注意：没设该变量时这里 t.Skip，核心断言都在上面、已经跑完了。
	checkInboundWithRealBin(t, ib)
}

// TestQuickSwitchVlessXhttpToVmessWsKeepsDomain v1.5.31：复现用户现场——
// vless-xhttp-2（v1.5.29 时代建的，dedicated 标记是空的，单元就是默认名
// cf-quick-vless-xhttp-2），隧道在跑、域名是 crm-congress-…；切到
// vmess-ws 后域名必须还是原来那个，不能换成新的。
// v1.5.32：XHTTP 不再是切换目标，改切到 vmess-ws；源入站手写文件
// （createNode 现在拒绝新建 XHTTP 隧道）。
func TestQuickSwitchVlessXhttpToVmessWsKeepsDomain(t *testing.T) {
	lp, fake := setupPanel(t)
	_ = os.WriteFile(lp.QuickBin, []byte("#!/bin/sh\n"), 0755)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vless-xhttp-1.log"),
		[]byte("INF |  https://crm-congress-somewhat-henderson.trycloudflare.com  |\n"), 0644)
	oldSystemd := systemdAvailable
	systemdAvailable = func() bool { return true }
	t.Cleanup(func() { systemdAvailable = oldSystemd })
	fake.out["systemctl is-active"] = "active"

	// 源是已有的 vless-xhttp 隧道（遗留入站）：手写节点文件 + 空标记 + 单元文件。
	uuid0 := "11111111-2222-3333-4444-555555555555"
	writeTestNode(t, lp, "vless-xhttp-1.json", `{"inbounds":[{"type":"vless","tag":"vless-xhttp-1","listen":"127.0.0.1","listen_port":8101,"users":[{"name":"u1","uuid":"`+uuid0+`"}],"transport":{"type":"xhttp","path":"/abc-xhttp"}}]}`)
	_ = os.MkdirAll(lp.QuickDir, 0755)
	_ = writeFileAtomic(filepath.Join(lp.QuickDir, "vless-xhttp-1.dedicated"), nil, 0644)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"), []byte(""), 0644)
	oldUnitBlob := []byte("[Unit]\nDescription=cf-quick-vless-xhttp-1\n")
	_ = writeFileAtomic(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-xhttp-1.service"), oldUnitBlob, 0644)
	// 用户现场的标记是空的（v1.5.29 时代写的），不是绑定内容。
	if got, _ := os.ReadFile(filepath.Join(lp.QuickDir, "vless-xhttp-1.dedicated")); len(got) != 0 {
		t.Fatalf("源标记应该是空的，实际 %q", string(got))
	}
	mark := fake.snapshot()

	n1, err := quickSwitchProtocol("vless-xhttp-1.json", "vmess-ws")
	if err != nil {
		t.Fatalf("vless-xhttp → vmess-ws 切换失败: %v", err)
	}
	if n1.Kind != "vmess-ws" || n1.File != "vmess-ws-1.json" {
		t.Fatalf("切换结果不对: %+v", n1)
	}
	if n1.Port != 8101 {
		t.Errorf("端口应该保持 8101: %d", n1.Port)
	}
	if len(n1.Users) == 0 || n1.Users[0].UUID != uuid0 {
		t.Errorf("用户 UUID 应该沿用原值: %+v", n1.Users)
	}
	// 隧道进程不动：旧单元文件原样，不建新单元，切换路径上没有 disable / restart。
	if got, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-xhttp-1.service")); string(got) != string(oldUnitBlob) {
		t.Error("旧单元文件应该原样不动（切换不重启隧道）")
	}
	if pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")) {
		t.Error("不该新建单元文件（切换不重启隧道）")
	}
	if fake.hasSince(mark, "systemctl disable --now cf-quick-vless-xhttp-1") {
		t.Error("切换时不该停掉旧单元")
	}
	if fake.hasSince(mark, "systemctl restart cf-quick-vless-xhttp-1") {
		t.Error("切换时不该重启旧单元")
	}
	if fake.hasSince(mark, "systemctl restart cf-quick-vmess-ws-1") {
		t.Error("切换时不该拉新隧道")
	}
	// 绑定关系存在新标记的内容里。
	if got, _ := os.ReadFile(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")); string(got) != "cf-quick-vless-xhttp-1" {
		t.Errorf("新标记应该绑定旧单元名，实际 %q", string(got))
	}
	// 域名保持原来那个：vmess 链接按新协议重写，net 是 ws，sni 还是旧域名。
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	lines := strings.Split(strings.TrimSpace(string(linkBlob)), "\n")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "vmess://") {
		t.Fatalf("隧道链接应该只有一条 vmess 链接:\n%s", linkBlob)
	}
	vm, ok := decodeVmess(lines[0])
	if !ok {
		t.Fatalf("vmess 链接解不出来:\n%s", linkBlob)
	}
	if vm["net"] != "ws" || vm["type"] != "auto" {
		t.Errorf("vmess 链接应该是 net=ws、type=auto: %v", vm)
	}
	if vm["sni"] != "crm-congress-somewhat-henderson.trycloudflare.com" || vm["host"] != "crm-congress-somewhat-henderson.trycloudflare.com" {
		t.Errorf("链接里的域名应该保持原来那个: %v", vm)
	}
	if vm["id"] != uuid0 {
		t.Errorf("链接里的 uuid 应该沿用原值: %v", vm)
	}
	if n1.QuickDomain != "crm-congress-somewhat-henderson.trycloudflare.com" {
		t.Errorf("域名应该保持原来那个，实际 %+v", n1)
	}
	if !n1.QuickOn {
		t.Errorf("切换后隧道应该显示运行中: %+v", n1)
	}
	// 卡片上新入站一行：新 kind-number + 旧单元 + 旧域名 + 运行中。
	rows := listQuickTunnels()
	if len(rows) != 1 {
		t.Fatalf("切换后卡片应该只有一行，实际 %d 行: %+v", len(rows), rows)
	}
	if rows[0].File != "vmess-ws-1.json" || rows[0].Unit != "cf-quick-vless-xhttp-1" ||
		rows[0].Domain != "crm-congress-somewhat-henderson.trycloudflare.com" || !rows[0].Active || rows[0].Orphan {
		t.Errorf("卡片行不对: %+v", rows[0])
	}
	doc, _ := readNodeDoc(n1.File)
	ib := firstInbound(doc)
	if str(ib["type"]) != "vmess" || str(obj(ib["transport"])["type"]) != "ws" {
		t.Errorf("新入站类型/传输不对: %+v", ib)
	}
	checkInboundWithRealBin(t, ib)
}

// TestListQuickTunnelsRuntime v1.5.31：cf隧道卡片第二行是运行时间，
// 与 sing-box / nginx / fanout 三张服务卡同一格式。
func TestListQuickTunnelsRuntime(t *testing.T) {
	_, fake, _ := setupQuickVmessWS(t)
	start := time.Now().Add(-5 * time.Minute).Format("Mon 2006-01-02 15:04:05 MST")
	fake.out["systemctl show -p ExecMainStartTimestamp --value cf-quick-vmess-ws-1"] = start
	fake.out["systemctl show -p MainPID --value cf-quick-vmess-ws-1"] = "12345"
	fake.out["systemctl is-enabled"] = "enabled"
	rows := listQuickTunnels()
	if len(rows) != 1 {
		t.Fatalf("应该只有一行，实际 %d 行: %+v", len(rows), rows)
	}
	r := rows[0]
	if r.Uptime == "" || !strings.Contains(r.Uptime, "分") {
		t.Errorf("运行时间应该有值，实际 %q", r.Uptime)
	}
	if r.Init != "systemd" {
		t.Errorf("init 应该是 systemd，实际 %q", r.Init)
	}
	if !r.Enabled {
		t.Error("开机自启应该是 true")
	}
	if r.PID != "12345" {
		t.Errorf("PID 应该是 12345，实际 %q", r.PID)
	}
	// 隧道停了：运行时间与 PID 为空，但 init / 开机自启还在。
	fake.out["systemctl is-active"] = "inactive"
	rows = listQuickTunnels()
	if len(rows) != 1 {
		t.Fatalf("停了也应该只有一行，实际 %d 行: %+v", len(rows), rows)
	}
	r = rows[0]
	if r.Active {
		t.Error("停了应该显示不活跃")
	}
	if r.Uptime != "" || r.PID != "" {
		t.Errorf("停了运行时间与 PID 应该为空，实际 uptime=%q pid=%q", r.Uptime, r.PID)
	}
	if r.Init != "systemd" || !r.Enabled {
		t.Errorf("停了 init / 开机自启应该还在，实际 %+v", r)
	}
}

// ---- v1.5.27：切换回滚 / 自动恢复 / 隧道端口 ----

// setupQuickVmessWS 用面板真实路径建一条专用的 VMess WS 隧道入站
// （cloudflared 假装已装、日志里已有一条域名），返回布局、假执行器与节点。
func setupQuickVmessWS(t *testing.T) (panelLayout, *fakeExec, *node) {
	t.Helper()
	lp, fake := setupPanel(t)
	_ = os.WriteFile(lp.QuickBin, []byte("#!/bin/sh\n"), 0755)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("INF |  https://qt-test.trycloudflare.com  |\n"), 0644)
	oldSystemd := systemdAvailable
	systemdAvailable = func() bool { return true }
	t.Cleanup(func() { systemdAvailable = oldSystemd })
	fake.out["systemctl is-active"] = "active"
	n, err := createNode(nodeCreateSpec{Kind: quickKindAlias, Quick: true})
	if err != nil {
		t.Fatalf("建临时隧道入站失败: %v", err)
	}
	if n.File != "vmess-ws-1.json" || n.Kind != "vmess-ws" || n.Port != 8101 {
		t.Fatalf("源入站不对: %+v", n)
	}
	return lp, fake, n
}

// TestQuickSwitchCheckFailKeepsOldTunnel v1.5.27：新入站 sing-box check 不过，
// 切换直接报错，旧隧道原样不动（v1.5.26 是先 quickRemove 再建新，
// check 不过也一样把旧隧道拆了）。
func TestQuickSwitchCheckFailKeepsOldTunnel(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	oldConf, _ := os.ReadFile(filepath.Join(lp.ConfDir, "vmess-ws-1.json"))
	oldURL, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	// 只让新入站的 check 失败：建站时的 check 已经过了，之后才加 fail。
	fake.fail = []string{lp.Bin + " check"}
	if _, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws"); err == nil {
		t.Fatal("check 不过时切换应该报错")
	}
	if got, _ := os.ReadFile(filepath.Join(lp.ConfDir, "vmess-ws-1.json")); string(got) != string(oldConf) {
		t.Error("旧入站文件应该原样不动")
	}
	if got, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt")); string(got) != string(oldURL) {
		t.Error("旧链接文件应该原样不动")
	}
	if !pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")) {
		t.Error("旧单元文件应该还在")
	}
	if !pathExists(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")) {
		t.Error("旧 dedicated 标记应该还在")
	}
	if pathExists(filepath.Join(lp.ConfDir, "trojan-ws-1.json")) {
		t.Error("新入站文件不该留下来")
	}
	if fake.has("systemctl disable --now cf-quick-vmess-ws-1") {
		t.Error("check 不过时根本不该碰旧隧道")
	}
}

// TestQuickSwitchRollbackOnStartFailure v1.5.27：新隧道拿不到域名（模拟
// Cloudflare 不给开通，403），切换失败要把旧隧道恢复回来，而不是只剩
// 一个死入站。本例旧隧道重拉也拿不到域名——报错要说清楚，单元保持启用、
// .want 标记还在，watchdog 会继续重试。
// v1.5.30：前提改成旧单元日志里没有域名——旧隧道在跑但日志里没域名时，
// keep-unit 分支等不到域名就回滚；旧日志本来有域名时切换会直接成功。
func TestQuickSwitchRollbackOnStartFailure(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	oldConf, _ := os.ReadFile(filepath.Join(lp.ConfDir, "vmess-ws-1.json"))
	oldURL, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	oldWait := quickStartWait
	quickStartWait = 2 * time.Second
	t.Cleanup(func() { quickStartWait = oldWait })
	oldTries := quickSwitchKeepUnitWaitTries
	quickSwitchKeepUnitWaitTries = 1
	t.Cleanup(func() { quickSwitchKeepUnitWaitTries = oldTries })
	// 旧单元日志里没有域名：切换时保不住原域名，等 1 秒就回滚。
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("Requesting new quick Tunnel on trycloudflare.com...\n"), 0644)
	_, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err == nil {
		t.Fatal("新隧道起不来时切换应该报错")
	}
	if !strings.Contains(err.Error(), "已恢复旧隧道") {
		t.Errorf("报错应该说明旧隧道已恢复: %v", err)
	}
	if !strings.Contains(err.Error(), "重新拉起旧隧道失败") {
		t.Errorf("旧隧道重拉也失败时报错要说清楚（watchdog 会重试）: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(lp.ConfDir, "vmess-ws-1.json")); string(got) != string(oldConf) {
		t.Error("旧入站文件应该原样恢复")
	}
	if got, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt")); string(got) != string(oldURL) {
		t.Error("旧链接文件应该原样恢复")
	}
	if !pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")) {
		t.Error("旧单元文件应该恢复")
	}
	if !pathExists(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")) {
		t.Error("旧 dedicated 标记应该恢复")
	}
	if pathExists(filepath.Join(lp.ConfDir, "trojan-ws-1.json")) {
		t.Error("新入站文件不该留下来")
	}
	if pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-trojan-ws-1.service")) {
		t.Error("新单元文件不该留下来")
	}
	if !pathExists(quickWantFile("cf-quick-vmess-ws-1")) {
		t.Error("旧隧道应该留 .want 标记，让 watchdog 接手重试")
	}
	if !fake.has("systemctl enable cf-quick-vmess-ws-1") {
		t.Error("旧隧道单元应该保持启用")
	}
	if fail := quickReadFail("cf-quick-vmess-ws-1"); !strings.Contains(fail, "没拿到 cf隧道域名") {
		t.Errorf("旧隧道拿不到域名的原因应该记下来: %q", fail)
	}
}

// TestQuickSwitchRollbackRelaunchesOldTunnel v1.5.27：切换失败回滚后，
// 旧隧道能重新拉起来（模拟 cloudflared 重新分配到域名），用户手里仍有
// 一条能用的隧道，链接用新域名。
// v1.5.30：前提改成旧单元日志里没有域名——切换时 keep-unit 分支等 1 秒
// 拿不到域名就回滚；回滚重拉旧隧道时日志里写进新域名，3 秒等待内捡到。
func TestQuickSwitchRollbackRelaunchesOldTunnel(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	oldWait := quickStartWait
	quickStartWait = 3 * time.Second
	t.Cleanup(func() { quickStartWait = oldWait })
	oldTries := quickSwitchKeepUnitWaitTries
	quickSwitchKeepUnitWaitTries = 1
	t.Cleanup(func() { quickSwitchKeepUnitWaitTries = oldTries })
	// 先把旧日志覆写成无域名（切换时保不住原域名才回滚），2 秒后往旧日志
	// 里写一条新域名（回滚重拉时 cloudflared 重新分配到域名的情形）。
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("Requesting new quick Tunnel on trycloudflare.com...\n"), 0644)
	go func() {
		time.Sleep(2 * time.Second)
		_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
			[]byte("INF |  https://qt-back.trycloudflare.com  |\n"), 0644)
	}()
	_, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err == nil {
		t.Fatal("新隧道起不来时切换应该报错")
	}
	if !strings.Contains(err.Error(), "已恢复旧隧道") {
		t.Errorf("报错应该说明旧隧道已恢复: %v", err)
	}
	if strings.Contains(err.Error(), "重新拉起旧隧道失败") {
		t.Errorf("旧隧道应该能重新拉起来: %v", err)
	}
	if _, _, err := loadNode("vmess-ws-1.json"); err != nil {
		t.Fatalf("旧入站应该还在: %v", err)
	}
	if pathExists(filepath.Join(lp.ConfDir, "trojan-ws-1.json")) {
		t.Error("新入站文件不该留下来")
	}
	dom, _, _ := quickTunnelState("cf-quick-vmess-ws-1")
	if dom != "qt-back.trycloudflare.com" {
		t.Errorf("旧隧道应该带着新域名回来，实际 %q", dom)
	}
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	lines := strings.Fields(strings.TrimSpace(string(linkBlob)))
	if len(lines) != 1 {
		t.Fatalf("旧链接文件应该只有一条链接，实际 %d 条:\n%s", len(lines), linkBlob)
	}
	vm, ok := decodeVmess(lines[0])
	if !ok || str(vm["sni"]) != "qt-back.trycloudflare.com" {
		t.Errorf("旧链接应该用新域名: %s", linkBlob)
	}
}

// TestQuickStartTimeoutKeepsEnabledAndRecordsFail v1.5.27：quickStart 等不到
// 域名时，单元保持启用、.want 标记还在、watchdog 定时器开着，失败原因记
// 进 .lastfail；成功后失败记录清掉。
func TestQuickStartTimeoutKeepsEnabledAndRecordsFail(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	oldWait := quickStartWait
	quickStartWait = time.Second
	t.Cleanup(func() { quickStartWait = oldWait })
	// 日志里没有域名：模拟 cloudflared 拿不到域名。
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("Requesting new quick Tunnel on trycloudflare.com...\n"), 0644)
	if _, err := quickStart("vmess-ws-1.json"); err == nil {
		t.Fatal("拿不到域名时应该报错")
	} else if !strings.Contains(err.Error(), "没拿到 cf隧道域名") {
		t.Errorf("报错应该说清是没拿到域名: %v", err)
	}
	if !fake.has("systemctl enable cf-quick-vmess-ws-1") {
		t.Error("失败也要先 enable 单元")
	}
	if !pathExists(quickWantFile("cf-quick-vmess-ws-1")) {
		t.Error("失败也要留 .want 标记")
	}
	if !fake.has("systemctl enable --now cf-quick-watchdog.timer") {
		t.Error("失败后 watchdog 定时器应该开着")
	}
	if fail := quickReadFail("cf-quick-vmess-ws-1"); !strings.Contains(fail, "没拿到 cf隧道域名") {
		t.Errorf("失败原因应该记下来: %q", fail)
	}
	// 有域名时能起来，失败记录清掉。
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("INF |  https://qt-ok.trycloudflare.com  |\n"), 0644)
	if _, err := quickStart("vmess-ws-1.json"); err != nil {
		t.Fatalf("有域名时应该能起来: %v", err)
	}
	if fail := quickReadFail("cf-quick-vmess-ws-1"); fail != "" {
		t.Errorf("成功后失败记录应该清掉: %q", fail)
	}
}

// TestQuickWatchdogRevivesWantedTunnel v1.5.27：.want 标记在、单元没在跑，
// watchdog 要把它 enable + 拉起来；手动停止（.want 删了）后不再复活。
func TestQuickWatchdogRevivesWantedTunnel(t *testing.T) {
	_, fake, _ := setupQuickVmessWS(t)
	unit := "cf-quick-vmess-ws-1"
	// 模拟“单元没启用、也没在跑，但想跑”：is-enabled / is-active 都是否定答案。
	fake.out["systemctl is-enabled"] = "disabled"
	fake.out["systemctl is-active"] = "inactive"
	if !pathExists(quickWantFile(unit)) {
		t.Fatal("建隧道时应该写 .want 标记")
	}
	quickSyncWatchdog()
	if !fake.has("systemctl enable " + unit) {
		t.Error("watchdog 应该把想跑的隧道 enable 起来")
	}
	if !fake.has("systemctl restart " + unit) {
		t.Error("watchdog 应该把没在跑的隧道拉起来")
	}
	if !fake.has("systemctl enable --now cf-quick-watchdog.timer") {
		t.Error("有想跑的隧道时 watchdog 定时器应该开着")
	}
	// 手动停止后不再复活。
	if err := quickStop("vmess-ws-1.json"); err != nil {
		t.Fatalf("停止隧道失败: %v", err)
	}
	if pathExists(quickWantFile(unit)) {
		t.Error("手动停止应该删掉 .want 标记")
	}
	countRestarts := func() int {
		n := 0
		for _, c := range fake.calls {
			if strings.HasPrefix(c, "systemctl restart "+unit) {
				n++
			}
		}
		return n
	}
	before := countRestarts()
	quickSyncWatchdog()
	if after := countRestarts(); after != before {
		t.Errorf("手动停掉的隧道不该被 watchdog 复活（restart 次数 %d → %d）", before, after)
	}
}

// TestQuickListIncludesLastFail v1.5.27：隧道列表里带最后失败原因，
// 系统页隧道卡片与节点弹窗都从这里读。
func TestQuickListIncludesLastFail(t *testing.T) {
	_, _, _ = setupQuickVmessWS(t)
	quickRecordFail("cf-quick-vmess-ws-1", "45 秒内没拿到 cf隧道域名")
	found := false
	for _, q := range listQuickTunnels() {
		if q.Unit != "cf-quick-vmess-ws-1" {
			continue
		}
		found = true
		if q.Kind != "vmess-ws" || q.Number != 1 || q.File != "vmess-ws-1.json" || !q.Exists {
			t.Errorf("隧道行不对: %+v", q)
		}
		if !strings.Contains(q.LastFail, "没拿到 cf隧道域名") {
			t.Errorf("隧道行应该带最后失败原因: %+v", q)
		}
	}
	if !found {
		t.Error("列表里应该有这条隧道")
	}
}

// TestQuickTunnelPortNotAllowed v1.5.27（补充 2）：新建临时隧道不放行端口，
// 普通入站照常放行；已放行的隧道端口在读节点列表时自愈关掉。
func TestQuickTunnelPortNotAllowed(t *testing.T) {
	_, fake, n := setupQuickVmessWS(t)
	if fake.has("nft add rule") {
		t.Error("新建临时隧道不该放行端口")
	}
	if n.PortOK["tcp"] || n.PortOK["udp"] {
		t.Errorf("隧道入站端口应该显示未放行: %+v", n.PortOK)
	}
	// 对照：普通入站照常放行。
	n2, err := createNode(nodeCreateSpec{Kind: "vless-ws"})
	if err != nil {
		t.Fatalf("建普通入站失败: %v", err)
	}
	if !fake.has("nft add rule") {
		t.Error("普通入站应该照常放行端口")
	}
	if !n2.PortOK["tcp"] {
		t.Errorf("普通入站端口应该显示已放行: %+v", n2.PortOK)
	}
	// 自愈：假装隧道端口 8101 和普通入站端口都已经被放行，
	// 读一次节点列表应该只关掉隧道端口，普通入站不动。
	chain := fmt.Sprintf("\t\ttcp dport 8101 accept comment \"ScriptManaged\"\n"+
		"\t\ttcp dport %d accept comment \"ScriptManaged\"\n", n2.Port)
	chainA := fmt.Sprintf("\t\ttcp dport 8101 accept comment \"ScriptManaged\" # handle 7\n"+
		"\t\ttcp dport %d accept comment \"ScriptManaged\" # handle 8\n", n2.Port)
	fakeNftChains(t, fake, chain, chainA, fwTestInputChain, fwTestRuleset)
	nodes, err := listNodes()
	if err != nil {
		t.Fatalf("读节点列表失败: %v", err)
	}
	for _, nd := range nodes {
		if nd.File == "vmess-ws-1.json" && nd.PortOK["tcp"] {
			t.Error("自愈后隧道端口应该显示未放行")
		}
		if nd.File == n2.File && !nd.PortOK["tcp"] {
			t.Error("普通入站的端口不该被自愈关掉")
		}
	}
	if !fake.has("nft delete rule inet filter script_input handle 7") {
		t.Error("自愈应该删掉隧道端口的放行规则")
	}
	if fake.has("nft delete rule inet filter script_input handle 8") {
		t.Error("自愈不该删普通入站端口的放行规则")
	}
}

// TestQuickSwitchVlessXhttpLiveConnect v1.5.27：切换产物（面板真实创建的
// vmess-ws 入站 → vless-xhttp）用真实 sing-box 本地直连能通。
// 真实 trycloudflare 隧道本机建不出（出口 IP 被封 403），这里只验
// 本地直连的协议栈——TLS 由 trycloudflare 边缘终结，本地是明文。
// TestQuickSwitchTrojanWsLiveConnect v1.5.32：切换到 trojan-ws 后的入站
// 本地直连能通（原 vless-xhttp 联通测试改目标；XHTTP 类已下线）。
func TestQuickSwitchTrojanWsLiveConnect(t *testing.T) {
	bin := v1523LiveBin(t)
	_, _, n0 := setupQuickVmessWS(t)
	// v1.5.30：切换不重启隧道，旧单元日志里的域名就是切换后的域名，
	// 不再需要给新单元日志预置域名。
	n1, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err != nil {
		t.Fatalf("切换失败: %v", err)
	}
	if n1.Path != n0.Path {
		t.Fatalf("路径应该保持不变: %q → %q", n0.Path, n1.Path)
	}
	doc, err := readNodeDoc(n1.File)
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	// 本地直连：端口改到空闲端口（其他原样，路径与凭据都是切换产物）。
	srvPort := v1523FreePort(t)
	ib["listen_port"] = srvPort
	v1523StartRun(t, bin, v1523RunConfig(ib), srvPort)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("QT-OK"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	targetPort := 0
	_, _ = fmt.Sscanf(tu.Port(), "%d", &targetPort)

	password := ""
	if len(n1.Users) > 0 {
		password = n1.Users[0].Password
	}
	if password == "" {
		t.Fatal("切换后的入站应该有用户密码")
	}
	mixedPort := v1523FreePort(t)
	cli := v1523ClientConfig(mixedPort, targetPort, map[string]any{
		"type": "trojan", "tag": "proxy", "server": "127.0.0.1", "server_port": srvPort,
		"password": password, "transport": map[string]any{"type": "ws", "path": n1.Path,
			"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"},
	})
	v1523StartRun(t, bin, cli, mixedPort)
	if body, err := v1523HTTPViaMixed(mixedPort, target.URL); err != nil || body != "QT-OK" {
		t.Fatalf("切换后的 trojan-ws 本地直连不通：body=%q err=%v", body, err)
	}
}

// TestQuickSwitchRollbackLiveConnect v1.5.27：切换失败回滚后，旧入站
// （vmess-ws）本地直连能通——回滚回来的不只是文件，是一条能用的隧道。
func TestQuickSwitchRollbackLiveConnect(t *testing.T) {
	bin := v1523LiveBin(t)
	lp, _, n0 := setupQuickVmessWS(t)
	oldWait := quickStartWait
	quickStartWait = 2 * time.Second
	t.Cleanup(func() { quickStartWait = oldWait })
	oldTries := quickSwitchKeepUnitWaitTries
	quickSwitchKeepUnitWaitTries = 1
	t.Cleanup(func() { quickSwitchKeepUnitWaitTries = oldTries })
	// v1.5.30：旧单元日志里没有域名，切换保不住原域名、失败回滚。
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("Requesting new quick Tunnel on trycloudflare.com...\n"), 0644)
	if _, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws"); err == nil {
		t.Fatal("旧隧道日志里没域名时切换应该报错")
	}
	doc, err := readNodeDoc("vmess-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	ib := firstInbound(doc)
	if str(ib["type"]) != "vmess" {
		t.Fatalf("回滚后应该是 vmess 入站: %+v", ib)
	}
	srvPort := v1523FreePort(t)
	ib["listen_port"] = srvPort
	v1523StartRun(t, bin, v1523RunConfig(ib), srvPort)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("QT-OK"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	targetPort := 0
	_, _ = fmt.Sscanf(tu.Port(), "%d", &targetPort)

	uuid := ""
	if len(n0.Users) > 0 {
		uuid = n0.Users[0].UUID
	}
	if uuid == "" {
		t.Fatal("旧入站应该有用户 UUID")
	}
	mixedPort := v1523FreePort(t)
	cli := v1523ClientConfig(mixedPort, targetPort, map[string]any{
		"type": "vmess", "tag": "proxy", "server": "127.0.0.1", "server_port": srvPort,
		"uuid": uuid, "transport": map[string]any{"type": "ws", "path": n0.Path,
			"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"},
	})
	v1523StartRun(t, bin, cli, mixedPort)
	if body, err := v1523HTTPViaMixed(mixedPort, target.URL); err != nil || body != "QT-OK" {
		t.Fatalf("回滚后的 vmess-ws 本地直连不通：body=%q err=%v", body, err)
	}
}

// ---- v1.5.28：cf隧道卡片改列隧道入站，不只列单元文件 ----

// TestQuickListIncludesInboundWithoutUnit：没有单元文件的隧道入站也要列出来
// （v1.5.27 只扫单元文件，切换失败后新入站没建出单元，卡片就是空的）。
func TestQuickListIncludesInboundWithoutUnit(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	// 模拟用户现场：切换失败后单元文件和日志都没建出来，只剩入站 + dedicated 标记。
	_ = os.Remove(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service"))
	_ = os.Remove(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"))
	found := false
	for _, q := range listQuickTunnels() {
		if q.File != "vmess-ws-1.json" {
			continue
		}
		found = true
		if q.Exists || q.Active {
			t.Errorf("没有单元文件的隧道应显示未建出/已停止: %+v", q)
		}
		if q.Domain != "" {
			t.Errorf("没有日志就不该有域名: %+v", q)
		}
		if q.Orphan {
			t.Errorf("入站还在就不该标孤儿: %+v", q)
		}
		if q.Port != 8101 {
			t.Errorf("端口应为 8101: %+v", q)
		}
	}
	if !found {
		t.Error("没有单元文件的隧道入站也应列在卡片里")
	}
}

// TestQuickListIncludesOrphanUnit：单元文件在、入站文件没了的孤儿单元也要列出。
func TestQuickListIncludesOrphanUnit(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	_ = os.Remove(filepath.Join(lp.ConfDir, "vmess-ws-1.json"))
	found := false
	for _, q := range listQuickTunnels() {
		if q.Unit != "cf-quick-vmess-ws-1" {
			continue
		}
		found = true
		if !q.Orphan {
			t.Errorf("入站没了的单元应标孤儿: %+v", q)
		}
		if !q.Exists {
			t.Errorf("孤儿单元文件还在，应显示存在: %+v", q)
		}
	}
	if !found {
		t.Error("孤儿单元不应被静默丢掉")
	}
}

// TestQuickReload：重载不重启隧道，只重读日志里的域名并刷新链接与订阅。
func TestQuickReload(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	dom, err := quickReload("vmess-ws-1.json")
	if err != nil {
		t.Fatalf("重载失败: %v", err)
	}
	if !strings.Contains(dom, "trycloudflare.com") {
		t.Errorf("重载应返回日志里的域名，实际 %q", dom)
	}
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	vm, ok := decodeVmess(firstLinkLine(string(linkBlob)))
	if !ok {
		t.Fatalf("重载后 vmess 链接解不开: %s", linkBlob)
	}
	if str(vm["sni"]) != "qt-test.trycloudflare.com" {
		t.Errorf("重载后链接应刷新成日志里的域名，实际 sni=%v", vm["sni"])
	}
}

// TestQuickReloadNotRunning：隧道没在跑时重载直接报错，不瞎等。
func TestQuickReloadNotRunning(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	_ = os.Remove(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service"))
	if _, err := quickReload("vmess-ws-1.json"); err == nil || !strings.Contains(err.Error(), "未运行") {
		t.Errorf("隧道未运行时重载应报未运行，实际 %v", err)
	}
}

// TestQuickReloadNoDomain：单元在跑但日志里还没有域名时报错，不等 40 秒。
func TestQuickReloadNoDomain(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"),
		[]byte("INF | Requesting new quick Tunnel...\n"), 0644)
	oldTries := quickReloadWaitTries
	quickReloadWaitTries = 1
	t.Cleanup(func() { quickReloadWaitTries = oldTries })
	if _, err := quickReload("vmess-ws-1.json"); err == nil || !strings.Contains(err.Error(), "还没有 cf隧道域名") {
		t.Errorf("日志里没域名时重载应报错，实际 %v", err)
	}
}

// TestQuickStopOrphan：入站文件没了的孤儿单元，点停止应拆掉单元、清标记。
func TestQuickStopOrphan(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	_ = os.Remove(filepath.Join(lp.ConfDir, "vmess-ws-1.json"))
	if err := quickStop("vmess-ws-1.json"); err != nil {
		t.Fatalf("停孤儿单元失败: %v", err)
	}
	if pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")) {
		t.Error("孤儿单元文件应该被拆掉")
	}
	if pathExists(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")) {
		t.Error("孤儿 dedicated 标记应该被清掉")
	}
	if pathExists(quickWantFile("cf-quick-vmess-ws-1")) {
		t.Error("孤儿 .want 标记应该被清掉")
	}
}

// TestQuickReadLogTail：读隧道日志尾巴，没有日志返回空。
func TestQuickReadLogTail(t *testing.T) {
	lp, _, _ := setupQuickVmessWS(t)
	got := quickReadLogTail("cf-quick-vmess-ws-1", 200)
	if !strings.Contains(got, "trycloudflare.com") {
		t.Errorf("日志尾巴应含域名，实际 %q", got)
	}
	_ = os.Remove(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.log"))
	if got := quickReadLogTail("cf-quick-vmess-ws-1", 200); got != "" {
		t.Errorf("没有日志应返回空，实际 %q", got)
	}
	if got := quickReadLogTail("../escape", 200); got != "" {
		t.Errorf("非法单元名应返回空，实际 %q", got)
	}
}

// v1.5.29 复现：图 2 的裸错误——第一次切换成功删掉旧文件后，
// 再对旧文件发一次切换（用户在第一个切换还没回来时又点了一次切换协议），
// 第二次不该把裸的 open /etc/sing-box/conf/…: no such file or directory 抛给界面。
func TestQuickSwitchSecondSwitchOnDeletedFile(t *testing.T) {
	_, _, _ = setupQuickVmessWS(t)
	// v1.5.30：第一次切换不重启隧道，旧单元日志里的域名就是切换后的域名，
	// 不再需要给新单元日志预置域名。
	if _, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws"); err != nil {
		t.Fatalf("第一次切换失败: %v", err)
	}
	_, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err == nil {
		t.Fatal("旧文件已被删，第二次切换应该报错")
	}
	if strings.Contains(err.Error(), "/etc/sing-box/conf/") || strings.Contains(err.Error(), "no such file") {
		t.Fatalf("裸系统路径错误不该抛给界面: %v", err)
	}
	if !isNodeGoneErr(err) {
		t.Fatalf("应该报入站不存在的人话错误: %v", err)
	}
	if !strings.Contains(err.Error(), "vmess-ws-1.json") {
		t.Fatalf("人话错误里应该带文件名: %v", err)
	}
}

// v1.5.29：两个切换并发跑时，后到的那个直接报“正在切换”，
// 不能等前一个删掉旧文件后再去读它（图 2 的裸错误就是这么来的）。
func TestQuickSwitchConcurrentSecondGetsBusy(t *testing.T) {
	_, _, _ = setupQuickVmessWS(t)
	quickSwitchMu.Lock()
	defer quickSwitchMu.Unlock()
	_, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err == nil || !strings.Contains(err.Error(), "正在切换") {
		t.Fatalf("并发切换应该直接报正在切换: %v", err)
	}
	if !pathExists(filepath.Join(panelPaths().ConfDir, "vmess-ws-1.json")) {
		t.Fatal("被挡住的切换不该删文件")
	}
}

// v1.5.29：readNodeDoc 单点包人话——文件不存在时所有接口
// （detail、config、quick action、cred、port 等）都走同一文案。
func TestReadNodeDocMissingIsHumanError(t *testing.T) {
	_, _ = setupPanel(t)
	_, err := readNodeDoc("vmess-ws-9.json")
	if err == nil {
		t.Fatal("不存在的文件应该报错")
	}
	if strings.Contains(err.Error(), "no such file") || strings.Contains(err.Error(), "/") {
		t.Fatalf("人话错误里不该有裸系统路径: %v", err)
	}
	if !isNodeGoneErr(err) {
		t.Fatalf("应该能用 isNodeGoneErr 识别: %v", err)
	}
}

// ---- v1.5.30：切换协议不重启隧道，域名保持原来那个 ----

// TestQuickSwitchKeepsUnitThenOpsWork v1.5.30：切换不重启隧道后，停止 / 启动 /
// 重载 / 诊断在新入站上照常工作，而且作用在原来那个单元上（不是按新
// kind-number 现拼出来的空单元）。
func TestQuickSwitchKeepsUnitThenOpsWork(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	oldWait := quickStartWait
	quickStartWait = 2 * time.Second
	t.Cleanup(func() { quickStartWait = oldWait })
	n1, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err != nil {
		t.Fatalf("切换失败: %v", err)
	}
	if n1.File != "trojan-ws-1.json" {
		t.Fatalf("切换结果不对: %+v", n1)
	}
	// 诊断：单元回源端口一致（读的是绑定的旧单元文件）+ 域名还是旧的。
	steps, err := quickDiag("trojan-ws-1.json")
	if err != nil {
		t.Fatalf("诊断失败: %v", err)
	}
	byName := map[string]quickDiagStep{}
	for _, s := range steps {
		byName[s.Name] = s
	}
	if st, ok := byName["单元回源端口一致"]; !ok || !st.OK {
		t.Errorf("诊断应该确认单元回源端口一致: %+v", steps)
	}
	if st, ok := byName["域名已拿到"]; !ok || !st.OK || st.Detail != "qt-test.trycloudflare.com" {
		t.Errorf("诊断应该拿到旧域名: %+v", steps)
	}
	if st, ok := byName["链接与入站一致"]; !ok || !st.OK {
		t.Errorf("诊断应该确认链接与入站一致: %+v", steps)
	}
	// 重载：在跑的旧单元日志里有域名，应该直接刷新链接、返回旧域名。
	dom, err := quickReload("trojan-ws-1.json")
	if err != nil {
		t.Fatalf("重载失败: %v", err)
	}
	if dom != "qt-test.trycloudflare.com" {
		t.Errorf("重载应该返回旧域名，实际 %q", dom)
	}
	// 停止：停的是旧单元（disable --now + 删 .want），新入站的链接被清掉。
	mark := fake.snapshot()
	if err := quickStop("trojan-ws-1.json"); err != nil {
		t.Fatalf("停止失败: %v", err)
	}
	if !fake.hasSince(mark, "systemctl disable --now cf-quick-vmess-ws-1") {
		t.Error("停止应该停掉旧单元")
	}
	if fake.hasSince(mark, "systemctl disable --now cf-quick-trojan-ws-1") {
		t.Error("停止不该去碰不存在的新单元")
	}
	if pathExists(quickWantFile("cf-quick-vmess-ws-1")) {
		t.Error("停止应该删掉旧单元的 .want 标记")
	}
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-xhttp-1.txt"))
	if strings.Contains(string(linkBlob), "trycloudflare.com") {
		t.Errorf("停止后隧道链接应该清掉:\n%s", linkBlob)
	}
	// 再启动：旧单元已停（is-active 桩改成 inactive），应该强制重启旧单元，
	// 域名从旧日志里重新拿到（还是旧的）。
	fake.out["systemctl is-active"] = "inactive"
	n2, err := quickStart("trojan-ws-1.json")
	if err != nil {
		t.Fatalf("重新启动失败: %v", err)
	}
	if !fake.has("systemctl restart cf-quick-vmess-ws-1") {
		t.Error("重新启动应该重启旧单元")
	}
	if n2.QuickDomain != "qt-test.trycloudflare.com" {
		t.Errorf("重新启动后域名应该还是旧的，实际 %q", n2.QuickDomain)
	}
}

// TestQuickStartIdempotent v1.5.30：quickStart 是幂等的——单元已经在跑、
// 回源端口对得上时，不重建单元、不重启进程（重启会换新域名），只等域名
// 并刷新链接；重复点启动不会再起第二个 cloudflared 去抢同一个端口。
func TestQuickStartIdempotent(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	unitBlob, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service"))
	mark := fake.snapshot()
	n, err := quickStart("vmess-ws-1.json")
	if err != nil {
		t.Fatalf("重复启动失败: %v", err)
	}
	if n.QuickDomain != "qt-test.trycloudflare.com" {
		t.Errorf("域名应该还是旧的，实际 %q", n.QuickDomain)
	}
	if fake.hasSince(mark, "systemctl restart cf-quick-vmess-ws-1") {
		t.Error("已经在跑的隧道不该重启")
	}
	if fake.hasSince(mark, "systemctl enable cf-quick-vmess-ws-1") {
		t.Error("已经在跑的隧道不该重新 enable")
	}
	if got, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")); string(got) != string(unitBlob) {
		t.Error("已经在跑的隧道不该重写单元文件")
	}
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	lines := strings.Fields(strings.TrimSpace(string(linkBlob)))
	if len(lines) != 1 {
		t.Fatalf("链接文件应该只有一条链接，实际 %d 条:\n%s", len(lines), linkBlob)
	}
	vm, ok := decodeVmess(lines[0])
	if !ok || str(vm["sni"]) != "qt-test.trycloudflare.com" {
		t.Errorf("链接应该刷新成旧域名:\n%s", linkBlob)
	}
}

// TestQuickStartForceRestarts v1.5.30：quickStartForce 是强制重启——
// 在跑的隧道也会重建单元、重启进程（会换新域名），卡片/弹窗的“重启”
// 按钮走这里；“启动”走幂等的 quickStart。
func TestQuickStartForceRestarts(t *testing.T) {
	_, fake, _ := setupQuickVmessWS(t)
	mark := fake.snapshot()
	n, err := quickStartForce("vmess-ws-1.json")
	if err != nil {
		t.Fatalf("强制重启失败: %v", err)
	}
	if !fake.hasSince(mark, "systemctl restart cf-quick-vmess-ws-1") {
		t.Error("强制重启应该重启单元")
	}
	if n.QuickDomain != "qt-test.trycloudflare.com" {
		t.Errorf("域名应该从旧日志里重新拿到，实际 %q", n.QuickDomain)
	}
}

// TestQuickSwitchStoppedUsesLegacyPath v1.5.30：旧隧道没在跑时切换走老路——
// 拆旧单元、切完不拉新隧道（wasActive 为假），新入站没有单元、没有域名，
// 卡片上显示已停止、行尾有启动按钮。
func TestQuickSwitchStoppedUsesLegacyPath(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	// 模拟隧道已停：is-enabled / is-active 都是否定答案。
	fake.out["systemctl is-enabled"] = "disabled"
	fake.out["systemctl is-active"] = "inactive"
	n1, err := quickSwitchProtocol("vmess-ws-1.json", "trojan-ws")
	if err != nil {
		t.Fatalf("切换失败: %v", err)
	}
	if n1.File != "trojan-ws-1.json" || n1.Kind != "trojan-ws" {
		t.Fatalf("切换结果不对: %+v", n1)
	}
	if pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-vmess-ws-1.service")) {
		t.Error("旧隧道没在跑时切换应该拆掉旧单元")
	}
	if pathExists(filepath.Join(lp.QuickUnitDir, "cf-quick-trojan-ws-1.service")) {
		t.Error("wasActive 为假时切换不该拉新隧道")
	}
	if pathExists(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated")) {
		t.Error("旧标记应该删掉")
	}
	if got, _ := os.ReadFile(filepath.Join(lp.QuickDir, "trojan-ws-1.dedicated")); len(got) != 0 {
		t.Errorf("没在跑时新标记应该是空的（默认绑定），实际 %q", string(got))
	}
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "trojan-ws-1.txt"))
	if strings.TrimSpace(string(linkBlob)) != "" {
		t.Errorf("没拉隧道时新链接文件应该是空的:\n%s", linkBlob)
	}
	rows := listQuickTunnels()
	if len(rows) != 1 || rows[0].File != "trojan-ws-1.json" {
		t.Fatalf("卡片应该只有新入站一行: %+v", rows)
	}
	if rows[0].Active || rows[0].Domain != "" {
		t.Errorf("没拉隧道时卡片行应该显示已停止、无域名: %+v", rows[0])
	}
}

// v1.8.9：单元 --url 写 127.0.0.1；旧 localhost 单元两种都能解析端口，
// 并在同步时只改写单元文件（不重启隧道、不换域名）。
func TestQuickUnitLoopbackRewrite(t *testing.T) {
	lp, fake := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	unit := quickUnitForNode(n)
	path := filepath.Join(lp.QuickUnitDir, unit+".service")
	if err := os.WriteFile(path, []byte("[Service]\nExecStart=/bin/cloudflared tunnel --url http://localhost:23457\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := quickUnitURLPort(unit); got != 23457 {
		t.Fatalf("旧 localhost 单元应能解析端口，得 %d", got)
	}
	if !quickUnitUsesLocalhost(unit) {
		t.Fatal("应识别旧 localhost 单元")
	}
	quickRewriteLocalhostUnits()
	blob, _ := os.ReadFile(path)
	if !strings.Contains(string(blob), "--url http://127.0.0.1:23457") || strings.Contains(string(blob), "localhost") {
		t.Fatalf("旧单元应改写为 127.0.0.1:\n%s", blob)
	}
	if quickUnitURLPort(unit) != 23457 {
		t.Fatal("新写法也要能解析端口")
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") && strings.Contains(c, unit) {
			t.Fatalf("改写单元不应重启隧道: %v", fake.calls)
		}
	}
	// 端口对不上的旧单元不碰（交给改端口同步 / 诊断）
	if err := os.WriteFile(path, []byte("[Service]\nExecStart=/bin/cloudflared tunnel --url http://localhost:9999\n"), 0644); err != nil {
		t.Fatal(err)
	}
	quickRewriteLocalhostUnits()
	blob, _ = os.ReadFile(path)
	if !strings.Contains(string(blob), "localhost:9999") {
		t.Fatalf("端口对不上的单元不应被改写:\n%s", blob)
	}
}

// ---- v1.10.24 临时隧道域名自动对账 ----

// setupQuickReconcile 摆一条想要运行的临时隧道：单元 + .want + 日志域名 +
// 链接文件里的旧域名链接。
func setupQuickReconcile(t *testing.T, logDomain, linkDomain string) panelLayout {
	t.Helper()
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	unit := "cf-quick-vless-ws-1"
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, unit+".service"), []byte("[Unit]\n"), 0644)
	_ = os.WriteFile(quickWantFile(unit), nil, 0644)
	if logDomain != "" {
		_ = os.WriteFile(filepath.Join(lp.QuickDir, unit+".log"),
			[]byte("INF |  https://"+logDomain+"  |\n"), 0644)
	}
	n, _, err := loadNode("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := quickRefreshLink(n, linkDomain); err != nil {
		t.Fatal(err)
	}
	return lp
}

// watchdog 拉起/VPS 重启换了域名（只进日志）后，对账把链接与订阅刷成新域名。
func TestQuickReconcileDomainsRefreshesChanged(t *testing.T) {
	lp := setupQuickReconcile(t, "new-name.trycloudflare.com", "old-name.trycloudflare.com")
	quickReconcileDomains()
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(blob), "sni=new-name.trycloudflare.com") {
		t.Fatalf("对账后链接应是新域名: %s", blob)
	}
	if strings.Contains(string(blob), "old-name.trycloudflare.com") {
		t.Fatalf("旧域名链接应被换掉: %s", blob)
	}
	sub, _ := os.ReadFile(lp.SubFile)
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sub)))
	if err != nil || !strings.Contains(string(decoded), "new-name.trycloudflare.com") {
		t.Fatalf("订阅应跟着刷成新域名: %s", sub)
	}
}

// 域名没变时链接逐字相同，对账不重复写盘。
func TestQuickReconcileDomainsUnchangedNoWrite(t *testing.T) {
	lp := setupQuickReconcile(t, "same-name.trycloudflare.com", "same-name.trycloudflare.com")
	path := filepath.Join(lp.URLDir, "vless-ws-1.txt")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	quickReconcileDomains()
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("域名没变不该重写链接文件")
	}
}

// 手动停掉的隧道（无 .want、未启用）日志里留着域名也不复活链接。
func TestQuickReconcileDomainsStoppedNotRevived(t *testing.T) {
	lp := setupQuickReconcile(t, "new-name.trycloudflare.com", "old-name.trycloudflare.com")
	_ = os.Remove(quickWantFile("cf-quick-vless-ws-1"))
	quickReconcileDomains()
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if strings.Contains(string(blob), "new-name.trycloudflare.com") {
		t.Fatalf("停掉的隧道不该被对账复活: %s", blob)
	}
}

// 日志还没域名（隧道刚起/已停）时跳过，不清现有链接。
func TestQuickReconcileDomainsNoDomainKeepsLink(t *testing.T) {
	lp := setupQuickReconcile(t, "", "old-name.trycloudflare.com")
	quickReconcileDomains()
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(blob), "sni=old-name.trycloudflare.com") {
		t.Fatalf("无域名时不该动链接: %s", blob)
	}
}
