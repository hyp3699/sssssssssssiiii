package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.55：面板端口取不到时拒绝写用户 nginx 片段，不写 127.0.0.1:0。
func TestV1755WriteNginxUserConfRefusesZeroPort(t *testing.T) {
	lp, _ := setupPanel(t)
	oldPath := webSettingsPath
	webSettingsPath = ""
	webSettingsCur.Port = 0
	t.Cleanup(func() { webSettingsPath = oldPath })
	if err := writeNginxUserConf("alice", "/abc123"); err == nil {
		t.Fatal("端口取不到应报错中止")
	}
	if pathExists(filepath.Join(lp.NginxUserDir, "alice.conf")) {
		t.Fatal("不该写出坏片段")
	}
}

// v1.7.55：存量 -json 端口写成 0 的片段自愈改回面板端口。
func TestV1755RepairBadSubJSONConf(t *testing.T) {
	lp, _ := setupPanel(t)
	bad := "location = /x-json {\nproxy_pass http://127.0.0.1:0/sub-json/test-user-2;\n}\n"
	p := filepath.Join(lp.NginxUserDir, "test-user-2.conf")
	if err := os.WriteFile(p, []byte(bad), 0644); err != nil {
		t.Fatal(err)
	}
	changed, err := repairSubJSONProxyPorts()
	if err != nil || !changed {
		t.Fatalf("应自愈改写: changed=%v err=%v", changed, err)
	}
	blob, _ := os.ReadFile(p)
	if !strings.Contains(string(blob), "127.0.0.1:8899/sub-json/test-user-2") {
		t.Fatalf("端口没改回面板端口:\n%s", blob)
	}
}

// v1.7.55：已有坏片段时添加用户先自愈再成功，不再报错留半成品。
func TestV1755AddSubscriberHealsBadConf(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=tls&type=ws&sni=node.example.com&path=/abcd-ws#x\n"), 0644)
	bad := "location = /y-json {\nproxy_pass http://127.0.0.1:0/sub-json/test-user-2;\n}\n"
	_ = os.WriteFile(filepath.Join(lp.NginxUserDir, "test-user-2.conf"), []byte(bad), 0644)

	if _, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"vless-ws-1.json"}}); err != nil {
		t.Fatalf("添加用户应成功: %v", err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.NginxUserDir, "test-user-2.conf"))
	if strings.Contains(string(blob), "127.0.0.1:0/") {
		t.Fatalf("坏片段没自愈:\n%s", blob)
	}
}

// v1.7.55：nginx 现有配置过不了校验时添加用户在动凭据前中止，
// 入站里不留半成品用户、用户目录不建。
func TestV1755AddSubscriberAbortsOnBadNginx(t *testing.T) {
	lp, fake := setupPanel(t)
	writeTestSubSite(t, lp)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	fake.fail = []string{"nginx -t"}
	if _, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"vless-ws-1.json"}}); err == nil {
		t.Fatal("nginx 校验不过应报错")
	}
	doc, _ := readNodeDoc("vless-ws-1.json")
	if users := inboundUserMaps(firstInbound(doc)); len(users) != 1 {
		t.Fatalf("入站不该留半成品用户: %+v", users)
	}
	if pathExists(filepath.Join(lp.URLDir, "alice")) {
		t.Fatal("不该建用户目录")
	}
}

// v1.7.55：订阅主站 listen … http2 旧写法在新 nginx 上自愈成 http2 on;。
func TestV1755HealSubSiteHTTP2(t *testing.T) {
	lp, _ := setupPanel(t)
	old := selfStealNginxHTTP2On
	selfStealNginxHTTP2On = func() bool { return true }
	t.Cleanup(func() { selfStealNginxHTTP2On = old })
	conf := "server {\n    listen 443 ssl http2;\n    listen [::]:443 ssl http2;\n    server_name sub.example.com;\n}\n"
	if err := os.WriteFile(lp.NginxSubConf, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	healSubSiteHTTP2()
	blob, _ := os.ReadFile(lp.NginxSubConf)
	if strings.Contains(string(blob), "ssl http2;") || !strings.Contains(string(blob), "http2 on;") {
		t.Fatalf("http2 旧写法没改:\n%s", blob)
	}
}
