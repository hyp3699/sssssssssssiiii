package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 临时隧道改端口（v1.8.8）：入站端口、单元 --url 同步，仍只听回环、
// 不放行新端口；隧道在跑时重启 cloudflared 并刷新链接域名。
func TestQuickSetNodePortSyncsUnit(t *testing.T) {
	lp, fake := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated"), nil, 0644)
	unit := "cf-quick-vmess-ws-1"
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, unit+".service"),
		[]byte("[Service]\nExecStart=/bin/cloudflared tunnel --url http://localhost:8101\n"), 0644)
	// 手动停掉的状态：无 .want、未启用、未运行（fake 默认即如此）。
	n, err := setNodePort("vmess-ws-1.json", 8102)
	if err != nil {
		t.Fatalf("隧道改端口失败: %v", err)
	}
	if n.Port != 8102 {
		t.Fatalf("入站端口没改: %d", n.Port)
	}
	if got := quickUnitURLPort(unit); got != 8102 {
		t.Fatalf("单元 --url 没同步到新端口: %d", got)
	}
	doc, err := readNodeDoc("vmess-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if ib := firstInbound(doc); str(ib["listen"]) != "127.0.0.1" {
		t.Fatalf("隧道入站应保持只听回环: %v", ib["listen"])
	}
	if fake.has("systemctl restart " + unit) {
		t.Fatal("手动停掉的隧道改端口不该被启动")
	}
	// 新端口不放行：fake 调用里不应出现针对 8102 的 nft 放行。
	for _, c := range fake.calls {
		if strings.Contains(c, "8102") && strings.Contains(c, "accept") {
			t.Fatalf("隧道新端口被放行了: %s", c)
		}
	}
}

func TestQuickSetNodePortRestartsRunningTunnel(t *testing.T) {
	lp, fake := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated"), nil, 0644)
	unit := "cf-quick-vmess-ws-1"
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, unit+".service"),
		[]byte("[Service]\nExecStart=/bin/cloudflared tunnel --url http://localhost:8101\n"), 0644)
	_ = os.WriteFile(quickWantFile(unit), nil, 0644)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, unit+".log"),
		[]byte("INF |  https://aaa-bbb.trycloudflare.com  |\n"), 0644)
	// cloudflared 二进制桩：--version 能跑即可。
	_ = os.WriteFile(lp.QuickBin, []byte("#!/bin/sh\necho cloudflared 2026.1.0\n"), 0755)
	fake.out["systemctl is-active"] = "active"
	oldAvail := systemdAvailable
	systemdAvailable = func() bool { return true }
	t.Cleanup(func() { systemdAvailable = oldAvail })

	n, err := setNodePort("vmess-ws-1.json", 8103)
	if err != nil {
		t.Fatalf("运行中隧道改端口失败: %v", err)
	}
	if n.Port != 8103 || quickUnitURLPort(unit) != 8103 {
		t.Fatalf("端口/单元未同步: node=%d unit=%d", n.Port, quickUnitURLPort(unit))
	}
	if !fake.has("systemctl restart " + unit) {
		t.Fatal("运行中的隧道改端口应重启 cloudflared")
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "vmess-ws-1.txt"))
	vm, ok := decodeVmess(strings.TrimSpace(string(blob)))
	if !ok || !strings.Contains(str(vm["host"]), "trycloudflare.com") {
		t.Fatalf("改端口后隧道链接未刷新: %s", blob)
	}
}

// 防火墙放行入口拒绝临时隧道端口（按 port 与按 file 两条路）。
func TestFirewallAllowRejectsQuickPort(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "vmess-ws-1.dedicated"), nil, 0644)
	for _, body := range []string{
		`{"action":"allow","port":8101,"proto":"tcp"}`,
		`{"action":"allow","file":"vmess-ws-1.json"}`,
		`{"action":"setip","port":8101,"proto":"tcp","ip_mode":"none"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/firewall", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handleFirewall(rec, req)
		if !strings.Contains(rec.Body.String(), "不对外放行") {
			t.Fatalf("放行隧道端口应被拒: %s -> %s", body, rec.Body.String())
		}
	}
}

// 新建 cf 隧道端口口径（v1.8.8）：留空默认 8101，被占明确报错不静默换端口；
// 非法端口直接拒绝。
func TestCreateQuickDefaultPortConflict(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vmess-ws-1.json", vmessWSSample) // 占 8101
	if _, err := createNode(nodeCreateSpec{Kind: quickKindAlias, Quick: true}); err == nil ||
		!strings.Contains(err.Error(), "8101") || !strings.Contains(err.Error(), "占用") {
		t.Fatalf("默认 8101 被占应明确报错: %v", err)
	}
	if _, err := createNode(nodeCreateSpec{Kind: quickKindAlias, Quick: true, Port: 70000}); err == nil ||
		!strings.Contains(err.Error(), "1-65535") {
		t.Fatalf("非法端口应拒绝: %v", err)
	}
	if _, err := createNode(nodeCreateSpec{Kind: quickKindAlias, Quick: true, Port: 8101}); err == nil ||
		!strings.Contains(err.Error(), "占用") {
		t.Fatalf("所填端口被占应拒绝: %v", err)
	}
}
