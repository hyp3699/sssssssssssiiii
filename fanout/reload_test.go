package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// 开启加密之类改配置后，服务模式的面板只加载（SIGHUP）不重启正在跑的 sing-box。
// 这几个测试盯住这一点：任何分支里都不许出现 restart。
//
// 注意：detectService 刻意不走可替换的 adminExec（它要读真实的服务状态，
// 否则 TestServiceStatesAndLogs 这类单测会被假 systemd 带偏），所以这里
// 直接测 reloadSingboxService，不经过 applySingboxReload 的服务探测。

func TestReloadSingboxServiceSystemdReloadOnly(t *testing.T) {
	_, fake := setupPanel(t)
	if err := reloadSingboxService("sing-box", "systemd"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("systemctl reload sing-box") {
		t.Fatalf("没走 systemctl reload，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") {
			t.Fatalf("不该重启 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestReloadSingboxServiceFallsBackToSIGHUP(t *testing.T) {
	_, fake := setupPanel(t)
	// reload 失败（旧版 unit 没有 ExecReload），MainPID 在跑。
	fake.fail = []string{"systemctl reload"}
	fake.out = map[string]string{"systemctl show": "1234\n"}
	if err := reloadSingboxService("sing-box", "systemd"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("kill -HUP 1234") {
		t.Fatalf("没给主进程发 SIGHUP，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") || strings.Contains(c, "systemctl start") {
			t.Fatalf("不该重启/新起 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestReloadSingboxServiceStartsWhenStopped(t *testing.T) {
	_, fake := setupPanel(t)
	// reload 失败，且本机没有 sing-box 进程：只能 start，不许 restart。
	fake.fail = []string{"systemctl reload", "systemctl show", "pidof", "systemctl is-active"}
	if err := reloadSingboxService("sing-box", "systemd"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("systemctl start sing-box") {
		t.Fatalf("没起服务，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") {
			t.Fatalf("不该重启 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestReloadSingboxServiceOpenRCFallsBackToSIGHUP(t *testing.T) {
	_, fake := setupPanel(t)
	fake.fail = []string{"rc-service sing-box reload", "systemctl show"}
	fake.out = map[string]string{"pidof": "5678\n"}
	if err := reloadSingboxService("sing-box", "openrc"); err != nil {
		t.Fatalf("reloadSingboxService: %v", err)
	}
	if !fake.has("kill -HUP 5678") {
		t.Fatalf("没给主进程发 SIGHUP，实际调用：%v", fake.calls)
	}
	for _, c := range fake.calls {
		if strings.Contains(c, "restart") {
			t.Fatalf("不该重启 sing-box，实际调用：%v", fake.calls)
		}
	}
}

func TestApplySingboxReloadManagedRestartsHosted(t *testing.T) {
	// 托管模式（没有 sing-box 服务）下改配置必须真的重拉子进程：
	// 以前这里只打日志返回 nil，建节点/改端口/开加密后进程还在跑旧配置，
	// 要等 fanout 重启才生效。
	lp, _ := setupPanel(t)
	useFakeSingBox(t, lp.ConfDir)
	configurePanel(lp.FanoutDir)
	t.Cleanup(func() {
		closePanel()
		configurePanel("")
	})
	if _, err := openPanel(); err != nil {
		t.Fatalf("openPanel: %v", err)
	}
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	if err := applySingboxReload(); err != nil {
		t.Fatalf("applySingboxReload: %v", err)
	}
	// v1.8.7 延迟重载：面板刷新后 ack 才真正重载
	ackSingboxReload()
	waitReloadDone(t)
	if !singboxHostedByFanout() {
		t.Fatal("托管模式下改配置后，fanout 托管的 sing-box 应当已启动")
	}
	pid1 := hostedSingboxPID(t)
	if err := applySingboxReload(); err != nil {
		t.Fatalf("第二次 applySingboxReload: %v", err)
	}
	ackSingboxReload()
	waitReloadDone(t)
	pid2 := hostedSingboxPID(t)
	if pid1 == pid2 {
		t.Fatalf("第二次重载应当重启托管进程，pid 不该相同（都是 %d）", pid1)
	}
	if !singboxHostedByFanout() {
		t.Fatal("重启后托管的 sing-box 应当还在跑")
	}
}

// hostedSingboxPID 读 fanout 托管的 sing-box 子进程 pid。
func hostedSingboxPID(t *testing.T) int {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(panelPaths().FanoutDir, "sing-box.pid"))
	if err != nil {
		t.Fatalf("读 sing-box.pid 失败: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(blob)))
	if err != nil || pid <= 1 {
		t.Fatalf("sing-box.pid 内容不对: %q", string(blob))
	}
	return pid
}
