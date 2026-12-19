package main

import (
	"fmt"
	"net"
	"os"
	"testing"
	"time"
)

// v1.7.65：面板更新/重启后旧进程还没完全退出（或 TIME_WAIT），测速端口
// 短暂被占；ensureSelfStealRuntime 应在重试窗口内等到释放并把监听拉起来，
// 不能失败一次就放弃让伪装站一直 502。
func TestEnsureSelfStealRuntimeSpeedtestPortConflictRetry(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	t.Cleanup(stopSpeedtestServer)
	port, err := pickFreePort("tcp")
	if err != nil {
		t.Fatal(err)
	}
	// 模拟旧进程还占着端口。
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("占用测速端口失败: %v", err)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = ln.Close()
	}()
	st := selfStealState{
		Enabled: true, Domain: "speed.example.com", Service: selfStealSpeedtest,
		NginxPort: 8443, SpeedPort: port,
	}
	if err := saveSelfStealState(st); err != nil {
		t.Fatal(err)
	}
	// setupPanel 默认 selfStealVerifySite 放行；这里只验证监听能拉起。
	ensureSelfStealRuntime()
	if !speedtestRunning() {
		t.Fatal("端口短暂占用释放后，ensureSelfStealRuntime 应重试并拉起测速监听")
	}
	// 真能连上该端口。
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		t.Fatalf("测速监听没在端口 %d 上应答: %v", port, err)
	}
	_ = conn.Close()
}

// v1.7.65：writeSelfStealUnit 写完单元后必须 systemctl enable，保证 VPS
// 重启也能自启；enable 失败不致命，不能把写完的单元当失败。
func TestWriteSelfStealUnitEnablesAutostart(t *testing.T) {
	t.Run("enable called", func(t *testing.T) {
		lp, fake := setupPanel(t)
		stubHasCmd(t, true)
		if err := writeSelfStealUnit(selfStealFBUnit, "[Unit]\nDescription=test\n"); err != nil {
			t.Fatalf("写单元失败: %v", err)
		}
		if !fake.has("systemctl enable " + selfStealFBUnit) {
			t.Fatalf("writeSelfStealUnit 应调用 systemctl enable %s，实际调用: %v",
				selfStealFBUnit, fake.calls)
		}
		if _, err := os.Stat(selfStealUnitPath(selfStealFBUnit)); err != nil {
			t.Fatalf("单元文件没写入 %s: %v", lp.QuickUnitDir, err)
		}
	})
	t.Run("enable failure ignored", func(t *testing.T) {
		_, fake := setupPanel(t)
		stubHasCmd(t, true)
		fake.fail = []string{"systemctl enable"}
		if err := writeSelfStealUnit(selfStealCRUnit, "[Unit]\nDescription=test\n"); err != nil {
			t.Fatalf("systemctl enable 失败不应让 writeSelfStealUnit 报错: %v", err)
		}
		if !fake.has("systemctl enable " + selfStealCRUnit) {
			t.Fatal("应尝试过 systemctl enable")
		}
	})
}

// v1.7.65：面板启动自愈时，对选中但没在跑的网盘 systemd 单元（旧版本
// 装过的 FileBrowser / Cloudreve 不会开机自启）主动 systemctl start 拉起；
// 已经在跑就不重复 start。
func TestEnsureSelfStealRuntimeStartsInactiveDrive(t *testing.T) {
	cases := []struct {
		service string
		unit    string
	}{
		{selfStealFileBrowser, selfStealFBUnit},
		{selfStealCloudreve, selfStealCRUnit},
	}
	for _, tc := range cases {
		t.Run(tc.service+" inactive starts", func(t *testing.T) {
			_, fake := setupPanel(t)
			stubHasCmd(t, true)
			st := selfStealState{
				Enabled: true, Domain: "drive.example.com", Service: tc.service,
				NginxPort: 8443,
			}
			if tc.service == selfStealFileBrowser {
				st.FB.Installed, st.FB.Port = true, 8080
			} else {
				st.CR.Installed, st.CR.Port = true, 5212
			}
			if err := saveSelfStealState(st); err != nil {
				t.Fatal(err)
			}
			// fake 默认 systemctl is-active 返回空 -> 判定未运行。
			ensureSelfStealRuntime()
			if !fake.has("systemctl is-active " + tc.unit) {
				t.Fatalf("应先检查 %s 是否 active，实际调用: %v", tc.unit, fake.calls)
			}
			if !fake.has("systemctl start " + tc.unit) {
				t.Fatalf("未运行的 %s 应被主动 systemctl start 拉起，实际调用: %v", tc.unit, fake.calls)
			}
		})
		t.Run(tc.service+" active no start", func(t *testing.T) {
			_, fake := setupPanel(t)
			stubHasCmd(t, true)
			st := selfStealState{
				Enabled: true, Domain: "drive.example.com", Service: tc.service,
				NginxPort: 8443,
			}
			if tc.service == selfStealFileBrowser {
				st.FB.Installed, st.FB.Port = true, 8080
			} else {
				st.CR.Installed, st.CR.Port = true, 5212
			}
			if err := saveSelfStealState(st); err != nil {
				t.Fatal(err)
			}
			fake.out["systemctl is-active "+tc.unit] = "active\n"
			mark := fake.snapshot()
			ensureSelfStealRuntime()
			if fake.hasSince(mark, "systemctl start "+tc.unit) {
				t.Fatalf("unit 已在运行不该再 start，实际调用: %v", fake.calls)
			}
		})
	}
}
