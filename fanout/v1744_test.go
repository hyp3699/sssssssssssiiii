package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// v1.7.44 回归：更新伪装站失败不能把测速监听停掉。旧实现先
// stopSpeedtestServer 再走 enable，enable 在 DNS 校验等前置步骤
// 失败时监听一直停着，nginx 反代到死端口，站点 502 打不开。
func TestUpdateSelfStealFailureKeepsSpeedtestRunning(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)
	if _, err := enableSelfSteal("speed.example.com", selfStealSpeedtest); err != nil {
		t.Fatalf("开启测速伪装站失败: %v", err)
	}
	if !speedtestRunning() {
		t.Fatal("开启后测速监听应在跑")
	}
	// 让更新在 enable 前置校验就失败（域名解析不再直指本机）。
	oldDNS := selfStealDNSCheck
	selfStealDNSCheck = func(d string) error {
		return fmt.Errorf("%s 解析到 104.16.1.1，不是本机", d)
	}
	defer func() { selfStealDNSCheck = oldDNS }()
	if _, err := updateSelfSteal(); err == nil {
		t.Fatal("DNS 校验不过时更新应报错")
	}
	if !speedtestRunning() {
		t.Fatal("更新失败后测速监听必须还在跑，站点不能被更新弄到打不开")
	}
}

// v1.7.44：开启/更新时自检没过，nginx 配置回滚、状态不落开启，
// 不把站点改到打不开还报成功。
func TestEnableSelfStealVerifyFailureRollsBack(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)
	confPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)
	if err := os.WriteFile(confPath, []byte("# prior conf\n"), 0644); err != nil {
		t.Fatal(err)
	}
	selfStealVerifySite = func(selfStealState, time.Duration) error {
		return fmt.Errorf("伪装站经 nginx 打不开: connection refused")
	}
	if _, err := enableSelfSteal("speed.example.com", selfStealSpeedtest); err == nil {
		t.Fatal("自检没过时开启应报错")
	}
	blob, err := os.ReadFile(confPath)
	if err != nil || string(blob) != "# prior conf\n" {
		t.Fatalf("自检失败应回滚 nginx 配置到改前: %v\n%s", err, blob)
	}
	if st := loadSelfStealState(); st.Enabled {
		t.Fatalf("自检失败不应落开启状态: %+v", st)
	}
}

// v1.7.44：自检真探针——服务应答 + nginx 回环 HTTPS 反代通才算好；
// nginx 端口没人听或返回 502 都算打不开。
func TestVerifySelfStealSiteReal(t *testing.T) {
	setupPanel(t)
	t.Cleanup(stopSpeedtestServer)
	speedPort, err := pickFreePort("tcp")
	if err != nil {
		t.Fatal(err)
	}
	if err := startSpeedtestServer(speedPort); err != nil {
		t.Fatal(err)
	}
	// 假 nginx：TLS 服务直接 200，模拟反代通。
	okSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer okSrv.Close()
	okPort, _ := strconv.Atoi(strings.TrimPrefix(okSrv.URL, "https://127.0.0.1:"))
	st := selfStealState{Enabled: true, Domain: "speed.example.com",
		Service: selfStealSpeedtest, NginxPort: okPort, SpeedPort: speedPort}
	if err := verifySelfStealSite(st, 4*time.Second); err != nil {
		t.Fatalf("链路通时自检应通过: %v", err)
	}
	// nginx 返回 502（上游死）应判打不开。
	badSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad gateway", http.StatusBadGateway)
	}))
	defer badSrv.Close()
	badPort, _ := strconv.Atoi(strings.TrimPrefix(badSrv.URL, "https://127.0.0.1:"))
	st.NginxPort = badPort
	if err := verifySelfStealSite(st, 3*time.Second); err == nil {
		t.Fatal("nginx 502 时自检应失败")
	}
	// 服务端口没人听应判打不开。
	deadPort, err := pickFreePort("tcp")
	if err != nil {
		t.Fatal(err)
	}
	st.NginxPort, st.SpeedPort = okPort, deadPort
	if err := verifySelfStealSite(st, 3*time.Second); err == nil {
		t.Fatal("服务不应答时自检应失败")
	}
}

// v1.7.44：状态接口报真实可达性，进程在跑但站点打不开不报运行中
// 的依据（reachable=false + health_error）。
func TestSelfStealStatusReachable(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)
	if _, err := enableSelfSteal("speed.example.com", selfStealSpeedtest); err != nil {
		t.Fatalf("开启测速伪装站失败: %v", err)
	}
	if d := selfStealStatus(); d["reachable"] != true {
		t.Fatalf("自检通过时 reachable 应为 true: %v", d)
	}
	selfStealVerifySite = func(selfStealState, time.Duration) error {
		return fmt.Errorf("伪装站经 nginx 打不开")
	}
	d := selfStealStatus()
	if d["reachable"] != false || d["health_error"] == "" {
		t.Fatalf("打不开时应报 reachable=false 带原因: %v", d)
	}
}

// v1.7.44：面板启动自愈——存量伪装站监听停了、nginx 配置坏了，
// ensureSelfStealRuntime 应拉起监听并重写配置，不用删节点重建。
func TestEnsureSelfStealRuntimeHeals(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)
	if _, err := enableSelfSteal("speed.example.com", selfStealSpeedtest); err != nil {
		t.Fatalf("开启测速伪装站失败: %v", err)
	}
	// 模拟坏状态：监听停了、站点配置被改坏。
	stopSpeedtestServer()
	confPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)
	if err := os.WriteFile(confPath, []byte("# broken\n"), 0644); err != nil {
		t.Fatal(err)
	}
	calls := 0
	selfStealVerifySite = func(selfStealState, time.Duration) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("伪装站经 nginx 打不开")
		}
		return nil
	}
	ensureSelfStealRuntime()
	if !speedtestRunning() {
		t.Fatal("自愈后测速监听应拉回来")
	}
	blob, err := os.ReadFile(confPath)
	if err != nil || !strings.Contains(string(blob), "proxy_buffering off;") {
		t.Fatalf("自愈后 nginx 配置应重写: %v\n%s", err, blob)
	}
}
