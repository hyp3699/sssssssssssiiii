package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCPUBusyPctStealAndReboot(t *testing.T) {
	// user nice system idle iowait irq softirq steal guest guest_nice
	prev, ok := parseCPUStatLine("cpu  100 0 100 800 0 0 0 0 50 0")
	if !ok {
		t.Fatal("parse prev")
	}
	// 增量：user+50 system+50 idle+800 steal+100，total 增 1000，
	// busy 含 steal = 200/1000 = 20%（steal 不算 idle）；guest 不重复计。
	cur, _ := parseCPUStatLine("cpu  150 0 150 1600 0 0 0 100 80 0")
	v, ok := cpuBusyPct(prev, cur)
	if !ok || v != 20 {
		t.Fatalf("busy=%v ok=%v, want 20", v, ok)
	}
	// iowait 算 idle：idle+900 iowait+100，busy 0。
	cur2, _ := parseCPUStatLine("cpu  100 0 100 1700 100 0 0 0 50 0")
	if v, ok = cpuBusyPct(prev, cur2); !ok || v != 0 {
		t.Fatalf("iowait busy=%v ok=%v, want 0", v, ok)
	}
	// 重启后计数倒退：未知，不编造。
	boot, _ := parseCPUStatLine("cpu  10 0 10 80 0 0 0 0 0 0")
	if _, ok = cpuBusyPct(prev, boot); ok {
		t.Fatal("计数倒退应 ok=false")
	}
	if _, ok = cpuBusyPct(prev, prev); ok {
		t.Fatal("无增量应 ok=false")
	}
}

func TestUsageAvgPartialAndFull(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.Local)
	mk := func(hoursAgo float64, cpu, mem float64) usageSample {
		return usageSample{T: now.Add(-time.Duration(hoursAgo * float64(time.Hour))).Unix(),
			CPU: cpu, Mem: mem, MemUsed: 1 << 30, MemTotal: 2 << 30}
	}
	// 不足 24h：标 Partial，CPU 未知样本（-1）不计入。
	avg := computeUsageAvg([]usageSample{mk(1, -1, 50), mk(0.5, 30, 60), mk(0, 10, 70)}, now)
	if avg == nil || !avg.Partial || avg.CPU != 20 || avg.Mem != 60 || avg.Updated != "2026-12-31 12:00" {
		t.Fatalf("partial avg=%+v", avg)
	}
	// 完整 24h：最早样本在 23h55m 前。
	var full []usageSample
	for i := 0; i < 288; i++ {
		full = append(full, mk(23.92-float64(i)*(23.92/287), 25, 50))
	}
	avg = computeUsageAvg(full, now)
	if avg == nil || avg.Partial || avg.CPU != 25 || avg.MemUsedAvg != 1<<30 {
		t.Fatalf("full avg=%+v", avg)
	}
	// 24h 窗口外样本不计。
	avg = computeUsageAvg([]usageSample{mk(25, 99, 99)}, now)
	if avg != nil {
		t.Fatalf("窗口外应为 nil，得 %+v", avg)
	}
}

func TestUsageRollingWindowAndPersistence(t *testing.T) {
	dir := t.TempDir()
	oldOverride, oldLoaded, oldData := usageFileOverride, usageLoaded, usageData
	defer func() { usageFileOverride, usageLoaded, usageData = oldOverride, oldLoaded, oldData }()
	usageFileOverride = filepath.Join(dir, "usage-24h.json")
	usageLoaded, usageData = true, usageStore{}
	day1 := time.Date(2026, 12, 31, 0, 5, 0, 0, time.Local)
	for i := 0; i < 288; i++ {
		usageData.Samples = append(usageData.Samples, usageSample{
			T: day1.Add(-23*time.Hour - 55*time.Minute + time.Duration(i)*5*time.Minute).Unix(), CPU: 20, Mem: 40, MemTotal: 2 << 30})
	}
	usageRefreshLocked(day1, true)
	if usageData.Frozen == nil || usageData.Frozen.Partial || usageData.Frozen.CPU != 20 {
		t.Fatalf("day1 rolling=%+v", usageData.Frozen)
	}
	// 滚动窗口：当天新样本立即进平均，不等日期变化（v1.10.22）。
	usageData.Samples = append(usageData.Samples, usageSample{T: day1.Add(time.Hour).Unix(), CPU: 100, Mem: 100})
	usageRefreshLocked(day1.Add(2*time.Hour), true)
	if usageData.Frozen.CPU <= 20 || usageData.Frozen.Updated != "2026-12-31 02:05" {
		t.Fatalf("滚动值未随新样本更新: %+v", usageData.Frozen)
	}
	// 窗口滑动：24h 前的旧样本滑出，只剩窗口内样本。
	day2 := day1.Add(24 * time.Hour)
	usageData.Samples = append(usageData.Samples, usageSample{T: day2.Unix(), CPU: 80, Mem: 80})
	usageRefreshLocked(day2, true)
	if usageData.Frozen.Updated != "2027-01-01 00:05" || usageData.Frozen.CPU == 20 {
		t.Fatalf("窗口未滑动: %+v", usageData.Frozen)
	}
	// 窗口内无样本：清掉缓存，不拿过期旧值冒充。
	usageRefreshLocked(day2.Add(48*time.Hour), true)
	if usageData.Frozen != nil || usageData.FrozenDetail != nil {
		t.Fatalf("无样本应清缓存: %+v", usageData.Frozen)
	}
	usageData.Samples = append(usageData.Samples, usageSample{T: day2.Unix(), CPU: 80, Mem: 80})
	usageRefreshLocked(day2, true)
	// 持久化：落盘后清内存重读，样本与滚动缓存恢复；过期样本修剪。
	usageSaveLocked()
	if fi, err := os.Stat(usageFileOverride); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("持久化文件权限: %v %v", fi, err)
	}
	usageLoaded, usageData = false, usageStore{}
	usageLoadLocked()
	if len(usageData.Samples) == 0 || usageData.Frozen == nil {
		t.Fatalf("重启恢复失败: %+v", usageData)
	}
}

func TestUsageAvgUI(t *testing.T) {
	b, err := os.ReadFile("web/servers.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"24h平均", "等待 agent 更新", "avg24", "data-usagedetail", "openUsageDetail", "/api/servers/usage-detail"} {
		if !strings.Contains(s, want) {
			t.Fatalf("servers.js 缺 %q", want)
		}
	}
	css, err := os.ReadFile("web/admin.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".srvavg") || !strings.Contains(string(css), ".srvdetail") {
		t.Fatal("admin.css 缺 .srvavg/.srvdetail")
	}
	web, _ := os.ReadFile("web.go")
	for _, want := range []string{`id="srvusage"`, `id="srvUsageBody"`, `id="srvUsageRetry"`} {
		if !strings.Contains(string(web), want) {
			t.Fatalf("web.go 详情弹窗缺 %q", want)
		}
	}
}

// BenchmarkUsageRollingRecompute 量化滚动重算消耗：满 26h 样本（312 个、
// 每样本 21 个程序）算一次整机平均+程序榜。采样本就每 5 分钟一次，
// 重算不新增采样/落盘，只多这点 CPU。
func BenchmarkUsageRollingRecompute(b *testing.B) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.Local)
	var samples []usageSample
	for i := 0; i < 312; i++ {
		s := usageSample{T: now.Add(-time.Duration(311-i) * 5 * time.Minute).Unix(),
			CPU: 20, Mem: 40, MemUsed: 1 << 30, MemTotal: 2 << 30, OtherCPU: 1, OtherRSS: 10 << 20}
		for j := 0; j < 21; j++ {
			s.Procs = append(s.Procs, procUsageSample{Name: "proc", CPU: 1, RSS: 50 << 20})
		}
		samples = append(samples, s)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		avg := computeUsageAvg(samples, now)
		_ = computeUsageDetail(samples, now, avg)
	}
}
