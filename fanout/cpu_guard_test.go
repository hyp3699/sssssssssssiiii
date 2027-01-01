package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseProcStatAndTop(t *testing.T) {
	name, ticks, ok := parseProcStat([]byte("123 (my proc) S 1 2 3 4 5 6 7 8 9 10 300 200 0 0"))
	if !ok || name != "my proc" || ticks != 500 {
		t.Fatalf("parse=%q %d %v", name, ticks, ok)
	}
	if got := cleanProcName(strings.Repeat("x", 40) + "\x01"); len([]rune(got)) != 32 {
		t.Fatalf("截断失败: %q", got)
	}
	// top 计算：假 /proc，两次采样
	dir := t.TempDir()
	oldRoot, oldCores := procRoot, cpuGuardCores
	defer func() { procRoot, cpuGuardCores = oldRoot, oldCores }()
	procRoot = dir
	cpuGuardCores = func() int { return 2 }
	procPrev, procPrevTime = nil, time.Time{}
	mk := func(pid int, name string, ticks int) {
		os.MkdirAll(filepath.Join(dir, fmt.Sprint(pid)), 0755)
		os.WriteFile(filepath.Join(dir, fmt.Sprint(pid), "stat"),
			[]byte(fmt.Sprintf("%d (%s) S 1 2 3 4 5 6 7 8 9 10 %d 0 0 0", pid, name, ticks)), 0644)
	}
	now := time.Now()
	mk(1, "sing-box", 0)
	mk(2, "stranger", 0)
	if top := sampleTopProcs(now); top != nil {
		t.Fatalf("首次采样应 nil: %v", top)
	}
	// 10 秒后：sing-box 用 1000 ticks=10 CPU秒，2 核整机 50%；stranger 200 ticks=10%
	mk(1, "sing-box", 1000)
	mk(2, "stranger", 200)
	top := sampleTopProcs(now.Add(10 * time.Second))
	if len(top) != 2 || top[0].Name != "sing-box" || top[0].CPU != 50 || top[1].CPU != 10 {
		t.Fatalf("top=%+v", top)
	}
}

func TestCPUGuardValidateAndAlert(t *testing.T) {
	if err := validateCPUGuard(cpuGuardSettings{AlertPct: 70, QuotaPct: 10}); err == nil {
		t.Fatal("配额低于 25% 应拒绝")
	}
	if err := validateCPUGuard(cpuGuardSettings{AlertPct: 0, QuotaPct: 75}); err == nil {
		t.Fatal("提醒线 0 应拒绝")
	}
	// 超线判定：塞滚动样本（均值 85）+ 设置
	oldCfg, oldLoaded := cpuGuardCfg, cpuGuardLoaded
	oldUsage, oldUsageLoaded := usageData, usageLoaded
	defer func() {
		cpuGuardCfg, cpuGuardLoaded = oldCfg, oldLoaded
		usageData, usageLoaded = oldUsage, oldUsageLoaded
	}()
	cpuGuardLoaded, usageLoaded = true, true
	now := time.Now()
	usageData = usageStore{Samples: []usageSample{
		{T: now.Add(-5 * time.Minute).Unix(), CPU: 85, Mem: 50},
		{T: now.Unix(), CPU: 85, Mem: 50}}}
	cpuGuardCfg = cpuGuardSettings{AlertOn: true, AlertPct: 70, QuotaPct: 75}
	cpuGuardAlertTop = []topProc{{Name: "sing-box", CPU: 60}}
	if st := currentCPUGuardState(); !st.Over || len(st.Top) != 1 {
		t.Fatalf("应超线带 top: %+v", st)
	}
	cpuGuardCfg.AlertOn = false
	if st := currentCPUGuardState(); st.Over {
		t.Fatal("提醒关了不应超线")
	}
	cpuGuardCfg.AlertOn, cpuGuardCfg.AlertPct = true, 90
	if st := currentCPUGuardState(); st.Over {
		t.Fatal("85<90 不应超线")
	}
}

func TestCPUQuotaApplyRollback(t *testing.T) {
	dir := t.TempDir()
	oldExec, oldUnitDir, oldCores := cpuGuardExec, cpuGuardUnitDir, cpuGuardCores
	oldFile, oldCfg, oldLoaded := cpuGuardFileOverride, cpuGuardCfg, cpuGuardLoaded
	defer func() {
		cpuGuardExec, cpuGuardUnitDir, cpuGuardCores = oldExec, oldUnitDir, oldCores
		cpuGuardFileOverride, cpuGuardCfg, cpuGuardLoaded = oldFile, oldCfg, oldLoaded
	}()
	cpuGuardUnitDir = dir
	cpuGuardCores = func() int { return 2 }
	cpuGuardFileOverride = filepath.Join(dir, "cpu-guard.json")
	cpuGuardLoaded, cpuGuardCfg = true, defaultCPUGuard()
	// 假 systemd：记录 set-property，show 回读当前值
	applied := map[string]string{}
	failSet := false
	cpuGuardExec = func(name string, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(joined, "daemon-reload"):
			return "", nil
		case strings.HasPrefix(joined, "set-property"):
			if failSet {
				return "", fmt.Errorf("boom")
			}
			applied[args[2]] = args[3]
			return "", nil
		case strings.HasPrefix(joined, "show"):
			v := applied[args[len(args)-1]]
			if v == "CPUQuota=150%" {
				return "1.5s\n", nil
			}
			if v == "CPUQuota=100%" {
				return "1s\n", nil
			}
			return "infinity\n", nil
		}
		return "", fmt.Errorf("unexpected %s %s", name, joined)
	}
	cpuGuardUnitsFn = func() []string { return []string{"fanout.service", "sing-box.service"} }
	defer func() { cpuGuardUnitsFn = nil }()
	units := cpuGuardUnits()
	// 开配额 75%（2 核 → CPUQuota=150%）
	if err := setCPUGuard(cpuGuardSettings{AlertOn: true, AlertPct: 70, QuotaOn: true, QuotaPct: 75}); err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		b, err := os.ReadFile(dropInPath(u))
		if err != nil || !strings.Contains(string(b), "CPUQuota=150%") {
			t.Fatalf("drop-in %s: %v %s", u, err, b)
		}
	}
	if cpuGuardActual != 75 {
		t.Fatalf("回读实际=%d want 75", cpuGuardActual)
	}
	// 应用失败回滚：set-property 失败时 drop-in 恢复旧值、设置不落盘
	failSet = true
	if err := setCPUGuard(cpuGuardSettings{AlertOn: true, AlertPct: 70, QuotaOn: true, QuotaPct: 50}); err == nil {
		t.Fatal("应用失败应报错")
	}
	failSet = false
	if cpuGuardCfg.QuotaPct != 75 {
		t.Fatalf("失败后设置被改: %+v", cpuGuardCfg)
	}
	for _, u := range units {
		b, _ := os.ReadFile(dropInPath(u))
		if !strings.Contains(string(b), "CPUQuota=150%") {
			t.Fatalf("回滚后 drop-in 应恢复 150%%: %s", b)
		}
	}
	// 关闭恢复不限
	if err := setCPUGuard(cpuGuardSettings{AlertOn: true, AlertPct: 70, QuotaOn: false, QuotaPct: 75}); err != nil {
		t.Fatal(err)
	}
	for _, u := range units {
		if _, err := os.Stat(dropInPath(u)); !os.IsNotExist(err) {
			t.Fatalf("关闭后 drop-in 应删除: %s", u)
		}
	}
	if cpuGuardActual != 0 {
		t.Fatalf("关闭后实际=%d want 0", cpuGuardActual)
	}
}

func TestParseCPUQuotaUSec(t *testing.T) {
	for in, want := range map[string]int{
		"1.5s": 150, "250ms": 25, "500ms": 50, "1.14s": 114, "0.57s": 57,
		"infinity": 0, "0": 0, "2s": 200,
	} {
		got, ok := parseCPUQuotaUSec(in)
		if !ok || got != want {
			t.Fatalf("parse %q = %d,%v want %d", in, got, ok, want)
		}
	}
}

func TestCPUGuardUI(t *testing.T) {
	js, _ := os.ReadFile("web/servers.js")
	for _, want := range []string{"超提醒线", "占用最高", "seAlertOn", "seQuotaOn", "cpu_guard", "当前实际配额", "等待 agent 更新"} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("servers.js 缺 %q", want)
		}
	}
	web, _ := os.ReadFile("web.go")
	for _, want := range []string{"seAlertPct", "seQuotaPct", "seQuotaState", "每个服务各自封顶", "不关机、不重启、不杀进程"} {
		if !strings.Contains(string(web), want) {
			t.Fatalf("web.go 修改弹窗缺 %q", want)
		}
	}
}
