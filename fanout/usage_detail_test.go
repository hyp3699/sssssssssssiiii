package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestComputeUsageDetailWeightedAndOther(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.Local)
	mk := func(minAgo int, procs []procUsageSample, otherCPU float64, otherRSS uint64) usageSample {
		return usageSample{T: now.Add(-time.Duration(minAgo) * time.Minute).Unix(), CPU: 10, Mem: 50,
			MemTotal: 2 << 30, Procs: procs, OtherCPU: otherCPU, OtherRSS: otherRSS}
	}
	// 两个间隔 10 分钟与 5 分钟：CPU 按时长加权。
	// sing-box: (30*600+0*300)/900=20；fanout 只在第二样本出现: (60*300)/900=20。
	// 内存按样本均值，缺席样本按 0。
	samples := []usageSample{
		mk(15, []procUsageSample{{Name: "sing-box", CPU: -1, RSS: 100 << 20}}, -1, 10<<20),
		mk(5, []procUsageSample{{Name: "sing-box", CPU: 30, RSS: 300 << 20}}, 6, 30<<20),
		mk(0, []procUsageSample{{Name: "sing-box", CPU: 0, RSS: 200 << 20}, {Name: "fanout", CPU: 60, RSS: 50 << 20}, {Name: "kworker", CPU: 3, RSS: 0}}, 3, 20<<20),
	}
	d := computeUsageDetail(samples, now, &usageAvg{Partial: true})
	if !d.Partial || d.Hours != 0.3 {
		t.Fatalf("partial/hours: %+v", d)
	}
	if len(d.CPU) != 4 || d.CPU[0].CPU != 20 || d.CPU[2].Name != "其他" || d.CPU[2].CPU != 5 {
		// 「其他」参与降序，不永远垫底
		t.Fatalf("cpu detail: %+v", d.CPU)
	}
	// 内存榜不含 kworker(RSS=0)，其他在最后
	for _, p := range d.Mem {
		if p.Name == "kworker" {
			t.Fatalf("内核线程进了内存榜: %+v", d.Mem)
		}
	}
	if d.Mem[0].Name != "sing-box" || d.Mem[0].RSS != 200<<20 {
		t.Fatalf("mem detail: %+v", d.Mem)
	}
}

func TestTruncateProcSampleTopAndOther(t *testing.T) {
	agg := map[string]procUsageSample{}
	for i := 0; i < 30; i++ {
		name := fmt.Sprintf("p%02d", i)
		agg[name] = procUsageSample{Name: name, CPU: float64(i), RSS: uint64(i) << 20}
	}
	kept, otherCPU, otherRSS := truncateProcSample(agg)
	if len(kept) != 20 {
		t.Fatalf("kept=%d want 20", len(kept))
	}
	// 被截掉 p00..p09：CPU 合计 45，RSS 合计 45M
	if otherCPU != 45 || otherRSS != 45<<20 {
		t.Fatalf("other=%v %d", otherCPU, otherRSS)
	}
	// 首次采样 CPU 未知：otherCPU 保持 -1
	agg2 := map[string]procUsageSample{"a": {Name: "a", CPU: -1, RSS: 1}}
	if _, oc, _ := truncateProcSample(agg2); oc != -1 {
		t.Fatalf("未知 CPU other=%v want -1", oc)
	}
}

func TestUsageDetailOldFormatCompat(t *testing.T) {
	dir := t.TempDir()
	oldOverride, oldLoaded, oldData := usageFileOverride, usageLoaded, usageData
	defer func() { usageFileOverride, usageLoaded, usageData = oldOverride, oldLoaded, oldData }()
	usageFileOverride = filepath.Join(dir, "usage-24h.json")
	now := time.Now()
	// v1.10.18 旧格式：无 procs 字段，冻结值是今天完整值
	old := fmt.Sprintf(`{"samples":[{"t":%d,"cpu":10,"mem":40,"mem_used":1,"mem_total":2}],"frozen":{"cpu":10,"cpu_known":true,"mem":40,"updated":%q}}`,
		now.Add(-5*time.Minute).Unix(), now.Format("2006-01-02"))
	if err := os.WriteFile(usageFileOverride, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	usageLoaded, usageData = false, usageStore{}
	d := currentUsageDetail()
	if d == nil || !d.Partial || len(d.CPU) != 0 {
		t.Fatalf("旧格式详情应为空且 partial: %+v", d)
	}
	if usageData.Frozen == nil || usageData.Frozen.CPU != 10 || len(usageData.Samples) != 1 {
		t.Fatalf("旧样本被清零: %+v", usageData)
	}
	// 新样本写入后持久化恢复程序数据
	usageData.Samples = append(usageData.Samples, usageSample{T: now.Unix(), CPU: 10, Mem: 40, MemTotal: 2 << 30,
		Procs: []procUsageSample{{Name: "sing-box", CPU: 5, RSS: 100 << 20}}, OtherCPU: 1, OtherRSS: 10 << 20})
	usageData.Frozen.Partial = true // 触发重算
	usageRefreshLocked(now)
	usageSaveLocked()
	usageLoaded, usageData = false, usageStore{}
	usageLoadLocked()
	if usageData.FrozenDetail == nil || len(usageData.FrozenDetail.CPU) != 2 {
		t.Fatalf("程序详情持久化恢复失败: %+v", usageData.FrozenDetail)
	}
}

func TestSampleProcessesMergeReuseRSS(t *testing.T) {
	dir := t.TempDir()
	oldRoot, oldCores, oldPage := procRoot, cpuGuardCores, procPageSize
	defer func() { procRoot, cpuGuardCores, procPageSize = oldRoot, oldCores, oldPage }()
	oldPrev, oldPrevTime := procPrev, procPrevTime
	defer func() { procPrev, procPrevTime = oldPrev, oldPrevTime }()
	procRoot, procPageSize = dir, 4096
	cpuGuardCores = func() int { return 2 }
	procPrev, procPrevTime = nil, time.Time{}
	// stat 字段：utime f[11] stime f[12] starttime f[19] rss f[21]
	mk := func(pid int, name string, ticks, start, rssPages int) {
		os.MkdirAll(filepath.Join(dir, fmt.Sprint(pid)), 0755)
		f := make([]string, 22)
		for i := range f {
			f[i] = "0"
		}
		f[0] = "S"
		f[11] = fmt.Sprint(ticks)
		f[19] = fmt.Sprint(start)
		f[21] = fmt.Sprint(rssPages)
		os.WriteFile(filepath.Join(dir, fmt.Sprint(pid), "stat"),
			[]byte(fmt.Sprintf("%d (%s) %s", pid, name, strings.Join(f, " "))), 0644)
	}
	now := time.Now()
	mk(1, "sing-box", 0, 100, 1000)
	mk(2, "sing-box", 0, 100, 2000)
	mk(3, "old", 5000, 100, 10)
	agg, top := sampleProcesses(now)
	if top != nil || agg["sing-box"].CPU != -1 || agg["sing-box"].RSS != 3000*4096 {
		t.Fatalf("首次采样: %+v top=%v", agg, top)
	}
	// 10 秒后：两个 sing-box 各用 500 ticks 合计 10 CPU 秒，2 核整机 50%；
	// pid3 被新进程复用（starttime 变、ticks 倒退到 200=2 CPU 秒 → 10%），不为负。
	mk(1, "sing-box", 500, 100, 1000)
	mk(2, "sing-box", 500, 100, 3000)
	mk(3, "new", 200, 999, 10)
	agg, top = sampleProcesses(now.Add(10 * time.Second))
	if agg["sing-box"].CPU != 50 || agg["sing-box"].RSS != 4000*4096 {
		t.Fatalf("同名聚合: %+v", agg["sing-box"])
	}
	if agg["new"].CPU != 10 {
		t.Fatalf("PID 复用: %+v", agg["new"])
	}
	if len(top) == 0 || top[0].Name != "sing-box" || top[0].CPU != 50 {
		t.Fatalf("top5 与聚合不一致: %v", top)
	}
}

func TestSampleProcessesExecRenameNoSpike(t *testing.T) {
	dir := t.TempDir()
	oldRoot, oldCores := procRoot, cpuGuardCores
	oldPrev, oldPrevTime := procPrev, procPrevTime
	defer func() {
		procRoot, cpuGuardCores = oldRoot, oldCores
		procPrev, procPrevTime = oldPrev, oldPrevTime
	}()
	procRoot = dir
	cpuGuardCores = func() int { return 2 }
	procPrev, procPrevTime = nil, time.Time{}
	mk := func(name string, ticks int) {
		os.MkdirAll(filepath.Join(dir, "7"), 0755)
		f := make([]string, 22)
		for i := range f {
			f[i] = "0"
		}
		f[0], f[11], f[19] = "S", fmt.Sprint(ticks), "4242"
		os.WriteFile(filepath.Join(dir, "7", "stat"),
			[]byte(fmt.Sprintf("7 (%s) %s", name, strings.Join(f, " "))), 0644)
	}
	now := time.Now()
	mk("longrun", 100000) // 一生用了 1000 CPU 秒
	sampleProcesses(now)
	mk("renamed", 100100) // exec 改名，10 秒内只多用 1 CPU 秒 → 整机 5%
	agg, _ := sampleProcesses(now.Add(10 * time.Second))
	if agg["renamed"].CPU != 5 {
		t.Fatalf("改名假尖峰: %+v", agg["renamed"])
	}
}

func TestUsageDetailGapWeightCappedAndUpgradeRefresh(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.Local)
	// 停顿 6 小时后的样本权重封顶 600s，不碾压此前样本
	samples := []usageSample{
		{T: now.Add(-6*time.Hour - 10*time.Minute).Unix(), CPU: 50, Mem: 50, MemTotal: 2 << 30,
			Procs: []procUsageSample{{Name: "a", CPU: -1, RSS: 1}}, OtherCPU: -1},
		{T: now.Add(-6*time.Hour - 5*time.Minute).Unix(), CPU: 50, Mem: 50, MemTotal: 2 << 30,
			Procs: []procUsageSample{{Name: "a", CPU: 50, RSS: 1}}, OtherCPU: 0},
		{T: now.Unix(), CPU: 0, Mem: 50, MemTotal: 2 << 30,
			Procs: []procUsageSample{{Name: "a", CPU: 0, RSS: 1}}, OtherCPU: 0},
	}
	d := computeUsageDetail(samples, now, nil)
	// (50*300 + 0*600)/900 = 16.67，而不是按 6h 权重算到接近 0
	if len(d.CPU) != 1 || d.CPU[0].CPU != 16.67 {
		t.Fatalf("大间隔权重未封顶: %+v", d.CPU)
	}
	// 升级当天：整机冻结完整、详情 Partial 时随新样本更新，不冻结在首次补算
	oldLoaded, oldData := usageLoaded, usageData
	defer func() { usageLoaded, usageData = oldLoaded, oldData }()
	usageLoaded = true
	usageData = usageStore{
		Frozen:       &usageAvg{CPU: 10, CPUKnown: true, Mem: 40, Updated: now.Format("2006-01-02")},
		FrozenDetail: &usageDetail{Updated: now.Format("2006-01-02"), Partial: true, Hours: 0.1},
		Samples:      samples,
	}
	usageRefreshLocked(now)
	if usageData.FrozenDetail.Hours <= 0.1 {
		t.Fatalf("升级当天详情未随样本更新: %+v", usageData.FrozenDetail)
	}
	if usageData.Frozen.CPU != 10 {
		t.Fatalf("整机冻结值被改动: %+v", usageData.Frozen)
	}
}

func TestAgentUsageDetailHandler(t *testing.T) {
	rec := httptest.NewRecorder()
	handleAgentUsageDetail(rec, httptest.NewRequest(http.MethodPost, "/api/agent/usage-detail", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 应 405，得 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handleAgentUsageDetail(rec, httptest.NewRequest(http.MethodGet, "/api/agent/usage-detail", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 应 200，得 %d", rec.Code)
	}
	var d usageDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || d.CPU == nil || d.Mem == nil {
		t.Fatalf("详情 JSON: %v %+v", err, d)
	}
	// 路由接线：agent 分发在 panelOnly 拦截之前、主面板有按需端点
	agentSrv, _ := os.ReadFile("agent_server.go")
	servers, _ := os.ReadFile("servers.go")
	if !strings.Contains(string(agentSrv), `p == "/api/agent/usage-detail"`) ||
		!strings.Contains(string(servers), `"/api/servers/usage-detail"`) ||
		!strings.Contains(string(servers), "等待 agent 更新") {
		t.Fatal("详情端点接线缺失")
	}
}

func TestSampleProcessesPSSPreferredRSSFallback(t *testing.T) {
	if v, ok := parseSmapsPSS([]byte("Rss: 100 kB\nPss: 40 kB\nPss_Dirty: 1 kB\n")); !ok || v != 40*1024 {
		t.Fatalf("Pss 解析: %d %v", v, ok)
	}
	if _, ok := parseSmapsPSS([]byte("Rss: 100 kB\n")); ok {
		t.Fatal("无 Pss 行应解析失败")
	}
	dir := t.TempDir()
	oldRoot, oldCores, oldPage := procRoot, cpuGuardCores, procPageSize
	oldPrev, oldPrevTime := procPrev, procPrevTime
	defer func() {
		procRoot, cpuGuardCores, procPageSize = oldRoot, oldCores, oldPage
		procPrev, procPrevTime = oldPrev, oldPrevTime
	}()
	procRoot, procPageSize = dir, 4096
	cpuGuardCores = func() int { return 2 }
	procPrev, procPrevTime = nil, time.Time{}
	mk := func(pid int, name string, rssPages int, smaps string) {
		os.MkdirAll(filepath.Join(dir, fmt.Sprint(pid)), 0755)
		f := make([]string, 22)
		for i := range f {
			f[i] = "0"
		}
		f[0], f[19], f[21] = "S", "100", fmt.Sprint(rssPages)
		os.WriteFile(filepath.Join(dir, fmt.Sprint(pid), "stat"),
			[]byte(fmt.Sprintf("%d (%s) %s", pid, name, strings.Join(f, " "))), 0644)
		if smaps != "" {
			os.WriteFile(filepath.Join(dir, fmt.Sprint(pid), "smaps_rollup"), []byte(smaps), 0644)
		}
	}
	// nginx 两 worker RSS 各 1000 页，PSS 各 100kB → 合计 PSS 不重复计
	mk(1, "nginx", 1000, "Rss: 4000 kB\nPss: 100 kB\n")
	mk(2, "nginx", 1000, "Rss: 4000 kB\nPss: 100 kB\n")
	// 无 smaps_rollup（老内核/hidepid）退回 RSS
	mk(3, "old", 10, "")
	// smaps 损坏同样退回 RSS，不丢样本
	mk(4, "bad", 20, "garbage\n")
	agg, _ := sampleProcesses(time.Now())
	if agg["nginx"].RSS != 200*1024 {
		t.Fatalf("PSS 聚合: %+v", agg["nginx"])
	}
	if agg["old"].RSS != 10*4096 || agg["bad"].RSS != 20*4096 {
		t.Fatalf("RSS 兜底: old=%+v bad=%+v", agg["old"], agg["bad"])
	}
}
