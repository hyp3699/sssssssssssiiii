package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 24 小时 CPU / 内存平均量（v1.10.18）：每台机器（本机面板与子机 agent
// 同一二进制）自己采样、自己聚合，随心跳 agentInfo.avg24 上报主面板；
// 主面板只展示，不替子机算。老版本 agent 没有 avg24 字段，前端显示
// 「--（等待 agent 更新）」，不显示假的 0%。
//
// 口径：
//   - 每 5 分钟采样一次，只读 /proc/stat 与 /proc/meminfo，不 fork 命令，
//     不进心跳路径（心跳只读已算好的冻结值）。
//   - CPU：两次采样 /proc/stat 全核合计的差值。busy = total - (idle+iowait)，
//     steal 计入 busy（共享核被宿主限速时 steal 上涨，那正是要看见的信号，
//     与 idle 分开算）；guest/guest_nice 已含在 user/nice 里，不重复计。
//   - 内存：(MemTotal-MemAvailable)/MemTotal，与卡片实时内存同口径。
//   - 显示值每天滚动一次：本地日期变化后，用过去完整 24h 样本重算并冻结，
//     当天不再跳动。样本不足 24h 时显示已有时段平均并标 Partial
//     （前端标「不足24h」），且随新样本更新，直到攒满 24h 才冻结——
//     不把几分钟数据冒充 24h 平均冻结一整天。
//   - 样本与冻结值持久化到 FanoutDir/usage-24h.json（0600，原子写），
//     重启不丢；样本只留最近 26 小时，自动清理过期。

// usageAvg 冻结的 24h 平均，随 agentInfo 上报。
type usageAvg struct {
	CPU        float64 `json:"cpu"`                    // 平均忙碌百分比（含 steal）
	CPUKnown   bool    `json:"cpu_known,omitempty"`    // false=尚无 CPU 差值样本，前端显示 -- 不显示假 0%
	Mem        float64 `json:"mem"`                    // 平均内存占用百分比
	MemUsedAvg uint64  `json:"mem_used_avg,omitempty"` // 平均已用字节
	MemTotal   uint64  `json:"mem_total,omitempty"`
	Updated    string  `json:"updated"`           // 计算日期，本地时间 2006-01-02
	Partial    bool    `json:"partial,omitempty"` // 样本不足 24h
	Hours      float64 `json:"hours,omitempty"`   // 实际覆盖小时数（≤24）
}

type usageSample struct {
	T        int64   `json:"t"`   // unix 秒
	CPU      float64 `json:"cpu"` // -1 = 无前一采样（首个样本/重启后），不计入 CPU 平均
	Mem      float64 `json:"mem"`
	MemUsed  uint64  `json:"mem_used"`
	MemTotal uint64  `json:"mem_total"`
}

type usageStore struct {
	Samples []usageSample `json:"samples"`
	Frozen  *usageAvg     `json:"frozen,omitempty"`
}

var (
	usageMu        sync.Mutex
	usageLoaded    bool
	usageFileMtime int64
	usageFileSize  int64
	usageData      usageStore
	usagePrevCPU   cpuCounters
	usagePrevValid bool
	usageOnce      sync.Once
	// 变量：单测里换路径/间隔。
	usageFileOverride string
	usageInterval     = 5 * time.Minute
)

func usageFilePath() string {
	if usageFileOverride != "" {
		return usageFileOverride
	}
	dir := panelPaths().FanoutDir
	if dir == "" {
		dir = fanoutWorkDir()
	}
	return filepath.Join(dir, "usage-24h.json")
}

// cpuCounters /proc/stat 第一行全核合计。
type cpuCounters struct {
	total   uint64 // user+nice+system+idle+iowait+irq+softirq+steal
	idleAll uint64 // idle+iowait
	raw     [8]uint64
}

func parseCPUStatLine(line string) (cpuCounters, bool) {
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return cpuCounters{}, false
	}
	var c cpuCounters
	for i := 0; i < 8; i++ {
		v, err := strconv.ParseUint(f[1+i], 10, 64)
		if err != nil {
			return cpuCounters{}, false
		}
		c.raw[i] = v
		c.total += v
	}
	// f: cpu user nice system idle iowait irq softirq steal [guest guest_nice]
	// guest 已计入 user、guest_nice 已计入 nice，total 只加前 8 项防重复。
	// steal（第 8 项）在 total 里、不在 idleAll 里，即计入 busy。
	c.idleAll = c.raw[3] + c.raw[4]
	return c, true
}

func readCPUCounters() (cpuCounters, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuCounters{}, false
	}
	return parseCPUStatLine(strings.SplitN(string(b), "\n", 2)[0])
}

// cpuBusyPct 两次计数差值的忙碌百分比。计数倒退（重启）或无增量时 ok=false，
// 调用方把该样本 CPU 记为未知，不编造数值。uint64 计数实际不会回绕，
// 倒退只会是重启，按未知处理同样正确。
func cpuBusyPct(prev, cur cpuCounters) (float64, bool) {
	for i := range cur.raw {
		if cur.raw[i] < prev.raw[i] {
			return 0, false
		}
	}
	dt := cur.total - prev.total
	if dt == 0 {
		return 0, false
	}
	di := cur.idleAll - prev.idleAll
	if di > dt {
		di = dt
	}
	return float64(dt-di) / float64(dt) * 100, true
}

// usageLoadLocked 加载持久化样本；文件被另一进程（relay 模式面板/agent
// 双进程同目录）更新时按 mtime/size 重读，避免上报陈旧冻结值。
func usageLoadLocked() {
	fi, err := os.Stat(usageFilePath())
	if err != nil {
		usageLoaded = true
		return
	}
	if usageLoaded && fi.ModTime().UnixNano() == usageFileMtime && fi.Size() == usageFileSize {
		return
	}
	usageLoaded = true
	usageFileMtime, usageFileSize = fi.ModTime().UnixNano(), fi.Size()
	b, err := os.ReadFile(usageFilePath())
	if err != nil {
		return
	}
	var st usageStore
	if json.Unmarshal(b, &st) == nil {
		usageData = st
	}
}

func usageSaveLocked() {
	path := usageFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return
	}
	b, err := json.Marshal(usageData)
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0600) != nil {
		return
	}
	_ = os.Chmod(tmp, 0600)
	if os.Rename(tmp, path) == nil {
		if fi, err := os.Stat(path); err == nil {
			usageFileMtime, usageFileSize = fi.ModTime().UnixNano(), fi.Size()
		}
	}
}

// computeUsageAvg 用 (now-24h, now] 样本算平均。无样本返回 nil。
func computeUsageAvg(samples []usageSample, now time.Time) *usageAvg {
	cut := now.Add(-24 * time.Hour).Unix()
	var cpuSum, memSum float64
	var cpuN, n int
	var usedSum uint64
	var earliest int64
	var memTotal uint64
	for _, s := range samples {
		if s.T <= cut || s.T > now.Unix() {
			continue
		}
		if earliest == 0 || s.T < earliest {
			earliest = s.T
		}
		n++
		memSum += s.Mem
		usedSum += s.MemUsed
		if s.MemTotal > 0 {
			memTotal = s.MemTotal
		}
		if s.CPU >= 0 {
			cpuSum += s.CPU
			cpuN++
		}
	}
	if n == 0 {
		return nil
	}
	coverage := float64(now.Unix()-earliest) / 3600
	if coverage > 24 {
		coverage = 24
	}
	avg := &usageAvg{
		Mem:        round1(memSum / float64(n)),
		MemUsedAvg: usedSum / uint64(n),
		MemTotal:   memTotal,
		Updated:    now.Format("2006-01-02"),
		// 采样间隔 5 分钟，覆盖 ≥23h50m 即视为完整 24h（容采样抖动）。
		Partial: coverage < 23+50.0/60 || n < 144, // 样本数下限：停机后首尾两样本不算完整 24h
		Hours:   round1(coverage),
	}
	if cpuN > 0 {
		avg.CPU = round1(cpuSum / float64(cpuN))
		avg.CPUKnown = true
	}
	return avg
}

func round1(v float64) float64 { return float64(int(v*10+0.5)) / 10 }

// usageRefreshLocked 每日滚动：日期变了或当前是 Partial 时重算；
// 完整 24h 的冻结值当天不变。样本修剪到最近 26 小时。
func usageRefreshLocked(now time.Time) {
	cut := now.Add(-26 * time.Hour).Unix()
	kept := usageData.Samples[:0]
	for _, s := range usageData.Samples {
		if s.T > cut {
			kept = append(kept, s)
		}
	}
	usageData.Samples = kept
	today := now.Format("2006-01-02")
	if usageData.Frozen == nil || usageData.Frozen.Partial || usageData.Frozen.Updated != today {
		if avg := computeUsageAvg(usageData.Samples, now); avg != nil {
			usageData.Frozen = avg
		}
	}
}

// usageSampleNow 采一次并持久化。now 可注入便于测试。
func usageSampleNow(now time.Time) {
	counters, cok := readCPUCounters()
	used, total := memUsage()
	usageMu.Lock()
	usageLoadLocked()
	s := usageSample{T: now.Unix(), CPU: -1, Mem: pct(used, total), MemUsed: used, MemTotal: total}
	if cok && usagePrevValid {
		if v, ok := cpuBusyPct(usagePrevCPU, counters); ok {
			s.CPU = round1(v)
		}
	}
	if cok {
		usagePrevCPU, usagePrevValid = counters, true
	}
	usageData.Samples = append(usageData.Samples, s)
	usageRefreshLocked(now)
	usageSaveLocked()
	usageMu.Unlock()
	cpuGuardTick(now) // top 进程 + 超线记录（同一套采样）
	reconcileCPUGuard()
}

// currentUsageAvg 心跳读冻结值（只读内存/已持久化数据，不采样、不 fork）。
func currentUsageAvg() *usageAvg {
	usageMu.Lock()
	defer usageMu.Unlock()
	usageLoadLocked()
	usageRefreshLocked(time.Now())
	if usageData.Frozen == nil {
		return nil
	}
	cp := *usageData.Frozen
	return &cp
}

// startUsageSampler 后台采样：立即采首个样本（CPU 需等下一轮差值），
// 之后每 5 分钟一次。面板与 agent 独立模式都起，子机随 agent 更新获得。
var usageSamplerOff bool // 单测里关（TestMain 置位），防后台采样写进临时目录

func startUsageSampler() {
	if usageSamplerOff {
		return
	}
	usageOnce.Do(func() {
		go func() {
			usageSampleNow(time.Now())
			t := time.NewTicker(usageInterval)
			defer t.Stop()
			for now := range t.C {
				usageSampleNow(now)
			}
		}()
	})
}
