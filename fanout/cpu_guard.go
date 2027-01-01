package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 温和版 CPU 保护（v1.10.18）：只做提醒 + 可选配额。
// 明确不做：自动关机、自动重启整机、杀占用最高进程。
//
//   - 提醒线：滚动 24h 平均 CPU（每 5 分钟更新）若超线（默认 70%，可改可关），
//     卡片该行标红，并记录触发时占用最高的进程（top 5，采样时顺带读
//     /proc 各进程 utime+stime 差值）。只在面板内呈现，不发外部通知。
//   - CPU 配额（可选、默认关）：systemd drop-in CPUQuota= 作用于面板
//     服务（fanout / fanout-agent）+ sing-box 服务。百分比语义是占整机
//     总核数（2 核设 75% = CPUQuota 150%），下限 25% 防把面板卡死。
//     写入后 daemon-reload + set-property --runtime 立即生效（不重启
//     服务、不断连接），回读 CPUQuotaPerSecUSec 核对；失败回滚并报错，
//     不假装生效。关闭删 drop-in 并恢复不限。
//   - 设置存本机 FanoutDir/cpu-guard.json（0600）：每台机器存自己的，
//     子机由 agent 采样/执行/上报，主面板经修改弹窗下发。重启后核对
//     drop-in 还在，被外部删了自动重写，写不回就在状态里报错。

type cpuGuardSettings struct {
	AlertOn  bool `json:"alert_on"`
	AlertPct int  `json:"alert_pct"` // 24h 平均 CPU 提醒线，默认 70
	QuotaOn  bool `json:"quota_on"`
	QuotaPct int  `json:"quota_pct"` // 占整机百分比，默认 75，下限 25
}

func defaultCPUGuard() cpuGuardSettings {
	return cpuGuardSettings{AlertOn: true, AlertPct: 70, QuotaOn: false, QuotaPct: 75}
}

type topProc struct {
	Name string  `json:"name"`
	CPU  float64 `json:"cpu"` // 占整机百分比
}

// cpuGuardState 随 agentInfo 上报；老 agent 没有这个字段。
type cpuGuardState struct {
	cpuGuardSettings
	Over        bool      `json:"over,omitempty"`         // 24h 平均超提醒线
	Top         []topProc `json:"top,omitempty"`          // 触发时（或最近采样）占用最高进程
	QuotaActual int       `json:"quota_actual,omitempty"` // 回读到的实际配额（占整机 %），0=不限/未知
	QuotaError  string    `json:"quota_error,omitempty"`  // 配额不一致/应用失败原因
	Cores       int       `json:"cores,omitempty"`
}

var (
	cpuGuardMu       sync.Mutex
	cpuGuardLoaded   bool
	cpuGuardMtime    int64
	cpuGuardSize     int64
	cpuGuardApplyMu  sync.Mutex // 串行 set/reconcile 的 systemd 应用
	cpuGuardCfg      = defaultCPUGuard()
	cpuGuardTop      []topProc
	cpuGuardAlertDay string // 已记录触发 top 的日期
	cpuGuardAlertTop []topProc
	cpuGuardActual   int
	cpuGuardErr      string
	// 变量：单测里换路径/执行器/单元目录/核数。
	cpuGuardFileOverride string
	cpuGuardExec         = func(name string, args ...string) (string, error) { return adminExec(name, args...) }
	cpuGuardUnitDir      = "/etc/systemd/system"
	cpuGuardCores        = func() int { return runtime.NumCPU() }
	procRoot             = "/proc"
)

func cpuGuardFilePath() string {
	if cpuGuardFileOverride != "" {
		return cpuGuardFileOverride
	}
	dir := panelPaths().FanoutDir
	if dir == "" {
		dir = fanoutWorkDir()
	}
	return filepath.Join(dir, "cpu-guard.json")
}

type cpuGuardFile struct {
	Settings cpuGuardSettings `json:"settings"`
	AlertDay string           `json:"alert_day,omitempty"`
	AlertTop []topProc        `json:"alert_top,omitempty"`
}

// cpuGuardLoadLocked 加载设置；文件被另一进程（relay 双进程）更新时
// 按 mtime/size 重读，避免旧设置覆盖新设置。损坏/非法回退默认。
func cpuGuardLoadLocked() {
	fi, err := os.Stat(cpuGuardFilePath())
	if err != nil {
		cpuGuardLoaded = true
		return
	}
	if cpuGuardLoaded && fi.ModTime().UnixNano() == cpuGuardMtime && fi.Size() == cpuGuardSize {
		return
	}
	cpuGuardLoaded = true
	cpuGuardMtime, cpuGuardSize = fi.ModTime().UnixNano(), fi.Size()
	b, err := os.ReadFile(cpuGuardFilePath())
	if err != nil {
		return
	}
	var f cpuGuardFile
	if json.Unmarshal(b, &f) == nil && validateCPUGuard(f.Settings) == nil {
		cpuGuardCfg = f.Settings
		cpuGuardAlertDay, cpuGuardAlertTop = f.AlertDay, f.AlertTop
	}
}

func cpuGuardSaveLocked() error {
	path := cpuGuardFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.Marshal(cpuGuardFile{Settings: cpuGuardCfg, AlertDay: cpuGuardAlertDay, AlertTop: cpuGuardAlertTop})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0600)
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if fi, err := os.Stat(path); err == nil {
		cpuGuardMtime, cpuGuardSize = fi.ModTime().UnixNano(), fi.Size()
	}
	return nil
}

func validateCPUGuard(s cpuGuardSettings) error {
	if s.AlertPct < 1 || s.AlertPct > 100 {
		return fmt.Errorf("提醒线要在 1-100%% 之间")
	}
	if s.QuotaPct < 25 || s.QuotaPct > 100 {
		return fmt.Errorf("CPU 配额要在 25-100%% 之间（低于 25%% 会把面板卡死，不允许）")
	}
	return nil
}

// ---- top 进程 ----

type procTicks struct {
	name  string
	ticks uint64
	start uint64 // starttime，识别 PID 复用
	rss   uint64
}

var procPageSize = uint64(os.Getpagesize())

var (
	procPrevMu   sync.Mutex
	procPrev     map[int]procTicks
	procPrevTime time.Time
)

// parseProcStat 解析 /proc/<pid>/stat 的 comm 与 utime+stime（字段 14/15）。
// comm 在括号里、可能含空格和括号，从最后一个 ')' 后数。
func parseProcStat(b []byte) (string, uint64, bool) {
	name, ticks, _, _, ok := parseProcStatFull(b)
	return name, ticks, ok
}

// parseProcStatFull 另解析 starttime（字段22→f[19]）与 rss 页数（字段24→f[21]）。
func parseProcStatFull(b []byte) (name string, ticks, start, rss uint64, ok bool) {
	s := string(b)
	open := strings.IndexByte(s, '(')
	close := strings.LastIndexByte(s, ')')
	if open < 0 || close <= open {
		return "", 0, 0, 0, false
	}
	name = s[open+1 : close]
	f := strings.Fields(s[close+1:])
	// f[0]=state(字段3)，utime=字段14 → f[11]，stime=字段15 → f[12]
	if len(f) < 13 {
		return "", 0, 0, 0, false
	}
	ut, err1 := strconv.ParseUint(f[11], 10, 64)
	st, err2 := strconv.ParseUint(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return "", 0, 0, 0, false
	}
	if len(f) > 19 {
		start, _ = strconv.ParseUint(f[19], 10, 64)
	}
	if len(f) > 21 {
		if pages, err := strconv.ParseInt(f[21], 10, 64); err == nil && pages > 0 {
			rss = uint64(pages) * procPageSize
		}
	}
	return name, ut + st, start, rss, true
}

func cleanProcName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	if r := []rune(name); len(r) > 32 {
		name = string(r[:32])
	}
	return name
}

// parseSmapsPSS 从 smaps_rollup 内容取 Pss（kB 转字节）。PSS 把共享页
// 按引用进程数分摊，多 worker 程序（nginx 等）相加不重复计，比 RSS
// 相加更接近实际物理占用。
func parseSmapsPSS(b []byte) (uint64, bool) {
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "Pss:") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return 0, false
		}
		kb, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return kb * 1024, true
	}
	return 0, false
}

// sampleProcesses 读全部进程，与上次采样差值按程序名聚合：CPU 占整机
// 百分比 + 当前内存合计（PSS，读不到 smaps_rollup 退回 RSS；存储字段
// 仍叫 RSS，旧样本一天内与新口径混合平均）；同时给出提醒线用的
// top5。USER_HZ 恒为 100。
// 首次采样无差值，CPU 记 -1（RSS 照常）。新进程/PID 复用（starttime 或
// 名字变了、ticks 倒退）按新进程处理：其全部 CPU 时间计入本间隔并封顶
// 整机上限，不算出负数或天文数字。
func sampleProcesses(now time.Time) (map[string]procUsageSample, []topProc) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, nil
	}
	cur := map[int]procTicks{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "stat"))
		if err != nil {
			continue
		}
		if name, ticks, start, rss, ok := parseProcStatFull(b); ok {
			if rss > 0 { // 内核线程 RSS=0 跳过，不读 smaps
				if sb, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "smaps_rollup")); err == nil {
					if pss, ok := parseSmapsPSS(sb); ok {
						rss = pss
					}
				}
			}
			cur[pid] = procTicks{name: cleanProcName(name), ticks: ticks, start: start, rss: rss}
		}
	}
	procPrevMu.Lock()
	prev, prevT := procPrev, procPrevTime
	procPrev, procPrevTime = cur, now
	procPrevMu.Unlock()
	cores := cpuGuardCores()
	if cores < 1 {
		cores = 1
	}
	agg := map[string]procUsageSample{}
	elapsed := now.Sub(prevT).Seconds()
	known := prev != nil && elapsed > 0
	for pid, c := range cur {
		a := agg[c.name]
		a.Name = c.name
		a.RSS += c.rss
		if !known {
			a.CPU = -1
		} else {
			var delta uint64
			if p, ok := prev[pid]; ok && identitySame(p, c) {
				if c.ticks >= p.ticks {
					delta = c.ticks - p.ticks
				}
			} else {
				delta = c.ticks // 新进程或 PID 复用
			}
			if max := uint64(elapsed * 100 * float64(cores)); delta > max {
				delta = max
			}
			a.CPU += float64(delta) / (elapsed * 100 * float64(cores)) * 100
		}
		agg[c.name] = a
	}
	for name, a := range agg {
		if a.CPU > 100 {
			a.CPU = 100 // 多个同名新进程聚合封顶整机
			agg[name] = a
		}
	}
	if !known {
		return agg, nil
	}
	var list []topProc
	for _, a := range agg {
		if a.CPU >= 0.1 {
			list = append(list, topProc{Name: a.Name, CPU: round1(a.CPU)})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].CPU != list[j].CPU {
			return list[i].CPU > list[j].CPU
		}
		return list[i].Name < list[j].Name
	})
	if len(list) > 5 {
		list = list[:5]
	}
	return agg, list
}

// identitySame 同一进程判定以 starttime 为准：exec/prctl 改名不重置
// （否则一生 CPU 时间全计入本间隔打出假尖峰）；starttime 缺失才退回
// 名字+ticks 单调判定。
func identitySame(p, c procTicks) bool {
	if p.start != 0 && c.start != 0 {
		return p.start == c.start
	}
	return p.name == c.name && c.ticks >= p.ticks
}

func sampleTopProcs(now time.Time) []topProc {
	_, top := sampleProcesses(now)
	return top
}

// truncateProcSample 每样本只存 CPU/RSS 各 top20 的并集，其余合计进
// other，防 usage 文件随进程数膨胀。
func truncateProcSample(agg map[string]procUsageSample) ([]procUsageSample, float64, uint64) {
	if len(agg) == 0 {
		return nil, -1, 0
	}
	all := make([]procUsageSample, 0, len(agg))
	for _, a := range agg {
		all = append(all, a)
	}
	keep := map[string]bool{}
	byCPU := append([]procUsageSample(nil), all...)
	sort.Slice(byCPU, func(i, j int) bool {
		if byCPU[i].CPU != byCPU[j].CPU {
			return byCPU[i].CPU > byCPU[j].CPU
		}
		return byCPU[i].Name < byCPU[j].Name
	})
	for i, a := range byCPU {
		if i >= 20 {
			break
		}
		keep[a.Name] = true
	}
	byRSS := append([]procUsageSample(nil), all...)
	sort.Slice(byRSS, func(i, j int) bool {
		if byRSS[i].RSS != byRSS[j].RSS {
			return byRSS[i].RSS > byRSS[j].RSS
		}
		return byRSS[i].Name < byRSS[j].Name
	})
	for i, a := range byRSS {
		if i >= 20 {
			break
		}
		keep[a.Name] = true
	}
	var kept []procUsageSample
	otherCPU, otherRSS := -1.0, uint64(0)
	for _, a := range all {
		if keep[a.Name] {
			if a.CPU >= 0 {
				a.CPU = round2(a.CPU)
			}
			kept = append(kept, a)
			continue
		}
		otherRSS += a.RSS
		if a.CPU >= 0 {
			if otherCPU < 0 {
				otherCPU = 0
			}
			otherCPU += a.CPU
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].Name < kept[j].Name })
	known := false
	for _, a := range all {
		if a.CPU >= 0 {
			known = true
		}
	}
	if otherCPU >= 0 {
		otherCPU = round2(otherCPU)
	} else if known {
		otherCPU = 0
	}
	return kept, otherCPU, otherRSS
}

// ---- 配额（systemd drop-in） ----

var unitNameRe = regexp.MustCompile(`^[A-Za-z0-9_.@-]+\.service$`)

// cpuGuardUnits 面板服务 + sing-box 服务。面板单元名本机 fanout、
// 子机 fanout-agent，哪个装了用哪个；sing-box 用配置的服务名。
var cpuGuardUnitsFn func() []string // 单测注入

func cpuGuardUnits() []string {
	if cpuGuardUnitsFn != nil {
		return cpuGuardUnitsFn()
	}
	var units []string
	for _, name := range []string{"fanout", "fanout-agent"} {
		if detectService(name) == "systemd" {
			units = append(units, name+".service") // relay 模式两个都在，都封
		}
	}
	if sb := singbox.Service; sb != "" && sb != "none" && detectService(sb) == "systemd" {
		u := sb
		if !strings.HasSuffix(u, ".service") {
			u += ".service"
		}
		units = append(units, u)
	}
	return units
}

func dropInPath(unit string) string {
	return filepath.Join(cpuGuardUnitDir, unit+".d", "fanout-cpuquota.conf")
}

// quotaSystemdPct 占整机百分比 → systemd CPUQuota 百分比（100%=1 核）。
func quotaSystemdPct(pctWhole, cores int) int { return pctWhole * cores }

func parseCPUQuotaUSec(out string) (int, bool) {
	// systemctl show -p CPUQuotaPerSecUSec --value 输出如 "1.5s"/"250ms"/"infinity"
	v := strings.TrimSpace(out)
	if v == "infinity" || v == "0" || v == "" {
		return 0, true
	}
	for _, u := range []struct {
		suffix string
		factor float64 // → systemd 百分比
	}{{"ms", 0.1}, {"us", 0.0001}, {"s", 100}} {
		if strings.HasSuffix(v, u.suffix) {
			f, err := strconv.ParseFloat(strings.TrimSuffix(v, u.suffix), 64)
			if err != nil {
				return 0, false
			}
			return int(math.Round(f * u.factor)), true
		}
	}
	return 0, false
}

// readQuotaActual 回读各单元实际配额，返回占整机百分比（取最小的那个，
// 即最紧的封顶）；不限返回 0。
func readQuotaActual(units []string) (int, error) {
	cores := cpuGuardCores()
	actual := 0
	for _, u := range units {
		out, err := cpuGuardExec("systemctl", "show", "-p", "CPUQuotaPerSecUSec", "--value", u)
		if err != nil {
			return 0, fmt.Errorf("回读 %s 配额失败: %v", u, err)
		}
		sysPct, ok := parseCPUQuotaUSec(out)
		if !ok {
			return 0, fmt.Errorf("回读 %s 配额无法解析: %q", u, strings.TrimSpace(out))
		}
		if sysPct > 0 {
			whole := int(math.Round(float64(sysPct) / float64(cores)))
			if actual == 0 || whole < actual {
				actual = whole
			}
		}
	}
	return actual, nil
}

// applyCPUQuota 把配额落到 systemd：写/删 drop-in → daemon-reload →
// set-property --runtime 立即生效（不重启服务）→ 回读核对。
// 任一步失败回滚到之前状态并报错。
func applyCPUQuota(on bool, pctWhole int) error {
	units := cpuGuardUnits()
	if len(units) == 0 {
		return fmt.Errorf("没找到 systemd 的面板/sing-box 服务，CPU 配额不可用（OpenRC 或未装服务）")
	}
	for _, u := range units {
		if !unitNameRe.MatchString(u) {
			return fmt.Errorf("服务名不合法: %s", u)
		}
	}
	cores := cpuGuardCores()
	sysPct := quotaSystemdPct(pctWhole, cores)
	// 记旧 drop-in 内容供回滚
	type oldFile struct {
		path  string
		data  []byte
		exist bool
	}
	var olds []oldFile
	for _, u := range units {
		p := dropInPath(u)
		data, err := os.ReadFile(p)
		olds = append(olds, oldFile{p, data, err == nil})
	}
	rollback := func() {
		for _, o := range olds {
			if o.exist {
				_ = os.MkdirAll(filepath.Dir(o.path), 0755)
				_ = os.WriteFile(o.path, o.data, 0644)
			} else {
				_ = os.Remove(o.path)
			}
		}
		_, _ = cpuGuardExec("systemctl", "daemon-reload")
		for i, u := range units {
			// runtime 恢复旧值：旧 drop-in 里有 CPUQuota 就 set 回去，
			// 没有才清空恢复不限（不能无条件清空把原有配额抹掉）
			val := "CPUQuota="
			if olds[i].exist {
				for _, line := range strings.Split(string(olds[i].data), "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "CPUQuota=") {
						val = strings.TrimSpace(line)
					}
				}
			}
			_, _ = cpuGuardExec("systemctl", "set-property", "--runtime", u, val)
		}
	}
	for _, u := range units {
		p := dropInPath(u)
		if on {
			if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
				rollback()
				return fmt.Errorf("写配额 drop-in 失败: %v", err)
			}
			content := fmt.Sprintf("# fanout CPU 配额（占整机 %d%%，%d 核）\n[Service]\nCPUQuota=%d%%\n", pctWhole, cores, sysPct)
			tmp := p + ".tmp"
			if err := os.WriteFile(tmp, []byte(content), 0644); err != nil {
				rollback()
				return fmt.Errorf("写配额 drop-in 失败: %v", err)
			}
			if err := os.Rename(tmp, p); err != nil {
				rollback()
				return fmt.Errorf("写配额 drop-in 失败: %v", err)
			}
		} else {
			_ = os.Remove(p)
		}
	}
	if _, err := cpuGuardExec("systemctl", "daemon-reload"); err != nil {
		rollback()
		return fmt.Errorf("systemctl daemon-reload 失败: %v", err)
	}
	for _, u := range units {
		val := "CPUQuota="
		if on {
			val = fmt.Sprintf("CPUQuota=%d%%", sysPct)
		}
		if _, err := cpuGuardExec("systemctl", "set-property", "--runtime", u, val); err != nil {
			rollback()
			return fmt.Errorf("对 %s 应用配额失败: %v", u, err)
		}
	}
	actual, err := readQuotaActual(units)
	if err != nil {
		rollback()
		return err
	}
	if on && actual != pctWhole {
		rollback()
		return fmt.Errorf("配额回读不一致：设 %d%%，实际 %d%%，已回滚", pctWhole, actual)
	}
	if !on && actual != 0 {
		rollback()
		return fmt.Errorf("配额关闭后回读仍为 %d%%，已回滚", actual)
	}
	warn := ""
	if on && singbox.Service != "" && singbox.Service != "none" &&
		detectService(singbox.Service) != "systemd" && !singboxHostedByFanout() {
		warn = "sing-box 服务未找到（非 systemd），只封了面板服务"
	}
	cpuGuardMu.Lock()
	cpuGuardActual, cpuGuardErr = actual, warn
	cpuGuardMu.Unlock()
	return nil
}

// reconcileCPUGuard 启动/采样时核对：配额开着但 drop-in 被外部删了就重写，
// 写不回记错误状态，不默默失效。
func reconcileCPUGuard() {
	cpuGuardApplyMu.Lock()
	defer cpuGuardApplyMu.Unlock()
	cpuGuardMu.Lock()
	cpuGuardLoadLocked()
	cfg := cpuGuardCfg
	cpuGuardMu.Unlock()
	if !cfg.QuotaOn {
		return
	}
	units := cpuGuardUnits()
	need := len(units) == 0
	for _, u := range units {
		b, err := os.ReadFile(dropInPath(u))
		want := fmt.Sprintf("CPUQuota=%d%%", quotaSystemdPct(cfg.QuotaPct, cpuGuardCores()))
		if err != nil || !strings.Contains(string(b), want) {
			need = true
		}
	}
	if !need {
		if actual, err := readQuotaActual(units); err == nil && actual == cfg.QuotaPct {
			cpuGuardMu.Lock()
			cpuGuardActual, cpuGuardErr = actual, ""
			cpuGuardMu.Unlock()
			return
		}
		need = true // drop-in 在但 runtime 被清/不一致：重应用，不只报错
	}
	if err := applyCPUQuota(true, cfg.QuotaPct); err != nil {
		cpuGuardMu.Lock()
		cpuGuardErr = "配额不一致且重应用失败: " + err.Error()
		cpuGuardMu.Unlock()
	}
}

// setCPUGuard 保存新设置：配额变化先应用 systemd，成功才落盘；
// 应用失败不保存、不假装成功。
func setCPUGuard(s cpuGuardSettings) error {
	if err := validateCPUGuard(s); err != nil {
		return err
	}
	cpuGuardApplyMu.Lock()
	defer cpuGuardApplyMu.Unlock()
	cpuGuardMu.Lock()
	cpuGuardLoadLocked()
	old := cpuGuardCfg
	cpuGuardMu.Unlock()
	changed := s.QuotaOn != old.QuotaOn || (s.QuotaOn && s.QuotaPct != old.QuotaPct)
	if changed {
		if err := applyCPUQuota(s.QuotaOn, s.QuotaPct); err != nil {
			return err
		}
	}
	cpuGuardMu.Lock()
	cpuGuardCfg = s
	saveErr := cpuGuardSaveLocked()
	if saveErr != nil {
		cpuGuardCfg = old
	}
	cpuGuardMu.Unlock()
	if saveErr != nil {
		if changed {
			_ = applyCPUQuota(old.QuotaOn, old.QuotaPct) // 落盘失败回滚 systemd
		}
		return fmt.Errorf("保存 CPU 保护设置失败: %v", saveErr)
	}
	return nil
}

// cpuGuardTickTop 采样时调用（top 与程序级样本同一次 /proc 采样）：
// 更新 top 进程；24h 平均超线时记录触发 top。
func cpuGuardTickTop(now time.Time, top []topProc) {
	avg := currentUsageAvg()
	cpuGuardMu.Lock()
	defer cpuGuardMu.Unlock()
	cpuGuardLoadLocked()
	if top != nil {
		cpuGuardTop = top
	}
	if avg != nil && cpuGuardCfg.AlertOn && avg.CPU >= float64(cpuGuardCfg.AlertPct) {
		// 触发 top 每天只记第一次（滚动值 Updated 带时刻，按日期判）。
		if day := now.Format("2006-01-02"); cpuGuardAlertDay != day {
			cpuGuardAlertDay = day
			cpuGuardAlertTop = cpuGuardTop
			_ = cpuGuardSaveLocked()
		}
	}
}

// currentCPUGuardState 心跳上报状态（只读内存，不 exec）。
func currentCPUGuardState() *cpuGuardState {
	avg := currentUsageAvg()
	cpuGuardMu.Lock()
	defer cpuGuardMu.Unlock()
	cpuGuardLoadLocked()
	st := &cpuGuardState{
		cpuGuardSettings: cpuGuardCfg,
		QuotaActual:      cpuGuardActual,
		QuotaError:       cpuGuardErr,
		Cores:            cpuGuardCores(),
	}
	if avg != nil && cpuGuardCfg.AlertOn && avg.CPU >= float64(cpuGuardCfg.AlertPct) {
		st.Over = true
		st.Top = cpuGuardAlertTop
		if len(st.Top) == 0 {
			st.Top = cpuGuardTop
		}
	}
	return st
}

// handleAgentCPUGuard 子机接收主面板下发的提醒线/配额设置（mTLS 已验）。
// 老 agent 没有这个端点，主面板收到 404 会报「先升级子机」。
func handleAgentCPUGuard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	var s cpuGuardSettings
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "参数不对"})
		return
	}
	if err := setCPUGuard(s); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cpu_guard": currentCPUGuardState()})
}
