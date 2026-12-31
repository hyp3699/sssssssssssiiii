package main

import (
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// agentInfo 心跳信息：主面板每 ~10 秒取一次，本机也走同一个接口。
type agentInfo struct {
	Hostname       string  `json:"hostname"`
	Version        string  `json:"version"`
	SingboxVersion string  `json:"singbox_version"`
	SingboxRunning bool    `json:"singbox_running"`
	CPU            float64 `json:"cpu"`
	Mem            float64 `json:"mem"`
	Uptime         int64   `json:"uptime"`
	Mode           string  `json:"mode"`
	// Terminal 网页终端开关（v1.7.0 起；老版本没有这个字段）
	Terminal *bool `json:"terminal,omitempty"`

	// v1.7.1：卡片上的状态
	Cores     int        `json:"cores,omitempty"`
	MemUsed   uint64     `json:"mem_used,omitempty"`
	MemTotal  uint64     `json:"mem_total,omitempty"`
	DiskUsed  uint64     `json:"disk_used,omitempty"`
	DiskTotal uint64     `json:"disk_total,omitempty"`
	NetRx     uint64     `json:"net_rx,omitempty"` // 开机以来收 / 发字节
	NetTx     uint64     `json:"net_tx,omitempty"`
	NetRxRate uint64     `json:"net_rx_rate"` // 当前速率 字节/秒
	NetTxRate uint64     `json:"net_tx_rate"`
	Services  []svcBrief `json:"services,omitempty"`
	// PanelDown 转发模式（子机上装了面板）而本机面板没应答：主面板据此判「面板未运行」
	PanelDown bool `json:"panel_down,omitempty"`
	// IPv6 本机全局 IPv6（v1.7.15 起；没有或老版本不输出）
	IPv6 string `json:"ipv6,omitempty"`
	// Avg24 最近完整 24h CPU/内存平均（v1.10.18，每天滚动一次）；
	// 老版本 agent 没有这个字段，前端显示「--（等待 agent 更新）」。
	Avg24 *usageAvg `json:"avg24,omitempty"`
	// CPUGuard 提醒线/配额状态（v1.10.18）；老 agent 没有这个字段。
	CPUGuard *cpuGuardState `json:"cpu_guard,omitempty"`
}

// svcBrief 卡片上的一个服务：名称 + 运行与否。
type svcBrief struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	// Blocking 防火墙是不是真的在拦（v1.7.4）。只有防火墙这一项带这个字段，
	// 其它服务为 nil（不输出）。服务在跑但 Blocking=false（nftables input
	// 策略是 accept、ufw 没启用）时，卡片显示红色「未拦截」而不是「运行」。
	Blocking *bool `json:"blocking,omitempty"`
}

// 变量：单测里换掉。
var (
	unitActiveFn       = unitActive
	unitInstalledFn    = func(unit string) bool { return detectService(unit) != "" }
	firewallBlockingFn = firewallBlocking
)

// panelAliveFn 本进程所在机器上的面板是否在应答（面板进程自己恒为真；转发模式下由子机去探）。
// 原子存取：心跳处理与设置它的地方可能并发。
var panelAliveFn atomic.Pointer[func() bool]

func setPanelAlive(fn func() bool) { panelAliveFn.Store(&fn) }

func panelAliveHere() bool {
	if p := panelAliveFn.Load(); p != nil {
		return (*p)()
	}
	return true
}

// unitActive systemd / OpenRC 服务是否在跑（只调一次命令，心跳里用）。
func unitActive(unit string) bool {
	switch detectService(unit) {
	case "systemd":
		out, err := adminExec("systemctl", "is-active", unit)
		return err == nil && strings.TrimSpace(out) == "active"
	case "openrc":
		_, err := adminExec("rc-service", unit, "status")
		return err == nil
	}
	return false
}

// firewallBrief 本机用的是哪种防火墙：firewalld / ufw 优先（它们装着就是在管），否则 nftables。
// v1.7.4：Running 只表示服务在跑，是否真在拦看 Blocking——nftables 的 input 链策略
// 是 accept（或没有规则）时就什么都没挡，不能报成「运行」。
func firewallBrief() svcBrief {
	blocking := func(name string) *bool {
		b := cachedBoolFor("firewall:"+name, func() bool { return firewallBlockingFn(name) })
		return &b
	}
	for _, u := range []string{"firewalld", "ufw"} {
		if unitInstalledFn(u) {
			return svcBrief{Name: u, Running: unitActiveCached(u), Blocking: blocking(u)}
		}
	}
	return svcBrief{Name: "nftables", Running: unitActiveCached("nftables"), Blocking: blocking("nftables")}
}

// singboxRunningBrief 卡片上的 sing-box 运行状态：只要 is-active（缓存），
// 不走 probeService（那个还要 is-enabled / show ×2，共 5 次 exec）。
func singboxRunningBrief() bool {
	unit := singbox.Service
	if unit == "" || unit == "none" {
		return singboxHostedByFanout()
	}
	return unitActiveCached(unit)
}

func collectAgentInfo() agentInfo {
	in := agentInfo{Version: version, Mode: agentModeNow()}
	term := termEnabledHere()
	in.Terminal = &term
	in.Hostname, _ = os.Hostname()
	// v1.7.2：版本按二进制缓存（换内核后大小/时间变了才重跑），不再每次心跳 exec 一百多 MB 的 sing-box
	in.SingboxVersion = singboxVersionCached(panelPaths().Bin, func() string {
		out, err := adminExec(panelPaths().Bin, "version")
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "sing-box version") {
				return strings.TrimSpace(strings.TrimPrefix(line, "sing-box version"))
			}
		}
		return ""
	})
	in.SingboxRunning = singboxRunningBrief()
	in.IPv6 = hostGlobalIPv6()
	in.Avg24 = currentUsageAvg()
	in.CPUGuard = currentCPUGuardState()
	panelUp := panelAliveHere()
	in.PanelDown = !panelUp
	in.Services = []svcBrief{
		{Name: "sing-box", Running: in.SingboxRunning},
		{Name: "nginx", Running: unitActiveCached("nginx")},
		{Name: "fanout", Running: panelUp},
		firewallBrief(),
	}
	net0, t0 := readNetDev(), time.Now()
	in.CPU = cpuPercent(300 * time.Millisecond)
	net1, t1 := readNetDev(), time.Now()
	in.NetRx, in.NetTx = net1.rx, net1.tx
	in.NetRxRate, in.NetTxRate = netRate(net0, t0, net1, t1)
	in.Cores = runtime.NumCPU()
	in.MemUsed, in.MemTotal = memUsage()
	in.Mem = pct(in.MemUsed, in.MemTotal)
	in.DiskUsed, in.DiskTotal = diskUsage("/")
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				in.Uptime = int64(v)
			}
		}
	}
	return in
}

func handleAgentInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, collectAgentInfo())
}

// ---- 网络 ----

type netSample struct{ rx, tx uint64 }

// netDevPath 变量：单测里指到假文件。
var netDevPath = "/proc/net/dev"

// skipIface 虚拟网卡不计：回环、隧道 netns 的 veth、容器网桥、tun。
func skipIface(name string) bool {
	if name == "lo" {
		return true
	}
	for _, p := range []string{"veth", "docker", "br-", "virbr", "tun", "tap", "fo", "cni", "flannel", "wg", "sb", "dummy"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// readNetDev 物理网卡开机以来的收发字节合计。
func readNetDev() netSample {
	b, err := os.ReadFile(netDevPath)
	if err != nil {
		return netSample{}
	}
	var s netSample
	for _, line := range strings.Split(string(b), "\n") {
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		if name == "" || skipIface(name) {
			continue
		}
		f := strings.Fields(line[i+1:])
		if len(f) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(f[0], 10, 64)
		tx, _ := strconv.ParseUint(f[8], 10, 64)
		s.rx += rx
		s.tx += tx
	}
	return s
}

// 上一次心跳的读数：两次心跳间隔（~10 秒）算出的速率比 300ms 窗口稳。
var (
	netLastMu sync.Mutex
	netLast   netSample
	netLastT  time.Time
)

// netRate 优先用上一次心跳到这次的差值，太旧（>60 秒）或计数回绕就用本次短窗口。
func netRate(a netSample, ta time.Time, b netSample, tb time.Time) (uint64, uint64) {
	netLastMu.Lock()
	prev, pt := netLast, netLastT
	netLast, netLastT = b, tb
	netLastMu.Unlock()
	if !pt.IsZero() {
		if d := tb.Sub(pt); d >= time.Second && d <= time.Minute && b.rx >= prev.rx && b.tx >= prev.tx {
			return rateOf(prev, b, d)
		}
	}
	d := tb.Sub(ta)
	if d <= 0 || b.rx < a.rx || b.tx < a.tx {
		return 0, 0
	}
	return rateOf(a, b, d)
}

func rateOf(a, b netSample, d time.Duration) (uint64, uint64) {
	sec := d.Seconds()
	return uint64(float64(b.rx-a.rx) / sec), uint64(float64(b.tx-a.tx) / sec)
}

// ---- CPU / 内存 / 硬盘 ----

func readCPUStat() (idle, total uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0, false
	}
	for i, s := range f[1:] {
		v, _ := strconv.ParseUint(s, 10, 64)
		total += v
		if i == 3 || i == 4 { // idle + iowait
			idle += v
		}
	}
	return idle, total, true
}

func cpuPercent(d time.Duration) float64 {
	i1, t1, ok := readCPUStat()
	if !ok {
		return 0
	}
	time.Sleep(d)
	i2, t2, ok := readCPUStat()
	if !ok || t2 <= t1 {
		return 0
	}
	busy := float64((t2-t1)-(i2-i1)) / float64(t2-t1) * 100
	return float64(int(busy*10)) / 10
}

func pct(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	p := float64(used) / float64(total) * 100
	return float64(int(p*10)) / 10
}

// memUsage 已用（总量 - 可用）与总量，字节。
func memUsage() (uint64, uint64) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var total, avail uint64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			avail = v * 1024
		}
	}
	if avail > total {
		avail = total
	}
	return total - avail, total
}

func memPercent() float64 {
	u, t := memUsage()
	return pct(u, t)
}

// diskUsage 根分区已用 / 总量（与 df 同口径：总量 - 空闲）。
func diskUsage(path string) (uint64, uint64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0
	}
	bs := uint64(st.Bsize)
	total := st.Blocks * bs
	free := st.Bfree * bs
	if free > total {
		free = total
	}
	return total - free, total
}
