package main

// v1.7.2 性能：小内存（~340 MiB）VPS 上面板常驻开销压到最低。
//
//   - 心跳卡片里的服务状态、sing-box 版本缓存起来，不再每 10 秒 fork 十几个
//     systemctl / sing-box version（sing-box 二进制一百多 MB，每次 exec 吃 ~40 ms CPU
//     和几十 MB 内存，小鸡上就是 top 里那一下下的 CPU 尖峰）。
//   - 没人开着网页时心跳放慢到 60 秒；有人打开网页立刻恢复 10 秒并马上探一轮。
//   - 内存软上限按物理内存设（GOMEMLIMIT 环境变量优先），小内存机器 GC 更勤一点。

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// ---- 内存 ----

// memoryLimitFor 按物理内存算 Go 堆软上限：总内存的 1/8，夹在 32~96 MiB 之间。
func memoryLimitFor(total uint64) int64 {
	const mib = 1 << 20
	if total == 0 {
		return 64 * mib
	}
	lim := total / 8
	if lim < 32*mib {
		lim = 32 * mib
	}
	if lim > 96*mib {
		lim = 96 * mib
	}
	return int64(lim)
}

// applyRuntimeLimits 进程启动时调一次（面板与 agent 都走）。
func applyRuntimeLimits() {
	_, total := memUsage()
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(memoryLimitFor(total))
	}
	// 1 GiB 以下的小鸡：GC 勤一点换更低的常驻内存（堆本来就小，多出的 GC CPU 可以忽略）
	if os.Getenv("GOGC") == "" && total > 0 && total < 1<<30 {
		debug.SetGCPercent(50)
	}
}

// ---- 网页是否有人在看 ----

var (
	uiLastSeen     atomic.Int64
	uiActiveWindow = 90 * time.Second
	// 没人看网页时的心跳间隔
	heartbeatIdleInterval = 60 * time.Second
	uiWake                = make(chan struct{}, 1)
)

// markUIActive 浏览器（带登录会话）每次调 /api/ 时记一下；从“没人看”变成“有人看”时叫醒心跳。
func markUIActive() {
	now := time.Now().UnixNano()
	prev := uiLastSeen.Swap(now)
	if prev == 0 || time.Duration(now-prev) >= uiActiveWindow {
		select {
		case uiWake <- struct{}{}:
		default:
		}
	}
}

func uiActive() bool {
	t := uiLastSeen.Load()
	return t != 0 && time.Since(time.Unix(0, t)) < uiActiveWindow
}

// nextHeartbeatInterval 有人看网页用 heartbeatInterval，否则用 heartbeatIdleInterval（不会比前者短）。
func nextHeartbeatInterval() time.Duration {
	if uiActive() || heartbeatIdleInterval < heartbeatInterval {
		return heartbeatInterval
	}
	return heartbeatIdleInterval
}

// ---- 服务状态缓存（只给心跳卡片用；开端口、启停服务等操作仍然实时查） ----

var svcStatusTTL = 30 * time.Second

type cachedBool struct {
	at  time.Time
	val bool
}

var unitStatusCache = struct {
	sync.Mutex
	m map[string]cachedBool
}{m: map[string]cachedBool{}}

// unitActiveCached 心跳用：同一个服务 svcStatusTTL 内只查一次。
func unitActiveCached(unit string) bool {
	return cachedBoolFor(unit, func() bool { return unitActiveFn(unit) })
}

// cachedBoolFor 同一个键 svcStatusTTL 内只算一次（心跳里的服务状态与防火墙是否在拦共用）。
// 键不能与服务名撞车：防火墙那边带 "firewall:" 前缀。
func cachedBoolFor(key string, fn func() bool) bool {
	unitStatusCache.Lock()
	if c, ok := unitStatusCache.m[key]; ok && time.Since(c.at) < svcStatusTTL {
		unitStatusCache.Unlock()
		return c.val
	}
	unitStatusCache.Unlock()
	v := fn()
	unitStatusCache.Lock()
	unitStatusCache.m[key] = cachedBool{at: time.Now(), val: v}
	unitStatusCache.Unlock()
	return v
}

// invalidateServiceCaches 启停 / 重启服务后调用：卡片下一次心跳就看到新状态。
func invalidateServiceCaches() {
	unitStatusCache.Lock()
	unitStatusCache.m = map[string]cachedBool{}
	unitStatusCache.Unlock()
	unitDetectCache.Lock()
	unitDetectCache.m = map[string]cachedBool{}
	unitDetectCache.Unlock()
}

// ---- 服务是否装了：先看单元文件，看不到再问 systemctl（否定结果缓存） ----

var systemdUnitDirs = []string{
	"/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system",
	"/lib/systemd/system", "/usr/lib/systemd/system",
	"/run/systemd/generator", "/run/systemd/generator.late", "/run/systemd/transient",
}

// unitFileFound 单元文件在标准目录里（且不是指向 /dev/null 的 mask）。
func unitFileFound(name string) bool {
	if !dirExists("/run/systemd/system") { // systemd 没在当 init
		return false
	}
	for _, d := range systemdUnitDirs {
		p := filepath.Join(d, name+".service")
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if t, err := os.Readlink(p); err == nil && t == "/dev/null" {
				return false // masked：交给 systemctl 判断
			}
		}
		return true
	}
	return false
}

var unitDetectCache = struct {
	sync.Mutex
	m map[string]cachedBool
}{m: map[string]cachedBool{}}

var unitMissingTTL = 5 * time.Minute

// systemdUnitExists 等价于 `systemctl cat <name>.service` 成功，但常见情况不 fork：
// 单元文件在标准目录里直接算有；找不到才 exec，且“没有”的结论缓存 5 分钟。
func systemdUnitExists(name string, viaExec func() bool) bool {
	if unitFileFound(name) {
		return true
	}
	unitDetectCache.Lock()
	if c, ok := unitDetectCache.m[name]; ok && time.Since(c.at) < unitMissingTTL {
		unitDetectCache.Unlock()
		return c.val
	}
	unitDetectCache.Unlock()
	v := viaExec()
	unitDetectCache.Lock()
	if v {
		delete(unitDetectCache.m, name) // 肯定结果不缓存（文件可能在非标准目录，下次照问）
	} else {
		unitDetectCache.m[name] = cachedBool{at: time.Now(), val: false}
	}
	unitDetectCache.Unlock()
	return v
}

// ---- sing-box 版本：按二进制大小与修改时间缓存 ----

var sbVersionCache struct {
	sync.Mutex
	key string
	val string
}

func singboxVersionCached(bin string, run func() string) string {
	fi, err := os.Stat(bin)
	if err != nil {
		return ""
	}
	key := bin + "|" + strconv.FormatInt(fi.Size(), 10) + "|" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
	sbVersionCache.Lock()
	defer sbVersionCache.Unlock()
	if sbVersionCache.key == key {
		return sbVersionCache.val
	}
	v := run()
	if v != "" {
		sbVersionCache.key, sbVersionCache.val = key, v
	}
	return v
}

// ---- 限频 ----

type rateGate struct {
	mu   sync.Mutex
	last time.Time
}

// allow 距上次放行超过 every 才放行。
func (g *rateGate) allow(every time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.last.IsZero() && time.Since(g.last) < every {
		return false
	}
	g.last = time.Now()
	return true
}

// sameFileContent 目标文件已经是这份内容和权限：写了也白写（省一次落盘）。
func sameFileContent(path string, data []byte, mode os.FileMode) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(data)) || fi.Mode().Perm() != mode.Perm() {
		return false
	}
	old, err := os.ReadFile(path)
	return err == nil && bytes.Equal(old, data)
}
