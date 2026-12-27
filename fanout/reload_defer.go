package main

// 面板先刷新、服务器再重载 sing-box（v1.8.7）。
//
// huang 用面板所在服务器自己建的节点访问面板时，添加/删除节点等操作
// 一重载 sing-box 就把他访问面板的连接掐断，页面停在旧状态。
// 现在所有经 applySingboxReload 的重载都先排队：配置已写盘并通过
// sing-box check（校验在各操作写配置时完成，不过就回滚并报错，
// 根本走不到这里），接口先回响应，面板刷新完列表后发 ack，
// 服务器收到 ack 立即重载；ack 没发到（关页面等）则超时兜底重载，
// 配置不会一直挂着不生效。连续多次操作合并成一次重载（只重载
// 最新配置）；重载进行中又排了新的，等它的 ack/超时再重载一次，
// 不会把第二次操作的刷新也掐掉。重载失败记在状态里，面板轮询
// /api/singbox/reload-status 能看到并明确提示，不假装成功。

import (
	"log"
	"net/http"
	"sync"
	"time"
)

// reloadFallbackDelay 是 ack 没发到时兜底重载的等待。面板正常刷新
// 完会在 1 秒内 ack，这个值只兜关页面/断网的情况。
var reloadFallbackDelay = 5 * time.Second

// singboxReloadNowFn 是真正执行重载的函数，测试里替换。
var singboxReloadNowFn = applySingboxReloadNow

// singboxReloadExecMu 串行化所有真正执行的重载：排队机制的后台协程与
// 同步重载（applySingboxReloadSync）可能同时触发，两个 systemctl reload /
// SIGHUP 并行没有意义、还可能交错。
var singboxReloadExecMu sync.Mutex

// applySingboxReloadSync 立即重载并等待结果（不排队）。
// 用于依赖重载成败做回滚或后续动作的调用点（到期停用后立即踢连接、
// 补开 clash_api 后立即用它、quickSwitch 失败回滚、节点新建/改端口/换证书
// 失败时把原因写进 Remark）。成功时把当前排队中的代数一并记为已完成并
// 撤掉兜底定时器：配置已经生效，之后面板发来的 ack/超时不用再重载一次
// （重载会掐断经本机节点访问面板的连接）。失败时保留排队状态与兜底，
// 并把原因记进重载状态供界面提示。
func applySingboxReloadSync() error {
	sbReload.mu.Lock()
	gen := sbReload.gen
	pending := gen > sbReload.done
	if pending && sbReload.timer != nil {
		sbReload.timer.Stop()
		sbReload.timer = nil
	}
	sbReload.mu.Unlock()

	singboxReloadExecMu.Lock()
	err := singboxReloadNowFn()
	singboxReloadExecMu.Unlock()

	sbReload.mu.Lock()
	if err != nil {
		sbReload.lastErr = err.Error()
		log.Printf("sing-box 重载失败: %v", err)
		// 失败时恢复之前停掉的兜底定时器：排队的配置还没生效，别因
		// 为这次同步重载失败就再也不重载（等 ack/超时再试）。
		if pending && sbReload.ready < sbReload.gen && sbReload.timer == nil {
			g := sbReload.gen
			sbReload.timer = time.AfterFunc(reloadFallbackDelay, func() {
				sbReload.markReady(g)
			})
		}
	} else {
		sbReload.lastErr = ""
		// 这次同步重载用的就是盘上最新配置：把当前这一代（连同之前排队的）
		// 记为已完成，ack/超时不再重复重载。期间若又排了新一代（gen 变了），
		// 那条配置是本次重载之后才写盘的，留给它的 ack/超时。
		if gen > sbReload.ready {
			sbReload.ready = gen
		}
		if gen > sbReload.done {
			sbReload.done = gen
		}
	}
	sbReload.mu.Unlock()
	return err
}

type singboxReloadMgr struct {
	mu      sync.Mutex
	gen     int64 // 已排队的最新一代
	ready   int64 // 已 ack 或已超时的最新一代（可以重载）
	done    int64 // 已重载完成的最新一代
	running bool
	lastErr string
	timer   *time.Timer
}

var sbReload = &singboxReloadMgr{}

// scheduleSingboxReload 把一次重载排队，立刻返回（不重载）。
// 返回这一代的序号。连续调用只合并成一次待重载。
func scheduleSingboxReload() int64 {
	sbReload.mu.Lock()
	defer sbReload.mu.Unlock()
	sbReload.gen++
	gen := sbReload.gen
	if sbReload.timer != nil {
		sbReload.timer.Stop()
	}
	sbReload.timer = time.AfterFunc(reloadFallbackDelay, func() {
		sbReload.markReady(gen)
	})
	return gen
}

// ackSingboxReload 面板刷新完成后确认：立即重载最新一代。
func ackSingboxReload() {
	sbReload.mu.Lock()
	gen := sbReload.gen
	sbReload.mu.Unlock()
	if gen > 0 {
		sbReload.markReady(gen)
	}
}

// markReady 标记 gen 及以前可以重载；没在重载就立刻开跑。
func (m *singboxReloadMgr) markReady(gen int64) {
	m.mu.Lock()
	if gen > m.ready {
		m.ready = gen
	}
	if m.running || m.ready <= m.done {
		m.mu.Unlock()
		return
	}
	m.running = true
	m.mu.Unlock()
	go m.run()
}

func (m *singboxReloadMgr) run() {
	for {
		m.mu.Lock()
		target := m.ready
		if target <= m.done {
			m.running = false
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()

		singboxReloadExecMu.Lock()
		err := singboxReloadNowFn()
		singboxReloadExecMu.Unlock()

		m.mu.Lock()
		// 重载期间若已有同步重载把更新的代数记为完成（done > target），
		// 不要把它倒回去，也不要用这次较旧的结果覆盖状态。
		if target >= m.done {
			m.done = target
			if err != nil {
				m.lastErr = err.Error()
				log.Printf("sing-box 重载失败: %v", err)
			} else {
				m.lastErr = ""
			}
		}
		// 重载期间又排了新一代且已 ack/超时，就接着再重载一次；
		// 还没 ack 的留着等它的 ack/超时，不提前掐刷新。
		if m.ready <= m.done {
			m.running = false
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
	}
}

type singboxReloadStatus struct {
	Pending    bool   `json:"pending"`         // 有已排队未重载的
	Running    bool   `json:"running"`         // 正在重载
	Generation int64  `json:"generation"`      // 最新一代
	Done       int64  `json:"done"`            // 已完成到哪一代
	Error      string `json:"error,omitempty"` // 最近一次重载失败原因
}

func singboxReloadState() singboxReloadStatus {
	sbReload.mu.Lock()
	defer sbReload.mu.Unlock()
	return singboxReloadStatus{
		Pending:    sbReload.gen > sbReload.done,
		Running:    sbReload.running,
		Generation: sbReload.gen,
		Done:       sbReload.done,
		Error:      sbReload.lastErr,
	}
}

// handleSingboxReloadAck 面板刷新完后确认可以重载（POST）。
// 路由挂在 registerAdminAPI 下，与其他接口同一套登录/CSRF 中间件。
func handleSingboxReloadAck(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	ackSingboxReload()
	c.ok(singboxReloadState())
}

// handleSingboxReloadStatus 面板后台确认重载结果（GET，只读可重试）。
func handleSingboxReloadStatus(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	c.ok(singboxReloadState())
}
