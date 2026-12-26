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

		err := singboxReloadNowFn()

		m.mu.Lock()
		m.done = target
		if err != nil {
			m.lastErr = err.Error()
			log.Printf("sing-box 重载失败: %v", err)
		} else {
			m.lastErr = ""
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
