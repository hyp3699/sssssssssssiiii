package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// v1.8.7 面板先刷新、服务器再重载：排队不重载、ack 立即重载、
// ack 超时兜底、连续操作合并、重载失败进状态。

func resetReloadMgr(t *testing.T, fallback time.Duration, fn func() error) {
	t.Helper()
	oldFn, oldDelay := singboxReloadNowFn, reloadFallbackDelay
	singboxReloadNowFn = fn
	reloadFallbackDelay = fallback
	sbReload.mu.Lock()
	if sbReload.timer != nil {
		sbReload.timer.Stop()
	}
	sbReload.gen, sbReload.ready, sbReload.done = 0, 0, 0
	sbReload.running, sbReload.lastErr, sbReload.timer = false, "", nil
	sbReload.mu.Unlock()
	t.Cleanup(func() {
		singboxReloadNowFn, reloadFallbackDelay = oldFn, oldDelay
		sbReload.mu.Lock()
		if sbReload.timer != nil {
			sbReload.timer.Stop()
		}
		sbReload.gen, sbReload.ready, sbReload.done = 0, 0, 0
		sbReload.running, sbReload.lastErr, sbReload.timer = false, "", nil
		sbReload.mu.Unlock()
	})
}

func waitReloadDone(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := singboxReloadState()
		if !st.Pending && !st.Running {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("重载迟迟没完成，状态 %+v", singboxReloadState())
}

func TestDeferredReloadWaitsForAck(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	resetReloadMgr(t, time.Hour, func() error { mu.Lock(); calls++; mu.Unlock(); return nil })

	if err := applySingboxReload(); err != nil {
		t.Fatalf("applySingboxReload: %v", err)
	}
	// 响应先行：排队后不重载，面板有机会先刷新
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if calls != 0 {
		t.Fatalf("ack 前就重载了，calls=%d", calls)
	}
	mu.Unlock()
	if st := singboxReloadState(); !st.Pending {
		t.Fatalf("应处于待重载状态，实际 %+v", st)
	}
	ackSingboxReload()
	waitReloadDone(t)
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("ack 后应立即重载一次，calls=%d", calls)
	}
}

func TestDeferredReloadFallbackTimeout(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	resetReloadMgr(t, 60*time.Millisecond, func() error { mu.Lock(); calls++; mu.Unlock(); return nil })

	scheduleSingboxReload() // 模拟关页面，ack 永远不来
	waitReloadDone(t)
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("超时兜底应重载一次，calls=%d", calls)
	}
}

func TestDeferredReloadCoalesces(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	resetReloadMgr(t, time.Hour, func() error { mu.Lock(); calls++; mu.Unlock(); return nil })

	scheduleSingboxReload()
	scheduleSingboxReload()
	scheduleSingboxReload()
	ackSingboxReload()
	waitReloadDone(t)
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("连续三次操作应合并成一次重载，calls=%d", calls)
	}
}

func TestDeferredReloadFailureInStatus(t *testing.T) {
	resetReloadMgr(t, time.Hour, func() error { return errors.New("boom") })
	scheduleSingboxReload()
	ackSingboxReload()
	waitReloadDone(t)
	st := singboxReloadState()
	if st.Error != "boom" || st.Pending {
		t.Fatalf("重载失败应记进状态且不再 pending，实际 %+v", st)
	}
}

func TestDeferredReloadDuringRunWaitsNextAck(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	release := make(chan struct{})
	resetReloadMgr(t, time.Hour, func() error {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		if first {
			<-release
		}
		return nil
	})
	scheduleSingboxReload()
	ackSingboxReload()
	// 等第一次重载跑起来，再排第二次（模拟重载中又操作）
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		c := calls
		mu.Unlock()
		if c == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	scheduleSingboxReload()
	close(release)
	// 第二次还没 ack，不该被第一次顺带重载掉（要等它的刷新）
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	if calls != 1 {
		t.Fatalf("第二次未 ack 就重载了，calls=%d", calls)
	}
	mu.Unlock()
	ackSingboxReload()
	waitReloadDone(t)
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Fatalf("第二次 ack 后应再重载一次，calls=%d", calls)
	}
}

func TestReloadAckStatusHandlers(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	resetReloadMgr(t, time.Hour, func() error { mu.Lock(); calls++; mu.Unlock(); return nil })
	scheduleSingboxReload()

	// ack 只接受 POST
	rec := httptest.NewRecorder()
	handleSingboxReloadAck(rec, httptest.NewRequest(http.MethodGet, "/api/singbox/reload-ack", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET ack 应 405，实际 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handleSingboxReloadAck(rec, httptest.NewRequest(http.MethodPost, "/api/singbox/reload-ack", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST ack 应 200，实际 %d", rec.Code)
	}
	waitReloadDone(t)
	rec = httptest.NewRecorder()
	handleSingboxReloadStatus(rec, httptest.NewRequest(http.MethodGet, "/api/singbox/reload-status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status 应 200，实际 %d", rec.Code)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("ack 接口应触发一次重载，calls=%d", calls)
	}
}
