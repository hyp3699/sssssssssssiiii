package main

import (
	"strings"
	"testing"
	"time"
)

func stubOpenPort(t *testing.T) *[]int {
	t.Helper()
	var got []int
	old := agentOpenPort
	agentOpenPort = func(p int) error { got = append(got, p); return nil }
	t.Cleanup(func() { agentOpenPort = old })
	return &got
}

// v1.7.23：反向加入的子机切到直连（地址 = 反向来源 IP、端口 = 子机报的），子机放行端口、停掉反向，
// 主面板之后只走直连，且不会被还在拨的子机「记回反向」。
func TestRevSwitchToDirectFromJoin(t *testing.T) {
	fastRev(t)
	opened := stubOpenPort(t)
	store, proxy, _ := revMaster(t)
	dir, _, port := startRevAgent(t)
	join, _, err := store.newJoin([]string{proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := decodeJoin(join)
	if _, err := agentJoin(dir, j); err != nil {
		t.Fatal(err)
	}
	revWait(t, "反向登记", func() bool { return len(store.entries()) == 1 })
	e := onlyEntry(t, store)
	revWait(t, "反向会话", func() bool { return store.rev.connected(e.FP) })
	if !e.Rev || e.Host != "" {
		t.Fatalf("应是只有反向: %+v", e)
	}

	// 端口不通：不切，保持反向
	if _, err := store.setDirect(e, "127.0.0.1", freePort(t)); err == nil || !strings.Contains(err.Error(), "直连不通") {
		t.Fatalf("直连不通应报错: %v", err)
	}
	if cur := onlyEntry(t, store); !cur.Rev || cur.Host != "" || !store.rev.connected(e.FP) {
		t.Fatalf("直连不通时应保持反向: %+v", cur)
	}
	if st, _ := loadAgentState(dir); len(st.MasterURLs) == 0 {
		t.Fatal("直连不通时子机不应停反向")
	}

	// 留空自动
	ne, err := store.setDirect(e, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if ne.Rev || ne.Host != "127.0.0.1" || ne.Port != port {
		t.Fatalf("应切到直连 127.0.0.1:%d: %+v", port, ne)
	}
	if len(*opened) == 0 || (*opened)[len(*opened)-1] != port {
		t.Fatalf("子机应放行直连端口 %d: %v", port, *opened)
	}
	if st, _ := loadAgentState(dir); len(st.MasterURLs) != 0 {
		t.Fatal("子机应停掉反向（清掉主面板地址）")
	}
	time.Sleep(time.Second) // 子机若还在拨，会被记回反向
	if cur := onlyEntry(t, store); cur.Rev || store.rev.connected(e.FP) {
		t.Fatalf("切直连后不应再被记回反向: %+v", cur)
	}
	store.mu.Lock()
	store.dropClientLocked(ne.ID)
	store.mu.Unlock()
	if st := store.check(ne); !st.Online || st.Via != pathDirect {
		t.Fatalf("切直连后走直连: %+v", st)
	}

	// 再切回反向（经直连推地址，同一身份）
	re, err := store.setRev(ne, []string{proxy.URL}, true)
	if err != nil || !re.Rev {
		t.Fatalf("再切回反向: %v %+v", err, re)
	}
	if !store.waitRev(re.FP) {
		t.Fatal("切回反向后应连上")
	}
	if n := len(store.entries()); n != 1 {
		t.Fatalf("不应多出一台: %d", n)
	}
	if st, _ := loadAgentState(dir); !st.terminalOn() {
		t.Fatal("终端开关不应被改")
	}
}

// 只有反向、反向又没连着：没有地址可用
func TestSetDirectNeedsAddress(t *testing.T) {
	store := mustStore(t)
	if _, err := store.setDirect(serverEntry{ID: "x", FP: strings.Repeat("ab", 32), Rev: true}, "", 0); err == nil {
		t.Fatal("没有地址应报错")
	}
	if _, err := store.setDirect(serverEntry{ID: "x", FP: strings.Repeat("ab", 32), Rev: true}, "bad host!", 1); err == nil {
		t.Fatal("地址无效应报错")
	}
}

// 直连子机执行加入命令（老子机切反向的兜底）：同一身份、不多出一台、终端开关保留、令牌作废。
func TestJoinExistingDirectKeepsIdentity(t *testing.T) {
	fastRev(t)
	stubOpenPort(t)
	store, proxy, _ := revMaster(t)
	dir, _, port := startRevAgent(t)
	r, err := store.pairWith(t.Context(), testConn(t, dir, port), "东京")
	if err != nil {
		t.Fatal(err)
	}
	store.wait()
	if agentMain([]string{"terminal", "off", "--dir", dir}) != 0 {
		t.Fatal("关终端失败")
	}
	join, _, err := store.newJoin([]string{proxy.URL})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := decodeJoin(join)
	if _, err := agentJoin(dir, j); err != nil {
		t.Fatal(err)
	}
	revWait(t, "反向连上", func() bool { return store.rev.connected(r.Entry.FP) })
	e := onlyEntry(t, store)
	if !e.Rev || e.ID != r.Entry.ID || e.Host == "" {
		t.Fatalf("同一台记成反向（直连地址保留）: %+v", e)
	}
	if st, _ := loadAgentState(dir); st.terminalOn() {
		t.Fatal("已配对的子机执行加入命令不应改终端开关")
	}
	store.joinMu.Lock()
	left := len(store.loadJoinsLocked())
	store.joinMu.Unlock()
	if left != 0 {
		t.Fatalf("已登记子机用过的令牌应作废: %d", left)
	}
}

func TestIsAgentOld(t *testing.T) {
	if !isAgentOld(errAgentOld) || !isAgentOld(errFromString("子机不支持此操作")) || isAgentOld(nil) || isAgentOld(errFromString("超时")) {
		t.Fatal("isAgentOld")
	}
}

type errFromString string

func (e errFromString) Error() string { return string(e) }
