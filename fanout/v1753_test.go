package main

// v1.7.53：外部审查 P2 修复的回归测试。

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// makeWGNodeForTest 手工造一个 WG 节点 + alice peer（真实存储与配置形态）。
func makeWGNodeForTest(t *testing.T, lp panelLayout) {
	t.Helper()
	priv, _, err := newWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peerPriv, peerPub, err := newWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, subnet, _ := net.ParseCIDR("10.66.66.0/24")
	doc := buildWGDoc("wireguard-1", 51820, 1280, subnet, priv,
		[]wgPeer{{Name: "alice", PrivateKey: peerPriv, PublicKey: peerPub, Address: "10.66.66.2"}})
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "wireguard-1.json", string(blob))
	if err := saveWGStore(wgStore{Nodes: map[string][]wgPeer{
		"wireguard-1": {{Name: "alice", PrivateKey: peerPriv, PublicKey: peerPub, Address: "10.66.66.2"}},
	}}); err != nil {
		t.Fatal(err)
	}
}

func wgDocPeerCount(t *testing.T) int {
	t.Helper()
	d, err := readNodeDoc("wireguard-1.json")
	if err != nil {
		t.Fatal(err)
	}
	peers, _ := endpointOf(d)["peers"].([]any)
	return len(peers)
}

// P2-3：停用时节点保存失败，标记已落盘但配置还是旧的；下一轮对账
// 再调 setWGUserDisabled 必须补写（旧实现标记相等直接返回，永不补写）。
func TestWGDisabledRetryAfterSaveFailure(t *testing.T) {
	lp, fake := setupPanel(t)
	makeWGNodeForTest(t, lp)
	if wgDocPeerCount(t) != 1 {
		t.Fatal("初始 WG peer 应为 1")
	}
	// sing-box check 失败 → saveNodeDoc 失败回滚
	fake.fail = []string{lp.Bin + " check"}
	if _, err := setWGUserDisabled("alice", true); err == nil {
		t.Fatal("保存失败应报错")
	}
	if wgDocPeerCount(t) != 1 {
		t.Fatal("保存失败回滚后配置 peer 应仍为 1")
	}
	if p, _ := wgPeerOf("wireguard-1", "alice"); !p.Disabled {
		t.Fatal("存储标记应已落盘为停用")
	}
	// 下一轮对账：标记已相等，但配置不一致，必须补写
	fake.fail = nil
	changed, err := setWGUserDisabled("alice", true)
	if err != nil {
		t.Fatalf("补写失败: %v", err)
	}
	if !changed || wgDocPeerCount(t) != 0 {
		t.Fatalf("补写后配置 peer 应为 0，changed=%v count=%d", changed, wgDocPeerCount(t))
	}
	// 已一致时再调：不改配置（每分钟对账无副作用）
	changed, err = setWGUserDisabled("alice", true)
	if err != nil || changed {
		t.Fatalf("已一致时不应再改: changed=%v err=%v", changed, err)
	}
	// 续期恢复同样走补写路径
	changed, err = setWGUserDisabled("alice", false)
	if err != nil || !changed || wgDocPeerCount(t) != 1 {
		t.Fatalf("恢复失败: changed=%v err=%v count=%d", changed, err, wgDocPeerCount(t))
	}
}

// P2-3：wg-peers.json 并发 load→改→save 整段锁：并发加 peer 不丢、
// 地址不重复；并发删 peer 不冲掉其他记录。
func TestWGStoreConcurrentWriters(t *testing.T) {
	lp, _ := setupPanel(t)
	makeWGNodeForTest(t, lp)
	doc, err := readNodeDoc("wireguard-1.json")
	if err != nil {
		t.Fatal(err)
	}
	n := &node{File: "wireguard-1.json", Tag: "wireguard-1", Protocol: "wireguard"}
	const total = 20
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, err := addWGPeer(n, doc, fmt.Sprintf("user%d", i))
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("并发加 peer 失败: %v", err)
		}
	}
	s, err := loadWGStore()
	if err != nil {
		t.Fatal(err)
	}
	peers := s.Nodes["wireguard-1"]
	if len(peers) != total+1 {
		t.Fatalf("并发加 peer 丢记录: 应 %d 个，实际 %d", total+1, len(peers))
	}
	addrs := map[string]bool{}
	for _, p := range peers {
		if addrs[p.Address] {
			t.Fatalf("地址重复分配: %s", p.Address)
		}
		addrs[p.Address] = true
	}
	// 并发删一半 + 并发停用 alice，互不冲掉
	for i := 0; i < total/2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _ = removeWGPeer("wireguard-1", fmt.Sprintf("user%d", i))
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = setWGUserDisabled("alice", true)
	}()
	wg.Wait()
	s, err = loadWGStore()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Nodes["wireguard-1"]) != total/2+1 {
		t.Fatalf("并发删 peer 后应剩 %d 个，实际 %d", total/2+1, len(s.Nodes["wireguard-1"]))
	}
	if p, ok := wgPeerOf("wireguard-1", "alice"); !ok || !p.Disabled {
		t.Fatalf("alice 停用标记被并发写冲掉: %+v", p)
	}
}

// P2-2：只挂 WG 的用户设 IP 上限后端直接报错；到期照常可设。
func TestWGOnlyUserIPLimitRejected(t *testing.T) {
	lp := setupExpiryUser(t)
	_ = lp
	peerPriv, peerPub, err := newWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveWGStore(wgStore{Nodes: map[string][]wgPeer{
		"wireguard-1": {{Name: "carol", PrivateKey: peerPriv, PublicKey: peerPub, Address: "10.66.66.2"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if !userWGOnly("carol") {
		t.Fatal("carol 应判为 wg-only")
	}
	if userWGOnly("alice") {
		t.Fatal("alice 挂普通入站，不应判 wg-only")
	}
	err = setUserLimit("carol", "", 2)
	if err == nil || !strings.Contains(err.Error(), "WireGuard") {
		t.Fatalf("wg-only 设 IP 上限应报错，实际 %v", err)
	}
	future := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	if err := setUserLimit("carol", future, 0); err != nil {
		t.Fatalf("wg-only 设到期应可保存: %v", err)
	}
}

// P2-1：托管模式无普通入站、但有启用规则指向 warp-40000 且身份
// 已注册时 needsRunning 为真，不误停 sing-box。
func TestNeedsRunningWarpBackend(t *testing.T) {
	setupPanel(t)
	n := &Native{store: &nativeStore{Rules: []*RouteRule{
		{Enabled: true, Outbound: warpOutboundTag},
	}}}
	if n.needsRunning() {
		t.Fatal("身份未注册时不应判定需要运行")
	}
	warpOutboundMu.Lock()
	err := saveWarpOutboundStateLocked(&warpOutboundState{
		Mode:     "managed",
		Identity: &warpIdentity{PrivateKey: "test-key"},
	})
	warpOutboundMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !n.needsRunning() {
		t.Fatal("有启用 warp 规则且身份已注册，应判定需要运行")
	}
	// 规则停用后不再需要
	n.store.Rules[0].Enabled = false
	if n.needsRunning() {
		t.Fatal("规则停用后不应判定需要运行")
	}
	// 有普通入站时照常需要
	n.adopted = []*adoptedInbound{{Tag: "vless-1"}}
	if !n.needsRunning() {
		t.Fatal("有入站应判定需要运行")
	}
}

// 细节：到期最后 1 小时剩余天数最低显示 1，不显示剩 0 天。
func TestExpireDaysLeftLastHour(t *testing.T) {
	now := time.Date(2026, 12, 18, 23, 30, 0, 0, time.Local)
	e := &userLimitEntry{ExpireAt: "2026-12-18"}
	if got := expireDaysLeft(e, now); got != 1 {
		t.Fatalf("到期日最后半小时应剩 1 天，实际 %d", got)
	}
	if entryExpired(e, now) {
		t.Fatal("到期日当天不应算过期")
	}
}

// 细节：sb.sh 内嵌 SPEEDPY 与 speed_limit_sync.py 必须一致，
// 防菜单操作把面板装的新版覆盖回旧版。
func TestSbShSpeedPyInSync(t *testing.T) {
	sh, err := os.ReadFile("sb.sh")
	if err != nil {
		t.Fatal(err)
	}
	py, err := os.ReadFile("speed_limit_sync.py")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(sh), "<<'SPEEDPY'\n")
	if start < 0 {
		t.Fatal("sb.sh 里找不到 SPEEDPY heredoc")
	}
	rest := string(sh)[start+len("<<'SPEEDPY'\n"):]
	end := strings.Index(rest, "\nSPEEDPY\n")
	if end < 0 {
		t.Fatal("sb.sh 里 SPEEDPY heredoc 没结束")
	}
	embedded := rest[:end] + "\n"
	if embedded != string(py) {
		t.Fatal("sb.sh 内嵌 SPEEDPY 与 speed_limit_sync.py 不一致，请同步")
	}
}
