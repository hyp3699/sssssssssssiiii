package main

// 子机加入/删除生命周期回归测试（v1.9.2）：已删旧 agent 敲门不占加入窗口、
// 身份限流、墓碑、删除送达回执、残留直连拒绝。

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 场景1：子机离线时被删（unpair 没送到），旧 agent 每 30 秒经 CF（IP 轮换）敲门：
// 墓碑静默丢弃、不计失败，带有效令牌的新子机随时能加入，已登记子机不受影响。
func TestDeletedOfflineAgentKnockingDoesNotBlockJoin(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	now := time.Now()
	store.rev.lim.now = func() time.Time { return now }

	join, _, err := store.newJoin([]string{"https://p.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := decodeJoin(join)
	agentA := mustSelfCert(t)
	h, _ := signRevGate(agentA, mfp, j.Token, time.Now())
	h.Set(revHdrHost, "oldsub")
	eA, err := store.revAdmit(h, "203.0.113.1")
	if err != nil {
		t.Fatalf("A 加入应成功: %v", err)
	}
	joinC, _, _ := store.newJoin([]string{"https://p.example.com"})
	jC, _ := decodeJoin(joinC)
	agentC := mustSelfCert(t)
	h, _ = signRevGate(agentC, mfp, jC.Token, time.Now())
	if _, err := store.revAdmit(h, "203.0.113.2"); err != nil {
		t.Fatalf("C 加入应成功: %v", err)
	}

	// A 离线（无反向会话、无直连地址）时被删：unpair 无处可送，必须如实报告
	delivered, err := store.remove(eA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if delivered {
		t.Fatal("离线删除 unpair 不可能送达，应报告未送达")
	}
	if !store.isTombstoned(eA.FP) {
		t.Fatal("删除后应记墓碑")
	}

	// 旧 agent 敲 40 次（IP 轮换）：全部被拒，但永不出现锁定
	for i := 0; i < 40; i++ {
		now = now.Add(30 * time.Second)
		hh, _ := signRevGate(agentA, mfp, "", time.Now())
		hh.Set(revHdrHost, "oldsub")
		if _, err := store.revAdmit(hh, fmt.Sprintf("198.51.100.%d", i%250+1)); err == errRevLocked {
			t.Fatalf("第 %d 次敲门触发了锁定，墓碑敲门不应计失败", i+1)
		} else if err == nil {
			t.Fatal("已删子机不应被放行")
		}
	}

	// 新子机 B 带有效令牌立刻能加入（旧行为下此时正被全局锁挡住）
	joinB, _, _ := store.newJoin([]string{"https://p.example.com"})
	jB, _ := decodeJoin(joinB)
	agentB := mustSelfCert(t)
	h, _ = signRevGate(agentB, mfp, jB.Token, time.Now())
	if _, err := store.revAdmit(h, "192.0.2.55"); err != nil {
		t.Fatalf("旧 agent 敲门不应挡住新加入: %v", err)
	}
	// 已登记 C 照常
	h, _ = signRevGate(agentC, mfp, "", time.Now())
	if _, err := store.revAdmit(h, "198.51.100.99"); err != nil {
		t.Fatalf("已登记子机应不受影响: %v", err)
	}
}

// 场景2：未知 agent（非墓碑）轮换 IP 敲门只锁它自己，不挡有效令牌加入；
// 同一身份失败攒满后它自己被锁，换身份不受影响。
func TestUnknownKnockingLocksOnlyItself(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	now := time.Now()
	store.rev.lim.now = func() time.Time { return now }

	knocker := mustSelfCert(t)
	locked := false
	for i := 0; i < 30; i++ {
		now = now.Add(30 * time.Second)
		h, _ := signRevGate(knocker, mfp, "", time.Now())
		h.Set(revHdrHost, "stranger")
		if _, err := store.revAdmit(h, fmt.Sprintf("198.51.100.%d", i+1)); err == errRevLocked {
			locked = true
		}
	}
	if !locked {
		t.Fatal("同一未知身份反复敲门应把自己锁住")
	}
	// 新子机带有效令牌加入不受影响
	join, _, _ := store.newJoin([]string{"https://p.example.com"})
	j, _ := decodeJoin(join)
	h, _ := signRevGate(mustSelfCert(t), mfp, j.Token, time.Now())
	if _, err := store.revAdmit(h, "192.0.2.55"); err != nil {
		t.Fatalf("未知敲门不应挡住有效令牌加入: %v", err)
	}
}

// 场景3：删除后同一台子机（同证书）带新令牌重新加入：墓碑清除、不双登记、新 ID。
func TestRejoinSameAgentAfterDelete(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])

	join, _, _ := store.newJoin([]string{"https://p.example.com"})
	j, _ := decodeJoin(join)
	agentA := mustSelfCert(t)
	h, _ := signRevGate(agentA, mfp, j.Token, time.Now())
	h.Set(revHdrHost, "sub1")
	eA, err := store.revAdmit(h, "203.0.113.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.remove(eA.ID); err != nil {
		t.Fatal(err)
	}
	// 旧 agent 先敲几次（墓碑丢弃）
	for i := 0; i < 3; i++ {
		hh, _ := signRevGate(agentA, mfp, "", time.Now())
		if _, err := store.revAdmit(hh, fmt.Sprintf("198.51.100.%d", i+1)); err == nil {
			t.Fatal("已删子机无令牌不应放行")
		}
	}
	join2, _, _ := store.newJoin([]string{"https://p.example.com"})
	j2, _ := decodeJoin(join2)
	h, _ = signRevGate(agentA, mfp, j2.Token, time.Now())
	h.Set(revHdrHost, "sub1")
	e2, err := store.revAdmit(h, "203.0.113.1")
	if err != nil {
		t.Fatalf("带令牌重新加入应成功: %v", err)
	}
	if len(store.entries()) != 1 {
		t.Fatalf("不应双登记: %d 台", len(store.entries()))
	}
	if e2.ID == eA.ID {
		t.Fatal("新登记应是新 ID（旧引用已摘）")
	}
	if store.isTombstoned(eA.FP) {
		t.Fatal("合法重加入后墓碑应清除")
	}
}

// 场景4：并发同 FP 同令牌加入只登记一台。
func TestConcurrentJoinSameFP(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	join, _, _ := store.newJoin([]string{"https://p.example.com"})
	j, _ := decodeJoin(join)
	agentA := mustSelfCert(t)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func(i int) {
			h, _ := signRevGate(agentA, mfp, j.Token, time.Now())
			h.Set(revHdrHost, "sub1")
			_, err := store.revAdmit(h, fmt.Sprintf("203.0.113.%d", i+1))
			errs <- err
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-errs
	}
	if len(store.entries()) != 1 {
		t.Fatalf("应只登记一台: %d", len(store.entries()))
	}
}

// 场景5：令牌被别人先用，真子机后到被拒（bearer 令牌，界面已提醒别外发）。
func TestStolenJoinToken(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	join, _, _ := store.newJoin([]string{"https://p.example.com"})
	j, _ := decodeJoin(join)
	h, _ := signRevGate(mustSelfCert(t), mfp, j.Token, time.Now())
	h.Set(revHdrHost, "evil")
	if _, err := store.revAdmit(h, "192.0.2.66"); err != nil {
		t.Fatalf("持有令牌者先到应登记成功（设计如此）: %v", err)
	}
	h, _ = signRevGate(mustSelfCert(t), mfp, j.Token, time.Now())
	if _, err := store.revAdmit(h, "192.0.2.67"); err == nil {
		t.Fatal("令牌已被用，真子机应被拒")
	}
}

// 场景6：删除在线子机 unpair 送达，子机清配对换新令牌，接口报告已送达。
func TestDeleteOnlineUnpairDelivered(t *testing.T) {
	fastRev(t)
	store, proxy, _ := revMaster(t)
	dir, a, _ := startRevAgent(t)
	join, _, _ := store.newJoin([]string{proxy.URL})
	j, _ := decodeJoin(join)
	if _, err := agentJoin(dir, j); err != nil {
		t.Fatal(err)
	}
	revWait(t, "登记", func() bool { return len(store.entries()) == 1 })
	e := onlyEntry(t, store)
	revWait(t, "会话", func() bool { return store.rev.connected(e.FP) })

	delivered, err := store.remove(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !delivered {
		t.Fatal("在线删除 unpair 应送达并报告已送达")
	}
	// 子机落盘清配对与回 200 有先后（慢机/满载 CI 上不止几毫秒）：
	// 等事件（状态文件清好）而不是固定时间窗。
	var st agentState
	revWait(t, "子机清配对落盘", func() bool {
		st, _ = loadAgentState(dir)
		return !st.paired() && len(st.MasterURLs) == 0 && st.JoinToken == "" && st.Token != ""
	})
	if st.paired() || len(st.MasterURLs) != 0 || st.JoinToken != "" {
		t.Fatalf("unpair 后子机应清配对/地址/令牌: paired=%v urls=%v", st.paired(), st.MasterURLs)
	}
	if st.Token == "" {
		t.Fatal("unpair 后应生成新的直连配对令牌")
	}
	ac, err := a.certificate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(certFP(ac.Certificate[0]), e.FP) {
		t.Fatal("子机证书应不变")
	}
}

// 场景7：直连子机删除时 unpair 没送到：接口报告未送达；删除后主面板
// 不得再凭旧条目直连调用子机（check 直接拒绝、不拨号）。
func TestFailedUnpairReportedAndNoResidualDirect(t *testing.T) {
	fastRev(t)
	store := mustStore(t)
	dir, _, port := startRevAgent(t)
	r, err := store.pairWith(context.Background(), testConn(t, dir, port), "sub-direct")
	if err != nil {
		t.Fatal(err)
	}
	store.wait()
	e := r.Entry
	dead := freePort(t)
	if _, err := store.edit(e.ID, e.Name, "127.0.0.1", dead); err != nil {
		t.Fatal(err)
	}
	delivered, err := store.remove(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if delivered {
		t.Fatal("unpair 送到死端口不可能成功，应报告未送达")
	}
	st, _ := loadAgentState(dir)
	if !st.paired() {
		t.Fatal("预期子机仍处于已配对状态（unpair 没送到，界面会提示 reset）")
	}
	if st2 := store.check(e); st2.Online {
		t.Fatalf("删除后不得再凭旧条目直连子机: %+v", st2)
	}
	if !store.isTombstoned(e.FP) {
		t.Fatal("删除后应记墓碑")
	}
}

// 场景8：墓碑落盘、面板重启不丢；过期与超上限自动清理；文件权限 0600。
func TestTombstonePersistPrune(t *testing.T) {
	dir := t.TempDir()
	store, err := newServerStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	fp := strings.Repeat("ab", 32)
	store.addTombstone(fp, "oldsub")
	fi, err := os.Stat(filepath.Join(dir, removedFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("墓碑文件权限应为 0600，实际 %v", fi.Mode().Perm())
	}
	store2, err := newServerStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !store2.isTombstoned(fp) {
		t.Fatal("面板重启后墓碑应还在")
	}
	// 过期清理
	old := []removedEntry{{FP: fp, Removed: time.Now().Add(-removedKeep - time.Hour).Unix()}}
	if got := pruneRemoved(old, time.Now()); len(got) != 0 {
		t.Fatalf("过期墓碑应清理: %v", got)
	}
	// 上限清理：保留最新 removedMax 条
	var many []removedEntry
	for i := 0; i < removedMax+10; i++ {
		many = append(many, removedEntry{FP: fmt.Sprintf("%064x", i+1), Removed: time.Now().Unix() + int64(i)})
	}
	got := pruneRemoved(many, time.Now())
	if len(got) != removedMax {
		t.Fatalf("墓碑应封顶 %d 条，实际 %d", removedMax, len(got))
	}
	if got[0].Removed != many[10].Removed {
		t.Fatal("超上限应丢最旧的")
	}
}

// 场景9：拒绝日志带主机名+指纹短码，不带完整指纹。
func TestRevRejectLogHostAndShortFP(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	agentA := mustSelfCert(t)
	fp := certFP(agentA.Certificate[0])

	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	agentLogMu.Lock()
	agentLogLast, agentLogSkip = time.Time{}, 0
	agentLogMu.Unlock()
	defer log.SetOutput(old)

	h, _ := signRevGate(agentA, mfp, "", time.Now())
	h.Set(revHdrHost, "oldsub")
	if _, err := store.revAdmit(h, "198.51.100.7"); err == nil {
		t.Fatal("未知子机无令牌应被拒")
	}
	out := buf.String()
	if !strings.Contains(out, "oldsub") || !strings.Contains(out, shortFP(fp)) {
		t.Fatalf("拒绝日志应含主机名+指纹短码: %s", out)
	}
	if strings.Contains(out, fp) {
		t.Fatalf("拒绝日志不应含完整指纹: %s", out)
	}
}

// 场景10：重装 agent（新证书）同主机名加入，旧离线条目还在：登记成新的一台
// 加序号、不合并顶替，旧条目保留待手动删。
func TestReinstallSameHostnameNotMerged(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	join, _, _ := store.newJoin([]string{"https://p.example.com"})
	j, _ := decodeJoin(join)
	h, _ := signRevGate(mustSelfCert(t), mfp, j.Token, time.Now())
	h.Set(revHdrHost, "sub1")
	e1, err := store.revAdmit(h, "203.0.113.1")
	if err != nil {
		t.Fatal(err)
	}
	join2, _, _ := store.newJoin([]string{"https://p.example.com"})
	j2, _ := decodeJoin(join2)
	h, _ = signRevGate(mustSelfCert(t), mfp, j2.Token, time.Now())
	h.Set(revHdrHost, "sub1")
	e2, err := store.revAdmit(h, "203.0.113.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(store.entries()) != 2 || e2.ID == e1.ID || e2.Name == e1.Name {
		t.Fatalf("同名新证书应登记成新的一台加序号: %+v / %+v 共 %d 台", e1, e2, len(store.entries()))
	}
}

// 场景11：子机拿过期/错误令牌反复敲把自己身份锁住后，用户重新生成命令，
// 新令牌应立刻能加入（有效令牌不看身份锁）；错误令牌仍被拒。
func TestLockedIdentityValidTokenStillJoins(t *testing.T) {
	store := mustStore(t)
	cert, _ := store.clientCert()
	mfp := certFP(cert.Certificate[0])
	agentA := mustSelfCert(t)
	for i := 0; i < pairIPMax+2; i++ {
		h, _ := signRevGate(agentA, mfp, "wrong-token", time.Now())
		_, _ = store.revAdmit(h, "198.51.100.7")
	}
	// 身份已锁：无令牌敲门被锁挡
	h, _ := signRevGate(agentA, mfp, "", time.Now())
	if _, err := store.revAdmit(h, "198.51.100.7"); err != errRevLocked {
		t.Fatalf("错误令牌攒满后身份应被锁: %v", err)
	}
	join, _, _ := store.newJoin([]string{"https://p.example.com"})
	j, _ := decodeJoin(join)
	h, _ = signRevGate(agentA, mfp, j.Token, time.Now())
	h.Set(revHdrHost, "sub1")
	if _, err := store.revAdmit(h, "198.51.100.7"); err != nil {
		t.Fatalf("有效令牌应绕过身份锁立刻加入: %v", err)
	}
}
