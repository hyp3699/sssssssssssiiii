package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV172MemoryLimitFor(t *testing.T) {
	const mib = 1 << 20
	cases := map[uint64]int64{0: 64 * mib, 128 * mib: 32 * mib, 339 * mib: 42*mib + mib*3/8, 4096 * mib: 96 * mib}
	for total, want := range cases {
		if got := memoryLimitFor(total); got != want {
			t.Fatalf("memoryLimitFor(%d)=%d 想要 %d", total, got, want)
		}
	}
}

func TestV172WriteFileAtomicSkipsUnchanged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	if err := writeFileAtomic(p, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(p, old, old)
	if err := writeFileAtomic(p, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); !fi.ModTime().Equal(old) {
		t.Fatal("内容没变不该重写")
	}
	if err := writeFileAtomic(p, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0600 {
		t.Fatal("权限变了要重写")
	}
	if err := writeFileAtomic(p, []byte("y"), 0600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "y" {
		t.Fatal("内容变了要重写")
	}
}

func TestV172UnitActiveCached(t *testing.T) {
	n := 0
	old := unitActiveFn
	unitActiveFn = func(string) bool { n++; return true }
	t.Cleanup(func() { unitActiveFn = old; invalidateServiceCaches() })
	invalidateServiceCaches()
	for i := 0; i < 5; i++ {
		if !unitActiveCached("nginx") {
			t.Fatal("应为 true")
		}
	}
	if n != 1 {
		t.Fatalf("TTL 内只该查一次，实际 %d", n)
	}
	invalidateServiceCaches()
	unitActiveCached("nginx")
	if n != 2 {
		t.Fatalf("清缓存后应重查，实际 %d", n)
	}
}

func TestV172SingboxVersionCached(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sb")
	_ = os.WriteFile(p, []byte("1"), 0755)
	n := 0
	run := func() string { n++; return "1.14.8" }
	for i := 0; i < 3; i++ {
		if singboxVersionCached(p, run) != "1.14.8" {
			t.Fatal("版本不对")
		}
	}
	if n != 1 {
		t.Fatalf("二进制没变只该跑一次，实际 %d", n)
	}
	_ = os.WriteFile(p, []byte("22"), 0755)
	singboxVersionCached(p, run)
	if n != 2 {
		t.Fatal("换了二进制要重跑")
	}
}

func TestV172SystemdUnitExistsCachesMissing(t *testing.T) {
	invalidateServiceCaches()
	t.Cleanup(invalidateServiceCaches)
	n := 0
	miss := func() bool { n++; return false }
	for i := 0; i < 3; i++ {
		if systemdUnitExists("fanout-test-nope", miss) {
			t.Fatal("应为不存在")
		}
	}
	if n != 1 {
		t.Fatalf("“没有”应缓存，实际 exec %d 次", n)
	}
}

func TestV172HeartbeatIdleInterval(t *testing.T) {
	uiLastSeen.Store(0)
	if nextHeartbeatInterval() != heartbeatIdleInterval {
		t.Fatal("没人看网页应走慢心跳")
	}
	markUIActive()
	select {
	case <-uiWake:
	default:
		t.Fatal("网页打开应叫醒心跳")
	}
	if nextHeartbeatInterval() != heartbeatInterval {
		t.Fatal("有人看网页应走 10 秒心跳")
	}
	uiLastSeen.Store(0)
}

func TestV172RateGate(t *testing.T) {
	var g rateGate
	if !g.allow(time.Minute) || g.allow(time.Minute) {
		t.Fatal("一分钟内只放行一次")
	}
}

func TestV172FrontendPausesWhenHidden(t *testing.T) {
	for _, f := range []string{"web/app.js", "web/servers.js"} {
		b, _ := os.ReadFile(f)
		if !strings.Contains(string(b), "document.hidden") || !strings.Contains(string(b), "visibilitychange") {
			t.Fatalf("%s 后台标签页应暂停轮询", f)
		}
	}
}
