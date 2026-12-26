package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConnLogOrphanMatch(t *testing.T) {
	env := []string{"PATH=/usr/bin", connLogChildEnv}
	nodeArgv := []string{"journalctl", "-u", "sing-box", "-f", "-n", "0", "-o", "short-iso", "--no-pager"}
	kArgv := []string{"/usr/bin/journalctl", "-k", "-f", "-n", "0", "-o", "cat", "--no-pager"}
	if !connLogOrphanMatch(1, nodeArgv, env) || !connLogOrphanMatch(1, kArgv, env) {
		t.Fatal("面板遗留的 journalctl 应认出")
	}
	if connLogOrphanMatch(1234, nodeArgv, env) {
		t.Fatal("父进程还活着（不是 1）不能杀")
	}
	if connLogOrphanMatch(1, nodeArgv, []string{"PATH=/usr/bin", "FANOUT_CONNLOG=0"}) {
		t.Fatal("没标记的不能杀")
	}
	if connLogOrphanMatch(1, []string{"journalctl", "-u", "sing-box", "-f"}, env) {
		t.Fatal("命令行不完全一致不能杀")
	}
	if connLogOrphanMatch(1, []string{"bash", "-u", "sing-box", "-f", "-n", "0", "-o", "short-iso", "--no-pager"}, env) {
		t.Fatal("不是 journalctl 不能杀")
	}
	if connLogOrphanMatch(1, []string{"journalctl", "-u", "", "-f", "-n", "0", "-o", "short-iso", "--no-pager"}, env) {
		t.Fatal("空服务名不认")
	}
	if got := connLogProcPPID("123 (journal ctl) S 1 123 123 0"); got != 1 {
		t.Fatalf("ppid=%d", got)
	}
	if got := connLogProcPPID("123 (a) b) S 77 1"); got != 77 {
		t.Fatalf("ppid=%d", got)
	}
}

func TestConnLogKillOrphansScan(t *testing.T) {
	root := t.TempDir()
	mk := func(pid, stat string, argv, env []string) {
		d := filepath.Join(root, pid)
		_ = os.MkdirAll(d, 0755)
		_ = os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0644)
		_ = os.WriteFile(filepath.Join(d, "cmdline"), []byte(strings.Join(argv, "\x00")+"\x00"), 0644)
		_ = os.WriteFile(filepath.Join(d, "environ"), []byte(strings.Join(env, "\x00")+"\x00"), 0644)
	}
	argv := []string{"journalctl", "-u", "sing-box", "-f", "-n", "0", "-o", "short-iso", "--no-pager"}
	mk("4001", "4001 (journalctl) S 1 1 1", argv, []string{connLogChildEnv})
	mk("4002", "4002 (journalctl) S 1 1 1", argv, []string{"HOME=/root"})
	mk("4003", "4003 (journalctl) S 999 1 1", argv, []string{connLogChildEnv})
	old := connLogProcRoot
	connLogProcRoot = root
	defer func() { connLogProcRoot = old }()
	got := connLogKillOrphans()
	if len(got) != 1 || got[0] != 4001 {
		t.Fatalf("got %v", got)
	}
}
