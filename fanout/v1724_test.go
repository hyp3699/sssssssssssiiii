package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCgroupUnit(t *testing.T) {
	cases := map[string]string{
		"0::/system.slice/fanout-agent.service/fanout-term-ab12\n": "fanout-agent",
		"0::/system.slice/fanout.service\n":                        "fanout",
		"0::/user.slice/user-0.slice/session-3.scope\n":            "",
		"12:pids:/system.slice/fanout.service\n0::/\n":             "fanout",
		"": "",
	}
	for in, want := range cases {
		if got := cgroupUnit(in); got != want {
			t.Errorf("cgroupUnit(%q)=%q want %q", in, got, want)
		}
	}
}

func TestInUnitTerm(t *testing.T) {
	old := readSelfCgroup
	defer func() { readSelfCgroup = old }()
	readSelfCgroup = func() string { return "0::/system.slice/fanout-agent.service/fanout-term-x\n" }

	t.Setenv("FANOUT_TERM", "")
	t.Setenv(termUnitEnv, "")
	if inUnitTerm(agentUnit) {
		t.Fatal("不在网页终端里不算")
	}
	t.Setenv("FANOUT_TERM", "id1")
	if !inUnitTerm(agentUnit) || inUnitTerm("fanout") {
		t.Fatal("按 cgroup 认出被控终端")
	}
	t.Setenv(termUnitEnv, "fanout")
	if inUnitTerm(agentUnit) || !inUnitTerm("fanout") {
		t.Fatal("环境变量优先")
	}
}

func TestDeferUnitActionSystemd(t *testing.T) {
	oh, od := hasCmd, deferRun
	defer func() { hasCmd, deferRun = oh, od }()
	if !dirExists("/run/systemd/system") {
		t.Skip("没有 systemd")
	}
	var calls [][]string
	hasCmd = func(string) bool { return true }
	deferRun = func(name string, args ...string) error {
		calls = append(calls, append([]string{name}, args...))
		return nil
	}
	if err := deferUnitAction("restart", agentUnit); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0][0] != "systemd-run" || !strings.Contains(strings.Join(calls[0], " "), "systemctl restart fanout-agent") || !strings.Contains(strings.Join(calls[0], " "), "--on-active=3") {
		t.Fatalf("应走 systemd-run 延迟: %v", calls)
	}
}

func TestDeferUnitActionFallback(t *testing.T) {
	oh, od := hasCmd, deferRun
	defer func() { hasCmd, deferRun = oh, od }()
	var calls [][]string
	deferRun = func(name string, args ...string) error {
		calls = append(calls, append([]string{name}, args...))
		if name == "systemd-run" {
			return errors.New("x")
		}
		return nil
	}
	hasCmd = func(n string) bool { return n == "rc-service" }
	if dirExists("/run/systemd/system") {
		hasCmd = func(string) bool { return true }
		if err := deferUnitAction("restart", agentUnit); err != nil {
			t.Fatal(err)
		}
		last := strings.Join(calls[len(calls)-1], " ")
		if !strings.Contains(last, "sleep 3; systemctl --no-block restart fanout-agent") || strings.Contains(last, "pkill") {
			t.Fatalf("systemd-run 失败退回 sleep + systemctl: %v", calls)
		}
		return
	}
	if err := deferUnitAction("restart", agentUnit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls[0], " "), "rc-service fanout-agent restart") {
		t.Fatalf("OpenRC: %v", calls)
	}
}

func TestGoneCtlNew(t *testing.T) {
	old := procStart
	defer func() { procStart = old }()
	procStart = time.Now()
	b, _ := json.Marshal(goneCtl())
	if string(b) != `{"t":"gone","new":true}` {
		t.Fatalf("刚起来: %s", b)
	}
	procStart = time.Now().Add(-10 * time.Minute)
	b, _ = json.Marshal(goneCtl())
	if string(b) != `{"t":"gone"}` {
		t.Fatalf("跑久了: %s", b)
	}
}

func TestRestartAgentNoRestartEnv(t *testing.T) {
	t.Setenv("FANOUT_AGENT_NORESTART", "1")
	if restartAgentIfActive() {
		t.Fatal("NORESTART 时不重启也不延迟")
	}
}
