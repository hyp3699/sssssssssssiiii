package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// v1.7.24：在网页终端里重启终端所在的服务（被控 fanout-agent / 面板 fanout），
// shell 是服务的子进程，会被一起杀掉，脚本 / 命令跑一半就断。
// 这种情况改为延迟几秒、由 systemd 另起的临时单元去重启，当前命令先跑完。

// termUnitEnv 网页终端 shell 里标出它挂在哪个服务下。
const termUnitEnv = "FANOUT_TERM_UNIT"

// deferRestartDelay 延迟重启的秒数；deferRestartMsg 给终端的一行提示。
const deferRestartDelay = 3

const deferRestartMsg = "3 秒后重启被控，终端会断开后自动重连"

// procStart 进程启动时间：续连找不到会话时据此判断是不是刚重启过（{"t":"gone","new":true}）。
var procStart = time.Now()

func justStarted() bool { return time.Since(procStart) < 3*time.Minute }

// cgroupUnit 从 /proc/<pid>/cgroup 的 cgroup v2 路径里找所在的 .service 名（不带后缀）。
func cgroupUnit(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		i := strings.LastIndex(line, ":")
		if i < 0 {
			continue
		}
		segs := strings.Split(strings.TrimSpace(line[i+1:]), "/")
		for j := len(segs) - 1; j >= 0; j-- {
			if strings.HasSuffix(segs[j], ".service") {
				return strings.TrimSuffix(segs[j], ".service")
			}
		}
	}
	return ""
}

var readSelfCgroup = func() string {
	b, _ := os.ReadFile("/proc/self/cgroup")
	return string(b)
}

// selfUnit 本进程所在的 systemd 服务名，不在服务里回空。
func selfUnit() string { return cgroupUnit(readSelfCgroup()) }

// inUnitTerm 当前命令是不是跑在 unit 的网页终端里（重启 unit 会把自己杀掉）。
func inUnitTerm(unit string) bool {
	if os.Getenv("FANOUT_TERM") == "" {
		return false
	}
	if u := os.Getenv(termUnitEnv); u != "" {
		return u == unit
	}
	return selfUnit() == unit
}

// termUnitName 开终端时写进 shell 环境：本进程所在服务，取不到就按运行方式猜。
func termUnitName() string {
	if u := selfUnit(); u == "fanout" || u == agentUnit {
		return u
	}
	if agentModeNow() == "panel" {
		return "fanout"
	}
	return agentUnit
}

// deferRun 单测替换：真正把延迟命令交出去。
var deferRun = func(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	if name == "systemd-run" {
		return cmd.Run()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// deferUnitAction 几秒后对 units 执行 action（restart / try-restart），不等结果。
// systemd：优先 systemd-run 临时定时单元（在服务 cgroup 外，不会被一起杀）；
// 不行就 setsid 一个 sh 等几秒再 systemctl --no-block（排进 PID 1 的任务不怕调用方被杀）。
func deferUnitAction(action string, units ...string) error {
	if len(units) == 0 {
		return nil
	}
	sec := strconv.Itoa(deferRestartDelay)
	if hasCmd("systemctl") && dirExists("/run/systemd/system") {
		if hasCmd("systemd-run") {
			sc := "systemctl"
			if p, err := exec.LookPath(sc); err == nil {
				sc = p // 老 systemd-run 只认绝对路径
			}
			args := []string{"--quiet", "--unit", fmt.Sprintf("fanout-restart-%d", os.Getpid()),
				"--on-active=" + sec, sc, action}
			if deferRun("systemd-run", append(args, units...)...) == nil {
				return nil
			}
		}
		return deferRun("sh", "-c", "sleep "+sec+"; systemctl --no-block "+action+" "+strings.Join(units, " "))
	}
	if hasCmd("rc-service") {
		var b strings.Builder
		b.WriteString("sleep " + sec)
		for _, u := range units {
			b.WriteString("; rc-service " + u + " status >/dev/null 2>&1 && rc-service " + u + " restart")
		}
		return deferRun("sh", "-c", b.String())
	}
	return fmt.Errorf("没有 systemd / OpenRC")
}
