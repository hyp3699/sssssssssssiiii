package main

// 防火墙管理（v1.7.17）：系统页「已放行端口」卡片上的「防火墙管理」。
// 对应 sing-box-08.sh 主菜单 12（nftables 防火墙）的 3–12：开启 / 关闭拦截、安装更新、
// 停止运行、程序重启、端口流量网速设置（port_manager）、清理未运行端口、改 SSH 端口、
// 密钥登录、fail2ban。实现直接跑脚本里同一份 bash（fwmgr/*.sh，原样取自脚本），
// 规则表 / 链 / 注释 / 持久化文件完全一致，脚本和面板混用不打架。
// 接口走普通 /api/，带 X-Fanout-Server 时由主面板转给子机执行（同系统页其它功能）。

import (
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

//go:embed fwmgr/script_funcs.sh
var fwScriptFuncs string

//go:embed fwmgr/actions.sh
var fwActions string

//go:embed fwmgr/port_menu.sh
var fwPortMenu string

//go:embed fwmgr/port_manager.service
var fwPMService string

var (
	fwPortMenuPath  = "/usr/local/bin/port_menu.sh"
	fwPMServicePath = "/etc/systemd/system/port_manager.service"
	fwPMConfDir     = "/etc/port_manager"
)

// fwMgrMu 串行化动作；状态读取用 fwStatusMu，不等动作锁（v1.7.18：动作跑着时状态页不再卡「加载中」）。
var (
	fwMgrMu    sync.Mutex
	fwStatusMu sync.Mutex
	fwBusy     atomic.Bool
)

const fwHeader = `export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
export DEBIAN_FRONTEND=noninteractive
red() { echo -e "$1"; }
green() { echo -e "$1"; }
yellow() { echo -e "$1"; }
purple() { echo -e "$1"; }
skyblue() { echo -e "$1"; }
clear() { :; }
`

// fwPMLib port_menu.sh 去掉守护循环与交互菜单，只留函数（get_interface / check_and_block /
// restore_rules_func / apply_limit / remove_limit ...）与开头的变量。
func fwPMLib() string {
	s := fwPortMenu
	daemon := strings.Index(s, `if [ "$1" == "daemon" ]; then`)
	apply := strings.Index(s, "apply_limit() {")
	menu := strings.Index(s, "\nwhile true; do")
	if daemon < 0 || apply < 0 || menu < 0 || !(daemon < apply && apply < menu) {
		return ""
	}
	return s[:daemon] + "\n" + s[apply:menu] + "\n"
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// fwRun 跑一个动作函数（fwmgr/actions.sh 里的 fw_*）。
var fwRun = func(fn string, env []string, withPM bool) (string, error) {
	var b strings.Builder
	b.WriteString(fwHeader)
	b.WriteString(fwScriptFuncs)
	b.WriteString("\n")
	if withPM {
		lib := fwPMLib()
		if lib == "" {
			return "", errors.New("port_menu.sh 内容异常")
		}
		b.WriteString(lib)
	}
	b.WriteString(fwActions)
	b.WriteString("\n" + fn + "\n")
	out, err := adminExecEnv(env, "bash", "-c", b.String(), "fanout-fw")
	return strings.TrimSpace(ansiRe.ReplaceAllString(out, "")), err
}

type fwLimit struct {
	Port    int    `json:"port"`
	Quota   string `json:"quota"` // MB 数字或 UNLIMITED
	Rate    string `json:"rate"`  // 如 5mbit 或 UNLIMITED
	Used    int64  `json:"used"`  // 字节
	Monthly bool   `json:"monthly"`
	Blocked bool   `json:"blocked"`
}

type fwStatus struct {
	NFT         bool      `json:"nft"`
	Status      string    `json:"status"`
	Mode        string    `json:"mode"`
	PM          bool      `json:"pm"`
	PMCount     int       `json:"pm_count"`
	PMInstalled bool      `json:"pm_installed"`
	SSH         string    `json:"ssh"`
	NAT         []string  `json:"nat"`
	F2B         bool      `json:"f2b"`
	F2BRun      bool      `json:"f2b_run"`
	F2BFind     string    `json:"f2b_findtime,omitempty"`
	F2BRetry    string    `json:"f2b_maxretry,omitempty"`
	F2BBan      string    `json:"f2b_bantime,omitempty"`
	Limits      []fwLimit `json:"limits"`
	Busy        bool      `json:"busy,omitempty"`
	Keep        []int     `json:"keep"`
}

func parseFwStatus(out string) fwStatus {
	st := fwStatus{NAT: []string{}, Limits: []fwLimit{}}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "pm|") {
			if l, ok := parseFwLimit(line); ok {
				st.Limits = append(st.Limits, l)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "nft":
			st.NFT = v == "1"
		case "status":
			st.Status = v
		case "mode":
			st.Mode = v
		case "pm":
			st.PM = v == "1"
		case "pm_count":
			st.PMCount, _ = strconv.Atoi(v)
		case "pm_installed":
			st.PMInstalled = v == "1"
		case "ssh":
			st.SSH = v
		case "nat":
			st.NAT = append(st.NAT, v)
		case "f2b":
			st.F2B = v == "1"
		case "f2b_run":
			st.F2BRun = v == "1"
		case "f2b_findtime":
			st.F2BFind = v
		case "f2b_maxretry":
			st.F2BRetry = v
		case "f2b_bantime":
			st.F2BBan = v
		}
	}
	return st
}

// parseFwLimit 解析 fw_pm_list 的一行：pm|端口|流量上限|网速|已用字节|周期|是否阻断
func parseFwLimit(line string) (fwLimit, bool) {
	f := strings.Split(line, "|")
	if len(f) != 7 {
		return fwLimit{}, false
	}
	p, err := strconv.Atoi(f[1])
	if err != nil || p <= 0 || p > 65535 {
		return fwLimit{}, false
	}
	used, _ := strconv.ParseInt(f[4], 10, 64)
	q, r := f[2], f[3]
	if q == "" {
		q = "UNLIMITED"
	}
	if r == "" {
		r = "UNLIMITED"
	}
	return fwLimit{Port: p, Quota: q, Rate: r, Used: used, Monthly: f[5] == "MONTHLY", Blocked: f[6] == "1"}, true
}

func fwHasPMConf() bool {
	m, _ := filepath.Glob(filepath.Join(fwPMConfDir, "*.conf"))
	return len(m) > 0
}

func fwSnapshot() fwStatus {
	out, _ := fwRun("fw_status", nil, false)
	st := parseFwStatus(out)
	if fwHasPMConf() {
		lo, _ := fwRun("fw_pm_list", nil, true)
		st.Limits = parseFwStatus(lo).Limits
	}
	return st
}

// fwListenPorts 从 `ss -H -lntp` 输出里挑出指定进程在非回环地址上监听的 TCP 端口。
func fwListenPorts(out string, procs map[string]bool) []int {
	set := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		// 带表头 / 不带 -H 两种都认：本地地址是第一个形如 地址:端口 的字段
		local := ""
		for _, x := range f[1:] {
			if i := strings.LastIndex(x, ":"); i > 0 && i < len(x)-1 {
				if _, err := strconv.Atoi(x[i+1:]); err == nil {
					local = x
					break
				}
			}
		}
		if local == "" {
			continue
		}
		m := ssProcRe.FindStringSubmatch(line)
		if m == nil || !procs[m[1]] {
			continue
		}
		i := strings.LastIndex(local, ":")
		host := strings.Trim(local[:i], "[]")
		if j := strings.Index(host, "%"); j >= 0 {
			host = host[:j]
		}
		if strings.HasPrefix(host, "127.") || host == "::1" || host == "localhost" {
			continue
		}
		if p, err := strconv.Atoi(local[i+1:]); err == nil && validPort(p) {
			set[p] = true
		}
	}
	return fwSortedPorts(set)
}

func fwSortedPorts(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// fwKeepPorts fanout 自己要用、开启拦截 / 清理 / 重载时一律放行的 TCP 端口：
// SSH、子机 agent 端口（20000-59999 随机）、面板 / nginx 对外监听的端口，装了 nginx 再加 80 / 443。
// 之前用 ufw / firewalld 放行过、或「停止运行」清空过脚本规则，开启拦截后都不会再断连。
var fwKeepPorts = func() []int {
	set := map[int]bool{}
	listeners, _ := ssListeners()
	for _, p := range sshPortsFrom(listeners) {
		set[p] = true
	}
	if st, err := loadAgentState(fanoutWorkDir()); err == nil && validPort(st.Port) {
		set[st.Port] = true
	}
	if out, err := adminExec("ss", "-H", "-lntp"); err == nil {
		for _, p := range fwListenPorts(out, map[string]bool{"fanout": true, "nginx": true}) {
			set[p] = true
		}
	}
	if haveCmd("nginx") {
		set[80] = true
		set[443] = true
	}
	return fwSortedPorts(set)
}

func fwKeepEnv(ports []int) []string {
	s := make([]string, 0, len(ports))
	for _, p := range ports {
		s = append(s, strconv.Itoa(p))
	}
	return []string{"FW_KEEP=" + strings.Join(s, " ")}
}

// fwEnsurePM 写 port_menu.sh 与 port_manager.service（内容同脚本），再走脚本的安装步骤。
func fwEnsurePM() (string, error) {
	if err := os.MkdirAll(filepath.Dir(fwPortMenuPath), 0755); err != nil {
		return "", err
	}
	if err := writeFileAtomic(fwPortMenuPath, []byte(fwPortMenu), 0755); err != nil {
		return "", fmt.Errorf("写 %s 失败: %v", fwPortMenuPath, err)
	}
	if err := writeFileAtomic(fwPMServicePath, []byte(fwPMService), 0644); err != nil {
		return "", fmt.Errorf("写 %s 失败: %v", fwPMServicePath, err)
	}
	return fwRun("fw_pm_install", nil, false)
}

var (
	fwPosIntRe = regexp.MustCompile(`^[1-9][0-9]{0,6}$`)
	fwNumRe    = regexp.MustCompile(`^[0-9]{1,9}$`)
	fwJailRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

type fwMgrReq struct {
	Action   string `json:"action"`
	Port     int    `json:"port"`
	Quota    string `json:"quota"` // MB，空 = 不限
	Rate     string `json:"rate"`  // Mbps，空 = 不限
	Monthly  bool   `json:"monthly"`
	Modify   bool   `json:"modify"`
	Jail     string `json:"jail"`
	FindTime string `json:"findtime"`
	MaxRetry string `json:"maxretry"`
	BanTime  string `json:"bantime"`
}

var fwActionNames = map[string]string{
	"on": "开启拦截", "off": "关闭拦截", "install": "安装更新", "stop": "停止运行", "restart": "程序重启",
	"clean": "清理未运行端口", "pm_set": "端口限速", "pm_del": "删除端口限速", "pm_refresh": "刷新端口限速",
	"ssh_port": "修改 SSH 端口", "f2b_install": "安装 Fail2ban",
	"f2b_config": "配置 Fail2ban", "f2b_stop": "停止 Fail2ban", "f2b_status": "Fail2ban 状态", "f2b_jail": "Fail2ban 封禁 IP",
}

// fwDo 执行一个动作，返回输出。
func fwDo(b fwMgrReq) (string, error) {
	needNFT := map[string]bool{"on": true, "off": true, "stop": true, "restart": true, "clean": true,
		"pm_set": true, "pm_del": true, "pm_refresh": true}
	if needNFT[b.Action] && !haveCmd("nft") {
		return "", errors.New("未安装 nftables，先点「安装更新」")
	}
	f2b := map[string]bool{"f2b_config": true, "f2b_stop": true, "f2b_status": true, "f2b_jail": true}
	if f2b[b.Action] && !haveCmd("fail2ban-client") {
		return "", errors.New("Fail2ban 未安装")
	}
	portEnv := func() ([]string, error) {
		if !validPort(b.Port) {
			return nil, errors.New("端口无效（1-65535）")
		}
		return []string{"FW_PORT=" + strconv.Itoa(b.Port)}, nil
	}
	switch b.Action {
	case "on":
		return fwRun("check_rule_files\nfw_intercept_on", fwKeepEnv(fwKeepPorts()), false)
	case "off":
		return fwRun("check_rule_files\nfw_intercept_off", nil, false)
	case "install":
		return fwRun("fw_install", nil, false)
	case "stop":
		return fwRun("fw_stop", nil, false)
	case "restart":
		return fwRun("check_rule_files\nfw_restart", fwKeepEnv(fwKeepPorts()), false)
	case "clean":
		return fwRun("check_rule_files\nfw_clean", fwKeepEnv(fwKeepPorts()), false)
	case "pm_set", "pm_del", "pm_refresh":
		env := []string{}
		if b.Action != "pm_refresh" {
			e, err := portEnv()
			if err != nil {
				return "", err
			}
			env = e
		}
		if b.Action == "pm_set" {
			q, r := strings.TrimSpace(b.Quota), strings.TrimSpace(b.Rate)
			if q != "" && !fwNumRe.MatchString(q) {
				return "", errors.New("流量上限必须是整数（MB）")
			}
			if r != "" && !fwNumRe.MatchString(r) {
				return "", errors.New("网速上限必须是整数（Mbps）")
			}
			if r == "0" {
				r = ""
			}
			if q == "0" {
				q = ""
			}
			env = append(env, "FW_QUOTA="+q, "FW_RATE="+r,
				"FW_MONTHLY="+map[bool]string{true: "1", false: "0"}[b.Monthly],
				"FW_MODIFY="+map[bool]string{true: "1", false: "0"}[b.Modify])
		}
		pre, err := fwEnsurePM()
		if err != nil {
			return pre, err
		}
		return fwRun("fw_"+b.Action, env, true)
	case "ssh_port":
		env, err := portEnv()
		if err != nil {
			return "", err
		}
		return fwRun("check_rule_files\nfw_ssh_port", env, false)
	case "f2b_install":
		return fwRun("fw_f2b_install", nil, false)
	case "f2b_status":
		return fwRun("fw_f2b_status", nil, false)
	case "f2b_jail":
		j := strings.TrimSpace(b.Jail)
		if j == "" {
			j = "sshd"
		}
		if !fwJailRe.MatchString(j) {
			return "", errors.New("监控项名称无效")
		}
		return fwRun("fw_f2b_jail", []string{"FW_JAIL=" + j}, false)
	case "f2b_config":
		for _, v := range []string{b.FindTime, b.MaxRetry, b.BanTime} {
			if !fwPosIntRe.MatchString(strings.TrimSpace(v)) {
				return "", errors.New("请输入大于 0 的整数")
			}
		}
		return fwRun("fw_f2b_config", []string{"FW_FINDTIME=" + strings.TrimSpace(b.FindTime),
			"FW_MAXRETRY=" + strings.TrimSpace(b.MaxRetry), "FW_BANTIME=" + strings.TrimSpace(b.BanTime)}, false)
	case "f2b_stop":
		return fwRun("fw_f2b_stop", nil, false)
	}
	return "", errors.New("未知操作")
}

// fwLastLine 输出的最后一行非空内容，失败时当错误原因。
func fwLastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			return s
		}
	}
	return ""
}

func handleFwMgr(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		fwStatusMu.Lock()
		st := fwSnapshot()
		fwStatusMu.Unlock()
		st.Busy = fwBusy.Load()
		st.Keep = fwKeepPorts()
		writeJSON(w, http.StatusOK, st)
	case http.MethodPost:
		c := newAPICtx(w, r)
		var b fwMgrReq
		if !c.decode(&b) {
			return
		}
		label, ok := fwActionNames[b.Action]
		if !ok {
			c.fail(http.StatusOK, "未知操作")
			return
		}
		fwMgrMu.Lock()
		fwBusy.Store(true)
		out, err := fwDo(b)
		// 防火墙动作（开启拦截 insert accept、停止 flush、重载/清理重写
		// script_input）之后立刻对账端口地区限制：drop 在独立链里本就
		// 绕不过去，这里再把被 flush 掉的规则/集合按状态重建、清孤儿。
		if err == nil {
			switch b.Action {
			case "on", "off", "stop", "restart", "clean", "install":
				if rerr := reconcilePortProvinceNft(); rerr != nil {
					out += "\n端口连接地区限制对账失败：" + rerr.Error()
					err = rerr
				}
				// 端口连接日志的新连接 log 链同样可能被 flush，按开关补回（失败只提示）。
				if rerr := reconcileConnLogNft(); rerr != nil && len(connLogEnabledPorts()) > 0 {
					out += "\n端口连接日志规则对账失败：" + rerr.Error()
				}
			}
		}
		fwBusy.Store(false)
		fwMgrMu.Unlock()
		invalidateServiceCaches()
		detail := ""
		if b.Port > 0 {
			detail = strconv.Itoa(b.Port)
		}
		if b.Action != "f2b_status" && b.Action != "f2b_jail" {
			recordOp(label, detail, err)
		}
		if err != nil {
			msg := err.Error()
			if l := fwLastLine(out); l != "" && (strings.HasPrefix(msg, "exit status") || out != "") {
				msg = l
			}
			writeJSON(w, http.StatusOK, map[string]any{"error": safeErrText(msg), "output": trimFwOut(out)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": trimFwOut(out)})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET / POST"})
	}
}

func trimFwOut(s string) string {
	if len(s) > 64<<10 {
		return s[len(s)-64<<10:]
	}
	return s
}
