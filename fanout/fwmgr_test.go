package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

func fwFullScript() string {
	return fwHeader + fwScriptFuncs + "\n" + fwPMLib() + fwActions + "\n"
}

func TestFwMgrScriptSyntaxAndFuncs(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash")
	}
	src := fwFullScript()
	if out, err := exec.Command("bash", "-n", "-c", src).CombinedOutput(); err != nil {
		t.Fatalf("脚本语法错误: %v %s", err, out)
	}
	// 非 root 跑单测：跳过 port_menu.sh 开头的 root 检查
	out, err := exec.Command("bash", "-c", strings.Replace(src, `if [ "$EUID" -ne 0 ]`, `if false`, 1)+"\ndeclare -F").CombinedOutput()
	if err != nil {
		t.Fatalf("加载失败: %v %s", err, out)
	}
	for _, fn := range []string{
		// 脚本原样函数
		"get_ssh_ports", "ensure_nft_env", "ensure_he_protocol41", "add_safe_rule", "check_rule_files",
		"save_nft_rules", "flush_port_conntrack", "setup_ssh_key_only",
		// port_menu.sh 函数
		"get_interface", "check_and_block", "restore_rules_func", "apply_limit", "remove_limit", "init_nft_table",
		// 菜单 12 的 3–12
		"fw_status", "fw_intercept_on", "fw_intercept_off", "fw_install", "fw_stop", "fw_restart",
		"fw_pm_install", "fw_pm_list", "fw_pm_set", "fw_pm_del", "fw_pm_refresh", "fw_clean",
		"fw_ssh_port", "fw_pw_on", "fw_pw_off", "fw_keep_allow", "fw_keep_check", "fw_keep_has", "fw_f2b_install", "fw_f2b_status", "fw_f2b_jail", "fw_f2b_config", "fw_f2b_stop",
	} {
		if !strings.Contains(string(out), "declare -f "+fn+"\n") {
			t.Errorf("缺函数 %s", fn)
		}
	}
	lib := fwPMLib()
	if strings.Contains(lib, "while true; do") || strings.Contains(lib, `"$1" == "daemon"`) {
		t.Fatal("port_menu 库不应带守护循环 / 菜单")
	}
	// 规则注释与脚本一致（脚本和面板混用要靠它们识别）
	for _, want := range []string{`comment "ScriptManaged"`, `comment "SSH_Port"`, `comment "PortManager"`, `comment "System-lo"`,
		`comment "HE-6in4"`, "/etc/nftables.conf", "99-script-sshd-nftables.local", "LIMIT_P_"} {
		if !strings.Contains(src, want) {
			t.Errorf("缺 %s", want)
		}
	}
	if !strings.Contains(fwPMService, "ExecStart=/bin/bash /usr/local/bin/port_menu.sh daemon") {
		t.Fatal("port_manager.service 不对")
	}
}

func TestFwMgrParse(t *testing.T) {
	st := parseFwStatus("nft=1\nstatus=运行中\nmode=开启\npm=1\npm_count=2\npm_installed=1\nssh=22 2222\nnat=8443 -> 10.0.0.2:443\nf2b=1\nf2b_run=1\nf2b_findtime=10m\npm|443|1024|5mbit|2048|MONTHLY|0\npm|80|UNLIMITED|UNLIMITED|0|ONCE|1\npm|x|1|1|1|1|1\n")
	if !st.NFT || st.Status != "运行中" || st.Mode != "开启" || !st.PM || st.PMCount != 2 || st.SSH != "22 2222" ||
		len(st.NAT) != 1 || !st.F2B || !st.F2BRun || st.F2BFind != "10m" {
		t.Fatalf("状态解析不对: %+v", st)
	}
	if len(st.Limits) != 2 || st.Limits[0].Port != 443 || !st.Limits[0].Monthly || st.Limits[0].Used != 2048 || !st.Limits[1].Blocked {
		t.Fatalf("限速解析不对: %+v", st.Limits)
	}
}

func TestFwMgrHandler(t *testing.T) {
	old := fwRun
	t.Cleanup(func() { fwRun = old })
	var calls []string
	var envs [][]string
	fwRun = func(fn string, env []string, withPM bool) (string, error) {
		calls = append(calls, fn)
		envs = append(envs, env)
		if fn == "fw_status" {
			return "nft=0\nstatus=未安装\nmode=未知\npm=0\nssh=22", nil
		}
		return "正在...\n完成", nil
	}
	oldAvail := cmdAvailable
	t.Cleanup(func() { cmdAvailable = oldAvail })
	cmdAvailable = func(name string) bool { return true }
	post := func(body string) map[string]any {
		rec := httptest.NewRecorder()
		handleFwMgr(rec, httptest.NewRequest(http.MethodPost, "/api/fwmgr", bytes.NewBufferString(body)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	rec := httptest.NewRecorder()
	handleFwMgr(rec, httptest.NewRequest(http.MethodGet, "/api/fwmgr", nil))
	if !strings.Contains(rec.Body.String(), `"status":"未安装"`) {
		t.Fatalf("GET: %s", rec.Body.String())
	}
	if out := post(`{"action":"on"}`); out["ok"] != true || calls[len(calls)-1] != "check_rule_files\nfw_intercept_on" {
		t.Fatalf("开启拦截: %v %v", out, calls)
	}
	if out := post(`{"action":"ssh_port","port":70000}`); out["error"] == nil {
		t.Fatal("端口越界应拒绝")
	}
	if out := post(`{"action":"f2b_config","findtime":"10","maxretry":"0","bantime":"60"}`); out["error"] == nil {
		t.Fatal("0 次应拒绝")
	}
	if out := post(`{"action":"pm_set","port":443,"quota":"abc"}`); out["error"] == nil {
		t.Fatal("流量上限非数字应拒绝")
	}
	if out := post(`{"action":"f2b_jail","jail":"sshd;rm -rf /"}`); out["error"] == nil {
		t.Fatal("监控项名称注入应拒绝")
	}
	if out := post(`{"action":"nope"}`); out["error"] == nil {
		t.Fatal("未知操作应拒绝")
	}
	// 没有 nft：需要 nft 的动作直接拒绝
	cmdAvailable = func(name string) bool { return name != "nft" }
	if out := post(`{"action":"off"}`); out["error"] == nil || !strings.Contains(out["error"].(string), "nftables") {
		t.Fatalf("没 nft 应拒绝: %v", out)
	}
	// 失败时错误取输出最后一行
	cmdAvailable = func(name string) bool { return true }
	fwRun = func(fn string, env []string, withPM bool) (string, error) {
		return "正在开启拦截模式...\n开启拦截已中止：防火墙策略未变，SSH 未受影响。", exec.ErrNotFound
	}
	if out := post(`{"action":"on"}`); out["error"] != "开启拦截已中止：防火墙策略未变，SSH 未受影响。" {
		t.Fatalf("失败原因: %v", out)
	}
}

func TestFwMgrStatusRealBash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash")
	}
	out, err := fwRun("fw_status", nil, false)
	if err != nil {
		t.Fatalf("fw_status: %v %s", err, out)
	}
	st := parseFwStatus(out)
	if st.Status == "" || st.SSH == "" {
		t.Fatalf("fw_status 输出不全: %q", out)
	}
}
