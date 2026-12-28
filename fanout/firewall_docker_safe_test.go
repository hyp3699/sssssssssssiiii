package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 把主脚本复制到临时目录：跳过 root 检查，所有 /etc 下的路径全部改到
// 临时根目录，避免测试碰到本机真实配置。
func fwDockerPrepareSandboxScript(t *testing.T, root string) string {
	t.Helper()
	s := readMainScript(t)
	s = strings.Replace(s,
		`[[ $EUID -ne 0 ]] && red "请在root用户下运行脚本" && exit 1`,
		`:`, 1)
	for _, p := range []string{
		"/etc/nginx", "/etc/sing-box", "/etc/ssh", "/etc/port_manager",
		"/etc/nftables.conf", "/etc/iptables", "/etc/sysconfig",
		"/etc/debian_version", "/etc/redhat-release", "/etc/alpine-release",
	} {
		s = strings.ReplaceAll(s, p, filepath.Join(root, p))
	}
	s = strings.ReplaceAll(s, "/tmp/fanout-clear-nginx.", filepath.Join(root, "tmp/fanout-clear-nginx."))
	p := filepath.Join(root, "sb.sh")
	if err := os.WriteFile(p, []byte(s), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

func fwDockerWriteFakeCmd(t *testing.T, bin, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0755); err != nil {
		t.Fatal(err)
	}
}

func fwDockerInstallFakes(t *testing.T, root string) (bin, logPath, stateDir string) {
	t.Helper()
	bin = filepath.Join(root, "bin")
	stateDir = filepath.Join(root, "state")
	logPath = filepath.Join(root, "fake.log")
	for _, d := range []string{bin, stateDir, filepath.Join(root, "tmp")} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(logPath, nil, 0644); err != nil {
		t.Fatal(err)
	}
	fwDockerWriteFakeCmd(t, bin, "iptables", `#!/bin/bash
echo "iptables $*" >> "$FAKE_LOG"
case "$*" in
  *" -S"*) [ -f "$FAKE_STATE/iptables_docker" ] && echo "-N DOCKER"; exit 0 ;;
  *" -L"*) [ -f "$FAKE_STATE/iptables_docker" ] && [[ "$*" == *DOCKER* ]] && exit 0 || exit 1 ;;
esac
exit 0
`)
	fwDockerWriteFakeCmd(t, bin, "ip6tables", `#!/bin/bash
echo "ip6tables $*" >> "$FAKE_LOG"
case "$*" in
  *" -S"*) [ -f "$FAKE_STATE/ip6tables_docker" ] && echo "-N DOCKER"; exit 0 ;;
  *" -L"*) [ -f "$FAKE_STATE/ip6tables_docker" ] && [[ "$*" == *DOCKER* ]] && exit 0 || exit 1 ;;
esac
exit 0
`)
	fwDockerWriteFakeCmd(t, bin, "nft", `#!/bin/bash
echo "nft $*" >> "$FAKE_LOG"
case "$*" in
  "list ruleset")
    if [ -f "$FAKE_STATE/ruleset" ]; then cat "$FAKE_STATE/ruleset"; else
      printf '%s\n' 'table ip filter {' '  chain DOCKER {' '  }' '}' 'table inet filter {' '  chain input {' '    type filter hook input priority filter; policy accept;' '    jump script_input' '  }' '  chain script_input {' '    tcp dport 443 accept comment "ScriptManaged"' '  }' '}'
    fi
    exit 0 ;;
  "-c -f "*) exit 0 ;;
  "-a list chain inet filter script_input")
    echo '  ip saddr 1.2.3.4 tcp dport 443 accept comment "ScriptManaged" # handle 11'
    exit 0 ;;
  "list chain inet filter script_input")
    echo '  ip saddr 1.2.3.4 tcp dport 443 accept comment "ScriptManaged"'
    exit 0 ;;
  "list chain inet filter input")
    echo 'chain input {' '  type filter hook input priority filter; policy accept;' '  jump script_input' '}'
    exit 0 ;;
  "list chain inet filter fanout_prov_input")
    echo '  tcp dport 443 drop'
    exit 0 ;;
  "list sets inet filter") exit 0 ;;
  "list table inet filter") exit 0 ;;
  *) exit 0 ;;
esac
`)
	fwDockerWriteFakeCmd(t, bin, "systemctl", `#!/bin/bash
echo "systemctl $*" >> "$FAKE_LOG"
case "$1" in is-active) echo inactive; exit 3 ;; esac
exit 0
`)
	fwDockerWriteFakeCmd(t, bin, "nginx", `#!/bin/bash
echo "nginx $*" >> "$FAKE_LOG"
exit 0
`)
	fwDockerWriteFakeCmd(t, bin, "ss", `#!/bin/bash
echo "ss $*" >> "$FAKE_LOG"
exit 0
`)
	fwDockerWriteFakeCmd(t, bin, "sshd", `#!/bin/bash
echo "port 22"
`)
	fwDockerWriteFakeCmd(t, bin, "sleep", "#!/bin/bash\nexit 0\n")
	fwDockerWriteFakeCmd(t, bin, "clear", "#!/bin/bash\nexit 0\n")
	return bin, logPath, stateDir
}

// 菜单 13（clear_ip_region_limits）清除限制时：
//   - 绝不调用 iptables / ip6tables（尤其不能 -F/-X 冲掉 Docker 规则）；
//   - 仍照旧清状态文件、清 nginx 判定、恢复不限制放行并保存；
//   - 末尾回显防火墙面板（iptables_ssl）也不能触发 remove_other_firewalls。
func TestMenu13ClearLimitsDoesNotTouchDockerIptables(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("没有 python3")
	}
	root := t.TempDir()
	bin, logPath, stateDir := fwDockerInstallFakes(t, root)
	sbPath := fwDockerPrepareSandboxScript(t, root)

	confDir := filepath.Join(root, "etc/nginx/conf.d")
	siteDir := filepath.Join(root, "etc/nginx/sites-enabled")
	limitsDir := filepath.Join(root, "etc/sing-box/user_manager")
	for _, d := range []string{confDir, siteDir, limitsDir, filepath.Join(root, "etc/ssh"), filepath.Join(root, "etc/port_manager")} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	geoFile := filepath.Join(confDir, "fanout-province-geo.conf")
	rejectLogFile := filepath.Join(confDir, "00-fanout-reject-log.conf")
	streamFile := filepath.Join(root, "etc/nginx/fanout-stream-limit.conf")
	panelFile := filepath.Join(confDir, "fanout-panel.conf")
	limitsFile := filepath.Join(limitsDir, "user_limits.json")
	for path, body := range map[string]string{
		geoFile:       "geo $x { default 0; }\n",
		rejectLogFile: "log_format x ...;\n",
		streamFile:    "geo $remote_addr $fanout_stream_prov_443 { default 0; }\nmap $fanout_stream_prov_443:1 $fanout_stream_allow_443 { default 0; }\n",
		panelFile: "server {\n" +
			"    listen 443 ssl;\n" +
			"    # fanout-province-443 begin\n" +
			"    # fanout-accesslog-off restore\n" +
			"    if ($fanout_gate_443 = 0) { return 403; }\n" +
			"    # fanout-province-443 end\n" +
			"    location / { return 200; }\n" +
			"}\n",
		limitsFile: `{"keep":"x","panel_provinces":["广东"],"port_provinces":{"443":["广东"]},"port_province_modes":{"443":"nginx"},"port_limit_or":{"443":true},"port_custom_ips":{"443":["1.2.3.4"]}}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	nftConf := filepath.Join(root, "etc/nftables.conf")
	if err := os.WriteFile(nftConf, []byte("#!/usr/sbin/nft -f\nflush ruleset\n"), 0644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", "-c", "source "+fwDockerShellQuote(sbPath)+"\nclear_ip_region_limits")
	cmd.Stdin = strings.NewReader("y\n0\n")
	cmd.Env = append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"FAKE_LOG="+logPath,
		"FAKE_STATE="+stateDir,
		"SB_LOAD_ONLY=1",
		"SB_USER_LIMITS="+limitsFile,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("菜单 13 执行失败: %v\n输出:\n%s", err, out)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	fakeLog := string(logBytes)

	// 核心回归：整个过程一次 iptables/ip6tables 都不能调用。
	if m := regexp.MustCompile(`(?m)^ip6?tables\b.*$`).FindAllString(fakeLog, -1); len(m) > 0 {
		t.Fatalf("菜单 13 不该调用 iptables/ip6tables（会冲掉 Docker 规则），实际调用: %v", m)
	}
	for _, want := range []string{
		"nft insert rule inet filter script_input tcp dport 443 accept comment ScriptManaged",
		"nft delete rule inet filter script_input handle 11",
		"nft flush chain inet filter fanout_prov_input",
		"nginx -t",
		"systemctl reload nginx",
	} {
		if !strings.Contains(fakeLog, want) {
			t.Errorf("菜单 13 少了预期操作 %q\nfake log:\n%s", want, fakeLog)
		}
	}
	if strings.Contains(fakeLog, "apt-get purge") || strings.Contains(fakeLog, "systemctl stop firewalld") {
		t.Errorf("菜单 13 不该触发 remove_other_firewalls:\n%s", fakeLog)
	}

	// 状态文件：只留 keep。
	blob, err := os.ReadFile(limitsFile)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(blob, &st); err != nil {
		t.Fatalf("状态文件不是合法 JSON: %v\n%s", err, blob)
	}
	if st["keep"] != "x" || st["panel_provinces"] != nil || st["port_provinces"] != nil || st["port_custom_ips"] != nil {
		t.Errorf("状态文件清理不对: %s", blob)
	}
	// nginx 层：geo/reject-log 删掉，stream 改回不限，注入块剥净并还原 access_log off;。
	for _, gone := range []string{geoFile, rejectLogFile} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("应删除 %s（stat err=%v）", gone, err)
		}
	}
	if b, err := os.ReadFile(streamFile); err != nil || strings.Contains(string(b), "fanout_stream_prov_443") || !strings.Contains(string(b), "default 1;") {
		t.Errorf("fanout-stream-limit.conf 应改回不限（err=%v）:\n%s", err, b)
	}
	panel := fwDockerReadFileString(t, panelFile)
	if strings.Contains(panel, "# fanout-province-") || strings.Contains(panel, "fanout_gate_443") {
		t.Errorf("fanout-panel.conf 注入块未剥净:\n%s", panel)
	}
	if !strings.Contains(panel, "    access_log off;") {
		t.Errorf("fanout-panel.conf 应还原 access_log off;:\n%s", panel)
	}
	// nftables.conf：不写 flush ruleset，不把 Docker 表写进去；filter 表照旧持久化。
	nftConfText := fwDockerReadFileString(t, nftConf)
	for _, bad := range []string{"flush ruleset", "DOCKER", "table ip filter"} {
		if strings.Contains(nftConfText, bad) {
			t.Errorf("/etc/nftables.conf 不该重写进 %q:\n%s", bad, nftConfText)
		}
	}
	if !strings.Contains(nftConfText, "delete table inet filter") || !strings.Contains(nftConfText, "tcp dport 443 accept comment \"ScriptManaged\"") {
		t.Errorf("/etc/nftables.conf 应持久化 filter 表:\n%s", nftConfText)
	}
}

// remove_other_firewalls 本身：存在 Docker 链时跳过 iptables/ip6tables 的
// -P/-F/-X；没有 Docker 链时保持原行为（清空旧规则）。
func TestRemoveOtherFirewallsSkipsDockerChains(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash")
	}
	root := t.TempDir()
	bin, logPath, stateDir := fwDockerInstallFakes(t, root)
	sbPath := fwDockerPrepareSandboxScript(t, root)
	env := append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"FAKE_LOG="+logPath,
		"FAKE_STATE="+stateDir,
		"SB_LOAD_ONLY=1",
	)
	run := func(fn string) string {
		cmd := exec.Command("bash", "-c", "source "+fwDockerShellQuote(sbPath)+"\n"+fn)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s 执行失败: %v\n%s", fn, err, out)
		}
		return string(out)
	}
	readLog := func() string {
		b, _ := os.ReadFile(logPath)
		return string(b)
	}
	clearLog := func() {
		_ = os.WriteFile(logPath, nil, 0644)
	}

	// 有 Docker 链：不允许出现 iptables/ip6tables -F/-X/-P。
	if err := os.WriteFile(filepath.Join(stateDir, "iptables_docker"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "ip6tables_docker"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	out := run("remove_other_firewalls")
	l := readLog()
	for _, bad := range []string{"iptables -F", "iptables -X", "iptables -P", "ip6tables -F", "ip6tables -X", "ip6tables -P"} {
		if strings.Contains(l, bad) {
			t.Errorf("有 Docker 链时不该执行 %q:\n%s", bad, l)
		}
	}
	if !strings.Contains(out, "跳过清空 iptables") || !strings.Contains(out, "跳过清空 ip6tables") {
		t.Errorf("应提示跳过清空 iptables/ip6tables:\n%s", out)
	}
	if !strings.Contains(l, "iptables -S") || !strings.Contains(l, "ip6tables -S") {
		t.Errorf("应探测 Docker 链（iptables -S）:\n%s", l)
	}

	// 没有 Docker 链：保持原样清空。
	_ = os.Remove(filepath.Join(stateDir, "iptables_docker"))
	_ = os.Remove(filepath.Join(stateDir, "ip6tables_docker"))
	clearLog()
	run("remove_other_firewalls")
	l = readLog()
	for _, want := range []string{"iptables -P INPUT ACCEPT", "iptables -P FORWARD ACCEPT", "iptables -F", "iptables -X",
		"ip6tables -P INPUT ACCEPT", "ip6tables -P FORWARD ACCEPT", "ip6tables -F", "ip6tables -X"} {
		if !strings.Contains(l, want) {
			t.Errorf("无 Docker 链时应保持清空，缺 %q:\n%s", want, l)
		}
	}

	// 首次安装流程的 check_and_install_nftables 仍应调用 remove_other_firewalls（停用 ufw/firewalld）。
	clearLog()
	_ = os.WriteFile(filepath.Join(stateDir, "iptables_docker"), nil, 0644)
	_ = os.WriteFile(filepath.Join(stateDir, "ip6tables_docker"), nil, 0644)
	run("check_and_install_nftables >/dev/null")
	l = readLog()
	if !strings.Contains(l, "systemctl stop firewalld ufw netfilter-persistent") {
		t.Errorf("安装流程应仍停用其他防火墙:\n%s", l)
	}
	if strings.Contains(l, "iptables -F") || strings.Contains(l, "ip6tables -F") {
		t.Errorf("安装流程也应在有 Docker 时保留 iptables 规则:\n%s", l)
	}
}

// save_nft_rules 持久化：跳过 Docker 的表和 f2b-table，不写 flush ruleset，
// 其他脚本/用户自己的表（hysteria_nat、自定义表）原样保留。
func TestSaveNftRulesSkipsDockerAndKeepsOwnTables(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash")
	}
	root := t.TempDir()
	bin, logPath, stateDir := fwDockerInstallFakes(t, root)
	sbPath := fwDockerPrepareSandboxScript(t, root)
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	ruleset := "table ip filter {\n" +
		"\tchain DOCKER {\n\t}\n" +
		"\tchain DOCKER-USER {\n\t}\n" +
		"}\n" +
		"table ip nat {\n\tchain DOCKER {\n\t}\n}\n" +
		"table inet f2b-table {\n\tchain f2b {\n\t}\n}\n" +
		"table inet custom_user {\n\tchain custom {\n\t\tcounter\n\t}\n}\n" +
		"table inet filter {\n" +
		"\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tjump script_input\n\t}\n" +
		"\tchain script_input {\n\t\ttcp dport 443 accept comment \"ScriptManaged\"\n\t}\n}\n" +
		"table ip hysteria_nat {\n" +
		"\tchain prerouting {\n\t\ttype nat hook prerouting priority -100; policy accept;\n\t\tudp dport 20000-20100 dnat to :23456 comment \"Hysteria2_Hop_1\"\n\t}\n}\n"
	if err := os.WriteFile(filepath.Join(stateDir, "ruleset"), []byte(ruleset), 0644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", "source "+fwDockerShellQuote(sbPath)+"\nsave_nft_rules")
	cmd.Env = append(os.Environ(),
		"PATH="+bin+":"+os.Getenv("PATH"),
		"FAKE_LOG="+logPath,
		"FAKE_STATE="+stateDir,
		"SB_LOAD_ONLY=1",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("save_nft_rules 失败: %v\n%s", err, out)
	}
	conf := filepath.Join(root, "etc/nftables.conf")
	text := fwDockerReadFileString(t, conf)
	for _, bad := range []string{"flush ruleset", "DOCKER", "f2b-table", "table ip filter", "table ip nat"} {
		if strings.Contains(text, bad) {
			t.Errorf("持久化不该包含 %q:\n%s", bad, text)
		}
	}
	for _, want := range []string{
		"table inet filter\ndelete table inet filter\ntable inet filter {",
		"tcp dport 443 accept comment \"ScriptManaged\"",
		"table ip hysteria_nat\ndelete table ip hysteria_nat\ntable ip hysteria_nat {",
		"Hysteria2_Hop_1",
		"table inet custom_user {",
		"counter",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("持久化缺 %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "{") != strings.Count(text, "}") {
		t.Errorf("花括号不平衡:\n%s", text)
	}
}

func fwDockerReadFileString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func fwDockerShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
