package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// ---- 80 端口续期 / 防火墙临时放行 / 服务恢复 测试 ----

func writeAcmeConfFor(t *testing.T, lp panelLayout, domain string, ecc bool, content string) string {
	t.Helper()
	home := filepath.Dir(lp.AcmeSh)
	dirName := domain
	if ecc {
		dirName = domain + "_ecc"
	}
	d := filepath.Join(home, dirName)
	if err := os.MkdirAll(d, 0755); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(d, domain+".conf")
	if err := os.WriteFile(conf, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return conf
}

// unusedHighPID 找一个当前不存在的 PID，避免 shell 脚本里的 kill -0 误伤真实进程。
func unusedHighPID(t *testing.T) int {
	t.Helper()
	for pid := 3999001; pid < 3999100; pid++ {
		if err := syscall.Kill(pid, 0); err != nil {
			return pid
		}
	}
	t.Fatal("找不到未使用的 PID")
	return 0
}

type fakePort80Env struct {
	binDir    string
	stateDir  string
	callLog   string
	svcDir    string
	rcDir     string
	ssFile    string
	ufwStatus string
	fwdState  string
	fwdQuery  string
	nftInput  string
	nftChain  string
	nftChainA string
	nftInputA string
	iptCheck  string
	iptRules  string
	ip6Check  string
	ip6Rules  string
	startFail string
}

func gitSync(content string) string {
	return "#!/bin/bash\n" + content
}

func writeFakeCmd(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(gitSync(body)), 0755); err != nil {
		t.Fatal(err)
	}
}

// setupFakePort80Env 准备一整套假的系统命令，让 release_80.sh / restore_80.sh 真正执行。
func setupFakePort80Env(t *testing.T) *fakePort80Env {
	t.Helper()
	base := t.TempDir()
	e := &fakePort80Env{
		binDir:    filepath.Join(base, "bin"),
		stateDir:  filepath.Join(base, "state"),
		callLog:   filepath.Join(base, "calls.log"),
		svcDir:    filepath.Join(base, "svc"),
		rcDir:     filepath.Join(base, "rc"),
		ssFile:    filepath.Join(base, "ss.out"),
		ufwStatus: filepath.Join(base, "ufw.status"),
		fwdState:  filepath.Join(base, "fwd.state"),
		fwdQuery:  filepath.Join(base, "fwd.query"),
		nftInput:  filepath.Join(base, "nft.input"),
		nftChain:  filepath.Join(base, "nft.chain"),
		nftChainA: filepath.Join(base, "nft.chain.a"),
		nftInputA: filepath.Join(base, "nft.input.a"),
		iptCheck:  filepath.Join(base, "ipt.check"),
		iptRules:  filepath.Join(base, "ipt.rules"),
		ip6Check:  filepath.Join(base, "ip6.check"),
		ip6Rules:  filepath.Join(base, "ip6.rules"),
		startFail: filepath.Join(base, "start.fail"),
	}
	for _, d := range []string{e.binDir, e.stateDir, e.svcDir, e.rcDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(e.callLog, "")
	writeFile(e.ssFile, "")
	writeFile(e.ufwStatus, "Status: inactive\n")
	writeFile(e.fwdState, "")
	writeFile(e.fwdQuery, "1")
	writeFile(e.nftInput, "")
	writeFile(e.nftChain, "")
	writeFile(e.nftChainA, "")
	writeFile(e.nftInputA, "")
	writeFile(e.iptCheck, "1")
	writeFile(e.iptRules, "")
	writeFile(e.ip6Check, "1")
	writeFile(e.ip6Rules, "")

	// 所有变量通过环境传给 shell 脚本
	for k, v := range map[string]string{
		"FAKE_CALL_LOG":    e.callLog,
		"FAKE_SVC_DIR":     e.svcDir,
		"FAKE_RC_DIR":      e.rcDir,
		"FAKE_SS_FILE":     e.ssFile,
		"FAKE_UFW_STATUS":  e.ufwStatus,
		"FAKE_FWD_STATE":   e.fwdState,
		"FAKE_FWD_QUERY":   e.fwdQuery,
		"FAKE_NFT_INPUT":   e.nftInput,
		"FAKE_NFT_CHAIN":   e.nftChain,
		"FAKE_NFT_CHAIN_A": e.nftChainA,
		"FAKE_NFT_INPUT_A": e.nftInputA,
		"FAKE_IPT_CHECK":   e.iptCheck,
		"FAKE_IPT_RULES":   e.iptRules,
		"FAKE_IP6_CHECK":   e.ip6Check,
		"FAKE_IP6_RULES":   e.ip6Rules,
		"FAKE_START_FAIL":  e.startFail,
	} {
		t.Setenv(k, v)
	}
	t.Setenv("PATH", e.binDir+":"+os.Getenv("PATH"))
	oldDir := port80StateDir
	port80StateDir = e.stateDir
	t.Cleanup(func() { port80StateDir = oldDir })

	writeFakeCmd(t, e.binDir, "ss", `cat "$FAKE_SS_FILE" 2>/dev/null || true
`)
	writeFakeCmd(t, e.binDir, "systemctl", `echo "systemctl $*" >> "$FAKE_CALL_LOG"
cmd="$1"; shift
case "$cmd" in
  is-active)
    svc="${@: -1}"
    [ -f "$FAKE_SVC_DIR/$svc" ] && exit 0
    exit 3
    ;;
  is-enabled|cat)
    svc="$1"
    [ -f "$FAKE_SVC_DIR/$svc" ] && exit 0
    exit 1
    ;;
  start)
    svc="$1"
    if [ -f "$FAKE_START_FAIL" ] && grep -Fxq "$svc" "$FAKE_START_FAIL"; then
      exit 1
    fi
    touch "$FAKE_SVC_DIR/$svc"
    exit 0
    ;;
  stop)
    svc="$1"
    rm -f "$FAKE_SVC_DIR/$svc"
    exit 0
    ;;
esac
exit 0
`)
	writeFakeCmd(t, e.binDir, "rc-service", `echo "rc-service $*" >> "$FAKE_CALL_LOG"
svc="$1"; action="$2"
case "$action" in
  status)
    [ -f "$FAKE_RC_DIR/$svc" ] && exit 0
    exit 3
    ;;
  start)
    if [ -f "$FAKE_START_FAIL" ] && grep -Fxq "$svc" "$FAKE_START_FAIL"; then
      exit 1
    fi
    touch "$FAKE_RC_DIR/$svc"
    exit 0
    ;;
  stop)
    rm -f "$FAKE_RC_DIR/$svc"
    exit 0
    ;;
esac
exit 0
`)
	writeFakeCmd(t, e.binDir, "ufw", `echo "ufw $*" >> "$FAKE_CALL_LOG"
case "$1" in
  status) cat "$FAKE_UFW_STATUS" 2>/dev/null || true ;;
  allow|delete) exit 0 ;;
esac
exit 0
`)
	writeFakeCmd(t, e.binDir, "firewall-cmd", `echo "firewall-cmd $*" >> "$FAKE_CALL_LOG"
case "$1" in
  --state) cat "$FAKE_FWD_STATE" 2>/dev/null || true ;;
  --query-port=80/tcp) q=$(cat "$FAKE_FWD_QUERY" 2>/dev/null || echo 1); exit "${q:-1}" ;;
  --query-service=http) exit 1 ;;
  --add-port=80/tcp|--remove-port=80/tcp) exit 0 ;;
esac
exit 0
`)
	writeFakeCmd(t, e.binDir, "nft", `echo "nft $*" >> "$FAKE_CALL_LOG"
if [ "$1" = "list" ] && [ "$2" = "chain" ] && [ "$3" = "inet" ] && [ "$4" = "filter" ]; then
  case "$5" in
    input) [ -s "$FAKE_NFT_INPUT" ] && { cat "$FAKE_NFT_INPUT"; exit 0; }; exit 1 ;;
    script_input) [ -s "$FAKE_NFT_CHAIN" ] && { cat "$FAKE_NFT_CHAIN"; exit 0; }; exit 1 ;;
  esac
fi
if [ "$1" = "-a" ] && [ "$2" = "list" ] && [ "$4" = "inet" ] && [ "$5" = "filter" ]; then
  case "$6" in
    script_input) cat "$FAKE_NFT_CHAIN_A" 2>/dev/null || true; exit 0 ;;
    input) cat "$FAKE_NFT_INPUT_A" 2>/dev/null || true; exit 0 ;;
  esac
fi
if { [ "$1" = "add" ] || [ "$1" = "insert" ]; } && echo "$*" | grep -q "script_input" && [ "${FAKE_NFT_NO_SCRIPT_INPUT:-0}" = "1" ]; then exit 1; fi
if [ "$1" = "add" ] || [ "$1" = "insert" ] || [ "$1" = "delete" ]; then exit 0; fi
exit 0
`)
	writeFakeCmd(t, e.binDir, "iptables", `echo "iptables $*" >> "$FAKE_CALL_LOG"
case "$1" in
  -C) c=$(cat "$FAKE_IPT_CHECK" 2>/dev/null || echo 1); exit "${c:-1}" ;;
  -S) cat "$FAKE_IPT_RULES" 2>/dev/null || true ;;
  -I) echo 0 > "$FAKE_IPT_CHECK"; exit 0 ;;
  -D) echo 1 > "$FAKE_IPT_CHECK"; exit 0 ;;
esac
exit 0
`)
	writeFakeCmd(t, e.binDir, "ip6tables", `echo "ip6tables $*" >> "$FAKE_CALL_LOG"
case "$1" in
  -C) c=$(cat "$FAKE_IP6_CHECK" 2>/dev/null || echo 1); exit "${c:-1}" ;;
  -S) cat "$FAKE_IP6_RULES" 2>/dev/null || true ;;
  -I) echo 0 > "$FAKE_IP6_CHECK"; exit 0 ;;
  -D) echo 1 > "$FAKE_IP6_CHECK"; exit 0 ;;
esac
exit 0
`)
	return e
}

func (e *fakePort80Env) calls(t *testing.T) []string {
	t.Helper()
	blob, err := os.ReadFile(e.callLog)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(blob), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func countContaining(lines []string, sub string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

func indexContaining(lines []string, sub string) int {
	for i, l := range lines {
		if strings.Contains(l, sub) {
			return i
		}
	}
	return -1
}

func runPort80Script(t *testing.T, script string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(), "FANOUT_80_STATE_DIR="+port80StateDir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func applyFakeSS(t *testing.T, e *fakePort80Env, content string) {
	t.Helper()
	if err := os.WriteFile(e.ssFile, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func makeActiveSvc(t *testing.T, e *fakePort80Env, svc string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.svcDir, svc), []byte("1"), 0644); err != nil {
		t.Fatal(err)
	}
}

func svcFile(e *fakePort80Env, svc string) string { return filepath.Join(e.svcDir, svc) }

func readTestFileString(t *testing.T, p string) string {
	t.Helper()
	blob, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(blob)
}

// ---- 证书续期方案识别 ----

func TestCertRenewPlanKinds(t *testing.T) {
	lp, _ := setupPanel(t)

	addCert := func(domain string, issuer, org string) {
		certPEM, keyPEM := makeCAIssuedCertOrg(t, domain, issuer, org)
		writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	}

	// 80 端口申请的域名证书（ECC 配置目录 + Le_Webroot='no'）
	addCert("80.example.com", "YE2", "Let's Encrypt")
	writeAcmeConfFor(t, lp, "80.example.com", true, "Le_Domain='80.example.com'\nLe_Webroot='no'\nLe_HTTPPort='80'\n")

	// IP 证书（Lem 'no'）
	addCert("203.0.113.10", "YE2", "Let's Encrypt")
	writeAcmeConfFor(t, lp, "203.0.113.10", true, "Le_Domain='203.0.113.10'\nLe_Webroot='no'\n")

	// Cloudflare DNS-01 证书
	addCert("cf.example.com", "YE2", "Let's Encrypt")
	writeAcmeConfFor(t, lp, "cf.example.com", true, "Le_Domain='cf.example.com'\nLe_Webroot='dns_cf'\n")

	// webroot 证书
	addCert("web.example.com", "YE2", "Let's Encrypt")
	writeAcmeConfFor(t, lp, "web.example.com", true, "Le_Domain='web.example.com'\nLe_Webroot='/var/www/html'\n")

	// 其他 DNS 服务商
	addCert("ali.example.com", "YE2", "Let's Encrypt")
	writeAcmeConfFor(t, lp, "ali.example.com", true, "Le_Domain='ali.example.com'\nLe_Webroot='dns_ali'\n")

	// 旧版坏 hook 的 80 端口证书（Le_Webroot 丢失但有 release_80 钩子）
	addCert("legacy80.example.com", "YE2", "Let's Encrypt")
	writeAcmeConfFor(t, lp, "legacy80.example.com", true,
		"Le_Domain='legacy80.example.com'\nLe_Webroot='no'\nLe_PreHook='__ACME_BASE64__START_L3Jvb3QvcmVsZWFzZV84MC5zaA==__ACME_BASE64__END_'\n")

	// 自签
	selfCert, selfKey := makeTestCert(t, "self.example.com")
	writeTestCertDir(t, lp, "self.example.com", selfCert, selfKey)

	// Origin CA
	oC, oK := makeCAIssuedCert(t, "origin.example.com", "CloudFlare Origin ECC Certificate Authority")
	writeTestCertDir(t, lp, "origin.example.com", oC, oK)

	// 无法判断
	uC, uK := makeCAIssuedCert(t, "unknown.example.com", "Some Other CA")
	writeTestCertDir(t, lp, "unknown.example.com", uC, uK)

	// 没有配置文件的 acme 配置目录（只有目录）
	// —— 用现有 ecc 目录模拟“读不出签发方式”的证书：单独建一个没有 conf 的目录
	addCert("generic.example.com", "YE2", "Let's Encrypt")
	if err := os.MkdirAll(filepath.Join(filepath.Dir(lp.AcmeSh), "generic.example.com_ecc"), 0755); err != nil {
		t.Fatal(err)
	}

	got := map[string]certItem{}
	for _, c := range listCerts() {
		got[c.Domain] = c
	}
	check := func(domain, kind string, needCred, need80 bool) {
		c, ok := got[domain]
		if !ok {
			t.Fatalf("listCerts 没列出 %s", domain)
		}
		if !c.Renewable {
			t.Errorf("%s 应该可续期: %+v", domain, c)
		}
		if c.RenewKind != kind || c.RenewNeedsCred != needCred || c.RenewNeeds80 != need80 {
			t.Errorf("%s 续期方案不对: kind=%q needsCred=%v needs80=%v，期望 kind=%q needsCred=%v needs80=%v",
				domain, c.RenewKind, c.RenewNeedsCred, c.RenewNeeds80, kind, needCred, need80)
		}
		if need80 && !strings.Contains(c.RenewHint, "80 端口") {
			t.Errorf("%s 的续期提示应说明临时占用 80 端口: %q", domain, c.RenewHint)
		}
	}
	check("80.example.com", renewKindAcmeStandalone, false, true)
	check("203.0.113.10", renewKindAcmeStandalone, false, true)
	check("cf.example.com", renewKindAcmeDNSCF, true, false)
	check("web.example.com", renewKindAcmeWebroot, false, false)
	check("ali.example.com", renewKindAcmeDNSOther, false, false)
	check("legacy80.example.com", renewKindAcmeStandalone, false, true)
	check("self.example.com", renewKindSelf, false, false)
	check("origin.example.com", renewKindOriginCA, true, false)
	check("generic.example.com", renewKindAcmeGeneric, false, false)
	if c := got["unknown.example.com"]; c.Renewable || c.RenewKind != renewKindUnknown || c.RenewTip == "" {
		t.Errorf("无法判断的证书应不可续期并带原因: %+v", c)
	}
}

// ---- 80 端口域名证书：无 CF 凭证也能续期，不带 --dns dns_cf，带 standalone 与钩子 ----

func TestRenew80DomainCertNoCreds(t *testing.T) {
	lp, _ := setupPanel(t)
	env := setupFakePort80Env(t)
	domain := "80.example.com"
	certPEM, keyPEM := makeCAIssuedCertOrg(t, domain, "YE2", "Let's Encrypt")
	dir := writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	writeAcmeConfFor(t, lp, domain, true, "Le_Domain='"+domain+"'\nLe_Webroot='no'\nLe_HTTPPort='80'\n")
	newCert, newKey := makeCAIssuedCertOrg(t, domain, "YE2", "Let's Encrypt")
	home := filepath.Dir(lp.AcmeSh)
	writeFakeAcme(t, lp, newCert, newKey)
	_ = env

	item, logs, credName, err := renewCert(domain, "")
	if err != nil {
		t.Fatalf("80 端口域名证书无凭证续期失败: %v\n日志: %s", err, logs)
	}
	if credName != "" {
		t.Errorf("不需要凭证的证书 credName 应为空，实际 %q", credName)
	}
	if !strings.Contains(logs, "走 80 端口 standalone 续期") {
		t.Errorf("日志应说明走 80 端口 standalone 续期: %s", logs)
	}
	if !strings.Contains(logs, "不需要 Cloudflare 凭证") && !strings.Contains(logs, "无需") && !strings.Contains(logs, "走 80 端口") {
		t.Errorf("日志应说明不需要 CF 凭证: %s", logs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是 --installcert 装的那张")
	}
	acmeLog := readTestFileString(t, filepath.Join(home, "acme.log"))
	if !strings.Contains(acmeLog, "--renew -d "+domain+" --force --ecc --standalone --httpport 80") {
		t.Errorf("--renew 应走 standalone 80 端口并带 --ecc，实际: %s", acmeLog)
	}
	if strings.Contains(acmeLog, "--dns dns_cf") {
		t.Errorf("80 端口域名证书续期不能带 --dns dns_cf，实际: %s", acmeLog)
	}
	t.Logf("acme.log: %s", acmeLog)
	rel, res := port80ReleasePath(), port80RestorePath()
	if !strings.Contains(acmeLog, "--pre-hook "+rel) || !strings.Contains(acmeLog, "--post-hook "+res) {
		t.Errorf("acme.sh 参数应显式带新的 release_80/restore_80 钩子，实际: %s", acmeLog)
	}
	// --installcert 也要带钩子（acme.sh 会把它们写回域名配置，后续 --cron 也会用新脚本）
	installLine := ""
	for _, line := range strings.Split(acmeLog, "\n") {
		if strings.HasPrefix(line, "--installcert ") {
			installLine = line
		}
	}
	if installLine == "" {
		t.Fatalf("acme.log 里没有 --installcert 调用: %s", acmeLog)
	}
	if !strings.Contains(installLine, "--pre-hook "+rel) || !strings.Contains(installLine, "--post-hook "+res) {
		t.Errorf("--installcert 应带新钩子以便后续自动续期使用: %s", installLine)
	}
	envLog := readTestFileString(t, filepath.Join(home, "acme-env.log"))
	if !strings.Contains(envLog, "CF_Token= CF_Key= CF_Email=") {
		t.Errorf("不需要凭证的证书不应给 acme.sh 传 CF 凭证，实际环境日志: %s", envLog)
	}
	for _, p := range []string{rel, res} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("没有写入脚本 %s: %v", p, err)
		}
		if st.Mode()&0111 == 0 {
			t.Errorf("脚本 %s 应可执行，权限 %v", p, st.Mode())
		}
	}
	if _, err := os.Stat(port80ServicesStatePath()); err == nil {
		t.Error("续期完成后不该残留 80 端口服务状态文件")
	}
	if _, err := os.Stat(port80FirewallStatePath()); err == nil {
		t.Error("续期完成后不该残留 80 端口防火墙状态文件")
	}
	if item == nil || item.RenewKind != renewKindAcmeStandalone || !item.RenewNeeds80 || item.RenewNeedsCred {
		t.Errorf("续期后证书元数据不对: %+v", item)
	}
}

func TestRenewIPCertNoCreds(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakePort80Env(t)
	ip := "203.0.113.77"
	certPEM, keyPEM := makeCAIssuedCertOrg(t, ip, "YE2", "Let's Encrypt")
	dir := writeTestCertDir(t, lp, ip, certPEM, keyPEM)
	// 只有 acme.sh 的 _ecc 配置目录，不写 conf：IP 证书按定义走 80 端口 standalone
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, ip+"_ecc"), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCertOrg(t, ip, "YE2", "Let's Encrypt")
	writeFakeAcme(t, lp, newCert, newKey)

	item, logs, _, err := renewCert(ip, "")
	if err != nil {
		t.Fatalf("IP 证书无凭证续期失败: %v\n日志: %s", err, logs)
	}
	if item == nil || item.RenewKind != renewKindAcmeStandalone || !item.RenewNeeds80 || item.RenewNeedsCred {
		t.Errorf("IP 证书续期元数据不对: %+v", item)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("IP 证书续期后证书文件应更新")
	}
	acmeLog := readTestFileString(t, filepath.Join(home, "acme.log"))
	if !strings.Contains(acmeLog, "--renew -d "+ip+" --force --ecc --standalone --httpport 80") {
		t.Errorf("IP 证书 --renew 应走 80 端口 standalone，实际: %s", acmeLog)
	}
	if strings.Contains(acmeLog, "--dns dns_cf") {
		t.Errorf("IP 证书续期不能带 --dns dns_cf: %s", acmeLog)
	}
	envLog := readTestFileString(t, filepath.Join(home, "acme-env.log"))
	if !strings.Contains(envLog, "CF_Token= CF_Key= CF_Email=") {
		t.Errorf("IP 证书续期不应需要/传入 CF 凭证: %s", envLog)
	}
	if !strings.Contains(logs, "走 80 端口 standalone 续期") {
		t.Errorf("日志应说明走 80 端口续期: %s", logs)
	}
}

// ---- CF DNS-01 证书仍要求凭证并带 --dns dns_cf ----

func TestRenewCFDNSCertUsesCredAndDNSCF(t *testing.T) {
	lp, _ := setupPanel(t)
	domain := "cf.example.com"
	certPEM, keyPEM := makeCAIssuedCertOrg(t, domain, "YE2", "Let's Encrypt")
	dir := writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	writeAcmeConfFor(t, lp, domain, true, "Le_Domain='"+domain+"'\nLe_Webroot='dns_cf'\n")
	newCert, newKey := makeCAIssuedCertOrg(t, domain, "YE2", "Let's Encrypt")
	home := filepath.Dir(lp.AcmeSh)
	writeFakeAcme(t, lp, newCert, newKey)

	// 没有凭证：必须报错（CF DNS-01 仍然需要 CF 凭证）
	if _, _, _, err := renewCert(domain, ""); err == nil || !strings.Contains(err.Error(), "先选一个凭证") {
		t.Fatalf("CF DNS 证书没凭证续期应报“先选一个凭证”，实际 %v", err)
	}
	const tok = "cf-dns-token-1234567890abcdef"
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: tok})
	if err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred(domain, p.ID); err != nil {
		t.Fatal(err)
	}
	item, logs, credName, err := renewCert(domain, "")
	if err != nil {
		t.Fatalf("CF DNS 证书续期失败: %v\n日志: %s", err, logs)
	}
	if credName != "主站" || !strings.Contains(logs, "使用凭证「主站」续期") {
		t.Errorf("CF DNS 证书日志应写清凭证名: credName=%q logs=%s", credName, logs)
	}
	if item == nil || item.RenewKind != renewKindAcmeDNSCF || !item.RenewNeedsCred || item.RenewNeeds80 {
		t.Errorf("CF DNS 证书元数据不对: %+v", item)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("CF DNS 证书续期后证书文件应更新")
	}
	acmeLog := readTestFileString(t, filepath.Join(home, "acme.log"))
	if !strings.Contains(acmeLog, "--renew -d "+domain+" --force --ecc --dns dns_cf") {
		t.Errorf("CF DNS 证书 --renew 应带 --dns dns_cf，实际: %s", acmeLog)
	}
	if strings.Contains(acmeLog, "--standalone") || strings.Contains(acmeLog, "--pre-hook") {
		t.Errorf("CF DNS 证书续期不该走 80 端口/钩子: %s", acmeLog)
	}
	envLog := readTestFileString(t, filepath.Join(home, "acme-env.log"))
	if !strings.Contains(envLog, "CF_Token="+tok) {
		t.Errorf("CF DNS 证书续期应传入命名凭证 Token: %s", envLog)
	}
}

// ---- webroot / 其他 DNS 服务商：不需要 CF 凭证，不硬塞 --dns dns_cf ----

func TestRenewWebrootAndOtherDNSNoCreds(t *testing.T) {
	lp, _ := setupPanel(t)
	setupFakePort80Env(t)
	home := filepath.Dir(lp.AcmeSh)
	domains := []string{"web.example.com", "ali.example.com"}
	for i, d := range domains {
		certPEM, keyPEM := makeCAIssuedCertOrg(t, d, "YE2", "Let's Encrypt")
		writeTestCertDir(t, lp, d, certPEM, keyPEM)
		content := "Le_Domain='" + d + "'\nLe_Webroot='/var/www/html'\n"
		if i == 1 {
			content = "Le_Domain='" + d + "'\nLe_Webroot='dns_ali'\n"
		}
		writeAcmeConfFor(t, lp, d, true, content)
	}
	newCert, newKey := makeCAIssuedCertOrg(t, domains[0], "YE2", "Let's Encrypt")
	writeFakeAcme(t, lp, newCert, newKey)

	for _, d := range domains {
		_, logs, _, err := renewCert(d, "")
		if err != nil {
			t.Fatalf("%s 无凭证续期失败: %v\n日志: %s", d, err, logs)
		}
	}
	acmeLog := readTestFileString(t, filepath.Join(home, "acme.log"))
	if strings.Contains(acmeLog, "--dns dns_cf") {
		t.Errorf("webroot / 其他 DNS 证书不应被硬塞 --dns dns_cf: %s", acmeLog)
	}
	if strings.Contains(acmeLog, "--standalone") || strings.Contains(acmeLog, "--pre-hook") {
		t.Errorf("webroot / 其他 DNS 证书不该走 80 端口钩子: %s", acmeLog)
	}
	envLog := readTestFileString(t, filepath.Join(home, "acme-env.log"))
	if !strings.Contains(envLog, "CF_Token= CF_Key= CF_Email=") {
		t.Errorf("不需要凭证的证书不应传 CF 凭证: %s", envLog)
	}
	if _, err := os.Stat(port80ReleasePath()); err == nil {
		t.Error("webroot / 其他 DNS 证书续期不应写 80 端口脚本")
	}
}

// ---- 80 端口服务释放/恢复脚本（systemd + ufw 临时放行） ----

func TestPort80ScriptReleaseRestoreSystemdAndUFW(t *testing.T) {
	e := setupFakePort80Env(t)
	pid1, pid2 := unusedHighPID(t), 0
	for p := pid1 + 1; p < pid1+100; p++ {
		if err := syscall.Kill(p, 0); err != nil {
			pid2 = p
			break
		}
	}
	applyFakeSS(t, e, fmt.Sprintf("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=%d,fd=6),(\"sing-box\",pid=%d,fd=7))\n", pid1, pid2))
	makeActiveSvc(t, e, "nginx")
	makeActiveSvc(t, e, "sing-box")
	if err := os.WriteFile(e.ufwStatus, []byte("Status: active\nDefault: deny (incoming)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}

	out, err := runPort80Script(t, port80ReleasePath())
	if err != nil {
		t.Fatalf("release_80.sh 失败: %v\n%s", err, out)
	}
	svcs := readPort80Services()
	if len(svcs) != 2 || svcs[0] != "nginx" || svcs[1] != "sing-box" {
		t.Fatalf("应记录 nginx 和 sing-box 两个服务，实际 %v\n输出: %s", svcs, out)
	}
	if st := readTestFileString(t, port80FirewallStatePath()); strings.TrimSpace(st) != "ufw" {
		t.Errorf("应记录临时放行 ufw，实际 %q", st)
	}
	if pathExists(svcFile(e, "nginx")) || pathExists(svcFile(e, "sing-box")) {
		t.Error("release 后原服务应已停止")
	}
	calls := e.calls(t)
	if countContaining(calls, "systemctl stop nginx") != 1 || countContaining(calls, "systemctl stop sing-box") != 1 {
		t.Errorf("应优雅停止 nginx 与 sing-box，实际调用: %v", calls)
	}
	if countContaining(calls, "ufw allow 80/tcp") != 1 {
		t.Errorf("ufw 应临时放行 80/tcp，实际调用: %v", calls)
	}

	// 第二次 release（模拟 acme.sh pre-hook）：不能覆盖已有服务记录，也不能重复放行
	if _, err := runPort80Script(t, port80ReleasePath()); err != nil {
		t.Fatal(err)
	}
	svcs = readPort80Services()
	if len(svcs) != 2 {
		t.Errorf("第二次 release 不应丢失已记录的服务，实际 %v", svcs)
	}
	calls = e.calls(t)
	if countContaining(calls, "ufw allow 80/tcp") != 1 {
		t.Errorf("第二次 release 不应重复放行 ufw，实际调用: %v", calls)
	}

	out, err = runPort80Script(t, port80RestorePath())
	if err != nil {
		t.Fatalf("restore_80.sh 失败: %v\n%s", err, out)
	}
	if !pathExists(svcFile(e, "nginx")) || !pathExists(svcFile(e, "sing-box")) {
		t.Errorf("restore 后原服务应已恢复，输出: %s", out)
	}
	calls = e.calls(t)
	if countContaining(calls, "systemctl start nginx") != 1 || countContaining(calls, "systemctl start sing-box") != 1 {
		t.Errorf("restore 应拉起 nginx 与 sing-box，实际调用: %v", calls)
	}
	if countContaining(calls, "ufw delete allow 80/tcp") != 1 {
		t.Errorf("restore 应撤回 ufw 临时放行 80/tcp，实际调用: %v", calls)
	}
	if indexContaining(calls, "ufw allow 80/tcp") > indexContaining(calls, "ufw delete allow 80/tcp") {
		t.Error("ufw 放行应发生在撤回之前")
	}
	for _, p := range []string{port80ServicesStatePath(), port80FirewallStatePath(), port80LegacyStatePath()} {
		if pathExists(p) {
			t.Errorf("restore 成功后状态文件应清理: %s", p)
		}
	}

	// 再次 restore：幂等 no-op，不重复启动、不重复删规则
	before := len(e.calls(t))
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatalf("第二次 restore 应直接成功: %v", err)
	}
	if len(e.calls(t)) != before {
		t.Errorf("第二次 restore 不该再调用系统命令: %v", e.calls(t)[before:])
	}
}

func TestPort80ScriptUFWAlreadyAllowedNotRevoked(t *testing.T) {
	e := setupFakePort80Env(t)
	if err := os.WriteFile(e.ufwStatus, []byte("Status: active\n\nTo Action From\n-- ------ ----\n80/tcp ALLOW IN Anywhere\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}
	out, err := runPort80Script(t, port80ReleasePath())
	if err != nil {
		t.Fatalf("release 失败: %v\n%s", err, out)
	}
	calls := e.calls(t)
	if countContaining(calls, "ufw allow 80/tcp") != 0 {
		t.Errorf("80 端口原本已放行时不应再放行: %v", calls)
	}
	if pathExists(port80FirewallStatePath()) {
		t.Error("原本已放行时不应记录临时放行状态")
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatalf("restore 失败: %v", err)
	}
	calls = e.calls(t)
	if countContaining(calls, "ufw delete allow 80/tcp") != 0 {
		t.Errorf("原本已放行时 restore 不应撤回: %v", calls)
	}
}

func TestPort80ScriptFirewalldTempOpenAndRestore(t *testing.T) {
	e := setupFakePort80Env(t)
	if err := os.WriteFile(e.fwdState, []byte("running\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}
	out, err := runPort80Script(t, port80ReleasePath())
	if err != nil {
		t.Fatalf("release 失败: %v\n%s", err, out)
	}
	calls := e.calls(t)
	if countContaining(calls, "firewall-cmd --add-port=80/tcp") != 1 {
		t.Errorf("firewalld 运行且未放行 80 时应临时放行，实际: %v", calls)
	}
	if st := strings.TrimSpace(readTestFileString(t, port80FirewallStatePath())); st != "firewalld" {
		t.Errorf("应记录 firewalld，实际 %q", st)
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatalf("restore 失败: %v", err)
	}
	calls = e.calls(t)
	if countContaining(calls, "firewall-cmd --remove-port=80/tcp") != 1 {
		t.Errorf("restore 应撤回 firewalld 临时放行，实际: %v", calls)
	}
	if pathExists(port80FirewallStatePath()) {
		t.Error("restore 后应清理防火墙状态文件")
	}

	// 原本已放行（query-port 返回 0）时不加也不撤
	_ = os.WriteFile(e.fwdQuery, []byte("0\n"), 0644)
	_ = os.Remove(e.callLog)
	_ = os.WriteFile(e.callLog, nil, 0644)
	if _, err := runPort80Script(t, port80ReleasePath()); err != nil {
		t.Fatal(err)
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatal(err)
	}
	calls = e.calls(t)
	if countContaining(calls, "firewall-cmd --add-port=80/tcp") != 0 || countContaining(calls, "firewall-cmd --remove-port=80/tcp") != 0 {
		t.Errorf("80 已放行时 firewalld 不应加也不应撤: %v", calls)
	}
}

func TestPort80ScriptNFTTempOpenAndRestore(t *testing.T) {
	e := setupFakePort80Env(t)
	if err := os.WriteFile(e.nftInput, []byte("table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n  }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.nftChain, []byte("table inet filter {\n  chain script_input {\n    tcp dport 443 accept\n  }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.nftChainA, []byte("table inet filter {\n  chain script_input {\n    tcp dport 443 accept\n    tcp dport 80 accept comment \"FanoutTemp80\" # handle 7\n  }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}
	out, err := runPort80Script(t, port80ReleasePath())
	if err != nil {
		t.Fatalf("release 失败: %v\n%s", err, out)
	}
	calls := e.calls(t)
	if countContaining(calls, "nft add rule inet filter script_input tcp dport 80 accept comment FanoutTemp80") != 1 {
		t.Errorf("nft 防火墙应临时放行 80，实际: %v", calls)
	}
	if st := strings.TrimSpace(readTestFileString(t, port80FirewallStatePath())); st != "nft" {
		t.Errorf("应记录 nft，实际 %q", st)
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatalf("restore 失败: %v", err)
	}
	calls = e.calls(t)
	if countContaining(calls, "nft delete rule inet filter script_input handle 7") != 1 {
		t.Errorf("restore 应按 handle 删除 nft 临时规则，实际: %v", calls)
	}
	if pathExists(port80FirewallStatePath()) {
		t.Error("restore 后应清理防火墙状态文件")
	}
}

func TestPort80ScriptIPTablesTempOpenAndRestore(t *testing.T) {
	e := setupFakePort80Env(t)
	if err := os.WriteFile(e.iptRules, []byte("-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}
	out, err := runPort80Script(t, port80ReleasePath())
	if err != nil {
		t.Fatalf("release 失败: %v\n%s", err, out)
	}
	calls := e.calls(t)
	if countContaining(calls, "iptables -I INPUT 1 -p tcp --dport 80 -j ACCEPT") != 1 {
		t.Errorf("iptables 过滤且未放行 80 时应临时插入 ACCEPT，实际: %v", calls)
	}
	if st := strings.TrimSpace(readTestFileString(t, port80FirewallStatePath())); st != "iptables" {
		t.Errorf("应记录 iptables，实际 %q", st)
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatalf("restore 失败: %v", err)
	}
	calls = e.calls(t)
	if countContaining(calls, "iptables -D INPUT -p tcp --dport 80 -j ACCEPT") != 1 {
		t.Errorf("restore 应删除 iptables 临时规则，实际: %v", calls)
	}

	// 原本已放行（-C 返回 0）：不加也不撤
	_ = os.WriteFile(e.iptCheck, []byte("0\n"), 0644)
	_ = os.WriteFile(e.callLog, nil, 0644)
	if _, err := runPort80Script(t, port80ReleasePath()); err != nil {
		t.Fatal(err)
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatal(err)
	}
	calls = e.calls(t)
	if countContaining(calls, "iptables -I INPUT 1") != 0 || countContaining(calls, "iptables -D INPUT") != 0 {
		t.Errorf("80 原本已放行时 iptables 不应加也不应撤: %v", calls)
	}
}

func TestPort80ScriptOpenRC(t *testing.T) {
	e := setupFakePort80Env(t)
	// 模拟 OpenRC 系统：没有 systemctl，只有 rc-service
	if err := os.Remove(filepath.Join(e.binDir, "systemctl")); err != nil {
		t.Fatal(err)
	}
	pid := unusedHighPID(t)
	applyFakeSS(t, e, fmt.Sprintf("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=%d,fd=6))\n", pid))
	if err := os.WriteFile(filepath.Join(e.rcDir, "nginx"), []byte("1"), 0644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}
	out, err := runPort80Script(t, port80ReleasePath())
	if err != nil {
		t.Fatalf("OpenRC release 失败: %v\n%s", err, out)
	}
	calls := e.calls(t)
	if countContaining(calls, "rc-service nginx stop") != 1 {
		t.Errorf("OpenRC 应通过 rc-service 停止 nginx，实际: %v", calls)
	}
	if len(readPort80Services()) != 1 || readPort80Services()[0] != "nginx" {
		t.Errorf("应记录服务 nginx，实际 %v", readPort80Services())
	}
	if _, err := runPort80Script(t, port80RestorePath()); err != nil {
		t.Fatalf("OpenRC restore 失败: %v", err)
	}
	calls = e.calls(t)
	if countContaining(calls, "rc-service nginx start") != 1 {
		t.Errorf("OpenRC restore 应通过 rc-service 启动 nginx，实际: %v", calls)
	}
	if !pathExists(filepath.Join(e.rcDir, "nginx")) {
		t.Error("OpenRC 服务应恢复运行")
	}
}

func TestPort80ScriptRestoreFailureNotSilent(t *testing.T) {
	e := setupFakePort80Env(t)
	pid := unusedHighPID(t)
	applyFakeSS(t, e, fmt.Sprintf("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=%d,fd=6))\n", pid))
	makeActiveSvc(t, e, "nginx")
	var log strings.Builder
	if err := writePort80Scripts(&log); err != nil {
		t.Fatal(err)
	}
	if _, err := runPort80Script(t, port80ReleasePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.startFail, []byte("nginx\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out, err := runPort80Script(t, port80RestorePath())
	if err == nil {
		t.Fatalf("服务起不来时 restore 应返回非 0，输出: %s", out)
	}
	if !strings.Contains(out, "未能恢复运行") {
		t.Errorf("restore 失败应写 stderr 提示，实际: %s", out)
	}
	if !pathExists(port80ServicesStatePath()) {
		t.Error("恢复失败时应保留待恢复服务名单，方便再次恢复")
	}
	if pathExists(port80FirewallStatePath()) {
		t.Error("即使服务恢复失败，临时防火墙规则也应已撤回")
	}
}

func TestRestorePort80AndVerifyReportsFailure(t *testing.T) {
	_, fake := setupPanel(t)
	setupFakePort80Env(t)
	fake.fail = []string{"systemctl is-active", "systemctl start", "rc-service"}
	var log strings.Builder
	err := restorePort80AndVerify([]string{"nginx"}, &log)
	if err == nil || !strings.Contains(err.Error(), "未能恢复运行") || !strings.Contains(err.Error(), "nginx") {
		t.Fatalf("服务恢复失败必须报错，实际 err=%v log=%s", err, log.String())
	}
	if !strings.Contains(log.String(), "未能恢复运行") {
		t.Errorf("日志也要写明恢复失败: %s", log.String())
	}
}

// ---- acme 续期失败 / 超时也要触发恢复 ----

func writeFakeAcmeCustom(t *testing.T, lp panelLayout, scriptBody string) string {
	t.Helper()
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(home, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lp.AcmeSh, []byte("#!/bin/bash\n"+scriptBody), 0755); err != nil {
		t.Fatal(err)
	}
	return lp.AcmeSh
}

func setupRenewFail80(t *testing.T) (panelLayout, *fakePort80Env, string) {
	t.Helper()
	lp, _ := setupPanel(t)
	env := setupFakePort80Env(t)
	domain := "80fail.example.com"
	certPEM, keyPEM := makeCAIssuedCertOrg(t, domain, "YE2", "Let's Encrypt")
	dir := writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	writeAcmeConfFor(t, lp, domain, true, "Le_Domain='"+domain+"'\nLe_Webroot='no'\nLe_HTTPPort='80'\n")
	home := filepath.Dir(lp.AcmeSh)
	writeFakeAcmeCustom(t, lp, `
echo "$@" >> "`+filepath.Join(home, "acme.log")+`"
echo "CF_Token=$CF_Token CF_Key=$CF_Key CF_Email=$CF_Email" >> "`+filepath.Join(home, "acme-env.log")+`"
if [ "$1" = "--renew" ]; then
  echo "renew-failed" >&2
  exit 1
fi
exit 0
`)
	pid := unusedHighPID(t)
	applyFakeSS(t, env, fmt.Sprintf("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=%d,fd=6))\n", pid))
	makeActiveSvc(t, env, "nginx")
	if err := os.WriteFile(env.ufwStatus, []byte("Status: active\nDefault: deny (incoming)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	return lp, env, dir
}

func TestRenew80FailureStillRestoresServiceAndFirewall(t *testing.T) {
	_, env, dir := setupRenewFail80(t)
	beforeCert, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	_, logs, _, err := renewCert("80fail.example.com", "")
	if err == nil || !strings.Contains(err.Error(), "acme.sh 续期失败") {
		t.Fatalf("acme.sh 失败时续期应报错，实际 err=%v\n日志: %s", err, logs)
	}
	if !strings.Contains(err.Error(), "续期失败") {
		t.Errorf("错误里应保留 acme.sh 失败信息: %v", err)
	}
	// 恢复逻辑：原服务被停掉后必须重新拉起，临时防火墙规则必须撤回
	if !pathExists(svcFile(env, "nginx")) {
		t.Errorf("续期失败后原 nginx 服务应已恢复运行，日志: %s", logs)
	}
	calls := env.calls(t)
	if countContaining(calls, "systemctl stop nginx") != 1 {
		t.Errorf("续期前应停止占用 80 的 nginx，实际调用: %v", calls)
	}
	if countContaining(calls, "systemctl start nginx") < 1 {
		t.Errorf("续期失败后应拉起 nginx，实际调用: %v", calls)
	}
	if countContaining(calls, "ufw allow 80/tcp") != 1 || countContaining(calls, "ufw delete allow 80/tcp") != 1 {
		t.Errorf("应临时放行并在恢复时撤回 ufw 80/tcp，实际调用: %v", calls)
	}
	if pathExists(port80ServicesStatePath()) || pathExists(port80FirewallStatePath()) {
		t.Error("恢复完成后不应残留状态文件")
	}
	afterCert, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(beforeCert) != string(afterCert) {
		t.Error("续期失败时旧证书不能被动")
	}
	if !strings.Contains(logs, "已恢复服务 nginx") || !strings.Contains(logs, "已撤回 ufw") {
		t.Errorf("日志应记录恢复服务与撤回防火墙: %s", logs)
	}
}

func TestRenew80TimeoutStillRestoresService(t *testing.T) {
	lp, _ := setupPanel(t)
	env := setupFakePort80Env(t)
	domain := "80timeout.example.com"
	certPEM, keyPEM := makeCAIssuedCertOrg(t, domain, "YE2", "Let's Encrypt")
	writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	writeAcmeConfFor(t, lp, domain, true, "Le_Domain='"+domain+"'\nLe_Webroot='no'\nLe_HTTPPort='80'\n")
	home := filepath.Dir(lp.AcmeSh)
	writeFakeAcmeCustom(t, lp, `
echo "$@" >> "`+filepath.Join(home, "acme.log")+`"
if [ "$1" = "--renew" ]; then
  exec sleep 30
fi
exit 0
`)
	pid := unusedHighPID(t)
	applyFakeSS(t, env, fmt.Sprintf("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=%d,fd=6))\n", pid))
	makeActiveSvc(t, env, "nginx")
	oldTimeout := acmeRenewTimeout
	acmeRenewTimeout = 300 * time.Millisecond
	t.Cleanup(func() { acmeRenewTimeout = oldTimeout })

	_, logs, _, err := renewCert(domain, "")
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Fatalf("超时应报错，实际 err=%v\n日志: %s", err, logs)
	}
	if !pathExists(svcFile(env, "nginx")) {
		t.Errorf("超时后原 nginx 服务应已恢复，日志: %s", logs)
	}
	calls := env.calls(t)
	if countContaining(calls, "systemctl start nginx") < 1 {
		t.Errorf("超时后应拉起 nginx，实际调用: %v", calls)
	}
	if pathExists(port80ServicesStatePath()) || pathExists(port80FirewallStatePath()) {
		t.Error("超时恢复后不应残留状态文件")
	}
}

// ---- 申请 IP 证书也走新钩子/防火墙/恢复流程 ----

func TestIssueIPCertUsesHardenedPort80Flow(t *testing.T) {
	lp, _ := setupPanel(t)
	env := setupFakePort80Env(t)
	ip := "203.0.113.88"
	pid := unusedHighPID(t)
	applyFakeSS(t, env, fmt.Sprintf("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=%d,fd=6))\n", pid))
	makeActiveSvc(t, env, "nginx")
	if err := os.WriteFile(env.ufwStatus, []byte("Status: active\nDefault: deny (incoming)\n"), 0644); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCertOrg(t, ip, "YE2", "Let's Encrypt")
	writeFakeAcme(t, lp, newCert, newKey)
	home := filepath.Dir(lp.AcmeSh)

	item, logs, err := issueCert(nil, certIssueSpec{Mode: "ip", IP: ip})
	if err != nil {
		t.Fatalf("IP 证书申请失败: %v\n日志: %s", err, logs)
	}
	if item == nil || item.Domain != ip {
		t.Fatalf("申请结果不对: %+v", item)
	}
	acmeLog := readTestFileString(t, filepath.Join(home, "acme.log"))
	rel, res := port80ReleasePath(), port80RestorePath()
	if !strings.Contains(acmeLog, "--issue -d "+ip+" --standalone --httpport 80") {
		t.Errorf("IP 申请应走 standalone 80 端口: %s", acmeLog)
	}
	if !strings.Contains(acmeLog, "--pre-hook "+rel) || !strings.Contains(acmeLog, "--post-hook "+res) {
		t.Errorf("IP 申请应传新的 release_80/restore_80 钩子: %s", acmeLog)
	}
	if strings.Contains(acmeLog, "--dns dns_cf") {
		t.Errorf("IP 申请不能带 --dns dns_cf: %s", acmeLog)
	}
	if !pathExists(svcFile(env, "nginx")) {
		t.Errorf("申请结束后原 nginx 应已恢复，日志: %s", logs)
	}
	calls := env.calls(t)
	if countContaining(calls, "systemctl stop nginx") != 1 || countContaining(calls, "systemctl start nginx") < 1 {
		t.Errorf("申请前后应停/起 nginx，实际调用: %v", calls)
	}
	if countContaining(calls, "ufw allow 80/tcp") != 1 || countContaining(calls, "ufw delete allow 80/tcp") != 1 {
		t.Errorf("IP 申请应临时放行并撤回 ufw 80/tcp，实际调用: %v", calls)
	}
	if pathExists(port80ServicesStatePath()) || pathExists(port80FirewallStatePath()) {
		t.Error("申请完成后不应残留 80 端口状态")
	}
}

// ---- sb.sh 内嵌脚本与 Go 常量保持一致，且不再是 exit 0 的空恢复 ----

func TestSbShHardenedPort80ScriptsMatchGo(t *testing.T) {
	orig := readMainScript(t)
	extractAll := func(marker string) []string {
		var out []string
		sep := "<<'" + marker + "'\n"
		pos := 0
		for {
			i := strings.Index(orig[pos:], sep)
			if i < 0 {
				break
			}
			start := pos + i + len(sep)
			relEnd := strings.Index(orig[start:], "\n"+marker)
			if relEnd < 0 {
				t.Fatalf("sb.sh 里 %s heredoc 没有结束标记", marker)
			}
			out = append(out, orig[start:start+relEnd])
			pos = start + relEnd + 1 + len(marker)
		}
		return out
	}
	rels := extractAll("FANOUT_RELEASE_80_EOF")
	ress := extractAll("FANOUT_RESTORE_80_EOF")
	if len(rels) != 2 || len(ress) != 2 {
		t.Fatalf("sb.sh 的 IP 证书与域名 80 端口流程都应嵌入新脚本，实际 release=%d restore=%d", len(rels), len(ress))
	}
	for i, r := range rels {
		if r+"\n" != release80Script {
			t.Errorf("sb.sh 第 %d 份 release_80.sh 与 cert_port80.go 里的不一致", i+1)
		}
	}
	for i, r := range ress {
		if r+"\n" != restore80Script {
			t.Errorf("sb.sh 第 %d 份 restore_80.sh 与 cert_port80.go 里的不一致", i+1)
		}
	}
	if strings.Contains(orig, "#!/bin/bash\nexit 0") {
		t.Error("sb.sh 里不应再有 exit 0 的空 restore_80.sh")
	}
	for _, s := range []string{"local release_80=\"/root/release_80.sh\"", "local restore_80=\"/root/restore_80.sh\"", "--pre-hook \"$release_80\""} {
		if !strings.Contains(orig, s) {
			t.Errorf("sb.sh 缺少: %s", s)
		}
	}
}
