package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// ---- 文件管理：首尾空格的文件名不被改掉 ----

func TestFileCleanPathKeepsSpaces(t *testing.T) {
	for in, want := range map[string]string{"/tmp/a ": "/tmp/a ", "/tmp/ a": "/tmp/ a", "/tmp/x/../ b ": "/tmp/ b "} {
		got, err := fileCleanPath(in)
		if err != nil || got != want {
			t.Fatalf("%q → %q %v，应为 %q", in, got, err, want)
		}
	}
	if _, err := fileCleanPath(" /tmp/a"); err == nil {
		t.Fatal("前导空格不是绝对路径，应拒绝")
	}
	if n, err := fileBaseName(" a "); err != nil || n != " a " {
		t.Fatalf("文件名空格被改: %q %v", n, err)
	}
	if _, err := fileBaseName("   "); err == nil {
		t.Fatal("全空格应拒绝")
	}
	dir := t.TempDir()
	for _, n := range []string{"a", "a ", " a"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0644); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := fileCleanPath(dir + "/a ")
	if err := fileDelete(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a")); err != nil {
		t.Fatal("删「a 」却删了「a」")
	}
	if _, err := os.Stat(filepath.Join(dir, "a ")); !os.IsNotExist(err) {
		t.Fatal("「a 」没删掉")
	}
	from, _ := fileCleanPath(dir + "/ a")
	to, _ := fileCleanPath(dir + "/b ")
	if err := fileRename(from, to); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "b ")); string(b) != " a" {
		t.Fatal("改名带空格不对")
	}
}

// ---- 防火墙：fanout 自用端口 ----

func TestFwListenPorts(t *testing.T) {
	out := `LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1,fd=6))
LISTEN 0 4096 [::]:80 [::]:* users:(("nginx",pid=1,fd=7))
LISTEN 0 4096 127.0.0.1:8899 0.0.0.0:* users:(("fanout",pid=2,fd=3))
LISTEN 0 4096 *:34567 *:* users:(("fanout",pid=3,fd=3))
LISTEN 0 4096 [::1]:9000 [::]:* users:(("fanout",pid=2,fd=4))
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=4,fd=3))
LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("sing-box",pid=5,fd=3))`
	got := fwListenPorts(out, map[string]bool{"fanout": true, "nginx": true})
	if len(got) != 3 || got[0] != 80 || got[1] != 443 || got[2] != 34567 {
		t.Fatalf("自用端口: %v", got)
	}
	if e := fwKeepEnv([]int{22, 443}); len(e) != 1 || e[0] != "FW_KEEP=22 443" {
		t.Fatalf("env: %v", e)
	}
}

func TestFwKeepPassedToOnCleanRestart(t *testing.T) {
	old, oldKeep, oldAvail := fwRun, fwKeepPorts, cmdAvailable
	t.Cleanup(func() { fwRun, fwKeepPorts, cmdAvailable = old, oldKeep, oldAvail })
	cmdAvailable = func(string) bool { return true }
	fwKeepPorts = func() []int { return []int{22, 34567} }
	got := map[string][]string{}
	fwRun = func(fn string, env []string, withPM bool) (string, error) {
		got[fn] = env
		return "完成", nil
	}
	for _, a := range []string{"on", "clean", "restart"} {
		if _, err := fwDo(fwMgrReq{Action: a}); err != nil {
			t.Fatal(err)
		}
	}
	for _, fn := range []string{"check_rule_files\nfw_intercept_on", "check_rule_files\nfw_clean", "check_rule_files\nfw_restart"} {
		if e := got[fn]; len(e) != 1 || e[0] != "FW_KEEP=22 34567" {
			t.Fatalf("%s 没带自用端口: %v", fn, e)
		}
	}
	if _, err := fwDo(fwMgrReq{Action: "ssh_key"}); err == nil {
		t.Fatal("旧的覆盖式 ssh_key 动作应已移除")
	}
}

// 用假 nft 跑真 bash：开启拦截放行 agent 端口，清理跳过自用端口
func TestFwKeepRealBash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("没有 bash")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "nft.log")
	// 假 nft：list chain 返回预置内容，其它命令记日志
	fake := `#!/bin/bash
echo "$*" >> ` + log + `
case "$*" in
  "-a list chain inet filter script_input") echo '  tcp dport 34567 accept comment "Fanout_Keep" # handle 7'; echo '  tcp dport 5555 accept comment "ScriptManaged" # handle 8' ;;
  "-a list chain inet filter script_blocked") echo '  tcp dport 34567 drop # handle 9' ;;
  "list chain inet filter script_input") echo '  tcp dport 34567 accept comment "Fanout_Keep"' ;;
  "-a -nn list ruleset") printf '%s\n' 'table inet filter {' '  chain script_input {' '    tcp dport 34567 accept comment "Fanout_Keep" # handle 7' '    tcp dport 5555 accept comment "ScriptManaged" # handle 8' '  }' '}' ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(fake), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ss"), []byte("#!/bin/bash\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	script := "export PATH=" + dir + ":$PATH\nred(){ echo \"$1\"; }\ngreen(){ echo \"$1\"; }\nyellow(){ echo \"$1\"; }\nsave_nft_rules(){ :; }\n" +
		fwActions + "\nFW_KEEP='34567'\nfw_keep_allow\nfw_keep_check && echo CHECK_OK\nfw_clean\n"
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	b, _ := os.ReadFile(log)
	l := string(b)
	for _, want := range []string{
		"delete rule inet filter script_input handle 7",        // 先删旧的 Fanout_Keep
		"delete rule inet filter script_blocked handle 9",      // 清掉同端口 drop
		`insert rule inet filter script_input tcp dport 34567`, // 重新放行
		"delete rule inet filter script_input handle 8",        // 没在跑的普通端口照常清理
	} {
		if !strings.Contains(l, want) {
			t.Fatalf("缺 %q:\n%s", want, l)
		}
	}
	if !strings.Contains(string(out), "CHECK_OK") {
		t.Fatalf("检查应通过: %s", out)
	}
	if strings.Count(l, "delete rule inet filter script_input handle 7") != 1 {
		t.Fatalf("清理不应删自用端口:\n%s", l)
	}
}

func TestFwStatusNotBlockedByAction(t *testing.T) {
	old, oldKeep := fwRun, fwKeepPorts
	t.Cleanup(func() { fwRun, fwKeepPorts = old, oldKeep })
	fwKeepPorts = func() []int { return []int{22} }
	fwRun = func(fn string, env []string, withPM bool) (string, error) { return "nft=1\nstatus=运行中", nil }
	fwMgrMu.Lock()
	fwBusy.Store(true)
	done := make(chan string, 1)
	go func() {
		rec := httptest.NewRecorder()
		handleFwMgr(rec, httptest.NewRequest(http.MethodGet, "/api/fwmgr", nil))
		done <- rec.Body.String()
	}()
	body := <-done
	fwBusy.Store(false)
	fwMgrMu.Unlock()
	if !strings.Contains(body, `"busy":true`) || !strings.Contains(body, `"keep":[22]`) {
		t.Fatalf("状态: %s", body)
	}
}

// ---- 密钥登录 ----

func TestGenSSHKeyAndAuthKeys(t *testing.T) {
	pub, priv, fp, err := genSSHKey("fanout-test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || !strings.HasSuffix(pub, " fanout-test") || !strings.Contains(priv, "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("格式: %s", pub)
	}
	if kg, err := exec.LookPath("ssh-keygen"); err == nil {
		dir := t.TempDir()
		kp := filepath.Join(dir, "k")
		_ = os.WriteFile(kp, []byte(priv), 0600)
		out, err := exec.Command(kg, "-y", "-f", kp).CombinedOutput()
		if err != nil || !strings.HasPrefix(string(out), strings.Join(strings.Fields(pub)[:2], " ")) {
			t.Fatalf("ssh-keygen 读私钥: %v %s", err, out)
		}
		out, _ = exec.Command(kg, "-lf", kp).CombinedOutput()
		if !strings.Contains(string(out), fp) {
			t.Fatalf("指纹不一致: %s vs %s", out, fp)
		}
	}

	old := sshAuthKeysPath
	t.Cleanup(func() { sshAuthKeysPath = old })
	sshAuthKeysPath = filepath.Join(t.TempDir(), ".ssh", "authorized_keys")
	pub2, _, fp2, _ := genSSHKey("old key")
	existing := "# 注释\ncommand=\"echo hi\",no-pty " + pub2 + "\ngarbage line"
	_ = os.MkdirAll(filepath.Dir(sshAuthKeysPath), 0700)
	_ = os.WriteFile(sshAuthKeysPath, []byte(existing), 0600)

	if got, err := sshAuthKeyAdd(pub); err != nil || got != fp {
		t.Fatalf("追加: %v", err)
	}
	if _, err := sshAuthKeyAdd(pub); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(sshAuthKeysPath)
	if !strings.HasPrefix(string(b), existing+"\n") || strings.Count(string(b), strings.Fields(pub)[1]) != 1 {
		t.Fatalf("应保留原有并去重:\n%s", b)
	}
	if fileMode(t, sshAuthKeysPath) != 0600 {
		t.Fatal("权限应 0600")
	}
	_, keys, _ := sshReadAuthKeys()
	if len(keys) != 2 || keys[0].FP != fp2 || keys[0].Comment != "old key" || keys[1].FP != fp {
		t.Fatalf("列表: %+v", keys)
	}
	if _, err := sshAuthKeyAdd("ssh-ed25519 AAAA\nssh-rsa x"); err == nil {
		t.Fatal("多行应拒绝")
	}
	if found, err := sshAuthKeyDel(fp2, true); err != nil || !found {
		t.Fatalf("删旧密钥: %v", err)
	}
	if _, err := sshAuthKeyDel(fp, true); err == nil {
		t.Fatal("密码关着不能删最后一个")
	}
	if found, err := sshAuthKeyDel(fp, false); err != nil || !found {
		t.Fatal("密码开着可以删最后一个")
	}
	b, _ = os.ReadFile(sshAuthKeysPath)
	if string(b) != "# 注释\ngarbage line\n" {
		t.Fatalf("删除后: %q", b)
	}
}

func TestSSHKeysAPILocal(t *testing.T) {
	old, oldPW, oldRun := sshAuthKeysPath, sshPasswordState, fwRun
	t.Cleanup(func() { sshAuthKeysPath, sshPasswordState, fwRun = old, oldPW, oldRun })
	sshAuthKeysPath = filepath.Join(t.TempDir(), ".ssh", "authorized_keys")
	pw := "yes"
	sshPasswordState = func() (string, string) { return pw, "yes" }
	var ran []string
	fwRun = func(fn string, env []string, withPM bool) (string, error) {
		ran = append(ran, fn)
		if fn == "fw_pw_off" {
			pw = "no"
		} else if fn == "fw_pw_on" {
			pw = "yes"
		}
		return "ok", nil
	}
	store := mustStore(t)
	mux := http.NewServeMux()
	registerServerRoutes(mux, store)
	call := func(body map[string]any) map[string]any {
		b, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/servers/sshkeys", bytes.NewReader(b)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	keys := func(out map[string]any) []any { k, _ := out["keys"].([]any); return k }
	if !panelOnlyPath("/api/servers/sshkeys") {
		t.Fatal("密钥接口只在主面板")
	}
	if out := call(map[string]any{"server": "local", "op": "password", "on": false}); out["error"] == nil {
		t.Fatal("没有密钥不能关密码")
	}
	out := call(map[string]any{"server": "local", "op": "add"})
	if len(keys(out)) != 1 {
		t.Fatalf("新增: %v", out)
	}
	k := keys(out)[0].(map[string]any)
	fp := k["fp"].(string)
	if k["saved"] != true || k["installed"] != true {
		t.Fatalf("应已保存且已安装: %v", k)
	}
	sp := sshKeyStorePath(store.dir, "local")
	if fileMode(t, sp) != 0600 {
		t.Fatal("面板存的私钥应 0600")
	}
	pv := call(map[string]any{"server": "local", "op": "priv", "fp": fp})
	if p, _ := pv["priv"].(string); !strings.Contains(p, "OPENSSH PRIVATE KEY") {
		t.Fatalf("私钥: %v", pv)
	}
	// 再加一个：两个都在
	out = call(map[string]any{"server": "local", "op": "add"})
	if len(keys(out)) != 2 {
		t.Fatalf("第二个: %v", out)
	}
	fp2 := keys(out)[1].(map[string]any)["fp"].(string)
	if out := call(map[string]any{"server": "local", "op": "password", "on": false}); out["error"] != nil || out["password"] != "no" {
		t.Fatalf("关密码: %v", out)
	}
	if out := call(map[string]any{"server": "local", "op": "del", "fp": fp}); len(keys(out)) != 1 {
		t.Fatalf("删除: %v", out)
	}
	if out := call(map[string]any{"server": "local", "op": "del", "fp": fp2}); out["error"] == nil {
		t.Fatal("密码关着不能删最后一个")
	}
	if pv := call(map[string]any{"server": "local", "op": "priv", "fp": fp}); pv["error"] == nil {
		t.Fatal("删掉的私钥不应还在面板")
	}
	// 面板存了但目标机上被手动删掉：仍列出，可删
	_ = os.WriteFile(sshAuthKeysPath, nil, 0600)
	pw = "yes"
	out = call(map[string]any{"server": "local"})
	if len(keys(out)) != 1 || keys(out)[0].(map[string]any)["installed"] != false {
		t.Fatalf("未安装的也要列出: %v", out)
	}
	if out := call(map[string]any{"server": "local", "op": "del", "fp": fp2}); out["error"] != nil || len(keys(out)) != 0 {
		t.Fatalf("删未安装: %v", out)
	}
	if _, err := os.Stat(sp); !os.IsNotExist(err) {
		t.Fatal("全删后存档文件应移除")
	}
	if out := call(map[string]any{"server": "../x"}); out["error"] == nil {
		t.Fatal("VPS id 无效应拒绝")
	}
	if strings.Join(ran, ",") != "fw_pw_off" {
		t.Fatalf("bash 调用: %v", ran)
	}
}

func TestSSHKeysAPIRemote(t *testing.T) {
	old, oldPW := sshAuthKeysPath, sshPasswordState
	t.Cleanup(func() { sshAuthKeysPath, sshPasswordState = old, oldPW })
	sshAuthKeysPath = filepath.Join(t.TempDir(), "authorized_keys")
	sshPasswordState = func() (string, string) { return "yes", "yes" }
	api := http.NewServeMux()
	api.HandleFunc("/api/fwmgr/keys", handleFwKeys)
	adir, _, port := startTestAgent(t, api)
	store := mustStore(t)
	entR, err := store.pairWith(context.Background(), testConn(t, adir, port), "东京")
	if err != nil {
		t.Fatal(err)
	}
	id := entR.Entry.ID
	mux := http.NewServeMux()
	registerServerRoutes(mux, store)
	b, _ := json.Marshal(map[string]any{"server": id, "op": "add"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/servers/sshkeys", bytes.NewReader(b)))
	if !strings.Contains(rec.Body.String(), `"installed":true`) || !strings.Contains(rec.Body.String(), `"saved":true`) {
		t.Fatalf("子机新增: %s", rec.Body.String())
	}
	// 私钥在主面板，子机只拿到公钥
	ks, _ := loadSavedSSHKeys(store.dir, id)
	if len(ks) != 1 || !strings.Contains(ks[0].Priv, "PRIVATE KEY") {
		t.Fatalf("主面板存档: %+v", ks)
	}
	ab, _ := os.ReadFile(sshAuthKeysPath)
	if strings.Contains(string(ab), "PRIVATE") || !strings.Contains(string(ab), "ssh-ed25519 ") {
		t.Fatalf("子机 authorized_keys: %s", ab)
	}
	if _, err := os.Stat(filepath.Join(adir, "sshkeys")); !os.IsNotExist(err) {
		t.Fatal("子机不应存私钥")
	}
}
