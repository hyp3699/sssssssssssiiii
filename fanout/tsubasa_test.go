package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tsubasaTestLatest 是假官方最新版（setupTsubasa 重置为钉版本，
// 更新测试改它模拟有新版）。
var tsubasaTestLatest string

// tsubasa 假 release 包：含 tsubasa-tun（+ 不该被装的 tsubasa-server）。
func tsubasaFakeTarball(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"tsubasa-tun":    "#!/bin/sh\necho fake tsubasa-tun\n",
		"tsubasa-server": "#!/bin/sh\necho should not install\n",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// setupTsubasa 准备 tsubasa 测试：假 nft 链 + 假 systemctl + httptest 假包。
// mode: ok（校验对得上）/ badsum（校验对不上）/ notfound（下载 404）。
func setupTsubasa(t *testing.T, mode string) (panelLayout, *fakeExec) {
	t.Helper()
	lp, fake := setupFwTest(t, "", "")
	fake.out["uname -m"] = "x86_64\n"
	fake.out["systemctl is-active "+tsubasaUnit] = "active\n"
	fake.out[filepath.Join(lp.TsubasaDir, "tsubasa-tun")+" -h"] = "Usage: -listen -tcp-listen -multi -fec -obfs -streams\n"
	// 更新流程探测暂存新程序（.new）的 -h，默认同样支持 tcp-listen
	fake.out[filepath.Join(lp.TsubasaDir, "tsubasa-tun.new")+" -h"] = "Usage: -listen -tcp-listen -multi -fec -obfs -streams\n"
	fake.out["journalctl -u "+tsubasaUnit] = "fake journal line\n"

	tarball := tsubasaFakeTarball(t)
	sum := sha256.Sum256(tarball)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "notfound" {
			http.NotFound(w, r)
			return
		}
		base := filepath.Base(r.URL.Path)
		switch {
		case r.URL.Path == "/latest":
			// 官方 releases/latest 跳转形态
			w.Header().Set("Location", "/releases/tag/v"+tsubasaTestLatest)
			w.WriteHeader(http.StatusFound)
		case strings.HasPrefix(base, "tsubasa-") && strings.HasSuffix(base, "-linux-amd64.tar.gz"):
			_, _ = w.Write(tarball)
		case strings.HasPrefix(base, "SHA256SUMS-"):
			asset := "tsubasa-" + strings.TrimPrefix(base, "SHA256SUMS-") + "-linux-amd64.tar.gz"
			sums := hex.EncodeToString(sum[:]) + "  " + asset + "\n"
			if mode == "badsum" {
				sums = strings.Repeat("0", 64) + "  " + asset + "\n"
			}
			_, _ = w.Write([]byte(sums))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	oldRoot, oldLatest, oldWait, oldInUse, oldHas, oldStepWait := tsubasaReleaseRoot, tsubasaLatestURL, tsubasaStartWait, tsubasaPortInUse, hasCmd, chronyStepWait
	tsubasaReleaseRoot = srv.URL
	tsubasaLatestURL = srv.URL + "/latest"
	tsubasaTestLatest = tsubasaVersion
	tsubasaStartWait = 0
	chronyStepWait = 0
	tsubasaPortInUse = func(int, string) bool { return false }
	hasCmd = func(string) bool { return true }
	t.Cleanup(func() {
		tsubasaReleaseRoot, tsubasaLatestURL, tsubasaStartWait, tsubasaPortInUse, hasCmd, chronyStepWait = oldRoot, oldLatest, oldWait, oldInUse, oldHas, oldStepWait
	})
	return lp, fake
}

func TestTsubasaAddFlow(t *testing.T) {
	lp, fake := setupTsubasa(t, "ok")
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodPost, "/api/tsubasa/add", `{"port":20000}`)
	node, _ := out["node"].(map[string]any)
	if node == nil {
		t.Fatalf("添加应返回节点: %v", out)
	}
	if node["port"] != float64(20000) || node["port_end"] != float64(20007) ||
		node["version"] != tsubasaVersion || node["latest_version"] != tsubasaVersion ||
		node["outdated"] != false || node["active"] != true || node["tcp_listen"] != true {
		t.Errorf("节点卡数据不对: %v", node)
	}
	link, _ := node["link"].(string)
	if !strings.HasPrefix(link, "tsubasa://") ||
		!strings.HasSuffix(link, "@203.0.113.9:20000?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa") {
		t.Errorf("链接格式不对: %s", link)
	}
	// 状态落盘 0600，密码 32 位，链接里的密码与状态一致
	st, err := loadTsubasaState()
	if err != nil || st == nil {
		t.Fatalf("状态应落盘: %v %v", st, err)
	}
	if len(st.Password) != 32 {
		t.Errorf("密码应 32 位，实际 %d", len(st.Password))
	}
	if !strings.Contains(link, "tsubasa://"+st.Password+"@") {
		t.Errorf("链接密码与状态不一致: %s", link)
	}
	if fi, err := os.Stat(tsubasaStatePath()); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("状态文件应 0600: %v %v", fi, err)
	}
	if fi, err := os.Stat(tsubasaEnvPath()); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("环境文件应 0600: %v %v", fi, err)
	}
	env, _ := os.ReadFile(tsubasaEnvPath())
	if string(env) != "TSUBASA_PASSWORD="+st.Password+"\n" {
		t.Errorf("环境文件不对: %q", env)
	}
	// 只装 tsubasa-tun，不装包里其它程序
	if !pathExists(tsubasaBinPath()) {
		t.Error("tsubasa-tun 应已安装")
	}
	if pathExists(filepath.Join(lp.TsubasaDir, "tsubasa-server")) {
		t.Error("不该安装 tsubasa-server")
	}
	// 单元内容：命令口径逐字、root 运行不假装降权
	unit, _ := os.ReadFile(tsubasaUnitPath())
	wantExec := "ExecStart=" + tsubasaBinPath() +
		" -mode server -listen :20000-20007 -tun-addr 10.9.0.1/24,fd09::1/64 -gateway -tcp-listen :20000 -multi -fec -obfs -streams"
	if !strings.Contains(string(unit), wantExec) {
		t.Errorf("单元 ExecStart 不对:\n%s", unit)
	}
	if strings.Contains(string(unit), "NoNewPrivileges") || strings.Contains(string(unit), "\nUser=") {
		t.Errorf("单元不该降权/NoNewPrivileges（挡 TUN/NAT）:\n%s", unit)
	}
	if !strings.Contains(string(unit), "EnvironmentFile="+tsubasaEnvPath()) {
		t.Errorf("单元应引用环境文件:\n%s", unit)
	}
	// systemctl 与端口放行调用
	for _, want := range []string{
		"systemctl daemon-reload",
		"systemctl enable --now " + tsubasaUnit,
		"nft add rule inet filter script_input tcp dport 20000 accept",
	} {
		if !fake.has(want) {
			t.Errorf("缺少调用 %q，实际: %v", want, fake.calls)
		}
	}
	for p := 20000; p <= 20007; p++ {
		if !fake.has(fmt.Sprintf("nft add rule inet filter script_input udp dport %d accept", p)) {
			t.Errorf("UDP %d 应放行，实际: %v", p, fake.calls)
		}
	}
	if len(st.Opened) != 9 {
		t.Errorf("opened 应记 9 条（UDP 段 8 + TCP 1），实际 %v", st.Opened)
	}
	// GET 能读回
	_, got := callAPI(t, mux, http.MethodGet, "/api/tsubasa", "")
	if got["node"] == nil {
		t.Errorf("GET 应返回节点: %v", got)
	}
	_ = lp
}

func TestTsubasaViewOutdatedHint(t *testing.T) {
	setupPanel(t)
	st := &tsubasaState{Port: 20000, Password: "abcXYZ123", Version: "313.43"}
	v := tsubasaView(st)
	if v["outdated"] != true || v["latest_version"] != tsubasaVersion {
		t.Errorf("旧版节点应标 outdated 并带最新版本: %v", v)
	}
	st.Version = tsubasaVersion
	if v := tsubasaView(st); v["outdated"] != false {
		t.Errorf("当前版本不该标 outdated: %v", v)
	}
	st.Version = ""
	if v := tsubasaView(st); v["outdated"] != false {
		t.Errorf("缺版本号不该标 outdated: %v", v)
	}
}

func TestTsubasaLinkExact(t *testing.T) {
	setupPanel(t) // 公网 IP 覆盖为 203.0.113.9
	st := &tsubasaState{Port: 20000, Password: "abcXYZ123"}
	want := "tsubasa://abcXYZ123@203.0.113.9:20000?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa"
	if got := tsubasaLink(st); got != want {
		t.Errorf("链接逐字不对:\n got %s\nwant %s", got, want)
	}
	// 密码含特殊字符要 urlencode（userinfo 转义）
	st.Password = "a b@c/d"
	want = "tsubasa://a%20b%40c%2Fd@203.0.113.9:20000?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa"
	if got := tsubasaLink(st); got != want {
		t.Errorf("特殊字符密码链接不对:\n got %s\nwant %s", got, want)
	}
}

func TestTsubasaLinksV4V6NoOldTransport(t *testing.T) {
	setupPanel(t) // 公网 IPv4 覆盖为 203.0.113.9
	oldFn := hostIPv6Fn
	hostIPv6Fn = func() string { return "2001:db8::1" }
	hostIPv6Mu.Lock()
	hostIPv6At = hostIPv6At.Add(-2 * hostIPv6TTL)
	hostIPv6Mu.Unlock()
	t.Cleanup(func() {
		hostIPv6Fn = oldFn
		hostIPv6Mu.Lock()
		hostIPv6At = hostIPv6At.Add(-2 * hostIPv6TTL)
		hostIPv6Mu.Unlock()
	})
	st := &tsubasaState{Port: 20000, Password: "abcXYZ123"}
	v4, v6 := tsubasaLinks(st)
	if want := "tsubasa://abcXYZ123@203.0.113.9:20000?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa"; v4 != want {
		t.Errorf("IPv4 链接不对:\n got %s\nwant %s", v4, want)
	}
	if want := "tsubasa://abcXYZ123@[2001:db8::1]:20000?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa"; v6 != want {
		t.Errorf("IPv6 链接不对（应加方括号）:\n got %s\nwant %s", v6, want)
	}
	for _, l := range []string{v4, v6} {
		if strings.Contains(l, "transport=auto") || strings.Contains(l, "x-transport") {
			t.Errorf("链接不该带旧 transport 参数: %s", l)
		}
	}
	// 没有全局 IPv6 时 IPv6 条为空，IPv4 条照常
	hostIPv6Fn = func() string { return "" }
	hostIPv6Mu.Lock()
	hostIPv6At = hostIPv6At.Add(-2 * hostIPv6TTL)
	hostIPv6Mu.Unlock()
	if v4, v6 := tsubasaLinks(st); v4 == "" || v6 != "" {
		t.Errorf("缺 IPv6 时应只有 IPv4 条: v4=%q v6=%q", v4, v6)
	}
	view := tsubasaView(st)
	if view["link_ipv4"] == "" || view["link_ipv6"] != "" || view["link"] != view["link_ipv4"] {
		t.Errorf("view 链接字段不对: %v", view)
	}
}

func TestTsubasaSingleNodeLimit(t *testing.T) {
	setupTsubasa(t, "ok")
	if _, _, err := tsubasaAdd(20000); err != nil {
		t.Fatalf("首次添加失败: %v", err)
	}
	_, _, err := tsubasaAdd(21000)
	if err == nil || !strings.Contains(err.Error(), "最多一个") || !strings.Contains(err.Error(), "先删除") {
		t.Errorf("已有节点再添加应报错先删除，实际: %v", err)
	}
}

func TestTsubasaChecksumFailRollback(t *testing.T) {
	_, fake := setupTsubasa(t, "badsum")
	_, _, err := tsubasaAdd(20000)
	if err == nil || !strings.Contains(err.Error(), "校验失败") {
		t.Fatalf("校验对不上应报校验失败，实际: %v", err)
	}
	if pathExists(tsubasaDir()) || pathExists(tsubasaUnitPath()) {
		t.Error("校验失败回滚后不该留目录/单元残留")
	}
	if fake.has("systemctl enable") || fake.has("nft add rule") {
		t.Errorf("校验失败不该启动服务/放行端口: %v", fake.calls)
	}
}

func TestTsubasaDownloadFailRollback(t *testing.T) {
	_, fake := setupTsubasa(t, "notfound")
	_, _, err := tsubasaAdd(20000)
	if err == nil || !strings.Contains(err.Error(), "下载") || !strings.Contains(err.Error(), "失败") {
		t.Fatalf("下载 404 应报下载失败，实际: %v", err)
	}
	if pathExists(tsubasaDir()) || pathExists(tsubasaUnitPath()) {
		t.Error("下载失败回滚后不该留残留")
	}
	if fake.has("systemctl enable") {
		t.Errorf("下载失败不该启动服务: %v", fake.calls)
	}
}

func TestTsubasaStartFailRollback(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	fake.out["systemctl is-active "+tsubasaUnit] = "failed\n"
	_, _, err := tsubasaAdd(20000)
	if err == nil || !strings.Contains(err.Error(), "启动失败") {
		t.Fatalf("服务起不来应报启动失败，实际: %v", err)
	}
	if pathExists(tsubasaDir()) || pathExists(tsubasaUnitPath()) {
		t.Error("启动失败回滚后不该留残留")
	}
	if !fake.has("systemctl disable --now " + tsubasaUnit) {
		t.Errorf("回滚应停服务: %v", fake.calls)
	}
}

func TestTsubasaPortValidation(t *testing.T) {
	lp, _ := setupTsubasa(t, "ok")
	for _, port := range []int{1023, 65529, 70000, -1} {
		if _, _, err := tsubasaAdd(port); err == nil || !strings.Contains(err.Error(), "1024-65528") {
			t.Errorf("端口 %d 应报范围错误，实际: %v", port, err)
		}
	}
	// 监听占用
	tsubasaPortInUse = func(p int, proto string) bool { return proto == "udp" && p == 20003 }
	if _, _, err := tsubasaAdd(20000); err == nil || !strings.Contains(err.Error(), "20003") || !strings.Contains(err.Error(), "占用") {
		t.Errorf("UDP 段内端口被占应报错，实际: %v", err)
	}
	tsubasaPortInUse = func(int, string) bool { return false }
	// 现有入站配置占用段内端口
	writeTestNode(t, lp, "hysteria2-1.json",
		`{"inbounds":[{"type":"hysteria2","tag":"hy2","listen":"::","listen_port":20005}]}`)
	if _, _, err := tsubasaAdd(20000); err == nil || !strings.Contains(err.Error(), "20005") || !strings.Contains(err.Error(), "占用") {
		t.Errorf("入站占用段内端口应报错，实际: %v", err)
	}
	if pathExists(tsubasaDir()) {
		t.Error("端口校验失败不该建目录")
	}
}

func TestTsubasaNoTCPListenFlag(t *testing.T) {
	lp, fake := setupTsubasa(t, "ok")
	// 二进制 -h 里没有 tcp-listen：单元不加该 flag，也不放行 TCP
	fake.out[filepath.Join(lp.TsubasaDir, "tsubasa-tun")+" -h"] = "Usage: -listen -multi -fec\n"
	st, _, err := tsubasaAdd(20000)
	if err != nil {
		t.Fatalf("添加失败: %v", err)
	}
	if st.TCPListen {
		t.Error("探测不到 tcp-listen 时 TCPListen 应为 false")
	}
	unit, _ := os.ReadFile(tsubasaUnitPath())
	if strings.Contains(string(unit), "-tcp-listen") {
		t.Errorf("单元不该带 -tcp-listen:\n%s", unit)
	}
	if fake.has("nft add rule inet filter script_input tcp dport 20000") {
		t.Errorf("不该放行 TCP: %v", fake.calls)
	}
}

// tsubasaChainWithRules 造一条带 handle 的 script_input 链：tsubasa 的
// 9 条普通放行（handle 11-19）+ 同端口 IP 限制规则（99，不该删）+
// 别的端口普通放行（98，不该删）。
func tsubasaChainWithRules() string {
	var b strings.Builder
	handle := 11
	for p := 20000; p <= 20007; p++ {
		fmt.Fprintf(&b, "\t\tudp dport %d accept comment \"ScriptManaged\" # handle %d\n", p, handle)
		handle++
	}
	fmt.Fprintf(&b, "\t\ttcp dport 20000 accept comment \"ScriptManaged\" # handle %d\n", handle)
	b.WriteString("\t\tip saddr 1.2.3.4 udp dport 20000 accept comment \"ScriptManaged\" # handle 99\n")
	b.WriteString("\t\tudp dport 30000 accept comment \"ScriptManaged\" # handle 98\n")
	return b.String()
}

func TestTsubasaDeleteCleansAll(t *testing.T) {
	lp, fake := setupTsubasa(t, "ok")
	mux := newAdminMux()
	if _, _, err := tsubasaAdd(20000); err != nil {
		t.Fatalf("添加失败: %v", err)
	}
	// 删除时链里是已放行的规则
	fakeNftChains(t, fake, tsubasaChainWithRules(), tsubasaChainWithRules(), fwTestInputChain, fwTestRuleset)
	mark := fake.snapshot()
	_, out := callAPI(t, mux, http.MethodPost, "/api/tsubasa/delete", `{}`)
	if out["error"] != nil {
		t.Fatalf("删除不该报错: %v", out)
	}
	cleaned, _ := out["cleaned"].([]any)
	joined := fmt.Sprint(cleaned)
	for _, want := range []string{"服务已停止", "服务单元已删除", "端口放行已关闭", "程序、配置与状态已删除"} {
		if !strings.Contains(joined, want) {
			t.Errorf("cleaned 应含 %q，实际 %v", want, cleaned)
		}
	}
	// 删干净断言：二进制、配置目录、unit、状态文件都不存在
	for _, p := range []string{tsubasaBinPath(), tsubasaDir(), tsubasaUnitPath(), tsubasaStatePath(), tsubasaEnvPath()} {
		if pathExists(p) {
			t.Errorf("删除后 %s 不该存在", p)
		}
	}
	_ = lp
	// 服务停+disable、daemon-reload
	for _, want := range []string{
		"systemctl disable --now " + tsubasaUnit,
		"systemctl daemon-reload",
		"nft list ruleset", // saveNftRules 持久化
	} {
		if !fake.hasSince(mark, want) {
			t.Errorf("删除缺少调用 %q，实际: %v", want, fake.calls[mark:])
		}
	}
	// 端口放行删除覆盖 UDP 段 + TCP（handle 11-19 全删），
	// 同端口 IP 限制规则（99）与别的端口（98）不误删
	for h := 11; h <= 19; h++ {
		if !fake.hasSince(mark, fmt.Sprintf("nft delete rule inet filter script_input handle %d", h)) {
			t.Errorf("应删放行规则 handle %d，实际: %v", h, fake.calls[mark:])
		}
	}
	for _, h := range []int{98, 99} {
		if fake.hasSince(mark, fmt.Sprintf("nft delete rule inet filter script_input handle %d", h)) {
			t.Errorf("不该删规则 handle %d（用户同端口/别端口规则）", h)
		}
	}
	// 持久化文件写出来了
	if blob, err := os.ReadFile(nftablesConfPath); err != nil || !strings.Contains(string(blob), "table inet filter {") {
		t.Errorf("删放行后应 saveNftRules 持久化: %v", err)
	}
	// GET 回到无节点；再删报错
	_, got := callAPI(t, mux, http.MethodGet, "/api/tsubasa", "")
	if got["node"] != nil {
		t.Errorf("删除后 GET 应无节点: %v", got)
	}
	_, out = callAPI(t, mux, http.MethodPost, "/api/tsubasa/delete", `{}`)
	if out["error"] == nil {
		t.Errorf("没节点再删应报错: %v", out)
	}
}

func TestTsubasaDeletePartialFailureContinues(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	if _, _, err := tsubasaAdd(20000); err != nil {
		t.Fatalf("添加失败: %v", err)
	}
	fakeNftChains(t, fake, tsubasaChainWithRules(), tsubasaChainWithRules(), fwTestInputChain, fwTestRuleset)
	fake.fail = []string{"systemctl disable"} // 停服务失败，其余照清
	cleaned, failed, err := tsubasaDelete()
	if err != nil {
		t.Fatalf("部分失败不该整体报错: %v", err)
	}
	if len(failed) == 0 || !strings.Contains(strings.Join(failed, "；"), "停止") {
		t.Errorf("failed 应逐项报停服务失败，实际 %v", failed)
	}
	if len(cleaned) == 0 {
		t.Error("cleaned 应回报清了哪些")
	}
	if pathExists(tsubasaDir()) || pathExists(tsubasaUnitPath()) {
		t.Error("停服务失败也应继续删单元与目录")
	}
}

func TestTsubasaOrphanCleanup(t *testing.T) {
	lp, fake := setupTsubasa(t, "ok")
	// 造残留：单元 + 目录（二进制），没有状态记录
	if err := os.MkdirAll(lp.TsubasaDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tsubasaBinPath(), []byte("fake"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lp.QuickUnitDir, 0755); err != nil {
		t.Fatal(err)
	}
	unit := "[Service]\nExecStart=" + tsubasaBinPath() + " -mode server -listen :20000-20007 -gateway -tcp-listen :20000\n"
	if err := os.WriteFile(tsubasaUnitPath(), []byte(unit), 0644); err != nil {
		t.Fatal(err)
	}
	mux := newAdminMux()
	_, got := callAPI(t, mux, http.MethodGet, "/api/tsubasa", "")
	if got["node"] != nil || got["orphan"] != true {
		t.Errorf("残留时 GET 应 orphan=true: %v", got)
	}
	if _, _, err := tsubasaAdd(21000); err == nil || !strings.Contains(err.Error(), "残留") {
		t.Errorf("有残留添加应报错先清理，实际: %v", err)
	}
	fakeNftChains(t, fake, tsubasaChainWithRules(), tsubasaChainWithRules(), fwTestInputChain, fwTestRuleset)
	cleaned, failed, err := tsubasaDelete()
	if err != nil || len(failed) > 0 {
		t.Fatalf("残留清理应成功: cleaned=%v failed=%v err=%v", cleaned, failed, err)
	}
	if pathExists(tsubasaDir()) || pathExists(tsubasaUnitPath()) {
		t.Error("残留清理后目录/单元不该存在")
	}
	for h := 11; h <= 19; h++ {
		if !fake.has(fmt.Sprintf("nft delete rule inet filter script_input handle %d", h)) {
			t.Errorf("残留清理应按单元反推端口段删放行 handle %d", h)
		}
	}
}

func TestTsubasaRestartAndLog(t *testing.T) {
	setupTsubasa(t, "ok")
	mux := newAdminMux()
	if _, _, err := tsubasaAdd(20000); err != nil {
		t.Fatalf("添加失败: %v", err)
	}
	_, out := callAPI(t, mux, http.MethodPost, "/api/tsubasa/restart", `{}`)
	if out["error"] != nil || out["node"] == nil {
		t.Errorf("重启应成功并返回节点: %v", out)
	}
	_, out = callAPI(t, mux, http.MethodGet, "/api/tsubasa/log", "")
	if log, _ := out["log"].(string); !strings.Contains(log, "fake journal line") {
		t.Errorf("日志应返回 journal 内容: %v", out)
	}
	// 没节点时重启报错
	if _, _, err := tsubasaDelete(); err != nil {
		t.Fatal(err)
	}
	_, out = callAPI(t, mux, http.MethodPost, "/api/tsubasa/restart", `{}`)
	if out["error"] == nil {
		t.Errorf("没节点重启应报错: %v", out)
	}
}

// ---- 更新按钮：查官方最新、有更新直接换二进制、节点不变 ----

func TestTsubasaVersionCompare(t *testing.T) {
	if !versionLess("313.43", "313.71") {
		t.Error("313.43 应比 313.71 旧")
	}
	if versionLess("313.71", "313.71") || versionLess("313.71", "313.43") {
		t.Error("同版/更新版不该判为有更新")
	}
	if !versionLess("313.71", "314.1") || versionLess("314.1", "313.99") {
		t.Error("跨大版本比较不对")
	}
}

// tsubasaAddOldVersion 添加节点后把状态版本改回旧版，模拟存量节点。
func tsubasaAddOldVersion(t *testing.T, version string) *tsubasaState {
	t.Helper()
	st, _, err := tsubasaAdd(20000)
	if err != nil {
		t.Fatalf("添加失败: %v", err)
	}
	st.Version = version
	if err := saveTsubasaState(st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestTsubasaUpdateKeepsNode(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	old := tsubasaAddOldVersion(t, "313.43")
	oldLink := tsubasaLink(old)
	oldEnv, _ := os.ReadFile(tsubasaEnvPath())
	// 旧程序打标记，更新后应被新程序替换、备份清掉
	if err := os.WriteFile(tsubasaBinPath(), []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	tsubasaTestLatest = "313.71"
	mark := fake.snapshot()
	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodPost, "/api/tsubasa/update", `{}`)
	if out["error"] != nil || out["updated"] != true || out["latest"] != "313.71" {
		t.Fatalf("应更新到 313.71: %v", out)
	}
	node, _ := out["node"].(map[string]any)
	if node == nil || node["version"] != "313.71" || node["port"] != float64(20000) {
		t.Errorf("更新后卡片版本/端口不对: %v", node)
	}
	st, err := loadTsubasaState()
	if err != nil || st == nil {
		t.Fatalf("状态应还在: %v", err)
	}
	if st.Version != "313.71" || st.Port != old.Port || st.Password != old.Password ||
		st.CreatedAt != old.CreatedAt || len(st.Opened) != len(old.Opened) {
		t.Errorf("更新后节点应不变（只换版本）: %+v vs %+v", st, old)
	}
	if got := tsubasaLink(st); got != oldLink {
		t.Errorf("更新后链接应不变:\n got %s\nwant %s", got, oldLink)
	}
	if env, _ := os.ReadFile(tsubasaEnvPath()); string(env) != string(oldEnv) {
		t.Error("更新后环境文件（密码）应不变")
	}
	if bin, _ := os.ReadFile(tsubasaBinPath()); string(bin) == "old-binary" {
		t.Error("程序应已换成新版")
	}
	if pathExists(tsubasaBinPath()+".bak") || pathExists(tsubasaBinPath()+".new") {
		t.Error("更新后不该留 .bak/.new")
	}
	if !fake.hasSince(mark, "systemctl restart "+tsubasaUnit) {
		t.Errorf("更新应重启服务: %v", fake.calls[mark:])
	}
	// 端口放行不该动（TCP 支持没变）
	if fake.hasSince(mark, "nft add rule") || fake.hasSince(mark, "nft delete rule") {
		t.Errorf("更新不该动端口放行: %v", fake.calls[mark:])
	}
}

func TestTsubasaUpdateAlreadyLatest(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	tsubasaAddOldVersion(t, "313.71")
	tsubasaTestLatest = "313.71"
	mark := fake.snapshot()
	st, updated, latest, err := tsubasaUpdate()
	if err != nil || updated || latest != "313.71" || st.Version != "313.71" {
		t.Fatalf("已是最新应不做事: st=%+v updated=%v latest=%s err=%v", st, updated, latest, err)
	}
	if fake.hasSince(mark, "systemctl restart") {
		t.Errorf("已是最新不该重启服务: %v", fake.calls[mark:])
	}
}

func TestTsubasaUpdateDownloadFailKeepsService(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	tsubasaAddOldVersion(t, "313.43")
	if err := os.WriteFile(tsubasaBinPath(), []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	tsubasaTestLatest = "313.99"
	// 下载源换成 404（最新版检查仍走原假站）
	dead := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(dead.Close)
	tsubasaReleaseRoot = dead.URL
	mark := fake.snapshot()
	_, updated, _, err := tsubasaUpdate()
	if err == nil || updated || !strings.Contains(err.Error(), "下载") {
		t.Fatalf("下载失败应报错且未更新: updated=%v err=%v", updated, err)
	}
	if bin, _ := os.ReadFile(tsubasaBinPath()); string(bin) != "old-binary" {
		t.Error("下载失败旧程序应原样不动")
	}
	st, _ := loadTsubasaState()
	if st == nil || st.Version != "313.43" {
		t.Errorf("下载失败状态版本应还是旧版: %+v", st)
	}
	if fake.hasSince(mark, "systemctl restart") {
		t.Errorf("下载失败不该重启现有服务: %v", fake.calls[mark:])
	}
}

func TestTsubasaUpdateChecksumFailKeepsService(t *testing.T) {
	_, fake := setupTsubasa(t, "badsum")
	// badsum 模式添加会失败：先手工造存量节点（状态+旧程序+单元）
	st := &tsubasaState{Port: 20000, Password: "abcXYZ123abcXYZ123abcXYZ123abcXY", Version: "313.43", TCPListen: true}
	if err := os.MkdirAll(tsubasaDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tsubasaBinPath(), []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := saveTsubasaState(st); err != nil {
		t.Fatal(err)
	}
	tsubasaTestLatest = "313.71"
	mark := fake.snapshot()
	_, updated, _, err := tsubasaUpdate()
	if err == nil || updated || !strings.Contains(err.Error(), "校验失败") {
		t.Fatalf("校验失败应报错且未更新: updated=%v err=%v", updated, err)
	}
	if bin, _ := os.ReadFile(tsubasaBinPath()); string(bin) != "old-binary" {
		t.Error("校验失败旧程序应原样不动")
	}
	if fake.hasSince(mark, "systemctl restart") {
		t.Errorf("校验失败不该重启现有服务: %v", fake.calls[mark:])
	}
}

func TestTsubasaUpdateStartFailRollback(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	old := tsubasaAddOldVersion(t, "313.43")
	if err := os.WriteFile(tsubasaBinPath(), []byte("old-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	tsubasaTestLatest = "313.71"
	fake.out["systemctl is-active "+tsubasaUnit] = "failed\n" // 新版起不来
	_, updated, _, err := tsubasaUpdate()
	if err == nil || updated || !strings.Contains(err.Error(), "回滚旧版 v313.43") {
		t.Fatalf("新版起不来应回滚并报错: updated=%v err=%v", updated, err)
	}
	if bin, _ := os.ReadFile(tsubasaBinPath()); string(bin) != "old-binary" {
		t.Error("回滚后应是旧程序")
	}
	st, _ := loadTsubasaState()
	if st == nil || st.Version != "313.43" || st.Password != old.Password || st.Port != old.Port {
		t.Errorf("回滚后节点应不变: %+v", st)
	}
	if pathExists(tsubasaBinPath() + ".bak") {
		t.Error("回滚后不该留 .bak")
	}
}

func TestTsubasaUpdateTCPFlagDropped(t *testing.T) {
	lp, fake := setupTsubasa(t, "ok")
	tsubasaAddOldVersion(t, "313.43") // 旧版支持 -tcp-listen，opened 含 tcp
	// 新版二进制 -h 里没有 tcp-listen（旧 TCP 通道已移除）
	fake.out[filepath.Join(lp.TsubasaDir, "tsubasa-tun.new")+" -h"] = "Usage: -listen -multi -fec -obfs -streams\n"
	tsubasaTestLatest = "313.71"
	st, updated, _, err := tsubasaUpdate()
	if err != nil || !updated {
		t.Fatalf("应更新成功: updated=%v err=%v", updated, err)
	}
	if st.TCPListen {
		t.Error("新版不支持 tcp-listen 时状态应同步为 false")
	}
	unit, _ := os.ReadFile(tsubasaUnitPath())
	if strings.Contains(string(unit), "-tcp-listen") {
		t.Errorf("单元应去掉 -tcp-listen:\n%s", unit)
	}
	for _, o := range st.Opened {
		if o == "tcp:20000" {
			t.Errorf("opened 应去掉 tcp 条目: %v", st.Opened)
		}
	}
	if len(st.Opened) != 8 {
		t.Errorf("opened 应剩 UDP 段 8 条: %v", st.Opened)
	}
}

func TestTsubasaUpdateNoNodeAndCheckFail(t *testing.T) {
	setupTsubasa(t, "ok")
	if _, _, _, err := tsubasaUpdate(); err == nil || !strings.Contains(err.Error(), "还没有") {
		t.Errorf("没节点更新应报错: %v", err)
	}
	tsubasaAddOldVersion(t, "313.43")
	tsubasaLatestURL = "http://127.0.0.1:1/latest" // 检查连不上
	_, updated, _, err := tsubasaUpdate()
	if err == nil || updated || !strings.Contains(err.Error(), "检查 tsubasa 最新版失败") {
		t.Errorf("检查失败应如实报错且不动服务: updated=%v err=%v", updated, err)
	}
	st, _ := loadTsubasaState()
	if st == nil || st.Version != "313.43" {
		t.Errorf("检查失败状态应不变: %+v", st)
	}
}

// ---- chrony 校时（v1.10.23） ----

// fakeCallIndex 返回假执行器里第一条以 prefix 开头的调用下标，没有 -1。
func fakeCallIndex(fake *fakeExec, prefix string) int {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for i, c := range fake.calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

// 面板装 chrony：原本没有 chronyc → apt-get update + install、启用、
// makestep，且校时在 tsubasa 服务启动之前；状态记 chrony_installed，
// 删除节点时停服务 + purge 一起卸载。
func TestTsubasaChronyPanelInstallAndDelete(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	oldAvail := cmdAvailable
	cmdAvailable = func(name string) bool { return name != "chronyc" }
	t.Cleanup(func() { cmdAvailable = oldAvail })

	st, warning, err := tsubasaAdd(20000)
	if err != nil {
		t.Fatalf("添加应成功: %v", err)
	}
	if warning != "" {
		t.Errorf("校时顺利不该有警告: %q", warning)
	}
	if !st.ChronyInstalled {
		t.Error("面板装的 chrony 应记进状态")
	}
	for _, want := range []string{
		"apt-get update",
		"apt-get install -y chrony",
		"systemctl enable --now chrony",
		"chronyc makestep",
	} {
		if !fake.has(want) {
			t.Errorf("应执行 %q，实际调用: %v", want, fake.calls)
		}
	}
	if i, j := fakeCallIndex(fake, "chronyc makestep"), fakeCallIndex(fake, "systemctl enable --now "+tsubasaUnit); i < 0 || j < 0 || i > j {
		t.Errorf("校时应在 tsubasa 服务启动之前: makestep=%d enable=%d", i, j)
	}
	if i, j := fakeCallIndex(fake, "apt-get update"), fakeCallIndex(fake, "apt-get install -y chrony"); i < 0 || j < 0 || i > j {
		t.Errorf("apt-get update 应在 install 之前: update=%d install=%d", i, j)
	}

	cleaned, failed, err := tsubasaDelete()
	if err != nil || len(failed) > 0 {
		t.Fatalf("删除应干净: cleaned=%v failed=%v err=%v", cleaned, failed, err)
	}
	if !fake.has("systemctl disable --now chrony") || !fake.has("apt-get purge -y chrony") {
		t.Errorf("删除应停并卸载面板装的 chrony: %v", fake.calls)
	}
	found := false
	for _, c := range cleaned {
		if strings.Contains(c, "chrony 已卸载") {
			found = true
		}
	}
	if !found {
		t.Errorf("cleaned 应报 chrony 已卸载: %v", cleaned)
	}
}

// 机器原本就有 chrony：添加不重复安装（不跑 apt），只启用 + makestep；
// 删除节点不卸原本的。
func TestTsubasaChronyPreExisting(t *testing.T) {
	_, fake := setupTsubasa(t, "ok") // cmdAvailable 默认全 true，chronyc 在
	st, warning, err := tsubasaAdd(20000)
	if err != nil {
		t.Fatalf("添加应成功: %v", err)
	}
	if warning != "" {
		t.Errorf("不该有警告: %q", warning)
	}
	if st.ChronyInstalled {
		t.Error("原本就有的 chrony 不该记成面板装的")
	}
	if fake.has("apt-get") {
		t.Errorf("原本有 chrony 不该跑 apt: %v", fake.calls)
	}
	if !fake.has("systemctl enable --now chrony") || !fake.has("chronyc makestep") {
		t.Errorf("原本有也要确保启用+校时: %v", fake.calls)
	}
	if _, failed, err := tsubasaDelete(); err != nil || len(failed) > 0 {
		t.Fatalf("删除应干净: failed=%v err=%v", failed, err)
	}
	if fake.has("systemctl disable --now chrony") || fake.has("apt-get purge") {
		t.Errorf("删除不该卸原本的 chrony: %v", fake.calls)
	}
}

// chrony 装不上：节点照常添加成功，警告单独带回（接口 warning 字段），
// 状态不记 chrony_installed。
func TestTsubasaChronyInstallFailWarning(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	oldAvail := cmdAvailable
	cmdAvailable = func(name string) bool { return name != "chronyc" }
	t.Cleanup(func() { cmdAvailable = oldAvail })
	fake.fail = append(fake.fail, "apt-get install -y chrony")

	mux := newAdminMux()
	_, out := callAPI(t, mux, http.MethodPost, "/api/tsubasa/add", `{"port":20000}`)
	if out["node"] == nil {
		t.Fatalf("chrony 装不上节点也应添加成功: %v", out)
	}
	warn, _ := out["warning"].(string)
	if !strings.Contains(warn, "chrony 没装上") {
		t.Errorf("应带 chrony 警告: %v", out)
	}
	st, _ := loadTsubasaState()
	if st == nil || st.ChronyInstalled {
		t.Errorf("没装上不该记 chrony_installed: %+v", st)
	}
}

// makestep 失败：警告带回，节点照常添加。
func TestTsubasaChronyMakestepFailWarning(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	fake.fail = append(fake.fail, "chronyc makestep")
	_, warning, err := tsubasaAdd(20000)
	if err != nil {
		t.Fatalf("校时失败不该阻断添加: %v", err)
	}
	if !strings.Contains(warning, "makestep 校时失败") {
		t.Errorf("应报 makestep 警告: %q", warning)
	}
}

// 非 apt（dnf）：装 chrony、服务名 chronyd，删除时 dnf remove。
func TestTsubasaChronyDnf(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	oldAvail := cmdAvailable
	cmdAvailable = func(name string) bool { return name == "dnf" || name == "nft" }
	t.Cleanup(func() { cmdAvailable = oldAvail })
	fake.fail = append(fake.fail, "rpm -q chrony") // 真 rpm 没装 chrony 时退出码非零

	st, warning, err := tsubasaAdd(20000)
	if err != nil {
		t.Fatalf("添加应成功: %v", err)
	}
	if warning != "" || !st.ChronyInstalled {
		t.Errorf("dnf 装 chrony 应顺利并记状态: warning=%q st=%+v", warning, st)
	}
	if !fake.has("dnf install -y chrony") || !fake.has("systemctl enable --now chronyd") {
		t.Errorf("dnf 应装 chrony 并启用 chronyd: %v", fake.calls)
	}
	if fake.has("apt-get") {
		t.Errorf("dnf 机器不该跑 apt: %v", fake.calls)
	}
	if _, failed, err := tsubasaDelete(); err != nil || len(failed) > 0 {
		t.Fatalf("删除应干净: failed=%v err=%v", failed, err)
	}
	if !fake.has("systemctl disable --now chronyd") || !fake.has("dnf remove -y chrony") {
		t.Errorf("删除应停 chronyd 并 dnf remove: %v", fake.calls)
	}
}

// 没有包管理器也没有 chrony：跳过校时给警告，节点照常添加。
func TestTsubasaChronyNoPkgMgr(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	oldAvail := cmdAvailable
	cmdAvailable = func(name string) bool { return name == "nft" }
	t.Cleanup(func() { cmdAvailable = oldAvail })

	st, warning, err := tsubasaAdd(20000)
	if err != nil {
		t.Fatalf("添加应成功: %v", err)
	}
	if !strings.Contains(warning, "无法自动装 chrony") {
		t.Errorf("应报无法自动装 chrony: %q", warning)
	}
	if st.ChronyInstalled || fake.has("chronyc") {
		t.Errorf("没包管理器不该假装校时: st=%+v calls=%v", st, fake.calls)
	}
}

// 删除时 chrony 卸载失败：记进 failed 提示手动卸载，节点其余清理照常完成。
func TestTsubasaChronyRemoveFailOnDelete(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	oldAvail := cmdAvailable
	cmdAvailable = func(name string) bool { return name != "chronyc" }
	t.Cleanup(func() { cmdAvailable = oldAvail })
	if _, _, err := tsubasaAdd(20000); err != nil {
		t.Fatalf("添加应成功: %v", err)
	}
	fake.fail = append(fake.fail, "apt-get purge -y chrony")
	cleaned, failed, err := tsubasaDelete()
	if err != nil {
		t.Fatalf("删除不应整体报错: %v", err)
	}
	found := false
	for _, f := range failed {
		if strings.Contains(f, "卸载面板装的 chrony 失败") {
			found = true
		}
	}
	if !found {
		t.Errorf("failed 应报 chrony 卸载失败: cleaned=%v failed=%v", cleaned, failed)
	}
	if pathExists(tsubasaDir()) {
		t.Error("chrony 卸载失败不该阻断节点目录清理")
	}
}

// 添加中途失败回滚：本次装的 chrony 一起卸掉，不留无主校时服务。
func TestTsubasaChronyRollbackOnAddFail(t *testing.T) {
	_, fake := setupTsubasa(t, "ok")
	oldAvail := cmdAvailable
	cmdAvailable = func(name string) bool { return name != "chronyc" }
	t.Cleanup(func() { cmdAvailable = oldAvail })
	fake.fail = append(fake.fail, "systemctl enable --now "+tsubasaUnit)
	if _, _, err := tsubasaAdd(20000); err == nil {
		t.Fatal("服务启动失败添加应报错")
	}
	if !fake.has("apt-get install -y chrony") {
		t.Fatalf("回滚前应已装 chrony: %v", fake.calls)
	}
	if !fake.has("apt-get purge -y chrony") {
		t.Errorf("添加回滚应卸掉本次装的 chrony: %v", fake.calls)
	}
}
