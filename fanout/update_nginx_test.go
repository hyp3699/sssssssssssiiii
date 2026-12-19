package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- v1.5.25：nginx 网页更新（复现 sing-box-08.sh 自带的 nginx 更新） ----

func TestCompareDebianVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		// 发行后缀按数字比，不是按字符串比：9 < 10
		{"1.22.1-9", "1.22.1-10", -1},
		{"1.22.1-10", "1.22.1-9", 1},
		{"1.22.1-9", "1.24.0-1", -1},
		// ~ 排在一切之前（含空）：1.27.4-1~bookworm < 1.27.4-1
		{"1.26.2-1~bookworm", "1.26.2-1", -1},
		{"1.27.4-1", "1.27.4-1~bookworm", 1},
		{"1.0~beta1", "1.0", -1},
		// epoch 优先
		{"1:1.0", "2:0.1", -1},
		{"2:1.0", "1:9.9", 1},
		// ubuntu 后缀
		{"1.18.0-0ubuntu1", "1.18.0-0ubuntu2", -1},
		// 相等
		{"1.27.4-1~bookworm", "1.27.4-1~bookworm", 0},
		// 没写 revision 的比带 revision 的旧（dpkg 同款）
		{"1.22.1", "1.22.1-9", -1},
		// apk 风格的 -rN 后缀也能比
		{"1.26.3-r0", "1.26.2-r0", 1},
		{"1.26.2-r0", "1.26.2-r1", -1},
	}
	for _, c := range cases {
		got := compareDebianVersion(c.a, c.b)
		if (got < 0 && c.want >= 0) || (got == 0 && c.want != 0) || (got > 0 && c.want <= 0) {
			t.Errorf("compareDebianVersion(%q, %q) = %d，应为 %d", c.a, c.b, got, c.want)
		}
	}
}

// nginx -v 只有上游版本、Candidate 有发行后缀：只比上游版本，
// 1.27.4 对 1.27.4-1~bookworm 不算旧；同一上游的修订号变化也不提示。
func TestNginxVersionLess(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"1.22.1", "1.27.4-1~bookworm", true},
		{"1.27.4", "1.27.4-1~bookworm", false},
		{"1.27.4", "1.27.4", false},
		{"1.22.1-9", "1.22.1-10", false}, // 修订号变化不提示（见 nginxVersionLess）
		{"", "1.27.4-1~bookworm", true},
		{"1.27.4", "", false},
	}
	for _, c := range cases {
		if got := nginxVersionLess(c.cur, c.latest); got != c.want {
			t.Errorf("nginxVersionLess(%q, %q) = %v，应为 %v", c.cur, c.latest, got, c.want)
		}
	}
}

func TestParseNginxVersion(t *testing.T) {
	if got := parseNginxVersion("nginx version: nginx/1.22.1\n"); got != "1.22.1" {
		t.Errorf("应解析出 1.22.1，实际 %q", got)
	}
	if got := parseNginxVersion("nginx version: nginx/1.27.4-1~bookworm"); got != "1.27.4-1~bookworm" {
		t.Errorf("带后缀的也应原样解析，实际 %q", got)
	}
	if got := parseNginxVersion(""); got != "" {
		t.Errorf("空输出应返回空，实际 %q", got)
	}
}

func TestParseAptCandidate(t *testing.T) {
	out := "nginx:\n  Installed: 1.22.1-9\n  Candidate: 1.27.4-1~bookworm\n  Version table:\n     1.27.4-1~bookworm 500\n        500 http://nginx.org/packages/mainline/debian bookworm/nginx amd64 Packages\n"
	if got := parseAptCandidate(out); got != "1.27.4-1~bookworm" {
		t.Errorf("应解析出 1.27.4-1~bookworm，实际 %q", got)
	}
	if got := parseAptCandidate("nginx:\n  Installed: 1.22.1-9\n  Candidate: (none)\n"); got != "" {
		t.Errorf("Candidate 是 (none) 时应返回空，实际 %q", got)
	}
	if got := parseAptCandidate("nothing here\n"); got != "" {
		t.Errorf("没有 Candidate 行时应返回空，实际 %q", got)
	}
}

func TestParseOsReleaseID(t *testing.T) {
	if got := parseOsReleaseID("PRETTY_NAME=\"Debian GNU/Linux 12\"\nID=debian\nVERSION_ID=\"12\"\n"); got != "debian" {
		t.Errorf("应解析出 debian，实际 %q", got)
	}
	if got := parseOsReleaseID("ID=\"ubuntu\"\n"); got != "ubuntu" {
		t.Errorf("带引号的也应解析出 ubuntu，实际 %q", got)
	}
	if got := parseOsReleaseID("NAME=Foo\n"); got != "" {
		t.Errorf("没有 ID 时应返回空，实际 %q", got)
	}
}

func TestEnsureSitesEnabledInclude(t *testing.T) {
	oldPath := nginxMainConfPath
	defer func() { nginxMainConfPath = oldPath }()
	dir := t.TempDir()

	// 缺 sites-enabled、有 conf.d include：补在 conf.d 那行后面
	p1 := filepath.Join(dir, "nginx1.conf")
	nginxMainConfPath = p1
	conf := "user www-data;\nhttp {\n    include /etc/nginx/mime.types;\n    include /etc/nginx/conf.d/*.conf;\n}\n"
	if err := os.WriteFile(p1, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureSitesEnabledInclude(); err != nil {
		t.Fatalf("补 include 失败: %v", err)
	}
	blob, _ := os.ReadFile(p1)
	if !strings.Contains(string(blob), "include /etc/nginx/sites-enabled/*;") {
		t.Errorf("应补上 sites-enabled 的 include，实际:\n%s", blob)
	}
	if idx := strings.Index(string(blob), "conf.d/*.conf;"); idx >= 0 {
		after := string(blob)[idx:]
		if !strings.HasPrefix(after, "conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;") {
			t.Errorf("include 应紧跟在 conf.d 那行后面，实际:\n%s", blob)
		}
	}

	// 已有 sites-enabled：不动
	p2 := filepath.Join(dir, "nginx2.conf")
	nginxMainConfPath = p2
	conf2 := "http {\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n}\n"
	if err := os.WriteFile(p2, []byte(conf2), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureSitesEnabledInclude(); err != nil {
		t.Fatalf("已有 include 时不应报错: %v", err)
	}
	blob, _ = os.ReadFile(p2)
	if string(blob) != conf2 {
		t.Errorf("已有 include 时不应改文件，实际:\n%s", blob)
	}

	// 文件不存在：不动、不报错
	nginxMainConfPath = filepath.Join(dir, "missing.conf")
	if err := ensureSitesEnabledInclude(); err != nil {
		t.Errorf("文件不存在时应返回 nil，实际 %v", err)
	}
}

// nginxTestLayout 把 nginx 更新用到的路径指到临时目录，
// 并把源文件写成“已配好 mainline 源”的状态，让检查跳过装依赖那步。
func nginxTestLayout(t *testing.T, lp panelLayout, fake *fakeExec) (srcPath, keyPath, confPath, osPath string) {
	t.Helper()
	dir := t.TempDir()
	srcPath = filepath.Join(dir, "nginx.list")
	keyPath = filepath.Join(dir, "nginx-archive-keyring.gpg")
	confPath = filepath.Join(dir, "nginx.conf")
	osPath = filepath.Join(dir, "os-release")
	nginxMainlineSourcePath = srcPath
	nginxMainlineKeyringPath = keyPath
	nginxMainConfPath = confPath
	osReleasePath = osPath
	t.Cleanup(func() {
		nginxMainlineSourcePath = "/etc/apt/sources.list.d/nginx.list"
		nginxMainlineKeyringPath = "/usr/share/keyrings/nginx-archive-keyring.gpg"
		nginxMainConfPath = "/etc/nginx/nginx.conf"
		osReleasePath = "/etc/os-release"
	})
	if err := os.WriteFile(srcPath, []byte("deb [signed-by="+keyPath+"] http://nginx.org/packages/mainline/debian bookworm nginx\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("fake-keyring"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(osPath, []byte("ID=debian\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// 仓库索引默认读不到（404），检查更新退回 apt-cache policy；
	// 正在跑的 nginx 默认是新二进制。
	repo := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(repo.Close)
	oldRepo, oldExe := nginxRepoBaseURL, nginxRunningExe
	nginxRepoBaseURL = repo.URL
	nginxRunningExe = func() (string, error) { return "/usr/sbin/nginx", nil }
	t.Cleanup(func() { nginxRepoBaseURL, nginxRunningExe = oldRepo, oldExe })
	_ = lp
	_ = fake
	return srcPath, keyPath, confPath, osPath
}

// stubHasCmd 让 hasCmd 不依赖本机有没有 systemctl。
func stubHasCmd(t *testing.T, ok bool) {
	t.Helper()
	old := hasCmd
	hasCmd = func(string) bool { return ok }
	t.Cleanup(func() { hasCmd = old })
}

func TestCheckNginxUpdate(t *testing.T) {
	lp, fake := setupPanel(t)
	nginxTestLayout(t, lp, fake)
	fake.out["nginx -v"] = "nginx version: nginx/1.22.1\n"
	fake.out["apt-cache policy nginx"] = "nginx:\n  Installed: 1.22.1-9\n  Candidate: 1.27.4-1~bookworm\n"
	st, err := checkNginxUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.Current != "1.22.1" {
		t.Errorf("当前版本应为 1.22.1，实际 %q", st.Current)
	}
	if st.Latest != "1.27.4-1~bookworm" {
		t.Errorf("最新版应为 1.27.4-1~bookworm，实际 %q", st.Latest)
	}
	if !st.HasUpdate {
		t.Error("1.22.1 → 1.27.4-1~bookworm 应有更新")
	}
	if st.Notes == "" {
		t.Error("应注明来源是 nginx.org mainline 源")
	}
}

func TestCheckNginxUpdateAlreadyLatest(t *testing.T) {
	lp, fake := setupPanel(t)
	nginxTestLayout(t, lp, fake)
	fake.out["nginx -v"] = "nginx version: nginx/1.27.4\n"
	fake.out["apt-cache policy nginx"] = "nginx:\n  Installed: 1.27.4-1~bookworm\n  Candidate: 1.27.4-1~bookworm\n"
	st, err := checkNginxUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.HasUpdate {
		t.Errorf("当前版与候选版一致时不应有更新，实际 %+v", st)
	}
}

func TestEnsureNginxMainlineSourceSetup(t *testing.T) {
	lp, fake := setupPanel(t)
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "nginx.list")
	keyPath := filepath.Join(dir, "nginx-archive-keyring.gpg")
	osPath := filepath.Join(dir, "os-release")
	nginxMainlineSourcePath = srcPath
	nginxMainlineKeyringPath = keyPath
	osReleasePath = osPath
	t.Cleanup(func() {
		nginxMainlineSourcePath = "/etc/apt/sources.list.d/nginx.list"
		nginxMainlineKeyringPath = "/usr/share/keyrings/nginx-archive-keyring.gpg"
		osReleasePath = "/etc/os-release"
	})
	if err := os.WriteFile(osPath, []byte("ID=debian\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fake.out["lsb_release -cs"] = "bookworm\n"
	// 假的签名密钥服务器
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("FAKE-KEY"))
	}))
	t.Cleanup(srv.Close)
	oldURL := nginxSigningKeyURL
	nginxSigningKeyURL = srv.URL + "/nginx_signing.key"
	defer func() { nginxSigningKeyURL = oldURL }()
	// adminExecInput 在 setupPanel 里没换掉，这里换成 fake
	oldInput := adminExecInput
	adminExecInput = func(stdin, name string, args ...string) (string, error) {
		return fake.run(name, args...)
	}
	defer func() { adminExecInput = oldInput }()
	fake.out["gpg --dearmor"] = "DEARMORED-KEY"

	if err := ensureNginxMainlineSource(); err != nil {
		t.Fatalf("配 mainline 源失败: %v", err)
	}
	blob, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatalf("源文件没写出来: %v", err)
	}
	want := "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/mainline/debian bookworm nginx\n"
	if string(blob) != want {
		t.Errorf("源文件内容不对，实际 %q，应为 %q", blob, want)
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("密钥文件没写出来: %v", err)
	}
	if string(kb) != "DEARMORED-KEY" {
		t.Errorf("密钥文件内容不对，实际 %q", kb)
	}
	if !fake.has("apt install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold curl gnupg2 ca-certificates lsb-release debian-archive-keyring") {
		t.Error("配源时应先装脚本同款依赖")
	}
	// 第二次调应直接跳过，不再装依赖
	callsBefore := len(fake.calls)
	if err := ensureNginxMainlineSource(); err != nil {
		t.Fatalf("源已配好时第二次调用不应报错: %v", err)
	}
	if len(fake.calls) != callsBefore {
		t.Errorf("源已配好时不应再跑命令，多跑了 %v", fake.calls[callsBefore:])
	}
	_ = lp
}

func TestApplyNginxUpdate(t *testing.T) {
	lp, fake := setupPanel(t)
	_, _, confPath, _ := nginxTestLayout(t, lp, fake)
	stubHasCmd(t, true)
	fake.out["nginx -v"] = "nginx version: nginx/1.27.4\n"
	fake.out["apt-cache policy nginx"] = "nginx:\n  Installed: 1.22.1-9\n  Candidate: 1.27.4-1~bookworm\n"
	fake.out["nginx -t"] = "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n"
	// nginx.conf 缺 sites-enabled：升级后应补上
	if err := os.WriteFile(confPath, []byte("http {\n    include /etc/nginx/conf.d/*.conf;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	j := &updateJob{Kind: "nginx"}
	applyNginxUpdate(j)
	if !j.Done {
		t.Fatal("作业应已结束")
	}
	if j.Err != "" {
		t.Fatalf("升级应成功，实际错误: %s", j.Err)
	}
	if j.Latest != "1.27.4-1~bookworm" {
		t.Errorf("作业应记下目标版本，实际 %q", j.Latest)
	}
	if !fake.has("apt install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --only-upgrade nginx") {
		t.Errorf("升级应带 --force-confold 跑 apt install --only-upgrade nginx，实际 %v", fake.calls)
	}
	if !fake.has("systemctl reload nginx") {
		t.Error("升级后应用 systemctl reload nginx")
	}
	blob, _ := os.ReadFile(confPath)
	if !strings.Contains(string(blob), "include /etc/nginx/sites-enabled/*;") {
		t.Errorf("升级后 nginx.conf 应补上 sites-enabled 的 include，实际:\n%s", blob)
	}
}

// nginx -t 不过：直接报错、不重载，服务留在旧状态。
func TestApplyNginxUpdateBadConfig(t *testing.T) {
	lp, fake := setupPanel(t)
	nginxTestLayout(t, lp, fake)
	fake.out["nginx -v"] = "nginx version: nginx/1.27.4\n"
	fake.out["apt-cache policy nginx"] = "nginx:\n  Installed: 1.22.1-9\n  Candidate: 1.27.4-1~bookworm\n"
	fake.fail = []string{"nginx -t"}
	j := &updateJob{Kind: "nginx"}
	applyNginxUpdate(j)
	if !j.Done || j.Err == "" {
		t.Fatalf("nginx -t 不过时作业应失败，实际 done=%v err=%q", j.Done, j.Err)
	}
	if !strings.Contains(j.Err, "nginx -t") {
		t.Errorf("错误里应提到 nginx -t，实际 %q", j.Err)
	}
	if fake.has("systemctl reload nginx") || fake.has("nginx -s reload") {
		t.Error("nginx -t 不过时绝不能重载")
	}
}
