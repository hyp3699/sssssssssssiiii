package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.42：nginx 缺 stream 模块时自动安装再继续分流。
func setupStreamInstall(t *testing.T, osID string) (panelLayout, *fakeExec, *[]string) {
	t.Helper()
	lp, fake := setupSelfStealSNIPanel(t)
	osr := filepath.Join(t.TempDir(), "os-release")
	if err := os.WriteFile(osr, []byte("ID="+osID+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	osReleasePath = osr // setupPanel 结束时会恢复
	// Debian 自带 nginx：stream 是动态模块，preread 编进 stream 模块。
	fake.out["nginx -V"] = "nginx version: nginx/1.22.1\nconfigure arguments: --prefix=" + filepath.Dir(lp.NginxConfDir) + " --modules-path=" +
		filepath.Join(filepath.Dir(lp.NginxConfDir), "modmods") + " --with-stream=dynamic --with-stream_ssl_preread_module\n"
	if err := os.WriteFile(lp.NginxMainConf, []byte("user www-data;\ninclude "+
		filepath.Join(filepath.Dir(lp.NginxConfDir), "modules-enabled")+"/*.conf;\nevents {}\nhttp {\n    include conf.d/*.conf;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var envCalls []string
	oldEnv := adminExecEnv
	adminExecEnv = func(env []string, name string, args ...string) (string, error) {
		line := strings.TrimSpace(name + " " + strings.Join(args, " "))
		envCalls = append(envCalls, strings.Join(env, ",")+"|"+line)
		return fake.run(name, args...)
	}
	t.Cleanup(func() { adminExecEnv = oldEnv })
	return lp, fake, &envCalls
}

func TestSelfStealAutoInstallStreamDebian(t *testing.T) {
	lp, fake, envCalls := setupStreamInstall(t, "debian")
	base := filepath.Dir(lp.NginxConfDir)
	oldEnv := adminExecEnv
	adminExecEnv = func(env []string, name string, args ...string) (string, error) {
		out, err := oldEnv(env, name, args...)
		if name == "apt-get" && len(args) > 0 && args[0] == "install" {
			// 模拟包安装：放 .so 并在 modules-enabled 启用。
			_ = os.MkdirAll(filepath.Join(base, "modmods"), 0755)
			_ = os.WriteFile(filepath.Join(base, "modmods", "ngx_stream_module.so"), []byte("x"), 0644)
			_ = os.MkdirAll(filepath.Join(base, "modules-enabled"), 0755)
			_ = os.WriteFile(filepath.Join(base, "modules-enabled", "50-mod-stream.conf"),
				[]byte("load_module modules/ngx_stream_module.so;\n"), 0644)
		}
		return out, err
	}
	t.Cleanup(func() { adminExecEnv = oldEnv })

	st, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
	if err != nil {
		t.Fatalf("缺模块应自动安装后继续: %v", err)
	}
	if st.Mode != selfStealModeSNI || !st.StreamInstalled {
		t.Fatalf("应走 SNI 分流: %+v", st)
	}
	found := false
	for _, c := range *envCalls {
		if strings.Contains(c, "DEBIAN_FRONTEND=noninteractive") && strings.Contains(c, "apt-get install -y --no-remove --no-upgrade libnginx-mod-stream") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应 noninteractive 装 libnginx-mod-stream: %v", *envCalls)
	}
	if !fake.has("systemctl restart nginx") && !fake.has("nginx -s reload") {
		t.Fatal("装完模块应重启 nginx")
	}
	main := readFileString(t, lp.NginxMainConf)
	if strings.Contains(main, "load_module") {
		t.Fatalf("包已在 modules-enabled 启用，不应重复 load_module:\n%s", main)
	}
	if !strings.Contains(main, filepath.Base(lp.NginxStreamConf)) {
		t.Fatalf("应写入 stream include:\n%s", main)
	}
}

// 包装上了但没启用：补 load_module 行。
func TestSelfStealAutoInstallStreamLoadModule(t *testing.T) {
	lp, _, _ := setupStreamInstall(t, "rocky")
	base := filepath.Dir(lp.NginxConfDir)
	oldEnv := adminExecEnv
	var installed bool
	adminExecEnv = func(env []string, name string, args ...string) (string, error) {
		out, err := oldEnv(env, name, args...)
		if (name == "dnf" || name == "yum") && len(args) > 0 && args[0] == "install" {
			installed = true
			_ = os.MkdirAll(filepath.Join(base, "modmods"), 0755)
			_ = os.WriteFile(filepath.Join(base, "modmods", "ngx_stream_module.so"), []byte("x"), 0644)
		}
		return out, err
	}
	t.Cleanup(func() { adminExecEnv = oldEnv })
	if err := installNginxStreamModule(); err != nil {
		t.Fatalf("安装失败: %v", err)
	}
	if !installed {
		t.Fatal("RHEL 系应 dnf install nginx-mod-stream")
	}
	main := readFileString(t, lp.NginxMainConf)
	if !strings.HasPrefix(main, "load_module "+filepath.Join(base, "modmods", "ngx_stream_module.so")+"; # "+nginxStreamModuleMarker) {
		t.Fatalf("应在主配置顶部补 load_module:\n%s", main)
	}
	if !detectNginxStreamSupport(main).Available {
		t.Fatal("补完应检测为可用")
	}
}

// 安装失败：短报错、不动配置。
func TestSelfStealAutoInstallStreamFail(t *testing.T) {
	lp, fake, _ := setupStreamInstall(t, "ubuntu")
	fake.fail = append(fake.fail, "apt-get install")
	mainBefore := readFileString(t, lp.NginxMainConf)
	_, err := enableSelfSteal("drive.example.com", selfStealSpeedtest)
	if err == nil || !strings.Contains(err.Error(), "stream 模块") || !strings.Contains(err.Error(), "自动安装失败") {
		t.Fatalf("应报自动安装失败: %v", err)
	}
	if strings.Contains(err.Error(), "非 443") {
		t.Fatalf("报错应简短: %v", err)
	}
	if !fake.has("apt-get update") {
		t.Fatal("装不上应 apt-get update 后重试")
	}
	if readFileString(t, lp.NginxMainConf) != mainBefore {
		t.Fatal("失败不应动主配置")
	}
	if panel := readFileString(t, filepath.Join(lp.NginxConfDir, "fanout-panel.conf")); panel != selfStealPanelSite {
		t.Fatalf("失败不应动站点:\n%s", panel)
	}
}

// nginx -t 失败：恢复主配置并卸掉新装的包。
func TestSelfStealAutoInstallStreamRollback(t *testing.T) {
	lp, fake, envCalls := setupStreamInstall(t, "debian")
	base := filepath.Dir(lp.NginxConfDir)
	fake.fail = append(fake.fail, "nginx -t", "dpkg-query")
	oldEnv := adminExecEnv
	adminExecEnv = func(env []string, name string, args ...string) (string, error) {
		out, err := oldEnv(env, name, args...)
		if name == "apt-get" && len(args) > 0 && args[0] == "install" {
			_ = os.MkdirAll(filepath.Join(base, "modmods"), 0755)
			_ = os.WriteFile(filepath.Join(base, "modmods", "ngx_stream_module.so"), []byte("x"), 0644)
		}
		return out, err
	}
	t.Cleanup(func() { adminExecEnv = oldEnv })
	mainBefore := readFileString(t, lp.NginxMainConf)
	if err := installNginxStreamModule(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if readFileString(t, lp.NginxMainConf) != mainBefore {
		t.Fatal("应恢复主配置")
	}
	removed := false
	for _, c := range *envCalls {
		if strings.Contains(c, "apt-get remove -y libnginx-mod-stream") {
			removed = true
		}
	}
	if !removed {
		t.Fatalf("原来没装的包应卸掉: %v", *envCalls)
	}
}

// RHEL 风格：主配置 include /usr/share/nginx/modules/*.conf 已加载，不再重复。
func TestNginxLoadedStreamModulesViaInclude(t *testing.T) {
	setupPanel(t)
	dir := filepath.Join(t.TempDir(), "modules")
	_ = os.MkdirAll(dir, 0755)
	if err := os.WriteFile(filepath.Join(dir, "mod-stream.conf"),
		[]byte("load_module \"/usr/lib64/nginx/modules/ngx_stream_module.so\";\n"), 0644); err != nil {
		t.Fatal(err)
	}
	loaded := nginxLoadedStreamModules("include " + dir + "/*.conf;\nevents {}\n")
	if !loaded["stream"] {
		t.Fatal("应认出 include 的模块配置")
	}
}
