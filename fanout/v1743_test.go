package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// v1.7.43：测速页 IP 端点只采信本机 nginx 传的头，非本机伪造不采信。
func TestSpeedtestIPTrust(t *testing.T) {
	mux := speedtestMux()
	get := func(remote, xff string) string {
		req := httptest.NewRequest(http.MethodGet, "/ip", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("/ip 返回不是 JSON: %s", rec.Body.String())
		}
		return out["ip"]
	}
	if ip := get("127.0.0.1:1234", "203.0.113.77, 127.0.0.1"); ip != "203.0.113.77" {
		t.Fatalf("本机 nginx 传的 XFF 应采信，拿到 %s", ip)
	}
	if ip := get("198.51.100.9:1234", "203.0.113.77"); ip != "198.51.100.9" {
		t.Fatalf("非本机伪造 XFF 不应采信，拿到 %s", ip)
	}
	if ip := get("127.0.0.1:1234", ""); ip != "127.0.0.1" {
		t.Fatalf("链路里真实 IP 丢了时端点如实返回回环（页面端再兜底），拿到 %s", ip)
	}
}

// v1.7.43：测速页有仪表/IP 显示/抖动/失败明示，IP 拿不到真实值时
// 页面端查询兜底且不显示回环。
func TestSpeedtestPageElements(t *testing.T) {
	for _, want := range []string{
		`id="arc"`, `id="ip"`, `id="jitter"`, `id="err"`,
		"下载测速失败", "上传测速失败", "延迟测速失败",
		"isPublicIP", "ipapi.co", "api.ipify.org",
		"你的 IP",
	} {
		if !strings.Contains(speedtestPage, want) {
			t.Fatalf("测速页缺 %q", want)
		}
	}
}

// v1.7.43：伪装站 nginx 配置带测速所需项（Expect 吃掉防上传挂死、
// 响应不缓冲、gzip 关）。
func TestSelfStealNginxConfSpeedItems(t *testing.T) {
	st := selfStealState{Domain: "speed.example.com", Service: selfStealSpeedtest,
		NginxPort: 8443, SpeedPort: 18081}
	conf := buildSelfStealNginxConf(st, "/cert.pem", "/key.pem")
	for _, want := range []string{
		"client_max_body_size 0;",
		"proxy_request_buffering off;",
		"proxy_buffering off;",
		`proxy_set_header Expect "";`,
		"gzip off;",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("伪装站 nginx 配置缺 %q:\n%s", want, conf)
		}
	}
}

// v1.7.43：「更新伪装站」对存量测速站重写 nginx 配置并刷新监听，
// 不用删节点重建；没开启时明确报错。
func TestUpdateSelfStealSpeedtest(t *testing.T) {
	lp, _ := setupPanel(t)
	writeSelfStealCert(t, lp, "speed.example.com")
	t.Cleanup(stopSpeedtestServer)

	if _, err := updateSelfSteal(); err == nil {
		t.Fatal("伪装站没开启时更新应报错")
	}
	if _, err := enableSelfSteal("speed.example.com", selfStealSpeedtest); err != nil {
		t.Fatalf("开启测速伪装站失败: %v", err)
	}
	// 模拟存量旧配置：把站点配置改回没有测速项的旧样子。
	confPath := filepath.Join(lp.NginxConfDir, selfStealNginxConf)
	if err := os.WriteFile(confPath, []byte("# old conf\n"), 0644); err != nil {
		t.Fatal(err)
	}
	summary, err := updateSelfSteal()
	if err != nil {
		t.Fatalf("更新伪装站失败: %v", err)
	}
	if !strings.Contains(summary, "测速站已刷新") || !strings.Contains(summary, "nginx") {
		t.Fatalf("更新摘要应说清更新了什么: %s", summary)
	}
	blob, err := os.ReadFile(confPath)
	if err != nil || !strings.Contains(string(blob), "proxy_buffering off;") {
		t.Fatalf("更新后 nginx 配置应重写带测速项: %v\n%s", err, blob)
	}
	if st := loadSelfStealState(); !st.Enabled || !speedtestRunning() {
		t.Fatalf("更新后伪装站应仍开启且监听在跑: %+v", st)
	}
}

func makeDriveTarball(t *testing.T, member, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: member, Mode: 0755, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// v1.7.43：网盘二进制更新——新版替换、已是最新不下载、新版起不来
// 恢复旧版；网盘文件不动。
func TestUpdateDriveBinary(t *testing.T) {
	setupPanel(t)
	// 重启单元要走 systemctl：容器里没 systemd，假装有，命令交给 setupPanel
	// 的假执行器。
	oldHasCmd := hasCmd
	hasCmd = func(name string) bool { return name == "systemctl" }
	t.Cleanup(func() { hasCmd = oldHasCmd })
	tarball := makeDriveTarball(t, "filebrowser", "new-binary-v2")
	sum := sha256.Sum256(tarball)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			blob, _ := json.Marshal(map[string]any{
				"tag_name": "v2.0.0",
				"assets": []map[string]any{{
					"name":                 "linux-amd64-filebrowser.tar.gz",
					"browser_download_url": srv.URL + "/pkg.tar.gz",
					"digest":               "sha256:" + hex.EncodeToString(sum[:]),
				}},
			})
			_, _ = w.Write(blob)
		case r.URL.Path == "/pkg.tar.gz":
			_, _ = w.Write(tarball)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()
	oldWait := selfStealWaitHTTP
	selfStealWaitHTTP = func(int, time.Duration) error { return nil }
	defer func() { selfStealWaitHTTP = oldWait }()

	dir := t.TempDir()
	bin := filepath.Join(dir, "filebrowser")
	dataFile := filepath.Join(dir, "files", "keep.txt")
	if err := os.MkdirAll(filepath.Dir(dataFile), 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(bin, []byte("old-binary-v1"), 0755)
	_ = os.WriteFile(dataFile, []byte("user data"), 0644)

	// 已是最新：不下载不替换。
	ver, updated, err := updateDriveBinary("filebrowser/filebrowser", "filebrowser",
		bin, selfStealFBUnit, 18082, "v2.0.0", "linux", "amd64", "filebrowser")
	if err != nil || updated || ver != "v2.0.0" {
		t.Fatalf("已是最新应跳过: ver=%s updated=%v err=%v", ver, updated, err)
	}
	if blob, _ := os.ReadFile(bin); string(blob) != "old-binary-v1" {
		t.Fatal("已是最新时不应替换二进制")
	}

	// 有新版：替换成功，备份清掉，用户文件不动。
	ver, updated, err = updateDriveBinary("filebrowser/filebrowser", "filebrowser",
		bin, selfStealFBUnit, 18082, "v1.0.0", "linux", "amd64", "filebrowser")
	if err != nil || !updated || ver != "v2.0.0" {
		t.Fatalf("更新到新版失败: ver=%s updated=%v err=%v", ver, updated, err)
	}
	if blob, _ := os.ReadFile(bin); string(blob) != "new-binary-v2" {
		t.Fatalf("二进制应换成新版，拿到 %s", blob)
	}
	if pathExists(bin + ".bak") {
		t.Fatal("更新成功后备份应清掉")
	}
	if blob, _ := os.ReadFile(dataFile); string(blob) != "user data" {
		t.Fatal("网盘用户文件不应被动")
	}

	// 新版起不来：恢复旧版并报错。
	_ = os.WriteFile(bin, []byte("old-binary-v1"), 0755)
	selfStealWaitHTTP = func(int, time.Duration) error { return fmt.Errorf("no answer") }
	ver, updated, err = updateDriveBinary("filebrowser/filebrowser", "filebrowser",
		bin, selfStealFBUnit, 18082, "v1.0.0", "linux", "amd64", "filebrowser")
	if err == nil || updated || ver != "v1.0.0" {
		t.Fatalf("新版起不来应报错保留旧版: ver=%s updated=%v err=%v", ver, updated, err)
	}
	if blob, _ := os.ReadFile(bin); string(blob) != "old-binary-v1" {
		t.Fatalf("失败后应恢复旧二进制，拿到 %s", blob)
	}
}
