package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- v1.5.24：系统页 sing-box 网页更新 ----

func TestPickSingboxRelease(t *testing.T) {
	rels := []releaseInfo{
		{TagName: "v1.14.9-xhttp", Draft: false, Prerelease: false},
		{TagName: "v1.14.9-xhttp-limiter", Draft: false, Prerelease: true},
		{TagName: "v1.14.8-xhttp-limiter", Draft: true, Prerelease: false},
		{TagName: "v1.14.7-xhttp-limiter", Draft: false, Prerelease: false},
		{TagName: "v1.14.6-xhttp-limiter", Draft: false, Prerelease: false},
	}
	// releases API 按时间倒序：普通 xhttp 版再新也不取，预发布与草稿跳过，
	// 取到的应是 v1.14.7-xhttp-limiter。
	got := pickSingboxRelease(rels)
	if got == nil || got.TagName != "v1.14.7-xhttp-limiter" {
		t.Fatalf("应挑 v1.14.7-xhttp-limiter，实际 %+v", got)
	}
	if got := pickSingboxRelease([]releaseInfo{{TagName: "v1.14.9-xhttp"}}); got != nil {
		t.Fatalf("没有 limiter 版时应返回 nil，实际 %+v", got)
	}
	if got := pickSingboxRelease(nil); got != nil {
		t.Fatalf("空列表应返回 nil，实际 %+v", got)
	}
}

func TestParseSingboxVersionString(t *testing.T) {
	if got := parseSingboxVersionString("sing-box version v1.14.7\n\nEnvironment: go1.26.0 linux/amd64\n"); got != "v1.14.7" {
		t.Errorf("应解析出 v1.14.7，实际 %q", got)
	}
	if got := parseSingboxVersionString("sing-box version 1.14.7\n"); got != "1.14.7" {
		t.Errorf("不带 v 也应解析出 1.14.7，实际 %q", got)
	}
	if got := parseSingboxVersionString("nothing here\n"); got != "" {
		t.Errorf("解析不出时应返回空，实际 %q", got)
	}
}

// singboxTestServer 搭一个假 GitHub：releases 列表 + tar.gz 下载。
func singboxTestServer(t *testing.T, rels []releaseInfo, blobs map[string][]byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/hyp3699/sssssssssssiiii/releases", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rels)
	})
	mux.HandleFunc("/dl/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/dl/")
		b, ok := blobs[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// tarballWithBinary 把一个文件打成 tar.gz（成员名 sing-box）。
func tarballWithBinary(t *testing.T, name string, blob []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(blob))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(blob); err != nil {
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

func TestCheckSingboxUpdate(t *testing.T) {
	lp, fake := setupPanel(t)
	oldAPI := githubAPI
	githubAPI = ""
	defer func() { githubAPI = oldAPI }()
	// 当前二进制是 v1.14.7；远端最新 limiter 是 v1.14.8，普通 xhttp 版再新也不取。
	fake.out[lp.Bin+" version"] = "sing-box version v1.14.7\n\nEnvironment: go1.26.0 linux/amd64\n"
	srv := singboxTestServer(t, []releaseInfo{
		{TagName: "v1.14.9-xhttp"},
		{TagName: "v1.14.8-xhttp-limiter", Body: "limiter 更新说明", HTMLURL: "https://example.invalid/r/1.14.8"},
		{TagName: "v1.14.7-xhttp-limiter"},
	}, nil)
	githubAPI = srv.URL
	st, err := checkSingboxUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.Current != "v1.14.7" {
		t.Errorf("当前版本应为 v1.14.7，实际 %q", st.Current)
	}
	if st.Latest != "v1.14.8-xhttp-limiter" {
		t.Errorf("最新版应为 v1.14.8-xhttp-limiter，实际 %q", st.Latest)
	}
	if !st.HasUpdate {
		t.Error("1.14.7 → 1.14.8 应有更新")
	}
	if st.Notes != "limiter 更新说明" {
		t.Errorf("更新说明不对: %q", st.Notes)
	}
	// 已经是最新时不提示更新。
	fake.out[lp.Bin+" version"] = "sing-box version v1.14.8\n"
	st, err = checkSingboxUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.HasUpdate {
		t.Error("已经是 v1.14.8 时不应提示更新")
	}
}

func TestApplySingboxUpdateSuccess(t *testing.T) {
	bin := os.Getenv("FANOUT_SINGBOX_BIN")
	if bin == "" {
		t.Skip("没设 FANOUT_SINGBOX_BIN，跳过 sing-box 更新实测")
	}
	lp, fake := setupPanel(t)
	_ = fake
	newBinBytes, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	// 旧二进制先放一个假内容，更新后应被真二进制替换，.bak 留着旧内容。
	oldBytes := []byte("OLD-BINARY")
	if err := os.WriteFile(lp.Bin, oldBytes, 0755); err != nil {
		t.Fatal(err)
	}
	// 配置目录放一份最小配置，让新二进制 check 能过。
	if err := os.WriteFile(filepath.Join(lp.ConfDir, "config.json"),
		[]byte(`{"log":{"level":"error"},"outbounds":[{"type":"direct","tag":"direct"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	assetName := "sing-box-linux-" + assetArch() + ".tar.gz"
	// 目标 Release 的版本号跟本地这颗二进制一致（从 version 输出取），
	// 换哪颗 FANOUT_SINGBOX_BIN 都能用测试服务器跑通。
	verOut, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("读本地 sing-box 版本失败: %v %s", err, verOut)
	}
	verTok := strings.TrimPrefix(reSemverToken.FindString(string(verOut)), "v")
	if verTok == "" {
		t.Fatalf("认不出本地 sing-box 版本号: %s", verOut)
	}
	tagName := "v" + verTok + "-xhttp-limiter"
	// 资产 URL 指到本机测试服务器（handler 请求时才读 rels，建完再填 URL 来得及）。
	rels := []releaseInfo{{TagName: tagName, Assets: []releaseAsset{{Name: assetName, URL: ""}}}}
	blobs := map[string][]byte{assetName: tarballWithBinary(t, "sing-box", newBinBytes)}
	srv := singboxTestServer(t, rels, blobs)
	rels[0].Assets[0].URL = srv.URL + "/dl/" + assetName
	// S5：给这个测试包钉哈希（Release 里没有 checksums.txt），否则直接拒绝。
	pinKey := tagName + "/linux-" + assetArch()
	sum := sha256.Sum256(blobs[assetName])
	singboxPinnedHashes[pinKey] = hex.EncodeToString(sum[:])
	t.Cleanup(func() { delete(singboxPinnedHashes, pinKey) })
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	// 重启步骤在单测里不真做，只记录被调了。
	restarted := 0
	oldRestart := restartSingboxForUpdate
	restartSingboxForUpdate = func() error { restarted++; return nil }
	defer func() { restartSingboxForUpdate = oldRestart }()

	j := &updateJob{Kind: "sing-box"}
	applySingboxUpdate(j)
	snap := j.snapshot()
	if !snap.Done || snap.Err != "" {
		t.Fatalf("更新应成功，实际 stage=%q err=%q", snap.Stage, snap.Err)
	}
	if restarted != 1 {
		t.Errorf("重启应恰好调 1 次，实际 %d 次", restarted)
	}
	after, err := os.ReadFile(lp.Bin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, newBinBytes) {
		t.Error("更新后二进制应是新版本内容")
	}
	bak, err := os.ReadFile(lp.Bin + ".bak")
	if err != nil {
		t.Fatalf("应留下 .bak 备份: %v", err)
	}
	if !bytes.Equal(bak, oldBytes) {
		t.Error(".bak 应是旧二进制内容")
	}
	// 阶段应走过下载→校验→替换→重启。
	if snap.Stage != "已完成" {
		t.Errorf("完成时阶段应为“已完成”，实际 %q", snap.Stage)
	}
}

func TestApplySingboxUpdateBadVersionRefused(t *testing.T) {
	lp, _ := setupPanel(t)
	// 假二进制：version 报 v9.9.9，check 恒过。版本对不上必须拒绝，且旧二进制不动。
	script := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version v9.9.9\"; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(lp.Bin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	assetName := "sing-box-linux-" + assetArch() + ".tar.gz"
	rels := []releaseInfo{{TagName: "v1.14.7-xhttp-limiter", Assets: []releaseAsset{{Name: assetName, URL: ""}}}}
	tarball := tarballWithBinary(t, "sing-box", []byte(script))
	srv := singboxTestServer(t, rels, map[string][]byte{assetName: tarball})
	rels[0].Assets[0].URL = srv.URL + "/dl/" + assetName
	// S5：给这个测试包钉哈希，让它能过哈希关、走到版本校验那一步。
	pinKey := "v1.14.7-xhttp-limiter/linux-" + assetArch()
	sum := sha256.Sum256(tarball)
	singboxPinnedHashes[pinKey] = hex.EncodeToString(sum[:])
	t.Cleanup(func() { delete(singboxPinnedHashes, pinKey) })
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	restarted := 0
	oldRestart := restartSingboxForUpdate
	restartSingboxForUpdate = func() error { restarted++; return nil }
	defer func() { restartSingboxForUpdate = oldRestart }()

	j := &updateJob{Kind: "sing-box"}
	applySingboxUpdate(j)
	snap := j.snapshot()
	if snap.Done && snap.Err == "" {
		t.Fatal("版本对不上的包应被拒绝")
	}
	if !strings.Contains(snap.Err, "不是目标") {
		t.Errorf("失败原因应提到版本不对，实际 %q", snap.Err)
	}
	if restarted != 0 {
		t.Errorf("校验失败时不应重启，实际重启 %d 次", restarted)
	}
	after, _ := os.ReadFile(lp.Bin)
	if string(after) != "OLD-BINARY" {
		t.Error("校验失败时旧二进制不能动")
	}
	if _, err := os.Stat(lp.Bin + ".bak"); err == nil {
		t.Error("校验失败在备份之前，不应留下 .bak")
	}
}

func TestStartUpdateJobRejectsConcurrent(t *testing.T) {
	oldJobs := updateJobs
	updateJobs = map[string]*updateJob{}
	defer func() { updateJobs = oldJobs }()
	started := make(chan struct{})
	release := make(chan struct{})
	_, err := startUpdateJob("sing-box", "v1.14.8-xhttp-limiter", func(j *updateJob) {
		close(started)
		<-release
		j.finish(nil)
	})
	if err != nil {
		t.Fatalf("第一次启动应成功: %v", err)
	}
	<-started
	if _, err := startUpdateJob("sing-box", "v1.14.8-xhttp-limiter", func(j *updateJob) { j.finish(nil) }); err == nil {
		t.Error("同类作业正在跑时应拒绝再启动")
	}
	close(release)
	// 等第一个作业结束（最多 2 秒）。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := updateJobStatus("sing-box"); st != nil && st.Done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := startUpdateJob("sing-box", "v1.14.8-xhttp-limiter", func(j *updateJob) { j.finish(nil) }); err != nil {
		t.Errorf("前一个作业结束后应能再启动: %v", err)
	}
}
