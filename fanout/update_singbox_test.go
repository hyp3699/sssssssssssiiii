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
	// 同版本号但本机是缺标记的老构建（同版本重打前）：提示更新。
	// 2026-12-24 实测：v1.14.11 重打三次，旧逻辑只查 Vision 标记，
	// 面板报已是最新、更新按钮不给，PROXY protocol 解不了禁。
	fake.out[lp.Bin+" version"] = "sing-box version v1.14.8\n\nTags: with_vless_vision_encryption\n"
	if err := os.WriteFile(lp.Bin, []byte("inbound_ip_limits trusted_source_header"), 0755); err != nil {
		t.Fatal(err)
	}
	st, err = checkSingboxUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if !st.HasUpdate || !st.Reinstall {
		t.Errorf("同版本缺 fanout_proxy_protocol_v1 标记应提示重装，实际 has=%v reinstall=%v", st.HasUpdate, st.Reinstall)
	}
	// 标记齐全的同版本最新构建：不提示更新，但允许手动重装同版本。
	if err := os.WriteFile(lp.Bin, []byte("inbound_ip_limits inbound_allowed_provinces trusted_source_header fanout_proxy_protocol_v1 trusted_source_rules"), 0755); err != nil {
		t.Fatal(err)
	}
	st, err = checkSingboxUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.HasUpdate {
		t.Error("已经是 v1.14.8 且标记齐全时不应提示更新")
	}
	if !st.Reinstall {
		t.Error("同版本号应允许手动重装最新包")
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

// fetchSingboxReleases 每页 100 条；第一页被 fanout-v* 占满时继续翻页，
// 草稿/预发布的 -xhttp-limiter 不算命中，不会让翻页提前停下。
func TestFetchSingboxReleasesPaginates(t *testing.T) {
	oldAPI := githubAPI
	defer func() { githubAPI = oldAPI }()
	var pages []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/hyp3699/sssssssssssiiii/releases" {
			http.NotFound(w, r)
			return
		}
		if pp := r.URL.Query().Get("per_page"); pp != "100" {
			t.Errorf("per_page 应为 100，实际 %q", pp)
		}
		page := r.URL.Query().Get("page")
		pages = append(pages, page)
		var out []map[string]any
		if page == "1" {
			for i := 0; i < 98; i++ {
				out = append(out, map[string]any{"tag_name": "fanout-v1.7.68"})
			}
			out = append(out, map[string]any{"tag_name": "v1.14.11-xhttp-limiter", "draft": true})
			out = append(out, map[string]any{"tag_name": "v1.14.11-xhttp-limiter", "prerelease": true})
		} else {
			out = append(out, map[string]any{"tag_name": "v1.14.10-xhttp-limiter"})
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	githubAPI = srv.URL
	rels, err := fetchSingboxReleases()
	if err != nil {
		t.Fatalf("fetchSingboxReleases: %v", err)
	}
	if rel := pickSingboxRelease(rels); rel == nil || rel.TagName != "v1.14.10-xhttp-limiter" {
		t.Fatalf("应翻到第 2 页找到 v1.14.10-xhttp-limiter，实际 %+v", rel)
	}
	if len(pages) != 2 || pages[0] != "1" || pages[1] != "2" {
		t.Fatalf("应依次请求第 1、2 页，实际 %v", pages)
	}
}

// 第一页命中目标后不再翻第 2 页（即使第一页刚好 100 条）。
func TestFetchSingboxReleasesStopsOnHit(t *testing.T) {
	oldAPI := githubAPI
	defer func() { githubAPI = oldAPI }()
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		out := make([]map[string]any, 0, 100)
		for i := 0; i < 99; i++ {
			out = append(out, map[string]any{"tag_name": "fanout-v1.7.68"})
		}
		out = append(out, map[string]any{"tag_name": "v1.14.10-xhttp-limiter"})
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	githubAPI = srv.URL
	rels, err := fetchSingboxReleases()
	if err != nil {
		t.Fatalf("fetchSingboxReleases: %v", err)
	}
	if rel := pickSingboxRelease(rels); rel == nil || rel.TagName != "v1.14.10-xhttp-limiter" {
		t.Fatalf("第一页就应命中目标，实际 %+v", rel)
	}
	if requests != 1 {
		t.Fatalf("命中后不应再翻页，实际请求 %d 次", requests)
	}
}

// 返回不足 100 条即到底；每页都满且没命中时最多翻 5 页。
func TestFetchSingboxReleasesStopsAtShortPageAndMaxPages(t *testing.T) {
	oldAPI := githubAPI
	defer func() { githubAPI = oldAPI }()

	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		_ = json.NewEncoder(w).Encode([]map[string]any{{"tag_name": "fanout-v1.7.68"}})
	}))
	githubAPI = srv.URL
	rels, err := fetchSingboxReleases()
	srv.Close()
	if err != nil || len(rels) != 1 {
		t.Fatalf("不足一页应正常返回 1 条，实际 %d 条 err=%v", len(rels), err)
	}
	if requests != 1 {
		t.Fatalf("不足一页应立即停止，实际请求 %d 次", requests)
	}

	requests = 0
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		out := make([]map[string]any, 0, 100)
		for i := 0; i < 100; i++ {
			out = append(out, map[string]any{"tag_name": "fanout-v1.7.68"})
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv2.Close()
	githubAPI = srv2.URL
	rels, err = fetchSingboxReleases()
	if err != nil {
		t.Fatalf("fetchSingboxReleases: %v", err)
	}
	if len(rels) != 500 {
		t.Fatalf("最多应翻 5 页共 500 条，实际 %d 条", len(rels))
	}
	if requests != 5 {
		t.Fatalf("最多应请求 5 页，实际 %d 次", requests)
	}
}

// v1.10.3：同版本重打用 -xhttp-limiter-rN 新 tag（如 r2），pickSingboxRelease
// 要认并能挑出来（releases 列表按时间倒序，r2 在前）；普通 -xhttp 与
// 畸形后缀（-rc1 / -rx）跳过；固定哈希表里有 r2 双架构条目。
func TestPickSingboxReleaseRebuildSuffix(t *testing.T) {
	rels := []releaseInfo{
		{TagName: "v1.14.11-xhttp"},
		{TagName: "v1.14.11-xhttp-limiter-rc1"},
		{TagName: "v1.14.11-xhttp-limiter-rx"},
		{TagName: "v1.14.11-xhttp-limiter-r2", Body: "r2 notes"},
		{TagName: "v1.14.11-xhttp-limiter"},
	}
	got := pickSingboxRelease(rels)
	if got == nil || got.TagName != "v1.14.11-xhttp-limiter-r2" {
		t.Fatalf("应挑 v1.14.11-xhttp-limiter-r2，实际 %+v", got)
	}
	// 草稿/预发布的 r2 跳过，回落到旧后缀正式版。
	draft := []releaseInfo{
		{TagName: "v1.14.11-xhttp-limiter-r3", Draft: true},
		{TagName: "v1.14.11-xhttp-limiter-r2", Prerelease: true},
		{TagName: "v1.14.11-xhttp-limiter"},
	}
	if got := pickSingboxRelease(draft); got == nil || got.TagName != "v1.14.11-xhttp-limiter" {
		t.Fatalf("草稿/预发布 r2 应跳过并回落到旧后缀正式版，实际 %+v", got)
	}
	for arch, want := range map[string]string{
		"amd64": "dbfa646fe238b1d726b17e7550671c79a4b72ee0fb322ef5c46e510a99fa2d54",
		"arm64": "f59f8a4fb097771c7114bce5b6c415cc7bb13c8fa20ad73f64cc0e6c1a39e19f",
	} {
		key := "v1.14.11-xhttp-limiter-r2/linux-" + arch
		if singboxPinnedHashes[key] != want {
			t.Errorf("%s 固定哈希应为 %s，实际 %q", key, want, singboxPinnedHashes[key])
		}
	}
	for arch, want := range map[string]string{
		"amd64": "6ccca082a7665a5a2a113d6ec12ffb65b832f92c62c2493034dd300de9d6297f",
		"arm64": "85a2b5982ee570af4d1112429e0c2290a892a5d0e685c67721956a9627c7f8c2",
	} {
		key := "v1.14.12-xhttp-limiter/linux-" + arch
		if singboxPinnedHashes[key] != want {
			t.Errorf("%s 固定哈希应为 %s，实际 %q", key, want, singboxPinnedHashes[key])
		}
	}
	for arch, want := range map[string]string{
		"amd64": "35a4721b33b1b250067feed27c4b449229ea0fa2fa50a099243fd96b3b9231f7",
		"arm64": "d139e0a33af56dbb36a43d7f29b25a8ebb5f113c06207b9316c9bfbda026e4fd",
	} {
		key := "v1.14.13-xhttp-limiter/linux-" + arch
		if singboxPinnedHashes[key] != want {
			t.Errorf("%s 固定哈希应为 %s，实际 %q", key, want, singboxPinnedHashes[key])
		}
	}
}
