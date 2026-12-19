package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// ---- v1.5.28：cf隧道卡片上的“更新 cloudflared” ----

func TestParseCloudflaredVersion(t *testing.T) {
	if got := parseCloudflaredVersion("cloudflared version 2026.12.0 (built 2026-12-02-0000)\n"); got != "2026.12.0" {
		t.Errorf("应解析出 2026.12.0，实际 %q", got)
	}
	if got := parseCloudflaredVersion("cloudflared version 2024.8.3\n"); got != "2024.8.3" {
		t.Errorf("应解析出 2024.8.3，实际 %q", got)
	}
	if got := parseCloudflaredVersion("nothing here\n"); got != "" {
		t.Errorf("解析不出时应返回空，实际 %q", got)
	}
}

func TestCloudflaredReleaseChecksum(t *testing.T) {
	body := "### SHA256 Checksums:\n```\n" +
		"cloudflared-linux-amd64: cb3b1ba59a1910e0d74e55ebfef0d64bb1ca642d4f83d060c2b495bcb5be4155\n" +
		"cloudflared-linux-arm64: 54198dea63f02b8733290773f3b9818a60e0ac844fecdbf3b85b9d63849c8614\n" +
		"```\n"
	if got := cloudflaredReleaseChecksum(body, "cloudflared-linux-amd64"); got != "cb3b1ba59a1910e0d74e55ebfef0d64bb1ca642d4f83d060c2b495bcb5be4155" {
		t.Errorf("应解析出 amd64 的校验和，实际 %q", got)
	}
	if got := cloudflaredReleaseChecksum(body, "cloudflared-linux-386"); got != "" {
		t.Errorf("没有的资产应返回空，实际 %q", got)
	}
	if got := cloudflaredReleaseChecksum("没有校验和列表", "cloudflared-linux-amd64"); got != "" {
		t.Errorf("正文里没有列表应返回空，实际 %q", got)
	}
}

// cloudflaredTestServer 搭一个假 GitHub：releases/latest + 二进制下载。
// rel 用指针传：建完服务器再把资产 URL 填进去，请求时才读，
// 这样 URL 里能用服务器自己的地址。
func cloudflaredTestServer(t *testing.T, rel *releaseInfo, blobs map[string][]byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/cloudflare/cloudflared/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rel)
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

// cloudflaredFakeRelease 造一个假 Release：资产 URL 先留空（建完服务器再填），
// 正文里带该资产的真实 SHA256。
func cloudflaredFakeRelease(t *testing.T, assetName string, blob []byte) releaseInfo {
	t.Helper()
	sum := sha256.Sum256(blob)
	return releaseInfo{
		TagName: "2026.12.0",
		Body:    "### SHA256 Checksums:\n```\n" + assetName + ": " + hex.EncodeToString(sum[:]) + "\n```\n",
		HTMLURL: "https://example.invalid/r/2026.12.0",
		Assets:  []releaseAsset{{Name: assetName, URL: ""}},
	}
}

func TestCheckCloudflaredUpdate(t *testing.T) {
	lp, fake := setupPanel(t)
	fake.out["uname -m"] = "x86_64"
	_ = os.WriteFile(lp.QuickBin, []byte("#!/bin/sh\n"), 0755)
	fake.out[lp.QuickBin+" --version"] = "cloudflared version 2026.11.0 (built 2026-11-01-0000)\n"
	assetName := "cloudflared-linux-amd64"
	rel := cloudflaredFakeRelease(t, assetName, []byte("NEW-BINARY"))
	srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte("NEW-BINARY")})
	rel.Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()
	st, err := checkCloudflaredUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.Current != "2026.11.0" {
		t.Errorf("当前版本应为 2026.11.0，实际 %q", st.Current)
	}
	if st.Latest != "2026.12.0" {
		t.Errorf("最新版应为 2026.12.0，实际 %q", st.Latest)
	}
	if !st.HasUpdate {
		t.Error("2026.11.0 → 2026.12.0 应有更新")
	}
	// 已经是最新时不提示更新。
	fake.out[lp.QuickBin+" --version"] = "cloudflared version 2026.12.0 (built 2026-12-02-0000)\n"
	st, err = checkCloudflaredUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.HasUpdate {
		t.Error("已经是 2026.12.0 时不应提示更新")
	}
	// 没装过时当前版本为空，也应提示更新。
	_ = os.Remove(lp.QuickBin)
	st, err = checkCloudflaredUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.Current != "" || !st.HasUpdate {
		t.Errorf("没装过时当前应为空且有更新，实际 %+v", st)
	}
}

func TestApplyCloudflaredUpdateSuccess(t *testing.T) {
	lp, fake := setupPanel(t)
	fake.out["uname -m"] = "x86_64"
	oldScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.11.0 (built old)\"; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(lp.QuickBin, []byte(oldScript), 0755); err != nil {
		t.Fatal(err)
	}
	newScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.12.0 (built 2026-12-02-0000)\"; exit 0; fi\nexit 0\n"
	assetName := "cloudflared-linux-amd64"
	rel := cloudflaredFakeRelease(t, assetName, []byte(newScript))
	srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte(newScript)})
	rel.Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	j := &updateJob{Kind: "cloudflared"}
	applyCloudflaredUpdate(j)
	snap := j.snapshot()
	if !snap.Done || snap.Err != "" {
		t.Fatalf("更新应成功，实际 stage=%q err=%q", snap.Stage, snap.Err)
	}
	if snap.Stage != "已完成" {
		t.Errorf("完成时阶段应为“已完成”，实际 %q", snap.Stage)
	}
	after, err := os.ReadFile(lp.QuickBin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, []byte(newScript)) {
		t.Error("更新后二进制应是新版本内容")
	}
	bak, err := os.ReadFile(lp.QuickBin + ".bak")
	if err != nil {
		t.Fatalf("应留下 .bak 备份: %v", err)
	}
	if !bytes.Equal(bak, []byte(oldScript)) {
		t.Error(".bak 应是旧二进制内容")
	}
}

// TestApplyCloudflaredUpdateRestartsRunningTunnels：正在跑的隧道在换完后
// 要重启一次（让新版生效），且新二进制确实在跑。
func TestApplyCloudflaredUpdateRestartsRunningTunnels(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	fake.out["uname -m"] = "x86_64"
	oldWait := cloudflaredRestartWait
	cloudflaredRestartWait = 0
	t.Cleanup(func() { cloudflaredRestartWait = oldWait })
	oldScript, _ := os.ReadFile(lp.QuickBin)
	newScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.12.0 (built 2026-12-02-0000)\"; exit 0; fi\nexit 0\n"
	assetName := "cloudflared-linux-amd64"
	rel := cloudflaredFakeRelease(t, assetName, []byte(newScript))
	srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte(newScript)})
	rel.Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	j := &updateJob{Kind: "cloudflared"}
	applyCloudflaredUpdate(j)
	snap := j.snapshot()
	if !snap.Done || snap.Err != "" {
		t.Fatalf("更新应成功，实际 stage=%q err=%q", snap.Stage, snap.Err)
	}
	if !fake.has("systemctl restart cf-quick-vmess-ws-1") {
		t.Error("正在跑的隧道应在换完后重启一次")
	}
	after, _ := os.ReadFile(lp.QuickBin)
	if !bytes.Equal(after, []byte(newScript)) {
		t.Error("更新后二进制应是新版本内容")
	}
	bak, _ := os.ReadFile(lp.QuickBin + ".bak")
	if !bytes.Equal(bak, oldScript) {
		t.Error(".bak 应是旧二进制内容")
	}
}

// TestApplyCloudflaredUpdateRestartFailRollsBack：重启隧道失败时回滚旧二进制。
func TestApplyCloudflaredUpdateRestartFailRollsBack(t *testing.T) {
	lp, fake, _ := setupQuickVmessWS(t)
	fake.out["uname -m"] = "x86_64"
	oldWait := cloudflaredRestartWait
	cloudflaredRestartWait = 0
	t.Cleanup(func() { cloudflaredRestartWait = oldWait })
	oldScript, _ := os.ReadFile(lp.QuickBin)
	newScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.12.0 (built 2026-12-02-0000)\"; exit 0; fi\nexit 0\n"
	assetName := "cloudflared-linux-amd64"
	rel := cloudflaredFakeRelease(t, assetName, []byte(newScript))
	srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte(newScript)})
	rel.Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()
	// 建站时的 restart 已经过了，之后再让 restart 失败。
	fake.fail = []string{"systemctl restart"}

	j := &updateJob{Kind: "cloudflared"}
	applyCloudflaredUpdate(j)
	snap := j.snapshot()
	if snap.Done && snap.Err == "" {
		t.Fatal("重启失败时更新应报错")
	}
	if !strings.Contains(snap.Err, "已回滚旧版本") {
		t.Errorf("失败原因应提到已回滚，实际 %q", snap.Err)
	}
	after, _ := os.ReadFile(lp.QuickBin)
	if !bytes.Equal(after, oldScript) {
		t.Error("重启失败时应回滚旧二进制")
	}
}

func TestApplyCloudflaredUpdateBadChecksumRefused(t *testing.T) {
	lp, fake := setupPanel(t)
	fake.out["uname -m"] = "x86_64"
	if err := os.WriteFile(lp.QuickBin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	newScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.12.0 (built 2026-12-02-0000)\"; exit 0; fi\nexit 0\n"
	assetName := "cloudflared-linux-amd64"
	// 正文里的校验和是错的（64 个 0），包本身没问题。
	rel := releaseInfo{
		TagName: "2026.12.0",
		Body:    "### SHA256 Checksums:\n```\n" + assetName + ": " + strings.Repeat("0", 64) + "\n```\n",
		Assets:  []releaseAsset{{Name: assetName, URL: ""}},
	}
	srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte(newScript)})
	rel.Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	j := &updateJob{Kind: "cloudflared"}
	applyCloudflaredUpdate(j)
	snap := j.snapshot()
	if snap.Done && snap.Err == "" {
		t.Fatal("校验和对不上的包应被拒绝")
	}
	if !strings.Contains(snap.Err, "SHA256 对不上") {
		t.Errorf("失败原因应提到 SHA256 对不上，实际 %q", snap.Err)
	}
	after, _ := os.ReadFile(lp.QuickBin)
	if string(after) != "OLD-BINARY" {
		t.Error("校验失败时旧二进制不能动")
	}
	if _, err := os.Stat(lp.QuickBin + ".bak"); err == nil {
		t.Error("校验失败在备份之前，不应留下 .bak")
	}
}

func TestApplyCloudflaredUpdateNoChecksumRefused(t *testing.T) {
	lp, fake := setupPanel(t)
	fake.out["uname -m"] = "x86_64"
	if err := os.WriteFile(lp.QuickBin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	newScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.12.0 (built 2026-12-02-0000)\"; exit 0; fi\nexit 0\n"
	assetName := "cloudflared-linux-amd64"
	// 正文里根本没有校验和列表。
	rel := releaseInfo{
		TagName: "2026.12.0",
		Body:    "新版本说明，没有校验和。",
		Assets:  []releaseAsset{{Name: assetName, URL: ""}},
	}
	srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte(newScript)})
	rel.Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	j := &updateJob{Kind: "cloudflared"}
	applyCloudflaredUpdate(j)
	snap := j.snapshot()
	if snap.Done && snap.Err == "" {
		t.Fatal("正文里没有校验和时应拒绝安装")
	}
	if !strings.Contains(snap.Err, "找不到") || !strings.Contains(snap.Err, "SHA256") {
		t.Errorf("失败原因应提到找不到 SHA256，实际 %q", snap.Err)
	}
	after, _ := os.ReadFile(lp.QuickBin)
	if string(after) != "OLD-BINARY" {
		t.Error("校验失败时旧二进制不能动")
	}
}

func TestApplyCloudflaredUpdateBadVersionRefused(t *testing.T) {
	lp, fake := setupPanel(t)
	fake.out["uname -m"] = "x86_64"
	if err := os.WriteFile(lp.QuickBin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	// 假二进制：--version 报旧版本，校验和是对的，版本对不上必须拒绝。
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.11.0 (built old)\"; exit 0; fi\nexit 0\n"
	assetName := "cloudflared-linux-amd64"
	rel := cloudflaredFakeRelease(t, assetName, []byte(script))
	srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte(script)})
	rel.Assets[0].URL = srv.URL + "/dl/" + assetName
	oldAPI := githubAPI
	githubAPI = srv.URL
	defer func() { githubAPI = oldAPI }()

	j := &updateJob{Kind: "cloudflared"}
	applyCloudflaredUpdate(j)
	snap := j.snapshot()
	if snap.Done && snap.Err == "" {
		t.Fatal("版本对不上的包应被拒绝")
	}
	if !strings.Contains(snap.Err, "不是目标") {
		t.Errorf("失败原因应提到版本不对，实际 %q", snap.Err)
	}
	after, _ := os.ReadFile(lp.QuickBin)
	if string(after) != "OLD-BINARY" {
		t.Error("校验失败时旧二进制不能动")
	}
	if _, err := os.Stat(lp.QuickBin + ".bak"); err == nil {
		t.Error("校验失败在备份之前，不应留下 .bak")
	}
}
