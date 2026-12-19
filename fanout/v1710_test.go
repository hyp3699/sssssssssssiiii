package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.10：校验和来源加一档 GitHub API 资产 digest：
// checksums.txt → API digest（仅 sha256）→ 固定哈希表 → 拒绝。

func v1710Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// 假 release JSON：模拟 api.github.com 的真实字段（digest 有/无/非 sha256/格式坏）。
const v1710FakeReleaseJSON = `{
  "tag_name": "v1.14.9-xhttp-limiter",
  "assets": [
    {"name": "sing-box-linux-amd64.tar.gz", "browser_download_url": "https://example.invalid/a", "digest": "sha256:A7AC046C7D579AC82DF318C8E3E3E1A3512CE8A5AC78BA89B113E8CD7FF7BB40"},
    {"name": "sing-box-linux-arm64.tar.gz", "browser_download_url": "https://example.invalid/b", "digest": null},
    {"name": "sha512.tar.gz", "browser_download_url": "https://example.invalid/c", "digest": "sha512:abcd"},
    {"name": "short.tar.gz", "browser_download_url": "https://example.invalid/d", "digest": "sha256:abcd"},
    {"name": "nothex.tar.gz", "browser_download_url": "https://example.invalid/e", "digest": "sha256:` + "zz" + `a7ac046c7d579ac82df318c8e3e3e1a3512ce8a5ac78ba89b113e8cd7ff7bb"}
  ]
}`

func TestV1710AssetDigestFromReleaseJSON(t *testing.T) {
	var rel releaseInfo
	if err := json.Unmarshal([]byte(v1710FakeReleaseJSON), &rel); err != nil {
		t.Fatal(err)
	}
	if got := assetDigestSHA256(&rel, "sing-box-linux-amd64.tar.gz"); got != "a7ac046c7d579ac82df318c8e3e3e1a3512ce8a5ac78ba89b113e8cd7ff7bb40" {
		t.Errorf("应取出小写 sha256，实际 %q", got)
	}
	for _, name := range []string{"sing-box-linux-arm64.tar.gz", "sha512.tar.gz", "short.tar.gz", "nothex.tar.gz", "missing.tar.gz"} {
		if got := assetDigestSHA256(&rel, name); got != "" {
			t.Errorf("%s 不该有可用 digest，实际 %q", name, got)
		}
	}
	if assetDigestSHA256(nil, "x") != "" {
		t.Error("nil release 应返回空")
	}
}

// v1710SingboxCase 写一个 tarball，按需挂 checksums.txt 服务。
func v1710WriteTar(t *testing.T, blob []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sing-box-linux-"+assetArch()+".tar.gz")
	if err := os.WriteFile(p, blob, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func v1710Pin(t *testing.T, tag, sum string) {
	t.Helper()
	key := tag + "/linux-" + assetArch()
	old, had := singboxPinnedHashes[key]
	singboxPinnedHashes[key] = sum
	t.Cleanup(func() {
		if had {
			singboxPinnedHashes[key] = old
		} else {
			delete(singboxPinnedHashes, key)
		}
	})
}

func TestV1710VerifySingboxTarballDigest(t *testing.T) {
	blob := []byte("fake sing-box tarball")
	good := v1710Sum(blob)
	bad := strings.Repeat("0", 64)
	name := "sing-box-linux-" + assetArch() + ".tar.gz"
	tag := "v9.9.10-xhttp-limiter"
	mk := func(digest string, extra ...releaseAsset) *releaseInfo {
		a := []releaseAsset{{Name: name, URL: "https://example.invalid/x", Digest: digest}}
		return &releaseInfo{TagName: tag, Assets: append(a, extra...)}
	}
	p := v1710WriteTar(t, blob)

	// digest 对得上：不需要 checksums.txt、不需要固定哈希。
	if err := verifySingboxTarball(mk("sha256:"+good), name, p); err != nil {
		t.Fatalf("digest 对得上应放行，实际 %v", err)
	}
	// digest 对不上：拒绝。
	if err := verifySingboxTarball(mk("sha256:"+bad), name, p); err == nil || !strings.Contains(err.Error(), "校验和不匹配") {
		t.Fatalf("digest 对不上应拒绝，实际 %v", err)
	}
	// 没 digest、没 checksums.txt、没固定哈希：拒绝。
	if err := verifySingboxTarball(mk(""), name, p); err == nil || !strings.Contains(err.Error(), "没有可用的校验和") {
		t.Fatalf("什么都没有应拒绝，实际 %v", err)
	}
	// 非 sha256 digest 当作没有：没固定哈希就拒绝。
	if err := verifySingboxTarball(mk("sha512:"+good+good), name, p); err == nil || !strings.Contains(err.Error(), "没有可用的校验和") {
		t.Fatalf("非 sha256 digest 不能用，应拒绝，实际 %v", err)
	}

	// 有固定哈希后：非 sha256 digest 退到固定哈希。
	v1710Pin(t, tag, good)
	if err := verifySingboxTarball(mk("sha512:whatever"), name, p); err != nil {
		t.Fatalf("非 sha256 digest 应退到固定哈希，实际 %v", err)
	}
	// digest 优先于固定哈希：digest 错了即使固定哈希对也拒绝。
	if err := verifySingboxTarball(mk("sha256:"+bad), name, p); err == nil {
		t.Fatal("digest 对不上时不能靠固定哈希放行")
	}
}

func TestV1710VerifyChecksumsTxtAndDigest(t *testing.T) {
	blob := []byte("fake sing-box tarball 2")
	good := v1710Sum(blob)
	bad := strings.Repeat("f", 64)
	name := "sing-box-linux-" + assetArch() + ".tar.gz"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/good/checksums.txt":
			_, _ = w.Write([]byte(good + "  " + name + "\n"))
		case "/bad/checksums.txt":
			_, _ = w.Write([]byte(bad + "  " + name + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	mk := func(sums, digest string) *releaseInfo {
		return &releaseInfo{TagName: "v9.9.11-xhttp-limiter", Assets: []releaseAsset{
			{Name: name, URL: "https://example.invalid/x", Digest: digest},
			{Name: "checksums.txt", URL: srv.URL + "/" + sums + "/checksums.txt"},
		}}
	}
	p := v1710WriteTar(t, blob)
	if err := verifySingboxTarball(mk("good", ""), name, p); err != nil {
		t.Fatalf("checksums.txt 对得上应放行，实际 %v", err)
	}
	if err := verifySingboxTarball(mk("good", "sha256:"+good), name, p); err != nil {
		t.Fatalf("两者都对得上应放行，实际 %v", err)
	}
	if err := verifySingboxTarball(mk("good", "sha256:"+bad), name, p); err == nil {
		t.Fatal("checksums.txt 对但 digest 错，应拒绝")
	}
	if err := verifySingboxTarball(mk("bad", "sha256:"+good), name, p); err == nil {
		t.Fatal("checksums.txt 错但 digest 对，应拒绝")
	}
}

// 整条更新流程：Release 只有 tarball + API digest（就是 v1.14.9-xhttp-limiter 的现状），
// 哈希关应放行，走到后面的版本校验。
func TestV1710ApplySingboxUpdateDigestPassesHashGate(t *testing.T) {
	lp, _ := setupPanel(t)
	script := "#!/bin/sh\nif [ \"$1\" = \"version\" ]; then echo \"sing-box version v9.9.9\"; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(lp.Bin, []byte("OLD-BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	assetName := "sing-box-linux-" + assetArch() + ".tar.gz"
	tarball := tarballWithBinary(t, "sing-box", []byte(script))
	run := func(digest string) string {
		rels := []releaseInfo{{TagName: "v1.14.99-xhttp-limiter", Assets: []releaseAsset{{Name: assetName, Digest: digest}}}}
		srv := singboxTestServer(t, rels, map[string][]byte{assetName: tarball})
		rels[0].Assets[0].URL = srv.URL + "/dl/" + assetName
		oldAPI := githubAPI
		githubAPI = srv.URL
		defer func() { githubAPI = oldAPI }()
		oldRestart := restartSingboxForUpdate
		restartSingboxForUpdate = func() error { t.Error("校验失败时不应重启"); return nil }
		defer func() { restartSingboxForUpdate = oldRestart }()
		j := &updateJob{Kind: "sing-box"}
		applySingboxUpdate(j)
		return j.snapshot().Err
	}
	// digest 对：过了哈希关，卡在版本校验（脚本报 v9.9.9）。
	if e := run("sha256:" + v1710Sum(tarball)); !strings.Contains(e, "不是目标") {
		t.Errorf("digest 对得上应过哈希关、卡在版本校验，实际 %q", e)
	}
	// digest 错：卡在哈希关。
	if e := run("sha256:" + strings.Repeat("0", 64)); !strings.Contains(e, "校验和不匹配") {
		t.Errorf("digest 错应卡在哈希关，实际 %q", e)
	}
	// 没 digest：拒绝。
	if e := run(""); !strings.Contains(e, "没有可用的校验和") {
		t.Errorf("没 digest 应拒绝，实际 %q", e)
	}
	if after, _ := os.ReadFile(lp.Bin); string(after) != "OLD-BINARY" {
		t.Error("校验失败时旧二进制不能动")
	}
}

// fanout 自更新：没有 checksums.txt 但有 API digest 时可以挑包。
func TestV1710FanoutReleaseAssetsDigestOnly(t *testing.T) {
	arch := assetArch()
	name := "fanout-linux-" + arch + ".tar.gz"
	rel := &releaseInfo{TagName: "v1.7.10", Assets: []releaseAsset{{Name: name, URL: "https://example.invalid/f", Digest: "sha256:" + strings.Repeat("a", 64)}}}
	u, s, err := fanoutReleaseAssets(rel, arch)
	if err != nil || u == "" || s != "" {
		t.Fatalf("只有 digest 应放行（sums 为空），实际 %v / %q / %q", err, u, s)
	}
	rel.Assets[0].Digest = "md5:abc"
	if _, _, err := fanoutReleaseAssets(rel, arch); err == nil {
		t.Fatal("非 sha256 digest 不算校验和，应拒绝")
	}
	// verifyReleaseAsset 对 fanout 包同样适用。
	blob := []byte("fanout tarball")
	p := filepath.Join(t.TempDir(), name)
	_ = os.WriteFile(p, blob, 0600)
	rel.Assets[0].Digest = "sha256:" + v1710Sum(blob)
	if err := verifyReleaseAsset(rel, name, p, ""); err != nil {
		t.Fatalf("digest 对得上应放行，实际 %v", err)
	}
	rel.Assets[0].Digest = ""
	if err := verifyReleaseAsset(rel, name, p, ""); err != errNoChecksum {
		t.Fatalf("没有任何校验和应返回 errNoChecksum，实际 %v", err)
	}
}

// cloudflared：正文没校验和但 API digest 对得上 → 更新成功；
// 正文对但 digest 错 → 拒绝。
func TestV1710CloudflaredDigest(t *testing.T) {
	newScript := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"cloudflared version 2026.12.0 (built 2026-12-02-0000)\"; exit 0; fi\nexit 0\n"
	assetName := "cloudflared-linux-amd64"
	run := func(body, digest string) (string, string) {
		lp, fake := setupPanel(t)
		fake.out["uname -m"] = "x86_64"
		if err := os.WriteFile(lp.QuickBin, []byte("OLD-BINARY"), 0755); err != nil {
			t.Fatal(err)
		}
		rel := releaseInfo{TagName: "2026.12.0", Body: body, Assets: []releaseAsset{{Name: assetName, Digest: digest}}}
		srv := cloudflaredTestServer(t, &rel, map[string][]byte{assetName: []byte(newScript)})
		rel.Assets[0].URL = srv.URL + "/dl/" + assetName
		oldAPI := githubAPI
		githubAPI = srv.URL
		defer func() { githubAPI = oldAPI }()
		j := &updateJob{Kind: "cloudflared"}
		applyCloudflaredUpdate(j)
		after, _ := os.ReadFile(lp.QuickBin)
		return j.snapshot().Err, string(after)
	}
	good := v1710Sum([]byte(newScript))
	if e, after := run("没有校验和", "sha256:"+good); e != "" || after != newScript {
		t.Fatalf("正文没有但 digest 对得上应更新成功，实际 err=%q", e)
	}
	body := "### SHA256 Checksums:\n```\n" + assetName + ": " + good + "\n```\n"
	if e, after := run(body, "sha256:"+strings.Repeat("0", 64)); !strings.Contains(e, "SHA256 对不上") || after != "OLD-BINARY" {
		t.Fatalf("digest 错应拒绝且不动旧二进制，实际 err=%q", e)
	}
	if e, _ := run("没有校验和", ""); !strings.Contains(e, "找不到") {
		t.Fatalf("都没有应拒绝，实际 %q", e)
	}
}
