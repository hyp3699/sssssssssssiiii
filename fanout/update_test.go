package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestVersionLess(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"v1.0.5", "v1.0.6", true},
		{"v1.0.6", "v1.0.6", false},
		{"v1.0.6", "v1.0.5", false},
		{"1.0.0", "v1.2.0", true},
		{"v2.0.0", "v1.9.9", false},
		{"dev", "v1.0.0", true},
		{"", "v1.0.0", true},
		{"v1.0.0", "", false},
		{"v1.0", "v1.0.1", true},
	}
	for _, c := range cases {
		if got := versionLess(c.cur, c.latest); got != c.want {
			t.Errorf("versionLess(%q,%q)=%v，想要 %v", c.cur, c.latest, got, c.want)
		}
	}
}

func TestParseSemver(t *testing.T) {
	if v, ok := parseSemver("v1.2.3"); !ok || v != [3]int{1, 2, 3} {
		t.Fatalf("parseSemver v1.2.3 => %v %v", v, ok)
	}
	if v, ok := parseSemver("1.4.0-rc1"); !ok || v != [3]int{1, 4, 0} {
		t.Fatalf("parseSemver 预发布后缀应被忽略 => %v %v", v, ok)
	}
	if _, ok := parseSemver("nightly"); ok {
		t.Fatal("非法版本应解析失败")
	}
}

func TestExtractBinary(t *testing.T) {
	dir := t.TempDir()
	tgz := filepath.Join(dir, "pkg.tar.gz")
	writeTarGz(t, tgz, map[string]string{
		"install.sh": "echo hi",
		"fanout":     "BINARY-CONTENT",
		"README.md":  "readme",
	})
	out := filepath.Join(dir, "fanout-extracted")
	if err := extractBinary(tgz, "fanout", out); err != nil {
		t.Fatalf("extractBinary: %v", err)
	}
	blob, _ := os.ReadFile(out)
	if string(blob) != "BINARY-CONTENT" {
		t.Fatalf("解出的内容不对: %q", blob)
	}
	if err := extractBinary(tgz, "nonexistent", out); err == nil {
		t.Fatal("成员不存在应报错")
	}
}

func TestSha256FromList(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "checksums.txt")
	os.WriteFile(list, []byte(
		"abc123  fanout-linux-amd64.tar.gz\n"+
			"def456  fanout-linux-arm64.tar.gz\n"), 0644)
	got, err := sha256FromList(list, "fanout-linux-arm64.tar.gz")
	if err != nil || got != "def456" {
		t.Fatalf("sha256FromList => %q %v", got, err)
	}
	if _, err := sha256FromList(list, "missing.tar.gz"); err == nil {
		t.Fatal("缺失条目应报错")
	}
}

func writeTarGz(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(body))})
		tw.Write([]byte(body))
	}
}

// 面板 Release 与 sing-box Release 同仓库：只认非草稿/非预发布的 fanout-v*。
func TestPickFanoutRelease(t *testing.T) {
	rels := []releaseInfo{
		{TagName: "v1.14.10-xhttp-limiter"},
		{TagName: "fanout-v1.7.69", Prerelease: true},
		{TagName: "fanout-v1.7.70", Draft: true},
		{TagName: "fanout-v1.7.68", HTMLURL: "https://example.invalid/fanout-v1.7.68"},
		{TagName: "fanout-v1.7.67"},
	}
	got := pickFanoutRelease(rels)
	if got == nil || got.TagName != "fanout-v1.7.68" {
		t.Fatalf("应挑 fanout-v1.7.68，实际 %+v", got)
	}
	if got := pickFanoutRelease(nil); got != nil {
		t.Fatalf("空列表应返回 nil，实际 %+v", got)
	}
	if got := pickFanoutRelease([]releaseInfo{{TagName: "v1.14.10-xhttp-limiter"}}); got != nil {
		t.Fatalf("没有 fanout-v* 时应返回 nil，实际 %+v", got)
	}
}

// 旧的 v1.7.67 与新的 fanout-v1.7.68 都要能解析、能比较。
func TestFanoutTagCompat(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"fanout-v1.7.68", "v1.7.68"},
		{"v1.7.67", "v1.7.67"},
		{" fanout-v1.7.68 ", "v1.7.68"},
	}
	for _, c := range cases {
		if got := normalizeUpdateTag(c.in); got != c.want {
			t.Errorf("normalizeUpdateTag(%q)=%q，想要 %q", c.in, got, c.want)
		}
	}
	if v, ok := parseSemver("fanout-v1.7.68"); !ok || v != [3]int{1, 7, 68} {
		t.Errorf("parseSemver fanout-v1.7.68 => %v %v", v, ok)
	}
	less := []struct {
		cur, latest string
		want        bool
	}{
		{"v1.7.67", "fanout-v1.7.68", true},
		{"fanout-v1.7.67", "fanout-v1.7.68", true},
		{"fanout-v1.7.68", "v1.7.68", false},
		{"v1.7.68", "fanout-v1.7.67", false},
	}
	for _, c := range less {
		if got := versionLess(c.cur, c.latest); got != c.want {
			t.Errorf("versionLess(%q,%q)=%v，想要 %v", c.cur, c.latest, got, c.want)
		}
	}
}

// fetchLatestRelease 走 releases 列表而不是 /releases/latest，并能跳过 sing-box 的 Release。
func TestFetchLatestReleaseFiltersFanout(t *testing.T) {
	oldAPI := githubAPI
	defer func() { githubAPI = oldAPI }()
	var gotPath, gotPerPage string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotPerPage = r.URL.Query().Get("per_page")
		if r.URL.Path != "/repos/hyp3699/sssssssssssiiii/releases" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"tag_name": "v1.14.10-xhttp-limiter", "draft": false, "prerelease": false},
			{"tag_name": "fanout-v1.7.70", "draft": true, "prerelease": false},
			{"tag_name": "fanout-v1.7.69", "draft": false, "prerelease": true},
			{"tag_name": "fanout-v1.7.68", "draft": false, "prerelease": false, "html_url": "https://example.invalid/fanout-v1.7.68"},
		})
	}))
	defer srv.Close()
	githubAPI = srv.URL
	rel, err := fetchLatestRelease()
	if err != nil {
		t.Fatalf("fetchLatestRelease: %v", err)
	}
	if gotPath != "/repos/hyp3699/sssssssssssiiii/releases" || gotPerPage == "" {
		t.Fatalf("应查询 releases 列表并带分页，实际 path=%q per_page=%q", gotPath, gotPerPage)
	}
	if rel.TagName != "fanout-v1.7.68" {
		t.Fatalf("应取 fanout-v1.7.68，实际 %q", rel.TagName)
	}
	if normalizeUpdateTag(rel.TagName) != "v1.7.68" {
		t.Fatalf("比较用版本应为 v1.7.68，实际 %q", normalizeUpdateTag(rel.TagName))
	}
}

// 新二进制 -version 输出 v1.7.68，目标 tag 可能是 fanout-v1.7.68。
func TestCheckBinaryVersionFanoutTag(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fanout")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"fanout v1.7.68\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := checkBinaryVersion(bin, "fanout-v1.7.68"); err != nil {
		t.Fatalf("fanout-v 前缀应兼容: %v", err)
	}
	if err := checkBinaryVersion(bin, "v1.7.68"); err != nil {
		t.Fatalf("v 前缀应兼容: %v", err)
	}
	if err := checkBinaryVersion(bin, "fanout-v1.7.69"); err == nil {
		t.Fatal("版本对不上应拒绝")
	}
}
