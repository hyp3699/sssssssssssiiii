package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v1.7.13：固定哈希表里有这一版时，不能因为 Release 有 API digest 或 checksums.txt 就跳过它：
// 几个来源都在就都要对上。
func TestV1713PinnedHashNotSkippedByDigest(t *testing.T) {
	blob := []byte("fake sing-box tarball v1713")
	good := v1710Sum(blob)
	bad := strings.Repeat("0", 64)
	name := "sing-box-linux-" + assetArch() + ".tar.gz"
	tag := "v9.9.13-xhttp-limiter"
	p := v1710WriteTar(t, blob)
	mk := func(digest string) *releaseInfo {
		return &releaseInfo{TagName: tag, Assets: []releaseAsset{{Name: name, URL: "https://example.invalid/x", Digest: digest}}}
	}

	v1710Pin(t, tag, bad)
	if err := verifySingboxTarball(mk("sha256:"+good), name, p); err == nil || !strings.Contains(err.Error(), "校验和不匹配") {
		t.Fatalf("digest 对但固定哈希错，应拒绝，实际 %v", err)
	}
	v1710Pin(t, tag, good)
	if err := verifySingboxTarball(mk("sha256:"+good), name, p); err != nil {
		t.Fatalf("digest 与固定哈希都对应放行，实际 %v", err)
	}
	if err := verifySingboxTarball(mk("sha256:"+bad), name, p); err == nil {
		t.Fatal("digest 错应拒绝")
	}
}

func TestV1713PinnedHashNotSkippedByChecksumsTxt(t *testing.T) {
	blob := []byte("fake sing-box tarball v1713 b")
	good := v1710Sum(blob)
	bad := strings.Repeat("f", 64)
	name := "sing-box-linux-" + assetArch() + ".tar.gz"
	tag := "v9.9.14-xhttp-limiter"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(good + "  " + name + "\n"))
	}))
	defer srv.Close()
	rel := &releaseInfo{TagName: tag, Assets: []releaseAsset{
		{Name: name, URL: "https://example.invalid/x"},
		{Name: "checksums.txt", URL: srv.URL + "/checksums.txt"},
	}}
	p := v1710WriteTar(t, blob)

	v1710Pin(t, tag, bad)
	if err := verifySingboxTarball(rel, name, p); err == nil {
		t.Fatal("checksums.txt 对但固定哈希错，应拒绝")
	}
	v1710Pin(t, tag, good)
	if err := verifySingboxTarball(rel, name, p); err != nil {
		t.Fatalf("checksums.txt 与固定哈希都对应放行，实际 %v", err)
	}
	// fanout 自己的更新不传固定哈希：只有 checksums.txt 照旧放行
	if err := verifyReleaseAsset(rel, name, p, ""); err != nil {
		t.Fatalf("只有 checksums.txt 应放行，实际 %v", err)
	}
}
