package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const updateRepo = "hyp3699/sssssssssssiiii"

// updateTagPrefix：fanout 面板的 Release tag 统一带此前缀（如 fanout-v1.7.68），
// 与同一仓库里 sing-box 的 vX.Y.Z-xhttp-limiter Release 区分开。
const updateTagPrefix = "fanout-v"

// normalizeUpdateTag 去掉 fanout- 前缀：fanout-v1.7.68 → v1.7.68；旧的 v1.7.67 原样返回。
func normalizeUpdateTag(tag string) string {
	return strings.TrimPrefix(strings.TrimSpace(tag), "fanout-")
}

// pickFanoutRelease 从 releases 列表（GitHub 按创建时间倒序）里挑最新一条
// fanout-v* 正式 Release；草稿、预发布以及同仓库其他项目的 tag
// （如 sing-box 的 vX.Y.Z-xhttp-limiter）都跳过。
func pickFanoutRelease(rels []releaseInfo) *releaseInfo {
	for i := range rels {
		r := &rels[i]
		if r.Draft || r.Prerelease {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(r.TagName), updateTagPrefix) {
			continue
		}
		return r
	}
	return nil
}

// releaseInfo 是 GitHub Releases API 里我们关心的字段。
type releaseInfo struct {
	TagName    string         `json:"tag_name"`
	Name       string         `json:"name"`
	Body       string         `json:"body"`
	HTMLURL    string         `json:"html_url"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

// releaseAsset 是 Release 里的一个资产。Digest 是 GitHub API 给每个资产
// 算的摘要（形如 "sha256:<64 位十六进制>"），随 release JSON 一起经
// api.github.com 的 TLS 拿到；老 Release 可能没有这个字段。
type releaseAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest,omitempty"`
}

// assetDigestSHA256 取某资产 API digest 里的 sha256（小写十六进制）。
// 没有该资产、没有 digest、不是 sha256、格式不对，一律返回 ""（当作没有）。
func assetDigestSHA256(rel *releaseInfo, name string) string {
	if rel == nil {
		return ""
	}
	for _, a := range rel.Assets {
		if a.Name != name {
			continue
		}
		d := strings.TrimSpace(a.Digest)
		if !strings.HasPrefix(strings.ToLower(d), "sha256:") {
			return ""
		}
		h := strings.ToLower(d[len("sha256:"):])
		if len(h) != 64 {
			return ""
		}
		if _, err := hex.DecodeString(h); err != nil {
			return ""
		}
		return h
	}
	return ""
}

// releaseChecksumsURL 返回 Release 里 checksums.txt 的下载地址，没有返回 ""。
func releaseChecksumsURL(rel *releaseInfo) string {
	if rel == nil {
		return ""
	}
	for _, a := range rel.Assets {
		if a.Name == "checksums.txt" {
			return a.URL
		}
	}
	return ""
}

// errNoChecksum 表示所有校验来源都没有这个包的哈希。
var errNoChecksum = fmt.Errorf("没有可用的校验和")

// verifyReleaseAsset 校验下载包的 SHA256（S5），来源按顺序：
//  1. Release 里的 checksums.txt；
//  2. GitHub API 资产的 digest 字段（仅 sha256）；
//  3. extra（调用方给的固定哈希/正文哈希，可为空）。
//
// 有几个就核对几个，全都必须对上；任何一个对不上都拒绝（v1.7.13：固定哈希
// 不再因为有 digest / checksums.txt 而被跳过）。
// 全都没有返回 errNoChecksum，由调用方拼提示后拒绝安装。
func verifyReleaseAsset(rel *releaseInfo, assetName, path, extra string) error {
	sumsURL := releaseChecksumsURL(rel)
	digest := assetDigestSHA256(rel, assetName)
	extra = strings.ToLower(strings.TrimSpace(extra))
	if sumsURL == "" && digest == "" && extra == "" {
		return errNoChecksum
	}
	if sumsURL != "" {
		if err := verifyChecksum(path, assetName, sumsURL); err != nil {
			return err
		}
	}
	if digest == "" && extra == "" {
		return nil
	}
	got, err := sha256File(path)
	if err != nil {
		return err
	}
	for _, want := range []string{digest, extra} {
		if want != "" && !strings.EqualFold(want, got) {
			return fmt.Errorf("校验和不匹配，包可能损坏或被篡改")
		}
	}
	return nil
}

// UpdateStatus 回给界面：当前版本、最新版本、有没有新版、更新内容。
type UpdateStatus struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	HasUpdate bool   `json:"has_update"`
	Notes     string `json:"notes"`
	URL       string `json:"url"`
}

// goarch 把 runtime.GOARCH 映射成 release 资产用的名字。
func assetArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "amd64"
	case "arm64":
		return "arm64"
	default:
		return runtime.GOARCH
	}
}

// 同仓库同时放 fanout 与 sing-box 的 Release，发版多了以后单页可能全是
// 另一类 Release，所以每页取满 100 条并支持安全翻页。
const releasePageSize = 100

// releaseMaxPages 是最多翻几页（5 页 × 100 条），防止异常情况下无限翻页。
const releaseMaxPages = 5

// fetchReleasePage 取 repo 的 releases 列表第 page 页（每页 releasePageSize 条）。
func fetchReleasePage(repo string, page int) ([]releaseInfo, error) {
	url := fmt.Sprintf("%s/repos/%s/releases?per_page=%d&page=%d",
		strings.TrimRight(githubAPI, "/"), repo, releasePageSize, page)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "fanout-updater")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub 返回 HTTP %d", resp.StatusCode)
	}
	var list []releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, err
	}
	return list, nil
}

// fetchLatestRelease 拉取最新 release 元数据。
// 不能用 /releases/latest：同一个仓库里还有 sing-box 的 -xhttp-limiter Release，
// 那个才是“最新”；这里每页 100 条、最多翻 5 页，筛出最新一条正式 fanout-v* Release，
// 命中或返回不足一页就停。
func fetchLatestRelease() (*releaseInfo, error) {
	for page := 1; page <= releaseMaxPages; page++ {
		list, err := fetchReleasePage(updateRepo, page)
		if err != nil {
			return nil, err
		}
		if rel := pickFanoutRelease(list); rel != nil {
			return rel, nil
		}
		if len(list) < releasePageSize {
			break
		}
	}
	return nil, fmt.Errorf("没有找到 %s* 的正式 Release", updateTagPrefix)
}

// checkUpdate 比对当前版本与最新 release。
func checkUpdate() (*UpdateStatus, error) {
	rel, err := fetchLatestRelease()
	if err != nil {
		return nil, err
	}
	cur := strings.TrimSpace(version)
	latest := normalizeUpdateTag(rel.TagName)
	st := &UpdateStatus{
		Current:   cur,
		Latest:    latest,
		Notes:     strings.TrimSpace(rel.Body),
		URL:       rel.HTMLURL,
		HasUpdate: versionLess(cur, latest),
	}
	return st, nil
}

// versionLess 判断 cur 是否比 latest 旧。解析 vX.Y.Z 做数值比较；
// cur 为空/dev 时保守认为"有更新"（让用户能装上正式版）；
// 解析失败时不提示更新——否则新版可能被"更新"成旧版
// （L1-12：远端 tag 不是标准 vX.Y.Z 时不再回退到字符串比较）。
func versionLess(cur, latest string) bool {
	if latest == "" {
		return false
	}
	if cur == "" || cur == "dev" {
		return true
	}
	cn, cok := parseSemver(cur)
	ln, lok := parseSemver(latest)
	if !cok || !lok {
		return false
	}
	for i := 0; i < 3; i++ {
		if cn[i] != ln[i] {
			return cn[i] < ln[i]
		}
	}
	return false
}

func parseSemver(v string) ([3]int, bool) {
	var out [3]int
	// 兼容旧 tag（v1.7.67）与新 tag（fanout-v1.7.68）。
	v = strings.TrimPrefix(normalizeUpdateTag(v), "v")
	// 去掉预发布/构建后缀
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return out, false
	}
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// fanoutReleaseAssets 从 release 里挑本架构的包与校验和文件（S5）。
// checksums.txt 和 API digest 都没有就拒绝：校验和是证明包没被篡改的唯一凭证，
// 上游没提供就不能装，不能像以前那样"有就核对、没有就裸装"。
// sumsURL 可能为空（只有 API digest），实际校验走 verifyReleaseAsset。
func fanoutReleaseAssets(rel *releaseInfo, arch string) (assetURL, sumsURL string, err error) {
	assetName := fmt.Sprintf("fanout-linux-%s.tar.gz", arch)
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			assetURL = a.URL
		case "checksums.txt":
			sumsURL = a.URL
		}
	}
	if assetURL == "" {
		return "", "", fmt.Errorf("最新版里找不到适配 %s 的包", arch)
	}
	if sumsURL == "" && assetDigestSHA256(rel, assetName) == "" {
		return "", "", fmt.Errorf("最新版没有 checksums.txt，也没有 API 校验和，拒绝安装")
	}
	return assetURL, sumsURL, nil
}

// checkBinaryVersion 跑新二进制 -version，要求输出的版本等于发布 tag（S5）：
// 校验和只能证明包在传输中没被改过，不能证明包里装的就是这个版本；
// 版本对不上说明包内容与发布信息不符，同样不能装。
// 必须在替换当前二进制之前调——跑的是下载来的二进制，
// 校验和那关过了才能跑它。
func checkBinaryVersion(bin, wantTag string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("新二进制跑不起来: %s", trimOut(string(out)))
	}
	got := ""
	if line := strings.TrimSpace(string(out)); strings.HasPrefix(line, "fanout ") {
		got = normalizeUpdateTag(strings.TrimSpace(strings.TrimPrefix(line, "fanout")))
	}
	if got == "" {
		return fmt.Errorf("新二进制 -version 输出读不懂：%q", trimOut(string(out)))
	}
	want := normalizeUpdateTag(wantTag)
	if got != want {
		return fmt.Errorf("新二进制版本是 %s，不是目标 %s", got, want)
	}
	return nil
}

// applyUpdate 下载最新版对应架构的包、校验、替换当前二进制，然后重启服务。
// 成功后本进程会被 init 系统拉起成新版本，所以正常情况下这里返回后进程即被替换。
func applyUpdate() error {
	rel, err := fetchLatestRelease()
	if err != nil {
		return err
	}

	arch := assetArch()
	assetURL, _, err := fanoutReleaseAssets(rel, arch)
	if err != nil {
		return err
	}
	assetName := fmt.Sprintf("fanout-linux-%s.tar.gz", arch)

	tmp, err := os.MkdirTemp("", "fanout-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	tarPath := filepath.Join(tmp, assetName)
	if err := downloadFile(assetURL, tarPath); err != nil {
		return fmt.Errorf("下载失败: %w", err)
	}

	// 校验和必须核对（S5：上面已保证 checksums.txt 或 API digest 至少有一个）
	if err := verifyReleaseAsset(rel, assetName, tarPath, ""); err != nil {
		if err == errNoChecksum {
			return fmt.Errorf("最新版没有可用的校验和，拒绝安装")
		}
		return err
	}

	newBin := filepath.Join(tmp, "fanout")
	if err := extractBinary(tarPath, "fanout", newBin); err != nil {
		return fmt.Errorf("解包失败: %w", err)
	}

	// 替换之前先跑一下新二进制，确认版本就是这次要装的 tag（S5）
	if err := checkBinaryVersion(newBin, rel.TagName); err != nil {
		return err
	}

	self, err := os.Executable()
	if err != nil {
		return fmt.Errorf("定位当前程序失败: %w", err)
	}
	self, _ = filepath.EvalSymlinks(self)

	// 原子替换：先写到同目录临时文件再 rename，避免替一半崩了留下坏二进制
	staged := self + ".new"
	if err := copyFileMode(newBin, staged, 0755); err != nil {
		return fmt.Errorf("写入新版本失败: %w", err)
	}
	if err := os.Rename(staged, self); err != nil {
		os.Remove(staged)
		return fmt.Errorf("替换二进制失败: %w", err)
	}

	// 老版本升上来时装过 f 快捷命令，现在菜单全在 sing-box-08.sh 里，顺手清掉残留。
	// 不清的话 `f` 会指着一个永不再更新的旧菜单，比没有更坑。
	removeLegacyMenuScript()

	// 让 init 系统重启我们，拉起新版本。异步触发并延迟一下，
	// 好让这次请求的响应先发回界面。
	go func() {
		time.Sleep(800 * time.Millisecond)
		restartSelf()
	}()
	return nil
}

// maxDownloadBytes 是 downloadFile 单次下载的上限（L1-11）：
// fanout/sing-box/cloudflared 的包都在几十 MB 内，
// 没上限的话磁盘会被一次恶意/损坏的响应打满。
const maxDownloadBytes = 256 << 20

func downloadFile(url, dst string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "fanout-updater")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxDownloadBytes {
		return fmt.Errorf("下载内容太大（%d 字节，超过上限 %d）", resp.ContentLength, maxDownloadBytes)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, io.LimitReader(resp.Body, maxDownloadBytes+1))
	// Close 的错误也要查：磁盘满时 Copy 可能报成功，真正失败在刷盘时
	// （L1-11：以前 defer f.Close() 直接丢掉了这个错误）。
	if closeErr := f.Close(); closeErr != nil {
		return fmt.Errorf("写下载文件失败: %w", closeErr)
	}
	if copyErr != nil {
		return copyErr
	}
	if fi, err := os.Stat(dst); err == nil && fi.Size() > maxDownloadBytes {
		return fmt.Errorf("下载内容太大（超过上限 %d 字节）", maxDownloadBytes)
	}
	return nil
}

func verifyChecksum(path, name, sumsURL string) error {
	sums := filepath.Join(filepath.Dir(path), "checksums.txt")
	if err := downloadFile(sumsURL, sums); err != nil {
		return fmt.Errorf("下载校验和失败: %w", err)
	}
	want, err := sha256FromList(sums, name)
	if err != nil {
		return err
	}
	got, err := sha256File(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(want, got) {
		return fmt.Errorf("校验和不匹配，包可能损坏")
	}
	return nil
}

func sha256FromList(listPath, name string) (string, error) {
	blob, err := os.ReadFile(listPath)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(blob), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("校验和列表里没有 %s", name)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// extractBinary 从 tar.gz 里取出指定文件名的成员写到 dst。
func extractBinary(tarGz, member, dst string) error {
	f, err := os.Open(tarGz)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("包里没有 %s", member)
		}
		if err != nil {
			return err
		}
		if filepath.Base(hd.Name) != member {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		defer out.Close()
		if _, err := io.Copy(out, tr); err != nil {
			return err
		}
		return nil
	}
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// restartSelf 通过 init 系统重启 fanout 服务，拉起刚替换的新二进制。
// systemd / openrc 各一套；都不可用时直接退出，让外部守护（若有）拉起；
// 没有守护就只能等下次手动启动。以前这里只打印一行提示就继续跑旧版本，
// 界面却显示"正在重启"（L1-8），现在按注释说的退出，不再静默跑旧版。
// exitFunc 做成变量，单测里替换掉、避免真退出进程。
var exitFunc = os.Exit

func restartSelf() {
	if hasCmd("systemctl") && dirExists("/run/systemd/system") {
		_ = exec.Command("systemctl", "--no-block", "restart", "fanout").Start()
		// 同一个二进制也跑着子机服务时一起拉起新版（没在跑则什么都不做）
		_ = exec.Command("systemctl", "--no-block", "try-restart", agentUnit).Start()
		return
	}
	if hasCmd("rc-service") {
		_ = exec.Command("rc-service", "fanout", "restart").Start()
		return
	}
	log.Printf("fanout: 已替换二进制，但未检测到 systemd/openrc，进程退出，请手动重启服务")
	exitFunc(0)
}

// hasCmd 判断命令在不在 PATH 里；做成变量是为了单测不依赖真实的 systemctl。
var hasCmd = func(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// legacyMenuPath 是旧版本安装的 f 快捷命令。菜单已搬进 sing-box-08.sh，
// 升级时把这个残留删掉（变量化方便单测）。
var legacyMenuPath = "/usr/local/bin/f"

// removeLegacyMenuScript 删掉历史残留的 f 快捷命令；本来就不存在也算成功。
func removeLegacyMenuScript() {
	if err := os.Remove(legacyMenuPath); err != nil && !os.IsNotExist(err) {
		log.Printf("清理旧快捷命令 %s 失败: %v", legacyMenuPath, err)
	}
}
