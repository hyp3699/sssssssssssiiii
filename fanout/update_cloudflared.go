package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 系统页 cf隧道卡片上的“更新 cloudflared”（v1.5.28）：只升 cloudflared 本身，
// 永远取 cloudflare/cloudflared 的最新正式 Release（裸二进制，
// cloudflared-linux-<arch>），不换别的源、不钉版本。
//
// cloudflared 的 Release 没有 checksums.txt，校验和在 Release 正文的
// "### SHA256 Checksums:" 里（每行 "名字: sha256"），按正文解析校验；
// 正文没有就用 GitHub API 资产的 digest（v1.7.10）；都没有就拒绝安装。再加第二道：新二进制 --version
// 输出的版本号必须等于目标 tag，版本不对也不装。
// 换完把正在跑的隧道重启一次让新版生效（重启会换新域名，单元的
// ExecStartPost 会自动刷新链接与订阅）；重启后确认单元还在跑，
// 不在跑就回滚旧二进制并再重启一次。

const cloudflaredRepo = "cloudflare/cloudflared"

// cloudflaredArch 是 Release 资产名里的架构段（与 quickInstallCloudflared
// 的映射一致：amd64 / arm64 / arm / 386）。
func cloudflaredArch() (string, error) {
	switch machineArch() {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	case "armv7l", "armv7":
		return "arm", nil
	case "i386", "i686":
		return "386", nil
	default:
		return "", fmt.Errorf("不支持的架构：%s", machineArch())
	}
}

// fetchCloudflaredRelease 拉 cloudflared 最新 release 元数据。
func fetchCloudflaredRelease() (*releaseInfo, error) {
	url := githubAPI + "/repos/" + cloudflaredRepo + "/releases/latest"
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
	var rel releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

var reCloudflaredVersion = regexp.MustCompile(`cloudflared version\s+(\S+)`)

// parseCloudflaredVersion 从 `cloudflared --version` 的输出里取版本号
// （"cloudflared version 2026.12.0 (built ...)" → "2026.12.0"）；读不懂返回 ""。
func parseCloudflaredVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if m := reCloudflaredVersion.FindStringSubmatch(line); m != nil {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

// cloudflaredCurrentVersion 跑当前二进制取版本号；没装返回 ""（不是错，
// 更新流程会把它当成“没装过，直接装最新版”）。
func cloudflaredCurrentVersion() (string, error) {
	lp := panelPaths()
	if !pathExists(lp.QuickBin) {
		return "", nil
	}
	out, err := adminExec(lp.QuickBin, "--version")
	if err != nil {
		return "", fmt.Errorf("读 cloudflared 版本失败：%s", trimOut(out))
	}
	v := parseCloudflaredVersion(out)
	if v == "" {
		return "", fmt.Errorf("读不懂 cloudflared --version 输出：%s", trimOut(out))
	}
	return v, nil
}

// CloudflaredUpdateStatus 回给界面：当前/最新版本、有没有新版、更新内容。
type CloudflaredUpdateStatus struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	HasUpdate bool   `json:"has_update"`
	Notes     string `json:"notes"`
	URL       string `json:"url"`
}

// checkCloudflaredUpdate 比对当前 cloudflared 版本与最新 Release。
func checkCloudflaredUpdate() (*CloudflaredUpdateStatus, error) {
	rel, err := fetchCloudflaredRelease()
	if err != nil {
		return nil, err
	}
	cur, err := cloudflaredCurrentVersion()
	if err != nil {
		return nil, err
	}
	latest := strings.TrimSpace(rel.TagName)
	return &CloudflaredUpdateStatus{
		Current:   cur,
		Latest:    latest,
		HasUpdate: versionLess(cur, latest),
		Notes:     strings.TrimSpace(rel.Body),
		URL:       rel.HTMLURL,
	}, nil
}

// cloudflaredReleaseChecksum 从 Release 正文的 SHA256 列表里取某资产的校验和。
// 正文格式（官方固定写法）：
//
//	### SHA256 Checksums:
//	```
//	cloudflared-linux-amd64: cb3b1ba5...
//	...
//	```
//
// 找不到返回 ""。
func cloudflaredReleaseChecksum(body, assetName string) string {
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(assetName) + `:\s*([0-9a-fA-F]{64})\s*$`)
	if m := re.FindStringSubmatch(body); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

// applyCloudflaredUpdate 下载最新 cloudflared、校验、备份、替换、
// 重启正在跑的隧道。任何一步失败都不动线上二进制；重启后单元不在跑
// 就回滚旧二进制并再重启一次。
func applyCloudflaredUpdate(j *updateJob) {
	err := applyCloudflaredUpdateInner(j)
	if err != nil {
		recordOp("更新 cloudflared", j.Latest, err)
		j.finish(err)
		return
	}
	recordOp("更新 cloudflared", j.Latest, nil)
	j.mu.Lock()
	j.Restarting = true
	j.mu.Unlock()
	j.finish(nil)
}

func applyCloudflaredUpdateInner(j *updateJob) error {
	tmp, err := os.MkdirTemp("", "cloudflared-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	binPath, err := fetchVerifiedCloudflared(tmp, func(latest string) { j.Latest = latest }, j.setStage)
	if err != nil {
		return err
	}

	lp := panelPaths()
	self := lp.QuickBin
	// 正在跑的隧道先记下来：换完要重启它们让新版生效。
	running := []string{}
	for _, t := range listQuickTunnels() {
		if t.Active {
			running = append(running, t.Unit)
		}
	}
	// 备份旧二进制（只留一份 .bak）；替换失败或重启失败都能拿它回滚。
	// 没装过旧版时没有备份可留，跳过。
	j.setStage("正在备份", "正在备份旧二进制")
	backup := self + ".bak"
	if pathExists(self) {
		if err := copyFileMode(self, backup, 0755); err != nil {
			return fmt.Errorf("备份旧二进制失败: %w", err)
		}
	}
	// 原子替换：先写到同目录临时文件再 rename，避免替一半崩了留下坏二进制。
	j.setStage("正在替换", "正在替换二进制")
	if err := replaceBinaryAtomic(binPath, self); err != nil {
		return fmt.Errorf("替换二进制失败: %w", err)
	}

	// 换完把正在跑的隧道重启一次（新域名由单元的 ExecStartPost 自动刷新
	// 链接与订阅）。重启后确认单元还在跑，不在跑就回滚。
	if len(running) > 0 {
		j.setStage("正在重启", "正在重启正在跑的隧道，让新版生效")
		if err := restartQuickTunnels(running); err != nil {
			if !pathExists(backup) {
				return fmt.Errorf("重启隧道失败（没有旧版本可回滚）: %w", err)
			}
			// 回滚也走 .new + rename：单元 Restart=always 可能已把新进程拉起，
			// 原地覆盖正在跑的二进制会 ETXTBSY。
			if rbErr := replaceBinaryAtomic(backup, self); rbErr != nil {
				return fmt.Errorf("重启隧道失败（%v），回滚旧版本也失败: %v", err, rbErr)
			}
			if rsErr := restartQuickTunnels(running); rsErr != nil {
				return fmt.Errorf("重启隧道失败，已回滚旧版本，但旧版本也没起来: %v", rsErr)
			}
			return fmt.Errorf("重启隧道失败，已回滚旧版本: %w", err)
		}
	}
	return nil
}

// replaceBinaryAtomic 把 src 复制到 dst 同目录的 .new 再 rename 过去，
// 不原地覆盖正在跑的二进制（会 ETXTBSY 或替一半）。
func replaceBinaryAtomic(src, dst string) error {
	staged := dst + ".new"
	if err := copyFileMode(src, staged, 0755); err != nil {
		os.Remove(staged)
		return err
	}
	if err := os.Rename(staged, dst); err != nil {
		os.Remove(staged)
		return err
	}
	return nil
}

// cloudflaredRestartWait 是重启隧道后等新进程起来的时间；单测里改小。
var cloudflaredRestartWait = 2 * time.Second

// restartQuickTunnels 重启给定的隧道单元，逐个确认还在跑（systemctl restart
// 对 Type=simple 的单元可能报成功但进程立刻退出，所以要再查一次 is-active）。
func restartQuickTunnels(units []string) error {
	for _, unit := range units {
		if _, err := adminExec("systemctl", "restart", unit); err != nil {
			return fmt.Errorf("重启 %s 失败", unit)
		}
	}
	// 给新进程一点时间起来；再逐个确认。
	time.Sleep(cloudflaredRestartWait)
	for _, unit := range units {
		if out, err := adminExec("systemctl", "is-active", unit); err != nil || strings.TrimSpace(out) != "active" {
			return fmt.Errorf("%s 重启后不在跑", unit)
		}
	}
	return nil
}

// fetchVerifiedCloudflared 下载最新官方 cloudflared 到 dir 并校验：Release 正文 SHA256 与
// API digest 有几个对几个（一个都没有就拒绝），再跑 --version 必须是目标版本。
// onLatest / stage 可为 nil。首次安装（quickInstallCloudflared）、更新、子机隧道都走这里。
func fetchVerifiedCloudflared(dir string, onLatest func(string), stage func(string, string)) (string, error) {
	if stage == nil {
		stage = func(string, string) {}
	}
	rel, err := fetchCloudflaredRelease()
	if err != nil {
		return "", err
	}
	arch, err := cloudflaredArch()
	if err != nil {
		return "", err
	}
	assetName := "cloudflared-linux-" + arch
	var assetURL string
	for _, a := range rel.Assets {
		if a.Name == assetName {
			assetURL = a.URL
			break
		}
	}
	if assetURL == "" {
		return "", fmt.Errorf("最新版里找不到适配 %s 的包", arch)
	}
	latest := strings.TrimSpace(rel.TagName)
	if onLatest != nil {
		onLatest(latest)
	}
	wantNums, ok := parseSemver(latest)
	if !ok {
		return "", fmt.Errorf("最新版本号 %q 看不懂", latest)
	}
	stage("正在下载", "正在下载 "+assetName)
	binPath := filepath.Join(dir, assetName)
	if err := downloadFile(assetURL, binPath); err != nil {
		return "", fmt.Errorf("下载失败: %w", err)
	}
	// 校验 1：Release 正文里的 SHA256 与 API digest（v1.7.10）都有时两者都要对上；
	// 只有其一就用其一；都没有拒绝，不装来路不明的二进制。
	stage("正在校验", "正在核对 SHA256")
	wantSum := cloudflaredReleaseChecksum(rel.Body, assetName)
	digest := assetDigestSHA256(rel, assetName)
	if wantSum == "" && digest == "" {
		return "", fmt.Errorf("Release 里找不到 %s 的 SHA256 校验和（正文和 API digest 都没有），拒绝安装", assetName)
	}
	gotSum, err := sha256File(binPath)
	if err != nil {
		return "", fmt.Errorf("算 SHA256 失败: %w", err)
	}
	for _, want := range []string{wantSum, digest} {
		if want != "" && gotSum != want {
			return "", fmt.Errorf("SHA256 对不上（想要 %s，拿到 %s），包可能损坏", want, gotSum)
		}
	}
	// 校验 2：新二进制能跑，且 --version 就是目标版本。
	if err := os.Chmod(binPath, 0755); err != nil {
		return "", err
	}
	out, err := exec.Command(binPath, "--version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("新二进制跑不起来: %s", trimOut(string(out)))
	}
	gotVer := parseCloudflaredVersion(string(out))
	gotNums, ok := parseSemver(gotVer)
	if !ok || gotNums != wantNums {
		return "", fmt.Errorf("新二进制版本是 %q，不是目标 %s", gotVer, latest)
	}
	return binPath, nil
}
