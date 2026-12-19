package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// 系统页 nginx 网页更新（v1.5.25）：1:1 复现 sing-box-08.sh 里自带的 nginx 更新
// （脚本主菜单 7 → nginx 子菜单第 9 项“nginx更新”，约 4971–5030 行），
// 不是另发明的包管理器流程：
//   - 仅支持 Debian/Ubuntu（需要 apt 与 lsb_release），没有就拒绝并提示；
//   - 装 curl gnupg2 ca-certificates lsb-release debian-archive-keyring，
//     导入 nginx.org 签名密钥到 /usr/share/keyrings/nginx-archive-keyring.gpg，
//     写 mainline 源到 /etc/apt/sources.list.d/nginx.list；
//   - 当前版取 nginx -v，最新版取 apt-cache policy nginx 的 Candidate；
//   - 升级：apt install -y --only-upgrade nginx || apt install -y nginx；
//   - nginx.conf 里缺 sites-enabled 的 include 就补上（脚本同款 sed）；
//   - nginx -t 通过后 systemctl enable --now + reload（无 systemctl 时 nginx -s reload）；
//     配置测试不过就报错、不重载。
//
// 为什么是 Go 复现而不是直接调脚本：脚本是交互菜单（clear + read 提示），
// 往 stdin 喂“7 → 9”走主菜单并不稳妥（菜单项会变、read 会卡住）；
// 步骤与命令和脚本 1:1，行为一致。
//
// 注意：Debian 版本号带发行后缀（如 1.22.1-9、1.27.4-1~bookworm），
// 不能按字符串比；用 dpkg 的版本比较算法（compareDebianVersion）。

// 路径做成变量，方便单测指到临时文件。
var nginxMainlineSourcePath = "/etc/apt/sources.list.d/nginx.list"
var nginxMainlineKeyringPath = "/usr/share/keyrings/nginx-archive-keyring.gpg"
var nginxMainConfPath = "/etc/nginx/nginx.conf"
var osReleasePath = "/etc/os-release"
var nginxSigningKeyURL = "https://nginx.org/keys/nginx_signing.key"

// nginxRepoBaseURL 是 nginx.org mainline 仓库；「检查更新」直接读它的
// Packages 索引，不写源、不装依赖、不 apt-get update（v1.5.37：检查无副作用）。
var nginxRepoBaseURL = "https://nginx.org/packages/mainline"
var nginxRepoHTTP = &http.Client{Timeout: 30 * time.Second}

// nginxPIDFile 是 nginx master 的 pid 文件；单测里换掉。
var nginxPIDFile = "/run/nginx.pid"

// nginxAptOpts 让 dpkg 遇到改过的 conffile 时保留本机版本、不弹交互
// （nginx.org 包替换发行版包时 /etc/nginx 下的文件会冲突）。
var nginxAptOpts = []string{"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

func aptInstallArgs(extra ...string) []string {
	args := append([]string{"install", "-y"}, nginxAptOpts...)
	return append(args, extra...)
}

const nginxMainlineSourceTmpl = "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] http://nginx.org/packages/mainline/%s %s nginx\n"

// NginxUpdateStatus 回给界面：当前/最新版本、有没有新版、来源说明。
type NginxUpdateStatus struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	HasUpdate bool   `json:"has_update"`
	Notes     string `json:"notes"`
	URL       string `json:"url"`
}

// parseNginxVersion 从 `nginx -v` 的输出里取版本号
// （"nginx version: nginx/1.22.1" → "1.22.1"；读不懂返回 ""）。
func parseNginxVersion(out string) string {
	out = strings.TrimSpace(out)
	out = strings.TrimPrefix(out, "nginx version:")
	out = strings.TrimSpace(out)
	out = strings.TrimPrefix(out, "nginx/")
	out = strings.TrimSpace(out)
	// 只要第一段空白前的 token
	if i := strings.IndexAny(out, " \t\r\n"); i >= 0 {
		out = out[:i]
	}
	return out
}

// nginxCurrentVersion 跑 nginx -v 取当前版本号。
func nginxCurrentVersion() (string, error) {
	if !haveCmd("nginx") {
		return "", fmt.Errorf("本机没有安装 nginx")
	}
	out, err := adminExec("nginx", "-v")
	if err != nil && strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("读 nginx 版本失败: %v", err)
	}
	v := parseNginxVersion(out)
	if v == "" {
		return "", fmt.Errorf("读不懂 nginx -v 输出：%s", trimOut(out))
	}
	return v, nil
}

// parseAptCandidate 从 `apt-cache policy nginx` 的输出里取 Candidate 行。
// 没有候选版本时是 "Candidate: (none)"，返回 ""。
func parseAptCandidate(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Candidate:") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "Candidate:"))
		if v == "(none)" {
			return ""
		}
		return v
	}
	return ""
}

// parseOsReleaseID 从 /etc/os-release 内容里取 ID（如 debian / ubuntu）。
func parseOsReleaseID(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ID=") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "ID="))
		return strings.Trim(v, `"'`)
	}
	return ""
}

// nginxAptReady 按脚本要求：nginx 更新仅支持 Debian/Ubuntu，
// 需要 apt 与 lsb_release；缺了就拒绝并提示（脚本原话）。
func nginxAptReady() error {
	if !haveCmd("apt") || !haveCmd("lsb_release") {
		return fmt.Errorf("nginx 更新仅支持 Debian/Ubuntu（需要 apt 与 lsb_release）")
	}
	return nil
}

// ensureNginxMainlineSource 保证 nginx.org mainline 源已配好：
// 源文件里已有 mainline 行且密钥文件存在就直接过；否则按脚本步骤装依赖、
// 导入签名密钥、写源文件。源不存在时 Candidate 读出来的是发行版旧版，
// 更新按钮上显示的“最新版”就错了，所以检查与升级前都要先调它。
func ensureNginxMainlineSource() error {
	if err := nginxAptReady(); err != nil {
		return err
	}
	if blob, err := os.ReadFile(nginxMainlineSourcePath); err == nil &&
		strings.Contains(string(blob), "nginx.org/packages/mainline") {
		if _, err := os.Stat(nginxMainlineKeyringPath); err == nil {
			return nil
		}
	}
	// 脚本：apt install -y curl gnupg2 ca-certificates lsb-release debian-archive-keyring
	env := []string{"DEBIAN_FRONTEND=noninteractive"}
	if out, err := adminExecEnv(env, "apt", aptInstallArgs("curl", "gnupg2", "ca-certificates", "lsb-release", "debian-archive-keyring")...); err != nil {
		return fmt.Errorf("安装依赖失败: %s", trimOut(out))
	}
	// 脚本：curl -s https://nginx.org/keys/nginx_signing.key | gpg --dearmor | tee /usr/share/keyrings/nginx-archive-keyring.gpg
	tmp, err := os.MkdirTemp("", "nginx-key-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	keyPath := filepath.Join(tmp, "nginx_signing.key")
	if err := downloadFile(nginxSigningKeyURL, keyPath); err != nil {
		return fmt.Errorf("下载 nginx 签名密钥失败: %w", err)
	}
	keyBlob, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	dearmored, err := adminExecInput(string(keyBlob), "gpg", "--dearmor")
	if err != nil {
		return fmt.Errorf("导入 nginx 签名密钥失败（gpg --dearmor）: %s", trimOut(dearmored))
	}
	if err := writeFileAtomic(nginxMainlineKeyringPath, []byte(dearmored), 0644); err != nil {
		return fmt.Errorf("写密钥文件失败: %w", err)
	}
	// 脚本：OS 取 /etc/os-release 的 ID（读不到默认 debian），CODENAME 取 lsb_release -cs
	osID := "debian"
	if blob, err := os.ReadFile(osReleasePath); err == nil {
		if id := parseOsReleaseID(string(blob)); id != "" {
			osID = id
		}
	}
	codename, err := adminExec("lsb_release", "-cs")
	if err != nil || strings.TrimSpace(codename) == "" {
		return fmt.Errorf("读发行版代号失败（lsb_release -cs）: %s", trimOut(codename))
	}
	src := fmt.Sprintf(nginxMainlineSourceTmpl, osID, strings.TrimSpace(codename))
	if err := writeFileAtomic(nginxMainlineSourcePath, []byte(src), 0644); err != nil {
		return fmt.Errorf("写 nginx 源文件失败: %w", err)
	}
	return nil
}

// aptUpdate 刷新软件源索引；失败也继续用缓存（脚本同款：apt-get update >/dev/null 2>&1）。
func aptUpdate() {
	_, _ = adminExec("apt-get", "update")
}

// nginxLatestVersion 读 apt 里 nginx 的最新候选版本。
func nginxLatestVersion() (string, error) {
	if err := ensureNginxMainlineSource(); err != nil {
		return "", err
	}
	aptUpdate()
	out, err := adminExec("apt-cache", "policy", "nginx")
	if err != nil && strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("读 apt 候选版本失败: %v", err)
	}
	v := parseAptCandidate(out)
	if v == "" {
		return "", fmt.Errorf("apt 里没有 nginx 的候选版本")
	}
	return v, nil
}

// nginxMainlineConfigured 只读地看 mainline 源是否已配好（源文件 + 密钥）。
func nginxMainlineConfigured() bool {
	blob, err := os.ReadFile(nginxMainlineSourcePath)
	if err != nil || !strings.Contains(string(blob), "nginx.org/packages/mainline") {
		return false
	}
	_, err = os.Stat(nginxMainlineKeyringPath)
	return err == nil
}

// nginxDistro 只读地取发行版 ID 与代号（/etc/os-release，缺代号时问 lsb_release）。
func nginxDistro() (string, string) {
	osID, codename := "debian", ""
	if blob, err := os.ReadFile(osReleasePath); err == nil {
		if id := parseOsReleaseID(string(blob)); id != "" {
			osID = id
		}
		for _, line := range strings.Split(string(blob), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "VERSION_CODENAME=") {
				codename = strings.Trim(strings.TrimPrefix(line, "VERSION_CODENAME="), `"'`)
			}
		}
	}
	if codename == "" {
		if out, err := adminExec("lsb_release", "-cs"); err == nil {
			codename = strings.TrimSpace(out)
		}
	}
	return osID, codename
}

// nginxDebArch 取 dpkg 的架构名（amd64 / arm64 …）。
func nginxDebArch() string {
	if out, err := adminExec("dpkg", "--print-architecture"); err == nil {
		if a := strings.TrimSpace(out); a != "" && !strings.ContainsAny(a, " /\n") {
			return a
		}
	}
	return runtime.GOARCH
}

// parseRepoPackagesLatest 从 Packages 索引里取 nginx 包的最高版本。
func parseRepoPackagesLatest(text string) string {
	best := ""
	for _, stanza := range strings.Split(text, "\n\n") {
		pkg, ver := "", ""
		for _, line := range strings.Split(stanza, "\n") {
			switch {
			case strings.HasPrefix(line, "Package:"):
				pkg = strings.TrimSpace(strings.TrimPrefix(line, "Package:"))
			case strings.HasPrefix(line, "Version:"):
				ver = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
			}
		}
		if pkg == "nginx" && ver != "" && (best == "" || compareDebianVersion(ver, best) > 0) {
			best = ver
		}
	}
	return best
}

// nginxRepoLatest 直接读 nginx.org mainline 仓库的 Packages.gz 拿最新版本。
func nginxRepoLatest() (string, error) {
	osID, codename := nginxDistro()
	if codename == "" || !reDomainLabel.MatchString(codename) || !reDomainLabel.MatchString(osID) {
		return "", fmt.Errorf("读不到发行版代号")
	}
	arch := nginxDebArch()
	url := fmt.Sprintf("%s/%s/dists/%s/nginx/binary-%s/Packages.gz", nginxRepoBaseURL, osID, codename, arch)
	resp, err := nginxRepoHTTP.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("nginx.org 返回 HTTP %d", resp.StatusCode)
	}
	zr, err := gzip.NewReader(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	blob, err := io.ReadAll(io.LimitReader(zr, 32<<20))
	if err != nil {
		return "", err
	}
	v := parseRepoPackagesLatest(string(blob))
	if v == "" {
		return "", fmt.Errorf("nginx.org 仓库里没有 nginx 包")
	}
	return v, nil
}

// nginxLatestVersionReadOnly 是「检查更新」用的最新版查询：只读，
// 先读 nginx.org 仓库索引；读不到且本机已配 mainline 源时退回 apt-cache policy。
func nginxLatestVersionReadOnly() (string, error) {
	if err := nginxAptReady(); err != nil {
		return "", err
	}
	v, repoErr := nginxRepoLatest()
	if repoErr == nil {
		return v, nil
	}
	if nginxMainlineConfigured() {
		out, err := adminExec("apt-cache", "policy", "nginx")
		if c := parseAptCandidate(out); c != "" {
			return c, nil
		}
		if err != nil && strings.TrimSpace(out) == "" {
			return "", fmt.Errorf("读 apt 候选版本失败: %v", err)
		}
	}
	return "", fmt.Errorf("读不到 nginx.org 最新版本: %v", repoErr)
}

// checkNginxUpdate 比对当前 nginx 版本与 mainline 的最新版本。只读，没有副作用。
func checkNginxUpdate() (*NginxUpdateStatus, error) {
	cur, err := nginxCurrentVersion()
	if err != nil {
		return nil, err
	}
	latest, err := nginxLatestVersionReadOnly()
	if err != nil {
		return nil, err
	}
	return &NginxUpdateStatus{
		Current:   cur,
		Latest:    latest,
		HasUpdate: nginxVersionLess(cur, latest),
		Notes:     "来源：nginx.org mainline 源（与脚本同款）",
	}, nil
}

// nginxVersionLess 判断当前版是否比最新版旧。
// 注意：nginx -v 只给上游版本号（1.27.4，没有发行后缀），而 Candidate
// 是完整版（1.27.4-1~bookworm）；严格按 dpkg 比会把 1.27.4 判成比
// 1.27.4-1~bookworm 旧，导致“已是最新”永远出不来、升级后确认也误报错。
// 所以这里只比上游版本；同一上游版本的打包修订号变化（1.27.4-1 → 1.27.4-2）
// 不会提示更新——nginx -v 本来就给不出修订号，这是脚本显示口径的固有限制。
func nginxVersionLess(cur, latest string) bool {
	if latest == "" {
		return false
	}
	if cur == "" {
		return true
	}
	_, cu, _ := splitDebianVersion(cur)
	_, lu, _ := splitDebianVersion(latest)
	return compareDebianPart(cu, lu) < 0
}

// ---- dpkg 版本比较（deb-version(7)）：[epoch:]upstream[-revision] ----

// compareDebianVersion 按 dpkg 算法比较两个 Debian 版本号：
// 负数表示 a 更旧，0 相等，正数表示 a 更新。
func compareDebianVersion(a, b string) int {
	ae, au, ar := splitDebianVersion(a)
	be, bu, br := splitDebianVersion(b)
	if ae != be {
		if ae < be {
			return -1
		}
		return 1
	}
	if c := compareDebianPart(au, bu); c != 0 {
		return c
	}
	return compareDebianPart(ar, br)
}

// splitDebianVersion 拆 epoch / upstream / revision。
// 没有 epoch 默认为 0；没有 revision 默认为 ""（与 "0" 等价）。
func splitDebianVersion(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ":"); i > 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil {
			epoch = n
			v = v[i+1:]
		}
	}
	upstream = v
	if i := strings.LastIndex(v, "-"); i >= 0 {
		upstream = v[:i]
		revision = v[i+1:]
	}
	return epoch, upstream, revision
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }
func isAlphaByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// debianOrder 是 dpkg verrevcmp 里非数字字符的排序：
// '~' 排在一切之前（含字符串结尾），字母排在非字母之前，其余按 ASCII。
func debianOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c == 0:
		return 0
	case isAlphaByte(c):
		return int(c)
	default:
		return int(c) + 256
	}
}

// compareDebianPart 比较 upstream 或 revision 段：
// 交替比较非数字段（debianOrder）与数字段（去前导 0 后按长度再按字典序）。
func compareDebianPart(a, b string) int {
	ai, bi := 0, 0
	for ai < len(a) || bi < len(b) {
		firstDiff := 0
		// 非数字段
		for (ai < len(a) && !isDigitByte(a[ai])) || (bi < len(b) && !isDigitByte(b[bi])) {
			var ac, bc byte
			if ai < len(a) {
				ac = a[ai]
			}
			if bi < len(b) {
				bc = b[bi]
			}
			ao, bo := debianOrder(ac), debianOrder(bc)
			if ao != bo {
				if ao < bo {
					return -1
				}
				return 1
			}
			ai++
			bi++
		}
		// 数字段去前导 0
		for ai < len(a) && a[ai] == '0' {
			ai++
		}
		for bi < len(b) && b[bi] == '0' {
			bi++
		}
		// 数字段逐位比，记下首个不同位；更长的数字段更大
		for ai < len(a) && bi < len(b) && isDigitByte(a[ai]) && isDigitByte(b[bi]) {
			if firstDiff == 0 {
				firstDiff = int(a[ai]) - int(b[bi])
			}
			ai++
			bi++
		}
		if ai < len(a) && isDigitByte(a[ai]) {
			return 1
		}
		if bi < len(b) && isDigitByte(b[bi]) {
			return -1
		}
		if firstDiff != 0 {
			if firstDiff < 0 {
				return -1
			}
			return 1
		}
	}
	return 0
}

// ---- 更新作业：包管理器升级，后台跑、前端轮询看阶段 ----

// applyNginxUpdate 按脚本步骤升级 nginx：升级 → 补 sites-enabled include →
// nginx -t → enable --now + reload（无 systemctl 时 nginx -s reload）→
// 确认新版本。nginx -t 不过直接报错、不重载，服务留在旧状态。
func applyNginxUpdate(j *updateJob) {
	err := applyNginxUpdateInner(j)
	if err != nil {
		recordOp("更新 nginx", j.Latest, err)
		j.finish(err)
		return
	}
	recordOp("更新 nginx", j.Latest, nil)
	j.finish(nil)
}

func applyNginxUpdateInner(j *updateJob) error {
	j.setStage("正在准备", "正在确认 nginx.org mainline 源")
	latest, err := nginxLatestVersion()
	if err != nil {
		return err
	}
	j.Latest = latest

	j.setStage("正在升级", "正在升级 nginx 到 "+latest)
	env := []string{"DEBIAN_FRONTEND=noninteractive"}
	if _, err := adminExecEnv(env, "apt", aptInstallArgs("--only-upgrade", "nginx")...); err != nil {
		// 脚本同款回退：--only-upgrade 不行就直接装
		if out2, err2 := adminExecEnv(env, "apt", aptInstallArgs("nginx")...); err2 != nil {
			return fmt.Errorf("升级 nginx 失败: %s", trimOut(out2))
		}
	}

	j.setStage("正在检查配置", "正在检查 nginx.conf 的 sites-enabled 引用")
	if err := ensureSitesEnabledInclude(); err != nil {
		return err
	}

	// 脚本：nginx -t 不过就报错、不重载。
	j.setStage("正在校验", "正在跑 nginx -t")
	if out, err := adminExec("nginx", "-t"); err != nil {
		return fmt.Errorf("nginx -t 未通过，请检查配置（未重载，服务仍在跑旧版本）: %s", trimOut(out))
	}

	j.setStage("正在重载", "正在重载 nginx 让新版本生效")
	if hasCmd("systemctl") {
		_, _ = adminExec("systemctl", "enable", "--now", "nginx")
		if out, err := adminExec("systemctl", "reload", "nginx"); err != nil {
			return fmt.Errorf("nginx 重载失败: %s", trimOut(out))
		}
	} else if out, err := adminExec("nginx", "-s", "reload"); err != nil {
		return fmt.Errorf("nginx 重载失败: %s", trimOut(out))
	}

	// reload 不会换掉 master 进程的二进制：正在跑的还是旧版时重启一次。
	j.setStage("正在确认", "正在确认正在运行的是新版本")
	if nginxRunningOld() {
		if hasCmd("systemctl") {
			if out, err := adminExec("systemctl", "restart", "nginx"); err != nil {
				return fmt.Errorf("nginx 重启失败: %s", trimOut(out))
			}
		}
		if nginxRunningOld() {
			return fmt.Errorf("nginx 仍在运行旧版本，请手动重启 nginx")
		}
	}
	newVer, err := nginxCurrentVersion()
	if err != nil {
		return err
	}
	// 只比上游版本（nginx -v 没有发行后缀，见 nginxVersionLess）。
	if nginxVersionLess(newVer, latest) {
		return fmt.Errorf("升级后版本仍是 %s，不是目标 %s", newVer, latest)
	}
	// 安装/升级完 nginx 后确保默认 443 SNI 分流就绪（缺 stream 模块
	// 会被自动装上；失败只记日志，升级本身已经成功）。
	if err := ensureDefaultNginxSNI(); err != nil {
		log.Printf("nginx 更新后默认 SNI 443 分流未就绪: %v", err)
	}
	return nil
}

// nginxRunningExe 读 nginx master 进程正在跑的二进制路径（/proc/<pid>/exe）。
// 二进制被包管理器换掉后，旧进程的路径带 " (deleted)" 后缀。
var nginxRunningExe = func() (string, error) {
	blob, err := os.ReadFile(nginxPIDFile)
	if err != nil {
		return "", err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(blob)))
	if err != nil || pid <= 0 {
		return "", fmt.Errorf("pid 文件内容不对")
	}
	return os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
}

// nginxRunningOld 正在跑的 nginx master 是否还是被替换掉的旧二进制。
// 读不到（没在跑、没权限）时返回 false，交给后面的版本确认。
func nginxRunningOld() bool {
	exe, err := nginxRunningExe()
	if err != nil {
		return false
	}
	return strings.HasSuffix(exe, " (deleted)")
}

// ensureSitesEnabledInclude 是脚本那段 sed 的 Go 版：
// nginx.conf 里没有 sites-enabled、但有 conf.d/*.conf; 的 include 时，
// 在那行后面补一行 `include /etc/nginx/sites-enabled/*;`。
// 文件不存在或已经有了 sites-enabled 就不动。
func ensureSitesEnabledInclude() error {
	blob, err := os.ReadFile(nginxMainConfPath)
	if err != nil {
		return nil
	}
	text := string(blob)
	if strings.Contains(text, "sites-enabled") {
		return nil
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.Contains(line, "conf.d/*.conf;") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			ins := indent + "include /etc/nginx/sites-enabled/*;"
			out := make([]string, 0, len(lines)+1)
			out = append(out, lines[:i+1]...)
			out = append(out, ins)
			out = append(out, lines[i+1:]...)
			return writeFileAtomic(nginxMainConfPath, []byte(strings.Join(out, "\n")), 0644)
		}
	}
	return nil
}
