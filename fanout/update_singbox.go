package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// 系统页 sing-box 网页更新（v1.5.24）：只升版本号，版本类型不变——
// 永远取 hyp3699/sssssssssssiiii 的最新 limiter 内核 Release
// （带流量统计 + 限速的那个版本），不换普通 xhttp 版、不换官方原版、
// 不钉死 v1.14.7。releases/latest 不可靠（普通 xhttp 版可能更新），
// 所以列 releases 挑最新 -xhttp-limiter / -xhttp-limiter-rN 正式版
// （同版本重打用 -rN 新 tag，见 isSingboxLimiterTag）。
//
// 校验分三档（S5，v1.7.10）：Release 自带 checksums.txt 就用它验；
// 没有就用 GitHub API 资产的 digest（sha256，和 release JSON 一起经 TLS 拿到）；
// 再没有就用代码里钉死的固定哈希表；都没有就拒绝安装，绝不裸装。
// 校验必须在执行包里任何二进制之前做——下面的版本/配置两道校验
// 跑的都是下载来的二进制，哈希不过就根本不跑它。
//
// singboxPinnedHashes 是 sing-box limiter 版发布包的固定 SHA256 表（S5）：
// key 是 "tag/linux-架构"，值是发布包的 SHA256。
// 新版本发布后，要先在可信环境里下载核对哈希再加进来；
// 表里没有的版本一律拒绝安装。
// 2026-12-08 已核对 v1.14.8-xhttp-limiter：从 hyp3699/sssssssssssiiii 的
// Release 直接下载（browser_download_url，大小与 API 一致）并算 SHA256。
// 2026-12-19 已核对 v1.14.10-xhttp-limiter：Release checksums.txt 与
// GitHub API 资产 digest 一致。
// 2026-12-24 v1.14.11-xhttp-limiter 同版本重打（连接时 IP 限制+trusted-xff），
// 同日再重打（节点 IP 限制改整个节点总上限），同日晚再重打
// （IP 限制名额按最后流量活动过期，空闲半开连接不再永占名额）；
// 2026-12-25 再重打（连接时省份门控 inbound_province_db +
// inbound_allowed_provinces，离线分省库 FCPDB3 含 IPv6 与境外段）；
// 同日又重打（含 768d355 的 conn.go 半关闭返回错误修复）：
// Release checksums.txt 与 GitHub API 资产 digest 一致，amd64/arm64 包
// 已下载实算 SHA256 一致。
// 2026-12-27 再重打（含 be32464 三家 CDN 真实 IP 还原规则表
// trusted_source_rules：Cloudflare / AWS CloudFront / Gcore）：
// Release checksums.txt 与 GitHub API 资产 digest 一致，amd64/arm64 包
// 已下载实算 SHA256 一致。
// 2026-12-28 新建 tag/Release v1.14.11-xhttp-limiter-r2（从 68105eb 构建，
// 含 e9853ca 的 trusted-xff 审计修复：缺头/私网头拒绝、隧道缺头拒绝、
// CloudFront 无方括号 IPv6:port、XFF 兜底）：不再覆盖旧 tag
// v1.14.11-xhttp-limiter 的 Release 资产（旧 tag 仍指 c37e1418）；
// r2 的 checksums.txt 与 GitHub API 资产 digest 一致，amd64/arm64 包
// 已下载实算 SHA256 一致。
// 2026-12-30 跟进官方 v1.14.12（QUIC BBR 吞吐、API WebSocket 来源校验等
// 修复），新建 tag/Release v1.14.12-xhttp-limiter：checksums.txt 与
// GitHub API 资产 digest 一致。
// 2027-01-01 跟进官方 v1.14.13（全 bugfix；trusted-xff/bandwidth-limiter
// 补丁三处小适配，功能代码零改动），新建 tag/Release
// v1.14.13-xhttp-limiter：checksums.txt 与 GitHub API 资产 digest 一致，
// amd64/arm64 包已下载实算 SHA256 一致。
var singboxPinnedHashes = map[string]string{
	"v1.14.8-xhttp-limiter/linux-amd64":     "6a6780622aeff298c2e66ef14d74eb2332b499197cfae43386d474f50723060c",
	"v1.14.8-xhttp-limiter/linux-arm64":     "48ebc9f9b1c4e79d0723b695012a3bef6b9b9fe7c2b8163f37ada3ad1327728a",
	"v1.14.10-xhttp-limiter/linux-amd64":    "3e441df91068b946de750e821cabbf23c92d51b2ba98ebb762ed0e73cbbeb475",
	"v1.14.10-xhttp-limiter/linux-arm64":    "34062a8dabf92933f83b7d855f8b0ebf225336d4c3ee2164755be40f8f3df2ed",
	"v1.14.11-xhttp-limiter/linux-amd64":    "f84cfa6949787e2732b07c35472eda1ad30b406e55adad587f8b0f97917e282a",
	"v1.14.11-xhttp-limiter/linux-arm64":    "043128005b8dd0f04a02b39e19f54aae8fc83270c7be830716bf276b6357f270",
	"v1.14.11-xhttp-limiter-r2/linux-amd64": "dbfa646fe238b1d726b17e7550671c79a4b72ee0fb322ef5c46e510a99fa2d54",
	"v1.14.11-xhttp-limiter-r2/linux-arm64": "f59f8a4fb097771c7114bce5b6c415cc7bb13c8fa20ad73f64cc0e6c1a39e19f",
	"v1.14.12-xhttp-limiter/linux-amd64":    "6ccca082a7665a5a2a113d6ec12ffb65b832f92c62c2493034dd300de9d6297f",
	"v1.14.12-xhttp-limiter/linux-arm64":    "85a2b5982ee570af4d1112429e0c2290a892a5d0e685c67721956a9627c7f8c2",
	"v1.14.13-xhttp-limiter/linux-amd64":    "35a4721b33b1b250067feed27c4b449229ea0fa2fa50a099243fd96b3b9231f7",
	"v1.14.13-xhttp-limiter/linux-arm64":    "d139e0a33af56dbb36a43d7f29b25a8ebb5f113c06207b9316c9bfbda026e4fd",
}

// verifySingboxTarball 校验下载的 tarball（S5），来源顺序：
// Release 的 checksums.txt → GitHub API 资产 digest（sha256）→ 固定哈希表；
// 都没有就拒绝。
func verifySingboxTarball(rel *releaseInfo, assetName, tarPath string) error {
	tag := strings.TrimSpace(rel.TagName)
	pinned := singboxPinnedHashes[tag+"/linux-"+assetArch()]
	err := verifyReleaseAsset(rel, assetName, tarPath, pinned)
	if err == errNoChecksum {
		return fmt.Errorf("sing-box %s 没有可用的校验和（无 checksums.txt、无 API digest、无固定哈希），拒绝安装", tag)
	}
	if err != nil {
		return fmt.Errorf("sing-box 包%w", err)
	}
	return nil
}

const singboxRepo = "hyp3699/sssssssssssiiii"
const singboxReleaseSuffix = "-xhttp-limiter"

// isSingboxLimiterTag 报告 Release tag 是否本仓库的 limiter 内核版：
// vX.Y.Z-xhttp-limiter，或同版本重打的 vX.Y.Z-xhttp-limiter-rN（如 -r2）。
// 重打不能复用旧 tag（旧面板固定哈希按 tag 查、旧资产要保留），
// 所以新构建用 -rN 新 tag 发布，这里一并认，普通 xhttp 版仍跳过。
func isSingboxLimiterTag(tag string) bool {
	tag = strings.TrimSpace(tag)
	if !strings.HasPrefix(tag, "v") {
		return false
	}
	if strings.HasSuffix(tag, singboxReleaseSuffix) {
		return true
	}
	i := strings.LastIndex(tag, singboxReleaseSuffix+"-r")
	if i <= 0 {
		return false
	}
	n := tag[i+len(singboxReleaseSuffix)+len("-r"):]
	if n == "" {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	// 后缀必须紧跟在版本号后（-xhttp-limiter-rN 结尾）。
	return i+len(singboxReleaseSuffix)+len("-r")+len(n) == len(tag)
}

// githubAPI 是 GitHub API 根地址，单测里可以指到 httptest 服务器。
var githubAPI = "https://api.github.com"

// SingboxUpdateStatus 回给界面：当前/最新版本、有没有新版、更新内容。
type SingboxUpdateStatus struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	HasUpdate bool   `json:"has_update"`
	// Reinstall 同版本号也允许重装最新包：-xhttp-limiter 会同版本
	// 重打（加补丁不升版本号），光比版本号看不出新旧，必须留一条
	// 手动重装的路，否则旧构建永远换不掉（2026-12-24 实测：
	// v1.14.11 重打三次，面板一直报已是最新，PROXY protocol
	// 标记探不到、偷自己 IP 限制解不了禁）。
	Reinstall bool   `json:"reinstall,omitempty"`
	Notes     string `json:"notes"`
	URL       string `json:"url"`
	// UpgradeHint 是系统页更新弹窗里的升级顺序提示（先面板后内核）。
	UpgradeHint string `json:"upgrade_hint,omitempty"`
}

// singboxUpgradeOrderHint 是系统页更新 sing-box 弹窗里的升级顺序提示。
// 旧面板不认识新内核新增的参数或能力标记，先升内核可能报错或提示不准确。
const singboxUpgradeOrderHint = "建议先更新面板到最新版，再更新/重装 sing-box 内核（否则旧面板遇到新内核参数或标记可能报错提示不准确）"

var reSingboxVersionLine = regexp.MustCompile(`sing-box version\s+(\S+)`)
var reSemverToken = regexp.MustCompile(`v?\d+\.\d+\.\d+`)

// parseSingboxVersionString 从 `sing-box version` 的输出里取版本字符串
// （第一行 "sing-box version v1.14.7"，只要 v1.14.7）；读不懂返回 ""。
// 数字比对用 singbox.go 里现成的 parseSingboxVersion（返回 [3]int）。
func parseSingboxVersionString(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if m := reSingboxVersionLine.FindStringSubmatch(line); m != nil {
			return strings.TrimSpace(m[1])
		}
	}
	if m := reSemverToken.FindString(out); m != "" {
		return m
	}
	return ""
}

// singboxCurrentVersion 跑当前二进制取版本号；二进制不在就报错。
func singboxCurrentVersion() (string, error) {
	lp := panelPaths()
	if !haveCmd(lp.Bin) {
		return "", fmt.Errorf("找不到 sing-box 可执行文件 %s", lp.Bin)
	}
	out, err := adminExec(lp.Bin, "version")
	if err != nil {
		return "", fmt.Errorf("读 sing-box 版本失败：%s", trimOut(out))
	}
	v := parseSingboxVersionString(out)
	if v == "" {
		return "", fmt.Errorf("读不懂 sing-box version 输出：%s", trimOut(out))
	}
	return v, nil
}

// fetchSingboxReleases 拉 ssssssssssiiii 的 releases 列表：每页 100 条、最多翻 5 页，
// 避免面板 fanout-v* 发版多了把 sing-box 的 Release 挤出首页；
// 已经挑到可用的 -xhttp-limiter 正式版，或返回不足一页（到底了）就停。
// 草稿/预发布的 -xhttp-limiter 不算命中，会继续往下翻。
func fetchSingboxReleases() ([]releaseInfo, error) {
	var all []releaseInfo
	for page := 1; page <= releaseMaxPages; page++ {
		rels, err := fetchReleasePage(singboxRepo, page)
		if err != nil {
			return nil, err
		}
		all = append(all, rels...)
		if pickSingboxRelease(all) != nil || len(rels) < releasePageSize {
			break
		}
	}
	return all, nil
}

// pickSingboxRelease 从 releases 列表里挑最新 limiter 内核正式版
// （-xhttp-limiter 或 -xhttp-limiter-rN）：跳过草稿与预发布；
// releases API 本来就按时间倒序，所以第一个命中的就是最新。
func pickSingboxRelease(rels []releaseInfo) *releaseInfo {
	for i := range rels {
		r := &rels[i]
		if r.Draft || r.Prerelease {
			continue
		}
		if !isSingboxLimiterTag(r.TagName) {
			continue
		}
		return r
	}
	return nil
}

// checkSingboxUpdate 比对当前 sing-box 版本与最新 limiter 内核 Release
// （-xhttp-limiter / -xhttp-limiter-rN）。
func checkSingboxUpdate() (*SingboxUpdateStatus, error) {
	rels, err := fetchSingboxReleases()
	if err != nil {
		return nil, err
	}
	rel := pickSingboxRelease(rels)
	if rel == nil {
		return nil, fmt.Errorf("没有找到 -xhttp-limiter 正式版")
	}
	cur, err := singboxCurrentVersion()
	if err != nil {
		return nil, err
	}
	latest := strings.TrimSpace(rel.TagName)
	has := versionLess(cur, latest)
	sameVersion := !has && !versionLess(latest, cur)
	// 同版本号重打的新构建也算有更新：本机内核缺当前面板要用的
	// 任一能力标记（Vision 加密 / 连接时 IP 限制 / 真实 IP 还原 /
	// PROXY protocol），说明装的是同版本的老构建，提示重装最新包。
	// v1.7.28 只查了 Vision 标记，2026-12-24 v1.14.11 同版本重打
	// 三次加的后三个标记没查，面板报已是最新、更新按钮不给，
	// 偷自己 IP 限制一直解不了禁。
	if sameVersion && kernelMissingMarkers() {
		has = true
	}
	return &SingboxUpdateStatus{
		Current:     cur,
		Latest:      latest,
		HasUpdate:   has,
		Reinstall:   sameVersion,
		Notes:       strings.TrimSpace(rel.Body),
		URL:         rel.HTMLURL,
		UpgradeHint: singboxUpgradeOrderHint,
	}, nil
}

// ---- 更新作业：下载要花时间，后台跑、前端轮询看阶段 ----

type updateJob struct {
	Kind       string `json:"kind"` // fanout | sing-box
	Stage      string `json:"stage"`
	Detail     string `json:"detail,omitempty"`
	Done       bool   `json:"done"`
	Err        string `json:"error,omitempty"`
	Latest     string `json:"latest,omitempty"`
	Restarting bool   `json:"restarting,omitempty"`

	mu sync.Mutex
}

func (j *updateJob) setStage(stage, detail string) {
	j.mu.Lock()
	j.Stage = stage
	j.Detail = detail
	j.mu.Unlock()
}

// setLatest 在后台作业 goroutine 里写最新版本号（L1-13：直接写 j.Latest
// 与 snapshot() 的读构成数据竞争，必须走锁）。
func (j *updateJob) setLatest(latest string) {
	j.mu.Lock()
	j.Latest = latest
	j.mu.Unlock()
}

func (j *updateJob) finish(err error) {
	j.mu.Lock()
	j.Done = true
	if err != nil {
		j.Err = err.Error()
		j.Stage = "失败"
	} else {
		j.Stage = "已完成"
	}
	j.mu.Unlock()
}

func (j *updateJob) snapshot() *updateJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	return &updateJob{
		Kind: j.Kind, Stage: j.Stage, Detail: j.Detail,
		Done: j.Done, Err: j.Err, Latest: j.Latest, Restarting: j.Restarting,
	}
}

var updateJobsMu sync.Mutex
var updateJobs = map[string]*updateJob{}

// startUpdateJob 起一个更新作业；同类作业正在跑就拒绝。
func startUpdateJob(kind, latest string, fn func(j *updateJob)) (*updateJob, error) {
	updateJobsMu.Lock()
	defer updateJobsMu.Unlock()
	if old := updateJobs[kind]; old != nil {
		old.mu.Lock()
		running := !old.Done
		old.mu.Unlock()
		if running {
			return nil, fmt.Errorf("已有更新在进行，请等它结束")
		}
	}
	j := &updateJob{Kind: kind, Stage: "准备中", Latest: latest}
	updateJobs[kind] = j
	go func() {
		defer func() {
			if r := recover(); r != nil {
				j.finish(fmt.Errorf("更新异常退出: %v", r))
			}
		}()
		fn(j)
	}()
	return j, nil
}

func updateJobStatus(kind string) *updateJob {
	updateJobsMu.Lock()
	defer updateJobsMu.Unlock()
	if j := updateJobs[kind]; j != nil {
		return j.snapshot()
	}
	return nil
}

// restartSingboxForUpdate 换二进制后重启 sing-box 让新二进制生效
// （与“开关加密只能 reload”不冲突：那条只针对开关加密；配置原样保留）。
// 服务模式走 controlService；托管模式走面板后端 runner 的 restart。
// 单测里可以替换成假实现。
var restartSingboxForUpdate = func() error {
	if detectService(singbox.Service) != "" {
		return controlService(singbox.Service, "restart")
	}
	p, err := openPanel()
	if err != nil {
		return fmt.Errorf("没有找到 sing-box 的服务，也打不开面板后端：%v", err)
	}
	n, ok := p.(*Native)
	if !ok {
		return fmt.Errorf("面板后端不是 Native，没法重启 sing-box")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.refreshAdopted()
	return n.runner.restart()
}

// applySingboxUpdate 下载最新 limiter 内核包（-xhttp-limiter / -rN）、校验、备份、替换、重启。
// 任何一步失败都不动线上二进制；重启后 check 不过则回滚旧二进制并再重启。
func applySingboxUpdate(j *updateJob) {
	err := applySingboxUpdateInner(j)
	if err != nil {
		recordOp("更新 sing-box", j.Latest, err)
		j.finish(err)
		return
	}
	recordOp("更新 sing-box", j.Latest, nil)
	j.mu.Lock()
	j.Restarting = true
	j.mu.Unlock()
	j.finish(nil)
}

func applySingboxUpdateInner(j *updateJob) error {
	rels, err := fetchSingboxReleases()
	if err != nil {
		return err
	}
	rel := pickSingboxRelease(rels)
	if rel == nil {
		return fmt.Errorf("没有找到 -xhttp-limiter 正式版")
	}
	arch := assetArch()
	assetName := fmt.Sprintf("sing-box-linux-%s.tar.gz", arch)
	var assetURL string
	for _, a := range rel.Assets {
		if a.Name == assetName {
			assetURL = a.URL
			break
		}
	}
	if assetURL == "" {
		return fmt.Errorf("最新版里找不到适配 %s 的包", arch)
	}
	latest := strings.TrimSpace(rel.TagName)
	j.setLatest(latest)
	wantVer := ""
	if m := reSemverToken.FindString(latest); m != "" {
		wantVer = strings.TrimPrefix(m, "v")
	}

	tmp, err := os.MkdirTemp("", "singbox-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	j.setStage("正在下载", "正在下载 "+assetName)
	tarPath := filepath.Join(tmp, assetName)
	if err := downloadFile(assetURL, tarPath); err != nil {
		return fmt.Errorf("下载失败: %w", err)
	}

	// S5：先验包的哈希，再解包、再跑里面的二进制。
	// 以前是先解包先跑 version/check，哈希根本没有——
	// 恶意包在版本校验之前就已经被执行过了。
	j.setStage("正在校验", "正在验证下载包的校验和")
	if err := verifySingboxTarball(rel, assetName, tarPath); err != nil {
		return err
	}

	j.setStage("正在校验", "正在验证新二进制")
	newBin := filepath.Join(tmp, "sing-box")
	if err := extractBinary(tarPath, "sing-box", newBin); err != nil {
		return fmt.Errorf("解包失败: %w", err)
	}
	// 校验 1：新二进制能跑，且 version 输出的版本号就是目标版本。
	out, err := exec.Command(newBin, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("新二进制跑不起来: %s", trimOut(string(out)))
	}
	gotNums := parseSingboxVersion(string(out))
	wantNums, ok := parseSemver(wantVer)
	if !ok || gotNums != wantNums {
		return fmt.Errorf("新二进制版本是 %v，不是目标 %s", gotNums, wantVer)
	}
	// 校验 2：新二进制认得当前配置目录。
	lp := panelPaths()
	out, err = exec.Command(newBin, "check", "-C", lp.ConfDir).CombinedOutput()
	if err != nil {
		return fmt.Errorf("新二进制校验当前配置失败：%s", trimOut(string(out)))
	}

	self := lp.Bin
	// 备份旧二进制（只留一份 .bak）；替换失败或重启失败都能拿它回滚。
	j.setStage("正在备份", "正在备份旧二进制")
	backup := self + ".bak"
	if err := copyFileMode(self, backup, 0755); err != nil {
		return fmt.Errorf("备份旧二进制失败: %w", err)
	}
	// 原子替换：先写到同目录临时文件再 rename，避免替一半崩了留下坏二进制。
	j.setStage("正在替换", "正在替换二进制")
	staged := self + ".new"
	if err := copyFileMode(newBin, staged, 0755); err != nil {
		return fmt.Errorf("写入新版本失败: %w", err)
	}
	if err := os.Rename(staged, self); err != nil {
		os.Remove(staged)
		return fmt.Errorf("替换二进制失败: %w", err)
	}

	j.setStage("正在重启", "正在重启 sing-box 载入新版本")
	if err := restartSingboxForUpdate(); err != nil {
		// 重启失败：回滚旧二进制再重启一次，服务不能挂着。
		// 回滚走 .new + rename：新版进程可能已在跑，原地覆盖会 ETXTBSY
		// （M2②，与 cloudflared 同款）；回滚失败要明说，不能谎报"已回滚"。
		if rbErr := replaceBinaryAtomic(backup, self); rbErr != nil {
			return fmt.Errorf("重启 sing-box 失败（%v），回滚旧版本也失败: %v", err, rbErr)
		}
		_ = restartSingboxForUpdate()
		return fmt.Errorf("重启 sing-box 失败，已回滚旧版本: %w", err)
	}
	// 重启后确认一次新二进制确实在跑且配置没坏。
	if err := singboxCheck(); err != nil {
		// 此时新版 sing-box 正在跑 self，原地覆盖必撞 ETXTBSY，
		// 同样走原子回滚并检查错误（M2②）。
		if rbErr := replaceBinaryAtomic(backup, self); rbErr != nil {
			return fmt.Errorf("新版本启动后配置校验失败（%v），回滚旧版本也失败: %v", err, rbErr)
		}
		_ = restartSingboxForUpdate()
		return fmt.Errorf("新版本启动后配置校验失败，已回滚旧版本：%s", err.Error())
	}
	return nil
}
