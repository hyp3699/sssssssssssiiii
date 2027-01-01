package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tsubasa 单节点（外部服务程序管理）。
//
// tsubasa（AFK-in-RL/tsubasa，PolyForm Noncommercial）不嵌代码进面板：
// 添加节点时运行时下载官方 release 二进制（钉版本 + SHA256SUMS 校验），
// 只装 tsubasa-tun，以独立 systemd 单元 fanout-tsubasa 运行，sing-box
// 内核不参与。单节点限制：最多一个，已有再添加报错先删除。删除连配置、
// 程序、端口放行一起删干净（huang 2026-12-29 口径）。
//
// 不进订阅（客户端支持面窄，Throne-tsubasa / TsuXray 手动导入链接即可）；
// 设备连接数量 / 地区限制不提供入口——UDP 外部程序 sing-box 内核管不到，
// 端口层地区限制用户可在端口管理里对该端口自行设置，卡片不加假按钮。
//
// 子机：/api/tsubasa 与其它 /api/ 一样带 X-Fanout-Server 时由主面板转给
// 子机 agent 执行（servers.go serverProxy），每台 VPS 各自一个节点，
// 前端按 srvData.tsubasa / srvStale 防串台（照 WARP 栏形态）。
const (
	tsubasaVersion     = "313.71" // 新装钉版本（2026-12-29 发布；313.70 修了 ≤313.43 有密码者可停服务端的安全问题，兼容 310/312/313 客户端）
	tsubasaUnit        = "fanout-tsubasa"
	tsubasaDefaultPort = 20000
	tsubasaPortSpan    = 8 // UDP 段 port..port+7（-listen :port-port+7）
)

// tsubasaReleaseRoot 是官方 release 下载根（单测注入 httptest 假包），
// 某版本基址 = root + "/v" + 版本。
var tsubasaReleaseRoot = "https://github.com/AFK-in-RL/tsubasa/releases/download"

// tsubasaLatestURL 查官方最新版：releases/latest 跳转到 /tag/vX.Y，
// 不走 api.github.com（未认证限流 60 次/小时/IP，共享出口易撞）。
var tsubasaLatestURL = "https://github.com/AFK-in-RL/tsubasa/releases/latest"

func tsubasaReleaseBase(version string) string {
	return tsubasaReleaseRoot + "/v" + version
}

// tsubasaPortInUse 给端口占用探测留注入点（单测不真绑端口）。
var tsubasaPortInUse = portInUse

// tsubasaStartWait 是 enable --now 后等服务真正起来的宽限（单测置 0）。
var tsubasaStartWait = 600 * time.Millisecond

var tsubasaMu sync.Mutex

// tsubasaState 是单节点的持久状态（/etc/sing-box/tsubasa/state.json，0600，含密码）。
type tsubasaState struct {
	Port      int      `json:"port"`
	Password  string   `json:"password"`
	Version   string   `json:"version"`
	TCPListen bool     `json:"tcp_listen"`       // 二进制支持 -tcp-listen 才开 TCP 放行
	Opened    []string `json:"opened,omitempty"` // 本次添加实际放行的 "udp:20000" 列表，删除时只关这些
	CreatedAt string   `json:"created_at"`
	// ChronyInstalled 为真表示 chrony 是添加节点时面板装的，
	// 删除节点时一起卸载；机器原本就有的不装也不卸（huang 2027-01-01）。
	ChronyInstalled bool `json:"chrony_installed,omitempty"`
}

func tsubasaDir() string {
	lp := panelPaths()
	if lp.TsubasaDir != "" {
		return lp.TsubasaDir
	}
	return filepath.Join(filepath.Dir(lp.ConfDir), "tsubasa")
}

func tsubasaStatePath() string { return filepath.Join(tsubasaDir(), "state.json") }
func tsubasaBinPath() string   { return filepath.Join(tsubasaDir(), "tsubasa-tun") }
func tsubasaEnvPath() string   { return filepath.Join(tsubasaDir(), "tsubasa.env") }
func tsubasaUnitPath() string {
	return filepath.Join(panelPaths().QuickUnitDir, tsubasaUnit+".service")
}

// loadTsubasaState 读状态：文件不存在返回 (nil, nil)；损坏返回错误
// （删除流程对损坏状态按残留清理，不因此卡死）。
func loadTsubasaState() (*tsubasaState, error) {
	blob, err := os.ReadFile(tsubasaStatePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st tsubasaState
	if err := json.Unmarshal(blob, &st); err != nil {
		return nil, fmt.Errorf("tsubasa 状态文件损坏: %w", err)
	}
	if st.Port <= 0 || st.Password == "" {
		return nil, fmt.Errorf("tsubasa 状态文件不完整（缺端口或密码）")
	}
	return &st, nil
}

func saveTsubasaState(st *tsubasaState) error {
	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(tsubasaDir(), 0700); err != nil {
		return err
	}
	return writeFileAtomic(tsubasaStatePath(), append(blob, '\n'), 0600)
}

// tsubasaLinkFor 按官方 subscribe 口径拼链接，参数顺序逐字固定：
// tsubasa://<urlencode密码>@<公网IP>:<port>?obfs=tls&fec=1&cc=0&streams=1&hop=10m#tsubasa
// 不带 transport：新版内核（312.25 起）移除了旧 TCP 通道，链接里
// transport=auto/tcp 已按 udp 读（UDP 不通才写 faketcp-auto），默认
// UDP 就不写该参数（huang 2026-12-29 指出旧参数）。obfs/fec/cc/
// streams/hop 仍是现行参数且与服务端 -obfs -fec -streams 口径一致。
// host 为空返回空串，界面提示而不是给一条假链接。
func tsubasaLinkFor(st *tsubasaState, host string) string {
	if host == "" || st == nil {
		return ""
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	u := url.URL{
		Scheme:   "tsubasa",
		User:     url.User(st.Password),
		Host:     host + ":" + strconv.Itoa(st.Port),
		RawQuery: "obfs=tls&fec=1&cc=0&streams=1&hop=10m",
		Fragment: "tsubasa",
	}
	return u.String()
}

// tsubasaLinks 给 IPv4 / IPv6 两条链接（缺哪族哪条为空串）：
// IPv4 用面板公网 IP 探测（hostPublicIP），IPv6 用本机全局 IPv6
// （hostGlobalIPv6，与节点链接弹窗同一探测）；显式覆盖的公网地址
// 若是 IPv6 则归到 IPv6 条。
func tsubasaLinks(st *tsubasaState) (v4, v6 string) {
	if st == nil {
		return "", ""
	}
	var host4, host6 string
	if pub := hostPublicIP(); pub != "" {
		if strings.Contains(pub, ":") {
			host6 = pub
		} else {
			host4 = pub
		}
	}
	if host6 == "" {
		host6 = hostGlobalIPv6()
	}
	return tsubasaLinkFor(st, host4), tsubasaLinkFor(st, host6)
}

// tsubasaLink 是主链接（优先 IPv4，没有 IPv4 用 IPv6），卡片预览用。
func tsubasaLink(st *tsubasaState) string {
	v4, v6 := tsubasaLinks(st)
	if v4 != "" {
		return v4
	}
	return v6
}

func tsubasaUnitActive() bool {
	if !hasCmd("systemctl") {
		return false
	}
	out, err := adminExec("systemctl", "is-active", tsubasaUnit)
	return err == nil && strings.TrimSpace(out) == "active"
}

// tsubasaView 是给界面的节点卡数据（链接含密码，响应带 no-store）。
func tsubasaView(st *tsubasaState) map[string]any {
	v4, v6 := tsubasaLinks(st)
	link := v4
	if link == "" {
		link = v6
	}
	return map[string]any{
		"port":           st.Port,
		"port_end":       st.Port + tsubasaPortSpan - 1,
		"version":        st.Version,
		"latest_version": tsubasaVersion,
		"outdated":       st.Version != "" && versionLess(st.Version, tsubasaVersion),
		"active":         tsubasaUnitActive(),
		"tcp_listen":     st.TCPListen,
		"link":           link,
		"link_ipv4":      v4,
		"link_ipv6":      v6,
		"created_at":     st.CreatedAt,
	}
}

// tsubasaOrphan 判断有没有无状态记录的残留（崩溃/手删状态后剩下的
// 单元或目录）：添加前要先删干净，界面给「删除清理」入口。
func tsubasaOrphan() bool {
	return pathExists(tsubasaUnitPath()) || pathExists(tsubasaDir())
}

// ---- 添加 ----

func tsubasaArch() (string, error) {
	switch machineArch() {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("不支持的架构：%s（tsubasa 官方包只有 amd64/arm64）", machineArch())
	}
}

// tsubasaSHAFromSums 从 SHA256SUMS 文本里取资产的校验和。官方格式
// "<sha256>  <文件名>"，文件名可能带 ./ 或目录前缀，按 basename 匹配。
func tsubasaSHAFromSums(blob []byte, asset string) (string, error) {
	for _, line := range strings.Split(string(blob), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(name) == asset {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("校验文件里没有 %s", asset)
}

// tsubasaDownloadBinary 下载某版本官方包、核对 SHA256SUMS、只解出
// tsubasa-tun 到暂存路径（binPath + ".new"）并返回。下载失败与校验
// 失败分开报错，校验不过绝不解压；暂存不碰正在运行的程序，更新
// 流程靠这一点保证下载/校验失败时现有服务原样不动。
func tsubasaDownloadBinary(version string) (string, error) {
	arch, err := tsubasaArch()
	if err != nil {
		return "", err
	}
	base := tsubasaReleaseBase(version)
	asset := fmt.Sprintf("tsubasa-%s-linux-%s.tar.gz", version, arch)
	tmp, err := os.MkdirTemp("", "tsubasa-dl-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	tarball := filepath.Join(tmp, asset)
	if err := downloadFile(base+"/"+asset, tarball); err != nil {
		return "", fmt.Errorf("下载 tsubasa 程序失败（%s）: %w", asset, err)
	}
	sumsPath := filepath.Join(tmp, "SHA256SUMS-"+version)
	if err := downloadFile(base+"/SHA256SUMS-"+version, sumsPath); err != nil {
		return "", fmt.Errorf("下载 tsubasa 校验文件失败: %w", err)
	}
	sums, err := os.ReadFile(sumsPath)
	if err != nil {
		return "", err
	}
	want, err := tsubasaSHAFromSums(sums, asset)
	if err != nil {
		return "", fmt.Errorf("tsubasa 校验失败: %w，拒绝安装", err)
	}
	got, err := sha256File(tarball)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(want, got) {
		return "", fmt.Errorf("tsubasa 校验失败: %s 的 SHA256 与官方 SHA256SUMS 对不上，包可能损坏，拒绝安装", asset)
	}
	if err := os.MkdirAll(tsubasaDir(), 0700); err != nil {
		return "", err
	}
	staged := tsubasaBinPath() + ".new"
	if err := extractBinary(tarball, "tsubasa-tun", staged); err != nil {
		return "", fmt.Errorf("解压 tsubasa 程序失败: %w", err)
	}
	if err := os.Chmod(staged, 0755); err != nil {
		_ = os.Remove(staged)
		return "", err
	}
	return staged, nil
}

// tsubasaInstallBinary 新装：下载钉版本并换到正式路径。
func tsubasaInstallBinary() error {
	staged, err := tsubasaDownloadBinary(tsubasaVersion)
	if err != nil {
		return err
	}
	if err := os.Rename(staged, tsubasaBinPath()); err != nil {
		_ = os.Remove(staged)
		return err
	}
	return nil
}

// tsubasaProbeTCPListen 跑 binary -h 探测是否支持 -tcp-listen（新版 flag）：
// 含才在单元里加并放行 TCP，不含就只开 UDP 段，不依赖它。
func tsubasaProbeTCPListen() bool { return tsubasaProbeTCPListenPath(tsubasaBinPath()) }

func tsubasaProbeTCPListenPath(path string) bool {
	out, _ := adminExec(path, "-h")
	return strings.Contains(out, "tcp-listen")
}

func tsubasaUnitContent(st *tsubasaState) string {
	exec := fmt.Sprintf("%s -mode server -listen :%d-%d -tun-addr 10.9.0.1/24,fd09::1/64 -gateway",
		tsubasaBinPath(), st.Port, st.Port+tsubasaPortSpan-1)
	if st.TCPListen {
		exec += fmt.Sprintf(" -tcp-listen :%d", st.Port)
	}
	exec += " -multi -fec -obfs -streams"
	// 需要 root 建 TUN + gateway NAT：单元以 root 跑，不假装降权，
	// 不加 NoNewPrivileges（会挡 TUN/NAT）；只加不挡网络的加固。
	return fmt.Sprintf(`[Unit]
Description=fanout tsubasa node (tsubasa-tun)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=%s
ExecStart=%s
Restart=on-failure
RestartSec=3
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
`, tsubasaEnvPath(), exec)
}

// tsubasaCheckPort 校验端口段：范围、与现有入站配置、与当前监听冲突。
func tsubasaCheckPort(port int) error {
	if port < 1024 || port > 65535-tsubasaPortSpan+1 {
		return fmt.Errorf("端口要在 1024-%d 之间（要占连续 %d 个 UDP 端口）", 65535-tsubasaPortSpan+1, tsubasaPortSpan)
	}
	used := configuredPorts()
	for p := port; p < port+tsubasaPortSpan; p++ {
		if used[p] {
			return fmt.Errorf("端口 %d 已被现有节点入站占用，换一个端口", p)
		}
		if tsubasaPortInUse(p, "udp") {
			return fmt.Errorf("UDP 端口 %d 已被占用，换一个端口", p)
		}
	}
	if tsubasaPortInUse(port, "tcp") {
		return fmt.Errorf("TCP 端口 %d 已被占用，换一个端口", port)
	}
	return nil
}

// tsubasaOpenPorts 放行 UDP 段（+ TCP，如支持）。放行前已存在的规则
// 不记进 opened：删除/回滚只关自己放行的，不误删用户同端口的放行。
func tsubasaOpenPorts(st *tsubasaState) error {
	chain := nftChain("inet filter script_input")
	open := func(port int, proto string) error {
		wasOpen := nftPortOpen(chain, port, proto)
		if err := allowPort(port, proto); err != nil {
			return fmt.Errorf("放行 %s 端口 %d 失败: %w", strings.ToUpper(proto), port, err)
		}
		if !wasOpen {
			st.Opened = append(st.Opened, proto+":"+strconv.Itoa(port))
		}
		return nil
	}
	for p := st.Port; p < st.Port+tsubasaPortSpan; p++ {
		if err := open(p, "udp"); err != nil {
			return err
		}
	}
	if st.TCPListen {
		if err := open(st.Port, "tcp"); err != nil {
			return err
		}
	}
	return nil
}

// tsubasaCloseOpened 关掉 opened 里记录的放行（删除/回滚共用）。
// 只删 spec 恰好是 "<proto> dport <port>" 的普通 accept 规则：
// 同端口的 IP 限制 / 地区限制规则 spec 更长，不会被误删
// （purgePortRules 删该端口全部规则，这里不能用）。
// 返回逐项失败列表；删了规则就 saveNftRules 持久化。
func tsubasaCloseOpened(opened []string) []string {
	if len(opened) == 0 {
		return nil
	}
	if !haveCmd("nft") {
		return []string{"没有 nft 命令，端口放行没关掉"}
	}
	want := map[string]bool{}
	for _, o := range opened {
		want[o] = true
	}
	var failed []string
	deleted := 0
	for _, chain := range []string{"script_input", "input"} {
		out, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", chain)
		if err != nil {
			continue // 链不存在就没有规则可删
		}
		for _, line := range strings.Split(out, "\n") {
			port, proto, _, spec, ok := parseAcceptRule(line)
			if !ok || spec != proto+" dport "+strconv.Itoa(port) {
				continue
			}
			if !want[proto+":"+strconv.Itoa(port)] {
				continue
			}
			h := ruleHandle(line)
			if h == "" {
				continue
			}
			if _, err := adminExec("nft", "delete", "rule", "inet", "filter", chain, "handle", h); err != nil {
				failed = append(failed, fmt.Sprintf("删除 %s 端口 %d 放行规则失败", strings.ToUpper(proto), port))
				continue
			}
			deleted++
		}
	}
	if deleted > 0 {
		if err := saveNftRules(); err != nil {
			failed = append(failed, "端口放行已关但保存 nft 规则失败（重启后可能复活）: "+err.Error())
		}
	}
	return failed
}

// ---- chrony 校系统时间 ----
//
// tsubasa 吃系统时钟：新服务器时间不对握手直接不通（huang 2027-01-01
// 实测）。sing-box 配置里的苹果 NTP 只校 sing-box 进程内部时间，救不了
// 独立进程的 tsubasa。添加节点时在服务启动前装 chrony 校系统时间：
// 机器原本就有 chrony 不重复安装（只确保启用 + makestep），删除节点时
// 也不卸原本的；面板装的记进状态，删除节点时一起卸载。校时失败只警告
// 不阻断节点添加（节点本体结果分开报），警告带回界面提示手动校时。

// chronyStepWait 是 chronyc makestep 连不上刚启动的 chronyd 时的重试间隔
// （单测置 0）。
var chronyStepWait = time.Second

type chronyPkgMgr struct {
	Name    string   // apt / dnf / yum / apk
	Service string   // systemd 单元名：Debian 系 chrony，RHEL 系 chronyd
	Install []string // 安装命令（apt 的 update 单独跑，见 ensureChrony）
	Remove  []string // 卸载命令
	Query   []string // 判断包已装
}

func chronyPkgMgrFor() (chronyPkgMgr, bool) {
	switch {
	case haveCmd("apt-get"):
		return chronyPkgMgr{Name: "apt", Service: "chrony",
			Install: []string{"apt-get", "install", "-y", "chrony"},
			Remove:  []string{"apt-get", "purge", "-y", "chrony"},
			Query:   []string{"dpkg-query", "-W", "-f=${Status}", "chrony"}}, true
	case haveCmd("dnf"):
		return chronyPkgMgr{Name: "dnf", Service: "chronyd",
			Install: []string{"dnf", "install", "-y", "chrony"},
			Remove:  []string{"dnf", "remove", "-y", "chrony"},
			Query:   []string{"rpm", "-q", "chrony"}}, true
	case haveCmd("yum"):
		return chronyPkgMgr{Name: "yum", Service: "chronyd",
			Install: []string{"yum", "install", "-y", "chrony"},
			Remove:  []string{"yum", "remove", "-y", "chrony"},
			Query:   []string{"rpm", "-q", "chrony"}}, true
	case haveCmd("apk"):
		return chronyPkgMgr{Name: "apk", Service: "chronyd",
			Install: []string{"apk", "add", "chrony"},
			Remove:  []string{"apk", "del", "chrony"},
			Query:   []string{"apk", "info", "-e", "chrony"}}, true
	}
	return chronyPkgMgr{}, false
}

func chronyPkgInstalled(m chronyPkgMgr) bool {
	out, err := adminExec(m.Query[0], m.Query[1:]...)
	if err != nil {
		return false
	}
	if m.Name == "apt" {
		return strings.Contains(out, "install ok installed")
	}
	return true
}

func chronyRun(argv []string) (string, error) {
	return adminExecEnv(nginxPkgEnv, argv[0], argv[1:]...)
}

// ensureChrony 添加节点前确保系统时间校准。返回 chrony 是否本次面板装的
// （删除时据此卸载）和警告（空串为一切正常）。任何一步失败都不返回错误，
// 只攒警告——校时是辅助，节点本体照常添加，结果分开报。
func ensureChrony() (installedByPanel bool, warning string) {
	m, hasMgr := chronyPkgMgrFor()
	preExisting := haveCmd("chronyc") || (hasMgr && chronyPkgInstalled(m))
	if !preExisting {
		if !hasMgr {
			return false, "没找到 apt/dnf/yum/apk，无法自动装 chrony 校时；系统时间不对 tsubasa 可能不通，请手动校时"
		}
		if m.Name == "apt" {
			// huang 口径：apt-get update && apt-get install -y chrony。
			// update 失败也继续试装（本地缓存可能有包），装不上再警告。
			_, _ = chronyRun([]string{"apt-get", "update"})
		}
		if out, err := chronyRun(m.Install); err != nil {
			return false, fmt.Sprintf("chrony 没装上，系统时间没校准，tsubasa 可能不通，请手动校时：%s", trimOut(out))
		}
		installedByPanel = true
	}
	service := "chrony"
	if hasMgr {
		service = m.Service
	}
	var warns []string
	if out, err := adminExec("systemctl", "enable", "--now", service); err != nil {
		warns = append(warns, fmt.Sprintf("chrony 服务启用失败：%s", trimOut(out)))
	}
	// makestep 立即步进校时；chronyd 刚启动时 chronyc 可能连不上，
	// 重试几次再认输。
	var stepOut string
	var stepErr error
	for i := 0; i < 5; i++ {
		if stepOut, stepErr = adminExec("chronyc", "makestep"); stepErr == nil {
			break
		}
		if chronyStepWait > 0 && i < 4 {
			time.Sleep(chronyStepWait)
		}
	}
	if stepErr != nil {
		warns = append(warns, fmt.Sprintf("chronyc makestep 校时失败，系统时间可能还不对：%s", trimOut(stepOut)))
	}
	return installedByPanel, strings.Join(warns, "；")
}

// removePanelChrony 删除节点时卸载面板装的 chrony：停+disable 服务再卸包。
// 失败返回错误由调用方记进 failed，不阻断节点其余清理。
func removePanelChrony() error {
	m, ok := chronyPkgMgrFor()
	if !ok {
		return fmt.Errorf("找不到包管理器，面板装的 chrony 没卸载，请手动卸载")
	}
	if hasCmd("systemctl") {
		_, _ = adminExec("systemctl", "disable", "--now", m.Service)
	}
	if out, err := chronyRun(m.Remove); err != nil {
		return fmt.Errorf("卸载面板装的 chrony 失败，请手动卸载：%s", trimOut(out))
	}
	return nil
}

// tsubasaRollback 添加失败全回滚：停服务、删单元、关已放行端口、
// 删整个 tsubasa 目录（程序/配置/状态），本次装的 chrony 一起卸，不留残留。
func tsubasaRollback(st *tsubasaState) {
	if hasCmd("systemctl") {
		_, _ = adminExec("systemctl", "disable", "--now", tsubasaUnit)
	}
	_ = os.Remove(tsubasaUnitPath())
	if hasCmd("systemctl") {
		_, _ = adminExec("systemctl", "daemon-reload")
	}
	_ = tsubasaCloseOpened(st.Opened)
	_ = os.RemoveAll(tsubasaDir())
	if st.ChronyInstalled {
		// 添加失败回滚：本次装的 chrony 一起卸掉，不留无主校时服务
		// （状态没落盘，留着以后删除节点也认不出是面板装的）。
		_ = removePanelChrony()
	}
}

// tsubasaAdd 添加单节点全流程：生成密码 → 下载校验装程序 → 写环境文件
// 与单元 → chrony 校系统时间 → enable --now → 放行端口 → 状态落盘。
// 任一步失败全回滚（本次装的 chrony 一起卸）。warning 是 chrony 校时
// 警告（空串为正常）：校时失败不阻断添加，警告带回界面与节点结果分开报。
func tsubasaAdd(port int) (*tsubasaState, string, error) {
	tsubasaMu.Lock()
	defer tsubasaMu.Unlock()
	if port == 0 {
		port = tsubasaDefaultPort
	}
	existing, err := loadTsubasaState()
	if err != nil {
		return nil, "", fmt.Errorf("%v，先删除清理再添加", err)
	}
	if existing != nil {
		return nil, "", fmt.Errorf("已有 tsubasa 节点（端口 %d），最多一个，先删除再添加", existing.Port)
	}
	if tsubasaOrphan() {
		return nil, "", fmt.Errorf("有 tsubasa 残留（单元或目录还在但没状态记录），先点删除清理再添加")
	}
	if !hasCmd("systemctl") {
		return nil, "", fmt.Errorf("本机没有 systemd，tsubasa 服务需要 systemd 托管")
	}
	if !haveCmd("nft") {
		return nil, "", fmt.Errorf("没有 nft 命令，无法放行 tsubasa 端口")
	}
	if err := tsubasaCheckPort(port); err != nil {
		return nil, "", err
	}
	password, err := randomCredString(32)
	if err != nil {
		return nil, "", err
	}
	st := &tsubasaState{
		Port:      port,
		Password:  password,
		Version:   tsubasaVersion,
		CreatedAt: time.Now().Format("2006-01-02 15:04:05"),
	}
	fail := func(err error) (*tsubasaState, string, error) {
		tsubasaRollback(st)
		recordOp("添加 tsubasa 节点", fmt.Sprintf("端口 %d", port), err)
		return nil, "", err
	}
	if err := tsubasaInstallBinary(); err != nil {
		return fail(err)
	}
	st.TCPListen = tsubasaProbeTCPListen()
	if err := os.MkdirAll(tsubasaDir(), 0700); err != nil {
		return fail(err)
	}
	if err := writeFileAtomic(tsubasaEnvPath(), []byte("TSUBASA_PASSWORD="+password+"\n"), 0600); err != nil {
		return fail(fmt.Errorf("写 tsubasa 配置失败: %w", err))
	}
	if err := os.MkdirAll(panelPaths().QuickUnitDir, 0755); err != nil {
		return fail(err)
	}
	if err := writeFileAtomic(tsubasaUnitPath(), []byte(tsubasaUnitContent(st)), 0644); err != nil {
		return fail(fmt.Errorf("写 tsubasa 服务单元失败: %w", err))
	}
	// 服务启动前先校系统时间（时间不对 tsubasa 握手不通）；原本有
	// chrony 不重复装，面板装的记进状态删除时一起卸。失败只警告。
	var chronyWarning string
	st.ChronyInstalled, chronyWarning = ensureChrony()
	if out, err := adminExec("systemctl", "daemon-reload"); err != nil {
		return fail(fmt.Errorf("systemctl daemon-reload 失败: %s", trimOut(out)))
	}
	if out, err := adminExec("systemctl", "enable", "--now", tsubasaUnit); err != nil {
		return fail(fmt.Errorf("tsubasa 服务启动失败: %s", trimOut(out)))
	}
	if tsubasaStartWait > 0 {
		time.Sleep(tsubasaStartWait)
	}
	if !tsubasaUnitActive() {
		tail := tsubasaJournalTail(20)
		if tail != "" {
			return fail(fmt.Errorf("tsubasa 服务启动失败（起来后马上退出了），日志：%s", tail))
		}
		return fail(fmt.Errorf("tsubasa 服务启动失败（起来后马上退出了）"))
	}
	if err := tsubasaOpenPorts(st); err != nil {
		return fail(err)
	}
	if err := saveTsubasaState(st); err != nil {
		return fail(fmt.Errorf("保存 tsubasa 状态失败: %w", err))
	}
	detail := fmt.Sprintf("端口 %d-%d", port, port+tsubasaPortSpan-1)
	if chronyWarning != "" {
		detail += "；chrony 校时警告：" + chronyWarning
	}
	recordOp("添加 tsubasa 节点", detail, nil)
	return st, chronyWarning, nil
}

// ---- 删除（删干净） ----

var tsubasaListenRe = regexp.MustCompile(`-listen\s+:(\d+)-(\d+)`)

// tsubasaOrphanOpened 状态记录没了时，从单元文件反推端口段要关的放行
// （UDP 段 + TCP）。只删普通 accept 规则（见 tsubasaCloseOpened），
// 同端口的 IP/地区限制规则不动。
func tsubasaOrphanOpened() []string {
	blob, err := os.ReadFile(tsubasaUnitPath())
	if err != nil {
		return nil
	}
	m := tsubasaListenRe.FindSubmatch(blob)
	if m == nil {
		return nil
	}
	lo, _ := strconv.Atoi(string(m[1]))
	hi, _ := strconv.Atoi(string(m[2]))
	if lo <= 0 || hi < lo || hi-lo >= 64 {
		return nil
	}
	var opened []string
	for p := lo; p <= hi; p++ {
		opened = append(opened, "udp:"+strconv.Itoa(p))
	}
	opened = append(opened, "tcp:"+strconv.Itoa(lo))
	return opened
}

// tsubasaDelete 删除节点并删干净：停+disable 服务、删单元并
// daemon-reload、关端口放行（UDP 段+TCP 并持久化）、删整个 tsubasa
// 目录（程序二进制、配置/环境文件、状态记录都在里面）。
// 任一步失败逐项记下但继续清其余项，最后回报清了哪些/哪些失败。
func tsubasaDelete() (cleaned, failed []string, err error) {
	tsubasaMu.Lock()
	defer tsubasaMu.Unlock()
	st, stateErr := loadTsubasaState()
	if st == nil && !tsubasaOrphan() {
		return nil, nil, fmt.Errorf("还没有 tsubasa 节点")
	}
	opened := []string(nil)
	if st != nil {
		opened = st.Opened
	} else {
		opened = tsubasaOrphanOpened()
		if stateErr != nil {
			cleaned = append(cleaned, "状态记录损坏，按残留清理")
		}
	}
	// 1. 停 + disable 服务
	if hasCmd("systemctl") {
		out, derr := adminExec("systemctl", "disable", "--now", tsubasaUnit)
		if derr != nil && !strings.Contains(out, "not loaded") && !strings.Contains(out, "No such file") {
			failed = append(failed, "停止 tsubasa 服务失败: "+trimOut(out))
		} else {
			cleaned = append(cleaned, "服务已停止并禁用")
		}
	} else if pathExists(tsubasaUnitPath()) {
		failed = append(failed, "本机没有 systemctl，服务没停（单元文件照删）")
	}
	// 2. 删单元 + daemon-reload
	if rerr := os.Remove(tsubasaUnitPath()); rerr != nil && !os.IsNotExist(rerr) {
		failed = append(failed, "删除服务单元失败: "+rerr.Error())
	} else {
		cleaned = append(cleaned, "服务单元已删除")
	}
	if hasCmd("systemctl") {
		if out, derr := adminExec("systemctl", "daemon-reload"); derr != nil {
			failed = append(failed, "systemctl daemon-reload 失败: "+trimOut(out))
		}
	}
	// 3. 关端口放行（UDP 段 + TCP，持久化）
	if len(opened) > 0 {
		if cf := tsubasaCloseOpened(opened); len(cf) > 0 {
			failed = append(failed, cf...)
		} else {
			cleaned = append(cleaned, "端口放行已关闭")
		}
	}
	// 4. 删整个 tsubasa 目录：程序二进制、配置/环境文件、状态记录
	if rerr := os.RemoveAll(tsubasaDir()); rerr != nil {
		failed = append(failed, "删除 tsubasa 目录（程序/配置/状态）失败: "+rerr.Error())
	} else if pathExists(tsubasaDir()) {
		failed = append(failed, "tsubasa 目录还在，没删干净: "+tsubasaDir())
	} else {
		cleaned = append(cleaned, "程序、配置与状态已删除")
	}
	// 5. 面板添加节点时装的 chrony 一起卸载（huang 2027-01-01）；
	// 机器原本就有的不卸，状态记录没了认不出归属也不动。
	if st != nil && st.ChronyInstalled {
		if rerr := removePanelChrony(); rerr != nil {
			failed = append(failed, rerr.Error())
		} else {
			cleaned = append(cleaned, "面板装的 chrony 已卸载")
		}
	}
	var opErr error
	if len(failed) > 0 {
		opErr = fmt.Errorf("部分没清干净：%s", strings.Join(failed, "；"))
	}
	recordOp("删除 tsubasa 节点", strings.Join(cleaned, "、"), opErr)
	return cleaned, failed, nil
}

// ---- 重启 / 日志 ----

func tsubasaRestart() error {
	tsubasaMu.Lock()
	defer tsubasaMu.Unlock()
	st, err := loadTsubasaState()
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("还没有 tsubasa 节点")
	}
	if out, err := adminExec("systemctl", "restart", tsubasaUnit); err != nil {
		return fmt.Errorf("重启 tsubasa 服务失败: %s", trimOut(out))
	}
	if tsubasaStartWait > 0 {
		time.Sleep(tsubasaStartWait)
	}
	if !tsubasaUnitActive() {
		if tail := tsubasaJournalTail(20); tail != "" {
			return fmt.Errorf("tsubasa 服务重启后没起来，日志：%s", tail)
		}
		return fmt.Errorf("tsubasa 服务重启后没起来")
	}
	recordOp("重启 tsubasa 节点", fmt.Sprintf("端口 %d", st.Port), nil)
	return nil
}

func tsubasaJournalTail(lines int) string {
	if !hasCmd("journalctl") {
		return ""
	}
	out, err := adminExec("journalctl", "-u", tsubasaUnit, "-n", strconv.Itoa(lines), "--no-pager")
	if err != nil {
		return ""
	}
	return trimOut(out)
}

// ---- 更新（卡片版本号按钮，huang 2026-12-30 口径）----
// 点击查官方最新版：有更新直接更新，已是最新提示不做事。更新后节点
// 不变——端口、密码、链接、配置全部保留，只换程序二进制；下载/校验
// 失败不动现有服务，换完起不来回滚旧程序并恢复服务。

var tsubasaVersionRe = regexp.MustCompile(`^\d+\.\d+(\.\d+)?$`)

// tsubasaLatestVersion 查官方最新版本号（不带 v）。走 releases/latest
// 的跳转 Location 解析 tag，不跟随跳转、不走 API（限流）。
func tsubasaLatestVersion() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tsubasaLatestURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "fanout-updater")
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("检查 tsubasa 最新版失败: %w", err)
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	i := strings.LastIndex(loc, "/tag/v")
	if resp.StatusCode < 300 || resp.StatusCode >= 400 || i < 0 {
		return "", fmt.Errorf("检查 tsubasa 最新版失败: 官方跳转异常（HTTP %d）", resp.StatusCode)
	}
	version := strings.TrimSpace(loc[i+len("/tag/v"):])
	if !tsubasaVersionRe.MatchString(version) {
		return "", fmt.Errorf("检查 tsubasa 最新版失败: 版本号异常（%q）", version)
	}
	return version, nil
}

// tsubasaUpdate 检查并更新到官方最新版。返回 (状态, 是否真的更新了,
// 官方最新版, 错误)。已是最新时 updated=false 且不下载不动服务；
// updated=true 但 err 非空表示程序已换上、但端口放行/状态落盘有
// 尾巴要处理，界面照样刷新卡片并把错误说清。
func tsubasaUpdate() (*tsubasaState, bool, string, error) {
	tsubasaMu.Lock()
	defer tsubasaMu.Unlock()
	st, err := loadTsubasaState()
	if err != nil {
		return nil, false, "", err
	}
	if st == nil {
		return nil, false, "", fmt.Errorf("还没有 tsubasa 节点")
	}
	latest, err := tsubasaLatestVersion()
	if err != nil {
		return st, false, "", err
	}
	if !versionLess(st.Version, latest) {
		return st, false, latest, nil // 已是最新（或比官方还新），不做事
	}
	// 先下载+校验到暂存：这一步失败现有服务原样不动。
	staged, err := tsubasaDownloadBinary(latest)
	if err != nil {
		recordOp("更新 tsubasa 节点", "v"+st.Version+" → v"+latest, err)
		return st, false, latest, err
	}
	defer os.Remove(staged)
	newTCP := tsubasaProbeTCPListenPath(staged)
	oldUnit, _ := os.ReadFile(tsubasaUnitPath())
	backup := tsubasaBinPath() + ".bak"
	_ = os.Remove(backup)
	rollback := func(cause error) (*tsubasaState, bool, string, error) {
		// 换回旧程序 + 旧单元，重启恢复；状态记录全程没动过。
		_ = os.Remove(tsubasaBinPath())
		_ = os.Rename(backup, tsubasaBinPath())
		if len(oldUnit) > 0 {
			_ = writeFileAtomic(tsubasaUnitPath(), oldUnit, 0644)
		} else {
			_ = os.Remove(tsubasaUnitPath()) // 原本没单元：把新写的也撤掉
		}
		if hasCmd("systemctl") {
			_, _ = adminExec("systemctl", "daemon-reload")
		}
		if hasCmd("systemctl") {
			_, _ = adminExec("systemctl", "restart", tsubasaUnit)
		}
		err := fmt.Errorf("更新到 v%s 失败，已回滚旧版 v%s（节点端口/密码/链接不变）: %w", latest, st.Version, cause)
		recordOp("更新 tsubasa 节点", "v"+st.Version+" → v"+latest, err)
		return st, false, latest, err
	}
	if err := os.Rename(tsubasaBinPath(), backup); err != nil {
		return st, false, latest, fmt.Errorf("备份旧 tsubasa 程序失败，服务未动: %w", err)
	}
	if err := os.Rename(staged, tsubasaBinPath()); err != nil {
		return rollback(fmt.Errorf("替换程序失败: %w", err))
	}
	next := *st
	next.Opened = append([]string{}, st.Opened...) // 不与旧状态共用切片
	next.Version = latest
	next.TCPListen = newTCP
	if newTCP != st.TCPListen {
		// 新版 -tcp-listen 支持变了（旧 TCP 通道已移除）：单元同步改，
		// 不然旧单元带新版不认的 flag 服务起不来。
		if err := writeFileAtomic(tsubasaUnitPath(), []byte(tsubasaUnitContent(&next)), 0644); err != nil {
			return rollback(fmt.Errorf("写服务单元失败: %w", err))
		}
		if hasCmd("systemctl") {
			if out, err := adminExec("systemctl", "daemon-reload"); err != nil {
				return rollback(fmt.Errorf("systemctl daemon-reload 失败: %s", trimOut(out)))
			}
		}
	}
	if out, err := adminExec("systemctl", "restart", tsubasaUnit); err != nil {
		return rollback(fmt.Errorf("重启服务失败: %s", trimOut(out)))
	}
	if tsubasaStartWait > 0 {
		time.Sleep(tsubasaStartWait)
	}
	if !tsubasaUnitActive() {
		tail := tsubasaJournalTail(20)
		if tail != "" {
			return rollback(fmt.Errorf("新版服务没起来，日志：%s", tail))
		}
		return rollback(fmt.Errorf("新版服务没起来"))
	}
	// 服务已在新版上：同步 TCP 放行与 opened 记录，失败只报尾巴不回滚。
	var tailErrs []string
	if newTCP && !st.TCPListen {
		chain := nftChain("inet filter script_input")
		wasOpen := nftPortOpen(chain, st.Port, "tcp")
		if err := allowPort(st.Port, "tcp"); err != nil {
			tailErrs = append(tailErrs, fmt.Sprintf("放行 TCP 端口 %d 失败: %v", st.Port, err))
		} else if !wasOpen {
			next.Opened = append(next.Opened, "tcp:"+strconv.Itoa(st.Port))
		}
	}
	if !newTCP && st.TCPListen {
		tcpEntry := "tcp:" + strconv.Itoa(st.Port)
		var kept []string
		had := false
		for _, o := range st.Opened {
			if o == tcpEntry {
				had = true
				continue
			}
			kept = append(kept, o)
		}
		next.Opened = kept
		if had {
			if cf := tsubasaCloseOpened([]string{tcpEntry}); len(cf) > 0 {
				tailErrs = append(tailErrs, cf...)
			}
		}
	}
	if err := saveTsubasaState(&next); err != nil {
		tailErrs = append(tailErrs, "保存状态失败（卡片版本可能还是旧的）: "+err.Error())
	}
	_ = os.Remove(backup)
	var opErr error
	if len(tailErrs) > 0 {
		opErr = fmt.Errorf("已更新到 v%s（节点端口/密码/链接不变），但：%s", latest, strings.Join(tailErrs, "；"))
	}
	recordOp("更新 tsubasa 节点", "v"+st.Version+" → v"+latest, opErr)
	return &next, true, latest, opErr
}

// ---- API ----

func handleTsubasaGet(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	warpNoStore(w) // 链接含密码
	st, err := loadTsubasaState()
	if err != nil {
		c.ok(map[string]any{"node": nil, "orphan": true, "error": err.Error() + "，点删除清理"})
		return
	}
	if st == nil {
		c.ok(map[string]any{"node": nil, "orphan": tsubasaOrphan()})
		return
	}
	c.ok(map[string]any{"node": tsubasaView(st)})
}

type tsubasaAddReq struct {
	Port int `json:"port"`
}

func handleTsubasaAdd(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req tsubasaAddReq
	if r.ContentLength > 0 && !c.decode(&req) {
		return
	}
	warpNoStore(w)
	st, warning, err := tsubasaAdd(req.Port)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	resp := map[string]any{"node": tsubasaView(st)}
	if warning != "" {
		resp["warning"] = warning // 节点已添加但 chrony 校时有问题，分开报
	}
	c.ok(resp)
}

func handleTsubasaDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	cleaned, failed, err := tsubasaDelete()
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	resp := map[string]any{"ok": len(failed) == 0, "cleaned": cleaned, "failed": failed}
	if len(failed) > 0 {
		resp["error"] = "已尽量清理，但部分失败：" + strings.Join(failed, "；")
	}
	c.ok(resp)
}

func handleTsubasaRestart(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	warpNoStore(w)
	if err := tsubasaRestart(); err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	st, _ := loadTsubasaState()
	if st != nil {
		c.ok(map[string]any{"node": tsubasaView(st)})
		return
	}
	c.ok(nil)
}

func handleTsubasaUpdate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	warpNoStore(w) // 响应带节点链接（含密码）
	st, updated, latest, err := tsubasaUpdate()
	if err != nil && !updated {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	resp := map[string]any{"updated": updated, "latest": latest}
	if st != nil {
		resp["node"] = tsubasaView(st)
	}
	if err != nil {
		resp["error"] = err.Error() // 已更新但有尾巴：卡片照刷，错误照报
	}
	c.ok(resp)
}

func handleTsubasaLog(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	if !hasCmd("journalctl") {
		c.fail(http.StatusOK, "本机没有 journalctl，看不了 tsubasa 日志")
		return
	}
	out, err := adminExec("journalctl", "-u", tsubasaUnit, "-n", "160", "--no-pager")
	if err != nil && strings.TrimSpace(out) == "" {
		c.fail(http.StatusOK, "读取 tsubasa 日志失败: %s", trimOut(err.Error()))
		return
	}
	c.ok(map[string]any{"log": trimOut(out)})
}
