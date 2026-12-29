package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// panelLayout 是管理面板要碰到的全部路径。
//
// 默认值与 sing-box-08.sh（以及 sb.sh）的布局逐项对齐：脚本建的东西网页能直接读懂、
// 网页写的东西脚本也能直接用。命令行 -singbox-bin / -singbox-conf 改了路径时，
// 这里跟着推导；单测用 panelLayoutOverride 指向临时目录。
type panelLayout struct {
	Bin        string // sing-box 可执行文件
	ConfDir    string // sing-box run -C 的配置目录
	URLDir     string // 每个入站的分享链接 *.txt
	SubFile    string // 脚本导出的总订阅（base64）
	MainConfig string // config.json（v2ray_api 流量统计）
	SelfCert   string // 自签证书 /etc/sing-box/cert.pem
	SelfKey    string // 自签私钥 /etc/sing-box/private.key

	UserManagerDir string // /etc/sing-box/user_manager
	LimitsDir      string // 流量限制
	TrafficState   string // 流量统计状态
	SpeedStore     string // 限速存储（与 fanout userlimit.go 共用）

	CertDirs  []string // 证书目录，按脚本顺序
	CertTrash string   // 删证书时移到这里的回收目录

	CertAutoRenewFile string // 证书内置自动续期状态与续期日志（/etc/sing-box/cert-autorenew.json，0600）

	NginxConfDir         string // /etc/nginx/conf.d
	NginxUserDir         string // /etc/nginx/conf.d/singbox_users
	NginxSubConf         string // /etc/nginx/conf.d/singbox_sub.conf
	NginxTrashDir        string // 删站点时的回收目录
	NginxMainConf        string // /etc/nginx/nginx.conf（SNI 分流 stream include 写这里）
	NginxSitesEnabledDir string // /etc/nginx/sites-enabled（扫描已有 443 站点）
	NginxStreamConf      string // /etc/nginx/fanout-selfsteal-stream.conf

	QuickDir          string // /etc/sing-box/quick（临时隧道日志与标记）
	QuickBin          string // /etc/sing-box/cloudflared
	QuickUnitDir      string // systemd 单元目录
	CFTokenFile       string // /etc/sing-box/token
	CFGlobalFile      string // 网页保存的 Global Key（脚本只放环境变量，这里落盘 0600）
	CFCredsFile       string // 多凭证列表（命名凭证 + 各域名默认凭证，0600）
	CDNCountsFile     string // CDN IP 段数计数（/etc/sing-box/cdn-ip-counts，与脚本共用）
	CDNLastUpdateFile string // CDN IP 上次全同步时间（/etc/sing-box/cdn-ip-last-update，与脚本共用）
	CFIPRangesFile    string // Cloudflare 官方 IP 段缓存（/etc/sing-box/cf-ip-ranges.json，CDN 节点 trusted_source_peers 用）
	WarpFile          string // WARP 节点身份列表（/etc/sing-box/warp-nodes.json，0600，含私钥）
	WGPeersFile       string // WireGuard 入站 peer 身份（/etc/sing-box/wg-peers.json，0600，含私钥）
	SelfStealFile     string // 偷自己伪装站状态（/etc/sing-box/selfsteal.json，0600，含网盘密码）
	SelfStealDir      string // 偷自己伪装站数据目录（网盘文件与二进制）
	TsubasaDir        string // tsubasa 单节点目录（/etc/sing-box/tsubasa，0700，含程序/配置/状态，删除时整目录删）
	AcmeSh            string // acme.sh 路径
	FanoutDir         string // /var/lib/fanout
	SubServiceURL     string // 订阅服务地址（脚本写死 127.0.0.1:18080）
}

// layoutOverride 只给单测用，置空即回到真实路径。
var layoutOverride *panelLayout

// panelPaths 返回当前生效的路径集合。
func panelPaths() panelLayout {
	if layoutOverride != nil {
		return *layoutOverride
	}
	base := filepath.Dir(singbox.Bin) // 通常是 /etc/sing-box
	if base == "." || base == "/" {
		base = "/etc/sing-box"
	}
	return panelLayout{
		Bin:                  singbox.Bin,
		ConfDir:              singbox.ConfDir,
		URLDir:               filepath.Join(base, "url"),
		SubFile:              filepath.Join(base, "sub.txt"),
		MainConfig:           filepath.Join(singbox.ConfDir, "config.json"),
		SelfCert:             filepath.Join(base, "cert.pem"),
		SelfKey:              filepath.Join(base, "private.key"),
		UserManagerDir:       filepath.Join(base, "user_manager"),
		LimitsDir:            filepath.Join(base, "user_manager", "limits"),
		TrafficState:         filepath.Join(base, "user_manager", "traffic", "state.json"),
		SpeedStore:           filepath.Join(base, "user_manager", "speed_limits.json"),
		CertDirs:             []string{"/root/cert", "/etc/nginx/cert"},
		CertTrash:            "/root/cert/.fanout-trash",
		CertAutoRenewFile:    filepath.Join(base, "cert-autorenew.json"),
		NginxConfDir:         "/etc/nginx/conf.d",
		NginxUserDir:         "/etc/nginx/conf.d/singbox_users",
		NginxSubConf:         "/etc/nginx/conf.d/singbox_sub.conf",
		NginxTrashDir:        "/etc/nginx/conf.d/.fanout-trash",
		NginxMainConf:        "/etc/nginx/nginx.conf",
		NginxSitesEnabledDir: "/etc/nginx/sites-enabled",
		NginxStreamConf:      "/etc/nginx/fanout-selfsteal-stream.conf",
		QuickDir:             filepath.Join(base, "quick"),
		QuickBin:             filepath.Join(base, "cloudflared"),
		QuickUnitDir:         "/etc/systemd/system",
		CFTokenFile:          filepath.Join(base, "token"),
		CFGlobalFile:         filepath.Join(base, "cf-global.json"),
		CFCredsFile:          filepath.Join(base, "cf-creds.json"),
		CDNCountsFile:        filepath.Join(base, "cdn-ip-counts"),
		CDNLastUpdateFile:    filepath.Join(base, "cdn-ip-last-update"),
		CFIPRangesFile:       filepath.Join(base, "cf-ip-ranges.json"),
		WarpFile:             filepath.Join(base, "warp-nodes.json"),
		WGPeersFile:          filepath.Join(base, "wg-peers.json"),
		SelfStealFile:        filepath.Join(base, "selfsteal.json"),
		SelfStealDir:         filepath.Join(base, "selfsteal"),
		TsubasaDir:           filepath.Join(base, "tsubasa"),
		AcmeSh:               filepath.Join(homeDir(), ".acme.sh", "acme.sh"),
		FanoutDir:            fanoutWorkDir(),
		SubServiceURL:        "http://127.0.0.1:18080",
	}
}

// homeDir 返回 root 的家目录；acme.sh 装在 $HOME/.acme.sh。
func homeDir() string {
	if h := strings.TrimSpace(os.Getenv("HOME")); h != "" {
		return h
	}
	return "/root"
}

// fanoutWorkDir 是 fanout 自己的工作目录（口令、basepath、settings.json）。
func fanoutWorkDir() string {
	if v := strings.TrimSpace(os.Getenv("FANOUT_WORK_DIR")); v != "" {
		return v
	}
	return "/var/lib/fanout"
}

// ---- 执行系统命令 ----

// adminExec 执行 systemctl / nginx / nft / openssl 这类管理命令。
//
// 走 inMainNetns：在母机网络命名空间里执行。面板主进程的线程可能被
// dialerInNetns 带进某条隧道，之后 fork 的子进程会继承错误的 netns，
// nft 规则就加进了隧道内部、acme.sh 的 :80 监听外网不可达、curl 走错出口
// （M2③）。systemctl / nginx -s 这类只发信号的基本不受影响，
// 一并包进来没有坏处。单测里 mainNetns 是 nil，inMainNetns 直接执行，
// 不会因此失败（以前注释里"怕在单测里失败"是不成立的）。
var adminExec = func(name string, args ...string) (string, error) {
	return runAdminCmd(nil, "", false, name, args...)
}

// adminExecInput 跟 adminExec 一样，但把 stdin 喂进去（acme.sh 之类）。
var adminExecInput = func(stdin string, name string, args ...string) (string, error) {
	return runAdminCmd(nil, stdin, true, name, args...)
}

// adminExecEnv 带额外环境变量执行，acme.sh 需要 CF_Token 之类。
var adminExecEnv = func(env []string, name string, args ...string) (string, error) {
	return runAdminCmd(env, "", false, name, args...)
}

// adminExecTimeoutOverride 非零时所有命令都用它（单测用）。
var adminExecTimeoutOverride time.Duration

// adminExecTimeout 按命令给超时：apt/dpkg/下载/安装脚本可能很久，给 10 分钟；
// systemctl 这类服务管理命令卡住就是出问题了，给 90 秒；其余 3 分钟。
func adminExecTimeout(name string) time.Duration {
	if adminExecTimeoutOverride > 0 {
		return adminExecTimeoutOverride
	}
	switch filepath.Base(name) {
	case "apt", "apt-get", "apt-cache", "dpkg", "curl", "wget", "bash", "dnf", "yum", "apk":
		return 10 * time.Minute
	case "systemctl", "rc-service", "service", "journalctl":
		return 90 * time.Second
	}
	return 3 * time.Minute
}

// runAdminCmd 带超时跑一个管理命令；超时后杀掉进程并报超时，
// handler 的 goroutine 不会一直挂着。
// 命令在母机 netns 里执行（M2③，见 adminExec 注释）。
func runAdminCmd(env []string, stdin string, withStdin bool, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), adminExecTimeout(name))
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// 子进程拿着输出管道不放时，最多再等 5 秒就返回
	cmd.WaitDelay = 5 * time.Second
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	if withStdin {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out []byte
	var runErr error
	if err := inMainNetns(func() error {
		out, runErr = cmd.CombinedOutput()
		return nil
	}); err != nil {
		return "", err
	}
	if ctx.Err() == context.DeadlineExceeded {
		return string(out), fmt.Errorf("执行超时：%s %s", name, strings.Join(args, " "))
	}
	return string(out), runErr
}

// cmdAvailable 判断命令装没装。做成变量是为了单测能假装装了 nft / nginx。
var cmdAvailable = func(name string) bool {
	if name == "" {
		return false
	}
	_, err := exec.LookPath(name)
	return err == nil
}

func haveCmd(name string) bool { return cmdAvailable(name) }

// trimOut 截断命令输出，避免把几 MB 的日志塞进界面。
func trimOut(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 4000 {
		return s[:4000] + "\n…"
	}
	return s
}

// ---- 校验 ----

var (
	reDomain = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	// 单个域名标签（发行版 ID / 代号拼进 URL 前用）
	reDomainLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// DNS 记录名（TXT/CNAME 用）：标签里允许下划线，如 _dmarc、_acme-challenge、s1._domainkey
	reDNSName = regexp.MustCompile(`^(?i)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$`)
	// Cloudflare 的 Tunnel / DNS 记录 id：32 位十六进制或带横线的 UUID
	reCFID = regexp.MustCompile(`^[0-9a-f-]{32,36}$`)
	// 订阅用户名：脚本用 [A-Za-z0-9._-]+，这里同样限制长度，顺便挡住 ".."
	reUserName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)
	// Nginx 站点文件名：只允许 conf.d 里平铺的 *.conf
	reConfName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}\.conf$`)
	// 入站配置文件名：{类型}-{编号}.json
	reNodeFile = regexp.MustCompile(`^([a-z0-9-]{1,32})-([0-9]{1,3})\.json$`)
)

// validDNSName 校验 DNS 记录名：同 validDomain，但标签可以带下划线。
func validDNSName(d string) bool {
	d = strings.TrimSpace(d)
	if d == "" || len(d) > 253 {
		return false
	}
	d = strings.TrimPrefix(d, "*.")
	if strings.ContainsAny(d, "/\\ \t\n:?&#{}[]") {
		return false
	}
	return reDNSName.MatchString(d)
}

// validCFID 校验拼进 Cloudflare API 路径的 id（防 ../ ? 打到别的端点）。
func validCFID(id string) bool {
	return reCFID.MatchString(id)
}

// validDomain 只接受普通域名（可选通配前缀 *），挡掉路径穿越和奇怪字符。
func validDomain(d string) bool {
	d = strings.TrimSpace(d)
	if d == "" || len(d) > 253 {
		return false
	}
	d = strings.TrimPrefix(d, "*.")
	if strings.ContainsAny(d, "/\\ \t\n:?&#{}[]") {
		return false
	}
	return reDomain.MatchString(d)
}

// validUserName 校验订阅用户名。
func validUserName(n string) bool {
	if !reUserName.MatchString(n) || n == "." || n == ".." {
		return false
	}
	return true
}

// validConfName 校验 Nginx 站点文件名。
func validConfName(n string) bool {
	return reConfName.MatchString(n) && !strings.Contains(n, "..")
}

// validNodeFile 校验 sing-box 入站配置文件名。
func validNodeFile(n string) bool {
	return reNodeFile.MatchString(n)
}

// splitNodeFile 拆出 {类型, 编号}。
func splitNodeFile(name string) (string, int, bool) {
	m := reNodeFile.FindStringSubmatch(name)
	if m == nil {
		return "", 0, false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, false
	}
	return m[1], n, true
}

// safeJoin 把用户给的名字拼到 base 下，并确认结果仍在 base 里。
func safeJoin(base, name string) (string, error) {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") ||
		name == "." || name == ".." {
		return "", fmt.Errorf("非法名称 %q", name)
	}
	p := filepath.Join(base, name)
	if filepath.Dir(p) != filepath.Clean(base) {
		return "", fmt.Errorf("非法路径 %q", name)
	}
	return p, nil
}

// validPort 检查端口范围。
func validPort(p int) bool { return p >= 1 && p <= 65535 }

// ---- 写盘 ----

// writeFileAtomic 先写临时文件再改名，避免写到一半被读走。
// 临时文件名带随机后缀（P5 附带发现 1）：以前是固定的 path + ".fanout-tmp"，
// 两个并发写同一文件会撞同一个临时文件，一方 rename 走后另一方报
// "no such file or directory"，还可能互相截断内容。
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomicTmpPrefix(path, data, mode, ".fanout-tmp-*")
}

// syncUnsupported 判断 fsync 错误是不是文件系统不支持 sync
// （ENOSYS/EINVAL/EOPNOTSUPP）：只有这类可以降级放行，其他
// fsync 错误（IO 错误等）必须报错，不能假装落盘成功。
func syncUnsupported(err error) bool {
	return errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EOPNOTSUPP)
}

// writeFileAtomicTmpPrefix 同 writeFileAtomic，临时文件名前缀可指定
// （warp 自有文件用 .warp-tmp-*，清理时只扫自己的前缀）。
func writeFileAtomicTmpPrefix(path string, data []byte, mode os.FileMode, tmpPattern string) error {
	// v1.7.2：内容和权限都没变就不写（后台每分钟刷订阅文件、状态文件，省掉无谓落盘）
	if sameFileContent(path, data, mode) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(filepath.Dir(path), tmpPattern)
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	// 落盘刷盘：先 Sync 临时文件再改名，改名后 Sync 目录项，崩溃/断电
	// 时不至于改名成功但内容是空的（warp-nodes.json 这类含私钥文件尤其）。
	if err := tmpFile.Sync(); err != nil && !syncUnsupported(err) {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// 目录 Sync 尽力而为：个别文件系统不支持时改名已生效，
	// 不能因为它报错让调用方以为没写成、重复执行。
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// writeVerified 写文件，然后跑 verify 校验；失败就把原内容放回去。
//
// 这是改 sing-box / nginx 配置的统一入口：脚本允许写坏一两次，
// 网页没人盯着，写坏了必须自己退回去。
func writeVerified(path string, data []byte, mode os.FileMode, verify func() error) error {
	var old []byte
	had := false
	if blob, err := os.ReadFile(path); err == nil {
		old, had = blob, true
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := writeFileAtomic(path, data, mode); err != nil {
		return err
	}
	if verify == nil {
		return nil
	}
	if err := verify(); err != nil {
		if had {
			_ = writeFileAtomic(path, old, mode)
		} else {
			_ = os.Remove(path)
		}
		return err
	}
	return nil
}

// moveToTrash 把文件或目录挪进回收目录，而不是直接删掉。
// 删证书、删 Nginx 站点这种不可逆操作留一手，用户后悔还能找回来。
func moveToTrash(trashDir, path string) (string, error) {
	if err := os.MkdirAll(trashDir, 0700); err != nil {
		return "", err
	}
	dst := filepath.Join(trashDir, filepath.Base(path)+"."+nowStamp())
	for i := 2; pathExists(dst); i++ {
		dst = filepath.Join(trashDir, fmt.Sprintf("%s.%s-%d", filepath.Base(path), nowStamp(), i))
	}
	if err := os.Rename(path, dst); err != nil {
		return "", err
	}
	return dst, nil
}

// timeNow 给时间戳留一个可替换的入口（测试里要固定文件名）。
var timeNow = time.Now

func nowStamp() string {
	return timeNow().Format("20060102-150405")
}
