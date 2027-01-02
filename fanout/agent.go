package main

// 子机（agent）：无界面，只给配对过的主面板提供 /api/*。
// 模型同 3x-ui：主面板主动连子机端口。仓库不带 README，安全要点写在这里：
//
// 多 VPS 安全
//   - 子机只用 TLS 1.3；主面板按连接串里的证书 sha256 钉住子机证书，不信任任何 CA。
//   - 配对令牌 32 字节随机，常数时间比较，只能用一次。配对时记下主面板客户端证书指纹，
//     之后每个请求都要带这张证书（mTLS），握手阶段就核对，不对直接断开；会话票据关闭，
//     处理请求时再核一次（reset 后立即失效，不用重启）。一台子机只认一个主面板，
//     换面板需在子机上 fanout agent reset。
//   - 未配对时只开放配对接口：同一 IP 10 分钟错 5 次锁定，全局错 20 次锁 30 分钟，记日志。
//     其它请求一律 401 空响应。
//   - 子机没有网页，也拒绝登录/口令/两步验证/改端口/VPS 管理这些面板专属接口。
//   - 主面板先过自己的登录与跨站检查再转发；只转发 /api/，只带 Content-Type/Accept，
//     cookie、鉴权、来源头全剥掉；不跟随跳转、不走环境代理；请求 16 MiB、响应 64 MiB 上限，有超时。
//   - servers.json、主面板客户端私钥、agent/ 下文件均 0600，agent/ 目录 0700；
//     浏览器只拿到名称、地址、在线状态。
//   - 网页终端（/api/agent/term）只接受已配对主面板的 mTLS 连接，子机终端开关关着就拒绝，
//     同时最多 3 个、30 分钟无输入断开；浏览器侧的重新验证与一次性票据见 term.go。
//
// 状态都在 <workdir>/agent/ 下（目录 0700，文件 0600）：
//   agent.json  端口、一次性配对令牌、已配对主面板的客户端证书指纹
//   cert.pem / key.pem  子机自签 ECDSA 证书（主面板按连接串里的 sha256 钉住）

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	agentDirName   = "agent"
	agentStateFile = "agent.json"
	agentCertFile  = "cert.pem"
	agentKeyFile   = "key.pem"
	agentUnit      = "fanout-agent"
)

// agentState 落盘的子机状态。
type agentState struct {
	Port     int    `json:"port"`
	Token    string `json:"token,omitempty"`     // 一次性配对令牌，配对成功即清空
	MasterFP string `json:"master_fp,omitempty"` // 主面板客户端证书 sha256（hex）
	PairedAt int64  `json:"paired_at,omitempty"`
	// Terminal 网页终端开关；只能在子机上用 fanout agent terminal on|off 改。
	// v1.7.1 起新 init 写成关；nil 是 v1.7.0 装的，保持原来的「开」。
	Terminal *bool `json:"terminal,omitempty"`
	// v1.7.19 反向连接：主面板地址（按顺序试）。MasterFP 同直连配对，两种方式同一身份。
	// JoinToken 一次性加入令牌，第一次反向连上即清空。
	MasterURLs []string `json:"master_urls,omitempty"`
	JoinToken  string   `json:"join_token,omitempty"`
}

func (s agentState) terminalOn() bool { return s.Terminal == nil || *s.Terminal }
func (s agentState) paired() bool     { return s.MasterFP != "" }

// isPairedSub 本机是不是已配对的子机（被主面板管的那台）。
// 添加用户只许在主面板做：子机侧（切子机完整面板、直登子机面板）一律拒绝。
// 主面板远程同步跨 VPS 用户走 /api/xuser/apply，不经过添加接口，不受影响。
func isPairedSub() bool {
	panelState.mu.Lock()
	dir := panelState.workDir
	panelState.mu.Unlock()
	if dir == "" {
		return false
	}
	st, err := loadAgentState(dir)
	return err == nil && st.paired()
}

func agentDir(workDir string) string { return filepath.Join(workDir, agentDirName) }

func loadAgentState(workDir string) (agentState, error) {
	var st agentState
	b, err := os.ReadFile(filepath.Join(agentDir(workDir), agentStateFile))
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("agent.json 损坏: %w", err)
	}
	return st, nil
}

func saveAgentState(workDir string, st agentState) error {
	dir := agentDir(workDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0700)
	b, _ := json.MarshalIndent(st, "", "  ")
	return writeFileAtomic(filepath.Join(dir, agentStateFile), b, 0600)
}

// newAgentToken 32 字节随机令牌，base64url 无填充（43 字符，可直接放进连接串）。
func newAgentToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// genSelfSignedPEM 生成自签 ECDSA P-256 证书，返回 cert/key 的 PEM。
func genSelfSignedPEM(cn string, client bool) ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(100, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
		DNSNames:              []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), nil
}

// certFP 证书 DER 的 sha256（小写 hex）。
func certFP(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func shortFP(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}

// loadKeyPairFP 读证书与私钥，返回 tls 证书和证书指纹。
func loadKeyPairFP(certPath, keyPath string) (tls.Certificate, string, error) {
	c, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return c, "", err
	}
	return c, certFP(c.Certificate[0]), nil
}

// agentInit 建目录、证书、令牌、端口。已有的证书和令牌保留，除非 force。
func agentInit(workDir string, port int, force bool) (agentState, error) {
	dir := agentDir(workDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return agentState{}, fmt.Errorf("创建 %s 失败: %w", dir, err)
	}
	_ = os.Chmod(dir, 0700)
	certPath, keyPath := filepath.Join(dir, agentCertFile), filepath.Join(dir, agentKeyFile)
	if _, _, err := loadKeyPairFP(certPath, keyPath); err != nil || force {
		cp, kp, gerr := genSelfSignedPEM("fanout-agent", false)
		if gerr != nil {
			return agentState{}, fmt.Errorf("生成证书失败: %w", gerr)
		}
		if err := writeFileAtomic(keyPath, kp, 0600); err != nil {
			return agentState{}, err
		}
		if err := writeFileAtomic(certPath, cp, 0600); err != nil {
			return agentState{}, err
		}
	}
	st, err := loadAgentState(workDir)
	if err != nil && !os.IsNotExist(err) && !force {
		return st, err
	}
	fresh := err != nil
	if force {
		st = agentState{Terminal: st.Terminal, Port: st.Port}
	}
	if (fresh || force) && st.Terminal == nil {
		off := false
		st.Terminal = &off
	}
	if port > 0 {
		st.Port = port
	}
	if st.Port == 0 {
		st.Port = randomAgentPort()
	}
	if !st.paired() && st.Token == "" {
		tok, terr := newAgentToken()
		if terr != nil {
			return st, terr
		}
		st.Token = tok
	}
	if err := saveAgentState(workDir, st); err != nil {
		return st, err
	}
	return st, nil
}

func randomAgentPort() int {
	n, err := rand.Int(rand.Reader, big.NewInt(40000))
	if err != nil {
		return 23999
	}
	return 20000 + int(n.Int64())
}

// agentConnString fanout://<token>@<host>:<port>#<cert-sha256-hex>
func agentConnString(token, host string, port int, fp string) string {
	return "fanout://" + token + "@" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port)) + "#" + fp
}

// agentPublicHost 公网 IPv4 优先，其次 IPv6，再其次网卡上的公网地址。
var agentPublicHost = func() string {
	if ip := probePublicIP(); ip != "" {
		return ip
	}
	for _, url := range publicIPSources {
		out, err := cmdOutput(exec.Command("curl", "-6", "-s", "--max-time", "5", url))
		if err != nil {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(string(out)))
		if ip != nil && ip.To4() == nil {
			return ip.String()
		}
	}
	for _, s := range localIPs() {
		if isPublicIP(net.ParseIP(s)) {
			return s
		}
	}
	return ""
}

// ---- 命令行 ----

const agentUsage = `用法: fanout agent <命令> [--dir 工作目录]
  install [--port N] [--host H] [--join 加入串]  初始化、装 fanout-agent 服务；有加入串时反向连接主面板，否则放行端口并打印连接串
  run                 运行子机服务
  init --port N       初始化（证书/令牌/端口），已有的保留；--force 全部重建
  info [--host H]     打印连接串（已配对时打印地址与证书指纹）
  set-port N          改端口
  reset               换新令牌并解除配对
  terminal on|off     网页终端开关
  join <加入串>       反向连接主面板（主面板「添加 VPS → 反向」生成）
  status              查看状态`

// agentMain 处理 fanout agent …，返回退出码。
func agentMain(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, agentUsage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet("agent "+cmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	workDir := fs.String("dir", envOr("FANOUT_DIR", "/var/lib/fanout"), "工作目录")
	port := fs.Int("port", 0, "端口")
	force := fs.Bool("force", false, "重建证书与令牌")
	host := fs.String("host", "", "连接串里用的地址")
	sbBin := fs.String("singbox-bin", "/etc/sing-box/sing-box", "sing-box 可执行文件")
	sbConf := fs.String("singbox-conf", "/etc/sing-box/conf", "sing-box 配置目录")
	sbService := fs.String("singbox-service", "sing-box", "sing-box 服务名")
	maxSlots := fs.Int("max", 20, "最多同时运行的隧道数")
	join := fs.String("join", "", "加入串（反向连接）")
	// 位置参数可以夹在 flag 前后
	var pos []string
	for {
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		rest = rest[1:]
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, format+"\n", a...)
		return 1
	}
	switch cmd {
	case "run":
		if err := agentRun(*workDir, agentRunOpts{sbBin: *sbBin, sbConf: *sbConf, sbService: *sbService, maxSlots: *maxSlots}); err != nil {
			return fail("子机启动失败: %v", err)
		}
		return 0
	case "init":
		if *port != 0 {
			if err := validatePort(*port); err != nil {
				return fail("端口无效: %d", *port)
			}
		}
		st, err := agentInit(*workDir, *port, *force)
		if err != nil {
			return fail("初始化失败: %v", err)
		}
		fmt.Printf("已初始化，端口 %d\n", st.Port)
		printAgentHelp(*workDir, *host, st)
		return 0
	case "install":
		if *port != 0 {
			if err := validatePort(*port); err != nil {
				return fail("端口无效: %d", *port)
			}
		}
		return agentInstall(*workDir, *port, *host, *join)
	case "info":
		st, err := loadAgentState(*workDir)
		if err != nil {
			return fail("未初始化，先运行 fanout agent init --port N")
		}
		_, fp, err := loadKeyPairFP(filepath.Join(agentDir(*workDir), agentCertFile), filepath.Join(agentDir(*workDir), agentKeyFile))
		if err != nil {
			return fail("证书读取失败: %v", err)
		}
		if st.paired() {
			// 已配对不再打印令牌；地址与证书指纹够主面板「修改」核对
			fmt.Printf("已配对 %s\n", shortFP(st.MasterFP))
			h := strings.TrimSpace(*host)
			if h == "" {
				h = agentPublicHost()
			}
			if h == "" {
				fmt.Printf("端口 %d\n", st.Port)
			} else {
				fmt.Printf("地址 %s\n", net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(st.Port)))
			}
			fmt.Printf("证书 sha256 %s\n", fp)
			return 0
		}
		if st.Token == "" {
			return fail("令牌为空，运行 fanout agent reset")
		}
		line, err := agentConnLine(*workDir, *host, st)
		if err != nil {
			return fail("%v", err)
		}
		fmt.Println(line)
		return 0
	case "set-port":
		if len(pos) < 1 {
			return fail("用法: fanout agent set-port N")
		}
		n, err := strconv.Atoi(pos[0])
		if err != nil || validatePort(n) != nil {
			return fail("端口无效: %s", pos[0])
		}
		st, err := loadAgentState(*workDir)
		if err != nil {
			return fail("未初始化，先运行 fanout agent init --port N")
		}
		st.Port = n
		if err := saveAgentState(*workDir, st); err != nil {
			return fail("保存失败: %v", err)
		}
		fmt.Printf("端口已改为 %d\n", n)
		restartAgentIfActive()
		return 0
	case "reset":
		st, err := loadAgentState(*workDir)
		if err != nil {
			if st, err = agentInit(*workDir, 0, false); err != nil {
				return fail("初始化失败: %v", err)
			}
		} else {
			tok, terr := newAgentToken()
			if terr != nil {
				return fail("生成令牌失败: %v", terr)
			}
			st.Token, st.MasterFP, st.PairedAt = tok, "", 0
			st.MasterURLs, st.JoinToken = nil, ""
			if err := saveAgentState(*workDir, st); err != nil {
				return fail("保存失败: %v", err)
			}
		}
		fmt.Println("已重置")
		if line, err := agentConnLine(*workDir, *host, st); err == nil {
			fmt.Println(line)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		return 0
	case "terminal":
		if len(pos) < 1 || (pos[0] != "on" && pos[0] != "off") {
			return fail("用法: fanout agent terminal on|off")
		}
		st, err := loadAgentState(*workDir)
		if err != nil {
			return fail("未初始化，先运行 fanout agent init --port N")
		}
		on := pos[0] == "on"
		st.Terminal = &on
		if err := saveAgentState(*workDir, st); err != nil {
			return fail("保存失败: %v", err)
		}
		if on {
			fmt.Println("终端已开启")
		} else {
			fmt.Println("终端已关闭")
		}
		return 0
	case "status":
		st, err := loadAgentState(*workDir)
		if err != nil {
			return fail("未初始化")
		}
		paired := "未配对"
		if st.paired() {
			paired = "已配对 " + shortFP(st.MasterFP)
		}
		term := "开"
		if !st.terminalOn() {
			term = "关"
		}
		fmt.Printf("端口 %d\n%s\n终端 %s\n", st.Port, paired, term)
		fmt.Print(agentRevStatusLine(*workDir, st))
		return 0
	case "join":
		return agentJoinCmd(*workDir, pos)
	case "help", "-h", "--help":
		fmt.Println(agentUsage)
		return 0
	}
	return fail("未知命令: %s\n%s", cmd, agentUsage)
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// restartAgentIfActive 子机服务在跑时重启它，让新端口生效。
// 在被控自己的网页终端里跑：改成几秒后重启（否则当前 shell 立刻被杀），返回 true。
// FANOUT_AGENT_NORESTART=1：调用方（脚本）最后自己重启，这里不动。
func restartAgentIfActive() bool {
	if os.Getenv("FANOUT_AGENT_NORESTART") == "1" {
		return false
	}
	if !hasCmd("systemctl") || !dirExists("/run/systemd/system") {
		return false
	}
	if exec.Command("systemctl", "is-active", "--quiet", agentUnit).Run() == nil {
		if inUnitTerm(agentUnit) {
			if deferUnitAction("restart", agentUnit) == nil {
				fmt.Println(deferRestartMsg)
				return true
			}
		}
		if err := exec.Command("systemctl", "restart", agentUnit).Run(); err == nil {
			fmt.Println("已重启 " + agentUnit)
		}
	}
	return false
}

var errAgentUninit = errors.New("未初始化，先运行 fanout agent init --port N")

// agentConnLine 当前的完整连接串（未配对时才有令牌）。
func agentConnLine(workDir, host string, st agentState) (string, error) {
	if st.Token == "" {
		return "", errors.New("令牌为空，运行 fanout agent reset")
	}
	_, fp, err := loadKeyPairFP(filepath.Join(agentDir(workDir), agentCertFile), filepath.Join(agentDir(workDir), agentKeyFile))
	if err != nil {
		return "", fmt.Errorf("证书读取失败: %v", err)
	}
	h := strings.TrimSpace(host)
	if h == "" {
		h = agentPublicHost()
	}
	if h == "" {
		return "", errors.New("探测不到公网地址，用 --host 指定")
	}
	return agentConnString(st.Token, h, st.Port, fp), nil
}

// printAgentHelp init 之后把下一步要用的都打出来：连接串、放行端口的命令。
func printAgentHelp(workDir, host string, st agentState) {
	if line, err := agentConnLine(workDir, host, st); err == nil {
		fmt.Println(line)
	}
	fmt.Println("放行端口：" + firewallOpenHint(st.Port))
}

// firewallOpenHint 按本机在用的防火墙给出放行 TCP 端口的命令。
func firewallOpenHint(port int) string {
	p := strconv.Itoa(port)
	switch {
	case hasCmd("firewall-cmd") && unitActiveFn("firewalld"):
		return "firewall-cmd --permanent --add-port=" + p + "/tcp && firewall-cmd --reload"
	case hasCmd("ufw") && unitActiveFn("ufw"):
		return "ufw allow " + p + "/tcp"
	}
	return "nft add rule inet filter input tcp dport " + p + " accept（云服务商安全组也要放行）"
}

// agentUnitText fanout-agent 的 systemd 单元（仓库里也带一份 fanout-agent.service）。
func agentUnitText(bin, workDir string) string {
	return `[Unit]
Description=fanout agent - 多 VPS 子机
After=network-online.target sing-box.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + bin + ` agent run --dir ` + workDir + `
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=30

[Install]
WantedBy=multi-user.target
`
}

// agentUnitPath 单测里换。
var agentUnitPath = "/etc/systemd/system/" + agentUnit + ".service"

// agentOpenPort 放行子机端口：firewalld / ufw 在跑就用它们，否则有 nft 走面板同一套规则。
var agentOpenPort = func(port int) error {
	p := strconv.Itoa(port)
	switch {
	case hasCmd("firewall-cmd") && unitActiveFn("firewalld"):
		if err := exec.Command("firewall-cmd", "--permanent", "--add-port="+p+"/tcp").Run(); err != nil {
			return err
		}
		return exec.Command("firewall-cmd", "--reload").Run()
	case hasCmd("ufw") && unitActiveFn("ufw"):
		return exec.Command("ufw", "allow", p+"/tcp").Run()
	case hasCmd("nft"):
		return allowPort(port, "tcp")
	}
	return errors.New("没有可用的防火墙命令")
}

// agentInstall 一条命令装好子机：init（已有的保留）→ 写 systemd 单元 → enable --now → 放行端口 → 打印连接串。
func agentInstall(workDir string, port int, host, join string) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "需要 root 权限")
		return 1
	}
	st, err := agentInit(workDir, port, false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "初始化失败: %v\n", err)
		return 1
	}
	if join = strings.TrimSpace(join); join != "" {
		// 反向：不放行入站端口，子机主动连主面板
		j, err := decodeJoin(extractJoin(join))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if st, err = agentJoin(workDir, j); err != nil {
			fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
			return 1
		}
		_ = os.Remove(revStatusPath(workDir))
	}
	bin, err := os.Executable()
	if err != nil || bin == "" {
		bin = "/usr/local/bin/fanout"
	}
	if !hasCmd("systemctl") || !dirExists("/run/systemd/system") {
		fmt.Fprintln(os.Stderr, "没有 systemd，手动运行: "+bin+" agent run --dir "+workDir)
	} else {
		if err := writeFileAtomic(agentUnitPath, []byte(agentUnitText(bin, workDir)), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "写服务文件失败: %v\n", err)
			return 1
		}
		_ = exec.Command("systemctl", "daemon-reload").Run()
		deferred := false
		if inUnitTerm(agentUnit) && exec.Command("systemctl", "is-active", "--quiet", agentUnit).Run() == nil {
			_ = exec.Command("systemctl", "enable", agentUnit).Run()
			if deferUnitAction("restart", agentUnit) == nil {
				fmt.Println(deferRestartMsg)
				deferred = true
			}
		}
		if !deferred {
			if err := exec.Command("systemctl", "enable", "--now", agentUnit).Run(); err != nil {
				fmt.Fprintf(os.Stderr, "启动 %s 失败: %v\n", agentUnit, err)
				return 1
			}
			_ = exec.Command("systemctl", "restart", agentUnit).Run()
			fmt.Println("已启动 " + agentUnit)
		} else if join != "" {
			return 0
		}
	}
	if join != "" {
		return waitRevConnected(workDir, 20*time.Second)
	}
	if err := agentOpenPort(st.Port); err != nil {
		fmt.Printf("端口 %d 未能自动放行（%v），手动：%s\n", st.Port, err, firewallOpenHint(st.Port))
	} else {
		fmt.Printf("已放行 TCP %d（云服务商安全组也要放行）\n", st.Port)
	}
	if st.paired() {
		fmt.Printf("已配对 %s\n", shortFP(st.MasterFP))
		return 0
	}
	line, err := agentConnLine(workDir, host, st)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(line)
	return 0
}
