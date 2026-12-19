package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SocksCred 是一条隧道的 SOCKS5 访问凭据。
//
// 每条隧道一套独立凭据：泄露一条不会连累其他出口，
// 换节点时也能只重置这一条而不影响已分发的其他配置。
type SocksCred struct {
	User string `json:"user"`
	Pass string `json:"pass"`
}

// Tunnel 是一条运行中的隧道：一个 netns + 一个 openvpn 进程 + 一个本地 SOCKS5 端口。
type Tunnel struct {
	Slot   int       `json:"slot"`
	Port   int       `json:"port"`
	Node   Node      `json:"node"`
	Status string    `json:"status"` // starting | up | failed | stopped
	ExitIP string    `json:"exit_ip"`
	Err    string    `json:"err,omitempty"`
	Since  time.Time `json:"since"`
	Cred   SocksCred `json:"cred"`

	ns       string
	listener net.Listener
	ovpn     *exec.Cmd
	mu       sync.Mutex
	// reconnecting 是"正在换节点重连"标志（M1③a）：Swap 与健康检查
	// 的自动重连不能双跑，否则两路 bringUpPersist 会同时建 netns、
	// 同时杀 openvpn。tryBeginReconnect 用 CAS 语义抢占，
	// 抢到的那路在重连收尾（或失败返回）时 endReconnect 放掉。
	reconnecting bool
	// swapped 是这条出口换节点时用过的 hostname，按时间先后排。
	// 手动换节点要避开它们：只排除"当前这个"的话，连点两次就会在
	// 两个节点之间来回跳（A 换成 B，B 再换回 A）。
	swapped []string
	// prevHost 是"换节点动作还没收尾"的标记：记着换之前绑的是谁。
	//
	// 换节点分两步——先把隧道连到新节点，再把入站从旧节点改绑过来。
	// 两步之间崩溃或重启的话，存盘的隧道已经是新节点、而入站还指着旧节点，
	// 两边对不上，那个入站就掉成了没人认领的孤儿。
	// 这个字段跟着状态一起落盘，重启后照着它把入站接回来。
	prevHost string
}

// ---- Tunnel 运行态字段的加锁访问（M1②） ----
// Status/Node/ExitIP/Err/ovpn/listener/Port 过去都是裸字段：
// bringUp、健康检查、Swap、保存状态、网页快照在不同 goroutine 里
// 同时读写。以后一律走这些方法，裸字段只在构造时（对象还没发布）
// 与已持 t.mu 的方法里（stop）直接碰。

func (t *Tunnel) status() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Status
}

func (t *Tunnel) setStatus(s string) {
	t.mu.Lock()
	t.Status = s
	t.mu.Unlock()
}

func (t *Tunnel) node() Node {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Node
}

func (t *Tunnel) setNode(n Node) {
	t.mu.Lock()
	t.Node = n
	t.mu.Unlock()
}

// nodeHost 只取节点名：快照、判重这类只用一个字段的调用点不用整份拷贝。
func (t *Tunnel) nodeHost() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Node.HostName
}

func (t *Tunnel) exitIP() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ExitIP
}

func (t *Tunnel) setExitIP(ip string) {
	t.mu.Lock()
	t.ExitIP = ip
	t.mu.Unlock()
}

func (t *Tunnel) errText() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Err
}

func (t *Tunnel) setErr(s string) {
	t.mu.Lock()
	t.Err = s
	t.mu.Unlock()
}

func (t *Tunnel) port() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Port
}

func (t *Tunnel) setPort(p int) {
	t.mu.Lock()
	t.Port = p
	t.mu.Unlock()
}

func (t *Tunnel) ovpnCmd() *exec.Cmd {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ovpn
}

func (t *Tunnel) setOvpn(c *exec.Cmd) {
	t.mu.Lock()
	t.ovpn = c
	t.mu.Unlock()
}

func (t *Tunnel) hasListener() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.listener != nil
}

func (t *Tunnel) setListener(ln net.Listener) {
	t.mu.Lock()
	t.listener = ln
	t.mu.Unlock()
}

// tryBeginReconnect 抢"正在重连"标志（M1③a）：已有人在重连返回 false。
func (t *Tunnel) tryBeginReconnect() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.reconnecting {
		return false
	}
	t.reconnecting = true
	return true
}

func (t *Tunnel) endReconnect() {
	t.mu.Lock()
	t.reconnecting = false
	t.mu.Unlock()
}

// prevHostOf 读"换节点未收尾"标记。
func (t *Tunnel) prevHostOf() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.prevHost
}

// setPrevHost 记下或清掉"换节点未收尾"标记。空串表示已经收尾。
func (t *Tunnel) setPrevHost(host string) {
	t.mu.Lock()
	t.prevHost = host
	t.mu.Unlock()
}

// swapHistoryMax 是换节点历史的上限。
//
// 留太多会把同地区的候选节点排干，反而让自动重连没得选；
// 留太少又挡不住来回跳。一个地区的可用节点通常个位数到十几个，
// 16 条足够覆盖"一轮都换过"的情况。
const swapHistoryMax = 16

// swapAvoid 返回换节点时要跳过的 hostname：历史用过的，加上当前这个。
func (t *Tunnel) swapAvoid() map[string]bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]bool, len(t.swapped)+1)
	for _, h := range t.swapped {
		out[h] = true
	}
	if t.Node.HostName != "" {
		out[t.Node.HostName] = true
	}
	return out
}

// rememberSwap 把一个换掉的节点记进历史，超出上限就丢最早的。
func (t *Tunnel) rememberSwap(host string) {
	if host == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, h := range t.swapped {
		if h == host {
			return
		}
	}
	t.swapped = append(t.swapped, host)
	if len(t.swapped) > swapHistoryMax {
		t.swapped = t.swapped[len(t.swapped)-swapHistoryMax:]
	}
}

// forgetSwaps 清空换节点历史。同地区的节点都换过一轮之后要清一次，
// 否则用户再点就只能收到"没有可用节点"。
func (t *Tunnel) forgetSwaps() {
	t.mu.Lock()
	t.swapped = nil
	t.mu.Unlock()
}

// 名字里都带上实例标识，否则同机第二个 fanout 会把这条隧道拆掉（见 instance.go）。
// 默认工作目录下 instTag 是空串、instBase 是 99，名字与老版本完全一致。
func (t *Tunnel) nsName() string { return fmt.Sprintf("fo%s%d", instTag, t.Slot) }
func (t *Tunnel) subnet() string { return fmt.Sprintf("10.%d.%d", instBase, t.Slot) }

// vethNames 返回母机侧与 netns 侧的网卡名。
// 网卡名上限 15 个字符，"fov" + 4 位标识 + 槽位最多 9 个，留足余量。
func (t *Tunnel) vethNames() (string, string) {
	return fmt.Sprintf("fov%s%d", instTag, t.Slot), fmt.Sprintf("fop%s%d", instTag, t.Slot)
}

// run 执行一条网络配置命令。
//
// 走 cmdCombined 而不是直接 exec：建 veth、改 iptables 都是"在当前网络
// 命名空间里生效"的操作，线程可能已经被 dialerInNetns 带进某条隧道，
// 那样规则会加到隧道内部，母机上什么也没有（见 netnsguard.go）。
func run(name string, args ...string) error {
	out, err := cmdCombined(exec.Command(name, args...))
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runQuiet 执行清理类命令，忽略"本来就不存在"这类错误。
func runQuiet(name string, args ...string) {
	_ = cmdRun(exec.Command(name, args...))
}

// setupNetns 建立 netns 与 veth 链路，并配好 NAT 与转发放行。
func (t *Tunnel) setupNetns() error {
	ns, sub := t.nsName(), t.subnet()
	veth, peer := t.vethNames()

	t.teardownNetns()

	if err := run("ip", "netns", "add", ns); err != nil {
		return err
	}
	if err := run("ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"); err != nil {
		return err
	}
	if err := run("ip", "link", "add", veth, "type", "veth", "peer", "name", peer); err != nil {
		return err
	}
	if err := run("ip", "link", "set", peer, "netns", ns); err != nil {
		return err
	}
	if err := run("ip", "addr", "add", sub+".1/30", "dev", veth); err != nil {
		return err
	}
	if err := run("ip", "link", "set", veth, "up"); err != nil {
		return err
	}
	if err := run("ip", "netns", "exec", ns, "ip", "addr", "add", sub+".2/30", "dev", peer); err != nil {
		return err
	}
	if err := run("ip", "netns", "exec", ns, "ip", "link", "set", peer, "up"); err != nil {
		return err
	}
	if err := run("ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", sub+".1"); err != nil {
		return err
	}

	// netns 内的 DNS，仅用于 openvpn 解析远端主机名
	nsDir := filepath.Join("/etc/netns", ns)
	if err := os.MkdirAll(nsDir, 0755); err != nil {
		return fmt.Errorf("创建 %s 失败: %w", nsDir, err)
	}
	if err := os.WriteFile(filepath.Join(nsDir, "resolv.conf"), []byte("nameserver 8.8.8.8\n"), 0644); err != nil {
		return fmt.Errorf("写 resolv.conf 失败: %w", err)
	}

	cidr := sub + ".0/30"
	ensureRule("nat", "POSTROUTING", "-s", cidr, "-j", "MASQUERADE")
	ensureRuleInsert("filter", "FORWARD", "-s", cidr, "-j", "ACCEPT")
	ensureRuleInsert("filter", "FORWARD", "-d", cidr, "-j", "ACCEPT")
	return nil
}

// ensureRule 幂等追加一条 iptables 规则。
func ensureRule(table, chain string, spec ...string) {
	check := append([]string{"-w", "5", "-t", table, "-C", chain}, spec...)
	if cmdRun(exec.Command("iptables", check...)) == nil {
		return
	}
	add := append([]string{"-w", "5", "-t", table, "-A", chain}, spec...)
	runQuiet("iptables", add...)
}

// ensureRuleInsert 幂等插入规则到链首。
// FORWARD 链末尾常有兜底 REJECT，必须插到最前面才生效。
func ensureRuleInsert(table, chain string, spec ...string) {
	check := append([]string{"-w", "5", "-t", table, "-C", chain}, spec...)
	if cmdRun(exec.Command("iptables", check...)) == nil {
		return
	}
	ins := append([]string{"-w", "5", "-t", table, "-I", chain, "1"}, spec...)
	runQuiet("iptables", ins...)
}

func (t *Tunnel) teardownNetns() {
	ns, sub := t.nsName(), t.subnet()
	cidr := sub + ".0/30"
	veth, _ := t.vethNames()
	runQuiet("ip", "netns", "del", ns)
	runQuiet("ip", "link", "del", veth)
	runQuiet("iptables", "-w", "5", "-t", "nat", "-D", "POSTROUTING", "-s", cidr, "-j", "MASQUERADE")
	runQuiet("iptables", "-w", "5", "-D", "FORWARD", "-s", cidr, "-j", "ACCEPT")
	runQuiet("iptables", "-w", "5", "-D", "FORWARD", "-d", cidr, "-j", "ACCEPT")
}

// startOpenVPN 在 netns 内拉起 openvpn，并等待 tun0 拿到地址。
func (t *Tunnel) startOpenVPN(dir string) error {
	ns := t.nsName()
	cfgPath := filepath.Join(dir, ns+".ovpn")
	if err := os.WriteFile(cfgPath, []byte(t.Node.Config), 0600); err != nil {
		return fmt.Errorf("写配置失败: %w", err)
	}
	authPath := filepath.Join(dir, "auth.txt")
	if err := os.WriteFile(authPath, []byte("vpn\nvpn\n"), 0600); err != nil {
		return fmt.Errorf("写凭据失败: %w", err)
	}

	logPath := filepath.Join(dir, ns+".log")
	cmd := exec.Command("ip", "netns", "exec", ns, "openvpn",
		"--config", cfgPath,
		"--auth-user-pass", authPath,
		"--auth-nocache",
		"--dev", "tun0",
		"--connect-retry-max", "2",
		"--connect-timeout", "20",
		"--data-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
		"--verb", "3",
		"--log", logPath,
	)
	if err := cmdStart(cmd); err != nil {
		return fmt.Errorf("启动 openvpn 失败: %w", err)
	}
	// 立刻登记进程（M1④）：Stop 可能在这时进来，stop() 只杀已登记的
	// t.ovpn；晚登记就会漏杀，留下一个没人管的 openvpn。
	t.setOvpn(cmd)
	// 用户可能在拉起的过程中点了停：这时新进程必须立刻杀掉，
	// 不能让它继续建 tun0、监听端口（M1④）。
	if t.status() == "stopped" {
		_ = cmd.Process.Kill()
		return fmt.Errorf("隧道已被停掉")
	}
	go cmd.Wait() // 回收子进程，避免僵尸

	// openvpn 建好 tun0 前 SOCKS5 无法正常出网，这里等它就绪
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if out, err := cmdOutput(exec.Command("ip", "netns", "exec", ns, "ip", "-4", "addr", "show", "tun0")); err == nil {
			if strings.Contains(string(out), "inet ") {
				// tun0 通了立刻上防泄漏开关（S1）：没它的话 openvpn
				// 一死，netns 流量就经 veth 直出母机，出口变回母机 IP
				// 还悄悄继续跑。开关失败就直接报错，宁可隧道起不来，
				// 也不让它在无保护状态下跑。
				if err := t.installKillSwitch(); err != nil {
					_ = cmd.Process.Kill()
					return err
				}
				return nil
			}
		}
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			return fmt.Errorf("openvpn 提前退出，详见 %s", logPath)
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("等待 tun0 就绪超时，详见 %s", logPath)
}

// lookupIP 是 net.LookupIP 的变量版：单测里可以换成假解析。
var lookupIP = net.LookupIP

// parseRemoteHosts 从 openvpn 配置里抠出 remote 行的主机名/IP。
// VPN Gate 的配置常带多条 remote（主备），都要放行，少一条
// 都会让 openvpn 在切备援时被自己的开关掐死。
func parseRemoteHosts(config string) []string {
	var hosts []string
	seen := map[string]bool{}
	for _, ln := range strings.Split(config, "\n") {
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 2 || f[0] != "remote" {
			continue
		}
		if !seen[f[1]] {
			seen[f[1]] = true
			hosts = append(hosts, f[1])
		}
	}
	return hosts
}

// installKillSwitch 在 netns 内给 OUTPUT 上防泄漏开关（S1）。
//
// 默认路由还指着 veth（openvpn 建隧道需要它），所以必须显式掐断：
// 只放行三类——去 VPN 服务器的流量（openvpn 控制通道）、
// 去 8.8.8.8:53/udp 的 DNS（openvpn 解析远端主机名）、
// loopback；其余经 peer 网卡出站的一律 DROP。
// 这样 openvpn 一死，流量出不去而不是悄悄走母机 NAT。
// 注意：开关装好后，经 peer 出网的探测（probeExitIP）也会被掐，
// 只有服务器下发了 redirect-gateway、流量改走 tun0 时探测才通——
// 没下发就永远起不来，这是故意 fail-closed：
// 宁可隧道标失败，也不让它在"以为走了 VPN、实际走了母机"的状态下跑。
func (t *Tunnel) installKillSwitch() error {
	ns := t.nsName()
	_, peer := t.vethNames()
	execNs := func(args ...string) error {
		full := append([]string{"netns", "exec", ns, "iptables", "-w", "5"}, args...)
		return run("ip", full...)
	}
	// 先放行 loopback
	if err := execNs("-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("防泄漏开关装不上（lo）: %w", err)
	}
	// 放行去 VPN 服务器的流量（域名先解析成 IP）
	for _, host := range parseRemoteHosts(t.node().Config) {
		if ip := net.ParseIP(host); ip != nil {
			if err := execNs("-A", "OUTPUT", "-o", peer, "-d", ip.String(), "-j", "ACCEPT"); err != nil {
				return fmt.Errorf("防泄漏开关装不上（VPN 服务器 %s）: %w", host, err)
			}
			continue
		}
		addrs, err := lookupIP(host)
		if err != nil || len(addrs) == 0 {
			// 解析不出服务器 IP：openvpn 自己也连不上，放行规则加不上
			// 意味着控制通道会被下面的 DROP 掐死，隧道起不来——fail-closed。
			log.Printf("隧道 %d：VPN 服务器 %s 解析失败，防泄漏开关不放行它", t.Slot, host)
			continue
		}
		for _, a := range addrs {
			if err := execNs("-A", "OUTPUT", "-o", peer, "-d", a.String(), "-j", "ACCEPT"); err != nil {
				return fmt.Errorf("防泄漏开关装不上（VPN 服务器 %s）: %w", host, err)
			}
		}
	}
	// 放行去 8.8.8.8:53/udp 的 DNS（openvpn 解析远端主机名用）
	if err := execNs("-A", "OUTPUT", "-o", peer, "-p", "udp", "--dport", "53", "-d", "8.8.8.8", "-j", "ACCEPT"); err != nil {
		return fmt.Errorf("防泄漏开关装不上（DNS）: %w", err)
	}
	// 其余经 peer 出站的一律丢弃
	if err := execNs("-A", "OUTPUT", "-o", peer, "-j", "DROP"); err != nil {
		return fmt.Errorf("防泄漏开关装不上（DROP）: %w", err)
	}
	return nil
}

// serve 在母机上监听 SOCKS5 端口，出站连接则在 netns 内建立。
// 监听必须留在母机侧：netns 内的 loopback 与母机彼此独立，
// 监听在 netns 里的话外部根本连不上。
func (t *Tunnel) serve() error {
	// 端口要尽量保持不变，否则用户已经分发出去的客户端配置会失效。
	// 进程刚重启时旧监听可能还在 TIME_WAIT，这里给几秒重试窗口。
	var ln net.Listener
	var err error
	for i := 0; i < 6; i++ {
		ln, err = net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", t.port()))
		if err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err != nil {
		// 确实被别的进程长期占用了，才换端口
		port, perr := freeRandomPort(map[int]bool{t.port(): true})
		if perr != nil {
			return fmt.Errorf("监听 %d 失败且无备用端口: %w", t.port(), err)
		}
		ln, err = net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", port))
		if err != nil {
			return fmt.Errorf("监听 %d 失败: %w", port, err)
		}
		t.setPort(port)
	}
	t.setListener(ln)
	dial := dialerInNetns(t.nsName())

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// S1：隧道没 up 之前不接新连接——openvpn 刚死、正在重连
			// 时，SOCKS 监听还在，流量会经 veth 直出母机。
			// 已建立的连接不受影响（不断线），只挡新连接。
			if t.status() != "up" {
				_ = conn.Close()
				continue
			}
			// 每次连接现取凭据：改口令后不必重建监听，新连接立刻按新凭据校验
			cred := t.credential()
			go serveSocks(conn, &cred, dial)
		}
	}()
	return nil
}

// credential 取一份凭据副本，避免读写并发。
func (t *Tunnel) credential() SocksCred {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.Cred
}

// setCredential 换掉这条隧道的 SOCKS5 凭据。已建立的连接不受影响，
// 新连接立即按新凭据校验。
func (t *Tunnel) setCredential(c SocksCred) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Cred = c
}

// probeExitIP 通过隧道查询出口 IP，用于确认这条隧道确实换了 IP。
// 逐个问多个探测源（L1-3）：只问 api.ipify.org 时它一挂，
// 全部隧道会被集体判掉线重连。
func (t *Tunnel) probeExitIP() (string, error) {
	return probeExitIPViaNetns(t.nsName(), 15)
}

// exitIPSources 是出口 IP 探测源（与 publicip.go 的多源先例同款）。
var exitIPSources = []string{
	"https://api.ipify.org",
	"https://ipv4.icanhazip.com",
	"https://ifconfig.me/ip",
}

// probeExitIPViaNetns 在指定 netns 里问出口 IP，逐个探测源试，
// 拿到第一个合法 IP 为止。timeoutSec 是单个源的超时（秒）。
func probeExitIPViaNetns(ns string, timeoutSec int) (string, error) {
	var lastErr error
	for _, src := range exitIPSources {
		out, err := cmdOutput(exec.Command("ip", "netns", "exec", ns,
			"curl", "-s", "--max-time", strconv.Itoa(timeoutSec), src))
		if err != nil {
			lastErr = err
			continue
		}
		if ip := strings.TrimSpace(string(out)); net.ParseIP(ip) != nil {
			return ip, nil
		}
		lastErr = fmt.Errorf("探测源 %s 返回异常: %q", src, strings.TrimSpace(string(out)))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("没有可用的探测源")
	}
	return "", fmt.Errorf("查询出口 IP 失败: %v", lastErr)
}

// stop 停止这条隧道并清理它占用的所有资源。
func (t *Tunnel) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.listener != nil {
		t.listener.Close()
		t.listener = nil
	}
	if t.ovpn != nil && t.ovpn.Process != nil {
		_ = t.ovpn.Process.Kill()
		t.ovpn = nil
	}
	t.teardownNetns()
	t.Status = "stopped"
}
