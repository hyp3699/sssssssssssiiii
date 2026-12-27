package main

// 连接日志的内核侧事件（v1.8.9 三）。连接日志的意义就是看「地区限制到底
// 生效没有」，而最关键的事件都发生在面板轮询看不到的地方：
//
// 节点：sing-box（bandwidth-limiter 分支）在握手时就按省份 / 设备名额拒掉
// 连接，连接根本进不了 clash_api 连接表。它在 ERROR 级别打一行：
//
//	province gate rejected foreign source <ip> on inbound <tag>
//	province gate rejected source <ip> from <省份> on inbound <tag> (province not allowed)
//	ip limit exceeded on inbound <tag> (node total[, user <u>]): source <ip> would exceed <n> IPs
//	ip limit exceeded for user <u>: source <ip> would exceed <n> IPs
//
// 同一入站 + 同一来源 IP 在 ipLimitLogInterval（1 分钟）内的重复拒绝只打
// DEBUG（节流），所以这里同一 IP 每分钟最多记一次。只在至少一个节点开了
// 日志时跟随 sing-box 日志：systemd 用 `journalctl -u <服务> -f -n 0 -o short-iso`
// 子进程（退出了按退避重启，没有节点开日志就停）；配置里 log.output 指向
// 文件 / 面板自己托管的 sing-box / OpenRC 写 /var/log 时 tail 文件（处理
// 轮转与截断）。CDN / 隧道 / SNI 节点在内核里看到的来源已经是还原后的真实
// 客户端 IP（CF-Connecting-IP / PROXY protocol），这些行直接证明限制生效。
// 面板不改 sing-box 的日志级别；级别是 fatal/panic 或 log.disabled 时拒绝
// 行根本不会打出来，弹窗里明说。
//
// 端口：nft 规则（connlog_nft.go / port_province_nft.go）带前缀
// fanout-pc-<port>（放进来的新连接）/ fanout-pd-<port>（地区限制丢弃）写
// 内核日志。只在至少一个端口开了日志时读：优先 /dev/kmsg（先 SEEK_END
// 跳到末尾，只读新消息），读不了退回 `journalctl -k -f -n 0 -o cat`。
// 每分钟再读一次 drop 计数器，把增量记成「丢弃统计」（log 有限速，计数器不漏）。

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// connLogKernelThrottle 与 sing-box 的 ipLimitLogInterval 一致：同一入站 +
// 同一来源 IP 的重复拒绝 1 分钟内只打一次 ERROR（其余是 DEBUG）。面板这边
// 也按 1 分钟去重，日志级别开到 debug 时也不会刷屏。
const connLogKernelThrottle = time.Minute

// connLogPortDropDedupe 同一 (协议, 来源 IP:端口, 本机端口) 的丢弃日志多久内只记一次
// （TCP SYN 重传、同一 UDP 流的连续包都会各打一条内核日志）。
const connLogPortDropDedupe = 30 * time.Second

// connLogMaxLine 单行上限：超长行截断，剩余部分丢弃。
const connLogMaxLine = 4096

var ansiEscRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// stripANSI 去掉终端颜色控制码（sing-box 日志可能带）。
func stripANSI(s string) string {
	if !strings.Contains(s, "\x1b") {
		return s
	}
	return ansiEscRe.ReplaceAllString(s, "")
}

// readBoundedLine 读一行（去掉换行），超过 max 的部分丢弃，不会因为
// 一行超长把内存撑爆。
func readBoundedLine(r *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf) < max {
			room := max - len(buf)
			if len(chunk) > room {
				buf = append(buf, chunk[:room]...)
			} else {
				buf = append(buf, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		line := strings.TrimRight(string(buf), "\r\n")
		if err != nil {
			if line != "" && err == io.EOF {
				return line, nil
			}
			return line, err
		}
		return line, nil
	}
}

// ---- 受监管的跟随协程 ----

// connLogFollower 一个按需启停的后台读取器：set(true) 起协程，run 退出后
// 按 1s→60s 退避重启；set(false) 取消。
type connLogFollower struct {
	name   string
	run    func(ctx context.Context) error
	mu     sync.Mutex
	cancel context.CancelFunc
}

// connLogKernelFollowOff 为 true 时不起任何跟随协程（单测用，免得去读本机
// /dev/kmsg、拉 journalctl）。
var connLogKernelFollowOff = false

func (f *connLogFollower) set(on bool) {
	if connLogKernelFollowOff {
		on = false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if on == (f.cancel != nil) {
		return
	}
	if !on {
		f.cancel()
		f.cancel = nil
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	go f.loop(ctx)
}

func (f *connLogFollower) running() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cancel != nil
}

func (f *connLogFollower) loop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := f.run(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		if err != nil {
			connLogNoteErr(fmt.Errorf("%s 退出，%v 后重启：%v", f.name, backoff, err))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

// connLogRunCmd 起一个子进程（在母机 netns 里），逐行把 stdout 交给 onLine，
// 进程退出或 ctx 取消时返回。
func connLogRunCmd(ctx context.Context, onLine func(string), name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 3 * time.Second
	// 子进程带上标记：面板崩了（kill -9 / panic）journalctl 会被过继给 1 号
	// 进程继续跑。Pdeathsig 用不了（在 inMainNetns 锁住的临时线程上起，线程
	// 一退就会误杀），下次启动由 connLogKillOrphans 按这个标记收尸。
	cmd.Env = append(os.Environ(), connLogChildEnv)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var startErr error
	if err := inMainNetns(func() error { startErr = cmd.Start(); return nil }); err != nil {
		return err
	}
	if startErr != nil {
		return startErr
	}
	r := bufio.NewReaderSize(out, 16*1024)
	for {
		line, err := readBoundedLine(r, connLogMaxLine)
		if line != "" {
			onLine(line)
		}
		if err != nil {
			break
		}
	}
	werr := cmd.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if werr == nil {
		werr = errors.New("进程退出")
	}
	return fmt.Errorf("%s: %v", name, werr)
}

// connLogTailFile 从文件末尾开始跟随（每秒查一次）：文件变小 = 被截断，
// 从头读；inode 变了 = 被轮转，重新打开从头读。
// 超长行（超过 connLogMaxLine）与 readBoundedLine 同口径：只留行首到上限，
// 后续字节丢弃直到遇到 \n 才复位——绝不能把行中后半段当新行交给 onLine
// （客户端可以把拒绝字样塞进超长 URL 路径排在 32 KiB 之后，骗过文件尾读）。
func connLogTailFile(ctx context.Context, path string, onLine func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()
	off, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	fi, _ := f.Stat()
	var partial []byte
	dropPartial := false // 当前行已超长：丢弃后续字节直到 \n
	buf := make([]byte, 32*1024)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		st, err := os.Stat(path)
		if err != nil {
			continue // 轮转中途文件暂时不在
		}
		if fi != nil && !os.SameFile(fi, st) {
			nf, err := os.Open(path)
			if err != nil {
				continue
			}
			f.Close()
			f, fi, off, partial, dropPartial = nf, st, 0, nil, false
		} else if st.Size() < off {
			off, partial, dropPartial = 0, nil, false
		}
		for {
			n, err := f.ReadAt(buf, off)
			if n > 0 {
				off += int64(n)
				chunk := buf[:n]
				for len(chunk) > 0 {
					if dropPartial {
						i := bytes.IndexByte(chunk, '\n')
						if i < 0 {
							break // 这一行还没完：继续丢
						}
						onLine(strings.TrimRight(string(partial), "\r"))
						partial = partial[:0]
						dropPartial = false
						chunk = chunk[i+1:]
						continue
					}
					i := bytes.IndexByte(chunk, '\n')
					if i < 0 {
						partial = append(partial, chunk...)
						if len(partial) > connLogMaxLine {
							partial = partial[:connLogMaxLine]
							dropPartial = true
						}
						break
					}
					partial = append(partial, chunk[:i]...)
					if len(partial) > connLogMaxLine {
						partial = partial[:connLogMaxLine]
					}
					onLine(strings.TrimRight(string(partial), "\r"))
					partial = partial[:0]
					chunk = chunk[i+1:]
				}
			}
			if err != nil || n < len(buf) {
				break
			}
		}
	}
}

// ---- 节点：sing-box 拒绝行 ----

type kernelReject struct {
	kind     string // province / foreign / iplimit
	inbound  string // 入站 tag（用户级名额拒绝没有）
	user     string
	ip       string
	province string // sing-box 自己查到的省份（province 类）
	limit    int
	scope    string // iplimit：node / user
}

var (
	rejForeignRe  = regexp.MustCompile(`province gate rejected foreign source (\S+) on inbound (\S+)`)
	rejProvRe     = regexp.MustCompile(`province gate rejected source (\S+) from (.+?) on inbound (\S+) \(province not allowed\)`)
	rejIPNodeRe   = regexp.MustCompile(`ip limit exceeded on inbound (\S+) \(node total(?:, user ([^)]*))?\): source (\S+) would exceed (\d+) IPs`)
	rejIPUserRe   = regexp.MustCompile(`ip limit exceeded for user (.+?): source (\S+) would exceed (\d+) IPs`)
	kernelRejHint = []string{"province gate rejected", "ip limit exceeded"}
)

// parseKernelReject 认一行 sing-box 日志（可带 journal 前缀、ANSI 颜色）。
func parseKernelReject(line string) (kernelReject, bool) {
	hit := false
	for _, h := range kernelRejHint {
		if strings.Contains(line, h) {
			hit = true
			break
		}
	}
	if !hit {
		return kernelReject{}, false
	}
	line = stripANSI(line)
	if !kernelRejectGenuine(line) {
		return kernelReject{}, false
	}
	if m := rejForeignRe.FindStringSubmatch(line); m != nil {
		return kernelReject{kind: "foreign", ip: m[1], inbound: m[2]}, true
	}
	if m := rejProvRe.FindStringSubmatch(line); m != nil {
		return kernelReject{kind: "province", ip: m[1], province: strings.TrimSpace(m[2]), inbound: m[3]}, true
	}
	if m := rejIPNodeRe.FindStringSubmatch(line); m != nil {
		n, _ := strconv.Atoi(m[4])
		return kernelReject{kind: "iplimit", scope: "node", inbound: m[1], user: m[2], ip: m[3], limit: n}, true
	}
	if m := rejIPUserRe.FindStringSubmatch(line); m != nil {
		n, _ := strconv.Atoi(m[3])
		return kernelReject{kind: "iplimit", scope: "user", user: m[1], ip: m[2], limit: n}, true
	}
	return kernelReject{}, false
}

// kernelRejectGenuine 防伪造：入站握手错误行会原样带上客户端可控的内容
// （ws/httpupgrade/http 传输的 "bad path: <URL 路径>"，路径里 %20 解码后可以
// 有空格），扫描器能借此在一行 "inbound/…: process connection from <来源>:
// bad path: /province gate rejected foreign source <任意 IP> on inbound <任意 tag>"
// 里塞出一条假的内核拒绝——既伪造 [拒绝] 日志，又往「最近见过 CF 边缘来源」
// 证据里塞任意节点 tag（让那个节点 1 小时内设不了连接限制）。真的拒绝行是
// limiter 出站自己打的（outbound/bandwidth-limiter[…]: province gate …），
// 不带 "process connection from"；万一经入站报出来，拒绝原文也紧跟在
// "process connection from <来源>: " 之后。所以：行里第一次出现的
// "process connection from" 到拒绝原文之间只能是「<来源>: 」，否则不认。
func kernelRejectGenuine(line string) bool {
	at := -1
	for _, h := range kernelRejHint {
		if i := strings.Index(line, h); i >= 0 && (at < 0 || i < at) {
			at = i
		}
	}
	if at < 0 {
		return false
	}
	const pcf = "process connection from "
	i := strings.Index(line, pcf)
	if i < 0 {
		return true
	}
	if i > at {
		// 拒绝原文在 "process connection from" 之前：不是入站错误行里带出来的。
		return true
	}
	rest := line[i+len(pcf) : at]
	src, ok := strings.CutSuffix(rest, ": ")
	return ok && src != "" && !strings.ContainsAny(src, " \t")
}

// kernelRejectLine 拼日志行（不含时间前缀）。
func kernelRejectLine(r kernelReject) string {
	place := ""
	reason := ""
	switch r.kind {
	case "foreign":
		place = "境外"
		reason = "境外来源（内核省份门控）"
	case "province":
		place = r.province
		if place == "" || place == "FOREIGN" {
			place = connLogPlace(r.ip)
		}
		reason = "省份不允许（内核省份门控）"
	default:
		place = connLogPlace(r.ip)
		if r.scope == "user" {
			reason = fmt.Sprintf("设备/IP 名额已满（用户 %s 上限 %d 个 IP）", r.user, r.limit)
		} else if r.user != "" {
			reason = fmt.Sprintf("设备/IP 名额已满（节点总上限 %d 个 IP，用户 %s）", r.limit, r.user)
		} else {
			reason = fmt.Sprintf("设备/IP 名额已满（节点总上限 %d 个 IP）", r.limit)
		}
	}
	return "[拒绝] 来源 " + r.ip + "（" + place + "） 原因：" + reason
}

// connLogNodeTagCache 开了日志的节点 tag → 文件（pollIPLimits 每 3 秒刷新），
// 拒绝行来了直接查，不为每一行去扫配置目录。
var connLogNodeTagCache atomic.Value // map[string]string

func setConnLogNodeTags(m map[string]string) { connLogNodeTagCache.Store(m) }

func connLogNodeTags() map[string]string {
	m, _ := connLogNodeTagCache.Load().(map[string]string)
	return m
}

// connLogUserFiles 用户级名额拒绝没有入站 tag：可换成该用户所在的入站文件（测试可替换）。
var connLogUserFiles = confFilesWithUser

// kernelRejectFiles 一条拒绝记到哪些节点日志（入站文件名，已开日志的）。
func kernelRejectFiles(r kernelReject, tagFile map[string]string) []string {
	if len(tagFile) == 0 {
		return nil
	}
	if r.inbound != "" {
		if f := tagFile[r.inbound]; f != "" {
			return []string{f}
		}
		return nil
	}
	if r.user == "" {
		return nil
	}
	on := map[string]bool{}
	for _, f := range tagFile {
		on[f] = true
	}
	var out []string
	for _, f := range connLogUserFiles(r.user) {
		if on[f] {
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}

// connLogDedupeMap 按 key 去重的时间表。
type connLogDedupeMap struct {
	sync.Mutex
	m map[string]time.Time
}

var connLogRejectSeen connLogDedupeMap

// connLogDedupe 同一 key 在 window 内只放行一次；表太大时清掉过期项。
func connLogDedupe(st *connLogDedupeMap, key string, window time.Duration, now time.Time) bool {
	st.Lock()
	defer st.Unlock()
	if st.m == nil {
		st.m = map[string]time.Time{}
	}
	if last, ok := st.m[key]; ok && now.Sub(last) < window {
		return false
	}
	if len(st.m) > 20000 {
		for k, t := range st.m {
			if now.Sub(t) >= window {
				delete(st.m, k)
			}
		}
		if len(st.m) > 20000 {
			st.m = map[string]time.Time{}
		}
	}
	st.m[key] = now
	return true
}

// handleSingboxLogLine 处理一行 sing-box 日志：是拒绝行就记到对应节点日志。
func handleSingboxLogLine(line string, now time.Time) {
	r, ok := parseKernelReject(line)
	if !ok {
		// 认证失败 / 握手失败（connlog_events.go）
		handleInboundFailureLine(line, now)
		return
	}
	// 边缘来源证据（设限制时判「流量明显经 CDN」用），不看日志开关。
	noteProxyEdgeSource(r.inbound, r.ip, now)
	tags := connLogNodeTags()
	if len(tags) == 0 || (r.inbound != "" && tags[r.inbound] == "") {
		return
	}
	// 先去重再找文件：用户级名额拒绝要扫配置目录，刷屏时不能每行都扫。
	key := r.kind + "|" + r.inbound + "|" + r.user + "|" + r.ip
	if !connLogDedupe(&connLogRejectSeen, key, connLogKernelThrottle, now) {
		return
	}
	files := kernelRejectFiles(r, tags)
	if len(files) == 0 {
		return
	}
	text := connLogTime(now) + " " + kernelRejectLine(r)
	for _, f := range files {
		if path, err := connLogNodePath(f); err == nil {
			// 来源是 CF 边缘 / 非隧道节点回环：真实 IP 没还原，行尾明说。
			connLogEmit(path, []string{text + connLogSourceHint(r.ip, f, now)})
		}
	}
}

// ---- 节点：sing-box 日志从哪儿读 ----

type singboxLogConf struct {
	Level    string
	Disabled bool
	Output   string
}

// readSingboxLogConf 合并配置目录里各文件的 log 段（按文件名顺序，后者覆盖）。
func readSingboxLogConf(dir string) singboxLogConf {
	var c singboxLogConf
	entries, err := os.ReadDir(dir)
	if err != nil {
		return c
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var doc struct {
			Log map[string]any `json:"log"`
		}
		if json.Unmarshal(blob, &doc) != nil || doc.Log == nil {
			continue
		}
		if v, ok := doc.Log["level"].(string); ok {
			c.Level = strings.ToLower(strings.TrimSpace(v))
		}
		if v, ok := doc.Log["disabled"].(bool); ok {
			c.Disabled = v
		}
		if v, ok := doc.Log["output"].(string); ok {
			c.Output = strings.TrimSpace(v)
		}
	}
	return c
}

// singboxLogLevelWarn 日志配置会不会把拒绝行（ERROR）吞掉。
func singboxLogLevelWarn(c singboxLogConf) string {
	if c.Disabled {
		return "sing-box 配置里 log.disabled = true：内核拒绝行不会打出来，这里记不到「拒绝」「认证失败」「握手失败」（面板不改你的日志设置）"
	}
	switch c.Level {
	case "fatal", "panic":
		return "sing-box 日志级别是 " + c.Level + "：ERROR 级的拒绝行会被吞掉，这里记不到「拒绝」「认证失败」「握手失败」；改成 error / warn / info 才能看到（面板不改你的日志设置）"
	}
	return ""
}

type singboxLogSource struct {
	mode string // journal / file / none
	unit string
	path string
	note string // 给界面的说明
	warn string // 日志级别等会吞拒绝行的警告
}

// detectServiceForLog 可在测试里替换。
var detectServiceForLog = detectService

// singboxLogIsStdio 判断 log.output 是不是标准输出/错误（含 /dev/stdout、
// /dev/stderr、/proc/self/fd/*、/dev/fd/*）：这些不能当文件在面板进程里
// tail（socket/pipe 无法 Seek，读到的会是面板自己的输出），按 stdout 交给
// journal / 托管日志逻辑。
func singboxLogIsStdio(out string) bool {
	s := strings.TrimSpace(out)
	if s == "" || s == "stdout" || s == "stderr" || s == "/dev/stdout" || s == "/dev/stderr" {
		return true
	}
	return strings.HasPrefix(s, "/proc/self/fd/") || strings.HasPrefix(s, "/dev/fd/")
}

// connLogSingboxSource 决定 sing-box 日志从哪儿跟。
func connLogSingboxSource() singboxLogSource {
	c := readSingboxLogConf(panelPaths().ConfDir)
	src := singboxLogSource{warn: singboxLogLevelWarn(c)}
	if c.Disabled {
		src.mode, src.note = "none", "sing-box 日志已关闭"
		return src
	}
	if !singboxLogIsStdio(c.Output) {
		if filepath.IsAbs(c.Output) {
			src.mode, src.path, src.note = "file", c.Output, "跟随 sing-box 日志文件 "+c.Output
			return src
		}
		src.mode, src.note = "none", "sing-box log.output 是相对路径（"+c.Output+"），面板找不到这个文件，记不了内核拒绝"
		return src
	}
	switch detectServiceForLog(singbox.Service) {
	case "systemd":
		src.mode, src.unit, src.note = "journal", singbox.Service, "跟随 journalctl -u "+singbox.Service
		return src
	case "":
		p := filepath.Join(panelPaths().FanoutDir, "sing-box.log")
		src.mode, src.path, src.note = "file", p, "跟随面板托管的 sing-box 日志 "+p
		return src
	}
	p := "/var/log/" + singbox.Service + ".log"
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		src.mode, src.path, src.note = "file", p, "跟随 "+p
		return src
	}
	src.mode, src.note = "none", "OpenRC 下 sing-box 没有写日志文件（配置里没有 log.output），记不了内核拒绝；在 sing-box 配置里设 log.output 为绝对路径即可"
	return src
}

var connLogNodeFollower = &connLogFollower{name: "sing-box 日志跟随", run: runSingboxLogFollow}

func runSingboxLogFollow(ctx context.Context) error {
	src := connLogSingboxSource()
	onLine := func(l string) { handleSingboxLogLine(l, time.Now()) }
	switch src.mode {
	case "journal":
		return connLogRunCmd(ctx, onLine, "journalctl", "-u", src.unit, "-f", "-n", "0", "-o", "short-iso", "--no-pager")
	case "file":
		return connLogTailFile(ctx, src.path, onLine)
	}
	// 没法读：等 5 分钟再看（配置可能改了），不空转。
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Minute):
	}
	return nil
}

// connLogStopFollowers 停掉连接日志的后台读取器（sing-box 日志跟随、
// 端口内核日志读取、nginx 403 拒绝日志读取）。优雅退出时调用，可重复调用。
func connLogStopFollowers() {
	connLogNodeFollower.set(false)
	connLogPortFollower.set(false)
	connLogNginxRejectFollower.set(false)
}

// connLogNodeKernelSync 由 pollIPLimits 每轮调：刷新 tag 缓存，按需启停跟随。
func connLogNodeKernelSync(tagFile map[string]string) {
	setConnLogNodeTags(tagFile)
	connLogNodeFollower.set(len(tagFile) > 0)
}

// ---- 端口：内核日志（nft log） ----

type kmsgEvent struct {
	kind  string // new / drop
	port  int
	src   string
	dst   string
	proto string // tcp / udp
	sport string
	dport string
}

// parseKmsgLine 认一行内核日志（/dev/kmsg 原始记录 "6,123,456,-;fanout-pc-443 IN=…"
// 或 journalctl -k 输出），只要带 fanout-pc-/fanout-pd- 前缀的。
func parseKmsgLine(line string) (kmsgEvent, bool) {
	i := strings.Index(line, "fanout-p")
	if i < 0 || i+len("fanout-pc-") > len(line) {
		return kmsgEvent{}, false
	}
	rest := line[i+len("fanout-p"):]
	var ev kmsgEvent
	switch {
	case strings.HasPrefix(rest, "c-"):
		ev.kind = "new"
	case strings.HasPrefix(rest, "d-"):
		ev.kind = "drop"
	default:
		return kmsgEvent{}, false
	}
	rest = rest[2:]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	p, err := strconv.Atoi(rest[:j])
	if err != nil || !validPort(p) {
		return kmsgEvent{}, false
	}
	ev.port = p
	for _, f := range strings.Fields(rest[j:]) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		switch k {
		case "SRC":
			ev.src = v
		case "DST":
			ev.dst = v
		case "PROTO":
			ev.proto = strings.ToLower(v)
		case "SPT":
			ev.sport = v
		case "DPT":
			ev.dport = v
		}
	}
	if a, err := netip.ParseAddr(ev.src); err == nil {
		ev.src = a.Unmap().String()
	} else {
		return kmsgEvent{}, false
	}
	if ev.dport != "" && ev.dport != strconv.Itoa(p) {
		return kmsgEvent{}, false
	}
	return ev, true
}

// kmsgEventLine 拼端口日志行（不含时间）。
func kmsgEventLine(ev kmsgEvent) string {
	tag := "[新连接]"
	if ev.kind == "drop" {
		tag = "[丢弃-地区]"
	}
	proto := strings.ToUpper(ev.proto)
	if proto == "" {
		proto = "?"
	}
	return tag + " " + proto + " 来源 " + connLogAddr(ev.src, ev.sport) + "（" + connLogPlace(ev.src) + "）"
}

var connLogPortKernelSeen connLogDedupeMap

// connLogPortsOn 开了日志的端口（读取协程查，由端口轮询每 5 秒刷新）。
var connLogPortsOn atomic.Value // map[int]bool

func connLogPortsEnabledCached() map[int]bool {
	m, _ := connLogPortsOn.Load().(map[int]bool)
	return m
}

func handleKmsgLine(line string, now time.Time) {
	ev, ok := parseKmsgLine(line)
	if !ok || !connLogPortsEnabledCached()[ev.port] {
		return
	}
	window := 2 * time.Second // 新连接：同一来源端口极短时间内的重复（极少见）只记一次
	if ev.kind == "drop" {
		window = connLogPortDropDedupe
	}
	key := ev.kind + "|" + ev.proto + "|" + ev.src + "|" + ev.sport + "|" + strconv.Itoa(ev.port)
	if !connLogDedupe(&connLogPortKernelSeen, key, window, now) {
		return
	}
	connLogEmit(connLogPortPath(ev.port), []string{connLogTime(now) + " " + kmsgEventLine(ev)})
}

// connLogKmsgPath 可在测试里替换。
var connLogKmsgPath = "/dev/kmsg"

// connLogPortKernelMode 当前端口内核日志来源（kmsg / journal / ""），给界面看。
var connLogPortKernelMode atomic.Value // string

func runPortKernelFollow(ctx context.Context) error {
	// 读取器停下（出错退避重启中 / 被取消）时来源清空：connLogPortNftActive
	// 据此判断新连接日志是否真的在读，读不了时 5 秒轮询恢复记「连接」。
	defer connLogPortKernelMode.Store("")
	onLine := func(l string) { handleKmsgLine(l, time.Now()) }
	err := connLogReadKmsg(ctx, connLogKmsgPath, onLine)
	if err == nil || ctx.Err() != nil {
		return err
	}
	if !errors.Is(err, errKmsgOpen) {
		return err
	}
	if _, lerr := exec.LookPath("journalctl"); lerr != nil {
		connLogPortKernelMode.Store("")
		return fmt.Errorf("读不了 /dev/kmsg 也没有 journalctl：%v", err)
	}
	connLogPortKernelMode.Store("journal")
	return connLogRunCmd(ctx, onLine, "journalctl", "-k", "-f", "-n", "0", "-o", "cat", "--no-pager")
}

var errKmsgOpen = errors.New("打不开 /dev/kmsg")

// connLogReadKmsg 打开 /dev/kmsg、SEEK_END 跳到末尾，逐条读新内核消息。
// 每次 read 返回一条记录；消息被覆盖时 read 报 EPIPE，跳过继续。ctx 取消
// 时关文件让阻塞的 read 返回。
func connLogReadKmsg(ctx context.Context, path string, onLine func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w：%v", errKmsgOpen, err)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return fmt.Errorf("%w：SEEK_END 失败 %v", errKmsgOpen, err)
	}
	connLogPortKernelMode.Store("kmsg")
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
		}
		f.Close()
	}()
	buf := make([]byte, 8192)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			rec := string(buf[:n])
			// 记录可能带续行（"\n KEY=VAL"），只看第一行。
			if k := strings.IndexByte(rec, '\n'); k >= 0 {
				rec = rec[:k]
			}
			onLine(rec)
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, io.EOF) {
				// 普通文件（测试）读到头：稍等再读。
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(200 * time.Millisecond):
				}
				continue
			}
			return err
		}
	}
}

var connLogPortFollower = &connLogFollower{name: "端口内核日志读取", run: runPortKernelFollow}

// ---- 端口：drop 计数器增量 ----

var connLogDropCounters struct {
	sync.Mutex
	last map[int]uint64
}

// connLogDropDeltaLines 根据本轮计数器与上一轮算增量行（首轮只记基线；
// 计数器变小 = 规则被重建，按本轮值当增量）。
func connLogDropDeltaLines(cur map[int]uint64, interval time.Duration) map[int]string {
	st := &connLogDropCounters
	st.Lock()
	defer st.Unlock()
	out := map[int]string{}
	prev := st.last
	st.last = map[int]uint64{}
	for p, v := range cur {
		st.last[p] = v
		if prev == nil {
			continue
		}
		old, ok := prev[p]
		if !ok {
			continue
		}
		d := v - old
		if v < old {
			d = v
		}
		if d > 0 {
			out[p] = fmt.Sprintf("[丢弃统计] 近 %d 秒地区限制丢弃 %d 个包（日志限速时可能没逐条记录）", int(interval/time.Second), d)
		}
	}
	return out
}

// connLogPortDropStats 每分钟调一次：只看开了日志且有地区限制的端口。
func connLogPortDropStats(now time.Time) {
	ports := connLogEnabledPorts()
	provs := portAllowedProvinces()
	var list []int
	for p := range ports {
		if len(provs[strconv.Itoa(p)]) > 0 {
			list = append(list, p)
		}
	}
	if len(list) == 0 {
		connLogDropDeltaLines(nil, time.Minute)
		return
	}
	sort.Ints(list)
	lines := connLogDropDeltaLines(nftPortProvDropCounters(list), time.Minute)
	for _, p := range list {
		if l := lines[p]; l != "" {
			connLogEmit(connLogPortPath(p), []string{connLogTime(now) + " " + l})
		}
	}
}

// connLogPortKernelSync 端口轮询每 5 秒调：刷新端口缓存，按需启停内核日志读取。
func connLogPortKernelSync(ports map[int]bool) {
	connLogPortsOn.Store(ports)
	on := len(ports) > 0 && haveCmd("nft")
	connLogPortFollower.set(on)
	if !on {
		connLogPortKernelMode.Store("")
	}
	connLogNginxRejectSync(ports)
}

// connLogPortNftActive 新连接日志是否在生效（规则在内核 + 读取协程在跑）：
// 生效时 5 秒轮询不再重复记「连接」，只记断开。
func connLogPortNftActive() bool {
	ok, _ := connLogNftStatus()
	mode, _ := connLogPortKernelMode.Load().(string)
	// 协程「在跑」不等于在读：/dev/kmsg 打不开又没有 journalctl 时它只是在
	// 退避重启，这时不能让轮询静音「连接」，否则新连接一条都记不下。
	return ok && mode != "" && connLogPortFollower.running()
}

// connLogPortKernelStatus 给接口：端口内核日志的状态说明。
func connLogPortKernelStatus(port int) map[string]any {
	ok, errText := connLogNftStatus()
	mode, _ := connLogPortKernelMode.Load().(string)
	out := map[string]any{"nft": ok, "reader": mode, "region": len(portAllowedProvincesOf(port)) > 0}
	if !haveCmd("nft") {
		out["note"] = "本机没有 nft 命令：新连接与地区丢弃记不了，只能靠 5 秒轮询记 TCP/UDP 连接与断开"
	} else if errText != "" {
		out["note"] = errText
	}
	return out
}

// connLogNodeKernelStatus 给接口：节点内核拒绝的读取方式与警告。
func connLogNodeKernelStatus() map[string]any {
	src := connLogSingboxSource()
	out := map[string]any{"mode": src.mode, "note": src.note}
	if src.warn != "" {
		out["warn"] = src.warn
	}
	return out
}

// connLogChildEnv 面板起的日志子进程（journalctl）环境里的标记。
const connLogChildEnv = "FANOUT_CONNLOG=1"

// connLogProcRoot /proc 位置；做成变量方便单测。
var connLogProcRoot = "/proc"

// connLogOrphanMatch 判断一个进程是不是上一个面板留下的日志子进程：父进程
// 是 1 号（原面板已经没了），命令行就是 connLogRunCmd 起的两种 journalctl
// 之一（逐参数完全相同，-u 后的服务名不限），环境里带 connLogChildEnv。
// 三条都满足才算，用户自己开的 journalctl -f 不会被误杀。
func connLogOrphanMatch(ppid int, argv []string, environ []string) bool {
	if ppid != 1 || len(argv) == 0 || filepath.Base(argv[0]) != "journalctl" {
		return false
	}
	marked := false
	for _, e := range environ {
		if e == connLogChildEnv {
			marked = true
			break
		}
	}
	if !marked {
		return false
	}
	a := argv[1:]
	eq := func(want ...string) bool {
		if len(a) != len(want) {
			return false
		}
		for i := range want {
			if want[i] != "*" && a[i] != want[i] {
				return false
			}
		}
		return true
	}
	return eq("-u", "*", "-f", "-n", "0", "-o", "short-iso", "--no-pager") && a[1] != "" ||
		eq("-k", "-f", "-n", "0", "-o", "cat", "--no-pager")
}

// connLogProcPPID 从 /proc/<pid>/stat 取父进程号（comm 可能带空格和括号，
// 从最后一个 ')' 之后数）。
func connLogProcPPID(stat string) int {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return -1
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 2 {
		return -1
	}
	n, err := strconv.Atoi(f[1])
	if err != nil {
		return -1
	}
	return n
}

// connLogKillOrphans 面板启动时杀掉上一个面板崩溃后留下的 journalctl 子进程，
// 返回杀掉的 pid。只看 /proc，读不到的进程跳过。
func connLogKillOrphans() []int {
	ents, err := os.ReadDir(connLogProcRoot)
	if err != nil {
		return nil
	}
	split := func(b []byte) []string {
		s := strings.TrimRight(string(b), "\x00")
		if s == "" {
			return nil
		}
		return strings.Split(s, "\x00")
	}
	var killed []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		dir := filepath.Join(connLogProcRoot, e.Name())
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			continue
		}
		env, err := os.ReadFile(filepath.Join(dir, "environ"))
		if err != nil {
			continue
		}
		if !connLogOrphanMatch(connLogProcPPID(string(stat)), split(cmdline), split(env)) {
			continue
		}
		if connLogProcRoot == "/proc" {
			if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
				continue
			}
			log.Printf("连接日志：杀掉上次面板遗留的 journalctl 子进程 pid=%d", pid)
		}
		killed = append(killed, pid)
	}
	return killed
}
