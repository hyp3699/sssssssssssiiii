package main

// 连接日志（v1.8.9）：每个节点 / 每个已放行端口各一份，记录谁（来源 IP:端口、
// 离线库省份/境外）在什么时候连上、什么时候断开、被面板踢掉的原因等。
//
// 节点日志：
//   - 复用 IP 限制那条 3 秒一轮的 clash_api /connections 轮询（pollIPLimits），
//     不另起轮询；每轮按连接 ID 对比上一轮：新出现的记「连接」，消失的记
//     「断开」（时长 + 最后一轮看到的上/下行字节，连接关掉之后 clash_api
//     不再给最终字节数，所以断开行的字节是“最后一次轮询值”，略小于实际）；
//     面板踢掉的（省份限制 / 设备连接数量超限）记「踢出」+ 原因。
//   - 刚开启记录（或面板重启后第一轮）时已经在线的连接记「在线」并带
//     clash_api 给的开始时间，不冒充新连接。
//   - 来源地只查离线分省库（lookupProvinceOffline），绝不为了记日志去调
//     在线接口外发客户端 IP。
//   - 用户名只有 clash_api 命中规则里带 auth_user= 时才有（开了用户级 IP
//     限制等会下发 auth_user 规则）；否则留空。
//   - 内核侧门控拒绝（sing-box 在握手时就按省份 / 设备名额拒掉、连接根本
//     没进连接表）：v1.8.9（三）起跟随 sing-box 日志记「拒绝」，见
//     connlog_kernel.go（同一入站 + 同一 IP 每 1 分钟只记一次）。
//
// 端口日志：
//   - 只有至少一个端口开了日志才干活：每 5 秒直接读 /proc/net/tcp、tcp6
//     （不跑外部命令）取本机端口 = 该端口、状态 ESTABLISHED 的连接；UDP
//     读 /proc/net/nf_conntrack（原始方向 dport = 该端口），读不到（没装
//     conntrack 模块 / 无权限）就不记 UDP，接口里 udp_supported=false 明说。
//   - 按 (协议, 来源 IP:端口) 对比上一轮：新出现记「连接」，消失记「断开」
//     + 时长。5 秒一轮，5 秒内连上又断开的短连接看不到；UDP 是 conntrack
//     条目，断开 = 条目超时（通常空闲 30~180 秒后）。
//   - v1.8.9（三）起：nft 新连接 log（fanout-pc-<port>）逐条记「新连接」
//     （5 秒内的短连接也有），地区限制 drop 前的限速 log（fanout-pd-<port>）
//     记「丢弃-地区」，drop 计数器每分钟记「丢弃统计」，见 connlog_nft.go /
//     connlog_kernel.go。新连接 log 生效时 5 秒轮询不再重复记「连接」，
//     只记刚开启时的「在线」与「断开」。
//
// 存储：<user_manager>/connlog/node-<入站文件名>.log、port-<端口>.log，
// 拒绝类事件（节点 [拒绝]/[踢出]/[认证失败]/[握手失败]/[到期]/[超流量]，端口
// [丢弃-地区]/[丢弃统计]，后四种见 connlog_events.go）v1.9.1 起单独
// 存 node-<入站文件名>.deny.log / port-<端口>.deny.log，各自 1 MiB 上限，
// 不和正常连接记录混在一起、也不会被大量连接行挤掉；旧版单文件里的拒绝类
// 行在启动时一次性搬到 .deny.log（connLogSplitLegacy）。
// 开关存 <user_manager>/connlog.json（默认全关）。每份日志上限 1 MiB：
// 追加会超过时先把旧内容裁到只剩最新的约一半（按整行切）再追加，单个
// 节点/端口的日志文件任何时候都不超过 1 MiB，不另留 .1 轮转文件。
// 删节点时连同它的日志与开关一起删；关闭开关不删日志，可在弹窗里「清空」。

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// connLogMaxBytes 单个节点 / 端口日志上限（1 MiB）。
var connLogMaxBytes int64 = 1 << 20

// connLogPortInterval 端口连接轮询周期。
const connLogPortInterval = 5 * time.Second

// connLogMaxTracked 每类（节点 / 端口）最多同时跟踪的连接数，防内存无限涨。
// 超出的新连接不再跟踪也不记（打一次系统日志说明）。
var connLogMaxTracked = 50000

const (
	connLogReasonProvince = "省份限制：来源不在允许省份"
	connLogReasonIPLimit  = "设备连接数量超限：超出用户或节点的在线 IP 名额"
)

// ---- 开关 ----

type connLogSettings struct {
	Nodes map[string]bool `json:"nodes,omitempty"` // 入站文件名 → 开
	Ports map[string]bool `json:"ports,omitempty"` // 端口号字符串 → 开
}

var connLogSetMu sync.Mutex

func connLogDir() string {
	return filepath.Join(panelPaths().UserManagerDir, "connlog")
}

func connLogSettingsPath() string {
	return filepath.Join(panelPaths().UserManagerDir, "connlog.json")
}

func loadConnLogSettings() *connLogSettings {
	st := &connLogSettings{}
	if blob, err := os.ReadFile(connLogSettingsPath()); err == nil {
		_ = json.Unmarshal(blob, st)
	}
	if st.Nodes == nil {
		st.Nodes = map[string]bool{}
	}
	if st.Ports == nil {
		st.Ports = map[string]bool{}
	}
	return st
}

func saveConnLogSettings(st *connLogSettings) error {
	if err := os.MkdirAll(filepath.Dir(connLogSettingsPath()), 0700); err != nil {
		return err
	}
	return writeJSONFileAtomic(connLogSettingsPath(), st)
}

var connLogFileNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$`)

// connLogNodePath 节点日志路径（按入站文件名，文件名先校验，防路径穿越）。
func connLogNodePath(file string) (string, error) {
	file = strings.TrimSpace(file)
	if !connLogFileNameRe.MatchString(file) || strings.Contains(file, "..") {
		return "", fmt.Errorf("节点文件名无效")
	}
	stem := strings.TrimSuffix(file, ".json")
	if strings.HasSuffix(stem, ".deny") {
		// node-x.deny.log 是节点 x 的拒绝日志，不能让名为 x.deny 的节点撞上。
		return "", fmt.Errorf("节点文件名无效")
	}
	return filepath.Join(connLogDir(), "node-"+stem+".log"), nil
}

// connLogDenyPath 正常日志路径 → 对应的拒绝/丢弃日志路径（x.log → x.deny.log）。
func connLogDenyPath(path string) string {
	return strings.TrimSuffix(path, ".log") + ".deny.log"
}

func connLogPortPath(port int) string {
	return filepath.Join(connLogDir(), fmt.Sprintf("port-%d.log", port))
}

// ---- 写入（1 MiB 上限，O_APPEND，每文件一把锁） ----

var connLogFileLocks sync.Map // path → *sync.Mutex

func connLogLock(path string) *sync.Mutex {
	v, _ := connLogFileLocks.LoadOrStore(path, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// connLogAppend 追加若干行；追加后会超过上限时先把旧内容裁到最新的约一半
// （整行切），保证文件始终 ≤ connLogMaxBytes。
func connLogAppend(path string, lines []string) error {
	return connLogAppendIf(path, lines, nil)
}

// connLogAppendIf 同 connLogAppend；ok 非空时拿到文件锁后再问一次，返回
// false 就整批丢掉（后台队列用：入队后日志被清空 / 节点被删就不再写）。
func connLogAppendIf(path string, lines []string, ok func() bool) error {
	if len(lines) == 0 {
		return nil
	}
	data := []byte(strings.Join(lines, "\n") + "\n")
	half := connLogMaxBytes / 2
	if int64(len(data)) > half {
		// 单批就超过一半（极端情况）：只留这批最新的部分。
		cut := data[int64(len(data))-half:]
		if i := bytes.IndexByte(cut, '\n'); i >= 0 && i+1 < len(cut) {
			cut = cut[i+1:]
		}
		data = cut
	}
	mu := connLogLock(path)
	mu.Lock()
	defer mu.Unlock()
	if ok != nil && !ok() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	var size int64
	if fi, err := os.Stat(path); err == nil {
		size = fi.Size()
	}
	if size+int64(len(data)) > connLogMaxBytes {
		old, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		keep := half - int64(len(data))
		if keep < 0 {
			keep = 0
		}
		if int64(len(old)) > keep {
			old = old[int64(len(old))-keep:]
			if i := bytes.IndexByte(old, '\n'); i >= 0 {
				old = old[i+1:]
			} else {
				old = nil
			}
		}
		if err := writeFileAtomic(path, old, 0600); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// connLogSync 为 true 时同步写（单测用）；生产走后台写入协程，轮询线程
// 只把行丢进带缓冲的通道，盘慢/盘满都不拖住限制判定与踢人。
var connLogSync = false

type connLogWrite struct {
	path  string
	lines []string
	gen   uint64 // 生成这些行之前该文件的代数（connLogGen）
}

// 每个日志文件一个「代数」：清空、删节点、关开关时 +1。队列里在那之前
// 入队的行代数对不上，写入协程直接丢掉——否则清空/删节点之后，排队的
// 旧行会把文件重新建出来（删了的节点留下孤儿日志，清空的页又冒出旧行）。
var (
	connLogGenMu sync.Mutex
	connLogGens  = map[string]uint64{}
)

func connLogGen(path string) uint64 {
	connLogGenMu.Lock()
	defer connLogGenMu.Unlock()
	return connLogGens[path]
}

// connLogBumpGenLocked 代数 +1；调用方持有该文件的 connLogLock，保证和
// 正在进行的追加互斥（要么写完再清，要么清完后那批被丢）。
func connLogBumpGenLocked(path string) {
	connLogGenMu.Lock()
	connLogGens[path]++
	connLogGenMu.Unlock()
}

// connLogBumpGen 拿文件锁后代数 +1（关开关时用，不删文件）。
func connLogBumpGen(path string) {
	mu := connLogLock(path)
	mu.Lock()
	connLogBumpGenLocked(path)
	mu.Unlock()
}

// connLogTargetLive 日志文件对应的节点 / 端口现在还该不该写：开关还开着，
// 节点的入站文件还在。认不出的路径（不是 node-*/port-*）照写。
func connLogTargetLive(path string) bool {
	base := strings.TrimSuffix(filepath.Base(path), ".log")
	base = strings.TrimSuffix(base, ".deny")
	st := loadConnLogSettings()
	switch {
	case strings.HasPrefix(base, "node-"):
		file := strings.TrimPrefix(base, "node-") + ".json"
		if !st.Nodes[file] {
			return false
		}
		return pathExists(filepath.Join(panelPaths().ConfDir, file))
	case strings.HasPrefix(base, "port-"):
		return st.Ports[strings.TrimPrefix(base, "port-")]
	}
	return true
}

// connLogWriteQueued 写入协程处理一批：开关已关 / 节点已删 / 入队后被清空
// 过（代数变了）的整批丢掉。
func connLogWriteQueued(w connLogWrite) error {
	if !connLogTargetLive(w.path) {
		return nil
	}
	return connLogAppendIf(w.path, w.lines, func() bool { return connLogGen(w.path) == w.gen })
}

var (
	connLogWriterOnce sync.Once
	connLogWriteCh    chan connLogWrite
	connLogErrAt      time.Time
	connLogErrMu      sync.Mutex
)

func connLogNoteErr(err error) {
	if err == nil {
		return
	}
	connLogErrMu.Lock()
	defer connLogErrMu.Unlock()
	if time.Since(connLogErrAt) < time.Minute {
		return
	}
	connLogErrAt = time.Now()
	log.Printf("连接日志写入失败（不影响限制判定）: %v", err)
}

// connLogEmitStamp 生成一批日志行之前取到的各文件代数（正常日志 + .deny.log）。
type connLogEmitStamp struct {
	normal uint64
	deny   uint64
}

// connLogStamp 取一份日志（path 与其 .deny.log）当前的代数，要在生成行之前调。
func connLogStamp(path string) connLogEmitStamp {
	return connLogEmitStamp{normal: connLogGen(path), deny: connLogGen(connLogDenyPath(path))}
}

// connLogEmit 追加若干行：拒绝类行（connLogIsDeny）自动分到 .deny.log，
// 其余进正常日志，两份各自裁剪、互不挤占。代数在调用这一刻取。
func connLogEmit(path string, lines []string) {
	connLogEmitStamped(path, lines, connLogStamp(path))
}

// connLogEmitStamped 同 connLogEmit，但用调用方在生成行之前取的代数
// （connLogStamp）：生成到入队之间若日志被清空/关闭/删节点（代数+1），
// 整批丢弃，不会把清空前的旧行写进刚清空（重建）的文件。
func connLogEmitStamped(path string, lines []string, stamp connLogEmitStamp) {
	normal, deny := connLogSplitLines(lines)
	connLogEmitRaw(path, normal, stamp.normal)
	connLogEmitRaw(connLogDenyPath(path), deny, stamp.deny)
}

func connLogEmitRaw(path string, lines []string, gen uint64) {
	if len(lines) == 0 {
		return
	}
	if connLogSync {
		connLogNoteErr(connLogAppendIf(path, lines, func() bool { return connLogGen(path) == gen }))
		return
	}
	connLogWriterOnce.Do(func() {
		connLogWriteCh = make(chan connLogWrite, 256)
		go func() {
			for w := range connLogWriteCh {
				connLogNoteErr(connLogWriteQueued(w))
			}
		}()
	})
	select {
	case connLogWriteCh <- connLogWrite{path: path, lines: lines, gen: gen}:
	default:
		connLogNoteErr(fmt.Errorf("写入队列已满，丢弃 %d 行", len(lines)))
	}
}

// ---- 读取 ----

// connLogDenyTags 写进 .deny.log（「拒绝/丢弃」页）的行标签。
var connLogDenyTags = map[string]bool{"[拒绝]": true, "[踢出]": true, "[丢弃-地区]": true, "[丢弃统计]": true,
	"[认证失败]": true, "[握手失败]": true, "[到期]": true, "[超流量]": true}

// connLogLineTag 行里第一个 [..] 标签（时间戳之后那个），没有返回 ""。
// 只看第一个标签：描述里碰巧出现的 "[拒绝]" 之类不会误判。
func connLogLineTag(l string) string {
	i := strings.IndexByte(l, '[')
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(l[i:], ']')
	if j < 0 {
		return ""
	}
	return l[i : i+j+1]
}

func connLogIsDeny(l string) bool {
	return connLogDenyTags[connLogLineTag(l)]
}

// connLogSplitLines 按标签把行分成 正常 / 拒绝类，各自保持原顺序。
func connLogSplitLines(lines []string) (normal, deny []string) {
	for _, l := range lines {
		if connLogIsDeny(l) {
			deny = append(deny, l)
		} else {
			normal = append(normal, l)
		}
	}
	return normal, deny
}

// connLogSplitLegacy 启动时一次性迁移：v1.9.1 之前拒绝类行和连接行写在同一个
// 文件里。某份正常日志里有拒绝类行、且对应 .deny.log 还不存在时，把这些行
// （保持顺序）搬进 .deny.log，正常日志只留其余行。.deny.log 已存在就不动
// （说明迁过了，或新版本已经在写），保证只迁一次、不重复。
func connLogSplitLegacy() {
	entries, err := os.ReadDir(connLogDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".log") || strings.HasSuffix(name, ".deny.log") ||
			!(strings.HasPrefix(name, "node-") || strings.HasPrefix(name, "port-")) {
			continue
		}
		if err := connLogSplitLegacyFile(filepath.Join(connLogDir(), name)); err != nil {
			log.Printf("连接日志拆分拒绝记录失败 %s: %v", name, err)
		}
	}
}

func connLogSplitLegacyFile(path string) error {
	denyPath := connLogDenyPath(path)
	mu := connLogLock(path)
	mu.Lock()
	defer mu.Unlock()
	dmu := connLogLock(denyPath)
	dmu.Lock()
	defer dmu.Unlock()
	if _, err := os.Stat(denyPath); err == nil || !os.IsNotExist(err) {
		return nil
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	text := strings.TrimRight(string(blob), "\n")
	if text == "" {
		return nil
	}
	normal, deny := connLogSplitLines(strings.Split(text, "\n"))
	if len(deny) == 0 {
		return nil
	}
	if err := writeFileAtomic(denyPath, []byte(strings.Join(deny, "\n")+"\n"), 0600); err != nil {
		return err
	}
	var rest []byte
	if len(normal) > 0 {
		rest = []byte(strings.Join(normal, "\n") + "\n")
	}
	return writeFileAtomic(path, rest, 0600)
}

// connLogTail 读最新 n 行（新的在前），ip 非空时只留包含它的行。
func connLogTail(path string, n int, ip string) (lines []string, size int64, err error) {
	mu := connLogLock(path)
	mu.Lock()
	blob, err := os.ReadFile(path)
	mu.Unlock()
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, 0, nil
		}
		return nil, 0, err
	}
	size = int64(len(blob))
	match := connLogIPMatcher(ip)
	all := strings.Split(strings.TrimRight(string(blob), "\n"), "\n")
	out := make([]string, 0, n)
	for i := len(all) - 1; i >= 0 && len(out) < n; i-- {
		l := all[i]
		if l == "" || (match != nil && !match(l)) {
			continue
		}
		out = append(out, l)
	}
	return out, size, nil
}

// connLogSrcAddr 把一个来源写法（1.2.3.4 / 1.2.3.4:5 / [2001:db8::1]:5 /
// 2001:db8::1）拆成 IP 字符串与端口（没有端口为 ""）。不是 IP 返回 ok=false。
func connLogSrcAddr(s string) (ip netip.Addr, port string, ok bool) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), strconv.Itoa(int(ap.Port())), true
	}
	if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")); err == nil {
		return a.Unmap(), "", true
	}
	return netip.Addr{}, "", false
}

// connLogLineSources 一行里的来源地址：每个「来源 」后面到「（」/空格/行尾
// 为止的那段，「断开来源 a、b」这种按「、」拆开。只认这些位置，目标地址、
// 出站、内核原文里的 IP 不算来源。
func connLogLineSources(line string) []string {
	var out []string
	rest := line
	for {
		i := strings.Index(rest, "来源 ")
		if i < 0 {
			return out
		}
		rest = rest[i+len("来源 "):]
		seg := rest
		if j := strings.IndexAny(seg, " （(\t"); j >= 0 {
			seg = seg[:j]
		}
		for _, p := range strings.Split(seg, "、") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	}
}

// connLogIPMatcher 按 IP 过滤：只看行里的来源 IP（connLogLineSources），
// 整体比较，不再是子串（以前 1.2.3.4 会匹配到 11.2.3.45）。
//   - 过滤词是完整 IP（IPv4 / IPv6，可带 [] ）：来源 IP 相等才算；
//   - 带端口（1.2.3.4:5678 / [v6]:5678）：IP 与端口都相等；
//   - 不完整（如 1.2.3. / 2001:db8:）：来源 IP 字符串以它开头才算。
//
// 过滤词为空返回 nil（不过滤）。
func connLogIPMatcher(filter string) func(string) bool {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return nil
	}
	if want, wantPort, ok := connLogSrcAddr(filter); ok {
		return func(line string) bool {
			for _, src := range connLogLineSources(line) {
				if a, p, ok := connLogSrcAddr(src); ok && a == want && (wantPort == "" || p == wantPort) {
					return true
				}
			}
			return false
		}
	}
	prefix := strings.ToLower(strings.TrimPrefix(filter, "["))
	return func(line string) bool {
		for _, src := range connLogLineSources(line) {
			if a, _, ok := connLogSrcAddr(src); ok && strings.HasPrefix(strings.ToLower(a.String()), prefix) {
				return true
			}
		}
		return false
	}
}

// ---- 公共格式 ----

func connLogTime(t time.Time) string {
	return t.In(connLogLoc).Format("2006-01-02 15:04:05") // 北京时间，不随服务器时区
}

// connLogPlace 来源地：只查离线库，不发在线请求。
func connLogPlace(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "未知"
	}
	a = a.Unmap()
	if skipProvinceCheck(a) {
		return "内网/回环"
	}
	if country, prov, ok := lookupProvinceOffline(a); ok {
		if country == "FOREIGN" {
			return "境外"
		}
		if prov != "" {
			return prov
		}
		return "中国"
	}
	if db := provinceDBCurrent(); db == nil || !db.loaded {
		return "无离线库"
	}
	return "离线库未命中"
}

func connLogAddr(ip, port string) string {
	if ip == "" {
		return "?"
	}
	if port == "" {
		return ip
	}
	return net.JoinHostPort(ip, port)
}

func connLogBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.2fGB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.2fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1fKB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%dB", n)
}

func connLogDur(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	h := int(d / time.Hour)
	m := int(d % time.Hour / time.Minute)
	s := int(d % time.Minute / time.Second)
	if h > 0 {
		return fmt.Sprintf("%d时%d分%d秒", h, m, s)
	}
	if m > 0 {
		return fmt.Sprintf("%d分%d秒", m, s)
	}
	return fmt.Sprintf("%d秒", s)
}

// ---- 节点日志 ----

// connLogEnabledNodeTags 开了日志的节点：入站 tag → 入站文件名。没开任何
// 节点日志时返回 nil（只读一个小 json，不扫配置目录）。
func connLogEnabledNodeTags() map[string]string {
	st := loadConnLogSettings()
	if len(st.Nodes) == 0 {
		return nil
	}
	var out map[string]string
	for _, a := range scanAdopted(panelPaths().ConfDir) {
		if st.Nodes[a.File] && a.Tag != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[a.Tag] = a.File
		}
	}
	return out
}

type connLogNodeConn struct {
	tag, file string
	src       string
	start     time.Time
	up, down  int64
	kicked    bool
}

var connLogNodeState struct {
	sync.Mutex
	seen     map[string]*connLogNodeConn
	tags     map[string]bool // 上一轮开着日志的 tag
	overflow bool
}

func connLogNodeReset() {
	connLogNodeState.Lock()
	connLogNodeState.seen = nil
	connLogNodeState.tags = nil
	connLogNodeState.overflow = false
	connLogNodeState.Unlock()
}

// connLogNodeDescribe 一条连接的固定描述：来源、来源地、用户、协议、目标、出站。
func connLogNodeDescribe(c clashConn) string {
	var b strings.Builder
	b.WriteString("来源 ")
	b.WriteString(connLogAddr(c.SourceIP, c.SrcPort))
	b.WriteString("（" + connLogPlace(c.SourceIP) + "）")
	if c.User != "" {
		b.WriteString(" 用户 " + c.User)
	}
	if c.Network != "" {
		b.WriteString(" " + strings.ToUpper(c.Network))
	}
	if c.Dest != "" {
		b.WriteString(" → " + c.Dest)
	}
	if len(c.Chains) > 0 {
		// clash_api 的 chains 是从最终出站到第一跳倒序，反过来更好读。
		ch := make([]string, len(c.Chains))
		for i := range c.Chains {
			ch[i] = c.Chains[len(c.Chains)-1-i]
		}
		b.WriteString(" 出站 " + strings.Join(ch, " → "))
	}
	return b.String()
}

// connLogNodeLines 一轮对比，返回 入站文件名 → 要追加的行。纯内存操作，
// 方便单测；写盘在 connLogNodeObserve。
func connLogNodeLines(conns []clashConn, tagFile map[string]string, reasons map[string]string, now time.Time) map[string][]string {
	st := &connLogNodeState
	st.Lock()
	defer st.Unlock()
	if len(tagFile) == 0 {
		st.seen, st.tags, st.overflow = nil, nil, false
		return nil
	}
	if st.seen == nil {
		st.seen = map[string]*connLogNodeConn{}
	}
	out := map[string][]string{}
	ts := connLogTime(now)
	cur := map[string]bool{}
	for _, c := range conns {
		file := tagFile[c.Node]
		if file == "" || c.ID == "" {
			continue
		}
		cur[c.ID] = true
		connLogNoteUserIP(c.User, c.Node, c.SourceIP, now) // 到期/超流量行补来源 IP 用
		e := st.seen[c.ID]
		if e == nil {
			if len(st.seen) >= connLogMaxTracked {
				if !st.overflow {
					st.overflow = true
					log.Printf("连接日志：同时跟踪的连接超过 %d 条，新连接暂不记录", connLogMaxTracked)
				}
				continue
			}
			desc := connLogNodeDescribe(c)
			e = &connLogNodeConn{tag: c.Node, file: file, src: desc, start: c.Start, up: c.Upload, down: c.Download}
			if e.start.IsZero() {
				e.start = now
			}
			st.seen[c.ID] = e
			// 来源是 CF 边缘 / 非隧道节点回环：真实 IP 没还原，行尾明说
			// （只加在 [在线] / [连接] 行，断开行沿用描述不重复）。
			hint := connLogSourceHint(c.SourceIP, file, now)
			if !st.tags[c.Node] {
				// 刚开启记录 / 面板重启后第一轮：已经在线的连接，不冒充新连接。
				out[file] = append(out[file], ts+" [在线] "+desc+" 开始于 "+connLogTime(e.start)+hint)
			} else {
				out[file] = append(out[file], ts+" [连接] "+desc+hint)
			}
		} else {
			e.up, e.down = c.Upload, c.Download
		}
		if r := reasons[c.ID]; r != "" && !e.kicked {
			e.kicked = true
			out[file] = append(out[file], ts+" [踢出] "+e.src+" 原因："+r)
		}
	}
	for id, e := range st.seen {
		if cur[id] {
			continue
		}
		delete(st.seen, id)
		if tagFile[e.tag] != e.file {
			continue // 这个节点关了日志 / 换了文件：不再记
		}
		note := ""
		if e.kicked {
			note = "（被面板断开）"
		}
		out[e.file] = append(out[e.file], ts+" [断开] "+e.src+" 时长 "+connLogDur(now.Sub(e.start))+
			" ↑"+connLogBytes(e.up)+" ↓"+connLogBytes(e.down)+"（字节为最后一次轮询值）"+note)
	}
	if len(st.seen) < connLogMaxTracked {
		st.overflow = false
	}
	tags := map[string]bool{}
	for t := range tagFile {
		tags[t] = true
	}
	st.tags = tags
	return out
}

// connLogNodeObserve 一轮节点日志：对比 + 交给后台写盘。
func connLogNodeObserve(conns []clashConn, tagFile map[string]string, reasons map[string]string, now time.Time) {
	// 先取代数再生成行：生成到入队之间被清空/关闭，写盘时会整批丢弃。
	stamps := map[string]connLogEmitStamp{}
	for _, f := range tagFile {
		if _, ok := stamps[f]; ok {
			continue
		}
		if path, err := connLogNodePath(f); err == nil {
			stamps[f] = connLogStamp(path)
		}
	}
	byFile := connLogNodeLines(conns, tagFile, reasons, now)
	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		path, err := connLogNodePath(f)
		if err != nil {
			continue
		}
		connLogEmitStamped(path, byFile[f], stamps[f])
	}
}

// connLogNodeKicked 面板通过 Clash API 成功断开连接（DELETE /connections/<id>
// 成功）后调：给这些连接对应的节点日志记 [踢出] 行，并把已跟踪条目标成
// 「被面板断开」（下一轮的 [断开] 行才注明）。只传成功断开的 id：DELETE 失败
// 不假记已踢。
func connLogNodeKicked(tagFile map[string]string, reasons map[string]string, ids []string, now time.Time) {
	if len(tagFile) == 0 || len(ids) == 0 {
		return
	}
	st := &connLogNodeState
	st.Lock()
	ts := connLogTime(now)
	byFile := map[string][]string{}
	for _, id := range ids {
		r := reasons[id]
		if r == "" {
			continue
		}
		e := st.seen[id]
		if e == nil || e.kicked || tagFile[e.tag] != e.file {
			continue
		}
		e.kicked = true
		byFile[e.file] = append(byFile[e.file], ts+" [踢出] "+e.src+" 原因："+r)
	}
	st.Unlock()
	files := make([]string, 0, len(byFile))
	for f := range byFile {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		path, err := connLogNodePath(f)
		if err != nil {
			continue
		}
		connLogEmit(path, byFile[f])
	}
}

// ---- 端口日志 ----

var (
	connLogProcTCP       = "/proc/net/tcp"
	connLogProcTCP6      = "/proc/net/tcp6"
	connLogProcConntrack = "/proc/net/nf_conntrack"
)

type portConn struct {
	proto string // tcp / udp
	ip    string
	sport string
	port  int  // 本机端口
	v6    bool // tcp 连接来自 /proc/net/tcp6
}

func (c portConn) key() string {
	return c.proto + "|" + c.ip + "|" + c.sport + "|" + strconv.Itoa(c.port)
}

// parseProcNetTCP 解析 /proc/net/tcp(6)：只要 ESTABLISHED（01）、本机端口在 ports 里的。
func parseProcNetTCP(blob []byte, v6 bool, ports map[int]bool) []portConn {
	var out []portConn
	sc := bufio.NewScanner(bytes.NewReader(blob))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "01" {
			continue
		}
		_, lport, ok := parseProcAddr(f[1], v6)
		if !ok || !ports[lport] {
			continue
		}
		rip, rport, ok := parseProcAddr(f[2], v6)
		if !ok {
			continue
		}
		out = append(out, portConn{proto: "tcp", ip: rip, sport: strconv.Itoa(rport), port: lport, v6: v6})
	}
	return out
}

// parseProcAddr "0100007F:1F90" → 127.0.0.1, 8080。地址按 32 位字小端存。
func parseProcAddr(s string, v6 bool) (string, int, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	raw, err := hex.DecodeString(s[:i])
	if err != nil {
		return "", 0, false
	}
	p, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return "", 0, false
	}
	if (!v6 && len(raw) != 4) || (v6 && len(raw) != 16) {
		return "", 0, false
	}
	for w := 0; w+4 <= len(raw); w += 4 {
		raw[w], raw[w+1], raw[w+2], raw[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	a, ok := netip.AddrFromSlice(raw)
	if !ok {
		return "", 0, false
	}
	return a.Unmap().String(), int(p), true
}

// parseConntrackUDP 解析 nf_conntrack 里的 UDP 条目：原始方向 dport 在 ports 里的。
func parseConntrackUDP(blob []byte, ports map[int]bool) []portConn {
	var out []portConn
	sc := bufio.NewScanner(bytes.NewReader(blob))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[2] != "udp" {
			continue
		}
		var src, sport, dport string
		for _, kv := range f[3:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			switch k {
			case "src":
				if src == "" {
					src = v
				}
			case "sport":
				if sport == "" {
					sport = v
				}
			case "dport":
				if dport == "" {
					dport = v
				}
			}
			if src != "" && sport != "" && dport != "" {
				break
			}
		}
		p, err := strconv.Atoi(dport)
		if err != nil || !ports[p] || src == "" {
			continue
		}
		if a, err := netip.ParseAddr(src); err == nil {
			src = a.Unmap().String()
		}
		out = append(out, portConn{proto: "udp", ip: src, sport: sport, port: p})
	}
	return out
}

type portConnSeen struct {
	c     portConn
	start time.Time
}

var connLogPortState struct {
	sync.Mutex
	seen     map[string]*portConnSeen
	ports    map[int]bool
	udpOK    bool
	overflow bool
}

// connLogEnabledPorts 开了日志的端口。
func connLogEnabledPorts() map[int]bool {
	st := loadConnLogSettings()
	var out map[int]bool
	for ps, on := range st.Ports {
		if !on {
			continue
		}
		if p, err := strconv.Atoi(ps); err == nil && validPort(p) {
			if out == nil {
				out = map[int]bool{}
			}
			out[p] = true
		}
	}
	return out
}

// connLogPortUDPSupported conntrack 表能不能读（UDP 能不能记）。
func connLogPortUDPSupported() bool {
	f, err := os.Open(connLogProcConntrack)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// portConnReadOK 端口日志这一轮哪些来源读到了：tcp4=/proc/net/tcp、
// tcp6=/proc/net/tcp6、udp=/proc/net/nf_conntrack。没读到的来源不把已跟踪
// 连接误标成断开（read 失败时 conns 里缺了那一类，不是真断开）。
type portConnReadOK struct {
	tcp4, tcp6, udp bool
}

// connLogPortLines 一轮端口对比，返回 端口 → 行。
// quietNew：nft 新连接日志在生效（内核逐条记「新连接」，连 5 秒内的短连接
// 都有），这里不再重复记「连接」，只跟踪起来记「断开」与时长。
func connLogPortLines(conns []portConn, ports map[int]bool, ok portConnReadOK, quietNew bool, now time.Time) map[int][]string {
	st := &connLogPortState
	st.Lock()
	defer st.Unlock()
	if len(ports) == 0 {
		st.seen, st.ports, st.overflow = nil, nil, false
		return nil
	}
	if st.seen == nil {
		st.seen = map[string]*portConnSeen{}
	}
	ts := connLogTime(now)
	out := map[int][]string{}
	cur := map[string]bool{}
	for _, c := range conns {
		if !ports[c.port] {
			continue
		}
		k := c.key()
		if cur[k] {
			continue
		}
		cur[k] = true
		if st.seen[k] != nil {
			continue
		}
		if len(st.seen) >= connLogMaxTracked {
			if !st.overflow {
				st.overflow = true
				log.Printf("端口连接日志：同时跟踪的连接超过 %d 条，新连接暂不记录", connLogMaxTracked)
			}
			continue
		}
		st.seen[k] = &portConnSeen{c: c, start: now}
		kind := "[连接]"
		if !st.ports[c.port] {
			kind = "[在线]" // 刚开启记录 / 面板重启后第一轮已经在的连接
		} else if quietNew {
			continue
		}
		out[c.port] = append(out[c.port], ts+" "+kind+" "+strings.ToUpper(c.proto)+" 来源 "+
			connLogAddr(c.ip, c.sport)+"（"+connLogPlace(c.ip)+"）")
	}
	for k, e := range st.seen {
		if cur[k] {
			continue
		}
		// 这一轮读不到对应 /proc 文件时不把该协议的连接当成全断开。
		if e.c.proto == "udp" && !ok.udp {
			continue
		}
		if e.c.proto == "tcp" {
			if e.c.v6 && !ok.tcp6 {
				continue
			}
			if !e.c.v6 && !ok.tcp4 {
				continue
			}
		}
		delete(st.seen, k)
		if !ports[e.c.port] {
			continue
		}
		extra := ""
		if e.c.proto == "udp" {
			extra = "（conntrack 条目超时）"
		}
		out[e.c.port] = append(out[e.c.port], ts+" [断开] "+strings.ToUpper(e.c.proto)+" 来源 "+
			connLogAddr(e.c.ip, e.c.sport)+"（"+connLogPlace(e.c.ip)+"） 时长约 "+connLogDur(now.Sub(e.start))+extra)
	}
	if len(st.seen) < connLogMaxTracked {
		st.overflow = false
	}
	st.ports = ports
	st.udpOK = ok.udp
	return out
}

// pollPortConnLogs 端口日志一轮：没开任何端口日志时只读一次开关文件。
func pollPortConnLogs(now time.Time) {
	ports := connLogEnabledPorts()
	connLogPortKernelSync(ports)
	if len(ports) == 0 {
		connLogPortLines(nil, nil, portConnReadOK{}, false, now)
		return
	}
	// 先取代数再生成行：生成到入队之间被清空/关闭，写盘时丢弃旧行。
	stamps := map[int]connLogEmitStamp{}
	for p := range ports {
		stamps[p] = connLogStamp(connLogPortPath(p))
	}
	var conns []portConn
	var ok portConnReadOK
	if blob, err := os.ReadFile(connLogProcTCP); err == nil {
		ok.tcp4 = true
		conns = append(conns, parseProcNetTCP(blob, false, ports)...)
	}
	if blob, err := os.ReadFile(connLogProcTCP6); err == nil {
		ok.tcp6 = true
		conns = append(conns, parseProcNetTCP(blob, true, ports)...)
	}
	if blob, err := os.ReadFile(connLogProcConntrack); err == nil {
		ok.udp = true
		conns = append(conns, parseConntrackUDP(blob, ports)...)
	}
	byPort := connLogPortLines(conns, ports, ok, connLogPortNftActive(), now)
	keys := make([]int, 0, len(byPort))
	for p := range byPort {
		keys = append(keys, p)
	}
	sort.Ints(keys)
	for _, p := range keys {
		connLogEmitStamped(connLogPortPath(p), byPort[p], stamps[p])
	}
}

// ---- 开关 / 清空 / 删节点 ----

// setNodeConnLog 开/关节点连接日志。开启需要 clash_api（没开会补开）。
func setNodeConnLog(file string, on bool) error {
	path, err := connLogNodePath(file)
	if err != nil {
		return err
	}
	if on {
		if _, _, err := loadNode(file); err != nil {
			return err
		}
		if err := ensureClashAPI(); err != nil {
			return fmt.Errorf("开启连接日志需要 sing-box clash_api，补开失败：%v", err)
		}
	}
	connLogSetMu.Lock()
	st := loadConnLogSettings()
	if on {
		st.Nodes[file] = true
	} else {
		delete(st.Nodes, file)
	}
	err = saveConnLogSettings(st)
	connLogSetMu.Unlock()
	if err != nil {
		return err
	}
	if !on {
		// 关了：队列里还没写的旧行作废（写入协程也会再查开关）。
		connLogBumpGen(path)
		connLogBumpGen(connLogDenyPath(path))
	}
	// 内核拒绝跟随按新开关立即启停（不等下一轮 3 秒轮询）。
	connLogNodeKernelSync(connLogEnabledNodeTags())
	msg := "关闭记录"
	lines := []string{}
	if on {
		msg = "开启记录"
		if w := singboxLogLevelWarn(readSingboxLogConf(panelPaths().ConfDir)); w != "" {
			lines = append(lines, connLogTime(time.Now())+" [提示] "+w)
		}
	}
	lines = append([]string{connLogTime(time.Now()) + " [" + msg + "]"}, lines...)
	connLogNoteErr(connLogAppend(path, lines))
	return nil
}

// setPortConnLog 开/关端口连接日志（开启只允许已放行端口）。开关存好后
// 对账 nft：新连接 log 链加/删该端口；有地区限制时重建 drop 规则（加/去掉
// 限速 log 与 counter）。nft 不可用或提交失败不算开关失败（5 秒轮询照样
// 记 TCP/UDP 连接断开），作为 warning 返回给界面明说。
func setPortConnLog(port int, on bool) (string, error) {
	if !validPort(port) {
		return "", fmt.Errorf("端口无效: %d", port)
	}
	if on && !portHasAcceptRule(port) {
		return "", fmt.Errorf("端口 %d 还没放行：只能给已放行端口开连接日志", port)
	}
	connLogSetMu.Lock()
	st := loadConnLogSettings()
	if on {
		st.Ports[strconv.Itoa(port)] = true
	} else {
		delete(st.Ports, strconv.Itoa(port))
	}
	err := saveConnLogSettings(st)
	connLogSetMu.Unlock()
	if err != nil {
		return "", err
	}
	if !on {
		connLogBumpGen(connLogPortPath(port))
		connLogBumpGen(connLogDenyPath(connLogPortPath(port)))
	}
	var warns []string
	if !haveCmd("nft") {
		if on {
			warns = append(warns, "本机没有 nft 命令：新连接与地区丢弃记不了，只靠 5 秒轮询记 TCP/UDP 连接与断开")
		}
	} else {
		if err := reconcileConnLogNft(); err != nil {
			warns = append(warns, "新连接日志规则："+err.Error())
		}
		if err := applyPortProvLogToggle(port); err != nil {
			warns = append(warns, "地区丢弃日志规则："+err.Error())
		}
	}
	connLogPortKernelSync(connLogEnabledPorts())
	// nginx 403 拒绝日志：开关变了重建 nginx 层判定配置（开了给该端口注入
	// access_log ... if=，关了摘掉）。
	if nginxInstalled() {
		if err := syncNginxProvince(); err != nil {
			warns = append(warns, "nginx 403 拒绝日志："+err.Error())
		}
	}
	msg := "关闭记录"
	if on {
		msg = "开启记录"
		if !connLogPortUDPSupported() {
			msg += "（本机读不到 /proc/net/nf_conntrack，断开只记 TCP）"
		}
	}
	lines := []string{connLogTime(time.Now()) + " [" + msg + "]"}
	for _, w := range warns {
		lines = append(lines, connLogTime(time.Now())+" [提示] "+w)
	}
	connLogNoteErr(connLogAppend(connLogPortPath(port), lines))
	return strings.Join(warns, "；"), nil
}

// cleanupPortConnLogIfClosed 端口已经没有任何放行协议时，清掉它的端口
// 连接日志开关、nft log 规则与内核日志读取器。关闭端口放行 / 改节点端口 /
// 删节点时调用（与 cleanupPortProvincesIfClosed 同处）。旧日志文件保留
// （与手动关闭记录同口径），只清开关与规则。端口还有任意协议放行时不动。
func cleanupPortConnLogIfClosed(port int) error {
	if port <= 0 || !haveCmd("nft") || portHasAcceptRule(port) {
		return nil
	}
	connLogSetMu.Lock()
	st := loadConnLogSettings()
	on := st.Ports[strconv.Itoa(port)]
	if on {
		delete(st.Ports, strconv.Itoa(port))
	}
	err := saveConnLogSettings(st)
	connLogSetMu.Unlock()
	if err != nil {
		return err
	}
	if on {
		// 队列里还没写的旧行作废。
		connLogBumpGen(connLogPortPath(port))
		connLogBumpGen(connLogDenyPath(connLogPortPath(port)))
	}
	var firstErr error
	if haveCmd("nft") {
		// 不管开关原来开没开都对账一次：可能有以前提交失败留下的孤儿规则要清。
		if err := reconcileConnLogNft(); err != nil {
			firstErr = err
		}
		if err := applyPortProvLogToggle(port); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	connLogPortKernelSync(connLogEnabledPorts())
	if nginxInstalled() {
		if err := syncNginxProvince(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// connLogMinuteReconcile 分钟对账：有端口开着连接日志，或内核里还留着孤儿
// fanout_connlog_input 链（关掉最后一个端口时 nft 提交失败），就重建/清理。
func connLogMinuteReconcile(now time.Time) {
	if len(connLogEnabledPorts()) == 0 && !connLogNftChainExists() {
		return
	}
	if !haveCmd("nft") {
		return
	}
	if err := reconcileConnLogNft(); err != nil {
		log.Printf("端口连接日志 nft 规则对账失败: %v", err)
	}
	connLogPortDropStats(now)
}

func clearConnLog(path string) error {
	mu := connLogLock(path)
	mu.Lock()
	defer mu.Unlock()
	// 先 +1 代数：清空前入队、还没写的行作废，不会把文件重新建出来。
	connLogBumpGenLocked(path)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// purgeNodeConnLog 删节点时调：开关与日志文件一起删，同名重建不继承。
func purgeNodeConnLog(file string) {
	connLogSetMu.Lock()
	st := loadConnLogSettings()
	if st.Nodes[file] {
		delete(st.Nodes, file)
		_ = saveConnLogSettings(st)
	}
	connLogSetMu.Unlock()
	if path, err := connLogNodePath(file); err == nil {
		_ = clearConnLog(path)
		_ = clearConnLog(connLogDenyPath(path))
	}
}

// ---- HTTP ----

// connLogView 规范化「哪一页」：conn（默认，连接记录）/ deny（拒绝/丢弃）。
// 兼容旧参数 only=deny（v1.8.9 的「只看拒绝/丢弃」）。
func connLogView(view, only string) (string, error) {
	switch strings.TrimSpace(view) {
	case "", "conn":
		if strings.TrimSpace(view) == "" && only == "deny" {
			return "deny", nil
		}
		return "conn", nil
	case "deny":
		return "deny", nil
	}
	return "", fmt.Errorf("view 只能是 conn 或 deny")
}

// connLogTargetView 同 connLogTarget，view=deny 时换成 .deny.log。
func connLogTargetView(kind, file string, port int, view string) (string, bool, error) {
	path, enabled, err := connLogTarget(kind, file, port)
	if err == nil && view == "deny" {
		path = connLogDenyPath(path)
	}
	return path, enabled, err
}

// connLogTarget 解析请求里的 kind + file/port，返回（正常）日志路径与开关状态。
func connLogTarget(kind, file string, port int) (path string, enabled bool, err error) {
	st := loadConnLogSettings()
	switch kind {
	case "node":
		path, err = connLogNodePath(file)
		if err != nil {
			return "", false, err
		}
		return path, st.Nodes[strings.TrimSpace(file)], nil
	case "port":
		if !validPort(port) {
			return "", false, fmt.Errorf("端口无效: %d", port)
		}
		return connLogPortPath(port), st.Ports[strconv.Itoa(port)], nil
	}
	return "", false, fmt.Errorf("kind 只能是 node 或 port")
}

// apiConnLog GET /api/connlog?kind=node&file=…|kind=port&port=…&view=conn|deny&n=300&ip=…
// 返回该页（连接 / 拒绝丢弃）最新 n 行（新的在前）、开关状态、文件大小与上限。
// 旧参数 only=deny 等同 view=deny。
func apiConnLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	q := r.URL.Query()
	kind := q.Get("kind")
	port, _ := strconv.Atoi(q.Get("port"))
	view, err := connLogView(q.Get("view"), q.Get("only"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	path, enabled, err := connLogTargetView(kind, q.Get("file"), port, view)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	n, _ := strconv.Atoi(q.Get("n"))
	if n <= 0 || n > 2000 {
		n = 300
	}
	lines, size, err := connLogTail(path, n, q.Get("ip"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "读日志失败：" + err.Error()})
		return
	}
	out := map[string]any{"ok": true, "enabled": enabled, "view": view, "lines": lines, "size": size, "max": connLogMaxBytes}
	if kind == "port" {
		out["udp_supported"] = connLogPortUDPSupported()
		out["kernel"] = connLogPortKernelStatus(port)
	} else {
		ks := connLogNodeKernelStatus()
		if note := connLogNodeAuthNote(strings.TrimSpace(q.Get("file"))); note != "" {
			ks["auth_note"] = note
		}
		out["kernel"] = ks
	}
	writeJSON(w, http.StatusOK, out)
}

// apiConnLogToggle POST {kind, file|port, enabled}
func apiConnLogToggle(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	var in struct {
		Kind    string `json:"kind"`
		File    string `json:"file"`
		Port    int    `json:"port"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	var err error
	target, warning := "", ""
	switch in.Kind {
	case "node":
		target = "节点 " + in.File
		err = setNodeConnLog(in.File, in.Enabled)
		if err == nil && in.Enabled {
			warning, _ = connLogNodeKernelStatus()["warn"].(string)
		}
	case "port":
		target = fmt.Sprintf("端口 %d", in.Port)
		warning, err = setPortConnLog(in.Port, in.Enabled)
	default:
		err = fmt.Errorf("kind 只能是 node 或 port")
	}
	act := "关闭连接日志"
	if in.Enabled {
		act = "开启连接日志"
	}
	recordOp(act, target, err)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	resp := map[string]any{"ok": true, "enabled": in.Enabled}
	if warning != "" {
		resp["warning"] = warning
	}
	writeJSON(w, http.StatusOK, resp)
}

// apiConnLogClear POST {kind, file|port, view}：只清当前这一页（conn 默认 / deny）。
func apiConnLogClear(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	var in struct {
		Kind string `json:"kind"`
		File string `json:"file"`
		Port int    `json:"port"`
		View string `json:"view"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	view, err := connLogView(in.View, "")
	path := ""
	if err == nil {
		path, _, err = connLogTargetView(in.Kind, in.File, in.Port, view)
	}
	if err == nil {
		err = clearConnLog(path)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
