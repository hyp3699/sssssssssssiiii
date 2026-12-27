package main

// 用户限速 / 流量限制（与 sb.sh 共用 /etc/sing-box/user_manager 里的数据）。
//
//   - 限速：speed_limits.json 按用户名存，speed_limit_sync.py 生成 00-limiter.json
//     （bandwidth-limiter 出站，内部 route 复制全部分流规则，所以限速和分流同时生效）。
//     需要带 bandwidth-limiter 的 sing-box 内核。
//   - 流量限制：limits/<用户名>.json，由 sb.sh 装的 singbox-traffic 服务统计、到量停用。
//
// 两边读写同一份文件，网页上改了 sb.sh 里立刻能看到，反之亦然。

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed speed_limit_sync.py
var speedSyncPy []byte

const (
	umDataDir        = "/etc/sing-box/user_manager"
	umSpeedStore     = umDataDir + "/speed_limits.json"
	umSpeedSyncPy    = umDataDir + "/speed_limit_sync.py"
	umLimitDir       = umDataDir + "/limits"
	umTrafficDir     = umDataDir + "/traffic"
	umTrafficState   = umTrafficDir + "/state.json"
	umTrafficPy      = umTrafficDir + "/singbox_traffic.py"
	umResetDir       = umTrafficDir + "/reset_requests"
	umDisabledDir    = umDataDir + "/disabled_users"
	umSpeedDropIn    = "/etc/systemd/system/sing-box.service.d/10-speed-limit.conf"
	umTrafficService = "singbox-traffic"
)

var umMu sync.Mutex

// UserSpeed 是一个用户的限速。
type UserSpeed struct {
	Speed string `json:"speed"` // 原样存的值，如 10MB、500KB、100Mbps
	Mode  string `json:"mode"`  // bidirectional / upload / download
	Bps   int64  `json:"bps"`   // 换算成 字节/秒
	Text  string `json:"text"`  // 1 MB/s（实际网速 8 Mbps）
}

// UserTrafficLimit 是一个用户的流量限制。
type UserTrafficLimit struct {
	Enabled         bool    `json:"enabled"`
	LimitBytes      int64   `json:"limit_bytes"`
	LimitValue      float64 `json:"limit_value"`
	LimitUnit       string  `json:"limit_unit"`
	Period          string  `json:"period"`
	DisabledByLimit bool    `json:"disabled_by_limit"`
}

// UserView 是网页「用户」列表里的一行。
type UserView struct {
	Name         string            `json:"name"`
	Inbounds     []string          `json:"inbounds"`
	Missing      bool              `json:"missing"`               // 不在任何入站里（比如到量被停用）
	DisabledIn   []string          `json:"disabled_in,omitempty"` // 到量被移出的入站 tag
	Uplink       int64             `json:"uplink"`
	Downlink     int64             `json:"downlink"`
	Total        int64             `json:"total"`
	PeriodTotal  int64             `json:"period_total"`
	Speed        *UserSpeed        `json:"speed,omitempty"`
	Traffic      *UserTrafficLimit `json:"traffic,omitempty"`
	TrafficRules int               `json:"rules"`
	// WGOnly 表示该用户只挂在 WireGuard 节点上：WG 没有 auth_user，
	// 限速/流量统计/到量停用都不生效，界面禁用入口并说明。
	// 混挂普通入站时为 false（限速只对普通入站那部分流量生效）。
	WGOnly bool `json:"wg_only,omitempty"`
	// HasWG 表示该用户挂在 WireGuard 节点上（混挂时界面提示 WG 部分不限速）。
	HasWG bool `json:"has_wg,omitempty"`
	// SingleUser 表示这是 Snell / Shadowsocks 单用户方法节点的合成主用户：
	// 没有 users[] / auth_user，限速/流量/IP 限制不支持，但到期时间完整支持。
	SingleUser bool     `json:"single_user,omitempty"`
	ExpireAt   string   `json:"expire_at,omitempty"` // 到期日 YYYY-MM-DD，空 = 不限期
	Expired    bool     `json:"expired,omitempty"`
	DaysLeft   int      `json:"days_left"` // 剩余天数（含到期日），-1 = 不限期
	IPLimit    int      `json:"ip_limit,omitempty"`
	OnlineIPs  []string `json:"online_ips,omitempty"` // 最近轮询看到的在线 IP
}

// UsersView 是 /api/users 的返回。
type UsersView struct {
	Users []UserView `json:"users"`
	// TrafficReady 表示装了 sb.sh 的流量统计服务，流量限制才能用
	TrafficReady bool `json:"traffic_ready"`
	// SpeedReady 表示 sing-box 内核带 bandwidth-limiter
	SpeedReady bool `json:"speed_ready"`
	// UserIPLimitWarn 已有用户启用设备连接数量限制、但 CDN / 隧道 / SNI 偷自己
	// 节点在当前内核下认不回真实 IP 时的诚实警告（空 = 无警告）。
	UserIPLimitWarn string `json:"user_ip_limit_warn,omitempty"`
}

// ---- 换算 ----

var speedRe = regexp.MustCompile(`^(\d+)([A-Za-z]*)$`)

// speedToBps 按 sing-box 的规则换算：MB = 1000*1000 字节/秒，Mbps = MB/8。
func speedToBps(s string) int64 {
	m := speedRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseFloat(m[1], 64)
	switch m[2] {
	case "Kbps":
		return int64(n * 1000 / 8)
	case "Mbps":
		return int64(n * 1000000 / 8)
	case "Gbps":
		return int64(n * 1000000000 / 8)
	}
	switch strings.ToLower(m[2]) {
	case "k", "kb", "kbps":
		return int64(n * 1000)
	case "m", "mb", "mbps":
		return int64(n * 1000000)
	case "g", "gb", "gbps":
		return int64(n * 1000000000)
	}
	return int64(n)
}

func trimNum(v float64) string {
	s := strconv.FormatFloat(math.Round(v*100)/100, 'f', -1, 64)
	return s
}

// speedText: 1 MB/s（实际网速 8 Mbps）
func speedText(bps int64) string {
	var a string
	switch {
	case bps >= 1000000:
		a = trimNum(float64(bps)/1000000) + " MB/s"
	case bps >= 1000:
		a = trimNum(float64(bps)/1000) + " KB/s"
	default:
		a = strconv.FormatInt(bps, 10) + " B/s"
	}
	mbps := float64(bps) * 8 / 1000000
	var b string
	if mbps >= 1 {
		b = trimNum(mbps) + " Mbps"
	} else {
		b = trimNum(float64(bps)*8/1000) + " Kbps"
	}
	return a + "（实际网速 " + b + "）"
}

// parseSpeedInput 把网页输入转成存盘格式：10 → 10MB，0.5 → 500KB，100Mbps / 500KB 原样。
func parseSpeedInput(in string) (string, error) {
	s := strings.ReplaceAll(strings.TrimSpace(in), " ", "")
	if s == "" {
		return "", fmt.Errorf("请输入限速")
	}
	if v, err := strconv.ParseFloat(s, 64); err == nil {
		if v <= 0 {
			return "", fmt.Errorf("限速必须大于 0")
		}
		if v == math.Trunc(v) {
			return strconv.FormatInt(int64(v), 10) + "MB", nil
		}
		kb := int64(v * 1000)
		if kb <= 0 {
			return "", fmt.Errorf("限速太小")
		}
		return strconv.FormatInt(kb, 10) + "KB", nil
	}
	m := regexp.MustCompile(`^(\d+)([A-Za-z]+)(/[sS])?$`).FindStringSubmatch(s)
	if m == nil || m[1] == "0" || strings.Trim(m[1], "0") == "" {
		return "", fmt.Errorf("格式不对，例如 10、0.5、500KB、100Mbps")
	}
	switch strings.ToLower(m[2]) {
	case "kbps":
		return m[1] + "Kbps", nil
	case "mbps":
		return m[1] + "Mbps", nil
	case "gbps":
		return m[1] + "Gbps", nil
	case "k", "kb":
		return m[1] + "KB", nil
	case "m", "mb":
		return m[1] + "MB", nil
	case "g", "gb":
		return m[1] + "GB", nil
	}
	return "", fmt.Errorf("不认识的单位 %s", m[2])
}

// ---- 读数据 ----

func readJSONFile(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func writeJSONFileAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadSpeedStore() map[string]map[string]any {
	var raw struct {
		Users map[string]map[string]any `json:"users"`
	}
	_ = readJSONFile(umSpeedStore, &raw)
	if raw.Users == nil {
		raw.Users = map[string]map[string]any{}
	}
	return raw.Users
}

// limitFiles 返回 用户名 -> 限制文件路径（文件里的 user 字段为准）。
func limitFiles() map[string]string {
	out := map[string]string{}
	entries, _ := os.ReadDir(umLimitDir)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(umLimitDir, e.Name())
		var d struct {
			User string `json:"user"`
		}
		if readJSONFile(p, &d) == nil && d.User != "" {
			out[d.User] = p
		}
	}
	return out
}

func toInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

func trafficReady() bool {
	if _, err := os.Stat(umTrafficPy); err != nil {
		return false
	}
	if hasCmd("systemctl") {
		return systemdUnitExists(umTrafficService, func() bool {
			return exec.Command("systemctl", "cat", umTrafficService+".service").Run() == nil
		})
	}
	return true
}

// trafficEnsureGate /api/users 每 3 秒被网页轮询一次：拉起统计服务的检查一分钟做一次就够。
var trafficEnsureGate rateGate

// ensureTrafficService 统计服务没在跑就拉起来：它停着流量限制就不会生效。
func ensureTrafficService() {
	if !hasCmd("systemctl") || !dirExists("/run/systemd/system") {
		return
	}
	if exec.Command("systemctl", "is-active", "--quiet", umTrafficService).Run() != nil {
		_ = exec.Command("systemctl", "enable", "--now", umTrafficService).Run()
	}
}

var kernelProbeCache struct {
	sync.Mutex
	key  string
	vals map[string]bool
}

// kernelHas 看 sing-box 内核二进制里有没有某个标记字符串：分块扫描
// （不整个读进内存，小内存机器上几十 MB 的二进制会把进程撑爆），
// 按文件大小和修改时间缓存。内核换了（大小/mtime 变）自动重探。
// 新字段下发前必须先探：旧内核遇 unknown field 直接 FATAL 起不来。
func kernelHas(needle string) bool {
	bin := panelPaths().Bin
	fi, err := os.Stat(bin)
	if err != nil {
		return false
	}
	key := fmt.Sprintf("%s-%d-%d", bin, fi.Size(), fi.ModTime().UnixNano())
	kernelProbeCache.Lock()
	defer kernelProbeCache.Unlock()
	if kernelProbeCache.key != key {
		kernelProbeCache.key = key
		kernelProbeCache.vals = map[string]bool{}
	}
	if ok, hit := kernelProbeCache.vals[needle]; hit {
		return ok
	}
	ok := fileContains(bin, []byte(needle))
	kernelProbeCache.vals[needle] = ok
	return ok
}

// speedReady 看内核里有没有 bandwidth-limiter（限速 + IP 限制认连接靠它）。
func speedReady() bool { return kernelHas("bandwidth-limiter") }

// connIPLimitReady 看内核支不支持连接时 IP 限制字段
// （limiter users[].ip_limit + 顶层 inbound_ip_limits，超限新连接
// 拨号前拒绝、宽限 90 秒）。不支持时不下发这些字段，继续靠面板
// 3 秒轮询踢兜底。
func connIPLimitReady() bool { return kernelHas("inbound_ip_limits") }

// provinceLimitReady 看内核支不支持连接时省份门控字段
// （bandwidth-limiter 顶层 inbound_province_db + inbound_allowed_provinces）。
// 不支持时不下发这两个字段（旧内核遇 unknown field 直接 FATAL），
// 继续靠面板 3 秒轮询踢兜底；内核支持时连接入口直接按离线库拒绝
// 境外/非允许省份（0 字节放行）。
func provinceLimitReady() bool { return kernelHas("inbound_allowed_provinces") }

// trustedXFFReady 看内核支不支持 trusted_x_forwarded_for 开关。
// 支持的内核缺省不采信 X-Forwarded-For（来源 = TCP 对端），只有
// 面板给 CDN / 反代节点显式下发 true 才采信；旧内核采信客户端
// 自带的 XFF，HTTP 类传输的来源 IP 可被伪造。
func trustedXFFReady() bool { return kernelHas("trusted_x_forwarded_for") }

// trustedSourceReady 看内核支不支持 trusted_source_header /
// trusted_source_peers：只有 TCP 对端落在 peers 网段内才采信
// CF-Connecting-IP 头还原真实 IP。支持时所有传输带得了字段的
// 节点都下发这两个字段（peers=CF 官方段，隧道再加回环；摘掉旧
// trusted_x_forwarded_for 布尔），CDN / 隧道节点解禁 IP 限制；不支持（旧内核）保持旧布尔还原日志 IP，IP 限制仍禁用
// ——旧布尔无对端校验，直连流量也能伪造头绕过限制。
func trustedSourceReady() bool { return kernelHas("trusted_source_header") }

// trustedRulesReady 看内核支不支持按厂商规则表还原真实 IP
// （trusted_source_rules）：CF-Connecting-IP / CloudFront-Viewer-Address
// （剥端口，缺失/无效回退 XFF 最右非边缘）/ X-Real-IP（回退 XFF）
// 三家规则按 TCP 对端所属段只采信对应一家，跨厂商伪造头不认。
// 支持时 CDN / 隧道节点在新字段 trusted_source_rules 下发三家规则
// （旧单头 CF-Connecting-IP 字段保留兼容），节点层三家 CDN 都能还原；
// 不支持（旧内核）严格保持旧单头下发，绝不写 trusted_source_rules
// （旧内核遇 unknown field 直接 FATAL）。
// 注意：暂不加进 kernelMissingMarkers——要等新内核真正编完发布、
// 更新哈希后再加，否则线上旧内核会被更新检查误报「缺标记重装」。
func trustedRulesReady() bool { return kernelHas("trusted_source_rules") }

// proxyProtocolReady 看内核支不支持入站顶层 proxy_protocol:true
// （listen 层接收 PROXY v1/v2 头、严格模式）。标记字符串是内核
// 补丁专门埋的 fanout_proxy_protocol_v1，别拿字段名本身探——
// proxy_protocol 在上游代码里到处都是，探了也分不清新旧。
// 支持时 SNI 分流偷自己改直连形态并解禁 IP 限制；不支持保持
// 剥头中转形态、绝不下发该字段（旧内核 unknown field FATAL）。
func proxyProtocolReady() bool { return kernelHas("fanout_proxy_protocol_v1") }

// kernelMissingMarkers 当前内核缺不缺面板要用的能力标记。同版本
// 重打的构建靠它和老构建区分（版本号一样）：缺任一标记就说明
// 装的是老构建，更新检查要提示重装同版本最新包。以后内核再加
// 探针标记，这里同步加上。注意 trustedRulesReady（trusted_source_rules）
// 暂不加在这里——要等新内核真正编完发布、更新哈希后再加。
func kernelMissingMarkers() bool {
	return !visionEncSupported() || !connIPLimitReady() ||
		!provinceLimitReady() || !trustedSourceReady() || !proxyProtocolReady()
}

func fileContains(path string, needle []byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 256*1024+len(needle))
	keep := 0
	for {
		n, err := f.Read(buf[keep:])
		if n > 0 {
			chunk := buf[:keep+n]
			if bytes.Contains(chunk, needle) {
				return true
			}
			keep = len(needle) - 1
			if keep > len(chunk) {
				keep = len(chunk)
			}
			copy(buf, chunk[len(chunk)-keep:])
		}
		if err != nil {
			return false
		}
	}
}

// countUserRules 统计各用户名在配置目录里（不含 00-limiter.json）的分流规则条数。
func countUserRules() map[string]int {
	out := map[string]int{}
	files, _ := filepath.Glob(filepath.Join(singbox.ConfDir, "*.json"))
	for _, fn := range files {
		if filepath.Base(fn) == limiterFile {
			continue
		}
		var doc struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if readJSONFile(fn, &doc) != nil {
			continue
		}
		for _, r := range doc.Route.Rules {
			act := str(r["action"])
			if act != "" && act != "route" {
				continue
			}
			for _, u := range strList(r["auth_user"]) {
				out[u]++
			}
		}
	}
	return out
}

func listUsers() UsersView {
	umMu.Lock()
	defer umMu.Unlock()
	view := UsersView{Users: []UserView{}, TrafficReady: trafficReady(), SpeedReady: speedReady()}

	where := map[string][]string{}
	var order []string
	adopted := scanAdopted(panelPaths().ConfDir)
	singleWhere := map[string][]string{}
	var singleNames []string
	for _, a := range adopted {
		for _, u := range a.Users {
			if _, ok := where[u]; !ok {
				order = append(order, u)
			}
			where[u] = append(where[u], a.Tag)
		}
		if _, synth, ok := singleUserSyntheticName(a.File, a.Raw); ok {
			if singleWhere[synth] == nil {
				singleNames = append(singleNames, synth)
			}
			singleWhere[synth] = append(singleWhere[synth], a.Tag)
		}
	}
	singleUsers := map[string]bool{}
	sort.Strings(singleNames)
	for _, name := range singleNames {
		singleUsers[name] = true
		if _, ok := where[name]; !ok {
			order = append(order, name)
		}
		where[name] = append(where[name], singleWhere[name]...)
	}
	// WireGuard peer 也列出来（scanAdopted 不给 WG 用户名，auth_user
	// 匹配不到）：只挂 WG 的用户标 wg_only，界面禁用限速/流量入口。
	wgWhere := wgAllPeerNames()
	var wgOnly []string
	for name, tags := range wgWhere {
		if _, ok := where[name]; !ok {
			wgOnly = append(wgOnly, name)
		}
		where[name] = append(where[name], tags...)
	}
	sort.Strings(wgOnly)
	order = append(order, wgOnly...)
	limits := limitFiles()
	speeds := loadSpeedStore()
	userLimits := loadUserLimits().Users
	for _, e := range userLimits {
		if e != nil && e.IPLimit > 0 {
			view.UserIPLimitWarn = userIPLimitWarn()
			break
		}
	}
	// 到量被停用的用户已经不在入站里，也要列出来，才能解除
	var extra []string
	for u := range limits {
		if _, ok := where[u]; !ok {
			extra = append(extra, u)
		}
	}
	// 到期被停用的用户不在入站里，也要列出来才能续期
	for u := range userLimits {
		if _, ok := where[u]; !ok {
			found := false
			for _, x := range extra {
				if x == u {
					found = true
					break
				}
			}
			if !found {
				extra = append(extra, u)
			}
		}
	}
	if ents, err := os.ReadDir(umDisabledDir); err == nil {
		for _, e := range ents {
			u := e.Name()
			if _, ok := where[u]; ok || !e.IsDir() {
				continue
			}
			if _, ok := limits[u]; !ok {
				extra = append(extra, u)
			}
		}
	}
	sort.Strings(extra)

	var state struct {
		Users map[string]map[string]any `json:"users"`
	}
	_ = readJSONFile(umTrafficState, &state)
	rules := countUserRules()

	for _, name := range append(order, extra...) {
		v := UserView{Name: name, Inbounds: where[name], TrafficRules: rules[name], SingleUser: singleUsers[name]}
		if tags := wgWhere[name]; len(tags) > 0 {
			v.HasWG = true
			v.WGOnly = len(where[name]) == len(tags)
		}
		if v.Inbounds == nil {
			v.Inbounds = []string{}
			v.Missing = true
			v.DisabledIn = disabledTags(name)
		}
		if s := state.Users[name]; s != nil {
			v.Uplink, v.Downlink = toInt64(s["uplink"]), toInt64(s["downlink"])
			v.Total = toInt64(s["total"])
			if v.Total == 0 {
				v.Total = v.Uplink + v.Downlink
			}
			v.PeriodTotal = toInt64(s["period_total"])
		}
		if sp := speeds[name]; sp != nil {
			speed, mode := str(sp["speed"]), str(sp["mode"])
			if mode == "" {
				mode = "bidirectional"
			}
			bps := speedToBps(speed)
			v.Speed = &UserSpeed{Speed: speed, Mode: mode, Bps: bps, Text: speedText(bps)}
		}
		if p, ok := limits[name]; ok {
			var t UserTrafficLimit
			if readJSONFile(p, &t) == nil && t.Enabled && t.LimitBytes > 0 {
				if t.Period == "" {
					t.Period = "none"
				}
				v.Traffic = &t
			} else if t.DisabledByLimit {
				v.Traffic = &t
			}
		}
		if e := userLimits[name]; e != nil {
			v.ExpireAt = e.ExpireAt
			v.Expired = entryExpired(e, time.Now())
			v.DaysLeft = expireDaysLeft(e, time.Now())
			v.IPLimit = e.IPLimit
			v.OnlineIPs = onlineIPsOf(name)
		} else {
			v.DaysLeft = -1
		}
		view.Users = append(view.Users, v)
	}
	return view
}

// ---- 限速 ----

func installSpeedHook() error {
	if err := os.MkdirAll(umDataDir, 0700); err != nil {
		return err
	}
	if cur, err := os.ReadFile(umSpeedSyncPy); err != nil || string(cur) != string(speedSyncPy) {
		if err := os.WriteFile(umSpeedSyncPy, speedSyncPy, 0700); err != nil {
			return err
		}
	}
	if !hasCmd("systemctl") || !dirExists("/run/systemd/system") {
		return nil
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		return fmt.Errorf("没有 python3")
	}
	want := "[Service]\nExecStartPre=-" + py + " " + umSpeedSyncPy + "\nExecReload=\nExecReload=-" + py + " " +
		umSpeedSyncPy + "\nExecReload=/bin/kill -HUP $MAINPID\n"
	if cur, err := os.ReadFile(umSpeedDropIn); err == nil && string(cur) == want {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(umSpeedDropIn), 0755); err != nil {
		return err
	}
	if err := os.WriteFile(umSpeedDropIn, []byte(want), 0644); err != nil {
		return err
	}
	return exec.Command("systemctl", "daemon-reload").Run()
}

func runSpeedSync() error {
	if err := installSpeedHook(); err != nil {
		return err
	}
	limiterMu.Lock()
	out, err := exec.Command("python3", umSpeedSyncPy).CombinedOutput()
	limiterMu.Unlock()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if lines := strings.Split(msg, "\n"); len(lines) > 3 {
			msg = strings.Join(lines[len(lines)-3:], "\n")
		}
		return fmt.Errorf("限速配置检查失败：%s", msg)
	}
	return nil
}

func reloadSingbox() error {
	if hasCmd("systemctl") && dirExists("/run/systemd/system") {
		if err := exec.Command("systemctl", "reload", "sing-box").Run(); err != nil {
			return exec.Command("systemctl", "restart", "sing-box").Run()
		}
		return nil
	}
	if hasCmd("rc-service") {
		if err := exec.Command("rc-service", "sing-box", "reload").Run(); err != nil {
			return exec.Command("rc-service", "sing-box", "restart").Run()
		}
	}
	return nil
}

// setUserSpeed 设置（speed 非空）或取消（speed 为空）一个用户的限速。
func setUserSpeed(name, input, mode string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("用户名为空")
	}
	speed := ""
	if s := strings.TrimSpace(input); s != "" && s != "0" {
		v, err := parseSpeedInput(s)
		if err != nil {
			return err
		}
		speed = v
		if reason := singleUserLimitBlockReason(name); reason != "" {
			return fmt.Errorf("%s，无法限速（没有 auth_user），限速不支持（到期时间可用）", reason)
		}
		if !speedReady() {
			return fmt.Errorf("当前 sing-box 内核不支持限速，请先换成带 bandwidth-limiter 的 -xhttp-limiter 版本")
		}
	}
	switch mode {
	case "upload", "download":
	default:
		mode = "bidirectional"
	}

	umMu.Lock()
	defer umMu.Unlock()
	var raw map[string]any
	if readJSONFile(umSpeedStore, &raw) != nil || raw == nil {
		raw = map[string]any{}
	}
	users, _ := raw["users"].(map[string]any)
	if users == nil {
		users = map[string]any{}
	}
	old, had := users[name]
	if speed == "" {
		if !had {
			return nil
		}
		delete(users, name)
	} else {
		users[name] = map[string]any{"speed": speed, "mode": mode}
	}
	raw["users"] = users
	if err := writeJSONFileAtomic(umSpeedStore, raw); err != nil {
		return err
	}
	if err := runSpeedSync(); err != nil {
		if had {
			users[name] = old
		} else {
			delete(users, name)
		}
		raw["users"] = users
		_ = writeJSONFileAtomic(umSpeedStore, raw)
		_ = runSpeedSync()
		return err
	}
	return reloadSingbox()
}

// ---- 流量限制（与 sing-box-name.sh 的 set_limit / disable_limit / set_limit_period 一致）----

var trafficInputRe = regexp.MustCompile(`^([0-9]+(\.[0-9]+)?)(MB|GB)?$`)

func userInInbounds(name string) bool {
	for _, a := range scanAdopted(singbox.ConfDir) {
		if strIn(a.Users, name) {
			return true
		}
	}
	return false
}

func requestPeriodReset(name string) error {
	if err := os.MkdirAll(umResetDir, 0700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(umResetDir, name), nil, 0600)
}

func restoreUser(name string) error {
	out, err := exec.Command("python3", umTrafficPy, "restore_user", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("恢复用户失败：%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func periodWindow(period string, now time.Time) (any, any) {
	switch period {
	case "day":
		s := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		return s.Format(time.RFC3339), s.AddDate(0, 0, 1).Format(time.RFC3339)
	case "month":
		s := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		return s.Format(time.RFC3339), s.AddDate(0, 1, 0).Format(time.RFC3339)
	}
	return nil, nil
}

// setUserTraffic 设置流量限制。input: "2" = 2GB，"500MB"，"0" 或空 = 关闭；period: day / month / none。
func setUserTraffic(name, input, period string) error {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("用户名无效")
	}
	rawInput := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(input), " ", ""))
	if rawInput != "" && rawInput != "0" {
		if reason := singleUserLimitBlockReason(name); reason != "" {
			return fmt.Errorf("%s，无法按用户统计流量，不支持流量上限（到期时间可用）", reason)
		}
	}
	if !trafficReady() {
		return fmt.Errorf("没有检测到流量统计服务 %s，流量限制需要先用 sb.sh 安装", umTrafficService)
	}
	ensureTrafficService()
	switch period {
	case "day", "month", "none":
	default:
		period = ""
	}
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(input), " ", ""))

	umMu.Lock()
	defer umMu.Unlock()
	lf := filepath.Join(umLimitDir, name+".json")
	if p, ok := limitFiles()[name]; ok {
		lf = p
	}
	data := map[string]any{}
	_ = readJSONFile(lf, &data)

	if s == "" || s == "0" {
		if len(data) == 0 {
			return requestPeriodReset(name)
		}
		wasDisabled, _ := data["disabled_by_limit"].(bool)
		data["user"] = name
		data["enabled"] = false
		data["limit_value"] = 0
		data["limit_unit"] = "GB"
		data["limit_bytes"] = 0
		data["disabled_by_limit"] = false
		if err := writeJSONFileAtomic(lf, data); err != nil {
			return err
		}
		_ = requestPeriodReset(name)
		// 统计服务会按状态自动恢复；这里顺手立即恢复一次，失败也交给服务
		if wasDisabled || (!userInInbounds(name) && dirExists(filepath.Join(umDisabledDir, name))) {
			_ = restoreUser(name)
		}
		return nil
	}

	m := trafficInputRe.FindStringSubmatch(s)
	if m == nil {
		return fmt.Errorf("格式不对，例如 2（=2GB）、100MB、1GB")
	}
	num, _ := strconv.ParseFloat(m[1], 64)
	if num <= 0 {
		return fmt.Errorf("限制必须大于 0")
	}
	unit := m[3]
	if unit == "" {
		unit = "GB"
	}
	limitBytes := int64(num * 1024 * 1024)
	if unit == "GB" {
		limitBytes = int64(num * 1024 * 1024 * 1024)
	}
	oldPeriod := str(data["period"])
	if oldPeriod == "" {
		oldPeriod = "none"
	}
	if period == "" {
		period = oldPeriod
	}
	start, end := data["period_start"], data["period_end"]
	if period != oldPeriod || period == "none" {
		start, end = periodWindow(period, time.Now())
	}
	out := map[string]any{
		"user":              name,
		"limit_value":       num,
		"limit_unit":        unit,
		"limit_bytes":       limitBytes,
		"period":            period,
		"period_start":      start,
		"period_end":        end,
		"enabled":           true,
		"disabled_by_limit": false,
		"saved_user":        data["saved_user"],
		"config_file":       data["config_file"],
	}
	// 先放清零请求再写限制：统计服务看到待清零就不会拿旧流量去判超量
	if err := requestPeriodReset(name); err != nil {
		return err
	}
	if err := writeJSONFileAtomic(lf, out); err != nil {
		return err
	}
	if !userInInbounds(name) {
		if _, err := os.Stat(filepath.Join(umDisabledDir, name)); err == nil {
			_ = restoreUser(name)
		}
	}
	return nil
}

// ---- HTTP ----

func apiUsers(w http.ResponseWriter, r *http.Request) {
	if trafficEnsureGate.allow(time.Minute) && trafficReady() {
		ensureTrafficService()
	}
	writeJSON(w, http.StatusOK, listUsers())
}

func apiUserSpeed(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	var in struct {
		Name  string `json:"name"`
		Speed string `json:"speed"`
		Mode  string `json:"mode"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if err := setUserSpeed(in.Name, in.Speed, in.Mode); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func apiUserTraffic(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	var in struct {
		Name   string `json:"name"`
		Limit  string `json:"limit"`
		Period string `json:"period"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if err := setUserTraffic(in.Name, in.Limit, in.Period); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// disabledTags 读到量停用时的备份，找出用户原来所在的入站 tag。
func disabledTags(name string) []string {
	if !validUserName(name) {
		return nil
	}
	files, _ := filepath.Glob(filepath.Join(umDisabledDir, name, "*.json"))
	var tags []string
	for _, f := range files {
		var bk struct {
			Users []struct {
				Index int `json:"inbound_index"`
			} `json:"users"`
		}
		if readJSONFile(f, &bk) != nil {
			continue
		}
		var cfg struct {
			Inbounds []struct {
				Tag string `json:"tag"`
			} `json:"inbounds"`
		}
		if readJSONFile(filepath.Join(singbox.ConfDir, filepath.Base(f)), &cfg) != nil {
			continue
		}
		for _, u := range bk.Users {
			if u.Index >= 0 && u.Index < len(cfg.Inbounds) && cfg.Inbounds[u.Index].Tag != "" {
				tags = append(tags, cfg.Inbounds[u.Index].Tag)
			}
		}
	}
	return tags
}
