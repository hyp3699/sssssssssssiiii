package main

// nginx 403 拒绝 → 端口「拒绝/丢弃」日志（v1.10.0）。
//
// nginx 层判定（地区 / 特定 IP，见 nginx_realip.go）挡下的请求是 nginx 自己
// return 403 生成的，内核日志里没有它。这里把 nginx 写的条件拒绝日志
// （00-fanout-reject-log.conf 里的 log_format fanout_reject_<端口>，由注入到
// server 块的 access_log <文件> fanout_reject_<端口> if=$fanout_reject_log_<端口>
// 开启，只在门变量 = 0、真的 403 时写一行，正常请求 0 写入）tail 起来，
// 按端口转成和内核拒绝同格式的 [拒绝] 行进该端口的 port-<端口>.deny.log，
// 「拒绝/丢弃」页与 24 小时汇总照常显示。
//
//   - 只给开了端口连接日志的端口注入 access_log（与 nft 内核日志规则同口径）；
//     读取器也只在有端口开着日志时运行；
//   - 共用文件 /var/log/nginx/fanout-reject.log（nginx master 打开、worker
//     用 O_APPEND 写），超过 connLogNginxRejectMaxBytes 就截断重来（tail 看到
//     文件变小会从头读）；logrotate 轮转/inode 变化由 connLogTailFile 处理；
//   - 超长行与畸形行：connLogTailFile 的 dropPartial 只留行首到上限、后续
//     字节丢弃直到换行，绝不会把行中后半段当新行；v1.10.3 起 log_format 用
//     escape=json 写 JSON 行（头值含空白/引号/异常字符不会拆坏字段），旧
//     key=value 行仍兼容（严格 8 字段与顺序，夹带空格的伪造行直接丢弃）；
//     client 允许带端口（剥端口），无效时安全回退 peer，不丢整行；
//   - 同一端口 + 同一客户端 IP + 同一原因 connLogPortDropDedupe（30 秒）内
//     只记一次，防扫描刷屏。

import (
	"context"
	"encoding/json"
	"log"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// connLogNginxRejectMaxBytes nginx 拒绝日志文件上限（超过就截断重来）。
var connLogNginxRejectMaxBytes int64 = 1 << 20

// nginxRejectEvent 一行 fanout_reject_<端口> 日志解析出来的字段。
type nginxRejectEvent struct {
	port   int
	client string // 还原后的真实客户端 IP（$fanout_client_ip）
	peer   string // 对端（$remote_addr，CDN 回源时是边缘 IP）
	prov   bool   // 地区判定是否通过（没设地区限制记 1）
	custom bool   // 特定 IP 判定是否通过（没设特定 IP 限制记 1）
	host   string
	uri    string
}

// rejectJSONLine log_format escape=json 写的 JSON 行（v1.10.3 起）。
// 头值含空白/引号/控制字符时 nginx 会 JSON 转义，字段不会被拆坏。
type rejectJSONLine struct {
	TS     string `json:"ts"`
	Port   int    `json:"port"`
	Client string `json:"client"`
	Peer   string `json:"peer"`
	Prov   string `json:"prov"`
	Custom string `json:"custom"`
	Host   string `json:"host"`
	URI    string `json:"uri"`
}

// rejectIPField 解析日志里的 client/peer：单个 IP，或带端口的 IP:port /
// [IPv6]:port（旧格式 XFF 带端口时不会因解析失败丢整行）。
func rejectIPField(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, ", \t\r\n") {
		return ""
	}
	if a, err := netip.ParseAddr(raw); err == nil && a.Zone() == "" {
		return a.Unmap().String()
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil && ap.Addr().Zone() == "" {
		return ap.Addr().Unmap().String()
	}
	return ""
}

// validRejectTS 时间戳像 ISO8601（旧格式和 JSON 共用）。
func validRejectTS(ts string) bool {
	ts = strings.TrimSpace(ts)
	return len(ts) >= 20 && strings.Contains(ts, "T")
}

// parseNginxRejectLine 解析一行 nginx 拒绝日志：
//   - v1.10.3 起是 JSON 行：{"ts":...,"port":443,"client":"...",...}
//     （nginx escape=json 写出，字段个数不可能因空白而错位）；
//   - 旧格式 key=value 仍兼容：ts= port= client= peer= prov= custom= host= uri=；
//     仍要求严格 8 个字段与顺序（多词整行拒绝，防伪造）；
//   - client 允许带端口（剥掉端口）；client 不是合法 IP（如头值无效落成
//     非 IP）时安全回退到 peer，不丢整行；peer 必须是合法 IP，prov/custom
//     只能是 0/1，uri 不能为空。
func parseNginxRejectLine(line string) (nginxRejectEvent, bool) {
	var ev nginxRejectEvent
	line = strings.TrimSpace(line)
	if line == "" {
		return ev, false
	}
	if strings.HasPrefix(line, "{") {
		var j rejectJSONLine
		if err := json.Unmarshal([]byte(line), &j); err != nil {
			return ev, false
		}
		if !validRejectTS(j.TS) || !validPort(j.Port) {
			return ev, false
		}
		if (j.Prov != "0" && j.Prov != "1") || (j.Custom != "0" && j.Custom != "1") || j.URI == "" {
			return ev, false
		}
		peer := rejectIPField(j.Peer)
		if peer == "" {
			return ev, false
		}
		client := rejectIPField(j.Client)
		if client == "" {
			client = peer
		}
		return nginxRejectEvent{
			port:   j.Port,
			client: client,
			peer:   peer,
			prov:   j.Prov == "1",
			custom: j.Custom == "1",
			host:   j.Host,
			uri:    j.URI,
		}, true
	}
	fields := strings.Fields(line)
	if len(fields) != 8 {
		return ev, false
	}
	ts, ok := strings.CutPrefix(fields[0], "ts=")
	if !ok || !validRejectTS(ts) {
		return ev, false
	}
	portStr, ok := strings.CutPrefix(fields[1], "port=")
	if !ok {
		return ev, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !validPort(port) {
		return ev, false
	}
	clientRaw, ok := strings.CutPrefix(fields[2], "client=")
	if !ok {
		return ev, false
	}
	peerRaw, ok := strings.CutPrefix(fields[3], "peer=")
	if !ok || peerRaw == "" || len(peerRaw) > 64 {
		return ev, false
	}
	peer := rejectIPField(peerRaw)
	if peer == "" {
		return ev, false
	}
	client := rejectIPField(clientRaw)
	if client == "" {
		client = peer
	}
	prov, ok := strings.CutPrefix(fields[4], "prov=")
	if !ok || (prov != "0" && prov != "1") {
		return ev, false
	}
	custom, ok := strings.CutPrefix(fields[5], "custom=")
	if !ok || (custom != "0" && custom != "1") {
		return ev, false
	}
	host, ok := strings.CutPrefix(fields[6], "host=")
	if !ok {
		return ev, false
	}
	uri, ok := strings.CutPrefix(fields[7], "uri=")
	if !ok || uri == "" {
		return ev, false
	}
	return nginxRejectEvent{
		port:   port,
		client: client,
		peer:   peer,
		prov:   prov == "1",
		custom: custom == "1",
		host:   host,
		uri:    uri,
	}, true
}

// nginxRejectReason 按两个判定变量的结果说清楚为什么被 403。
// 两项都没设的那一项在日志格式里记常量 1（通过），不会误报。
func nginxRejectReason(ev nginxRejectEvent) string {
	switch {
	case !ev.prov && !ev.custom:
		return "地区限制与特定 IP 限制都不满足"
	case !ev.prov:
		return "地区限制（来源不在允许省份）"
	case !ev.custom:
		return "特定 IP 限制（来源不在允许的特定 IP 里）"
	default:
		return "端口访问限制"
	}
}

// nginxRejectLogLine 拼 [拒绝] 行（不含时间戳前缀），与内核拒绝行同格式
// （来源 X（地区） 原因：…），24 小时汇总的 IP/来源地统计照常认。
func nginxRejectLogLine(ev nginxRejectEvent) string {
	place := connLogPlace(ev.client)
	src := ev.client + "（" + place + "）"
	if ev.peer != "" && ev.peer != ev.client {
		src += " 对端 " + ev.peer
	}
	return "[拒绝] 来源 " + src + " 原因：" + nginxRejectReason(ev) + "（nginx 403）"
}

var connLogNginxRejectSeen connLogDedupeMap

// handleNginxRejectLine 处理一行 nginx 拒绝日志：认得出、端口开着连接日志、
// 且不在去重窗口内，就写一条 [拒绝] 到该端口的拒绝/丢弃日志。返回是否记了。
func handleNginxRejectLine(line string, now time.Time) bool {
	ev, ok := parseNginxRejectLine(line)
	if !ok {
		return false
	}
	if !connLogPortsEnabledCached()[ev.port] {
		return false
	}
	reason := nginxRejectReason(ev)
	key := strconv.Itoa(ev.port) + "|" + ev.client + "|" + reason
	if !connLogDedupe(&connLogNginxRejectSeen, key, connLogPortDropDedupe, now) {
		return true
	}
	connLogEmit(connLogPortPath(ev.port), []string{connLogTime(now) + " " + nginxRejectLogLine(ev)})
	return true
}

// connLogNginxRejectTrimIfBig 文件超上限就截断重来（O_APPEND 的 nginx 照常
// 写；connLogTailFile 看到文件变小会从头读）。返回是否截断了。
func connLogNginxRejectTrimIfBig(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() <= connLogNginxRejectMaxBytes {
		return false
	}
	if err := os.Truncate(path, 0); err != nil {
		log.Printf("截断 nginx 拒绝日志失败（不影响判定）: %v", err)
		return false
	}
	return true
}

// runNginxRejectFollow 跟随 nginx 拒绝日志（文件还没出现时等一会儿再看）。
func runNginxRejectFollow(ctx context.Context) error {
	path := nginxRejectLogPath()
	if _, err := os.Stat(path); err != nil {
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
		return nil
	}
	connLogNginxRejectTrimIfBig(path)
	lines := 0
	onLine := func(l string) {
		handleNginxRejectLine(l, time.Now())
		lines++
		if lines%64 == 0 {
			connLogNginxRejectTrimIfBig(path)
		}
	}
	return connLogTailFile(ctx, path, onLine)
}

// connLogNginxRejectFollower nginx 403 拒绝日志读取器（按需启停）。
var connLogNginxRejectFollower = &connLogFollower{name: "nginx 403 拒绝日志读取", run: runNginxRejectFollow}

// connLogNginxRejectSync 端口轮询 / 开关变更时调：有端口开着连接日志且装了
// nginx 才跟随（没开日志的端口不注入 access_log，文件也不会长）。
func connLogNginxRejectSync(ports map[int]bool) {
	connLogNginxRejectFollower.set(len(ports) > 0 && nginxInstalled())
}

// nginxRejectLogStatus 给端口连接日志接口的 nginx 403 读取状态说明（界面用）。
func nginxRejectLogStatus() map[string]any {
	return map[string]any{
		"file":    nginxRejectLogPath(),
		"enabled": connLogNginxRejectFollower.running(),
	}
}
