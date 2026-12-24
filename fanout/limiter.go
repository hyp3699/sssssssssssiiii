package main

// 限速出站（00-limiter.json）跟随分流规则重建。
//
// bandwidth-limiter 出站 limit-users 的内部 route 复制了配置目录里全部分流规则，
// 规则里的 outbound（比如 fanout-exit-*）就成了它的依赖。以前只在改限速时由
// speed_limit_sync.py 重新生成，删规则 / 停出口后 fanout-outbounds.json 里已经
// 没有那个出口，00-limiter.json 却还引用着，sing-box check 报
// "dependency[fanout-exit-xxx] not found for outbound[limit-users]"，改动整个被回滚。
//
// 现在每次写配置目录（Native.apply、saveNodeDoc、删入站）都在 check 之前按当前目录
// 重建一遍，并且丢掉指向不存在出站的规则、final 不存在时退回 direct。
// speed_limit_sync.py 做同样的事（systemd ExecReload 时跑），两边结果一致。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const limiterTag = "limit-users"

// limiterLockFile 是 Go 与 Python 两条路径共用的锁文件（L1-6）：
// limiterMu 是进程内锁，管不到独立跑的 speed_limit_sync.py
// （systemd ExecReload 时跑），两边曾并发写同一个 00-limiter.json。
// 锁文件与 00-limiter.json 同目录。
func limiterLockPath(confDir string) string {
	return filepath.Join(confDir, ".limiter.lock")
}

// lockLimiterFile 对 00-limiter.json 加跨进程排他锁（flock），
// 调用方在操作结束前调返回的 unlock 放掉。
func lockLimiterFile(confDir string) (func(), error) {
	f, err := os.OpenFile(limiterLockPath(confDir), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}, nil
}

// limiterSpeedStore 非空时覆盖限速数据文件路径（测试用）；默认取布局里的 SpeedStore。
var limiterSpeedStore = ""

func limiterSpeedStorePath() string {
	if limiterSpeedStore != "" {
		return limiterSpeedStore
	}
	if p := panelPaths().SpeedStore; p != "" {
		return p
	}
	return umSpeedStore
}

// limiterMu 串行化 00-limiter.json 的生成（Go 与 python 两条路径）。
var limiterMu sync.Mutex

// ipLimitPlaceholderSpeed 是只有 IP 限制、没有限速的用户在 limiter 里的
// 占位速度：大到实际不限速，只是借 limiter 出站让连接的 matched rule
// 带上用户名（IP 限制靠它认连接，见 user_expiry.go）。
const ipLimitPlaceholderSpeed = "10000MB"

// buildLimiterDoc 按配置目录（不含 00-limiter.json）和限速用户生成 00-limiter.json 的内容。
// IP 受限用户（user_limits.json）也并进来（占位速度，见上）。
// 两边都没有时返回 nil（文件应当删除）。
func buildLimiterDoc(confDir string, users map[string]map[string]any) map[string]any {
	speeds := map[string]map[string]any{}
	for n, v := range users {
		if v != nil && str(v["speed"]) != "" {
			speeds[n] = v
		}
	}
	for n := range ipLimitedUsers() {
		if _, ok := speeds[n]; !ok {
			speeds[n] = map[string]any{"speed": ipLimitPlaceholderSpeed, "mode": "bidirectional"}
		}
	}
	// 节点 IP 限制：受限节点上的全部用户都要进占位名单，否则没设
	// 用户级限制的人 matched rule 里没有用户名，节点级判定认不出来。
	for n := range nodeLimitedNodeUsers(confDir) {
		if _, ok := speeds[n]; !ok {
			speeds[n] = map[string]any{"speed": ipLimitPlaceholderSpeed, "mode": "bidirectional"}
		}
	}
	names := make([]string, 0, len(speeds))
	for n := range speeds {
		names = append(names, n)
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	users = speeds

	files, _ := filepath.Glob(filepath.Join(confDir, "*.json"))
	sort.Strings(files)
	known := map[string]bool{}
	directTag := ""
	var rawRules []map[string]any
	final := ""
	for _, fn := range files {
		if filepath.Base(fn) == limiterFile {
			continue
		}
		var doc map[string]any
		if readJSONFile(fn, &doc) != nil || doc == nil {
			continue
		}
		for _, key := range []string{"outbounds", "endpoints"} {
			list, _ := doc[key].([]any)
			for _, o := range list {
				m := obj(o)
				if m == nil {
					continue
				}
				tag := str(m["tag"])
				if tag == "" || tag == limiterTag {
					continue
				}
				known[tag] = true
				if directTag == "" && str(m["type"]) == "direct" {
					directTag = tag
				}
			}
		}
		route := obj(doc["route"])
		if route == nil {
			continue
		}
		rules, _ := route["rules"].([]any)
		for _, r := range rules {
			m := obj(r)
			if m == nil || str(m["outbound"]) == limiterTag || str(m["action"]) == "sniff" {
				continue
			}
			rawRules = append(rawRules, m)
		}
		if f := str(route["final"]); f != "" {
			final = f
		}
	}
	rules := []any{}
	for _, m := range rawRules {
		if ob := str(m["outbound"]); ob != "" && !known[ob] {
			continue // 出口已不在目录里（停了 / 删了）：不留悬空依赖
		}
		rules = append(rules, m)
	}
	if final == "" || !known[final] {
		final = directTag
		if final == "" {
			final = "direct"
		}
	}
	// 连接时 IP 限制字段（users[].ip_limit 用户级跨节点 +
	// inbound_ip_limits 节点级每用户，宽限 90 秒、超限新连接拒绝）：
	// 只有内核支持才下发，旧内核遇 unknown field 直接 FATAL，
	// 那时继续靠面板 3 秒轮询踢兜底（占位名单照常生成认连接）。
	connLimit := connIPLimitReady()
	userIPL := ipLimitedUsers()
	lusers := make([]any, 0, len(names))
	for _, n := range names {
		mode := str(users[n]["mode"])
		if mode == "" {
			mode = "bidirectional"
		}
		u := map[string]any{
			"name": n, "strategy": "global", "mode": mode, "speed": str(users[n]["speed"]),
		}
		if connLimit && userIPL[n] > 0 {
			u["ip_limit"] = userIPL[n]
		}
		lusers = append(lusers, u)
	}
	limiter := map[string]any{
		"type": "bandwidth-limiter", "tag": limiterTag, "strategy": "users",
		"users": lusers,
		"route": map[string]any{"rules": rules, "final": final},
	}
	if connLimit {
		if byTag := nodeIPLimitsByTag(confDir); len(byTag) > 0 {
			limiter["inbound_ip_limits"] = byTag
		}
	}
	// route 规则每用户一条（sniff 合并一条）：clash_api 的 matched rule
	// 会带出 "auth_user=<名> => route(limit-users)"，IP 限制靠它认连接
	// 属于谁；合并成一条就只剩一串名字认不出来。
	routeRules := []any{
		map[string]any{"auth_user": toAnySlice(names), "action": "sniff"},
	}
	for _, n := range names {
		routeRules = append(routeRules, map[string]any{
			"auth_user": []any{n}, "outbound": limiterTag,
		})
	}
	return map[string]any{
		"outbounds": []any{limiter},
		"route":     map[string]any{"rules": routeRules},
	}
}

// nodeIPLimitsByTag 把节点 IP 限制从入站文件名换算成入站 tag
// （内核 inbound_ip_limits 按 tag 认节点，不认文件名）。一个文件
// 里多条入站时每条 tag 都带同一上限；文件读不到 / 入站没 tag 的
// 跳过（轮询判定那边 nodeLimitsByTag 同口径）。
func nodeIPLimitsByTag(confDir string) map[string]int {
	out := map[string]int{}
	for file, limit := range nodeIPLimits() {
		var doc map[string]any
		if readJSONFile(filepath.Join(confDir, file), &doc) != nil || doc == nil {
			continue
		}
		for _, ib := range inboundsOf(doc) {
			if tag := str(ib["tag"]); tag != "" {
				out[tag] = limit
			}
		}
	}
	return out
}

// nodeLimitedNodeUsers 返回设了节点 IP 限制的入站文件里的全部用户名
// （占位进 limiter 认连接用，见 buildLimiterDoc）。
func nodeLimitedNodeUsers(confDir string) map[string]bool {
	out := map[string]bool{}
	for file := range nodeIPLimits() {
		var doc map[string]any
		if readJSONFile(filepath.Join(confDir, file), &doc) != nil || doc == nil {
			continue
		}
		for _, ib := range inboundsOf(doc) {
			for _, name := range inboundUserNames(ib) {
				out[name] = true
			}
		}
	}
	return out
}

// loadLimiterUsers 读限速数据。
// 文件不存在算没有限速用户；存在但读不了（权限、半截文件）返回 ok=false，调用方不动限速文件。
func loadLimiterUsers() (map[string]map[string]any, bool) {
	var raw struct {
		Users map[string]map[string]any `json:"users"`
	}
	store := limiterSpeedStorePath()
	if _, err := os.Stat(store); os.IsNotExist(err) {
		return nil, true
	}
	if err := readJSONFile(store, &raw); err != nil {
		return nil, false
	}
	return raw.Users, true
}

// syncLimiterFile 按当前配置目录重建 00-limiter.json，返回把它恢复原样的函数。
// 没有限速用户也没有旧文件时什么都不做。
func syncLimiterFile(confDir string) (restore func(), changed bool, err error) {
	limiterMu.Lock()
	defer limiterMu.Unlock()
	// 跨进程锁：Python 的 speed_limit_sync.py 也写这个文件（L1-6）。
	unlock, lerr := lockLimiterFile(confDir)
	if lerr != nil {
		return nil, false, lerr
	}
	defer unlock()
	path := filepath.Join(confDir, limiterFile)
	old, rerr := os.ReadFile(path)
	had := rerr == nil
	restore = func() {
		limiterMu.Lock()
		defer limiterMu.Unlock()
		unlock, lerr := lockLimiterFile(confDir)
		if lerr != nil {
			return
		}
		defer unlock()
		if had {
			_ = writeFileAtomic(path, old, 0600)
		} else {
			_ = os.Remove(path)
		}
	}
	users, ok := loadLimiterUsers()
	if !ok {
		return restore, false, nil
	}
	doc := buildLimiterDoc(confDir, users)
	if doc == nil {
		if had {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return restore, false, err
			}
		}
		return restore, had, nil
	}
	blob, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return restore, false, err
	}
	blob = append(blob, '\n')
	if had && strings.TrimSpace(string(old)) == strings.TrimSpace(string(blob)) {
		return restore, false, nil
	}
	return restore, true, writeFileAtomic(path, blob, 0600)
}
