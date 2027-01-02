package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Cloudflare 官方临时隧道（trycloudflare）与固定隧道节点（CDN / Tunnel 链接）。
//
// 临时隧道的单元文件、日志、域名提取方式与 sing-box-08.sh 完全一致：
//   unit  cf-quick-{类型}-{编号}.service
//   log   /etc/sing-box/quick/cf-quick-{类型}-{编号}.log
//   域名  grep https://xxx.trycloudflare.com
// 这样脚本的菜单、守护定时器、网页三方看到的是同一份东西。

// cdnPreferredHost 是脚本里出口用的 Cloudflare 优选域名（CFIP）。
var cdnPreferredHost = "cf.877774.xyz"

// quickKinds 是临时隧道新建与切换目标支持的协议（v1.5.26：从 4 种补到 7 种；
// v1.5.32：XHTTP 4 种下线，只剩 3 种 WS——免费 cf 隧道边缘不支持 XHTTP
// 流式响应，XHTTP 走真实 trycloudflare 隧道带不动实际流量，见
// web/admin.js 里 quickKinds 上面的注释；新建与切换都选不到 XHTTP）。
var quickKinds = []string{"vless-ws", "vmess-ws", "trojan-ws"}

// quickKindsLegacy 是已经建好的 XHTTP 隧道入站的 4 个种类：不再新建、
// 不再切过去，但已有的照常管理——启动/停止/重载/诊断/切回 WS 都要走通，
// 不能因为下线就把现成隧道弄坏（v1.5.32）。
var quickKindsLegacy = []string{"vless-xhttp", "vmess-xhttp", "trojan-xhttp", "xhttp-udp-tls"}

// isQuickKind 判断一种入站能不能新建临时隧道、能不能作为切换目标。
func isQuickKind(kind string) bool {
	for _, k := range quickKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// isLegacyQuickKind 判断一种入站是不是已有的 XHTTP 隧道入站的种类。
func isLegacyQuickKind(kind string) bool {
	for _, k := range quickKindsLegacy {
		if k == kind {
			return true
		}
	}
	return false
}

// isQuickTunnelKind 判断一条已建好的入站能不能走 cf隧道的操作（启动/停止/
// 切换出去）：3 种 WS 一律可以；4 种 XHTTP 只有已有的才可以——以 dedicated
// 标记为准（isQuickDedicated），手写一个没有标记的 xhttp 入站文件不在此列。
// 新建与切换目标不走这里，走 isQuickKind。
func isQuickTunnelKind(n *node) bool {
	if isQuickKind(n.Kind) {
		return true
	}
	return isLegacyQuickKind(n.Kind) && isQuickDedicated(n)
}

// quickUnitName 与脚本 qt_name 一致。
func quickUnitName(kind string, number int) string {
	return fmt.Sprintf("cf-quick-%s-%d", kind, number)
}

// quickUnitExists 单元文件在不在。
func quickUnitExists(unit string) bool {
	if unit == "" || strings.Contains(unit, "/") {
		return false
	}
	return pathExists(filepath.Join(panelPaths().QuickUnitDir, unit+".service"))
}

// quickDedicatedPath 是某条隧道入站的 dedicated 标记文件。
func quickDedicatedPath(kind string, number int) string {
	return filepath.Join(panelPaths().QuickDir, fmt.Sprintf("%s-%d.dedicated", kind, number))
}

// quickBoundUnit 读 dedicated 标记里绑定的单元名（v1.5.30：切换协议不重启
// 隧道后，单元名还留在旧 kind-number 上，绑定关系就存在这个标记文件的内容里；
// 空标记表示默认绑定，单元名就是 quickUnitName）。
// 内容不是合法单元名时返回 ""（按默认绑定处理）。
func quickBoundUnit(kind string, number int) string {
	blob, err := os.ReadFile(quickDedicatedPath(kind, number))
	if err != nil {
		return ""
	}
	u := strings.TrimSpace(string(blob))
	if !strings.HasPrefix(u, "cf-quick-") || strings.ContainsAny(u, "/ \t\r\n") {
		return ""
	}
	return u
}

// quickUnitForNode 返回某条隧道入站当前对应的单元名：标记里有绑定就用绑定的，
// 没有就回落到默认的 quickUnitName。切换不重启隧道后，单元名与入站的
// kind-number 不再一致，全站查单元都要走这里，不要直接拼 quickUnitName。
func quickUnitForNode(n *node) string {
	if n == nil {
		return ""
	}
	if u := quickBoundUnit(n.Kind, n.Number); u != "" {
		return u
	}
	return quickUnitName(n.Kind, n.Number)
}

// quickInboundForUnit 找当前由某单元服务的入站文件：先看 dedicated 标记里
// 有没有绑定这个单元的入站，再看 kind-number 默认名对得上的；都没有返回 ""。
// ExecStartPost 的 -refresh-quick 回调与孤儿判定走这里。
func quickInboundForUnit(unit string) string {
	if unit == "" {
		return ""
	}
	lp := panelPaths()
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return ""
	}
	// 先找绑定，再找默认名：切换不重启隧道后，旧 kind-number 上可能又建了
	// 同名的新入站，默认名会撞上，绑定关系优先。
	fallback := ""
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !knownNodeFile(name) {
			continue
		}
		kind, number, ok := splitNodeFile(name)
		if !ok {
			continue
		}
		if quickBoundUnit(kind, number) == unit {
			return name
		}
		if fallback == "" && quickBoundUnit(kind, number) == "" && quickUnitName(kind, number) == unit {
			fallback = name
		}
	}
	return fallback
}

// quickUnitOwnedBy 返回真正服务 file 这条入站的单元名；单元属于别的入站
// （切换协议后留在旧 kind-number 上）时返回 ""。
func quickUnitOwnedBy(file string, kind string, number int) string {
	if u := quickBoundUnit(kind, number); u != "" {
		return u
	}
	def := quickUnitName(kind, number)
	if quickUnitExists(def) && quickInboundForUnit(def) == file {
		return def
	}
	return ""
}

// quickUnitTaken 判断 kind-number 的默认单元名是否已被别的入站占用。
func quickUnitTaken(kind string, number int) bool {
	def := quickUnitName(kind, number)
	if !quickUnitExists(def) {
		return false
	}
	owner := quickInboundForUnit(def)
	return owner != "" && owner != fmt.Sprintf("%s-%d.json", kind, number)
}

// quickUnitURLPort 读单元文件里的 --url 端口（quickStart 幂等判断用）：
// 读不到或没有 --url 时返回 -1。
func quickUnitURLPort(unit string) int {
	blob, err := os.ReadFile(filepath.Join(panelPaths().QuickUnitDir, unit+".service"))
	if err != nil {
		return -1
	}
	m := quickDiagURLPortRe.FindStringSubmatch(string(blob))
	if m == nil {
		return -1
	}
	p, _ := strconv.Atoi(m[1])
	return p
}

// bindV6OnlyPath 内核 net.ipv6.bindv6only；做成变量方便单测。
var bindV6OnlyPath = "/proc/sys/net/ipv6/bindv6only"

// quickOriginHost 单元 --url 回源写哪个本机地址：面板建的专用入站只听
// 127.0.0.1，写 127.0.0.1；脚本建的入站常听 "::"，bindv6only=0（默认）时
// 同样收 IPv4 回环，也写 127.0.0.1。只有入站只听 ::1，或听 "::" 且
// bindv6only=1（"::" 不收 IPv4）时 127.0.0.1 连不上，这时写 localhost——
// cloudflared 会把 ::1 / 127.0.0.1 都试一遍（与脚本 qt_write_unit 同一规则）。
func quickOriginHost(n *node) string {
	if n == nil {
		return "127.0.0.1"
	}
	switch strings.Trim(n.Listen, "[]") {
	case "::1":
		return "localhost"
	case "::":
		if b, err := os.ReadFile(bindV6OnlyPath); err == nil && strings.TrimSpace(string(b)) == "1" {
			return "localhost"
		}
	}
	return "127.0.0.1"
}

// quickUnitUsesLocalhost 单元 --url 还是旧写法 localhost（v1.8.8 及以前）。
// 入站只听 127.0.0.1，localhost 在部分系统先解析到 ::1，cloudflared 回源
// 会先失败再回退；v1.8.9 起写 127.0.0.1。
func quickUnitUsesLocalhost(unit string) bool {
	blob, err := os.ReadFile(filepath.Join(panelPaths().QuickUnitDir, unit+".service"))
	if err != nil {
		return false
	}
	return strings.Contains(string(blob), "://localhost:")
}

// quickRewriteLocalhostUnit 把旧 localhost 单元按当前入站重写成 127.0.0.1：
// 只重写单元文件 + daemon-reload，不重启隧道（重启会换域名），新写法在
// 隧道下次重启时生效。单元端口与入站端口对不上时不碰（那是另一类问题，
// 由改端口同步 / 诊断处理），只做 localhost → 127.0.0.1 这一项。
func quickRewriteLocalhostUnit(n *node) {
	if n == nil {
		return
	}
	unit := quickUnitForNode(n)
	if !quickUnitUsesLocalhost(unit) || quickUnitURLPort(unit) != n.Port || quickOriginHost(n) != "127.0.0.1" {
		return
	}
	if err := quickWriteUnit(n); err != nil {
		log.Printf("cf隧道单元 %s 改写 --url 为 127.0.0.1 失败（下次再试）: %v", unit, err)
	}
}

// quickRewriteLocalhostUnits 扫一遍全部隧道单元做上面的改写（watchdog 同步时调）。
func quickRewriteLocalhostUnits() {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.QuickUnitDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "cf-quick-") || !strings.HasSuffix(name, ".service") ||
			strings.Contains(name, "watchdog") {
			continue
		}
		unit := strings.TrimSuffix(name, ".service")
		if !quickUnitUsesLocalhost(unit) {
			continue
		}
		file := quickInboundForUnit(unit)
		if file == "" {
			continue
		}
		n, _, err := loadNode(file)
		if err != nil || quickUnitForNode(n) != unit {
			continue
		}
		quickRewriteLocalhostUnit(n)
	}
}

// quickTunnelState 返回 (域名, 是否在跑, 单元是否存在)。
func quickTunnelState(unit string) (string, bool, bool) {
	if unit == "" {
		return "", false, false
	}
	lp := panelPaths()
	exists := quickUnitExists(unit)
	domain := quickDomainFromLog(filepath.Join(lp.QuickDir, unit+".log"))
	active := false
	// 用 systemdAvailable() 而不用 detectService(unit)：单元文件就在
	// /etc/systemd/system 里，quickStart 写单元前已经要求 systemd 在跑，
	// 文件在 + systemd 在跑就够了；detectService 还要真跑一次
	// `systemctl cat`，单测里桩不掉，active 永远是 false。
	if exists && systemdAvailable() {
		if out, err := adminExec("systemctl", "is-active", unit); err == nil {
			active = strings.TrimSpace(out) == "active"
		}
	}
	return domain, active, exists
}

var reTrycloudflare = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

// quickDomainFromLog 从 cloudflared 日志里取最后一次分配的域名。
func quickDomainFromLog(path string) string {
	blob, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	all := reTrycloudflare.FindAllString(string(blob), -1)
	if len(all) == 0 {
		return ""
	}
	return strings.TrimPrefix(all[len(all)-1], "https://")
}

// quickInstallCloudflared 装 cloudflared：已有能跑的就用；否则下官方最新版并校验 SHA256
// （Release 正文 / API digest）与版本号，跟「更新 cloudflared」同一套（v1.7.19 起首次安装也校验）。
func quickInstallCloudflared() error {
	lp := panelPaths()
	if pathExists(lp.QuickBin) {
		if _, err := adminExec(lp.QuickBin, "--version"); err == nil {
			return nil
		}
	}
	tmp, err := os.MkdirTemp("", "cloudflared-install-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	bin, err := fetchVerifiedCloudflared(tmp, nil, nil)
	if err != nil {
		return fmt.Errorf("cloudflared 安装失败：%w", err)
	}
	if err := os.MkdirAll(filepath.Dir(lp.QuickBin), 0755); err != nil {
		return err
	}
	if err := replaceBinaryAtomic(bin, lp.QuickBin); err != nil {
		return err
	}
	if out, err := adminExec(lp.QuickBin, "--version"); err != nil {
		return fmt.Errorf("cloudflared 无法运行：%s", trimOut(out))
	}
	return nil
}

func machineArch() string {
	out, err := adminExec("uname", "-m")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// quickWriteUnit 按脚本模板写 systemd 单元。
func quickWriteUnit(n *node) error {
	if n.Port <= 0 {
		return fmt.Errorf("读不到入站端口")
	}
	lp := panelPaths()
	if err := os.MkdirAll(lp.QuickDir, 0755); err != nil {
		return err
	}
	scheme, extra := "http", ""
	if n.TLS {
		scheme, extra = "https", " --no-tls-verify"
	}
	// v1.5.30：单元名按绑定来（quickUnitForNode），不是按入站 kind-number 现拼——
	// 切换协议不重启隧道后，单元名还留在旧 kind-number 上；强制重启时要重写
	// 的就是原来那个单元文件，而不是新建一个同名文件。
	name := quickUnitForNode(n)
	// ExecStartPost 让 fanout 自己按日志里的新域名刷新链接（以前是 . sb.sh 里的
	// qt_refresh_url）。不再依赖仓库/机器上的任何外部脚本，装到哪都能自洽。
	// v1.5.27：cloudflared 的输出全走 stderr，致命错误（比如开通被 403）
	// 只打在 stderr、--logfile 里没有；把 stdout/stderr 都追加进同一份日志，
	// 失败原因才能在面板里看到。StartLimitIntervalSec=0 关掉启动限速：
	// cloudflared 开通失败时 1 秒多就退出，默认 10 秒 5 次的限速会让单元
	// 进 failed 状态、Restart=always 再也不拉起。
	unit := fmt.Sprintf(`[Unit]
Description=Cloudflare Quick Tunnel for %s-%d
After=network-online.target sing-box.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=HOME=%s
ExecStartPre=/bin/sh -c ': > %s/%s.log'
ExecStart=%s tunnel --no-autoupdate --edge-ip-version auto --protocol http2 --logfile %s/%s.log --url %s://%s:%d%s
ExecStartPost=-%s -refresh-quick %s
StandardOutput=append:%s/%s.log
StandardError=append:%s/%s.log
TimeoutStartSec=90
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, n.Kind, n.Number, lp.QuickDir, lp.QuickDir, name,
		lp.QuickBin, lp.QuickDir, name, scheme, quickOriginHost(n), n.Port, extra,
		fanoutSelfPath(), name, lp.QuickDir, name, lp.QuickDir, name)
	path := filepath.Join(lp.QuickUnitDir, name+".service")
	if err := writeFileAtomic(path, []byte(unit), 0644); err != nil {
		return err
	}
	_, _ = adminExec("systemctl", "daemon-reload")
	return nil
}

// quickSyncWatchdog 有启用的隧道就开守护定时器，全部停掉就关（脚本 qt_sync_watchdog）。
// v1.5.27：除了已启用的单元，.want 标记也算“想要隧道”——quickStart 在 enable
// 之前失败时，单元从没启用过，旧逻辑下 watchdog 根本不会管，隧道就一直停着。
// 这里顺带把没在跑的 .want 隧道拉起来（enable + restart，不等域名）；
// 手动停掉的没有 .want 标记，不会被复活。
func quickSyncWatchdog() {
	quickRewriteLocalhostUnits()
	lp := panelPaths()
	entries, err := os.ReadDir(lp.QuickUnitDir)
	if err != nil {
		entries = nil
	}
	any := false
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "cf-quick-") || !strings.HasSuffix(name, ".service") ||
			strings.Contains(name, "watchdog") {
			continue
		}
		unit := strings.TrimSuffix(name, ".service")
		if quickUnitEnabled(unit) {
			any = true
			break
		}
	}
	// .want 标记：想要隧道但还没跑起来的，拉一把。
	if wants, err := filepath.Glob(filepath.Join(lp.QuickDir, "cf-quick-*.want")); err == nil {
		for _, w := range wants {
			unit := strings.TrimSuffix(filepath.Base(w), ".want")
			any = true
			if !quickUnitEnabled(unit) {
				_, _ = adminExec("systemctl", "enable", unit)
			}
			// activating（正在起，ExecStartPost 等域名中）不打断；其余非 active 的
			// 用 --no-block 排队重启，不在这里同步等（崩溃循环的隧道会把启停
			// 别的隧道的请求拖很久）。
			out, _ := adminExec("systemctl", "is-active", unit)
			switch strings.TrimSpace(out) {
			case "active", "activating", "reloading":
			default:
				_, _ = adminExec("systemctl", "restart", "--no-block", unit)
			}
		}
	}
	if any {
		// v1.7.2：每次都对一遍（内容没变不落盘、不 daemon-reload），老安装也能拿到新版守护脚本
		quickInstallWatchdog()
		_, _ = adminExec("systemctl", "enable", "--now", "cf-quick-watchdog.timer")
	} else {
		_, _ = adminExec("systemctl", "disable", "--now", "cf-quick-watchdog.timer")
	}
}

// quickInstallWatchdog 装守护脚本与定时器（与脚本 qt_install_watchdog 同样的文件）。
func quickInstallWatchdog() {
	lp := panelPaths()
	_ = os.MkdirAll(lp.QuickDir, 0755)
	script := fmt.Sprintf(`#!/bin/bash
# CF 临时隧道守护：只检查"已启用"的隧道，手动停止的不会被拉起
QT_DIR="%s"
# .want 标记：想要隧道但还没跑起来的（比如 quickStart 在 enable 之前失败），拉起来。
# 手动停掉的没有这个标记，不会复活。
for want in "${QT_DIR}"/cf-quick-*.want; do
    [ -f "$want" ] || continue
    name=$(basename "$want" .want)
    [ "$name" = "cf-quick-watchdog" ] && continue
    if ! systemctl is-active --quiet "$name"; then
        echo "$(date '+%%F %%T') ${name} 想运行但未在跑，拉起" >> "${QT_DIR}/watchdog.log"
        systemctl enable --now "$name" 2>/dev/null; systemctl restart --no-block "$name"
    fi
done
for unit in /etc/systemd/system/cf-quick-*.service; do
    [ -f "$unit" ] || continue
    name=$(basename "$unit" .service)
    [ "$name" = "cf-quick-watchdog" ] && continue
    systemctl is-enabled --quiet "$name" 2>/dev/null || continue
    fail_file="${QT_DIR}/${name}.fail"
    if ! systemctl is-active --quiet "$name"; then
        echo "$(date '+%%F %%T') ${name} 未运行，重启" >> "${QT_DIR}/watchdog.log"
        systemctl restart --no-block "$name"; rm -f "$fail_file"; continue
    fi
    domain=$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "${QT_DIR}/${name}.log" 2>/dev/null | tail -n1 | sed 's#https://##')
    if [ -z "$domain" ]; then
        since=$(systemctl show -p ActiveEnterTimestamp --value "$name")
        start_ts=$(date -d "$since" +%%s 2>/dev/null || echo 0)
        if [ $(( $(date +%%s) - start_ts )) -gt 90 ]; then
            echo "$(date '+%%F %%T') ${name} 无域名，重启" >> "${QT_DIR}/watchdog.log"
            systemctl restart --no-block "$name"; rm -f "$fail_file"
        fi
        continue
    fi
    code=$(curl -s -o /dev/null -m 10 -w '%%{http_code}' "https://${domain}/" 2>/dev/null)
    case "$code" in
        000|502|530|1033)
            n=$(( $(cat "$fail_file" 2>/dev/null || echo 0) + 1 ))
            echo "$n" > "$fail_file"
            if [ "$n" -ge 2 ]; then
                echo "$(date '+%%F %%T') ${name} 域名 ${domain} 失效(${code})，重启" >> "${QT_DIR}/watchdog.log"
                systemctl restart --no-block "$name"; rm -f "$fail_file"
            fi ;;
        *) rm -f "$fail_file" ;;
    esac
done
# 超过 400 行才截到 200 行（以前每 2 分钟无条件重写一遍日志文件）
if [ -f "${QT_DIR}/watchdog.log" ] && [ "$(wc -l < "${QT_DIR}/watchdog.log")" -gt 400 ]; then
    tail -n 200 "${QT_DIR}/watchdog.log" > "${QT_DIR}/watchdog.log.tmp" && mv -f "${QT_DIR}/watchdog.log.tmp" "${QT_DIR}/watchdog.log"
fi
`, lp.QuickDir)
	changed := false
	put := func(path string, body []byte, mode os.FileMode) {
		if sameFileContent(path, body, mode) {
			return
		}
		if writeFileAtomic(path, body, mode) == nil {
			changed = true
		}
	}
	put(filepath.Join(lp.QuickDir, "watchdog.sh"), []byte(script), 0755)
	// LogLevelMax=notice：每 2 分钟一次的 Starting/Finished 不进 journald（小内存机器上 journald 很占内存）
	unit := fmt.Sprintf("[Unit]\nDescription=Cloudflare Quick Tunnel Watchdog\n\n[Service]\nType=oneshot\nExecStart=%s/watchdog.sh\nLogLevelMax=notice\n",
		lp.QuickDir)
	put(filepath.Join(lp.QuickUnitDir, "cf-quick-watchdog.service"), []byte(unit), 0644)
	timer := `[Unit]
Description=Cloudflare Quick Tunnel Watchdog Timer

[Timer]
OnBootSec=3min
OnUnitActiveSec=2min
AccuracySec=30s

[Install]
WantedBy=timers.target
`
	put(filepath.Join(lp.QuickUnitDir, "cf-quick-watchdog.timer"), []byte(timer), 0644)
	if changed {
		_, _ = adminExec("systemctl", "daemon-reload")
	}
}

// quickStartWait 是 quickStart 等 cloudflared 分配域名的最长等待（默认 45 秒）。
// 做成变量方便单测改小；生产不要改。
var quickStartWait = 45 * time.Second

// quickSwitchKeepUnitWaitTries 是切换协议不重启隧道时、等旧单元日志里出现
// 域名的轮询次数（每次 1 秒，默认 5 次）。旧隧道在跑时域名一般已经在日志里，
// 等不到就回滚，不硬切。
var quickSwitchKeepUnitWaitTries = 5

// quickUnitEnabled 查一个隧道单元是不是开机自启（is-enabled）。
// 切换协议时用它判断“这条隧道是不是应该在跑”：手动停掉的（quickStop 会
// disable）不自动拉起；只看 is-active 会误判——进程刚崩、正在 auto-restart
// 或 systemd 还没拉起来时 is-active 都不是 active，切换就会悄悄丢隧道
// （v1.5.26 的 bug：wasActive 取 n.QuickOn，用户切到 vless-xhttp 后隧道
// 直接没了，界面还报切换成功）。
func quickUnitEnabled(unit string) bool {
	if unit == "" || strings.Contains(unit, "/") {
		return false
	}
	out, err := adminExec("systemctl", "is-enabled", unit)
	return err == nil && strings.TrimSpace(out) == "enabled"
}

// quickWantFile 是“这条隧道应该在跑”的意愿标记。quickStart 写、quickStop /
// quickRemove 删。watchdog 只认这个标记（+ 已启用的单元）来拉起隧道，
// 手动停掉的没有标记，不会被复活。
func quickWantFile(unit string) string {
	return filepath.Join(panelPaths().QuickDir, unit+".want")
}

// quickFailFile 存某条隧道最后一次启动失败的原因（quickStart /
// quickRefreshUnit 写，界面读；成功或手动停止时清掉）。
func quickFailFile(unit string) string {
	return filepath.Join(panelPaths().QuickDir, unit+".lastfail")
}

// quickLogTail 取 cloudflared 日志最后 n 行（空行去掉，每行截到 200 字）。
// 失败原因要原样展示：cloudflared 拿不到域名时，真正的错误（比如 403）
// 只打在 stderr 里，--logfile 里只有 "Requesting new quick Tunnel..."
// 这一行，单看日志文件根本不知道为什么失败。
func quickLogTail(unit string, n int) []string {
	blob, err := os.ReadFile(filepath.Join(panelPaths().QuickDir, unit+".log"))
	if err != nil {
		return nil
	}
	var lines []string
	for _, l := range strings.Split(string(blob), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if len(l) > 200 {
			l = l[:200] + "…"
		}
		lines = append(lines, l)
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// quickRecordFail 把一次启动失败的原因写进 .lastfail（界面上的“最后失败原因”）。
func quickRecordFail(unit, reason string) {
	if unit == "" {
		return
	}
	var b strings.Builder
	b.WriteString(time.Now().Format("2006-01-02 15:04:05") + "\n")
	b.WriteString(reason + "\n")
	if tail := quickLogTail(unit, 5); len(tail) > 0 {
		b.WriteString("cloudflared 日志：\n" + strings.Join(tail, "\n") + "\n")
	}
	_ = writeFileAtomic(quickFailFile(unit), []byte(b.String()), 0644)
}

// quickReadFail 读某条隧道的最后失败原因，没有返回 ""。
func quickReadFail(unit string) string {
	if unit == "" {
		return ""
	}
	blob, err := os.ReadFile(quickFailFile(unit))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(blob))
}

// quickClearFail 清掉某条隧道的失败记录（隧道起来了，或用户手动停了）。
func quickClearFail(unit string) {
	if unit == "" {
		return
	}
	_ = os.Remove(quickFailFile(unit))
}

// quickStart 启动（或重启）临时隧道，等 Cloudflare 分配域名后把链接更新。
// systemdAvailable 判断是不是 systemd 系统。做成变量方便单测假装有 systemd。
var systemdAvailable = func() bool {
	st, err := os.Stat("/run/systemd/system")
	return err == nil && st.IsDir()
}

// quickStart 启动一条 cf隧道：幂等——对应单元已经在跑、回源端口也对得上时，
// 不再重建单元、不再重启进程（重启会换一个新域名），只等日志里的域名并刷新
// 链接；想强制重启换域名用 quickStartForce（卡片/弹窗的“重启”按钮）。
// 这样重复点启动不会再起第二个 cloudflared 去抢同一个端口，切换协议不重启
// 隧道的回滚重拉也不会把还活着的隧道重启掉。
func quickStart(file string) (*node, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	// v1.5.32：XHTTP 不再新建，但已有的 XHTTP 隧道（有 dedicated 标记）
	// 启动还要走通；手写没有标记的 xhttp 入站不在此列。
	if !isQuickTunnelKind(n) {
		return nil, fmt.Errorf("%s 类型的入站不支持 cf隧道（只支持 WS / XHTTP 类）", n.Kind)
	}
	if !systemdAvailable() {
		return nil, fmt.Errorf("cf隧道目前只支持 systemd 系统")
	}
	unit := quickUnitForNode(n)
	if quickUnitExists(unit) && quickUnitActive(unit) && quickUnitURLPort(unit) == n.Port {
		// 已经在跑：等域名并刷新链接，不碰进程。旧 localhost 单元顺手改写成
		// 127.0.0.1（只写文件，不重启，下次重启生效）。
		quickRewriteLocalhostUnit(n)
		lp := panelPaths()
		domain := ""
		deadline := time.Now().Add(quickStartWait)
		for time.Now().Before(deadline) {
			domain = quickDomainFromLog(filepath.Join(lp.QuickDir, unit+".log"))
			if domain != "" {
				break
			}
			time.Sleep(time.Second)
		}
		if domain == "" {
			err := fmt.Errorf("%d 秒内没拿到 cf隧道域名，日志：%s", int(quickStartWait.Seconds()), filepath.Join(lp.QuickDir, unit+".log"))
			quickRecordFail(unit, err.Error())
			return nil, err
		}
		if err := quickRefreshLink(n, domain); err != nil {
			quickRecordFail(unit, err.Error())
			return nil, err
		}
		n.QuickDomain, n.QuickOn = domain, true
		return n, nil
	}
	return quickStartForceNode(n)
}

// quickStartForce 强制启动（重启）一条 cf隧道：重建单元、重启进程，会换一个
// 新域名。卡片/弹窗的“重启”按钮与“重启（换域名）”走这里；“启动”走幂等的
// quickStart。
func quickStartForce(file string) (*node, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	// v1.5.32：与 quickStart 同理，已有的 XHTTP 隧道强制重启也要走通。
	if !isQuickTunnelKind(n) {
		return nil, fmt.Errorf("%s 类型的入站不支持 cf隧道（只支持 WS / XHTTP 类）", n.Kind)
	}
	if !systemdAvailable() {
		return nil, fmt.Errorf("cf隧道目前只支持 systemd 系统")
	}
	return quickStartForceNode(n)
}

// quickPortConflict 查配置目录里已有入站是否占用 TCP port（sing-box 没在
// 跑时 portInUse 的监听探测查不到，重复端口写进配置会让 sing-box 起不来）。
// excludeFile 是改端口时自己的文件。返回占用者的 tag，无冲突返回空。
func quickPortConflict(port int, excludeFile string) string {
	for _, a := range scanAdopted(panelPaths().ConfDir) {
		if a.Port != port || a.File == excludeFile {
			continue
		}
		switch a.Type {
		case "hysteria2", "tuic", "wireguard":
			continue // UDP 入站与隧道 TCP 端口可共存
		}
		return a.Tag
	}
	return ""
}

// quickSyncAfterPortChange 临时隧道入站改端口后同步 cloudflared 单元：
// 单元 --url 必须指向新端口。隧道在跑（或想要它跑：.want 标记/已启用）时
// 重写单元并重启进程（quick 隧道重启会换新域名，链接由 quickRefreshLink
// 跟着更新）；手动停掉的只重写单元文件不启动，下次启动即指向新端口。
// 没有单元（从没启动过）什么都不做，首次启动时按入站端口写单元。
func quickSyncAfterPortChange(n *node) error {
	unit := quickUnitForNode(n)
	if !quickUnitExists(unit) {
		return nil
	}
	if quickUnitActive(unit) || pathExists(quickWantFile(unit)) || quickUnitEnabled(unit) {
		if !systemdAvailable() {
			return fmt.Errorf("cf隧道目前只支持 systemd 系统，单元 --url 未同步到新端口 %d", n.Port)
		}
		_, err := quickStartForceNode(n)
		return err
	}
	return quickWriteUnit(n)
}

// quickPortNode 返回占用 port 的临时隧道节点（没有返回 nil）：隧道端口
// 只听回环、定版不对外放行，防火墙放行入口靠它拦截。
func quickPortNode(port int) *node {
	nodes, err := listNodes()
	if err != nil {
		return nil
	}
	for _, n := range nodes {
		if n.Quick && n.Port == port {
			return n
		}
	}
	return nil
}

// quickStartForceNode 是“真启动”的那段流程（装 cloudflared、写单元、enable、
// restart、等域名、刷新链接），quickStart（幂等未命中时）与 quickStartForce
// 共用。单元名按绑定来（quickWriteUnit 内部走 quickUnitForNode）。
func quickStartForceNode(n *node) (*node, error) {
	unit := quickUnitForNode(n)
	if err := quickInstallCloudflared(); err != nil {
		quickRecordFail(unit, err.Error())
		return nil, err
	}
	if err := quickWriteUnit(n); err != nil {
		quickRecordFail(unit, err.Error())
		return nil, err
	}
	// 先写意愿标记再 enable：enable 之前失败（比如 systemctl 出问题），
	// watchdog 也能凭这个标记把隧道拉起来，而不是永远停着。
	_ = writeFileAtomic(quickWantFile(unit), nil, 0644)
	_, _ = adminExec("systemctl", "enable", unit)
	if out, err := adminExec("systemctl", "restart", unit); err != nil {
		err = fmt.Errorf("启动 cf隧道失败：%s", trimOut(out))
		quickRecordFail(unit, err.Error())
		return nil, err
	}
	quickSyncWatchdog()

	lp := panelPaths()
	domain := ""
	deadline := time.Now().Add(quickStartWait)
	for time.Now().Before(deadline) {
		domain = quickDomainFromLog(filepath.Join(lp.QuickDir, unit+".log"))
		if domain != "" {
			break
		}
		time.Sleep(time.Second)
	}
	if domain == "" {
		err := fmt.Errorf("%d 秒内没拿到 cf隧道域名，日志：%s", int(quickStartWait.Seconds()), filepath.Join(lp.QuickDir, unit+".log"))
		// 失败也要保持启用状态：单元已 enable、.want 标记还在，watchdog
		// 会接手重试，不会一直停着。
		quickRecordFail(unit, err.Error())
		return nil, err
	}
	if err := quickRefreshLink(n, domain); err != nil {
		quickRecordFail(unit, err.Error())
		return nil, err
	}
	n.QuickDomain, n.QuickOn = domain, true
	return n, nil
}

// quickStop 停止隧道：进程退出、取消自启，链接从订阅里暂时拿掉。
// 手动停止会删掉 .want 标记，watchdog 不会把它复活；失败记录也清掉，
// 免得下次打开还挂着一条过期的失败原因。
func quickStop(file string) error {
	n, _, err := loadNode(file)
	if err != nil {
		// 入站文件已删的孤儿单元：按文件名拆类型/编号，直接拆单元、
		// 清标记，不留一个指着已删入站的 cloudflared 在跑。
		if kind, number, ok := splitNodeFile(file); ok {
			quickRemove(kind, number)
			return nil
		}
		return err
	}
	unit := quickUnitForNode(n)
	_, _ = adminExec("systemctl", "disable", "--now", unit)
	_ = os.Remove(quickWantFile(unit))
	quickClearFail(unit)
	lp := panelPaths()
	_ = os.Remove(filepath.Join(lp.QuickDir, unit+".fail"))
	quickLinkMu.Lock()
	err = stripQuickLinks(n)
	quickLinkMu.Unlock()
	if err != nil {
		return err
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	quickSyncWatchdog()
	return nil
}

// quickReloadWaitTries 是重载时等日志里出现域名的轮询次数（每次 1 秒）。
// 单测里改小，免得真等 10 秒。
var quickReloadWaitTries = 10

// quickReload 重载一条 cf 隧道：不重启隧道进程，只重读当前日志里的域名，
// 刷新链接与订阅。隧道没在跑、日志里还没有域名时不瞎等，直接报错让界面
// 重新检查一次状态并显示结果（v1.5.28 卡片上的“重载”按钮）。
// 成功返回当前域名。
func quickReload(file string) (string, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return "", err
	}
	unit := quickUnitForNode(n)
	lp := panelPaths()
	dom, active, exists := quickTunnelState(unit)
	if !exists || !active {
		return "", fmt.Errorf("cf隧道未运行，先点启动")
	}
	if dom == "" {
		// 刚重启完、域名还没写进日志时短等几秒，别让用户反复点。
		for i := 0; i < quickReloadWaitTries; i++ {
			time.Sleep(time.Second)
			if d := quickDomainFromLog(filepath.Join(lp.QuickDir, unit+".log")); d != "" {
				dom = d
				break
			}
		}
	}
	if dom == "" {
		return "", fmt.Errorf("日志里还没有 cf隧道域名，稍后再点重载")
	}
	if err := quickRefreshLink(n, dom); err != nil {
		return "", err
	}
	return dom, nil
}

// quickReadLogTail 读某条 cf 隧道的 cloudflared 日志尾巴（最后 n 行原样，
// 不截断）；没有日志返回 ""。
func quickReadLogTail(unit string, n int) string {
	if unit == "" || strings.Contains(unit, "/") {
		return ""
	}
	blob, err := os.ReadFile(filepath.Join(panelPaths().QuickDir, unit+".log"))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(blob), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// quickRemoveUnit 按单元名彻底删掉一个隧道单元（disable --now、删单元文件、
// 日志、失败记录、.want 标记），并 daemon-reload。只删这一个单元，不碰别的；
// dedicated 标记由调用方处理（quickRemove 删，切换回滚删新标记）。
func quickRemoveUnit(unit string) {
	if unit == "" || strings.Contains(unit, "/") {
		return
	}
	lp := panelPaths()
	_, _ = adminExec("systemctl", "disable", "--now", unit)
	_ = os.Remove(filepath.Join(lp.QuickUnitDir, unit+".service"))
	_ = os.Remove(filepath.Join(lp.QuickDir, unit+".log"))
	_ = os.Remove(filepath.Join(lp.QuickDir, unit+".fail"))
	_ = os.Remove(quickWantFile(unit))
	_ = os.Remove(quickFailFile(unit))
	_, _ = adminExec("systemctl", "daemon-reload")
}

// quickRemove 彻底删掉某条入站对应的隧道单元（删入站 / 切协议时用）：
// 先按 dedicated 标记里的绑定找到真正服务这条入站的单元（切换不重启隧道后，
// 单元名还留在旧 kind-number 上，直接拼默认名会删错、或删不到），再删那个
// 单元与标记。
func quickRemove(kind string, number int) {
	unit := quickBoundUnit(kind, number)
	if unit == "" {
		unit = quickUnitName(kind, number)
	}
	quickRemoveUnit(unit)
	_ = os.Remove(quickDedicatedPath(kind, number))
}

// quickDomainWaitTries 是等日志里出现域名的轮询次数（每次 1 秒）。
// 与 qt_refresh_url 的 40 次对齐；单测里改小，免得真等 40 秒。
var quickDomainWaitTries = 40

// quickRefreshUnit 是 `fanout -refresh-quick <单元名>` 的实现：等 cloudflared 日志里
// 出现域名后，把对应入站的临时隧道链接重写一遍。
//
// 由 systemd 单元的 ExecStartPost 调起（见 quickWriteUnit）。对齐 sing-box-08.sh 里
// qt_refresh_url 的做法：最多等 40 秒，拿不到就把原因写到 stderr 并返回非 0。
func quickRefreshUnit(unit string) int {
	if !strings.HasPrefix(unit, "cf-quick-") || strings.Contains(unit, "/") {
		fmt.Fprintf(os.Stderr, "单元名不合法: %q\n", unit)
		return 2
	}
	lp := panelPaths()

	logPath := filepath.Join(lp.QuickDir, unit+".log")
	domain := ""
	for i := 0; i < quickDomainWaitTries; i++ {
		if d := quickDomainFromLog(logPath); d != "" {
			domain = d
			break
		}
		time.Sleep(time.Second)
	}
	if domain == "" {
		msg := fmt.Sprintf("%s %d 秒内没等到 cf隧道域名", unit, quickDomainWaitTries)
		fmt.Fprintln(os.Stderr, msg)
		quickRecordFail(unit, msg)
		return 1
	}

	// 只按绑定找对应入站，不跑 fillNodeRuntime：这一步在隧道启动路径上，
	// 不该为了刷新一条链接去调 nft。切换不重启隧道后单元名还留在旧 kind-number
	// 上，按 kind-number 现拼会去读已被删掉的旧文件。
	file := quickInboundForUnit(unit)
	if file == "" {
		fmt.Fprintf(os.Stderr, "没有找到 %s 对应的入站\n", unit)
		return 1
	}
	doc, err := readNodeDoc(file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读 %s 失败: %v\n", file, err)
		return 1
	}
	n := describeNode(file, doc)
	if n == nil {
		fmt.Fprintf(os.Stderr, "没有找到 %s 对应的入站\n", unit)
		return 1
	}
	if err := quickRefreshLink(n, domain); err != nil {
		fmt.Fprintf(os.Stderr, "刷新 %s 的链接失败: %v\n", unit, err)
		return 1
	}
	return 0
}

// quickReconcileDomains 临时隧道域名自动对账（v1.10.24）：watchdog 自动
// 拉起、VPS 重启、ExecStartPost 等域名超时或刷新失败时，新域名只进
// cloudflared 日志，链接文件与订阅还是旧域名（界面现读日志显示新域名，
// 更迷惑）。面板进程每 5 秒比对一次：日志当前域名拼出的链接与链接文件
// 里的不一致就 quickRefreshLink 刷新链接+订阅，启动时先对一次补重启
// 换的域名。只管「想要运行」的隧道（.want 标记或单元已启用，与
// watchdog 同口径）；手动停掉的没有标记、不启用，日志里留着旧域名也
// 不复活链接。隧道停掉/日志还没域名时跳过，不清链接、不动 qtpending
// 暂存语义。域名没变时链接逐字相同，不重复写盘。子机 agent 同一
// 二进制同逻辑，主面板跨 VPS 每 5 秒检查自然拿到新链接。
func quickReconcileDomains() {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.QuickUnitDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "cf-quick-") || !strings.HasSuffix(name, ".service") ||
			strings.Contains(name, "watchdog") {
			continue
		}
		unit := strings.TrimSuffix(name, ".service")
		if !pathExists(quickWantFile(unit)) && !quickUnitEnabled(unit) {
			continue
		}
		domain := quickDomainFromLog(filepath.Join(lp.QuickDir, unit+".log"))
		if domain == "" {
			continue
		}
		file := quickInboundForUnit(unit)
		if file == "" {
			continue
		}
		n, _, err := loadNode(file)
		if err != nil || n == nil {
			continue
		}
		want, err := quickTunnelLink(n, domain)
		if err != nil {
			continue
		}
		blob, _ := os.ReadFile(nodeURLFile(n))
		current := false
		for _, line := range strings.Split(string(blob), "\n") {
			if strings.TrimSpace(line) == want {
				current = true
				break
			}
		}
		if current {
			continue
		}
		// 刷新前再确认还想要运行：与手动停隧道竞态时不把死链接写回。
		if !pathExists(quickWantFile(unit)) && !quickUnitEnabled(unit) {
			continue
		}
		if err := quickRefreshLink(n, domain); err != nil {
			log.Printf("临时隧道 %s 域名对账刷新链接失败（下分钟再试）: %v", unit, err)
			continue
		}
		log.Printf("临时隧道 %s 域名已变，对账刷新链接与订阅: %s", unit, domain)
	}
}

// fanoutSelfPath 返回当前程序路径，写进临时隧道单元的 ExecStartPost。
// 允许单测替换掉，免得测试里把测试二进制当成 fanout。
var fanoutSelfPath = func() string {
	if p, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			return resolved
		}
		return p
	}
	return "/usr/local/bin/fanout"
}

// quickRefreshLink 按当前临时域名重写节点链接（脚本 qt_refresh_url 的 Go 版）。
// quickTunnelLink 只拼隧道链接字符串，不写盘（v1.5.29：诊断里拿它当
// “面板当前应生成的链接”，与链接文件里的实际链接逐项比对）。
func quickTunnelLink(n *node, domain string) (string, error) {
	if domain == "" {
		return "", fmt.Errorf("没有隧道域名")
	}
	uuid, password := "", ""
	if len(n.Users) > 0 {
		uuid, password = n.Users[0].UUID, n.Users[0].Password
	}
	path := n.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	remark := nodeRemarkEmoji + "临时隧道"
	if !isQuickDedicated(n) {
		remark = fmt.Sprintf("%s临时隧道-%s-%d", nodeRemarkEmoji, n.Kind, n.Number)
	}
	eq := urlEscape(remark)
	host := cdnPreferredHost

	var link string
	switch n.Kind {
	case "vless-ws":
		link = fmt.Sprintf("vless://%s@%s:443?ed=2048&eh=Sec-WebSocket-Protocol&%s&security=tls&sni=%s&type=ws&host=%s&path=%s?ed=2048#%s",
			uuid, host, vlessEncParam(n), domain, domain, path, eq)
	case "vmess-ws":
		vm := map[string]any{
			"v": "2", "ps": remark, "add": host, "port": "443", "id": uuid,
			"aid": "0", "encryption": "auto", "net": "ws", "type": "auto",
			"host": domain, "path": path + "?ed=2048", "tls": "tls", "sni": domain,
			"alpn": "", "fp": "firefox", "allowInsecure": false,
		}
		link = vmessLink(vm)
	case "trojan-ws":
		link = fmt.Sprintf("trojan://%s@%s:443?ed=2048&eh=Sec-WebSocket-Protocol&security=tls&sni=%s&type=ws&host=%s&path=%s?ed=2048#%s",
			password, host, domain, domain, path, eq)
	case "vless-xhttp", "xhttp-udp-tls":
		// xhttp-udp-tls 的隧道形态与 vless-xhttp 相同：TLS 由 trycloudflare
		// 边缘终结，链接里不带 alpn=h3（CDN 的 enableCDN 里两者也是同一分支）。
		link = fmt.Sprintf("vless://%s@%s:443?%s&security=tls&sni=%s&type=xhttp&host=%s&path=%s#%s",
			uuid, host, vlessEncParam(n), domain, domain, path, eq)
	case "vmess-xhttp":
		vm := map[string]any{
			"v": "2", "ps": remark, "add": host, "port": "443", "id": uuid,
			"aid": "0", "encryption": "auto", "net": "xhttp", "type": "auto",
			"host": domain, "path": path, "tls": "tls", "sni": domain,
			"alpn": "", "fp": "firefox", "allowInsecure": false,
		}
		link = vmessLink(vm)
	case "trojan-xhttp":
		link = fmt.Sprintf("trojan://%s@%s:443?security=tls&sni=%s&type=xhttp&host=%s&path=%s#%s",
			password, host, domain, domain, path, eq)
	default:
		return "", fmt.Errorf("%s 不支持 cf隧道链接", n.Kind)
	}
	return link, nil
}

// quickLinkMu 串行化链接文件重写：域名对账与面板手动操作
// （启动/重启/重载、ExecStartPost 回调是另一个进程不在此列）可能同时
// 写同一份 url 文件，锁内读-改-写避免互相覆盖。
var quickLinkMu sync.Mutex

func quickRefreshLink(n *node, domain string) error {
	quickLinkMu.Lock()
	defer quickLinkMu.Unlock()
	link, err := quickTunnelLink(n, domain)
	if err != nil {
		return err
	}

	urlFile := nodeURLFile(n)
	_ = stripQuickLinks(n)
	blob, _ := os.ReadFile(urlFile)
	body := strings.TrimRight(string(blob), "\n")
	if body != "" {
		body += "\n"
	}
	body += link + "\n"
	if err := writeFileAtomic(urlFile, []byte(body), 0644); err != nil {
		return err
	}
	// 隧道链接写出来了，说明隧道是活的，失败记录清掉。
	quickClearFail(quickUnitForNode(n))
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	return nil
}

// isQuickDedicated 判断是不是「添加临时隧道」专门建的入站。
func isQuickDedicated(n *node) bool {
	lp := panelPaths()
	if pathExists(filepath.Join(lp.QuickDir, fmt.Sprintf("%s-%d.dedicated", n.Kind, n.Number))) {
		return true
	}
	return n.Listen == "127.0.0.1" && quickUnitExists(quickUnitName(n.Kind, n.Number))
}

// stripQuickLinks 从链接文件里删掉临时隧道链接（按备注识别）。
func stripQuickLinks(n *node) error {
	urlFile := nodeURLFile(n)
	blob, err := os.ReadFile(urlFile)
	if err != nil {
		return nil
	}
	var kept []string
	for _, line := range strings.Split(string(blob), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if isQuickLink(line) {
			continue
		}
		kept = append(kept, line)
	}
	return writeFileAtomic(urlFile, []byte(strings.Join(kept, "\n")+"\n"), 0644)
}

// isQuickLink 备注里含「临时隧道」或旧版 QuickTunnel- 的链接。
func isQuickLink(line string) bool {
	remark := linkRemark(line)
	return strings.Contains(remark, "临时隧道") || strings.Contains(remark, "QuickTunnel-")
}

// unescapePath 是 url.QueryUnescape 的薄封装（避免各处都 import net/url）。
func unescapePath(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), nil
}

// quickResetCreds 重置临时隧道入站的 UUID 与 WS 路径（脚本 qt_reset_credentials）。
func quickResetCreds(file string) (string, string, error) {
	n, doc, err := loadNode(file)
	if err != nil {
		return "", "", err
	}
	ib := firstInbound(doc)
	if ib == nil {
		return "", "", fmt.Errorf("入站配置为空")
	}
	users := inboundUserMaps(ib)
	if len(users) == 0 {
		return "", "", fmt.Errorf("入站里没有用户")
	}
	newUUID := newUUID()
	suffix := "-ws"
	if strings.Contains(n.Kind, "xhttp") {
		suffix = "-xhttp"
	}
	newPath := "/" + randomHex(6) + suffix
	if users[0]["uuid"] != nil {
		users[0]["uuid"] = newUUID
	} else {
		users[0]["password"] = newUUID
	}
	tr := obj(ib["transport"])
	if tr == nil {
		tr = map[string]any{"type": "ws", "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
		ib["transport"] = tr
	}
	tr["path"] = newPath
	if err := saveNodeDoc(file, doc); err != nil {
		return "", "", err
	}
	_ = applySingboxReload()
	if unit := quickUnitForNode(n); quickUnitExists(unit) {
		if n.QuickOn {
			if dom := quickDomainFromLog(filepath.Join(panelPaths().QuickDir, unit+".log")); dom != "" {
				if fresh, _, err := loadNode(file); err == nil {
					_ = quickRefreshLink(fresh, dom)
				}
			}
		}
	}
	return newUUID, newPath, nil
}

// quickTargetShape 返回切换目标的入站协议与传输类型。
// xhttp-udp-tls 本质是 VLESS + xhttp（"udp" 只体现在防火墙放行，见 REPORT.md §7），
// 隧道形态与 vless-xhttp 相同：不配 TLS，TLS 由 trycloudflare 边缘终结。
func quickTargetShape(target string) (proto, transport string) {
	switch target {
	case "vmess-ws", "vmess-xhttp":
		proto = "vmess"
	case "vless-ws", "vless-xhttp", "xhttp-udp-tls":
		proto = "vless"
	case "trojan-ws", "trojan-xhttp":
		proto = "trojan"
	}
	switch target {
	case "vmess-xhttp", "vless-xhttp", "trojan-xhttp", "xhttp-udp-tls":
		transport = "xhttp"
	default:
		transport = "ws"
	}
	return proto, transport
}

// quickSwitchProtocol 在临时隧道协议之间切换（脚本 qt_switch_protocol）。
//
// v1.5.26 从“只切 WS”扩到 7 种互切；v1.5.32 缩回 3 种 WS 互切：
// XHTTP 4 种不再是切换目标（免费 cf 隧道边缘不支持 XHTTP 流式响应，
// 走真实 trycloudflare 隧道带不动实际流量）；但已有的 XHTTP 隧道入站
// 还是切换的源——切回 WS 要走通，源检查走 isQuickTunnelKind。
// 端口、路径、用户保持不变；VLESS 之间切换时 decryption 原样保留（加密跟着走），
// 切出 VLESS 时删掉 decryption（vmess/trojan 入站没有这个字段，留着会被
// sing-box check 以 unknown field 拒掉）。
// quickSwitchMu 串行化切换协议：切换要删旧文件、建新文件，
// 两个切换并发跑时，后到的那个会在旧文件已被删掉后去读它，
// 界面上就是图 2 那种“open …: no such file”裸错误（v1.5.29）。
// 第二个直接报“正在切换”，不等也不重跑。
var quickSwitchMu sync.Mutex

func quickSwitchProtocol(file, target string) (*node, error) {
	if !quickSwitchMu.TryLock() {
		return nil, fmt.Errorf("正在切换协议，请稍候再试")
	}
	defer quickSwitchMu.Unlock()
	confMu.Lock()
	defer confMu.Unlock()
	n, doc, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	if !isQuickTunnelKind(n) {
		return nil, fmt.Errorf("只有 WS / XHTTP 类 cf隧道能切换协议")
	}
	if !isQuickDedicated(n) {
		return nil, fmt.Errorf("这不是 cf隧道专用入站")
	}
	if target == "" {
		// 老按钮的默认行为：VLESS WS 与 VMess WS 互切。
		if n.Kind == "vless-ws" {
			target = "vmess-ws"
		} else {
			target = "vless-ws"
		}
	}
	if !isQuickKind(target) {
		return nil, fmt.Errorf("只能切到 cf隧道支持的协议：%s", strings.Join(quickKinds, "、"))
	}
	if target == n.Kind {
		return nil, fmt.Errorf("已经是 %s 了", target)
	}
	newProto, newTransport := quickTargetShape(target)
	number := nextNodeNumber(target)
	if number == 0 {
		return nil, fmt.Errorf("编号用完了")
	}
	ib := firstInbound(doc)
	users := inboundUserMaps(ib)
	var kept []any
	for _, u := range users {
		// 凭据只有一个值：vless/vmess 用 uuid，trojan 用 password；源入站里
		// 哪个字段有就取哪个，切到目标协议时按目标协议的字段名写回去
		// （老代码一律写 uuid，切到 trojan 会被 sing-box check 以
		// unknown field "uuid" 拒掉，入站建不出来）。
		cred := str(u["uuid"])
		if cred == "" {
			cred = str(u["password"])
		}
		m := map[string]any{"name": u["name"]}
		if newProto == "trojan" {
			m["password"] = cred
		} else {
			m["uuid"] = cred
		}
		kept = append(kept, m)
	}
	// 路径保持不变（用户订阅按备注匹配，路径一变旧链接就废了）
	path := "/"
	if tr := obj(ib["transport"]); tr != nil {
		if p := str(tr["path"]); p != "" {
			path = p
		}
	}
	ib["type"] = newProto
	ib["tag"] = fmt.Sprintf("%s-%d", target, number)
	ib["users"] = kept
	if newProto != "vless" {
		delete(ib, "decryption")
	}
	addPlaceholderUser(ib)
	if newTransport == "xhttp" {
		ib["transport"] = map[string]any{"type": "xhttp", "path": path}
	} else {
		ib["transport"] = map[string]any{
			"type": "ws", "path": path,
			"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol",
		}
	}

	// 这条隧道是不是“应该在跑”：以 systemctl is-enabled 为准（用户手动停掉
	// 的会 disable，不拉起）；再补一个 is-active——手动 systemctl start 起
	// 来的隧道没 enable 但确实在跑，也要拉起。不要用 n.QuickOn：它来自
	// detectService 的 live 探测，没 systemd 的机器上恒为 false，切换报
	// “成功”却根本没拉新隧道（v1.5.26 的 bug，用户切到 vless-xhttp 后
	// 隧道直接没了，界面还显示切换成功）。
	//
	// v1.5.30：切换协议不再重启隧道。入站监听端口不变（新入站是旧 doc 原样
	// 复制、只改类型/标签/用户/传输，端口沿用），cloudflared 单元的
	// --url http://localhost:<端口> 指向的就是这个不变的端口，流量会自然
	// 走到新协议的入站，隧道进程根本不用动，域名也就保持不变。
	// keepUnit 只在旧单元现在真正在跑时才成立：enabled 但没在跑的，日志里
	// 的域名是旧进程留下的、已经死了，保不住，走老路（拆旧单元、拉新隧道，
	// 会换域名）。
	oldUnit := quickUnitForNode(n)
	wasActive := quickUnitEnabled(oldUnit) || quickUnitActive(oldUnit)
	keepUnit := quickUnitActive(oldUnit)

	// 先保存新入站：saveNodeDoc 内部先落盘再跑 sing-box check，不过就回滚
	// 删掉新文件——check 不过时旧隧道原样不动，根本走不到下面的 quickRemove。
	lp := panelPaths()
	newFile := fmt.Sprintf("%s-%d.json", target, number)
	if err := saveNodeDoc(newFile, doc); err != nil {
		return nil, err
	}
	// 快照旧隧道：入站文件、链接文件、单元文件、dedicated 标记（存在性与
	// 内容——切换不重启后标记内容就是绑定关系）。
	// 后面任何一步失败都按这个快照恢复，不能让用户从“一条能用的隧道”
	// 变成“什么都没有”（v1.5.26：先 quickRemove 再建新，失败就只剩死入站）。
	oldConf, _ := os.ReadFile(filepath.Join(lp.ConfDir, file))
	oldURL, _ := os.ReadFile(nodeURLFile(n))
	oldUnitBlob, _ := os.ReadFile(filepath.Join(lp.QuickUnitDir, oldUnit+".service"))
	oldDedicatedBlob, oldDedicatedErr := os.ReadFile(quickDedicatedPath(n.Kind, n.Number))
	oldDedicated := oldDedicatedErr == nil
	rollback := func(switchErr error) (*node, error) {
		// 只删按新名字建出来的单元（回滚重拉旧隧道时 quickStart 才建得出来），
		// 绝不能调映射感知的 quickRemove(target, number)：keep-unit 分支里
		// 新标记的内容就是旧单元名，调它会把还活着的旧单元删掉。
		quickRemoveUnit(quickUnitName(target, number))
		_ = os.Remove(quickDedicatedPath(target, number))
		_ = os.Remove(filepath.Join(lp.ConfDir, newFile))
		removeEncMarker(newFile)
		if oldConf != nil {
			_ = writeFileAtomic(filepath.Join(lp.ConfDir, file), oldConf, 0600)
			syncEncMarker(file)
		}
		if oldURL != nil {
			_ = writeFileAtomic(nodeURLFile(n), oldURL, 0644)
		} else {
			_ = os.Remove(nodeURLFile(n))
		}
		if oldUnitBlob != nil {
			_ = writeFileAtomic(filepath.Join(lp.QuickUnitDir, oldUnit+".service"), oldUnitBlob, 0644)
		}
		if oldDedicated {
			_ = writeFileAtomic(quickDedicatedPath(n.Kind, n.Number), oldDedicatedBlob, 0644)
		} else {
			_ = os.Remove(quickDedicatedPath(n.Kind, n.Number))
		}
		_, _ = adminExec("systemctl", "daemon-reload")
		_ = rebuildSubFile()
		_ = refreshUserSubs()
		_ = applySingboxReload()
		if wasActive {
			// 旧隧道重拉：可能也失败（比如 Cloudflare 不给这台机器开通），
			// 但单元已 enable、.want 标记还在，watchdog 会继续重试——
			// 用户手里仍有一条能恢复的隧道，而不是一个死入站。
			// quickStart 是幂等的：旧单元还在跑时只刷新链接、不重启、不换域名。
			if _, err := quickStart(file); err != nil {
				return nil, fmt.Errorf("切换失败（%v），已恢复旧隧道 %s，但重新拉起旧隧道失败：%v（watchdog 会继续重试）", switchErr, file, err)
			}
		}
		return nil, fmt.Errorf("切换失败（%v），已恢复旧隧道 %s", switchErr, file)
	}

	if keepUnit {
		// 隧道进程不动：不调 quickRemove，不删旧单元、不删旧日志、不删 .want。
		// 只换绑定关系：删掉旧 dedicated 标记，新标记的内容写上旧单元名
		// （quickBoundUnit），卡片/停止/重载/诊断/refresh 回调都按这个绑定
		// 找到原来那个单元。旧单元文件里的 --url 端口本来就等于入站端口，
		// 新入站沿用同一端口，流量直接走新协议。
		_ = os.Remove(quickDedicatedPath(n.Kind, n.Number))
		_ = writeFileAtomic(quickDedicatedPath(target, number), []byte(oldUnit), 0644)
	} else {
		// 旧隧道没在跑：走老路，拆掉旧单元、切完再拉新隧道（会换域名）。
		quickRemove(n.Kind, n.Number)
		_ = writeFileAtomic(quickDedicatedPath(target, number), nil, 0644)
	}
	_ = os.Remove(filepath.Join(lp.ConfDir, file))
	removeEncMarker(file)
	syncEncMarker(newFile)
	_ = os.Remove(nodeURLFile(n))
	_ = os.MkdirAll(lp.QuickDir, 0755)
	_ = writeFileAtomic(filepath.Join(lp.URLDir, fmt.Sprintf("%s-%d.txt", target, number)), nil, 0644)
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	if err := applySingboxReloadSync(); err != nil {
		return rollback(fmt.Errorf("重载 sing-box 失败：%v", err))
	}

	fresh, _, err := loadNode(newFile)
	if err != nil {
		return rollback(fmt.Errorf("读新入站失败：%v", err))
	}
	if keepUnit {
		// 进程没动过，域名还在旧单元的日志里：短等几秒（刚重启完的极端
		// 情况），拿不到就回滚——没有活域名可保，硬切只会留下一条死链接。
		domain := quickDomainFromLog(filepath.Join(lp.QuickDir, oldUnit+".log"))
		for i := 0; domain == "" && i < quickSwitchKeepUnitWaitTries; i++ {
			time.Sleep(time.Second)
			domain = quickDomainFromLog(filepath.Join(lp.QuickDir, oldUnit+".log"))
		}
		if domain == "" {
			return rollback(fmt.Errorf("旧隧道在跑但日志里没有域名，无法保持原域名"))
		}
		if err := quickRefreshLink(fresh, domain); err != nil {
			return rollback(err)
		}
		fresh.QuickDomain, fresh.QuickOn = domain, true
		return fresh, nil
	}
	if wasActive {
		if nn, err := quickStart(newFile); err != nil {
			return rollback(err)
		} else {
			return nn, nil
		}
	}
	return fresh, nil
}

// quickUnitActive 查一个隧道单元现在是不是在跑（is-active 为 active / activating）。
func quickUnitActive(unit string) bool {
	if unit == "" || strings.Contains(unit, "/") {
		return false
	}
	out, err := adminExec("systemctl", "is-active", unit)
	if err != nil {
		return false
	}
	switch strings.TrimSpace(out) {
	case "active", "activating":
		return true
	}
	return false
}

// quickInfo 是界面上的 cf 隧道一行。
type quickInfo struct {
	Unit     string `json:"unit"`
	Kind     string `json:"kind"`
	Number   int    `json:"number"`
	File     string `json:"file"`
	Exists   bool   `json:"exists"`
	Active   bool   `json:"active"`
	Domain   string `json:"domain"`
	Port     int    `json:"port"`
	Watchdog bool   `json:"watchdog"`
	// Uptime / Init / Enabled / PID 是卡片第二行的运行时间（v1.5.31：
	// 与 sing-box / nginx / fanout 三张服务卡同一格式）。
	Uptime  string `json:"uptime,omitempty"`
	Init    string `json:"init,omitempty"`
	Enabled bool   `json:"enabled,omitempty"`
	PID     string `json:"pid,omitempty"`
	// Orphan 是孤儿单元：单元文件还在，但对应入站文件已被删（入站删了、
	// 单元没拆干净）。照样列出来，别静默丢掉；行尾只给停止（拆单元）与日志。
	Orphan bool `json:"orphan,omitempty"`
	// LastFail 是最后一次启动失败的原因（.lastfail 文件内容，第一行是时间，
	// 第二行是原因，后面是 cloudflared 日志尾巴）；没有失败时为空。
	LastFail string `json:"last_fail,omitempty"`
}

// quickUnitRuntime 取一条隧道单元的运行时间/开机自启/PID（v1.5.31：cf隧道卡片
// 第二行改成和服务卡一样的运行时间，复用 probeService 的做法）。
func quickUnitRuntime(unit string, active bool) (uptime, init, pid string, enabled bool) {
	if unit == "" || !systemdAvailable() || !quickUnitExists(unit) {
		return "", "", "", false
	}
	init = "systemd"
	if out, err := adminExec("systemctl", "is-enabled", unit); err == nil {
		enabled = strings.TrimSpace(out) == "enabled"
	}
	if !active {
		return "", init, "", enabled
	}
	if out, err := adminExec("systemctl", "show", "-p", "ExecMainStartTimestamp", "--value", unit); err == nil {
		uptime = uptimeSince(strings.TrimSpace(out))
	}
	if out, err := adminExec("systemctl", "show", "-p", "MainPID", "--value", unit); err == nil {
		if p := strings.TrimSpace(out); p != "" && p != "0" {
			pid = p
		}
	}
	return uptime, init, pid, enabled
}

// listQuickTunnels 列出所有 cf 隧道。
//
// v1.5.28：数据源改成隧道入站，不再只扫单元文件。v1.5.27 只扫 QuickUnitDir 里
// 的 cf-quick-*.service，切换失败后新入站的单元文件根本没建出来（quickStart
// 没走到 quickWriteUnit），列表就是空的——卡片只认“单元文件”，不认“隧道入站”，
// 所以用户明明有个 vless-xhttp-2，卡片却显示“还没有临时隧道”。
// 现在以 dedicated 标记（QuickDir 里 *.dedicated，createNode 写）或
// “只听 127.0.0.1 且有隧道单元”（老安装没标记时的回退，与 fillNodeRuntime
// 同款判断）为准，从配置目录里找出隧道入站，逐个拼单元状态；没有单元文件
// 的也列出来（Exists=false、已停止、还没有分配域名，行尾有启动按钮）。
// 单元文件存在但对应入站已被删的孤儿单元也列出（Orphan=true），不要静默丢掉。
// 只读入站文件，不跑 fillNodeRuntime（那里面调 nft，隧道启动路径上不该碰）。
func listQuickTunnels() []quickInfo {
	lp := panelPaths()
	watchdog := false
	if out, err := adminExec("systemctl", "is-active", "cf-quick-watchdog.timer"); err == nil {
		watchdog = strings.TrimSpace(out) == "active"
	}
	byKey := map[string]*quickInfo{}
	// 1) 隧道入站：扫配置目录。
	if entries, err := os.ReadDir(lp.ConfDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !knownNodeFile(name) {
				continue
			}
			kind, number, ok := splitNodeFile(name)
			if !ok {
				continue
			}
			dedicated := pathExists(filepath.Join(lp.QuickDir, fmt.Sprintf("%s-%d.dedicated", kind, number)))
			doc, err := readNodeDoc(name)
			if err != nil {
				continue
			}
			n := describeNode(name, doc)
			if n == nil {
				continue
			}
			// v1.5.30：单元按绑定来（quickUnitForNode），不是按 kind-number 现拼——
			// 切换协议不重启隧道后，新入站（vless-xhttp-2）绑定的还是旧单元
			// （cf-quick-vmess-ws-1），按默认名拼会以为单元不存在、显示已停止。
			unit := quickUnitForNode(n)
			domain, active, exists := quickTunnelState(unit)
			if !dedicated && !(exists && n.Listen == "127.0.0.1") {
				continue
			}
			key := fmt.Sprintf("%s-%d", kind, number)
			// v1.5.31：卡片第二行是运行时间，与服务卡同一格式。
			uptime, init, pid, enabled := quickUnitRuntime(unit, active)
			qi := quickInfo{Unit: unit, Kind: kind, Number: number, File: name,
				Exists: exists, Active: active, Domain: domain, Port: n.Port,
				Watchdog: watchdog, LastFail: quickReadFail(unit),
				Uptime: uptime, Init: init, PID: pid, Enabled: enabled}
			byKey[key] = &qi
		}
	}
	// v1.5.30：已被入站绑定的单元不再算孤儿——切换协议不重启隧道后，旧单元
	// （cf-quick-vmess-ws-1）按 kind-number 解析出的 key（vmess-ws-1）不在
	// byKey 里（新入站是 vless-xhttp-1），不加这个判断会被误标成孤儿行。
	claimed := map[string]bool{}
	for _, qi := range byKey {
		claimed[qi.Unit] = true
	}
	// 2) 孤儿单元：扫单元目录，入站文件不在的补一条（标 Orphan）。
	if entries, err := os.ReadDir(lp.QuickUnitDir); err == nil {
		for _, e := range entries {
			name := e.Name()
			if !strings.HasPrefix(name, "cf-quick-") || !strings.HasSuffix(name, ".service") ||
				strings.Contains(name, "watchdog") {
				continue
			}
			unit := strings.TrimSuffix(name, ".service")
			rest := strings.TrimPrefix(unit, "cf-quick-")
			i := strings.LastIndex(rest, "-")
			if i <= 0 {
				continue
			}
			kind := rest[:i]
			num, err := strconv.Atoi(rest[i+1:])
			if err != nil {
				continue
			}
			key := fmt.Sprintf("%s-%d", kind, num)
			if _, ok := byKey[key]; ok {
				continue
			}
			if claimed[unit] {
				continue
			}
			domain, active, exists := quickTunnelState(unit)
			// v1.5.31：孤儿行也带运行时间（与正常行同一格式）。
			uptime, init, pid, enabled := quickUnitRuntime(unit, active)
			byKey[key] = &quickInfo{Unit: unit, Kind: kind, Number: num,
				File: fmt.Sprintf("%s-%d.json", kind, num), Exists: exists, Active: active,
				Domain: domain, Watchdog: watchdog, LastFail: quickReadFail(unit), Orphan: true,
				Uptime: uptime, Init: init, PID: pid, Enabled: enabled}
		}
	}
	out := make([]quickInfo, 0, len(byKey))
	for _, qi := range byKey {
		out = append(out, *qi)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Number < out[j].Number
	})
	return out
}

// quickTunnelProbe 探测临时隧道域名是否活着（给界面一个「连通」标记）。
func quickTunnelProbe(domain string) bool {
	if domain == "" {
		return false
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get("https://" + domain + "/")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode != 502 && resp.StatusCode != 530 && resp.StatusCode != 1033
}

// enableCDN 给 WS / XHTTP 类入站开 Cloudflare CDN（脚本 enable_ws_cdn）。
// 返回 CDN 域名与写进链接的节点。
func enableCDN(cr *cfCreds, file, zoneName, prefix string) (string, string, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return "", "", err
	}
	switch n.Kind {
	case "vless-ws", "vmess-ws", "trojan-ws", "vless-xhttp", "xhttp-udp-tls", "vmess-xhttp", "trojan-xhttp":
	default:
		return "", "", fmt.Errorf("%s 不支持 CDN（只有 WS / XHTTP 类可以）", n.Kind)
	}
	if n.Path == "" {
		return "", "", fmt.Errorf("入站没有 WS/XHTTP 路径")
	}
	// 端口级连接地区限制与 CDN 互斥（反向）：CDN 回源来源是 Cloudflare
	// 边缘 IP（多为境外），该端口设了省份白名单会把回源全部丢弃，不能开。
	// 与 setPortProvinces 里的 portProvinceCDNBlock 同一口径。
	if p, provs := nodeCDNPortProvinceConflict(n); len(provs) > 0 {
		return "", "", fmt.Errorf("端口 %d 已设置连接地区限制（仅 %s）：CDN 回源来源是 Cloudflare 边缘 IP（多为境外），会被地区限制全部丢弃，不能开启 CDN；请先在「已放行端口」里关闭端口 %d 的连接地区限制", p, strings.Join(provs, "、"), p)
	}
	if cr == nil {
		return "", "", fmt.Errorf("先配置 Cloudflare 凭证")
	}
	zone, err := cfFindZone(cr, zoneName)
	if err != nil {
		return "", "", err
	}
	domain := strings.Trim(strings.TrimSpace(prefix), ".")
	if domain == "" {
		domain = zone.Name
	} else if domain != zone.Name && !strings.HasSuffix(domain, "."+zone.Name) {
		domain = domain + "." + zone.Name
	}
	if !validDomain(domain) {
		return "", "", fmt.Errorf("CDN 域名无效")
	}
	ip := hostPublicIP()
	if ip == "" {
		return "", "", fmt.Errorf("拿不到本机公网 IP，无法配 DNS")
	}
	// 回源规则满了就什么都不动，不替别的节点删规则
	if err := cfCheckOriginRoom(cr, zone.ID, domain); err != nil {
		return "", "", err
	}
	var steps []string
	if err := cfUpsertDNS(cr, zone.ID, domain, ip, true); err != nil {
		steps = append(steps, "DNS 失败："+err.Error())
	}
	mode := "flexible"
	if n.TLS {
		mode = "full"
	}
	if err := cfSetSSL(cr, zone.ID, mode); err != nil {
		steps = append(steps, "SSL 失败："+err.Error())
	}
	if err := cfSetOriginPort(cr, zone.ID, domain, n.Port); err != nil {
		steps = append(steps, "回源规则失败："+err.Error())
	}

	uuid, password := "", ""
	if len(n.Users) > 0 {
		uuid, password = n.Users[0].UUID, n.Users[0].Password
	}
	remark := fmt.Sprintf("%s_%s_cdn", nodeRemarkEmoji, n.Kind)
	eq := urlEscape(remark)
	path := n.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var link string
	switch n.Kind {
	case "vless-ws":
		link = fmt.Sprintf("vless://%s@%s:443?ed=2048&eh=Sec-WebSocket-Protocol&%s&security=tls&sni=%s&type=ws&host=%s&path=%s?ed=2048#%s",
			uuid, cdnPreferredHost, vlessEncParam(n), domain, domain, path, eq)
	case "vmess-ws":
		vm := map[string]any{
			"v": "2", "ps": remark, "add": cdnPreferredHost, "port": "443", "id": uuid,
			"aid": "0", "encryption": "auto", "net": "ws", "type": "auto",
			"host": domain, "path": path + "?ed=2048", "tls": "tls", "sni": domain,
			"alpn": "", "fp": "firefox", "allowInsecure": false,
		}
		link = vmessLink(vm)
	case "trojan-ws":
		link = fmt.Sprintf("trojan://%s@%s:443?ed=2048&eh=Sec-WebSocket-Protocol&security=tls&sni=%s&type=ws&host=%s&path=%s?ed=2048#%s",
			password, cdnPreferredHost, domain, domain, path, eq)
	case "vless-xhttp", "xhttp-udp-tls":
		link = fmt.Sprintf("vless://%s@%s:443?%s&security=tls&sni=%s&type=xhttp&host=%s&path=%s#%s",
			uuid, cdnPreferredHost, vlessEncParam(n), domain, domain, path, eq)
	case "vmess-xhttp":
		vm := map[string]any{
			"v": "2", "ps": remark, "add": cdnPreferredHost, "port": "443", "id": uuid,
			"aid": "0", "encryption": "auto", "net": "xhttp", "type": "auto",
			"host": domain, "path": path, "tls": "tls", "sni": domain,
			"alpn": "", "fp": "firefox", "allowInsecure": false,
		}
		link = vmessLink(vm)
	case "trojan-xhttp":
		link = fmt.Sprintf("trojan://%s@%s:443?security=tls&sni=%s&type=xhttp&host=%s&path=%s#%s",
			password, cdnPreferredHost, domain, domain, path, eq)
	}
	urlFile := nodeURLFile(n)
	blob, _ := os.ReadFile(urlFile)
	body := strings.TrimRight(string(blob), "\n")
	// 先删掉同一个域名的旧 CDN 链接（解析匹配，与 nodeCDNDomains 同口径：
	// 备注写法 HK-cdn / 东京 CDN / vmess base64 行都认）
	var kept []string
	for _, line := range strings.Split(body, "\n") {
		if line == "" {
			continue
		}
		if strings.EqualFold(cdnLinkDomain(line), domain) {
			continue
		}
		kept = append(kept, line)
	}
	kept = append(kept, link)
	if err := writeFileAtomic(urlFile, []byte(strings.Join(kept, "\n")+"\n"), 0644); err != nil {
		return "", "", err
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	// CDN 已开：入站补真实 IP 还原字段（新内核 trusted_source_*、
	// 旧内核旧布尔），存量 IP 限制靠它继续生效
	syncTrustedSource()
	if len(steps) > 0 {
		return domain, link, fmt.Errorf("CDN 部分步骤失败：%s（链接已更新，但可能不通）", strings.Join(steps, "；"))
	}
	return domain, link, nil
}

// disableCDN 删掉某个 CDN 域名的回源规则与 DNS，并从链接里去掉。
func disableCDN(cr *cfCreds, file, domain string) error {
	n, _, err := loadNode(file)
	if err != nil {
		return err
	}
	if !validDomain(domain) {
		return fmt.Errorf("域名无效")
	}
	if err := cfDeleteCDN(cr, domain); err != nil {
		return err
	}
	urlFile := nodeURLFile(n)
	blob, _ := os.ReadFile(urlFile)
	var kept []string
	for _, line := range strings.Split(string(blob), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.EqualFold(cdnLinkDomain(line), domain) {
			continue
		}
		kept = append(kept, line)
	}
	if err := writeFileAtomic(urlFile, []byte(strings.Join(kept, "\n")+"\n"), 0644); err != nil {
		return err
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	// CDN 已关：摘掉真实 IP 还原字段，回到默认不信任
	syncTrustedSource()
	return nil
}

// enableFixedTunnel 给 WS / XHTTP 类入站加一条固定隧道路由（脚本 enable_ws_argo）。
func enableFixedTunnel(cr *cfCreds, file, zoneName, prefix string) (string, string, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return "", "", err
	}
	switch n.Kind {
	case "vless-ws", "vmess-ws", "trojan-ws", "vless-xhttp", "xhttp-udp-tls", "vmess-xhttp", "trojan-xhttp":
	default:
		return "", "", fmt.Errorf("%s 不支持固定隧道", n.Kind)
	}
	path := n.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	_, hostname, err := cfSetupTunnel(cr, []tunnelRoute{{Path: path, Port: n.Port, HTTPS: n.TLS}}, zoneName, prefix)
	if err != nil {
		return "", "", err
	}
	_ = applySingboxReload()
	uuid, password := "", ""
	if len(n.Users) > 0 {
		uuid, password = n.Users[0].UUID, n.Users[0].Password
	}
	remark := nodeRemarkEmoji + "Tunnel-" + n.Kind
	eq := urlEscape(remark)
	host := cdnPreferredHost
	var link string
	switch n.Kind {
	case "vless-ws":
		link = fmt.Sprintf("vless://%s@%s:443?ed=2048&eh=Sec-WebSocket-Protocol&%s&security=tls&sni=%s&type=ws&host=%s&path=%s?ed=2048#%s",
			uuid, host, vlessEncParam(n), hostname, hostname, path, eq)
	case "vmess-ws":
		vm := map[string]any{
			"v": "2", "ps": remark, "add": host, "port": "443", "id": uuid,
			"aid": "0", "encryption": "auto", "net": "ws", "type": "auto",
			"host": hostname, "path": path + "?ed=2048", "tls": "tls", "sni": hostname,
			"alpn": "", "fp": "firefox", "allowInsecure": false,
		}
		link = vmessLink(vm)
	case "trojan-ws":
		link = fmt.Sprintf("trojan://%s@%s:443?ed=2048&eh=Sec-WebSocket-Protocol&security=tls&sni=%s&type=ws&host=%s&path=%s?ed=2048#%s",
			password, host, hostname, hostname, path, eq)
	case "vless-xhttp", "xhttp-udp-tls":
		link = fmt.Sprintf("vless://%s@%s:443?%s&security=tls&sni=%s&type=xhttp&alpn=h3&host=%s&path=%s#%s",
			uuid, host, vlessEncParam(n), hostname, hostname, path, eq)
	case "vmess-xhttp":
		vm := map[string]any{
			"v": "2", "ps": remark, "add": host, "port": "443", "id": uuid,
			"aid": "0", "encryption": "auto", "net": "xhttp", "type": "auto",
			"host": hostname, "path": path, "tls": "tls", "sni": hostname,
			"alpn": "", "fp": "firefox", "allowInsecure": false,
		}
		link = vmessLink(vm)
	case "trojan-xhttp":
		link = fmt.Sprintf("trojan://%s@%s:443?security=tls&sni=%s&type=xhttp&host=%s&path=%s#%s",
			password, host, hostname, hostname, path, eq)
	}
	urlFile := nodeURLFile(n)
	blob, _ := os.ReadFile(urlFile)
	var kept []string
	for _, line := range strings.Split(string(blob), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.Contains(linkRemark(line), "Tunnel-") {
			continue
		}
		kept = append(kept, line)
	}
	kept = append(kept, link)
	if err := writeFileAtomic(urlFile, []byte(strings.Join(kept, "\n")+"\n"), 0644); err != nil {
		return "", "", err
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	// 固定隧道已开：入站补真实 IP 还原字段（peers=回环）
	syncTrustedSource()
	return hostname, link, nil
}
