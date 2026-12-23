package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 80 端口释放/恢复：与 sing-box-08.sh（sb.sh）里 80 端口申请证书、IP 证书续期共用同一套脚本。
//
// 以前的问题：
//   - sb.sh 的 IP 证书流程里 restore_80.sh 只写了 exit 0，停掉的服务再也起不来；
//   - release 只取 ss 输出里的第一个进程名，nginx/openresty/apache2/httpd/caddy/haproxy/
//     sing-box 等多进程、多服务、OpenRC 系统识别不全；
//   - 申请/续期失败或超时后没有兜底恢复；
//   - 防火墙拦着 80 端口时（例如只放行了 443），HTTP-01 根本验证不了。
//
// 现在：
//   - release_80.sh 记录所有占用 80 端口的 systemd / OpenRC 服务名，优雅 stop 后清理残留进程；
//     同时检查 ufw / firewalld / nftables / iptables，80/tcp 没放行就临时放行并记录，
//     原本已放行则不动、不记录（restore 也就不会撤回）。
//   - restore_80.sh 拉起记录的服务并确认 active，撤回临时放行的防火墙规则；恢复失败会写 stderr
//     并 exit 非 0，不静默吞掉。
//   - 状态文件放在 ${FANOUT_80_STATE_DIR:-/root}，默认 /root，与 sb.sh 一致。

// port80StateDir 是 80 端口脚本与状态文件所在目录。做成变量便于单测指到临时目录。
var port80StateDir = "/root"

func port80ReleasePath() string       { return filepath.Join(port80StateDir, "release_80.sh") }
func port80RestorePath() string       { return filepath.Join(port80StateDir, "restore_80.sh") }
func port80ServicesStatePath() string { return filepath.Join(port80StateDir, ".fanout-80-services") }
func port80FirewallStatePath() string { return filepath.Join(port80StateDir, ".fanout-80-firewall") }
func port80LegacyStatePath() string   { return filepath.Join(port80StateDir, "last_80_occupant.txt") }

// 以下超时做成变量便于单测覆盖超时兜底逻辑。
var (
	acmeRenewTimeout    = 300 * time.Second
	acmeInstallTimeout  = 120 * time.Second
	port80ScriptTimeout = 45 * time.Second
)

func port80ScriptEnv() []string {
	return []string{"FANOUT_80_STATE_DIR=" + port80StateDir}
}

// writePort80Scripts 写入/更新最新可靠的 release_80.sh 和 restore_80.sh。
func writePort80Scripts(log *strings.Builder) error {
	if err := os.MkdirAll(port80StateDir, 0755); err != nil {
		return err
	}
	if err := writeFileAtomic(port80ReleasePath(), []byte(release80Script), 0755); err != nil {
		return err
	}
	if err := writeFileAtomic(port80RestorePath(), []byte(restore80Script), 0755); err != nil {
		return err
	}
	if log != nil {
		log.WriteString("已更新 80 端口释放/恢复脚本：" + port80ReleasePath() + "、" + port80RestorePath() + "\n")
	}
	return nil
}

// readPort80Services 读状态文件里记录的原 80 端口服务（兼容旧版 last_80_occupant.txt）。
func readPort80Services() []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, p := range []string{port80ServicesStatePath(), port80LegacyStatePath()} {
		blob, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(blob), "\n") {
			add(line)
		}
	}
	return out
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// port80ScriptStatePending 是否还有没恢复完的 80 端口状态（服务名单或临时防火墙规则）。
func port80ScriptStatePending() bool {
	for _, p := range []string{port80ServicesStatePath(), port80LegacyStatePath(), port80FirewallStatePath()} {
		if blob, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(blob)) != "" {
			return true
		}
	}
	return false
}

// port80Release 先由面板自己释放一遍 80 端口并记录原服务，
// 保证 acme.sh 的 pre-hook 没跑、失败或超时时仍有状态可用来兜底恢复。
func port80Release(log *strings.Builder) {
	if log == nil {
		log = &strings.Builder{}
	}
	if err := os.MkdirAll(port80StateDir, 0755); err != nil {
		log.WriteString("创建 80 端口状态目录失败：" + err.Error() + "\n")
		return
	}
	out, err := runWithTimeout(port80ScriptEnv(), port80ScriptTimeout, "bash", port80ReleasePath())
	if s := trimOut(out); s != "" {
		log.WriteString(s + "\n")
	}
	if err != nil {
		log.WriteString("release_80.sh 执行出错（acme.sh pre-hook 会再试一次）：" + err.Error() + "\n")
	}
}

// restorePort80AndVerify 无论 acme.sh 成功、失败还是超时都要执行：
//   - 再跑一次 restore_80.sh（幂等）：acme.sh 的 post-hook 没跑或失败时这里兜底；
//   - 逐个确认原本监听 80 端口的服务已经恢复运行，没起来就再启动一次；
//   - 仍恢复不了就把失败如实写进日志和返回错误。
func restorePort80AndVerify(services []string, log *strings.Builder) error {
	if log == nil {
		log = &strings.Builder{}
	}
	out, scriptErr := runWithTimeout(port80ScriptEnv(), port80ScriptTimeout, "bash", port80RestorePath())
	if s := trimOut(out); s != "" {
		log.WriteString(s + "\n")
	}
	if scriptErr != nil {
		log.WriteString("restore_80.sh 执行失败：" + scriptErr.Error() + "\n")
	}
	// 第一次没恢复干净（状态文件还在）时再跑一次；脚本幂等，第一次成功这里直接 no-op。
	if port80ScriptStatePending() {
		out2, err2 := runWithTimeout(port80ScriptEnv(), port80ScriptTimeout, "bash", port80RestorePath())
		if s := trimOut(out2); s != "" {
			log.WriteString(s + "\n")
		}
		if err2 != nil {
			log.WriteString("restore_80.sh 第二次执行仍失败：" + err2.Error() + "\n")
			if scriptErr == nil {
				scriptErr = err2
			}
		}
	}
	all := append([]string{}, services...)
	all = append(all, readPort80Services()...)
	all = dedupeStrings(all)
	var failed []string
	for _, svc := range all {
		if port80ServiceActive(svc) {
			continue
		}
		_ = startPort80Service(svc)
		if !port80ServiceActive(svc) {
			failed = append(failed, svc)
		}
	}
	if len(failed) > 0 {
		msg := "80 端口原服务未能恢复运行：" + strings.Join(failed, "、")
		log.WriteString("注意：" + msg + "\n")
		if scriptErr != nil {
			return fmt.Errorf("%s（restore_80.sh：%s）", msg, scriptErr.Error())
		}
		return fmt.Errorf("%s", msg)
	}
	// 服务已经全部确认恢复。临时放行的防火墙规则还没撤回的话，不能算恢复完成。
	if blob, err := os.ReadFile(port80FirewallStatePath()); err == nil && strings.TrimSpace(string(blob)) != "" {
		msg := "80 端口临时防火墙规则未能撤回"
		log.WriteString("注意：" + msg + "\n")
		if scriptErr != nil {
			return fmt.Errorf("%s（restore_80.sh：%s）", msg, scriptErr.Error())
		}
		return fmt.Errorf("%s", msg)
	}
	if scriptErr != nil {
		// 脚本报错（例如启动服务超时）但面板兜底已确认服务拉起、防火墙也撤回了：
		// 如实记日志，清掉残留的服务状态文件，不再把这次续期判成恢复失败。
		log.WriteString("注意：restore_80.sh 返回错误（" + scriptErr.Error() + "），但原服务已确认恢复运行\n")
		_ = os.Remove(port80ServicesStatePath())
		_ = os.Remove(port80LegacyStatePath())
		return nil
	}
	return nil
}

func port80ServiceActive(svc string) bool {
	if svc == "" {
		return true
	}
	if haveCmd("systemctl") {
		if _, err := adminExec("systemctl", "is-active", "--quiet", svc); err == nil {
			return true
		}
	}
	if haveCmd("rc-service") {
		if _, err := adminExec("rc-service", svc, "status"); err == nil {
			return true
		}
	}
	return false
}

func startPort80Service(svc string) error {
	if haveCmd("systemctl") {
		if _, err := adminExec("systemctl", "start", svc); err == nil {
			return nil
		}
	}
	if haveCmd("rc-service") {
		if _, err := adminExec("rc-service", svc, "start"); err == nil {
			return nil
		}
	}
	return fmt.Errorf("启动服务 %s 失败", svc)
}

// release80Script 与 sb.sh 里的 80 端口释放脚本保持一致。
const release80Script = `#!/bin/bash
# fanout: 临时释放 80 端口（acme.sh 80 端口 standalone / IP 证书申请与续期）
# 记录原本监听 80 端口的服务、停止它们、清理残留占用，并临时放行防火墙 80/tcp。
# 与 restore_80.sh 配对；状态保存在 ${FANOUT_80_STATE_DIR:-/root}。

STATE_DIR="${FANOUT_80_STATE_DIR:-/root}"
SERVICES_FILE="$STATE_DIR/.fanout-80-services"
FW_FILE="$STATE_DIR/.fanout-80-firewall"
LEGACY_FILE="$STATE_DIR/last_80_occupant.txt"
# 统一用英文输出，方便解析 ufw/firewalld/nft 的状态文字
export LC_ALL=C 2>/dev/null || true
mkdir -p "$STATE_DIR" 2>/dev/null || true

log() { echo "[release_80] $*"; }
have_cmd() { command -v "$1" >/dev/null 2>&1; }

pid_protected() {
    # 绝不停/杀：面板自己（按进程名 fanout / fanout-agent 认；面板拉起的 acme.sh socat 同在面板 cgroup，仍可清理）
    # 与 docker / containerd（docker-proxy 发布的 80 端口，杀了容器端口映射不会自己回来）
    pu=$(cat "/proc/$1/cgroup" 2>/dev/null | head -n1 | sed -n 's|.*/\([^/]*\.service\)$|\1|p' | head -n1 | sed 's/\.service$//')
    case "$pu" in
        docker|containerd) return 0 ;;
    esac
    pc=$(cat "/proc/$1/comm" 2>/dev/null | tr -d '\n')
    case "$pc" in
        fanout|fanout-agent|docker-proxy|dockerd|containerd*) return 0 ;;
    esac
    return 1
}

collect_pids() {
    if have_cmd ss; then
        ss -tlpn 'sport = :80' 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u
    elif have_cmd lsof; then
        lsof -t -iTCP:80 -sTCP:LISTEN 2>/dev/null | grep -E '^[0-9]+$' | sort -u
    elif have_cmd fuser; then
        fuser 80/tcp 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -u
    fi
}

# 只返回可以停/杀的占用进程（剔除 pid_protected）
killable_pids() {
    for p in $(collect_pids); do
        pid_protected "$p" || echo "$p"
    done
}

proc_table() {
    # 每行：PID 进程名
    if have_cmd ss; then
        ss -tlpn 'sport = :80' 2>/dev/null | grep -o '"[^"]*",pid=[0-9]*' | sed 's/^"\([^"]*\)",pid=\([0-9]*\)/\2 \1/'
    fi
    for pid in $(collect_pids); do
        name=$(cat "/proc/$pid/comm" 2>/dev/null | tr -d '\n')
        [ -n "$name" ] && echo "$pid $name"
    done
}

systemd_unit_of_pid() {
    cg=$(cat "/proc/$1/cgroup" 2>/dev/null | head -n1)
    echo "$cg" | sed -n 's|.*/\([^/]*\.service\)$|\1|p' | head -n1 | sed 's/\.service$//'
}

service_active() {
    svc="$1"
    if have_cmd systemctl && systemctl is-active --quiet "$svc" 2>/dev/null; then
        return 0
    fi
    if have_cmd rc-service && rc-service "$svc" status >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

service_known() {
    svc="$1"
    if have_cmd systemctl; then
        systemctl cat "$svc" >/dev/null 2>&1 && return 0
        systemctl is-active "$svc" >/dev/null 2>&1 && return 0
        systemctl is-enabled "$svc" >/dev/null 2>&1 && return 0
    fi
    if have_cmd rc-service; then
        rc-service "$svc" status >/dev/null 2>&1 && return 0
        [ -f "/etc/init.d/$svc" ] && return 0
    fi
    return 1
}

service_ignored() {
    # 跳过 docker.service / containerd.service：docker-proxy 发布 80 端口时进程挂在 docker.service 下，
    # 停掉它会把整机所有容器一起停掉
    case "$1" in
        docker|docker.service|containerd|containerd.service) return 0 ;;
        fanout|fanout.service|fanout-agent|fanout-agent.service) return 0 ;;
    esac
    return 1
}

service_candidates_for() {
    case "$1" in
        nginx) echo "nginx openresty" ;;
        openresty) echo "openresty nginx" ;;
        apache2) echo "apache2 apache httpd" ;;
        httpd) echo "httpd apache2 apache" ;;
        apache) echo "apache apache2 httpd" ;;
        caddy) echo "caddy" ;;
        haproxy) echo "haproxy" ;;
        sing-box) echo "sing-box" ;;
        traefik) echo "traefik" ;;
        envoy) echo "envoy" ;;
        fanout) echo "fanout" ;;
        nginx*) echo "nginx openresty" ;;
        *) echo "$1" ;;
    esac
}

discover_services() {
    svcs=""
    add_svc() {
        case " $svcs " in
            *" $1 "*) ;;
            *) svcs="${svcs:+$svcs }$1" ;;
        esac
    }
    table=$(proc_table | sort -u)
    for pid in $(collect_pids); do
        unit=$(systemd_unit_of_pid "$pid")
        if [ -n "$unit" ] && ! service_ignored "$unit" && service_known "$unit"; then
            add_svc "$unit"
        fi
        name=$(printf '%s\n' "$table" | awk -v p="$pid" '$1==p {print $2; exit}')
        [ -z "$name" ] && name=$(cat "/proc/$pid/comm" 2>/dev/null)
        if [ -n "$name" ]; then
            cands=$(service_candidates_for "$name")
            exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)
            case "$exe" in
                *openresty*) cands="openresty nginx" ;;
            esac
            for cand in $cands; do
                service_ignored "$cand" && continue
                if service_active "$cand"; then
                    add_svc "$cand"
                    break
                fi
            done
        fi
    done
    printf '%s\n' $svcs
}

record_services() {
    existing=""
    [ -f "$SERVICES_FILE" ] && existing=$(cat "$SERVICES_FILE" 2>/dev/null)
    [ -f "$LEGACY_FILE" ] && existing="$existing
$(cat "$LEGACY_FILE" 2>/dev/null)"
    tmp="$STATE_DIR/.fanout-80-services.tmp.$$"
    {
        for s in "$@"; do
            [ -n "$s" ] && printf '%s\n' "$s"
        done
        printf '%s\n' "$existing"
    } | tr -d ' \t\r' | grep -v '^$' | sort -u > "$tmp"
    if [ -s "$tmp" ]; then
        mv -f "$tmp" "$SERVICES_FILE" 2>/dev/null || { cat "$tmp" > "$SERVICES_FILE"; rm -f "$tmp"; }
        first=$(head -n1 "$SERVICES_FILE")
        [ -n "$first" ] && printf '%s\n' "$first" > "$LEGACY_FILE"
    else
        rm -f "$tmp"
    fi
}

stop_service() {
    svc="$1"
    service_ignored "$svc" && return 1
    if have_cmd systemctl && systemctl is-active --quiet "$svc" 2>/dev/null; then
        systemctl stop "$svc" >/dev/null 2>&1
        log "已停止服务 $svc"
        return 0
    fi
    if have_cmd rc-service && rc-service "$svc" status >/dev/null 2>&1; then
        rc-service "$svc" stop >/dev/null 2>&1
        log "已停止服务 $svc"
        return 0
    fi
    return 1
}

kill_port80() {
    for pid in $(killable_pids); do
        kill -0 "$pid" 2>/dev/null || continue
        kill -TERM "$pid" 2>/dev/null || true
    done
    sleep 1
    for pid in $(killable_pids); do
        kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
    done
    for pid in $(collect_pids); do
        pid_protected "$pid" && log "80 端口被受保护进程占用（PID $pid，$(cat /proc/$pid/comm 2>/dev/null)），不停不杀；续期前请先把它从 80 端口挪开"
    done
    n=0
    while [ "$n" -lt 10 ]; do
        live=""
        for pid in $(killable_pids); do
            kill -0 "$pid" 2>/dev/null && live="$live $pid"
        done
        [ -z "$live" ] && break
        for pid in $live; do
            kill -KILL "$pid" 2>/dev/null || true
        done
        sleep 0.5 2>/dev/null || sleep 1
        n=$((n + 1))
    done
}

fw_mark() {
    backend="$1"
    [ -f "$FW_FILE" ] || : > "$FW_FILE"
    grep -Fxq "$backend" "$FW_FILE" 2>/dev/null || echo "$backend" >> "$FW_FILE"
    log "已临时放行防火墙 80/tcp（$backend）"
}

open_firewall_80() {
    # 之前已经临时放行过：保留原记录，不再把已加的规则误判成“原本就放行”
    if [ -s "$FW_FILE" ]; then
        return 0
    fi
    if have_cmd ufw; then
        ust=$(ufw status 2>/dev/null)
        if printf '%s\n' "$ust" | grep -q 'Status: active'; then
            if printf '%s\n' "$ust" | grep -Eq '(^|[[:space:]])80(/tcp)?([[:space:]]+\(v6\))?[[:space:]]+ALLOW'; then
                log "ufw 已放行 80 端口，无需改动"
            else
                if ufw allow 80/tcp >/dev/null 2>&1; then
                    fw_mark ufw
                fi
            fi
        fi
    fi
    if have_cmd firewall-cmd; then
        if [ "$(firewall-cmd --state 2>/dev/null)" = "running" ]; then
            if firewall-cmd --query-port=80/tcp >/dev/null 2>&1 || firewall-cmd --query-service=http >/dev/null 2>&1; then
                log "firewalld 已放行 80 端口，无需改动"
            else
                if firewall-cmd --add-port=80/tcp >/dev/null 2>&1; then
                    fw_mark firewalld
                fi
            fi
        fi
    fi
    if have_cmd nft; then
        input=$(nft list chain inet filter input 2>/dev/null)
        chain=$(nft list chain inet filter script_input 2>/dev/null)
        if [ -n "$input" ] || [ -n "$chain" ]; then
            if printf '%s\n%s\n' "$chain" "$input" | grep -Eq 'tcp dport 80([[:space:],;]|$).*accept'; then
                log "nftables 已放行 80 端口，无需改动"
            else
                policy=$(printf '%s\n' "$input" | sed -n 's/.*policy \([a-z]*\).*/\1/p' | head -n1)
                if [ "$policy" = "drop" ] || [ "$policy" = "reject" ] || printf '%s\n' "$chain" | grep -qE 'drop|reject'; then
                    if nft add rule inet filter script_input tcp dport 80 accept comment FanoutTemp80 >/dev/null 2>&1; then
                        fw_mark nft
                    elif nft insert rule inet filter input tcp dport 80 accept comment FanoutTemp80 >/dev/null 2>&1; then
                        # 没有 script_input 链（或 input 没 jump 到它）时：插到 input 链最前面
                        fw_mark nft
                    fi
                fi
            fi
        fi
    fi
    if have_cmd iptables; then
        if iptables -C INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1; then
            log "iptables 已放行 80 端口，无需改动"
        else
            rules=$(iptables -S INPUT 2>/dev/null)
            policy=$(printf '%s\n' "$rules" | sed -n 's/^-P INPUT \([A-Z]*\).*/\1/p')
            has_accept=$(printf '%s\n' "$rules" | grep -E -- '-p tcp.*--dport 80([^0-9]|$).*ACCEPT' | head -n1)
            if [ -z "$has_accept" ]; then
                if [ "$policy" = "DROP" ] || printf '%s\n' "$rules" | grep -Eq -- '-j (DROP|REJECT)'; then
                    if iptables -I INPUT 1 -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1; then
                        fw_mark iptables
                    fi
                fi
            fi
        fi
    fi
    if have_cmd ip6tables; then
        if ip6tables -C INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1; then
            :
        else
            rules6=$(ip6tables -S INPUT 2>/dev/null)
            policy6=$(printf '%s\n' "$rules6" | sed -n 's/^-P INPUT \([A-Z]*\).*/\1/p')
            has_accept6=$(printf '%s\n' "$rules6" | grep -E -- '-p tcp.*--dport 80([^0-9]|$).*ACCEPT' | head -n1)
            if [ -z "$has_accept6" ]; then
                if [ "$policy6" = "DROP" ] || printf '%s\n' "$rules6" | grep -Eq -- '-j (DROP|REJECT)'; then
                    if ip6tables -I INPUT 1 -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1; then
                        fw_mark ip6tables
                    fi
                fi
            fi
        fi
    fi
    return 0
}

main_release() {
    svcs=$(discover_services)
    if [ -n "$svcs" ]; then
        record_services $svcs
    fi
    if [ -s "$SERVICES_FILE" ]; then
        while IFS= read -r svc; do
            [ -z "$svc" ] && continue
            stop_service "$svc"
        done < "$SERVICES_FILE"
        sleep 1
    fi
    kill_port80
    open_firewall_80
    return 0
}
main_release
`

// restore80Script 与 sb.sh 里的 80 端口恢复脚本保持一致。
const restore80Script = `#!/bin/bash
# fanout: 恢复原本监听 80 端口的服务，并撤回 release_80.sh 临时放行的防火墙 80/tcp 规则。
# 恢复失败会写 stderr 并返回非 0，不静默吞掉。

STATE_DIR="${FANOUT_80_STATE_DIR:-/root}"
SERVICES_FILE="$STATE_DIR/.fanout-80-services"
FW_FILE="$STATE_DIR/.fanout-80-firewall"
LEGACY_FILE="$STATE_DIR/last_80_occupant.txt"
# 统一用英文输出，方便解析 ufw/firewalld/nft 的状态文字
export LC_ALL=C 2>/dev/null || true

log() { echo "[restore_80] $*"; }
have_cmd() { command -v "$1" >/dev/null 2>&1; }

pid_protected() {
    # 绝不停/杀：面板自己（按进程名 fanout / fanout-agent 认；面板拉起的 acme.sh socat 同在面板 cgroup，仍可清理）
    # 与 docker / containerd（docker-proxy 发布的 80 端口，杀了容器端口映射不会自己回来）
    pu=$(cat "/proc/$1/cgroup" 2>/dev/null | head -n1 | sed -n 's|.*/\([^/]*\.service\)$|\1|p' | head -n1 | sed 's/\.service$//')
    case "$pu" in
        docker|containerd) return 0 ;;
    esac
    pc=$(cat "/proc/$1/comm" 2>/dev/null | tr -d '\n')
    case "$pc" in
        fanout|fanout-agent|docker-proxy|dockerd|containerd*) return 0 ;;
    esac
    return 1
}

collect_pids() {
    if have_cmd ss; then
        ss -tlpn 'sport = :80' 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u
    elif have_cmd lsof; then
        lsof -t -iTCP:80 -sTCP:LISTEN 2>/dev/null | grep -E '^[0-9]+$' | sort -u
    elif have_cmd fuser; then
        fuser 80/tcp 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -u
    fi
}

# 只返回可以停/杀的占用进程（剔除 pid_protected）
killable_pids() {
    for p in $(collect_pids); do
        pid_protected "$p" || echo "$p"
    done
}

service_active() {
    svc="$1"
    if have_cmd systemctl && systemctl is-active --quiet "$svc" 2>/dev/null; then
        return 0
    fi
    if have_cmd rc-service && rc-service "$svc" status >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

start_service() {
    svc="$1"
    if service_active "$svc"; then
        return 0
    fi
    if have_cmd systemctl; then
        systemctl start "$svc" >/dev/null 2>&1 || true
        sleep 1
        service_active "$svc" && return 0
    fi
    if have_cmd rc-service; then
        rc-service "$svc" start >/dev/null 2>&1 || true
        sleep 1
        service_active "$svc" && return 0
    fi
    return 1
}

close_firewall_80() {
    [ -f "$FW_FILE" ] || return 0
    while IFS= read -r backend || [ -n "$backend" ]; do
        [ -z "$backend" ] && continue
        case "$backend" in
            ufw)
                ufw delete allow 80/tcp >/dev/null 2>&1 || true
                log "已撤回 ufw 临时放行 80/tcp"
                ;;
            firewalld)
                firewall-cmd --remove-port=80/tcp >/dev/null 2>&1 || true
                log "已撤回 firewalld 临时放行 80/tcp"
                ;;
            nft)
                for ch in script_input input; do
                    handles=$(nft -a list chain inet filter $ch 2>/dev/null | grep 'FanoutTemp80' | sed -n 's/.*handle \([0-9]*\).*/\1/p')
                    for h in $handles; do
                        nft delete rule inet filter $ch handle "$h" >/dev/null 2>&1 || true
                    done
                done
                log "已撤回 nftables 临时放行 80/tcp"
                ;;
            iptables)
                iptables -D INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1 || true
                log "已撤回 iptables 临时放行 80/tcp"
                ;;
            ip6tables)
                ip6tables -D INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1 || true
                log "已撤回 ip6tables 临时放行 80/tcp"
                ;;
        esac
    done < "$FW_FILE"
    rm -f "$FW_FILE"
}

main_restore() {
    had_state=0
    [ -s "$SERVICES_FILE" ] && had_state=1
    [ -s "$LEGACY_FILE" ] && had_state=1
    [ -s "$FW_FILE" ] && had_state=1
    if [ "$had_state" = "0" ]; then
        return 0
    fi
    tmp="$STATE_DIR/.fanout-80-restore.tmp.$$"
    : > "$tmp"
    [ -s "$SERVICES_FILE" ] && cat "$SERVICES_FILE" >> "$tmp" 2>/dev/null
    [ -s "$LEGACY_FILE" ] && cat "$LEGACY_FILE" >> "$tmp" 2>/dev/null
    sed 's/[[:space:]]//g' "$tmp" | grep -v '^$' | sort -u > "$tmp.u"
    mv -f "$tmp.u" "$tmp" 2>/dev/null || true
    if [ -s "$tmp" ]; then
        # 有原服务要恢复：先清掉还可能占着 80 端口的残留进程（例如超时遗留的 acme standalone / socat）
        for pid in $(killable_pids); do
            kill -0 "$pid" 2>/dev/null && kill -TERM "$pid" 2>/dev/null || true
        done
        sleep 1
        for pid in $(killable_pids); do
            kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
        done
        n=0
        while [ "$n" -lt 10 ]; do
            live=""
            for pid in $(killable_pids); do
                kill -0 "$pid" 2>/dev/null && live="$live $pid"
            done
            [ -z "$live" ] && break
            for pid in $live; do
                kill -KILL "$pid" 2>/dev/null || true
            done
            sleep 0.5 2>/dev/null || sleep 1
            n=$((n + 1))
        done
    fi
    rc=0
    if [ -s "$tmp" ]; then
        while IFS= read -r svc; do
            [ -z "$svc" ] && continue
            if start_service "$svc"; then
                log "已恢复服务 $svc"
            else
                log "服务 $svc 恢复失败"
                echo "[restore_80] 服务 $svc 未能恢复运行" >&2
                rc=1
            fi
        done < "$tmp"
    fi
    close_firewall_80
    if [ "$rc" = "0" ]; then
        rm -f "$SERVICES_FILE" "$LEGACY_FILE" "$tmp"
    else
        # 保留待恢复的服务名单，方便面板兜底或再次执行恢复；防火墙临时规则已撤回
        if [ -s "$tmp" ]; then
            cp -f "$tmp" "$SERVICES_FILE" 2>/dev/null || cat "$tmp" > "$SERVICES_FILE"
        fi
        rm -f "$tmp"
    fi
    return "$rc"
}
main_restore
`
