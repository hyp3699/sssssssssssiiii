package main

// 本机 cloudflared 隧道回源到哪些本地端口（v1.9.9）。
//
// nginx 层判定与面板地区判定以前对「对端是回环」一律采信
// CF-Connecting-IP（当成 cloudflared 隧道回源）。可回环对端不只有
// cloudflared：本机任意进程、代理用户经 sing-box direct 出站连
// 127.0.0.1:443 都是回环，都能自己带这个头。现在只对确有隧道回源的
// 端口采信回环对端的 CF 头，其余回环对端按回环本身处理（豁免段，
// 与改动前「不带头的回环」同口径——伪造只能把自己从「豁免放行」
// 换成「按伪造 IP 判」，拿不到更多权限，但日志/判定口径从此一致）。
//
// 隧道回源端口只看本机能确认的来源：
//   - 面板/脚本建的 Quick 临时隧道 systemd 单元（--url 回源端口）；
//   - /etc/cloudflared、/root/.cloudflared 下 config.yml 的 ingress
//     service（手工/脚本建的本地配置隧道）；
//   - systemd 里名字带 cloudflared 的单元的 --url；
//   - sing-box cloudflared 入站（远程配置的固定隧道）：ingress 只在
//     Cloudflare 上，面板每次读/写本机隧道的 ingress 时把回源端口记到
//     tunnel_ingress_ports.json（只认当前 cloudflared.json 的隧道 id）。
// 30 秒缓存（面板地区判定每个请求都要看）。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	tunnelConfigGlobs = []string{
		"/etc/cloudflared/*.yml", "/etc/cloudflared/*.yaml",
		"/root/.cloudflared/*.yml", "/root/.cloudflared/*.yaml",
		"/etc/systemd/system/*cloudflared*.service",
	}
	tunnelLocalURLRe = regexp.MustCompile(`(?i)https?://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::(\d+))?(?:[/\s"'?#]|$)`)
)

var tunnelPortsCache struct {
	sync.Mutex
	at    time.Time
	ports map[int]bool
}

func tunnelIngressPortsPath() string {
	return filepath.Join(panelPaths().UserManagerDir, "tunnel_ingress_ports.json")
}

type tunnelIngressRecord struct {
	TunnelID string `json:"tunnel_id"`
	Ports    []int  `json:"ports"`
}

// recordLocalTunnelIngress 本机隧道的 ingress 读/写成功后记下回源端口。
func recordLocalTunnelIngress(tunnelID string, ingress []any) {
	if tunnelID == "" || tunnelID != localTunnelID() {
		return
	}
	seen := map[int]bool{}
	var ports []int
	for _, e := range ingress {
		o := obj(e)
		if o == nil {
			continue
		}
		svc := str(o["service"])
		if m := tunnelLocalURLRe.FindStringSubmatch(svc); m != nil {
			p := tunnelURLPort(m)
			if p > 0 && !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	sort.Ints(ports)
	blob, _ := json.Marshal(tunnelIngressRecord{TunnelID: tunnelID, Ports: ports})
	_ = os.MkdirAll(filepath.Dir(tunnelIngressPortsPath()), 0755)
	_ = writeFileAtomic(tunnelIngressPortsPath(), blob, 0600)
	invalidateTunnelPorts()
}

// tunnelURLPort 回源地址的端口：没写端口按协议默认（http 80、https 443），
// 本地 config.yml 与记录的远程 ingress 同口径（以前本地配置不写端口的
// 「service: http://localhost」被漏掉，该端口隧道回源按回环豁免不判）。
func tunnelURLPort(m []string) int {
	if len(m) < 2 {
		return 0
	}
	if m[1] != "" {
		p, _ := strconv.Atoi(m[1])
		return p
	}
	if strings.HasPrefix(strings.ToLower(m[0]), "https") {
		return 443
	}
	return 80
}

func invalidateTunnelPorts() {
	tunnelPortsCache.Lock()
	tunnelPortsCache.ports = nil
	tunnelPortsCache.Unlock()
}

// tunnelTargetPorts 本机 cloudflared 隧道回源的本地端口集合。
func tunnelTargetPorts() map[int]bool {
	tunnelPortsCache.Lock()
	if tunnelPortsCache.ports != nil && time.Since(tunnelPortsCache.at) < 30*time.Second {
		out := tunnelPortsCache.ports
		tunnelPortsCache.Unlock()
		return out
	}
	tunnelPortsCache.Unlock()
	out := scanTunnelTargetPorts()
	tunnelPortsCache.Lock()
	tunnelPortsCache.ports = out
	tunnelPortsCache.at = time.Now()
	tunnelPortsCache.Unlock()
	return out
}

func scanTunnelTargetPorts() map[int]bool {
	out := map[int]bool{}
	addFrom := func(blob []byte) {
		for _, m := range tunnelLocalURLRe.FindAllStringSubmatch(string(blob), -1) {
			if p := tunnelURLPort(m); validPort(p) {
				out[p] = true
			}
		}
	}
	globs := append([]string{}, tunnelConfigGlobs...)
	if dir := panelPaths().QuickUnitDir; dir != "" {
		globs = append(globs, filepath.Join(dir, "*.service"))
	}
	for _, g := range globs {
		matches, _ := filepath.Glob(g)
		for _, f := range matches {
			if blob, err := os.ReadFile(f); err == nil && len(blob) < 1<<20 {
				addFrom(blob)
			}
		}
	}
	if blob, err := os.ReadFile(tunnelIngressPortsPath()); err == nil {
		var rec tunnelIngressRecord
		if json.Unmarshal(blob, &rec) == nil && rec.TunnelID != "" && rec.TunnelID == localTunnelID() {
			for _, p := range rec.Ports {
				if validPort(p) {
					out[p] = true
				}
			}
		}
	}
	return out
}

// tunnelTargetsAny 隧道回源端口里有没有 ports 中的任一个。
func tunnelTargetsAny(ports ...int) bool {
	tp := tunnelTargetPorts()
	for _, p := range ports {
		if tp[p] {
			return true
		}
	}
	return false
}
