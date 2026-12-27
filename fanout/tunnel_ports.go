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
	"sync"
	"time"
)

var (
	tunnelConfigGlobs = []string{
		"/etc/cloudflared/*.yml", "/etc/cloudflared/*.yaml",
		"/root/.cloudflared/*.yml", "/root/.cloudflared/*.yaml",
		"/etc/systemd/system/*cloudflared*.service",
	}
	tunnelLocalURLRe = regexp.MustCompile(`https?://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::(\d+))?`)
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
			p := 0
			if m[1] != "" {
				p, _ = strconv.Atoi(m[1])
			} else if p, _ = parseIngressService(svc); p == 0 {
				p = 80
				if len(svc) > 5 && svc[:5] == "https" {
					p = 443
				}
			}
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
			if m[1] == "" {
				continue
			}
			if p, err := strconv.Atoi(m[1]); err == nil && validPort(p) {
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
