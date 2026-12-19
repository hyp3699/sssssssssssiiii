package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// warp-40000 出站的自动补装（v1.7.52）。
//
// sb.sh 装 sing-box 时在 outbounds.json 里预写了一个 socks 出站 warp-40000，
// 指向 127.0.0.1:40000，但背后提供 socks5 的 WARP 客户端默认不装
// （要进脚本菜单手动装第三方程序）。面板把 warp-40000 列为分流目标，
// 用户选了保存，规则存得上、check 也过，流量却送到死端口。
//
// 补装方案：不复刻第三方安装器，用面板已有的 WARP 注册能力注册一个
// 面板自己的身份，写进 fanout 管理的配置——wireguard endpoint
// （fanout-warp-out）+ 只听 127.0.0.1:40000 的 socks 入站
// （fanout-warp-in）+ 一条把该入站送到 endpoint 的路由规则。
// 已有的 warp-40000 出站立刻可用，存量规则不用重建。
//
// 身份存 warp-outbound.json（0600，与 warp-nodes.json 同目录），含私钥，
// 不进日志/前端。配置随 fanout 两个文件生成：有启用的规则指向
// warp-40000 且身份已注册（managed）时才写 endpoint/入站/路由；
// 规则删掉或停用后配置自动回收，身份保留，下次再选不重复注册。
// 40000 已经有外部 socks5 在听（脚本装的 WARP 客户端）时不抢，
// 记为 external 照常保存；被非 socks 程序占用时明确报错。

const (
	warpOutboundTag    = "warp-40000"
	warpBackendPort    = 40000
	warpBackendInTag   = fanoutTagPrefix + "warp-in"
	warpBackendOutTag  = fanoutTagPrefix + "warp-out"
	warpBackendMTU     = 1280
	warpHealMinGap     = time.Minute
	warpProbeTimeout   = 1500 * time.Millisecond
	warpRegisterTimout = 60 * time.Second
)

// warpOutboundState 是补装后端的落盘状态。
type warpOutboundState struct {
	// Mode: "" 未补装 / "managed" 面板注册身份自建后端 / "external" 外部已有 socks5
	Mode     string        `json:"mode,omitempty"`
	Identity *warpIdentity `json:"identity,omitempty"`
}

var warpOutboundMu sync.Mutex

func warpOutboundFilePath() string {
	lp := panelPaths()
	if lp.WarpFile != "" {
		return filepath.Join(filepath.Dir(lp.WarpFile), "warp-outbound.json")
	}
	if lp.CFCredsFile != "" {
		return strings.TrimSuffix(lp.CFCredsFile, "cf-creds.json") + "warp-outbound.json"
	}
	return ""
}

// loadWarpOutboundState 读补装状态；文件不存在或损坏返回空状态。
// 调用方须已持有 warpOutboundMu。
func loadWarpOutboundStateLocked() *warpOutboundState {
	st := &warpOutboundState{}
	path := warpOutboundFilePath()
	if path == "" {
		return st
	}
	if blob, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(blob, st)
	}
	return st
}

func saveWarpOutboundStateLocked(st *warpOutboundState) error {
	path := warpOutboundFilePath()
	if path == "" {
		return fmt.Errorf("找不到 WARP 后端状态存储路径")
	}
	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(blob, '\n'), 0600)
}

// warpBackendIdentity 返回已注册的补装身份（managed 时），没有返回 nil。
// apply 生成配置时用；只读，不触发注册。
func warpBackendIdentity() *warpIdentity {
	warpOutboundMu.Lock()
	defer warpOutboundMu.Unlock()
	st := loadWarpOutboundStateLocked()
	if st.Mode == "managed" && st.Identity != nil && st.Identity.PrivateKey != "" {
		return st.Identity
	}
	return nil
}

// rulesNeedWarpBackend 判断有没有启用的规则指向 warp-40000。
func rulesNeedWarpBackend(rules []*RouteRule) bool {
	for _, r := range rules {
		if r.Enabled && r.Outbound == warpOutboundTag {
			return true
		}
	}
	return false
}

// warpBackendProbe 探 127.0.0.1:40000：listening 表示有进程在听，
// socks 表示它应答了 SOCKS5 握手。单测可替换。
var warpBackendProbe = func() (listening, socks bool) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(warpBackendPort)), warpProbeTimeout)
	if err != nil {
		return false, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(warpProbeTimeout))
	// SOCKS5 greeting：版本 5、1 种方法、无认证
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return true, false
	}
	buf := make([]byte, 2)
	if _, err := readFull(conn, buf); err != nil {
		return true, false
	}
	return true, buf[0] == 0x05
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// warpOutboundRegister 注册一个 WireGuard WARP 身份。单测可替换。
var warpOutboundRegister = func(ctx context.Context) (*warpIdentity, error) {
	id, _, err := warpRegister(ctx, "wireguard", "")
	if err != nil {
		return nil, err
	}
	id.Name = "fanout-warp-outbound"
	if uid, err := warpUUID(); err == nil {
		id.ID = uid
	}
	id.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	return id, nil
}

// ensureWarpBackend 确保 warp-40000 背后有可用的 WARP 后端。
// 返回给用户看的一句说明（已就绪时为空）；失败返回错误，调用方不要保存规则。
//
//   - 已 managed（身份已注册）：直接就绪，配置由 apply 生成，不重复注册。
//     即使此刻 40000 没在听（sing-box 还没起/刚重载），apply 后就会听。
//   - 40000 有外部 socks5 在听：记 external，照常保存，不抢端口。
//   - 40000 被非 socks 程序占用：报错，不抢端口。
//   - 没人听：注册身份落盘记 managed，apply 写 endpoint+入站+路由。
func ensureWarpBackend(ctx context.Context) (string, error) {
	warpOutboundMu.Lock()
	st := loadWarpOutboundStateLocked()
	if st.Mode == "managed" && st.Identity != nil && st.Identity.PrivateKey != "" {
		warpOutboundMu.Unlock()
		return "", nil
	}
	warpOutboundMu.Unlock()

	listening, socks := warpBackendProbe()
	if listening && !socks {
		return "", fmt.Errorf("127.0.0.1:%d 已被其他程序占用（不是 socks5），warp 出站没法自动安装；先释放这个端口，或改选其他出站", warpBackendPort)
	}
	if listening && socks {
		warpOutboundMu.Lock()
		st = loadWarpOutboundStateLocked()
		if st.Mode != "managed" {
			st.Mode = "external"
			if err := saveWarpOutboundStateLocked(st); err != nil {
				warpOutboundMu.Unlock()
				return "", fmt.Errorf("保存 WARP 后端状态失败: %w", err)
			}
		}
		warpOutboundMu.Unlock()
		return "已检测到本机 " + strconv.Itoa(warpBackendPort) + " 端口已有 socks5 服务，warp 出站直接可用", nil
	}

	// 没人听：注册身份。已有身份（之前注册过但模式被清）直接复用，不重复注册。
	warpOutboundMu.Lock()
	st = loadWarpOutboundStateLocked()
	id := st.Identity
	warpOutboundMu.Unlock()
	registered := false
	if id == nil || id.PrivateKey == "" {
		var err error
		id, err = warpOutboundRegister(ctx)
		if err != nil {
			return "", fmt.Errorf("自动安装 WARP 后端失败（注册 WARP 身份没成功）: %v；规则没有保存，稍后重试", err)
		}
		registered = true
	}
	warpOutboundMu.Lock()
	defer warpOutboundMu.Unlock()
	st = loadWarpOutboundStateLocked()
	if st.Mode == "managed" && st.Identity != nil && st.Identity.PrivateKey != "" {
		return "", nil // 并发下别人已经装好
	}
	st.Mode = "managed"
	st.Identity = id
	if err := saveWarpOutboundStateLocked(st); err != nil {
		return "", fmt.Errorf("保存 WARP 后端身份失败: %w；规则没有保存", err)
	}
	if registered {
		log.Printf("warp-40000 后端已自动补装：注册 WARP 身份并生成 endpoint + 127.0.0.1:%d socks 入站", warpBackendPort)
		return "已自动安装 WARP 后端（注册身份并在本机 " + strconv.Itoa(warpBackendPort) + " 端口提供 socks5），warp 出站现在可用", nil
	}
	return "已恢复 WARP 后端配置，warp 出站现在可用", nil
}

// warpBackendEndpoint 由身份生成 wireguard endpoint 配置。
func warpBackendEndpoint(id *warpIdentity) map[string]any {
	host, portStr, err := net.SplitHostPort(id.Endpoint)
	if err != nil {
		host, portStr = id.Endpoint, "2408"
	}
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 2408
	}
	addrs := []string{id.IPv4 + "/32"}
	if id.IPv6 != "" {
		addrs = append(addrs, id.IPv6+"/128")
	}
	return map[string]any{
		"type":        "wireguard",
		"tag":         warpBackendOutTag,
		"mtu":         warpBackendMTU,
		"address":     addrs,
		"private_key": id.PrivateKey,
		"peers": []any{map[string]any{
			"address":                       host,
			"port":                          port,
			"public_key":                    id.PeerPublicKey,
			"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
			"persistent_keepalive_interval": 30,
			"reserved":                      id.Reserved[:],
		}},
	}
}

// warpBackendInbound 是只听本机的 socks 入站，承接 warp-40000 出站的流量。
func warpBackendInbound() map[string]any {
	return map[string]any{
		"type":        "socks",
		"tag":         warpBackendInTag,
		"listen":      "127.0.0.1",
		"listen_port": warpBackendPort,
	}
}

// warpBackendRouteRule 把补装入站的流量送到 WARP endpoint。
// 按入站 tag 匹配且排在分流规则之前：这批流量没有 auth_user，
// 不会被用户分流规则再匹配一遍，不成环。
func warpBackendRouteRule() map[string]any {
	return map[string]any{
		"inbound":  []any{warpBackendInTag},
		"action":   "route",
		"outbound": warpBackendOutTag,
	}
}
