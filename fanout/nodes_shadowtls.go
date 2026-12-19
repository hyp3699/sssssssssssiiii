package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ShadowTLS 内层 SS（v1.5.24）。
//
// 背景：ShadowTLS 出站是纯传输包装，DialContext 根本不发目标地址，
// 目标地址只能由内层协议（SS）携带；官方文档与测试也只用 detour 拓扑。
// 所以面板建 ShadowTLS 入站时自动配一个内层 SS 入站，ShadowTLS 入站
// detour 到它；客户端 SS 出站 detour 到 ShadowTLS 出站（见 subjson.go）。
//
// 约定：
//   - 内层文件 shadowtls-inner-<N>.json，tag shadowtls-inner-<N>。
//     文件名能过 validNodeFile（readNodeDoc/saveNodeDoc 能读写），
//     但 kind 不在 nodeKindInfos 里，knownNodeFile 返回 false，
//     所以它不会出现在节点列表里，也不会被当成独立节点删改。
//   - 内层只听 127.0.0.1，不对外放行（只走 detour，不直接暴露）。
//   - 方法固定 aes-256-gcm：任意口令都合法，内层 users[] 与 ShadowTLS
//     入站逐字共用同一套凭据（一个用户一套口令，不用两套）；不用 2022
//     方法——那要 base64 密钥，ShadowTLS 的用户口令（UUID/随机串）
//     不一定合法。
//   - 限速/流量不双算：限速脚本只抄各文件的 route 规则，内层文件没有
//     route；流量统计按用户名记在面板自己的文件里，不按入站枚举。

// innerSSMethod 是内层 SS 的加密方法。
const innerSSMethod = "aes-256-gcm"

// innerSSFile 返回 ShadowTLS 节点对应的内层 SS 文件名。
func innerSSFile(n *node) string {
	return fmt.Sprintf("shadowtls-inner-%d.json", n.Number)
}

// innerSSTag 返回内层 SS 入站的 tag（ShadowTLS 入站 detour 指向它）。
func innerSSTag(n *node) string {
	return fmt.Sprintf("shadowtls-inner-%d", n.Number)
}

// mirroredSSUsers 把 ShadowTLS 入站 users[] 逐字抄成内层 SS 的 users[]
// （name + password；万一只有 uuid 没有 password，就拿 uuid 当口令）。
func mirroredSSUsers(ib map[string]any) []any {
	out := []any{}
	for _, u := range inboundUserMaps(ib) {
		name := userDisplayName(u)
		pw := str(u["password"])
		if pw == "" {
			pw = str(u["uuid"])
		}
		if name == "" || pw == "" {
			continue
		}
		out = append(out, map[string]any{"name": name, "password": pw})
	}
	return out
}

// buildInnerSSDoc 拼内层 SS 入站配置（users 从 ShadowTLS 入站现抄）。
func buildInnerSSDoc(n *node, ib map[string]any, port int) map[string]any {
	users := mirroredSSUsers(ib)
	topPW := ""
	if len(users) > 0 {
		topPW = str(obj(users[0])["password"])
	}
	// 入站上一个用户都没有时，顶层口沿用 ShadowTLS 入站自己的 password，
	// 免得内层 SS 因空口令过不了 sing-box check。
	if topPW == "" {
		topPW = str(ib["password"])
	}
	return map[string]any{
		"inbounds": []any{map[string]any{
			"type":        "shadowsocks",
			"tag":         innerSSTag(n),
			"listen":      "127.0.0.1",
			"listen_port": port,
			"method":      innerSSMethod,
			"password":    topPW,
			"users":       users,
		}},
	}
}

// configuredPorts 扫配置目录里所有入站的 listen_port（含未启动的），
// 给内层端口分配避让用（pickFreePort 只看当前监听，撞上已配未起的端口
// 会在 sing-box 启动时报地址占用）。
func configuredPorts() map[int]bool {
	lp := panelPaths()
	used := map[int]bool{}
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return used
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		doc, err := readNodeDoc(e.Name())
		if err != nil {
			continue
		}
		for _, ib := range inboundsOf(doc) {
			if p := num(ib["listen_port"]); p > 0 {
				used[p] = true
			}
		}
	}
	return used
}

// pickInnerSSPort 挑一个既没被监听、也没被任何入站配置占用的 TCP 端口。
func pickInnerSSPort() (int, error) {
	used := configuredPorts()
	for i := 0; i < 20; i++ {
		p, err := pickFreePort("tcp")
		if err != nil {
			return 0, err
		}
		if used[p] || portInUse(p, "tcp") {
			continue
		}
		return p, nil
	}
	return 0, fmt.Errorf("挑不到空闲端口")
}

// innerDocMatches 判断内层文件与 ShadowTLS 入站是否一致：
// 类型/tag/监听/方法对，users[] 与 ShadowTLS 入站逐字相同。
func innerDocMatches(n *node, ib map[string]any, innerDoc map[string]any) bool {
	iib := firstInbound(innerDoc)
	if iib == nil {
		return false
	}
	if str(iib["type"]) != "shadowsocks" || str(iib["tag"]) != innerSSTag(n) {
		return false
	}
	if str(iib["listen"]) != "127.0.0.1" || str(iib["method"]) != innerSSMethod {
		return false
	}
	if num(iib["listen_port"]) <= 0 {
		return false
	}
	want := mirroredSSUsers(ib)
	got := inboundUserMaps(iib)
	if len(want) != len(got) {
		return false
	}
	for i := range want {
		wm, gm := obj(want[i]), got[i]
		if wm == nil || gm == nil {
			return false
		}
		if str(wm["name"]) != userDisplayName(gm) || str(wm["password"]) != str(gm["password"]) {
			return false
		}
	}
	return true
}

// ensureInnerSS 给 ShadowTLS 入站补内层 SS + detour（创建与自愈共用）。
// 已有且一致时不写盘，返回 changed=false；否则写盘，返回 true。
// 写盘顺序：先内层文件、后 ShadowTLS 入站——detour 指向的 tag 必须先存在，
// 免得 saveNodeDoc 的 sing-box check 看到悬空 detour。
func ensureInnerSS(n *node) (bool, error) {
	if n == nil || n.Protocol != "shadowtls" || n.File == "" {
		return false, nil
	}
	doc, err := readNodeDoc(n.File)
	if err != nil {
		return false, err
	}
	ib := firstInbound(doc)
	if ib == nil {
		return false, fmt.Errorf("%s 里没有可管理的入站", n.File)
	}
	changed := false
	innerFile := innerSSFile(n)
	innerDoc, err := readNodeDoc(innerFile)
	if err != nil {
		// 没有内层文件：新建一个（端口现挑）。
		port, err := pickInnerSSPort()
		if err != nil {
			return false, err
		}
		innerDoc = buildInnerSSDoc(n, ib, port)
		if err := saveNodeDoc(innerFile, innerDoc); err != nil {
			return false, err
		}
		changed = true
	} else if !innerDocMatches(n, ib, innerDoc) {
		// 有文件但 users 或监听对不上：按 ShadowTLS 入站重建
		//（端口沿用旧的，免得每次自愈都换端口）。
		port := num(firstInbound(innerDoc)["listen_port"])
		if port <= 0 || portInUse(port, "tcp") {
			if p, err := pickInnerSSPort(); err == nil {
				port = p
			}
		}
		innerDoc = buildInnerSSDoc(n, ib, port)
		if err := saveNodeDoc(innerFile, innerDoc); err != nil {
			return false, err
		}
		changed = true
	}
	if str(ib["detour"]) != innerSSTag(n) {
		ib["detour"] = innerSSTag(n)
		if err := saveNodeDoc(n.File, doc); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

// syncInnerSSUsers 把 ShadowTLS 入站当前的 users[] 同步到内层 SS
// （轮换/加人后调；内层顶层 password 跟第一个用户走）。
// 本质就是 ensureInnerSS——它本来就会在 users 对不上时重建内层文件。
func syncInnerSSUsers(n *node) error {
	_, err := ensureInnerSS(n)
	return err
}

// removeInnerSS 删 ShadowTLS 入站时连内层文件一起清掉，不留孤儿入站。
func removeInnerSS(n *node) error {
	if n == nil || n.Protocol != "shadowtls" {
		return nil
	}
	lp := panelPaths()
	if err := os.Remove(filepath.Join(lp.ConfDir, innerSSFile(n))); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// shadowtlsJSONHost 取节点对外地址：已存直连链接里的 host，
// 读不到就用公网 IP（与直连链接同款来源）。
func shadowtlsJSONHost(n *node) string {
	for _, l := range readNodeLinks(n) {
		if !strings.HasPrefix(l, "shadowtls://") {
			continue
		}
		if u, err := url.Parse(l); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return hostPublicIP()
}

// shadowtlsOutboundsForUser 给某个用户拼 ShadowTLS 节点的两条出站
// （SS detour → ShadowTLS），供 JSON 订阅下发；用户不在该节点上返回 nil。
// 出站形状与 v1.5.23 联通实测（TestV1523ShadowTLSRotateLiveConnect）
// 的客户端配置一致；SS 出站的 server/server_port 填 ShadowTLS 节点
// 的对外地址与端口——detour 生效时 sing-box 不直连 SS 地址，
// 这两个字段只是 schema 必填，实测用 ShadowTLS 端口同样能通。
func shadowtlsOutboundsForUser(n *node, userName string) []map[string]any {
	if n == nil || n.Protocol != "shadowtls" {
		return nil
	}
	var pw string
	for _, u := range n.Users {
		if u.Name == userName {
			pw = u.Password
			break
		}
	}
	if pw == "" {
		return nil
	}
	host := shadowtlsJSONHost(n)
	if host == "" {
		return nil
	}
	hs := n.Handshake
	if hs == "" {
		hs = "www.bing.com"
	}
	port := n.Port
	if n.ExternalPort > 0 {
		port = n.ExternalPort
	}
	ssOut := map[string]any{
		"type":        "shadowsocks",
		"tag":         n.Tag + "-ss",
		"server":      host,
		"server_port": port,
		"method":      innerSSMethod,
		"password":    pw,
		"detour":      n.Tag,
	}
	stOut := map[string]any{
		"type":        "shadowtls",
		"tag":         n.Tag,
		"server":      host,
		"server_port": port,
		"version":     shadowtlsVersionOf(n),
		"password":    pw,
		"tls":         map[string]any{"enabled": true, "server_name": hs},
	}
	return []map[string]any{ssOut, stOut}
}
