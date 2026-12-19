package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
)

// WireGuard 入站（endpoint，不是普通 inbound）：
//
//	sing-box 里 WG 服务端是一个 wireguard endpoint（listen_port + peers），
//	不能硬套 inbounds[] 的 users 模型：peer 没有用户名、没有 auth_user，
//	所以限速（bandwidth-limiter 按 auth_user 匹配）、流量统计/到量停用
//	（v2ray_api 按用户名统计）对 WG 流量都不生效，界面上明示禁用。
//	分流规则靠 route 的 inbound 字段引用 endpoint tag（整节点匹配），
//	见 routing.go 的 InboundTags。
//
// 文件布局与普通入站一致：conf/wireguard-{编号}.json 里一个 endpoint，
//	url/wireguard-{编号}.txt 里主用户的 wg:// 链接（进总订阅 sub.txt）。
//	每个面板用户（主用户 + 订阅用户 + 跨 VPS 用户）一个 peer：独立密钥对
//	+ 隧道内 /32 地址。peer 身份（名字 → 私钥/地址）存在
//	/etc/sing-box/wg-peers.json（0600，含私钥，不进日志；订阅里只给
//	该用户自己的）。endpoint 的 peers[] 由这份存储同步生成
//	（public_key + allowed_ips），存储是身份的真相源。
//
// 隧道网段自动分配 10.66.66.0/24 起逐个 /24，避开配置目录里已有
//	endpoint 的 address 网段；服务端占 .1，用户从 .2 起最低空位，
//	删用户释放地址、加用户复用空位，地址持久化在存储里不冲突。

const (
	wgKind        = "wireguard"
	wgDefaultMTU  = 1280
	wgKeepalive   = 25 // PersistentKeepalive 秒（WG 惯例 25；WARP 链接用 30 是 Cloudflare 的习惯）
	wgSubnetBase  = 66 // 10.66.66.0/24 起
	wgSubnetLimit = 250
)

// wgPeer 是一个用户在某个 WG 节点上的身份（落盘形态，含私钥）。
type wgPeer struct {
	Name       string `json:"name"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	Address    string `json:"address"` // 隧道内 IPv4，如 10.66.66.2（不带 /32）
	// Disabled 是到期停用标记：身份保留（密钥/地址不变），但不进
	// endpoint 的 peers[]，客户端握手不上；续期清掉标记即恢复。
	Disabled bool `json:"disabled,omitempty"`
}

// wgStore 是 wg-peers.json 的形态：节点 tag → peer 列表（主用户在最前）。
type wgStore struct {
	Nodes map[string][]wgPeer `json:"nodes"`
}

var wgMu sync.Mutex

// wgStoreMu 护 wg-peers.json 的 load→改→save 整段：wgMu 只护解析缓存，
// 没有整段锁时 HTTP 操作、到期对账、跨 VPS 同步并发读写会后写覆盖先写，
// peer 私钥记录可能被冲掉。所有改存储的路径（addWGPeer、removeWGPeer、
// setWGUserDisabled、purgeWGNode、rotateWGPeerCred、建节点写主用户）
// 都要持这把锁；loadWGStore/saveWGStore 本身不加（调用方已持锁时
// 不能重入）。只读路径（wgPeersOf 等）靠缓存 + 原子写，不用加。
var wgStoreMu sync.Mutex

// wgStoreCache 按 mtime+size 缓存存储解析结果：describeNode 每个 WG 节点
// 都要读一遍 peer 列表，节点列表刷新时不重复读盘解析。
var wgStoreCache struct {
	path  string
	mtime int64
	size  int64
	store wgStore
}

func wgPeersPath() string {
	if p := panelPaths().WGPeersFile; p != "" {
		return p
	}
	return filepath.Join(filepath.Dir(panelPaths().ConfDir), "wg-peers.json")
}

// loadWGStore 读 peer 存储；文件不存在算空存储，解析失败报错（不能当空
// 处理，否则下一次保存会把全部 peer 私钥冲掉）。
func loadWGStore() (wgStore, error) {
	path := wgPeersPath()
	if st, err := os.Stat(path); err == nil {
		wgMu.Lock()
		hit := wgStoreCache.path == path && wgStoreCache.mtime == st.ModTime().UnixNano() &&
			wgStoreCache.size == st.Size()
		cached := wgStoreCache.store
		wgMu.Unlock()
		if hit {
			return cloneWGStore(cached), nil
		}
	} else if os.IsNotExist(err) {
		return wgStore{Nodes: map[string][]wgPeer{}}, nil
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return wgStore{Nodes: map[string][]wgPeer{}}, nil
		}
		return wgStore{}, err
	}
	var s wgStore
	if err := json.Unmarshal(blob, &s); err != nil {
		return wgStore{}, fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	if s.Nodes == nil {
		s.Nodes = map[string][]wgPeer{}
	}
	if st, err := os.Stat(path); err == nil {
		wgMu.Lock()
		wgStoreCache.path, wgStoreCache.mtime, wgStoreCache.size = path, st.ModTime().UnixNano(), st.Size()
		wgStoreCache.store = cloneWGStore(s)
		wgMu.Unlock()
	}
	return s, nil
}

func cloneWGStore(s wgStore) wgStore {
	out := wgStore{Nodes: make(map[string][]wgPeer, len(s.Nodes))}
	for k, v := range s.Nodes {
		out.Nodes[k] = append([]wgPeer(nil), v...)
	}
	return out
}

// saveWGStore 写 peer 存储（0600，含私钥）。
func saveWGStore(s wgStore) error {
	if s.Nodes == nil {
		s.Nodes = map[string][]wgPeer{}
	}
	blob, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	blob = append(blob, '\n')
	path := wgPeersPath()
	if err := writeFileAtomic(path, blob, 0600); err != nil {
		return err
	}
	// writeFileAtomic 内容不变时不落盘，权限可能还是旧的；私钥文件强制 0600。
	_ = os.Chmod(path, 0600)
	wgMu.Lock()
	wgStoreCache.path = "" // 失效缓存，下次读重新解析
	wgMu.Unlock()
	return nil
}

// wgPeersOf 取某节点的 peer 列表（读不到存储时返回 nil，界面按无用户显示，
// 不让一个坏文件拖垮整个节点列表）。
func wgPeersOf(tag string) []wgPeer {
	s, err := loadWGStore()
	if err != nil {
		return nil
	}
	return append([]wgPeer(nil), s.Nodes[tag]...)
}

func wgPeerOf(tag, name string) (wgPeer, bool) {
	for _, p := range wgPeersOf(tag) {
		if p.Name == name {
			return p, true
		}
	}
	return wgPeer{}, false
}

// newWGKeyPair 生成一对 WireGuard 密钥（标准 base64，与 wg genkey 一致：
// 私钥做 clamp，公钥由 curve25519 推导）。
func newWGKeyPair() (priv, pub string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] = (b[31] & 127) | 64
	pubBytes, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(pubBytes), nil
}

// wgPublicKeyOf 由私钥推导公钥（服务端公钥不落盘，每次现推）。
func wgPublicKeyOf(priv string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(b) != 32 {
		return ""
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(pub)
}

// endpointOf 取文件里的第一个 endpoint（WG 节点文件里只有一个）。
func endpointOf(doc map[string]any) map[string]any {
	list, _ := doc["endpoints"].([]any)
	if len(list) == 0 {
		return nil
	}
	return obj(list[0])
}

// isWGDoc 判断这份配置是不是 WG 入站（wireguard endpoint 且带 listen_port；
// 纯客户端 endpoint 没有 listen_port，不是入站）。
func isWGDoc(doc map[string]any) bool {
	ep := endpointOf(doc)
	return ep != nil && str(ep["type"]) == "wireguard" && num(ep["listen_port"]) > 0
}

// wgSubnetOf 从 endpoint 的 address 推隧道网段（如 10.66.66.1/24 → 10.66.66.0/24）。
func wgSubnetOf(ep map[string]any) *net.IPNet {
	for _, a := range strList(ep["address"]) {
		if ip, ipnet, err := net.ParseCIDR(a); err == nil && ip.To4() != nil {
			return ipnet
		}
	}
	return nil
}

// wgUsedSubnets 收集配置目录里全部 endpoint 已占用的网段（WG 入站与
// 第三方 wireguard/tailscale endpoint 都算），分配新网段时避开。
func wgUsedSubnets() []*net.IPNet {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return nil
	}
	var out []*net.IPNet
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || isManagedFile(e.Name()) {
			continue
		}
		doc, err := readNodeDoc(e.Name())
		if err != nil {
			// 不是面板认得的文件名（如 route.json）readNodeDoc 会拒绝；
			// 直接读文件解析 endpoints，第三方 endpoint 也要避开。
			blob, rerr := os.ReadFile(filepath.Join(lp.ConfDir, e.Name()))
			if rerr != nil || json.Unmarshal(blob, &doc) != nil {
				continue
			}
		}
		list, _ := doc["endpoints"].([]any)
		for _, item := range list {
			ep := obj(item)
			if ep == nil {
				continue
			}
			for _, a := range strList(ep["address"]) {
				if _, ipnet, err := net.ParseCIDR(a); err == nil {
					out = append(out, ipnet)
				}
			}
		}
	}
	return out
}

func ipNetOverlaps(a, b *net.IPNet) bool {
	return a.Contains(b.IP) || b.Contains(a.IP)
}

// allocWGSubnet 分配一个不冲突的隧道网段：10.66.66.0/24 起逐个 /24。
func allocWGSubnet() (*net.IPNet, error) {
	used := wgUsedSubnets()
	for i := wgSubnetBase; i <= wgSubnetLimit; i++ {
		_, cand, _ := net.ParseCIDR(fmt.Sprintf("10.66.%d.0/24", i))
		conflict := false
		for _, u := range used {
			if ipNetOverlaps(cand, u) {
				conflict = true
				break
			}
		}
		if !conflict {
			return cand, nil
		}
	}
	return nil, fmt.Errorf("WireGuard 隧道网段分完了（10.66.%d.0/24–10.66.%d.0/24 都被占用）", wgSubnetBase, wgSubnetLimit)
}

// wgAllocAddress 在网段里找最低的空位（.2–.254；.1 是服务端）。
// used 是已被占用的地址集合（存储里的 peer + 配置里的 allowed_ips）。
func wgAllocAddress(subnet *net.IPNet, used map[string]bool) (string, error) {
	base := subnet.IP.To4()
	if base == nil {
		return "", fmt.Errorf("WireGuard 隧道网段 %s 不是 IPv4", subnet)
	}
	for i := 2; i <= 254; i++ {
		ip := net.IPv4(base[0], base[1], base[2], byte(i)).String()
		if !used[ip] {
			return ip, nil
		}
	}
	return "", fmt.Errorf("WireGuard 网段 %s 的地址分完了（最多 253 个用户）", subnet)
}

// wgUsedAddresses 汇总某节点已占用的隧道地址：存储里的 peer 与配置
// peers[] 的 allowed_ips 都算（手改配置加的 peer 也不能撞）。
func wgUsedAddresses(tag string, ep map[string]any) map[string]bool {
	used := map[string]bool{}
	for _, p := range wgPeersOf(tag) {
		if p.Address != "" {
			used[p.Address] = true
		}
	}
	if ep != nil {
		peers, _ := ep["peers"].([]any)
		for _, item := range peers {
			peer := obj(item)
			if peer == nil {
				continue
			}
			for _, a := range strList(peer["allowed_ips"]) {
				if ip, _, err := net.ParseCIDR(a); err == nil {
					used[ip.String()] = true
				}
			}
		}
	}
	return used
}

// buildWGDoc 拼 WG 入站的配置文件内容：一个 wireguard endpoint，
// system:false 用户态（不建系统网卡、不需要 TUN 权限），peers 由存储同步。
func buildWGDoc(tag string, port, mtu int, subnet *net.IPNet, serverPriv string, peers []wgPeer) map[string]any {
	base := subnet.IP.To4()
	serverAddr := net.IPv4(base[0], base[1], base[2], 1).String()
	ep := map[string]any{
		"type":        "wireguard",
		"tag":         tag,
		"system":      false,
		"mtu":         mtu,
		"address":     []any{serverAddr + "/24"},
		"private_key": serverPriv,
		"listen_port": port,
		"peers":       wgPeerMaps(peers),
	}
	return map[string]any{"endpoints": []any{ep}}
}

// wgPeerMaps 把存储里的 peer 转成 endpoint peers[] 形态。
func wgPeerMaps(peers []wgPeer) []any {
	out := make([]any, 0, len(peers))
	for _, p := range peers {
		if p.Disabled {
			continue // 到期停用：不下发到 endpoint，握手不上
		}
		out = append(out, map[string]any{
			"public_key":  p.PublicKey,
			"allowed_ips": []any{p.Address + "/32"},
		})
	}
	return out
}

// syncWGDocPeers 按存储重写 doc 里 endpoint 的 peers[]（调用方负责落盘校验）。
func syncWGDocPeers(doc map[string]any, tag string) {
	if ep := endpointOf(doc); ep != nil {
		ep["peers"] = wgPeerMaps(wgPeersOf(tag))
	}
}

// validateWGMTU 校验 MTU：0 用默认 1280，其余要在合理范围。
func validateWGMTU(mtu int) (int, error) {
	if mtu == 0 {
		return wgDefaultMTU, nil
	}
	if mtu < 576 || mtu > 9000 {
		return 0, fmt.Errorf("WireGuard MTU 要在 576-9000 之间（默认 %d）", wgDefaultMTU)
	}
	return mtu, nil
}

// wgLink 拼 wg:// 分享链接，字段顺序与 WARP 链接一致（Throne 格式）：
// wg://{host}:{port}?private_key=..&local_address={addr}/32&mtu=1280
// &public_key=..&persistent_keepalive_interval=25#{备注}
//
// WG 入站没有 reserved（那是 Cloudflare WARP 的 client_id）：Throne 的
// ParseFromLink 里 reserved 是可选字段（hasQueryItem 才读），ExportToLink
// 在 reserved 为空时不写这个参数，所以这里直接省略，不写 0-0-0。
func wgLink(host string, port, mtu int, peer wgPeer, serverPub, remark string) string {
	return "wg://" + bracketIPv6(host) + ":" + strconv.Itoa(port) +
		"?private_key=" + url.QueryEscape(peer.PrivateKey) +
		"&local_address=" + peer.Address + "/32" +
		"&mtu=" + strconv.Itoa(mtu) +
		"&public_key=" + url.QueryEscape(serverPub) +
		"&persistent_keepalive_interval=" + strconv.Itoa(wgKeepalive) +
		"#" + urlEscape(remark)
}

// wgConf 拼 wg-quick .conf（官方 WireGuard 客户端导入格式）。
// 全隧道 AllowedIPs 带 DNS：不带的话客户端继续用本地 DNS，查询会
// 绕进隧道去找局域网解析器、或者在隧道外泄漏。
func wgConf(host string, port, mtu int, peer wgPeer, serverPub string) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32
DNS = 1.1.1.1
MTU = %d

[Peer]
PublicKey = %s
Endpoint = %s:%d
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = %d
`, peer.PrivateKey, peer.Address, mtu, serverPub, bracketIPv6(host), port, wgKeepalive)
}

// wgEndpointOutbound 拼 JSON 订阅里的 wireguard endpoint 出站（客户端形态：
// address 是用户自己的 /32，peer 是服务端）。用户不在该节点上返回 nil。
func wgEndpointOutbound(n *node, userName string) map[string]any {
	if n == nil || n.Protocol != "wireguard" {
		return nil
	}
	peer, ok := wgPeerOf(n.Tag, userName)
	if !ok {
		return nil
	}
	host := wgLinkHost(n)
	if host == "" {
		return nil
	}
	mtu := n.WGMTU
	if mtu == 0 {
		mtu = wgDefaultMTU
	}
	port := n.Port
	if n.ExternalPort > 0 {
		port = n.ExternalPort
	}
	return map[string]any{
		"type":        "wireguard",
		"tag":         n.Tag,
		"mtu":         mtu,
		"address":     []string{peer.Address + "/32"},
		"private_key": peer.PrivateKey,
		"peers": []any{map[string]any{
			"address":                       host,
			"port":                          port,
			"public_key":                    n.WGServerPub,
			"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
			"persistent_keepalive_interval": wgKeepalive,
		}},
	}
}

// wgLinkHost 取链接/订阅里用的对外地址：优先链接文件里已有的 host
// （改过端口/地址时以文件为准），没有就用本机公网 IP。
func wgLinkHost(n *node) string {
	for _, l := range readNodeLinks(n) {
		if !strings.HasPrefix(l, "wg://") {
			continue
		}
		if u, err := url.Parse(l); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	return hostPublicIP()
}

// wgPeerPublic 是给管理员界面看的 peer 条目：带该用户自己的链接与 .conf
// （含私钥，管理员分发要用；与 WARP 身份链接同级，只在登录后接口返回）。
type wgPeerPublic struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Link    string `json:"link"`
	Conf    string `json:"conf"`
}

// wgPeersPublic 列出某 WG 节点全部 peer 的链接与 .conf（节点详情用）。
func wgPeersPublic(n *node) []wgPeerPublic {
	if n == nil || n.Protocol != "wireguard" {
		return nil
	}
	host := wgLinkHost(n)
	if host == "" {
		host = "<本机IP>"
	}
	mtu := n.WGMTU
	if mtu == 0 {
		mtu = wgDefaultMTU
	}
	port := n.Port
	if n.ExternalPort > 0 {
		port = n.ExternalPort
	}
	remark := nodeLinkRemark(n)
	out := []wgPeerPublic{}
	for _, p := range wgPeersOf(n.Tag) {
		out = append(out, wgPeerPublic{
			Name:    p.Name,
			Address: p.Address + "/32",
			Link:    wgLink(host, port, mtu, p, n.WGServerPub, remark),
			Conf:    wgConf(host, port, mtu, p, n.WGServerPub),
		})
	}
	return out
}

// addWGPeer 给用户在 WG 节点上建 peer（已存在就复用原身份：重建订阅用户
// 时保留密钥与地址，客户端不用重新导入）。只写存储，不写节点配置；
// 调用方随后 syncWGDocPeers + saveNodeDoc，落盘失败时调 removeWGPeer 回滚
// （复用的旧 peer 不能回滚删掉，返回值 reused 区分）。
func addWGPeer(n *node, doc map[string]any, name string) (peer wgPeer, reused bool, err error) {
	wgStoreMu.Lock()
	defer wgStoreMu.Unlock()
	if p, ok := wgPeerOf(n.Tag, name); ok {
		return p, true, nil
	}
	ep := endpointOf(doc)
	subnet := wgSubnetOf(ep)
	if subnet == nil {
		return wgPeer{}, false, fmt.Errorf("%s 的隧道网段读不出来（address 字段异常）", n.File)
	}
	addr, err := wgAllocAddress(subnet, wgUsedAddresses(n.Tag, ep))
	if err != nil {
		return wgPeer{}, false, err
	}
	priv, pub, err := newWGKeyPair()
	if err != nil {
		return wgPeer{}, false, err
	}
	peer = wgPeer{Name: name, PrivateKey: priv, PublicKey: pub, Address: addr}
	s, err := loadWGStore()
	if err != nil {
		return wgPeer{}, false, err
	}
	s.Nodes[n.Tag] = append(s.Nodes[n.Tag], peer)
	if err := saveWGStore(s); err != nil {
		return wgPeer{}, false, err
	}
	return peer, false, nil
}

// removeWGPeer 从存储里删掉某用户的 peer（释放地址）。只写存储，
// 节点配置的 peers[] 同步与落盘由调用方做。
func removeWGPeer(tag, name string) (bool, error) {
	wgStoreMu.Lock()
	defer wgStoreMu.Unlock()
	s, err := loadWGStore()
	if err != nil {
		return false, err
	}
	peers := s.Nodes[tag]
	for i, p := range peers {
		if p.Name == name {
			s.Nodes[tag] = append(peers[:i:i], peers[i+1:]...)
			if len(s.Nodes[tag]) == 0 {
				delete(s.Nodes, tag)
			}
			return true, saveWGStore(s)
		}
	}
	return false, nil
}

// setWGUserDisabled 到期停用/续期恢复：把该用户在全部 WG 节点上的 peer
// 标 Disabled（或清掉），同步各节点配置 peers[] 并落盘校验。身份保留，
// 恢复后密钥与地址不变。返回是否改了配置。
//
// 补写语义：不只看存储标记是否已等于目标值，每次都把节点配置的
// peers[] 与存储比对，不一致就重写。某节点上次保存失败时标记已落盘、
// 配置还是旧的，下一分钟对账再调到这里能补上（旧实现标记相等直接
// 返回，失败节点永不补写，过期用户在该节点还能连）。配置已一致时
// 不写文件、不触发 check/reload，每分钟对账调用无副作用。
func setWGUserDisabled(name string, disabled bool) (bool, error) {
	wgStoreMu.Lock()
	defer wgStoreMu.Unlock()
	s, err := loadWGStore()
	if err != nil {
		return false, err
	}
	var tags []string
	markerChanged := false
	for tag, peers := range s.Nodes {
		for i := range peers {
			if peers[i].Name != name {
				continue
			}
			tags = append(tags, tag)
			if peers[i].Disabled != disabled {
				peers[i].Disabled = disabled
				s.Nodes[tag] = peers
				markerChanged = true
			}
			break
		}
	}
	if len(tags) == 0 {
		return false, nil
	}
	if markerChanged {
		if err := saveWGStore(s); err != nil {
			return false, err
		}
	}
	sort.Strings(tags)
	changed := markerChanged
	for _, tag := range tags {
		fname := nodeFileForTag(tag)
		if fname == "" {
			continue // 节点文件已删：存储标记留着，节点重建同 tag 时仍按标记走
		}
		doc, err := readNodeDoc(fname)
		if err != nil {
			continue
		}
		ep := endpointOf(doc)
		if ep == nil {
			continue
		}
		before, _ := json.Marshal(ep["peers"])
		syncWGDocPeers(doc, tag)
		after, _ := json.Marshal(ep["peers"])
		if string(before) == string(after) {
			continue // 配置已与存储一致，不写文件
		}
		if err := saveNodeDoc(fname, doc); err != nil {
			return true, fmt.Errorf("%s 同步 WireGuard peer 停用状态失败: %w", fname, err)
		}
		changed = true
	}
	return changed, nil
}

// purgeWGNode 删节点时清掉该节点全部 peer 记录。
func purgeWGNode(tag string) error {
	wgStoreMu.Lock()
	defer wgStoreMu.Unlock()
	s, err := loadWGStore()
	if err != nil {
		return err
	}
	if _, ok := s.Nodes[tag]; !ok {
		return nil
	}
	delete(s.Nodes, tag)
	return saveWGStore(s)
}

// wgUserTags 返回用户挂在哪些 WG 节点上（tag 列表，排序后）。
func wgUserTags(name string) []string {
	s, err := loadWGStore()
	if err != nil {
		return nil
	}
	var out []string
	for tag, peers := range s.Nodes {
		for _, p := range peers {
			if p.Name == name {
				out = append(out, tag)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// wgAllPeerNames 返回全部 WG peer 的用户名 → 所在节点 tag 列表（限速页用）。
func wgAllPeerNames() map[string][]string {
	s, err := loadWGStore()
	if err != nil {
		return nil
	}
	out := map[string][]string{}
	for tag, peers := range s.Nodes {
		for _, p := range peers {
			out[p.Name] = append(out[p.Name], tag)
		}
	}
	for name := range out {
		sort.Strings(out[name])
	}
	return out
}

// describeWGNode 把 WG endpoint 配置摊平成界面用的 node 结构：
// 用户列表来自 peer 存储（名字 + 隧道地址），服务端私钥不下发、只给公钥。
// 存储里没有的配置 peer（手改配置加的）也列出来（无名字），免得界面上
// 看不见却占着地址。
func describeWGNode(file string, doc map[string]any) *node {
	ep := endpointOf(doc)
	kind, number, _ := splitNodeFile(file)
	n := &node{
		File:     file,
		Kind:     kind,
		Number:   number,
		Tag:      str(ep["tag"]),
		Protocol: "wireguard",
		Port:     num(ep["listen_port"]),
		Listen:   str(ep["listen"]),
		WGMTU:    num(ep["mtu"]),
		PortOK:   map[string]bool{},
	}
	if n.Listen == "" {
		n.Listen = "::"
	}
	if n.WGMTU == 0 {
		n.WGMTU = wgDefaultMTU
	}
	if subnet := wgSubnetOf(ep); subnet != nil {
		n.WGSubnet = subnet.String()
	}
	n.WGServerPub = wgPublicKeyOf(str(ep["private_key"]))
	known := map[string]bool{}
	for _, p := range wgPeersOf(n.Tag) {
		known[p.PublicKey] = true
		n.Users = append(n.Users, nodeUser{Name: p.Name, Username: p.Address + "/32"})
	}
	if peers, _ := ep["peers"].([]any); peers != nil {
		for _, item := range peers {
			peer := obj(item)
			if peer == nil || known[str(peer["public_key"])] {
				continue
			}
			addr := ""
			if ips := strList(peer["allowed_ips"]); len(ips) > 0 {
				addr = ips[0]
			}
			n.Users = append(n.Users, nodeUser{Username: addr})
		}
	}
	// v1.7.63：建节点元数据（自定义备注 / 外部地址端口 / 嗅探 / 绑定出站）
	meta := loadNodeMeta(file)
	n.CustomRemark = meta.Remark
	n.ExternalHost = meta.ExternalHost
	n.ExternalPort = meta.ExternalPort
	n.Sniff = meta.Sniff
	n.BoundOutbound = meta.BoundOutbound
	n.Remark = n.WGSubnet
	if n.CustomRemark != "" {
		n.Remark = n.CustomRemark
	}
	return n
}

// buildWGInboundDoc 生成 WG 入站配置与主用户。createNode 会预先分配
// 网段、服务端密钥与主用户 peer 并写进 spec 内部字段（主用户身份要落
// peer 存储）；直接调 buildInboundDoc（组合矩阵单测）时内部字段为空，
// 这里生成一套临时的、网段用默认 10.66.66.0/24，只为验证配置形状。
func buildWGInboundDoc(spec nodeCreateSpec, number, port int) (map[string]any, nodeUser, error) {
	if spec.Quick {
		return nil, nodeUser{}, fmt.Errorf("WireGuard 不能开 cf 隧道（UDP 进不了 Cloudflare 隧道）")
	}
	if spec.Enc {
		return nil, nodeUser{}, fmt.Errorf("只有 VLESS 入站能开加密")
	}
	mtu, err := validateWGMTU(spec.MTU)
	if err != nil {
		return nil, nodeUser{}, err
	}
	subnet := spec.WGSubnet
	if subnet == nil {
		_, subnet, _ = net.ParseCIDR("10.66.66.0/24")
	}
	serverPriv := spec.WGServerPriv
	if serverPriv == "" {
		if serverPriv, _, err = newWGKeyPair(); err != nil {
			return nil, nodeUser{}, err
		}
	}
	main := spec.WGMainPeer
	if main == nil {
		priv, pub, err := newWGKeyPair()
		if err != nil {
			return nil, nodeUser{}, err
		}
		base := subnet.IP.To4()
		main = &wgPeer{
			Name:       fmt.Sprintf("%s%d", nodeKindInfos[wgKind].UserBase, number),
			PrivateKey: priv, PublicKey: pub,
			Address: net.IPv4(base[0], base[1], base[2], 2).String(),
		}
	}
	tag := fmt.Sprintf("%s-%d", nodeKindInfos[wgKind].TagBase, number)
	doc := buildWGDoc(tag, port, mtu, subnet, serverPriv, []wgPeer{*main})
	user := nodeUser{Name: main.Name, Username: main.Address + "/32"}
	return doc, user, nil
}

// rotateWGPeerCred 给某用户换一对新密钥：存储先更新、配置 peers[] 同步
// 落盘校验，失败把存储恢复原样。链接文件只在换的是主用户时重建
// （链接文件里只有主用户的链接）；订阅用户靠 refreshUserSubs 换身份。
func rotateWGPeerCred(n *node, doc map[string]any, userName string) (string, error) {
	wgStoreMu.Lock()
	defer wgStoreMu.Unlock()
	s, err := loadWGStore()
	if err != nil {
		return "", err
	}
	peers := s.Nodes[n.Tag]
	idx := -1
	for i, p := range peers {
		if userName == "" || p.Name == userName {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", fmt.Errorf("入站里没有用户 %s", userName)
	}
	priv, pub, err := newWGKeyPair()
	if err != nil {
		return "", err
	}
	old := peers[idx]
	peers[idx].PrivateKey, peers[idx].PublicKey = priv, pub
	s.Nodes[n.Tag] = peers
	if err := saveWGStore(s); err != nil {
		return "", err
	}
	syncWGDocPeers(doc, n.Tag)
	if err := saveNodeDoc(n.File, doc); err != nil {
		// 配置没落盘：存储恢复旧密钥，两边保持一致。
		peers[idx] = old
		s.Nodes[n.Tag] = peers
		_ = saveWGStore(s)
		return "", err
	}
	if idx == 0 {
		// 主用户链接在链接文件里（进总订阅），按新密钥重建。
		if _, err := rebuildNodeLinkFile(n, n.File); err != nil {
			return "", err
		}
		return pub, nil
	}
	// 订阅用户的 wg 身份在自己链接文件的 private_key 里，refreshUserSubs
	// 是拿旧行当身份换的：先把旧行里的旧私钥换成新的，刷新才会带新密钥。
	rewriteWGUserLinkKey(peers[idx].Name, old.PrivateKey, priv)
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	_ = applySingboxReload()
	return pub, nil
}

// rewriteWGUserLinkKey 把订阅用户链接文件里的旧 WG 私钥换成新的
// （链接里是 QueryEscape 后的形态）。跨 VPS 用户的链接由 xusers 按存储
// 重算，不走这个文件；文件不存在就跳过。
func rewriteWGUserLinkKey(name, oldPriv, newPriv string) {
	if name == "" || oldPriv == "" || oldPriv == newPriv {
		return
	}
	lp := panelPaths()
	path := filepath.Join(lp.URLDir, name, name)
	blob, err := os.ReadFile(path)
	if err != nil {
		return
	}
	body := strings.ReplaceAll(string(blob), url.QueryEscape(oldPriv), url.QueryEscape(newPriv))
	body = strings.ReplaceAll(body, oldPriv, newPriv)
	if body != string(blob) {
		_ = writeFileAtomic(path, []byte(body), 0644)
	}
}
