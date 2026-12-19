package main

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 建 WG 节点：endpoint 配置形状、网段自动分配、主用户 peer 落 0600 存储、
// wg:// 链接格式（无 reserved）、UDP 放行、第二个节点网段不冲突。
func TestWGCreateNode(t *testing.T) {
	lp, fake := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Protocol: "wireguard", Transport: "native", Security: "none", Port: 51820})
	if err != nil {
		t.Fatalf("建 WG 节点失败: %v", err)
	}
	if n.Kind != "wireguard" || n.Tag != "wireguard-1" || n.Protocol != "wireguard" || n.Port != 51820 {
		t.Fatalf("节点信息不对: %+v", n)
	}
	if n.WGSubnet != "10.66.66.0/24" || n.WGMTU != 1280 || n.WGServerPub == "" {
		t.Fatalf("网段/MTU/服务端公钥不对: subnet=%s mtu=%d pub=%q", n.WGSubnet, n.WGMTU, n.WGServerPub)
	}
	if len(n.Users) != 1 || n.Users[0].Name != "wireguard-user1" || n.Users[0].Username != "10.66.66.2/32" {
		t.Fatalf("主用户不对: %+v", n.Users)
	}

	doc, err := readNodeDoc("wireguard-1.json")
	if err != nil {
		t.Fatal(err)
	}
	ep := endpointOf(doc)
	if ep == nil || str(ep["type"]) != "wireguard" || num(ep["listen_port"]) != 51820 {
		t.Fatalf("endpoint 不对: %v", ep)
	}
	if ep["system"] != false {
		t.Errorf("system 应为 false（用户态）: %v", ep["system"])
	}
	if got := strList(ep["address"]); len(got) != 1 || got[0] != "10.66.66.1/24" {
		t.Errorf("服务端地址不对: %v", got)
	}
	peers, _ := ep["peers"].([]any)
	if len(peers) != 1 {
		t.Fatalf("peers 应只有主用户: %v", peers)
	}
	peer := obj(peers[0])
	if got := strList(peer["allowed_ips"]); len(got) != 1 || got[0] != "10.66.66.2/32" {
		t.Errorf("主用户 allowed_ips 不对: %v", got)
	}
	if str(peer["public_key"]) == "" || str(peer["public_key"]) == n.WGServerPub {
		t.Errorf("主用户公钥不对: %v", peer["public_key"])
	}
	// 服务端私钥只在配置里，节点 JSON 不下发
	if wgPublicKeyOf(str(ep["private_key"])) != n.WGServerPub {
		t.Errorf("服务端公钥推导对不上")
	}

	// peer 存储 0600、含主用户私钥
	st, err := os.Stat(lp.WGPeersFile)
	if err != nil {
		t.Fatalf("peer 存储不存在: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("peer 存储权限应为 0600，实际 %v", st.Mode().Perm())
	}
	mainPeer, ok := wgPeerOf("wireguard-1", "wireguard-user1")
	if !ok || mainPeer.Address != "10.66.66.2" || mainPeer.PrivateKey == "" {
		t.Fatalf("主用户 peer 不对: %+v ok=%v", mainPeer, ok)
	}
	if wgPublicKeyOf(mainPeer.PrivateKey) != str(peer["public_key"]) {
		t.Errorf("主用户私钥与配置公钥对不上")
	}

	// 链接：wg://host:port?private_key&local_address&mtu&public_key&keepalive#备注，无 reserved
	if len(n.Links) != 1 {
		t.Fatalf("应有 1 条链接: %v", n.Links)
	}
	link := n.Links[0]
	if strings.Contains(link, "reserved") {
		t.Errorf("WG 入站链接不该有 reserved: %s", link)
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "wg" || u.Host != "203.0.113.9:51820" {
		t.Fatalf("链接地址不对: %s (%v)", link, err)
	}
	q := u.Query()
	if q.Get("private_key") != mainPeer.PrivateKey {
		t.Errorf("链接 private_key 不是主用户的")
	}
	if q.Get("local_address") != "10.66.66.2/32" || q.Get("mtu") != "1280" ||
		q.Get("public_key") != n.WGServerPub || q.Get("persistent_keepalive_interval") != "25" {
		t.Errorf("链接参数不对: %s", link)
	}
	// 字段顺序与 WARP 链接一致
	wantOrder := []string{"private_key=", "local_address=", "mtu=", "public_key=", "persistent_keepalive_interval="}
	pos := -1
	for _, k := range wantOrder {
		i := strings.Index(link, k)
		if i <= pos {
			t.Errorf("链接字段顺序不对: %s", link)
			break
		}
		pos = i
	}

	// UDP 放行（不是 TCP）
	if !fake.has("nft add rule inet filter script_input udp dport 51820") {
		t.Errorf("没放行 UDP 51820，调用记录: %v", fake.calls)
	}
	if fake.has("nft add rule inet filter script_input tcp dport 51820") {
		t.Errorf("不该放行 TCP 51820")
	}

	// 第二个节点：网段避开第一个
	n2, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51821, MTU: 1420})
	if err != nil {
		t.Fatalf("建第二个 WG 节点失败: %v", err)
	}
	if n2.WGSubnet == n.WGSubnet || n2.WGSubnet != "10.66.67.0/24" {
		t.Errorf("第二个节点网段应为 10.66.67.0/24，实际 %s", n2.WGSubnet)
	}
	if n2.WGMTU != 1420 {
		t.Errorf("MTU 没生效: %d", n2.WGMTU)
	}
	if len(n2.Users) != 1 || n2.Users[0].Username != "10.66.67.2/32" {
		t.Errorf("第二个节点主用户地址不对: %+v", n2.Users)
	}

	// 列表里两个都在
	nodes, err := listNodes()
	if err != nil || len(nodes) != 2 {
		t.Fatalf("节点列表不对: %v %v", len(nodes), err)
	}
}

// MTU 校验与非法组合。
func TestWGCreateValidation(t *testing.T) {
	setupPanel(t)
	if _, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51822, MTU: 100}); err == nil {
		t.Errorf("MTU 100 应被拒绝")
	}
	if _, err := createNode(nodeCreateSpec{Kind: "vless-ws", MTU: 1280}); err == nil {
		t.Errorf("非 WG 设 MTU 应被拒绝")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Kind: "wireguard", Quick: true}, 1, 51820); err == nil {
		t.Errorf("WG 开 cf 隧道应被拒绝")
	}
}

// 订阅用户加到 WG 节点：独立 peer/地址、订阅带自己的 wg 链接、
// JSON 订阅带 endpoint 出站；删用户释放地址、新用户复用空位；
// 总订阅只有主用户链接、不漏订阅用户私钥。
func TestWGSubscriberPeerLifecycle(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	n, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820})
	if err != nil {
		t.Fatal(err)
	}
	mainPeer, _ := wgPeerOf(n.Tag, "wireguard-user1")

	sub, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"wireguard-1.json"}})
	if err != nil {
		t.Fatalf("加订阅用户失败: %v", err)
	}
	if !sub.HasWireGuard || !sub.HasJSONSub || sub.SubJSONURL == "" {
		t.Errorf("订阅用户应有 JSON 订阅: %+v", sub)
	}
	alice, ok := wgPeerOf(n.Tag, "alice")
	if !ok || alice.Address != "10.66.66.3" {
		t.Fatalf("alice peer 不对: %+v", alice)
	}
	if alice.PrivateKey == mainPeer.PrivateKey {
		t.Errorf("alice 不能和主用户共用私钥")
	}
	// 配置 peers[] 同步了 alice
	doc, _ := readNodeDoc("wireguard-1.json")
	peers, _ := endpointOf(doc)["peers"].([]any)
	if len(peers) != 2 {
		t.Fatalf("配置 peers 应为 2: %v", peers)
	}
	// alice 的链接带她自己的私钥与地址
	var aliceLink string
	for _, l := range sub.Links {
		if strings.HasPrefix(l, "wg://") {
			aliceLink = l
		}
	}
	if aliceLink == "" {
		t.Fatalf("alice 订阅里没有 wg 链接: %v", sub.Links)
	}
	u, _ := url.Parse(aliceLink)
	if u.Query().Get("private_key") != alice.PrivateKey || u.Query().Get("local_address") != "10.66.66.3/32" {
		t.Errorf("alice 链接身份不对: %s", aliceLink)
	}
	// base64 订阅里也有
	raw, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice-sub"))
	decoded, _ := base64.StdEncoding.DecodeString(string(raw))
	if !strings.Contains(string(decoded), "wg://") {
		t.Errorf("alice base64 订阅缺 wg 链接: %s", decoded)
	}
	// 总订阅只有主用户链接，不漏 alice 私钥
	subFile, _ := os.ReadFile(lp.SubFile)
	total, _ := base64.StdEncoding.DecodeString(string(subFile))
	if !strings.Contains(string(total), "wg://") {
		t.Errorf("总订阅应有主用户 wg 链接")
	}
	if strings.Contains(string(total), url.QueryEscape(alice.PrivateKey)) {
		t.Errorf("总订阅漏了 alice 私钥")
	}
	// JSON 订阅 endpoint 出站
	ep := wgEndpointOutbound(n, "alice")
	if ep == nil || ep["type"] != "wireguard" || ep["private_key"] != alice.PrivateKey {
		t.Fatalf("JSON endpoint 出站不对: %v", ep)
	}
	if addrs, _ := ep["address"].([]string); len(addrs) != 1 || addrs[0] != "10.66.66.3/32" {
		t.Errorf("endpoint address 不对: %v", ep["address"])
	}
	epPeers, _ := ep["peers"].([]any)
	if len(epPeers) != 1 || obj(epPeers[0])["public_key"] != n.WGServerPub ||
		obj(epPeers[0])["address"] != "203.0.113.9" || obj(epPeers[0])["port"] != 51820 {
		t.Errorf("endpoint peer 不对: %v", epPeers)
	}
	if wgEndpointOutbound(n, "nobody") != nil {
		t.Errorf("不在节点上的用户不该有 endpoint 出站")
	}

	// 刷新订阅后 alice 的 wg 行还在（looseKey 忽略身份字段）
	if err := refreshUserSubs(); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	if !strings.Contains(string(blob), "wg://") || !strings.Contains(string(blob), url.QueryEscape(alice.PrivateKey)) {
		t.Errorf("刷新后 alice wg 链接丢了: %s", blob)
	}

	// 删 alice：peer 摘掉、地址释放；新用户 bob 复用 .3
	if err := deleteSubscriber("alice", false); err != nil {
		t.Fatalf("删用户失败: %v", err)
	}
	if _, ok := wgPeerOf(n.Tag, "alice"); ok {
		t.Errorf("alice peer 没摘掉")
	}
	doc, _ = readNodeDoc("wireguard-1.json")
	if peers, _ := endpointOf(doc)["peers"].([]any); len(peers) != 1 {
		t.Errorf("删用户后配置 peers 应为 1: %v", peers)
	}
	if _, err := addSubscriber(subAddRequest{Name: "bob", Files: []string{"wireguard-1.json"}}); err != nil {
		t.Fatal(err)
	}
	bob, ok := wgPeerOf(n.Tag, "bob")
	if !ok || bob.Address != "10.66.66.3" {
		t.Errorf("bob 应复用释放的 .3: %+v", bob)
	}
	if bob.PrivateKey == alice.PrivateKey {
		t.Errorf("bob 不能复用 alice 的私钥")
	}

	// 重建 bob：peer 身份保留（密钥与地址不变）
	if _, err := rebuildSubscriber("bob"); err != nil {
		t.Fatalf("重建用户失败: %v", err)
	}
	bob2, _ := wgPeerOf(n.Tag, "bob")
	if bob2.PrivateKey != bob.PrivateKey || bob2.Address != bob.Address {
		t.Errorf("重建后 peer 身份应保留: %+v vs %+v", bob, bob2)
	}
}

// 删 WG 节点：配置、链接文件、peer 记录、防火墙规则一起清，
// 订阅用户本身保留（只是不再挂这个节点）。
func TestWGDeleteNodeCleanup(t *testing.T) {
	lp, fake := setupPanel(t)
	writeTestSubSite(t, lp)
	if _, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820}); err != nil {
		t.Fatal(err)
	}
	if _, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"wireguard-1.json"}}); err != nil {
		t.Fatal(err)
	}
	// 模拟防火墙里有这条 UDP 放行规则，删节点时应清理
	fake.out["nft list chain inet filter script_input"] = "table inet filter {\n chain script_input {\n  udp dport 51820 accept comment \"ScriptManaged\" # handle 7\n }\n}\n"
	if err := deleteNode("wireguard-1.json", false); err != nil {
		t.Fatalf("删节点失败: %v", err)
	}
	if pathExists(filepath.Join(lp.ConfDir, "wireguard-1.json")) {
		t.Errorf("配置文件没删")
	}
	if pathExists(filepath.Join(lp.URLDir, "wireguard-1.txt")) {
		t.Errorf("链接文件没删")
	}
	if peers := wgPeersOf("wireguard-1"); len(peers) != 0 {
		t.Errorf("peer 记录没清: %v", peers)
	}
	if blob, err := os.ReadFile(lp.WGPeersFile); err == nil && strings.Contains(string(blob), "alice") {
		t.Errorf("peer 存储里还留着 alice 私钥")
	}
	// alice 还在，只是没有挂任何节点
	sub, err := subscriberDetail("alice")
	if err != nil {
		t.Fatalf("alice 应保留: %v", err)
	}
	if len(sub.Protocols) != 0 {
		t.Errorf("alice 不应再挂 wireguard-1: %v", sub.Protocols)
	}
	// 总订阅里 wg 链接没了
	subFile, _ := os.ReadFile(lp.SubFile)
	total, _ := base64.StdEncoding.DecodeString(string(subFile))
	if strings.Contains(string(total), "wg://") {
		t.Errorf("总订阅还留着 wg 链接: %s", total)
	}
}

// 改端口 / 改 MTU / 换密钥：链接与订阅跟着变，地址不变。
func TestWGPortMTURotate(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	n, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"wireguard-1.json"}}); err != nil {
		t.Fatal(err)
	}
	aliceBefore, _ := wgPeerOf(n.Tag, "alice")

	// 改端口
	n2, err := setNodePort("wireguard-1.json", 51899)
	if err != nil {
		t.Fatalf("改端口失败: %v", err)
	}
	if n2.Port != 51899 || len(n2.Links) != 1 || !strings.Contains(n2.Links[0], ":51899?") {
		t.Errorf("改端口后链接不对: %+v", n2.Links)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	if !strings.Contains(string(blob), ":51899?") {
		t.Errorf("alice 订阅端口没跟上: %s", blob)
	}

	// 改 MTU
	mtu := 1420
	n3, err := setNodeOptions("wireguard-1.json", nodeOptions{MTU: &mtu})
	if err != nil {
		t.Fatalf("改 MTU 失败: %v", err)
	}
	if n3.WGMTU != 1420 || !strings.Contains(n3.Links[0], "mtu=1420") {
		t.Errorf("改 MTU 后不对: mtu=%d links=%v", n3.WGMTU, n3.Links)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	if !strings.Contains(string(blob), "mtu=1420") {
		t.Errorf("alice 订阅 MTU 没跟上: %s", blob)
	}

	// 换 alice 密钥：地址不变、私钥变、订阅更新、配置公钥更新
	if _, err := rotateNodeCred("wireguard-1.json", "alice", ""); err != nil {
		t.Fatalf("换密钥失败: %v", err)
	}
	aliceAfter, _ := wgPeerOf(n.Tag, "alice")
	if aliceAfter.Address != aliceBefore.Address {
		t.Errorf("换密钥地址应不变: %s -> %s", aliceBefore.Address, aliceAfter.Address)
	}
	if aliceAfter.PrivateKey == aliceBefore.PrivateKey {
		t.Errorf("私钥没换")
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	if !strings.Contains(string(blob), url.QueryEscape(aliceAfter.PrivateKey)) ||
		strings.Contains(string(blob), url.QueryEscape(aliceBefore.PrivateKey)) {
		t.Errorf("alice 订阅密钥没更新: %s", blob)
	}
	doc, _ := readNodeDoc("wireguard-1.json")
	peers, _ := endpointOf(doc)["peers"].([]any)
	found := false
	for _, item := range peers {
		if str(obj(item)["public_key"]) == aliceAfter.PublicKey {
			found = true
		}
		if str(obj(item)["public_key"]) == aliceBefore.PublicKey {
			t.Errorf("配置里还留着旧公钥")
		}
	}
	if !found {
		t.Errorf("配置里没有新公钥")
	}

	// 换主用户密钥：链接文件更新
	mainBefore, _ := wgPeerOf(n.Tag, "wireguard-user1")
	if _, err := rotateNodeCred("wireguard-1.json", "wireguard-user1", ""); err != nil {
		t.Fatal(err)
	}
	mainAfter, _ := wgPeerOf(n.Tag, "wireguard-user1")
	linkBlob, _ := os.ReadFile(filepath.Join(lp.URLDir, "wireguard-1.txt"))
	if !strings.Contains(string(linkBlob), url.QueryEscape(mainAfter.PrivateKey)) ||
		strings.Contains(string(linkBlob), url.QueryEscape(mainBefore.PrivateKey)) {
		t.Errorf("主用户链接文件没更新: %s", linkBlob)
	}
	// 链接文件里只有主用户一行，不漏 alice
	if strings.Contains(string(linkBlob), url.QueryEscape(aliceAfter.PrivateKey)) {
		t.Errorf("链接文件漏了 alice 私钥")
	}
	if lines := strings.Count(strings.TrimSpace(string(linkBlob)), "\n"); lines != 0 {
		t.Errorf("链接文件应只有一行: %s", linkBlob)
	}
}

// .conf 格式与 peer 公开视图。
func TestWGConfFormat(t *testing.T) {
	setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820})
	if err != nil {
		t.Fatal(err)
	}
	peers := wgPeersPublic(n)
	if len(peers) != 1 {
		t.Fatalf("应有 1 个 peer: %v", peers)
	}
	p := peers[0]
	mainPeer, _ := wgPeerOf(n.Tag, "wireguard-user1")
	for _, want := range []string{
		"[Interface]", "PrivateKey = " + mainPeer.PrivateKey, "Address = 10.66.66.2/32",
		"DNS = 1.1.1.1", "MTU = 1280", "[Peer]", "PublicKey = " + n.WGServerPub,
		"Endpoint = 203.0.113.9:51820", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(p.Conf, want) {
			t.Errorf(".conf 缺 %q:\n%s", want, p.Conf)
		}
	}
	if p.Address != "10.66.66.2/32" || !strings.HasPrefix(p.Link, "wg://203.0.113.9:51820?") {
		t.Errorf("peer 公开视图不对: %+v", p)
	}
}

// 地址分配不冲突：手改配置占的地址也避开；网段满报错。
func TestWGAddressAllocation(t *testing.T) {
	setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820})
	if err != nil {
		t.Fatal(err)
	}
	// 手改配置加一个占 .3 的 peer（存储里没有）
	doc, _ := readNodeDoc("wireguard-1.json")
	ep := endpointOf(doc)
	_, pub, _ := newWGKeyPair()
	ep["peers"] = append(ep["peers"].([]any), map[string]any{
		"public_key": pub, "allowed_ips": []any{"10.66.66.3/32"},
	})
	if err := saveNodeDoc("wireguard-1.json", doc); err != nil {
		t.Fatal(err)
	}
	peer, _, err := addWGPeer(n, doc, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if peer.Address != "10.66.66.4" {
		t.Errorf("应避开手改占的 .3 分到 .4，实际 %s", peer.Address)
	}
	// describe 能看见手改的无名 peer
	n2, _, err := loadNode("wireguard-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(n2.Users) != 3 {
		t.Errorf("应列出 3 个用户（含手改 peer）: %+v", n2.Users)
	}
}

// 分流规则 inbound_tags：生成 inbound 匹配规则，与 auth_user 拆开；
// normalizeRule 校验 tag；删节点后规则跳过悬空 tag。
func TestWGRouteInboundTags(t *testing.T) {
	setupPanel(t)
	rules := []*RouteRule{
		{ID: 1, Enabled: true, InboundTags: []string{"wireguard-1"}, Exit: "jp", All: true},
		{ID: 2, Enabled: true, Users: []string{"alice"}, InboundTags: []string{"wireguard-1"},
			Exit: "jp", Domains: []string{"example.com"}},
		{ID: 3, Enabled: true, InboundTags: []string{"wireguard-9"}, Exit: "jp", All: true},
	}
	out, _ := buildRouteRules(rules, map[string]string{"jp": "fanout-exit-jp"},
		map[string]bool{"alice": true},
		buildOptions{InboundTags: map[string]bool{"wireguard-1": true}})
	blob, _ := json.Marshal(out)
	s := string(blob)
	if !strings.Contains(s, `"inbound":["wireguard-1"]`) {
		t.Errorf("缺 inbound 匹配规则: %s", s)
	}
	if strings.Contains(s, "wireguard-9") {
		t.Errorf("已删节点的 tag 不该出现在规则里: %s", s)
	}
	// auth_user 与 inbound 不能写进同一条
	for _, item := range out {
		m := obj(item)
		if m["auth_user"] != nil && m["inbound"] != nil {
			t.Errorf("auth_user 与 inbound 写进了同一条: %v", m)
		}
	}
	// 域名规则：sniff 两组都有
	if !strings.Contains(s, `"action":"sniff"`) {
		t.Errorf("缺 sniff 规则: %s", s)
	}

	// normalizeRule：只选 WG 节点也能保存；选不存在的 tag 拒绝；都不选拒绝
	env := ruleEnv{
		Users: map[string]bool{}, InboundTags: map[string]bool{"wireguard-1": true},
		Exits: map[string]bool{"jp": true}, Outbounds: map[string]bool{}, RuleSets: map[string]bool{},
	}
	r, err := normalizeRule(RuleInput{InboundTags: []string{"wireguard-1"}, Exit: "jp", All: true}, env, nil)
	if err != nil || len(r.InboundTags) != 1 {
		t.Errorf("只选 WG 节点应能保存: %v %+v", err, r)
	}
	if _, err := normalizeRule(RuleInput{InboundTags: []string{"vless-ws-1"}, Exit: "jp", All: true}, env, nil); err == nil {
		t.Errorf("普通入站 tag 不该能整节点分流")
	}
	if _, err := normalizeRule(RuleInput{Exit: "jp", All: true}, env, nil); err == nil {
		t.Errorf("用户和 WG 节点都不选应拒绝")
	}
}

// WG 节点在 adopted 扫描里出现（分流/托管模式），但不列为可选出站；
// 限速页用户标 wg_only。
func TestWGAdoptedAndUserLimitView(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	// scanAdopted 读 singbox.ConfDir（全局），指到测试目录
	oldConf := singbox.ConfDir
	singbox.ConfDir = lp.ConfDir
	t.Cleanup(func() { singbox.ConfDir = oldConf })

	if _, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820}); err != nil {
		t.Fatal(err)
	}
	if _, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"wireguard-1.json"}}); err != nil {
		t.Fatal(err)
	}
	adopted := scanAdopted(lp.ConfDir)
	found := false
	for _, a := range adopted {
		if a.Tag == "wireguard-1" && a.Type == "wireguard" && a.Port == 51820 {
			found = true
			if len(a.Users) != 0 {
				t.Errorf("WG adopted 不该带用户名（auth_user 匹配不到）: %v", a.Users)
			}
		}
	}
	if !found {
		t.Fatalf("adopted 里没有 WG 节点: %+v", adopted)
	}
	fc := scanForeign(lp.ConfDir)
	for _, o := range fc.Routable() {
		if o.Tag == "wireguard-1" {
			t.Errorf("WG 服务端 endpoint 不该列为可选出站")
		}
	}
	view := listUsers()
	var alice *UserView
	for i := range view.Users {
		if view.Users[i].Name == "alice" {
			alice = &view.Users[i]
		}
	}
	if alice == nil {
		t.Fatalf("限速页应列出 alice: %+v", view.Users)
	}
	if !alice.WGOnly || !alice.HasWG {
		t.Errorf("alice 应标 wg_only: %+v", alice)
	}
	if alice.Missing {
		t.Errorf("alice 挂在 WG 节点上，不该标 missing")
	}
}

// 跨 VPS 用户挂 WG 节点：apply 建 peer、链接与 JSON 出站、delete 摘 peer。
func TestWGXUserApply(t *testing.T) {
	lp, _ := setupPanel(t)
	if _, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820}); err != nil {
		t.Fatal(err)
	}
	_ = lp
	resp, err := xuserApplyLocal(xApplyReq{Name: "carol", UUID: "12345678-1234-1234-1234-1234567890ab", Files: []string{"wireguard-1.json"}})
	if err != nil {
		t.Fatalf("xuser apply 失败: %v", err)
	}
	peer, ok := wgPeerOf("wireguard-1", "carol")
	if !ok || peer.Address != "10.66.66.3" {
		t.Fatalf("carol peer 不对: %+v", peer)
	}
	if len(resp.Links) != 1 || !strings.HasPrefix(resp.Links[0], "wg://") ||
		!strings.Contains(resp.Links[0], url.QueryEscape(peer.PrivateKey)) {
		t.Errorf("xuser 链接不对: %v", resp.Links)
	}
	if len(resp.JSON) != 1 || resp.JSON[0]["type"] != "wireguard" {
		t.Errorf("xuser JSON 出站不对: %v", resp.JSON)
	}
	if files := xuserFilesWith("carol"); len(files) != 1 || files[0] != "wireguard-1.json" {
		t.Errorf("xuserFilesWith 不对: %v", files)
	}
	if _, err := xuserApplyLocal(xApplyReq{Name: "carol", Delete: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := wgPeerOf("wireguard-1", "carol"); ok {
		t.Errorf("delete 后 peer 应摘掉")
	}
}

// 真 sing-box check：生成的 WG 服务端配置 + 分流 inbound 规则 + 限速文件
// 复制规则 + 客户端 endpoint 出站。没设 FANOUT_SINGBOX_BIN 时跳过
// （与组合矩阵真实校验同款约定）。
func TestWGRealSingboxCheck(t *testing.T) {
	bin := os.Getenv("FANOUT_SINGBOX_BIN")
	if bin == "" {
		t.Skip("没设 FANOUT_SINGBOX_BIN，跳过真实 sing-box 校验")
	}
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	n, err := createNode(nodeCreateSpec{Kind: "wireguard", Port: 51820})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"wireguard-1.json"}}); err != nil {
		t.Fatal(err)
	}
	// 服务端目录：WG 节点 + direct + 分流 inbound 规则
	dir := t.TempDir()
	blob, _ := os.ReadFile(filepath.Join(lp.ConfDir, "wireguard-1.json"))
	if err := os.WriteFile(filepath.Join(dir, "wireguard-1.json"), blob, 0600); err != nil {
		t.Fatal(err)
	}
	route := map[string]any{
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"inbound": []string{"wireguard-1"}, "action": "sniff"},
				map[string]any{"inbound": []string{"wireguard-1"}, "domain_suffix": []string{"example.com"}, "action": "route", "outbound": "direct"},
			},
			"final": "direct",
		},
	}
	rb, _ := json.Marshal(route)
	if err := os.WriteFile(filepath.Join(dir, "route.json"), rb, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := adminExecReal(bin, "check", "-C", dir)
	if err != nil {
		t.Fatalf("服务端配置 sing-box check 失败: %v\n%s", err, out)
	}
	// 客户端：JSON 订阅的 endpoint 出站放进 endpoints + route final
	ep := wgEndpointOutbound(n, "alice")
	client := map[string]any{
		"endpoints": []any{ep},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": n.Tag},
	}
	cb, _ := json.Marshal(client)
	cdir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cdir, "client.json"), cb, 0600); err != nil {
		t.Fatal(err)
	}
	out, err = adminExecReal(bin, "check", "-C", cdir)
	if err != nil {
		t.Fatalf("客户端 endpoint sing-box check 失败: %v\n%s", err, out)
	}
}

// adminExecReal 绕过测试里的 fakeExec，真跑命令。
func adminExecReal(name string, args ...string) (string, error) {
	return runAdminCmd(nil, "", false, name, args...)
}
