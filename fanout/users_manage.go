package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// 订阅用户（脚本「添加用户」建的那套）：
//
//	/etc/sing-box/url/<用户名>/{<用户名>, <用户名>-uuid, <用户名>-sub, <用户名>-path}
//	/etc/nginx/conf.d/singbox_users/<用户名>.conf
//
// 一个用户同时挂在多个入站上，每个入站里都有一条同名 user；链接是复制入站链接后
// 换上这个用户自己的 UUID/密码。网页这边完全按同样的约定读写。

// subscriber 是界面上的一个订阅用户。
type subscriber struct {
	Name         string   `json:"name"`
	UUID         string   `json:"uuid"`
	Path         string   `json:"path"`
	SubURL       string   `json:"sub_url"`
	SubJSONURL   string   `json:"sub_json_url,omitempty"`  // JSON 订阅（有 ShadowTLS / WireGuard 节点时才有）
	HasShadowTLS bool     `json:"has_shadowtls,omitempty"` // 是否挂在 ShadowTLS 节点上
	HasWireGuard bool     `json:"has_wireguard,omitempty"` // 是否挂在 WireGuard 节点上
	HasJSONSub   bool     `json:"has_json_sub,omitempty"`  // 是否有 JSON 订阅（ShadowTLS 或 WireGuard）
	Protocols    []string `json:"protocols"`               // 出现在哪些入站 tag 里
	DisabledIn   []string `json:"disabled_in,omitempty"`   // 到量被移出的入站
	Links        []string `json:"links"`
	HasSub       bool     `json:"has_sub"`
	HasNginx     bool     `json:"has_nginx"`
	TrafficUsed  int64    `json:"traffic_used"`
	LimitBytes   int64    `json:"limit_bytes"`
	LimitOn      bool     `json:"limit_on"`
	SpeedText    string   `json:"speed_text"`
	ExpireAt     string   `json:"expire_at,omitempty"`
	Expired      bool     `json:"expired,omitempty"`
	DaysLeft     int      `json:"days_left"`
	IPLimit      int      `json:"ip_limit,omitempty"`
	AutoJoin     bool     `json:"auto_join"` // 新节点自动加入（默认开）
	OnlineIPs    []string `json:"online_ips,omitempty"`
}

// listSubscribers 列出所有订阅用户。
func listSubscribers() []subscriber {
	lp := panelPaths()
	entries, readErr := os.ReadDir(lp.URLDir)
	if readErr != nil {
		return nil
	}
	nodes, _ := listNodes()
	speeds := loadSpeedLimits()
	userLimits := loadUserLimits().Users
	var out []subscriber
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if !validUserName(name) || isXUserDir(name) { // 跨 VPS 用户另列，见 xusers.go
			continue
		}
		dir := filepath.Join(lp.URLDir, name)
		uuidBlob, err := os.ReadFile(filepath.Join(dir, name+"-uuid"))
		if err != nil {
			continue
		}
		parts := strings.Split(strings.TrimSpace(string(uuidBlob)), "\n")
		sub := subscriber{Name: name, AutoJoin: userAutoJoin(name)}
		if len(parts) > 1 {
			sub.UUID = strings.TrimSpace(parts[1])
		}
		if blob, err := os.ReadFile(filepath.Join(dir, name+"-path")); err == nil {
			sub.Path = strings.TrimSpace(string(blob))
		}
		if blob, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			for _, line := range strings.Split(string(blob), "\n") {
				if s := strings.TrimSpace(line); s != "" {
					sub.Links = append(sub.Links, s)
				}
			}
		}
		sub.HasSub = pathExists(filepath.Join(dir, name+"-sub"))
		sub.HasNginx = pathExists(filepath.Join(lp.NginxUserDir, name+".conf"))
		sub.SubURL = userSubURL(name)
		for _, n := range nodes {
			for _, u := range n.Users {
				if u.Name == name {
					sub.Protocols = append(sub.Protocols, n.Tag)
					if n.Protocol == "shadowtls" {
						sub.HasShadowTLS = true
					}
					if n.Protocol == "wireguard" {
						sub.HasWireGuard = true
					}
					break
				}
			}
		}
		// v1.5.24：挂在 ShadowTLS 节点上的用户多一条 JSON 订阅
		// （Throne / sing-box 走这个导入 ShadowTLS 节点）；WireGuard
		// 节点同样走 JSON 订阅下发 endpoint 出站。老用户的
		// nginx 片段缺 -json location 时顺手补上（只补一次）。
		sub.HasJSONSub = sub.HasShadowTLS || sub.HasWireGuard
		if sub.HasJSONSub {
			sub.SubJSONURL = userSubJSONURL(name)
			ensureSubJSONLocation(name)
		}
		if len(sub.Protocols) == 0 {
			sub.DisabledIn = disabledTags(name)
		}
		sub.TrafficUsed, sub.LimitBytes, sub.LimitOn = subscriberQuota(name)
		if sp, ok := speeds[name]; ok {
			sub.SpeedText = sp
		}
		sub.DaysLeft = -1
		if e := userLimits[name]; e != nil {
			sub.ExpireAt = e.ExpireAt
			sub.Expired = entryExpired(e, time.Now())
			sub.DaysLeft = expireDaysLeft(e, time.Now())
			sub.IPLimit = e.IPLimit
			sub.OnlineIPs = onlineIPsOf(name)
			if sub.Expired && len(sub.Protocols) == 0 && len(sub.DisabledIn) == 0 {
				for _, s := range e.Saved {
					sub.DisabledIn = append(sub.DisabledIn, s.File)
				}
			}
		}
		out = append(out, sub)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// loadSpeedLimits 读限速存储（与 sb.sh 共用），只取显示用的文本。
func loadSpeedLimits() map[string]string {
	lp := panelPaths()
	out := map[string]string{}
	blob, err := os.ReadFile(lp.SpeedStore)
	if err != nil {
		return out
	}
	var doc map[string]any
	if json.Unmarshal(blob, &doc) != nil {
		return out
	}
	for name, v := range doc {
		o := obj(v)
		if o == nil {
			continue
		}
		if speed := str(o["speed"]); speed != "" {
			bps := speedToBps(speed)
			if bps <= 0 {
				continue
			}
			label := speedText(bps)
			switch str(o["mode"]) {
			case "upload":
				label += " 仅上传"
			case "download":
				label += " 仅下载"
			}
			out[name] = label
		}
	}
	return out
}

// subscriberQuota 读流量用量与限额。
func subscriberQuota(name string) (used, limit int64, on bool) {
	lp := panelPaths()
	if blob, err := os.ReadFile(lp.TrafficState); err == nil {
		var st struct {
			Users map[string]struct {
				PeriodTotal float64 `json:"period_total"`
				Total       float64 `json:"total"`
			} `json:"users"`
		}
		if json.Unmarshal(blob, &st) == nil {
			u := st.Users[name]
			if u.PeriodTotal > 0 {
				used = int64(u.PeriodTotal)
			} else {
				used = int64(u.Total)
			}
		}
	}
	if blob, err := os.ReadFile(filepath.Join(lp.LimitsDir, name+".json")); err == nil {
		var ld struct {
			Enabled    bool    `json:"enabled"`
			LimitBytes float64 `json:"limit_bytes"`
		}
		if json.Unmarshal(blob, &ld) == nil {
			on, limit = ld.Enabled, int64(ld.LimitBytes)
		}
	}
	return
}

// subscriberDetail 读一个用户。
func subscriberDetail(name string) (*subscriber, error) {
	if !validUserName(name) {
		return nil, fmt.Errorf("用户名无效")
	}
	for _, s := range listSubscribers() {
		if s.Name == name {
			item := s
			return &item, nil
		}
	}
	return nil, fmt.Errorf("没有用户 %s", name)
}

// subAddRequest 是「添加用户」的表单。
type subAddRequest struct {
	Name  string   `json:"name"`  // 留空自动 test-user-N
	UUID  string   `json:"uuid"`  // 留空随机
	Path  string   `json:"path"`  // 订阅路径（重建时沿用原来的）
	Files []string `json:"files"` // 要挂到哪些入站（*用户名-N.json*）

	// 还没有订阅主站时一起建：证书（域名 / IP）、通配前缀、端口
	SubCert   string `json:"sub_cert"`
	SubPrefix string `json:"sub_prefix"`
	SubPort   int    `json:"sub_port"`
}

// addSubscriber 在选中的入站里加一个用户，并生成链接 / 订阅 / Nginx 片段。
func addSubscriber(req subAddRequest) (*subscriber, error) {
	lp := panelPaths()
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = nextSubscriberName()
	}
	if !validUserName(name) {
		return nil, fmt.Errorf("用户名只能用字母、数字、. _ -（最长 48）")
	}
	if len(req.Files) == 0 {
		return nil, fmt.Errorf("至少选一个入站")
	}
	if pathExists(filepath.Join(lp.URLDir, name)) {
		return nil, fmt.Errorf("用户 %s 已存在", name)
	}
	if !subSiteReady() {
		if err := writeSubSite(req.SubCert, req.SubPrefix, req.SubPort); err != nil {
			return nil, err
		}
	}
	if err := ensureSubService(); err != nil {
		return nil, err
	}
	// 先自愈存量坏片段（-json 端口 0 等）并预检 nginx：现有配置
	// 本身过不了 nginx -t 时在动入站凭据之前就中止，不留半成品
	// 用户（2026-12-18：报错但用户添加成功、订阅 502）。
	_, _ = repairSubJSONProxyPorts()
	healSubSiteHTTP2()
	if nginxInstalled() {
		if err := nginxTest(); err != nil {
			return nil, fmt.Errorf("nginx 现有配置未通过校验，未添加用户: %w", err)
		}
	}
	uuid := strings.TrimSpace(req.UUID)
	if uuid == "" {
		uuid = newUUID()
	}
	// 先确认所有入站都能写，避免加一半
	type target struct {
		file string
		doc  map[string]any
		kind string
	}
	var targets []target
	for _, f := range req.Files {
		if !validNodeFile(f) {
			return nil, fmt.Errorf("非法的入站文件 %q", f)
		}
		doc, err := readNodeDoc(f)
		if err != nil {
			return nil, fmt.Errorf("%s 读取失败: %w", f, err)
		}
		kind, _, _ := splitNodeFile(f)
		targets = append(targets, target{file: f, doc: doc, kind: kind})
	}

	// v1.5.24：ShadowTLS 节点的内层 SS 跟着加人——内层 users[] 与
	// ShadowTLS 入站共用同一套凭据（addUserToInbound 给两边填的都是
	// password=uuid，逐字相同）。内层文件先自愈（丢了就补一个），
	// 再把它也挂进 targets：干跑与保存都走同一批，任一处加不了人
	// 整体拒绝，不留一半。注意：自愈可能给父入站补了 detour 并落盘，
	// targets 里那份旧 doc 要重读，否则保存循环会把 detour 盖回去。
	for i := range targets {
		t := targets[i]
		if t.kind != "shadowtls" {
			continue
		}
		kind, number, _ := splitNodeFile(t.file)
		inner := &node{File: t.file, Kind: kind, Number: number, Protocol: "shadowtls"}
		if _, err := ensureInnerSS(inner); err != nil {
			return nil, fmt.Errorf("%s 内层 SS 自愈失败: %w", t.file, err)
		}
		if d2, err := readNodeDoc(t.file); err == nil {
			targets[i].doc = d2
		}
		innerDoc, err := readNodeDoc(innerSSFile(inner))
		if err != nil {
			return nil, fmt.Errorf("%s 内层 SS 读取失败: %w", t.file, err)
		}
		targets = append(targets, target{file: innerSSFile(inner), doc: innerDoc, kind: "shadowtls-inner"})
	}

	// 回滚快照：后面任一步失败（写片段、nginx 生效等）把入站凭据、
	// WG peer、用户目录、nginx 片段一起撤掉，不留半成品。
	snapshot := make([]map[string]any, len(targets))
	for i, t := range targets {
		snapshot[i] = cloneMap(t.doc)
	}
	var wgAdded []string
	mutated := false
	rollback := func() {
		if !mutated {
			return
		}
		for i, t := range targets {
			if snapshot[i] != nil {
				_ = saveNodeDoc(t.file, snapshot[i])
			}
		}
		for _, tag := range wgAdded {
			_, _ = removeWGPeer(tag, name)
		}
		_ = os.RemoveAll(filepath.Join(lp.URLDir, name))
		_ = os.Remove(filepath.Join(lp.NginxUserDir, name+".conf"))
		_ = applySingboxReload()
		_ = nginxApply()
	}

	// 与脚本一样：先按第一个用户做模板复制，没有模板就按协议拼
	// v1.5.23：先在副本上试加一遍——任一入站加不了人（比如 Snell 没有
	// users 数组），整体拒绝，一个都不写；否则循环里逐个保存、Snell
	// 报错即返，前面入站会留下孤儿用户。
	for _, t := range targets {
		if isWGDoc(t.doc) {
			// WireGuard 干跑只校验网段还有空位（已有 peer 是重建复用，不算冲突）。
			if _, ok := wgPeerOf(str(endpointOf(t.doc)["tag"]), name); !ok {
				subnet := wgSubnetOf(endpointOf(t.doc))
				if subnet == nil {
					return nil, fmt.Errorf("%s: 隧道网段读不出来（address 字段异常）", t.file)
				}
				if _, err := wgAllocAddress(subnet, wgUsedAddresses(str(endpointOf(t.doc)["tag"]), endpointOf(t.doc))); err != nil {
					return nil, fmt.Errorf("%s: %w", t.file, err)
				}
			}
			continue
		}
		ib := firstInbound(t.doc)
		if ib == nil {
			continue
		}
		clone := cloneMap(ib)
		if clone == nil {
			return nil, fmt.Errorf("%s: 配置复制失败", t.file)
		}
		if err := addUserToInbound(clone, name, uuid); err != nil {
			return nil, fmt.Errorf("%s: %w", t.file, err)
		}
	}
	created := 0
	for _, t := range targets {
		if isWGDoc(t.doc) {
			// WireGuard：建 peer 身份（或复用重建保留的），同步 peers[] 落盘；
			// 落盘失败把新建的身份撤掉，不留孤儿私钥。
			n := describeNode(t.file, t.doc)
			_, reused, err := addWGPeer(n, t.doc, name)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", t.file, err)
			}
			syncWGDocPeers(t.doc, n.Tag)
			if err := saveNodeDoc(t.file, t.doc); err != nil {
				if !reused {
					_, _ = removeWGPeer(n.Tag, name)
				}
				rollback()
				return nil, fmt.Errorf("%s: %w", t.file, err)
			}
			mutated = true
			if !reused {
				wgAdded = append(wgAdded, n.Tag)
			}
			created++
			continue
		}
		ib := firstInbound(t.doc)
		if ib == nil {
			continue
		}
		if err := addUserToInbound(ib, name, uuid); err != nil {
			return nil, fmt.Errorf("%s: %w", t.file, err)
		}
		if err := saveNodeDoc(t.file, t.doc); err != nil {
			rollback()
			return nil, fmt.Errorf("%s: %w", t.file, err)
		}
		mutated = true
		created++
	}
	if created == 0 {
		return nil, fmt.Errorf("选中的入站里没有可用的配置")
	}
	_ = addV2RayUser(name)

	// 链接：把每个入站自己的链接复制一份并换上这个用户的凭据
	userDir := filepath.Join(lp.URLDir, name)
	if err := os.MkdirAll(userDir, 0755); err != nil {
		rollback()
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(userDir, name+"-uuid"), []byte(name+"\n"+uuid+"\n"), 0644); err != nil {
		rollback()
		return nil, err
	}
	// 每个入站的链接复制一份，换上这个用户自己的凭据。
	// 密码类协议（tuic / anytls / hysteria2）每个入站有自己的密码，所以逐入站取。
	var newLinks []string
	for _, t := range targets {
		kind, number, _ := splitNodeFile(t.file)
		src := filepath.Join(lp.URLDir, fmt.Sprintf("%s-%d.txt", kind, number))
		blob, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		cred := userLineFor(t.doc, name, uuid)
		for _, line := range strings.Split(string(blob), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || !linkUsable(line) {
				continue
			}
			newLinks = append(newLinks, applyUserCred(line, cred, uuid))
		}
	}
	if err := writeFileAtomic(filepath.Join(userDir, name), []byte(strings.Join(newLinks, "\n")+"\n"), 0644); err != nil {
		rollback()
		return nil, err
	}

	// 订阅路径 + Nginx 片段：重建时沿用旧路径，老客户端还能继续拉订阅
	subPath := strings.TrimSpace(req.Path)
	if subPath == "" {
		subPath = generateSubPath()
	} else if !strings.HasPrefix(subPath, "/") || strings.ContainsAny(subPath, " \t{}\"") || strings.Contains(subPath, "..") {
		return nil, fmt.Errorf("订阅路径格式无效")
	}
	if err := writeFileAtomic(filepath.Join(userDir, name+"-path"), []byte(subPath), 0644); err != nil {
		rollback()
		return nil, err
	}
	if err := writeNginxUserConf(name, subPath); err != nil {
		rollback()
		return nil, err
	}
	writeSubscriberFile(name, newLinks)
	_ = saveUserNodeStore(name, userNodeStore{Files: req.Files})
	_ = ensureSubIncludes()

	_ = applySingboxReload()
	if err := nginxApply(); err != nil {
		rollback()
		return nil, fmt.Errorf("nginx 生效失败，用户未添加: %w", err)
	}
	return subscriberDetail(name)
}

// addUserToInbound 往入站里加一个用户（脚本 add_user_to_config 的逻辑）。
func addUserToInbound(ib map[string]any, name, uuid string) error {
	proto := str(ib["type"])
	// Snell 只有一个顶层共享 psk，没有 users 数组，加不了人。
	if proto == "snell" {
		return fmt.Errorf("Snell 只有一个共享密钥，不支持再加用户")
	}
	// SS none / 2022-chacha 只能单用户（带 users[] sing-box check 不过），
	// 同样加不了订阅用户。
	if proto == "shadowsocks" && ssSingleUserMethod(str(ib["method"])) {
		return fmt.Errorf("Shadowsocks %s 是单用户方法，不支持再加用户", str(ib["method"]))
	}
	users, _ := ib["users"].([]any)
	if users == nil {
		return fmt.Errorf("入站没有 users 数组")
	}
	for _, u := range users {
		o := obj(u)
		if o == nil {
			continue
		}
		if userDisplayName(o) == name {
			return fmt.Errorf("用户 %s 已经在里面了", name)
		}
	}
	var template map[string]any
	for _, u := range users {
		if o := obj(u); o != nil {
			template = o
			break
		}
	}
	newUser := map[string]any{}
	if template != nil {
		for k, v := range template {
			newUser[k] = v
		}
	}
	// v1.5.23：socks / naive 的用户结构没有 name 字段，写了会被 sing-box
	// check 拒绝；显示名就是 username，不写 name。v1.7.11 的 http / mixed
	// 同样没有 name 字段（实测 check 报 unknown field "name"）。
	if proto != "socks" && proto != "naive" && proto != "http" && proto != "mixed" {
		newUser["name"] = name
	}
	if _, ok := newUser["username"]; ok {
		newUser["username"] = name
	}
	switch {
	case newUser["uuid"] != nil:
		newUser["uuid"] = uuid
	case newUser["password"] != nil:
		newUser["password"] = uuid
	}
	// TUIC 同时有 uuid 和 password，密码不能跟主用户共用
	if proto == "tuic" && newUser["uuid"] != nil && newUser["password"] != nil {
		newUser["password"] = randomAPIKey(24)
	}
	switch proto {
	case "tuic", "hysteria2", "anytls":
		if newUser["password"] == nil {
			newUser["password"] = uuid
		}
	}
	// 注意：trojan 用户只有 name + password，uuid 字段会被 sing-box check
	// 以 unknown field 拒绝（实测），所以不要给 trojan 用户补 uuid。
	// trojan 的密码就是上面按模板填的 uuid（订阅链接里 trojan://<uuid>@…）。
	if newUser["uuid"] == nil && (proto == "vless" || proto == "vmess") {
		newUser["uuid"] = uuid
	}
	// Shadowsocks 2022 方法的口令必须是 base64 密钥（16/32 字节），
	// 拿 UUID 当口令会在 sing-box 启动时报 decode psk 失败。
	if proto == "shadowsocks" {
		if n := ss2022KeyLen(str(ib["method"])); n > 0 {
			newUser["password"] = ssPasswordForMethod(str(ib["method"]))
		}
	}
	/* 协议兜底：没有模板时上面已经按需要填了 uuid / password */
	ib["users"] = append(users, newUser)
	return nil
}

// userLineFor 造一条「这个用户的链接」用于取凭据。
func userLineFor(doc map[string]any, name, uuid string) string {
	// WireGuard：凭据就是该用户自己的 wg 链接（私钥 + 隧道地址在 query 里，
	// applyUserCred 靠它换身份）。host/port/mtu 用占位，换身份时以源链接为准。
	if isWGDoc(doc) {
		ep := endpointOf(doc)
		peer, ok := wgPeerOf(str(ep["tag"]), name)
		if !ok {
			return ""
		}
		mtu := num(ep["mtu"])
		if mtu == 0 {
			mtu = wgDefaultMTU
		}
		return wgLink("0.0.0.0", 1, mtu, peer, wgPublicKeyOf(str(ep["private_key"])), "")
	}
	ib := firstInbound(doc)
	if ib == nil {
		return ""
	}
	// SS 单用户方法没有 users 数组：凭据就是顶层 password。
	if str(ib["type"]) == "shadowsocks" && ssSingleUserMethod(str(ib["method"])) {
		if pw := str(ib["password"]); pw != "" {
			return "hysteria2://" + pw + "@0.0.0.0:1"
		}
		return ""
	}
	for _, u := range inboundUserMaps(ib) {
		if userDisplayName(u) != name {
			continue
		}
		switch str(ib["type"]) {
		case "tuic":
			return "tuic://" + uuid + ":" + str(u["password"]) + "@0.0.0.0:1"
		case "socks", "naive", "http", "mixed":
			return "socks://" + str(u["username"]) + ":" + str(u["password"]) + "@0.0.0.0:1"
		case "vless":
			return "vless://" + uuid + "@0.0.0.0:1"
		case "vmess":
			return vmessLink(map[string]any{"id": uuid})
		case "trojan":
			return "trojan://" + uuid + "@0.0.0.0:1"
		default:
			if pw := str(u["password"]); pw != "" {
				return "hysteria2://" + pw + "@0.0.0.0:1"
			}
			return "anytls://" + uuid + "@0.0.0.0:1"
		}
	}
	return ""
}

// linkUsable 判断链接能不能给客户端用：纯 IP 又没 TLS/SNI 的会被客户端直接跳过。
func linkUsable(line string) bool {
	if strings.HasPrefix(line, "vmess://") {
		vm, ok := decodeVmess(line)
		if !ok {
			return false
		}
		host := str(vm["add"])
		sni := str(vm["sni"])
		return !(isIPLiteral(host) && sni == "")
	}
	sl := splitShareLink(line)
	if sl == nil {
		return false
	}
	switch sl.Scheme {
	case "vless", "trojan":
		sni := ""
		for _, kv := range sl.Query {
			if kv.K == "sni" {
				sni = kv.V
			}
		}
		return !(isIPLiteral(sl.Host) && sni == "")
	}
	return true
}

func isIPLiteral(host string) bool {
	h := strings.Trim(host, "[]")
	return net.ParseIP(h) != nil
}

// generateSubPath 造一个不重复的订阅路径。
func generateSubPath() string {
	lp := panelPaths()
	used := map[string]bool{}
	if entries, err := os.ReadDir(lp.NginxUserDir); err == nil {
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".conf") {
				continue
			}
			blob, err := os.ReadFile(filepath.Join(lp.NginxUserDir, e.Name()))
			if err != nil {
				continue
			}
			for _, m := range matchAll(string(blob), `location = (/[A-Za-z0-9._-]+)`) {
				used[m] = true
			}
		}
	}
	for i := 0; i < 20; i++ {
		p := "/" + randomAPIKey(22)
		if !used[p] {
			return p
		}
	}
	return "/" + randomAPIKey(26)
}

// writeNginxUserConf 写用户订阅片段（与脚本生成的内容一致），
// 再加一个 -json location：sing-box JSON 订阅走面板自己的 /sub-json/
// （Throne / sing-box 客户端用它导入 ShadowTLS 节点，见 subjson.go）。
// 面板只听 127.0.0.1，nginx 是本机反代；X-Forwarded-Proto: https
// 是给面板外层的 httpsOnly 放行用的（与面板主站反代同款做法）。
// 面板端口变了要跟着改，见 repointSubJSONProxies（改端口时调）。
func writeNginxUserConf(name, subPath string) error {
	lp := panelPaths()
	// 端口取不到直接中止：写 127.0.0.1:0 进去会让整份 nginx 配置
	// test failed，之后所有用户添加/订阅一起坏（2026-12-18 截图）。
	port, err := panelWebPort()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(lp.NginxUserDir, 0755); err != nil {
		return err
	}
	// S3：每用户一个随机订阅令牌（写在 URLDir/<用户>/<用户>-subtoken，0600），
	// nginx 转发订阅时带上；面板 /sub-json/ 与 sub_service.py 都验它。
	// 光靠"随机路径 + loopback"不够：本机代理流量也能直接打到这两个服务。
	tok, err := subTokenFor(name)
	if err != nil {
		return err
	}
	// 反代密钥：面板反代配置里的 X-Fanout-Proxy（S3），让面板知道
	// 这次请求确实是 nginx 转来的，不是本机别的进程伪造的。
	proxyKey := currentProxyKey()
	proxyHdr := ""
	if proxyKey != "" {
		proxyHdr = "proxy_set_header X-Fanout-Proxy " + proxyKey + ";\n"
	}
	conf := fmt.Sprintf(`location = %s {
proxy_pass %s/sub/%s;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Fanout-Sub-Token %s;
proxy_no_cache 1;
proxy_cache_bypass 1;
}
location = %s-json {
proxy_pass http://127.0.0.1:%d/sub-json/%s;
proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-Fanout-Sub-Token %s;
%sproxy_no_cache 1;
proxy_cache_bypass 1;
}
`, subPath, lp.SubServiceURL, name, tok, subPath, port, name, tok, proxyHdr)
	path := filepath.Join(lp.NginxUserDir, name+".conf")
	return writeVerified(path, []byte(conf), 0644, nginxTest)
}

// subTokenFile 是某用户的订阅令牌文件。
func subTokenFile(name string) string {
	lp := panelPaths()
	return filepath.Join(lp.URLDir, name, name+"-subtoken")
}

// subTokenFor 取（没有就生成）某用户的订阅令牌。
// 令牌是 24 字节随机 hex，只写在用户目录里（0600），不进面板日志。
func subTokenFor(name string) (string, error) {
	p := subTokenFile(name)
	if blob, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(blob)) != "" {
		return strings.TrimSpace(string(blob)), nil
	}
	tok, err := randomToken(24)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return "", err
	}
	if err := writeFileAtomic(p, []byte(tok+"\n"), 0600); err != nil {
		return "", err
	}
	return tok, nil
}

// subTokenValid 校验订阅令牌（S3）：
// 令牌文件存在时必须对上（恒定时间比较）；文件不存在是 v1.5.40 之前
// 建的老用户，令牌还没生成——先放行，启动迁移（ensureSubTokenHeaders）
// 会给它补令牌并重写 nginx 片段，之后就按令牌校验。
func subTokenValid(name, tok string) bool {
	blob, err := os.ReadFile(subTokenFile(name))
	if err != nil {
		return true
	}
	return eqConst(strings.TrimSpace(tok), strings.TrimSpace(string(blob)))
}

// reSubJSONProxy 匹配用户片段里 JSON 订阅的反代目标（端口要跟着面板走）。
var reSubJSONProxy = regexp.MustCompile(`proxy_pass http://127\.0\.0\.1:[0-9]+/sub-json/`)

// repointSubJSONProxies 改面板端口后，把全部用户片段里 JSON 订阅的反代
// 目标指到新端口并重载 nginx（没配 -json location 的不动）。
func repointSubJSONProxies(port int) error {
	if err := validatePort(port); err != nil {
		return err
	}
	lp := panelPaths()
	entries, err := os.ReadDir(lp.NginxUserDir)
	if err != nil {
		return nil
	}
	changed := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		p := filepath.Join(lp.NginxUserDir, e.Name())
		blob, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		next := reSubJSONProxy.ReplaceAll(blob, []byte(fmt.Sprintf("proxy_pass http://127.0.0.1:%d/sub-json/", port)))
		if bytes.Equal(next, blob) {
			continue
		}
		if err := writeFileAtomic(p, next, 0644); err != nil {
			return err
		}
		changed = true
	}
	if !changed {
		return nil
	}
	return nginxApply()
}

// reSubJSONProxyPort 抓用户片段里 JSON 订阅反代目标的端口。
var reSubJSONProxyPort = regexp.MustCompile(`proxy_pass http://127\.0\.0\.1:([0-9]+)/sub-json/`)

// repairSubJSONProxyPorts 自愈存量坏片段：-json 反代端口与面板端口
// 对不上（含写成 0 的，见 panelWebPort 注释）就批量改回面板端口，
// 改完统一 nginxApply。逐文件 writeVerified 在还有别的坏文件时
// nginx -t 照样失败、改好的也会被回滚，所以这里先全改完再校验。
// 返回是否改过。面板启动迁移与添加用户前都调：坏文件不修，
// 之后每次写用户配置都会被它拖到 nginx -t 失败。
func repairSubJSONProxyPorts() (bool, error) {
	port, err := panelWebPort()
	if err != nil {
		return false, err
	}
	lp := panelPaths()
	entries, err := os.ReadDir(lp.NginxUserDir)
	if err != nil {
		return false, nil
	}
	changed := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		path := filepath.Join(lp.NginxUserDir, e.Name())
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		next := reSubJSONProxy.ReplaceAll(blob, []byte(fmt.Sprintf("proxy_pass http://127.0.0.1:%d/sub-json/", port)))
		if bytes.Equal(next, blob) {
			continue
		}
		if err := writeFileAtomic(path, next, 0644); err != nil {
			return changed, err
		}
		changed = true
	}
	if !changed {
		return false, nil
	}
	if err := nginxApply(); err != nil {
		return true, err
	}
	return true, nil
}

// ensureSubJSONLocation 给老用户的 nginx 片段补 -json 订阅 location
// （v1.5.24 新增；新用户建的时候 writeNginxUserConf 直接带上）。
// 片段里已有就什么都不做；没有就重写片段并重载 nginx（只补一次）。
// S3：同时检查订阅令牌头——片段缺 X-Fanout-Sub-Token 时也重写，
// 顺带把老用户的令牌补上。
func ensureSubJSONLocation(name string) {
	lp := panelPaths()
	path := filepath.Join(lp.NginxUserDir, name+".conf")
	blob, err := os.ReadFile(path)
	if err == nil && strings.Contains(string(blob), "-json") && subSnippetCurrent(string(blob)) {
		return
	}
	subPath := ""
	if b, err := os.ReadFile(filepath.Join(lp.URLDir, name, name+"-path")); err == nil {
		subPath = strings.TrimSpace(string(b))
	}
	if subPath == "" {
		return
	}
	if err := writeNginxUserConf(name, subPath); err != nil {
		return
	}
	_ = nginxApply()
}

// subSnippetCurrent 用户片段已带订阅令牌头，且 -json location 带的是本进程的反代密钥。
// 反代密钥每次启动换新（见 ensurePanelProxyKey）：只改了面板反代、没改用户片段时，
// 重启后 JSON 订阅一律被 httpsOnly 拒成 403（v1.7.1 E2E 发现）。
func subSnippetCurrent(conf string) bool {
	if !strings.Contains(conf, "X-Fanout-Sub-Token") {
		return false
	}
	// -json 反代端口写坏（0 或旧端口）的片段不算当前，要重写自愈。
	if m := reSubJSONProxyPort.FindStringSubmatch(conf); m != nil {
		if port, err := panelWebPort(); err == nil && m[1] != fmt.Sprint(port) {
			return false
		}
	}
	key := currentProxyKey()
	if key == "" || !strings.Contains(conf, "/sub-json/") {
		return true
	}
	return strings.Contains(conf, "X-Fanout-Proxy "+key+";")
}

// ensureSubTokenHeaders 启动迁移（S3）：给全部已有用户的 nginx 片段
// 补订阅令牌头。没有 -json 订阅的用户（纯 base64 订阅）也要补，
// 因为 plain 订阅同样走 sub_service.py，同样要验令牌。
// 每个用户只在片段缺头时重写一次。
func ensureSubTokenHeaders() {
	// 先自愈存量坏片段（-json 端口 0/旧端口、订阅主站 http2 旧写法），
	// 否则下面的逐文件重写会被坏文件拖到 nginx -t 失败。
	_, _ = repairSubJSONProxyPorts()
	healSubSiteHTTP2()
	lp := panelPaths()
	entries, err := os.ReadDir(lp.NginxUserDir)
	if err != nil {
		return
	}
	changed := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(lp.NginxUserDir, e.Name()))
		if err != nil || subSnippetCurrent(string(blob)) {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".conf")
		subPath := ""
		if b, err := os.ReadFile(filepath.Join(lp.URLDir, name, name+"-path")); err == nil {
			subPath = strings.TrimSpace(string(b))
		}
		if subPath == "" {
			continue
		}
		if err := writeNginxUserConf(name, subPath); err != nil {
			continue
		}
		changed = true
	}
	if changed {
		_ = nginxApply()
	}
}

// writeSubscriberFile 写用户的 <用户名>-sub（base64 的流量行 + 链接）。
func writeSubscriberFile(name string, links []string) {
	lp := panelPaths()
	dir := filepath.Join(lp.URLDir, name)
	content := trafficLineFor(name) + "\n" + strings.Join(links, "\n")
	if userExpiredNow(name) {
		content = trafficLineFor(name)
	}
	_ = writeFileAtomic(filepath.Join(dir, name+"-sub"),
		[]byte(base64.StdEncoding.EncodeToString([]byte(content))), 0644)
}

// nextSubscriberName 与脚本一样从 test-user-N 往后排。
func nextSubscriberName() string {
	lp := panelPaths()
	max := 0
	for i := 1; i < 1000; i++ {
		name := fmt.Sprintf("test-user-%d", i)
		if !pathExists(filepath.Join(lp.URLDir, name)) {
			max = i
			break
		}
	}
	if max == 0 {
		max = 1
	}
	return fmt.Sprintf("test-user-%d", max)
}

// deleteSubscriber 删用户：从所有入站里去掉、删订阅目录与 Nginx 片段。
func deleteSubscriber(name string, preserveData bool) error {
	lp := panelPaths()
	if !validUserName(name) {
		return fmt.Errorf("用户名无效")
	}
	if !pathExists(filepath.Join(lp.URLDir, name)) {
		return fmt.Errorf("没有用户 %s", name)
	}
	if isXUserDir(name) {
		return fmt.Errorf("%s 是跨 VPS 用户", name)
	}
	// 1. 从所有入站里摘掉
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		fname := e.Name()
		if e.IsDir() || !strings.HasSuffix(fname, ".json") || isManagedFile(fname) || fname == "cloudflared.json" {
			continue
		}
		doc, err := readNodeDoc(fname)
		if err != nil {
			continue
		}
		// WireGuard：摘掉该用户的 peer 并同步配置（释放隧道地址）。
		// preserveData 是重建用户：保留 peer 身份，重建时复用，
		// 密钥与地址不变、客户端不用重新导入。
		if isWGDoc(doc) {
			if preserveData {
				continue
			}
			tag := str(endpointOf(doc)["tag"])
			if _, ok := wgPeerOf(tag, name); !ok {
				continue
			}
			if _, err := removeWGPeer(tag, name); err != nil {
				return err
			}
			syncWGDocPeers(doc, tag)
			if err := saveNodeDoc(fname, doc); err != nil {
				return err
			}
			continue
		}
		changed := false
		for _, ib := range inboundsOf(doc) {
			users, _ := ib["users"].([]any)
			if users == nil {
				continue
			}
			var kept []any
			for _, u := range users {
				o := obj(u)
				if o != nil && userDisplayName(o) == name {
					changed = true
					continue
				}
				kept = append(kept, u)
			}
			if changed {
				ib["users"] = kept
			}
		}
		if changed {
			if err := saveNodeDoc(fname, doc); err != nil {
				return err
			}
		}
	}
	_ = removeV2RayUser(name)
	if !preserveData {
		_ = deleteUserTrafficData(name)
		purgeUserLimit(name) // 到期/IP 记录随用户一起删，不复活
	}
	// 2. 移动用户目录与 Nginx 片段到回收目录
	if dir := filepath.Join(lp.URLDir, name); pathExists(dir) {
		if _, err := moveToTrash(filepath.Join(lp.URLDir, ".fanout-trash"), dir); err != nil {
			return err
		}
	}
	if conf := filepath.Join(lp.NginxUserDir, name+".conf"); pathExists(conf) {
		_, _ = moveToTrash(lp.NginxTrashDir, conf)
	}
	_ = applySingboxReload()
	if nginxInstalled() && nginxTest() == nil {
		_ = nginxApply()
	}
	return nil
}

// rebuildSubscriber 重新把用户挂回全部入站（脚本的「重新添加协议」）。
func rebuildSubscriber(name string) (*subscriber, error) {
	return rebuildSubscriberWith(name, false, false)
}

// rebuildSubscriberWith 重建用户；newUUID 换一个 UUID（所有入站一起换），newPath 换订阅路径。
func rebuildSubscriberWith(name string, newUUID, newPath bool) (*subscriber, error) {
	detail, err := subscriberDetail(name)
	if err != nil {
		return nil, err
	}
	if detail.UUID == "" {
		return nil, fmt.Errorf("用户 UUID 文件损坏")
	}
	if len(detail.Protocols) == 0 && len(disabledTags(name)) > 0 {
		return nil, fmt.Errorf("用户已到量停用，先在 限速/流量 里解除")
	}
	if userExpiredNow(name) {
		return nil, fmt.Errorf("用户已过期，先在 限速/流量 里续期")
	}
	files := make([]string, 0, len(detail.Protocols))
	for _, tag := range detail.Protocols {
		// tag 形如 vless-reality-1，对应文件 vless-reality-1.json；socks 例外
		if f := nodeFileForTag(tag); f != "" {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		nodes, _ := listNodes()
		for _, n := range nodes {
			files = append(files, n.File)
		}
	}
	if err := deleteSubscriber(name, true); err != nil {
		return nil, err
	}
	uuid, path := detail.UUID, detail.Path
	if newUUID {
		uuid = newUUIDFresh(uuid)
	}
	if newPath {
		path = ""
	}
	return addSubscriber(subAddRequest{Name: name, UUID: uuid, Path: path, Files: files})
}

// nodeFileForTag 由 tag 找配置文件（tag 与文件名基本一致，socks-N 对应 socks5-N.json）。
func nodeFileForTag(tag string) string {
	lp := panelPaths()
	if validNodeFile(tag+".json") && pathExists(filepath.Join(lp.ConfDir, tag+".json")) {
		return tag + ".json"
	}
	if strings.HasPrefix(tag, "socks-") {
		f := "socks5-" + strings.TrimPrefix(tag, "socks-") + ".json"
		if pathExists(filepath.Join(lp.ConfDir, f)) {
			return f
		}
	}
	// 兜底：扫一遍，按 tag 精确匹配
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || isManagedFile(e.Name()) {
			continue
		}
		doc, err := readNodeDoc(e.Name())
		if err != nil {
			continue
		}
		if ib := firstInbound(doc); ib != nil && str(ib["tag"]) == tag {
			return e.Name()
		}
		if ep := endpointOf(doc); ep != nil && str(ep["tag"]) == tag {
			return e.Name()
		}
	}
	return ""
}

// inboundsOf 取文件里的全部入站。
func inboundsOf(doc map[string]any) []map[string]any {
	list, _ := doc["inbounds"].([]any)
	var out []map[string]any
	for _, e := range list {
		if o := obj(e); o != nil {
			out = append(out, o)
		}
	}
	return out
}

// newUUIDFresh 生成一个和旧的不一样的 UUID。
func newUUIDFresh(old string) string {
	for {
		if u := newUUID(); u != old {
			return u
		}
	}
}
