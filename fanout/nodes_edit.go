package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// 入站的修改操作：改端口、改 UUID/密码、改 Reality 域名、删入站、
// Hysteria2 端口跳跃与 Gecko 混淆。每一步都按脚本的顺序来：
// 改配置 → sing-box check（不过就回滚）→ 放行/清理端口 → 改链接与订阅 → 重载。

// nodeURLFile 返回入站对应的链接文件路径。
func nodeURLFile(n *node) string {
	lp := panelPaths()
	return filepath.Join(lp.URLDir, fmt.Sprintf("%s-%d.txt", n.Kind, n.Number))
}

// loadNode 按文件名读一个入站。
func loadNode(file string) (*node, map[string]any, error) {
	doc, err := readNodeDoc(file)
	if err != nil {
		return nil, nil, err
	}
	n := describeNode(file, doc)
	if n == nil {
		return nil, nil, fmt.Errorf("%s 里没有可管理的入站", file)
	}
	fillNodeRuntime([]*node{n})
	return n, doc, nil
}

// deleteNode 删入站：临时隧道、端口规则、流量统计用户、配置与链接一起清掉。
func deleteNode(file string, removeCDN bool) error {
	return deleteNodeWith(file, removeCDN, nil)
}

// deleteNodeWith 同 deleteNode；cr 非空时删 CDN 用它（主面板经 mTLS
// 逐次带来的凭证，子机本身不存凭证），空时用本机第一条命名凭证。
func deleteNodeWith(file string, removeCDN bool, cr *cfCreds) error {
	if removeCDN {
		// 先在锁外删 CDN（要走网络），免得拖住别的新建/删除
		if n, _, err := loadNode(file); err == nil {
			if cr == nil {
				cr = firstNamedCred()
			}
			for _, d := range n.CDNDomains {
				_ = cfDeleteCDN(cr, d)
			}
		}
	}
	confMu.Lock()
	defer confMu.Unlock()
	n, doc, err := loadNode(file)
	if err != nil {
		return err
	}
	// 临时隧道服务先拆掉，否则 systemd 会一直拉起一个指向已删入站的 cloudflared
	// 只拆真正属于这条入站的隧道单元：切换协议后旧 kind-number 上的单元
	// 还在服务别的入站，按默认名拆会把那条一起断掉。
	if unit := quickUnitOwnedBy(file, n.Kind, n.Number); unit != "" {
		quickRemoveUnit(unit)
	}
	_ = os.Remove(quickDedicatedPath(n.Kind, n.Number))
	others := otherNodes(file)
	if n.Kind == "hysteria2" {
		removeHy2HopRules(n.Number)
	}
	if n.Port > 0 && n.Port != 443 && !portUsedBy(others, n.Port) {
		purgePortRules(n.Port)
	} else if n.Port > 0 {
		// 443（或还有别的节点在用）不 purge 放行规则，但地区限制要对账：
		// 443 已无 accept 放行时清掉残留限制，还有放行则保留（网页等还在用）。
		if err := cleanupPortProvincesIfClosed(n.Port); err != nil {
			log.Printf("删节点后清理端口 %d 地区限制失败: %v", n.Port, err)
		}
		if err := cleanupPortConnLogIfClosed(n.Port); err != nil {
			log.Printf("删节点后清理端口 %d 连接日志规则失败: %v", n.Port, err)
		}
	}
	// 只清别的入站里没有的用户；占位用户不动（与脚本 delete_inbound 一致）。
	// WireGuard 用户即 peer：订阅用户还挂在别的入站上，不能连带清他的
	// 流量数据，整段跳过；peer 记录在配置删掉后随节点一起清。
	for _, u := range n.Users {
		if n.Kind == wgKind {
			break
		}
		if u.Name == "" || isPlaceholderUserName(u.Name) || userUsedBy(others, u.Name) {
			continue
		}
		_ = resetV2RayUserStats(u.Name)
		_ = removeV2RayUser(u.Name)
		_ = deleteUserTrafficData(u.Name)
	}
	lp := panelPaths()
	if err := os.Remove(filepath.Join(lp.ConfDir, file)); err != nil && !os.IsNotExist(err) {
		return err
	}
	removeEncMarker(file)
	// 节点扩展元数据随节点一起清，不留孤儿；绑定的出站规则按 inbound tag 清理，
	// 嗅探开关靠元数据生成，清理完重写一次 fanout 路由。
	_ = removeNodeMeta(file)
	_ = removeNodeBindRules(n.Tag)
	if n.Sniff {
		_ = resyncFanoutAfterNodeChange()
	}
	// WireGuard 节点删了，peer 身份记录一起清掉（私钥不留孤儿）。
	if n.Kind == wgKind {
		_ = purgeWGNode(n.Tag)
	}
	// ShadowTLS 入站删了，内层 SS 一起清掉，不留孤儿入站（v1.5.24）。
	_ = removeInnerSS(n)
	// 节点 IP 限制记录随节点一起清，不留孤儿（同名重建不继承旧限制）。
	purgeNodeIPLimit(file)
	// 连接日志开关与日志文件随节点一起删（同名重建不继承旧日志）。
	purgeNodeConnLog(file)
	// 删掉的入站文件里可能有限速规则复制过的出站：限速文件跟着重建
	_, _, _ = syncLimiterFile(lp.ConfDir)
	_ = os.Remove(nodeURLFile(n))
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	_ = doc
	if n.SelfSteal {
		// 删掉最后一个偷自己节点：伪装站整个关掉（删伪装站 nginx 配置、
		// 停服务；443 SNI 分流保留并恢复纯默认 map；网盘文件保留）。
		if err := selfStealCleanupIfNoNodes(); err != nil {
			_ = applySingboxReload()
			return fmt.Errorf("节点已删除，但关伪装站失败: %w", err)
		}
	}
	return applySingboxReload()
}

// setNodePort 改端口。旧端口规则清掉、新端口放行，链接与订阅跟着改。
func setNodePort(file string, newPort int) (*node, error) {
	n, doc, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	if n.SelfStealMode == selfStealModeSNI {
		return nil, fmt.Errorf("这是 SNI 分流的偷自己节点，对外端口固定 443、本机后端端口由分流管理，不能在这里改；要换端口请删掉重建并填非 443 端口")
	}
	if !validPort(newPort) {
		return nil, fmt.Errorf("端口必须在 1-65535 之间")
	}
	if newPort == n.Port {
		return n, nil
	}
	proto := "tcp"
	if kindNetProtos(n.Kind)[0] == "udp" {
		proto = "udp"
	}
	if portInUse(newPort, proto) {
		return nil, fmt.Errorf("端口 %d 已被占用", newPort)
	}
	if n.Quick {
		if tag := quickPortConflict(newPort, file); tag != "" {
			return nil, fmt.Errorf("端口 %d 已被入站 %s 占用，换一个端口", newPort, tag)
		}
	}
	// WireGuard 是 endpoint，端口字段同名 listen_port，改法一致。
	ib := firstInbound(doc)
	if ib == nil {
		ib = endpointOf(doc)
	}
	if ib == nil {
		return nil, fmt.Errorf("入站配置为空")
	}
	oldProv := portAllowedProvincesOf(n.Port)
	newProv := portAllowedProvincesOf(newPort)
	if len(newProv) > 0 && len(n.CDNDomains) > 0 {
		// 反向互斥：带 CDN 的节点改到已设端口地区限制的端口，CDN 回源
		// （境外边缘 IP）会被 nft drop 全部丢弃，改之前就拒绝。
		return nil, fmt.Errorf("新端口 %d 已设置连接地区限制（仅 %s）：该节点已开 CDN，CDN 回源来源是 Cloudflare 边缘 IP（多为境外），会被地区限制全部丢弃；请先在「已放行端口」里关闭端口 %d 的连接地区限制，或先关闭该节点的 CDN 再改端口", newPort, strings.Join(newProv, "、"), newPort)
	}
	ib["listen_port"] = newPort
	if n.Quick {
		// 临时隧道入站只听回环：改端口也保持 127.0.0.1，不因改端口暴露。
		ib["listen"] = "127.0.0.1"
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return nil, err
	}
	// 临时隧道端口默认不放行（v1.5.27）：改端口也不放行新端口。
	if !n.Quick {
		protos := kindNetProtos(n.Kind)
		for _, p := range protos {
			_ = allowPort(newPort, p)
		}
	}
	old := n.Port
	if old > 0 && old != 443 {
		purgePortRules(old)
	} else if old == 443 {
		// 443 不 purge 放行（网页/SNI 还在用），但地区限制对账：
		// 443 已无 accept 时清残留，还有放行则保留在 443。
		if err := cleanupPortProvincesIfClosed(443); err != nil {
			log.Printf("改端口后清理 443 地区限制失败: %v", err)
		}
		if err := cleanupPortConnLogIfClosed(443); err != nil {
			log.Printf("改端口后清理 443 连接日志规则失败: %v", err)
		}
	}
	// 端口跳跃的 dnat 目标跟着换成新端口，否则跳跃区间还转到旧端口
	if n.Kind == "hysteria2" && hy2HopEnabled(n.Number) {
		if lo, hi, ok := hy2HopRange(n); ok {
			_ = applyHy2HopRules(n.Number, newPort, lo, hi)
		}
	}
	_ = updateURLFilePort(nodeURLFile(n), old, newPort)
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	var reloadErr error
	if n.Quick {
		// 隧道改端口：先立即重载 sing-box 让入站监听新端口，再同步
		// cloudflared 单元 --url 并按需重启隧道（会换域名、刷新链接）。
		// 这条路不走延迟 ack：隧道重启本身就会断开经它访问面板的连接，
		// 顺序正确比先刷新重要。
		reloadErr = applySingboxReloadNow()
		if fresh, _, ferr := loadNode(file); ferr == nil {
			if qerr := quickSyncAfterPortChange(fresh); qerr != nil {
				if reloadErr != nil {
					reloadErr = fmt.Errorf("%v；同步 cf隧道失败：%w", reloadErr, qerr)
				} else {
					reloadErr = fmt.Errorf("端口已改为 %d，但同步 cf隧道失败：%w", newPort, qerr)
				}
			}
		}
	} else {
		// 非隧道节点也同步重载：reloadErr 会写进 Remark 给用户看，
		// 走排队重载就永远拿不到真实错误。
		reloadErr = applySingboxReloadSync()
	}

	n, _, err = loadNode(file)
	if err != nil {
		return nil, err
	}
	// 端口级地区限制按端口存、不随节点迁移：明说去向，免得用户以为
	// 新端口自动继承了旧限制（或 443 的限制被悄悄带走/留下）。
	var provNotes []string
	if len(oldProv) > 0 {
		if len(portAllowedProvincesOf(old)) > 0 {
			provNotes = append(provNotes, fmt.Sprintf("端口 %d 的连接地区限制（仅 %s）保留在 %d，未迁移到新端口 %d", old, strings.Join(oldProv, "、"), old, newPort))
		} else {
			provNotes = append(provNotes, fmt.Sprintf("端口 %d 的连接地区限制（仅 %s）已随旧端口关闭清除，未迁移到新端口 %d；如需继续请在「已放行端口」管理里给 %d 重新设置", old, strings.Join(oldProv, "、"), newPort, newPort))
		}
	}
	if len(newProv) > 0 {
		provNotes = append(provNotes, fmt.Sprintf("新端口 %d 原有连接地区限制（仅 %s），已对该节点生效", newPort, strings.Join(newProv, "、")))
	}
	if reloadErr != nil {
		provNotes = append([]string{reloadErr.Error()}, provNotes...)
	}
	n.Remark = strings.Join(provNotes, "；")
	return n, nil
}

// rotateNodeCred 换掉某个用户的 UUID / 密码（传空值就随机生成），并同步链接。
// 脚本 modify_inbound_uuid 的做法：只换这一个用户，链接里凡是这个旧值都替换。
func rotateNodeCred(file, userName, value string) (string, error) {
	n, doc, err := loadNode(file)
	if err != nil {
		return "", err
	}
	// WireGuard：换该用户的 peer 密钥对（隧道地址不变），旧链接/.conf
	// 立刻失效，订阅自动更新。传进来的 value 不用（私钥必须成对生成）。
	if n.Kind == wgKind {
		return rotateWGPeerCred(n, doc, userName)
	}
	ib := firstInbound(doc)
	if ib == nil {
		return "", fmt.Errorf("入站配置为空")
	}
	// Snell 入站没有 users 数组：轮换的是顶层共享 psk（base64 32 字节），
	// 传进来的 value 不用（UUID 不是合法的 psk）。
	if str(ib["type"]) == "snell" {
		old := str(ib["psk"])
		if old == "" {
			return "", fmt.Errorf("Snell 入站没有 psk")
		}
		pskBytes := make([]byte, 32)
		if _, err := rand.Read(pskBytes); err != nil {
			return "", err
		}
		// v1.5.23：新 psk 用 base64url，与入站配置、链接保持同一个字符串
		// （sing-box 把 psk 当原样字符串做密钥，两边不一致就连不上）。
		newVal := base64.RawURLEncoding.EncodeToString(pskBytes)
		ib["psk"] = newVal
		if err := saveNodeDoc(file, doc); err != nil {
			return "", err
		}
		urlFile := nodeURLFile(n)
		if blob, err := os.ReadFile(urlFile); err == nil {
			body := rewriteCredInText(string(blob), old, newVal, map[string]any{})
			_ = writeFileAtomic(urlFile, []byte(body), 0644)
		}
		_ = rebuildSubFile()
		_ = refreshUserSubs()
		_ = applySingboxReload()
		return newVal, nil
	}
	// SS 单用户方法（none / 2022-chacha）没有 users 数组：轮换顶层 password，
	// 链接全文重建（与普通 SS 轮换同款）。
	if str(ib["type"]) == "shadowsocks" && ssSingleUserMethod(str(ib["method"])) {
		newVal := strings.TrimSpace(value)
		if newVal == "" {
			newVal = ssPasswordForMethod(str(ib["method"]))
		}
		if len(newVal) < 4 || len(newVal) > 128 {
			return "", fmt.Errorf("新值长度要在 4-128 之间")
		}
		ib["password"] = newVal
		if err := saveNodeDoc(file, doc); err != nil {
			return "", err
		}
		if _, err := rebuildNodeLinkFile(n, file); err != nil {
			return "", err
		}
		return newVal, nil
	}
	users := inboundUserMaps(ib)
	if len(users) == 0 {
		return "", fmt.Errorf("这个入站还没有用户")
	}
	target := -1
	for i, u := range users {
		if userName == "" || userDisplayName(u) == userName {
			target = i
			break
		}
	}
	if target < 0 {
		return "", fmt.Errorf("入站里没有用户 %s", userName)
	}
	u := users[target]
	field := "uuid"
	old := str(u["uuid"])
	if old == "" {
		field, old = "password", str(u["password"])
	}
	if old == "" {
		field, old = "username", str(u["username"])
	}
	if old == "" {
		return "", fmt.Errorf("用户 %s 没有可修改的 UUID/密码", userName)
	}
	newVal := strings.TrimSpace(value)
	if newVal == "" {
		// Shadowsocks 2022 方法的口令必须是 base64 密钥，拿 UUID 当口令
		// 会在 sing-box 启动时报 decode psk 失败。
		if str(ib["type"]) == "shadowsocks" && ss2022KeyLen(str(ib["method"])) > 0 {
			newVal = ssPasswordForMethod(str(ib["method"]))
		} else {
			newVal = newUUID()
		}
	}
	if len(newVal) < 4 || len(newVal) > 128 {
		return "", fmt.Errorf("新值长度要在 4-128 之间")
	}
	u[field] = newVal
	// v1.5.23：SS / ShadowTLS 顶层 password 与 users[] 各一份，轮换要一起改。
	// 之前只改 users[]，顶层残留旧口令；users[] 存在时 sing-box 忽略顶层口令，
	// 旧口令连不上、新口令又不在链接里，用户两头落空。
	if t := str(ib["type"]); t == "shadowsocks" || t == "shadowtls" {
		ib["password"] = newVal
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return "", err
	}
	// v1.5.24：ShadowTLS 轮换后内层 SS 的口令同步换（同一套凭据）。
	if str(ib["type"]) == "shadowtls" {
		if err := syncInnerSSUsers(n); err != nil {
			return "", err
		}
	}
	// v1.5.23：SS / ShadowTLS 轮换后全文重建链接文件（不用文本替换）：
	// 老版本轮换后链接里还是更旧的口令，文本替换按旧口令比对不上；
	// 重建按当前 users[] 重新生成，一定对得上；CDN / 隧道行原样保留
	//（这两类协议本来也没有 CDN / 隧道行）。
	if t := str(ib["type"]); t == "shadowsocks" || t == "shadowtls" {
		if _, err := rebuildNodeLinkFile(n, file); err != nil {
			return "", err
		}
		return newVal, nil
	}
	// 链接文件里把旧值替换成新值（与脚本一致，只动身份部分）
	urlFile := nodeURLFile(n)
	if blob, err := os.ReadFile(urlFile); err == nil {
		body := rewriteCredInText(string(blob), old, newVal, u)
		_ = writeFileAtomic(urlFile, []byte(body), 0644)
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	_ = applySingboxReload()
	return newVal, nil
}

// rewriteCredInText 替换链接文本里的凭证：普通链接直接换，vmess 要解 base64。
func rewriteCredInText(text, old, newVal string, user map[string]any) string {
	var out []string
	username := str(user["username"])
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "vmess://") {
			if vm, ok := decodeVmess(line); ok && str(vm["id"]) == old {
				vm["id"] = newVal
				frag := ""
				if i := strings.Index(line, "#"); i >= 0 {
					frag = "#" + line[i+1:]
				}
				out = append(out, vmessLink(vm)+frag)
				continue
			}
			out = append(out, line)
			continue
		}
		if strings.HasPrefix(line, "tuic://") && strings.Contains(line, "://"+old+":") {
			line = strings.Replace(line, "://"+old+":", "://"+newVal+":", 1)
		} else if username != "" &&
			(strings.HasPrefix(line, "socks://"+username+":"+old+"@") ||
				strings.HasPrefix(line, "http://"+username+":"+old+"@") ||
				strings.HasPrefix(line, "https://"+username+":"+old+"@") ||
				strings.HasPrefix(line, "naive+https://"+username+":"+old+"@") ||
				strings.HasPrefix(line, "naive+quic://"+username+":"+old+"@")) {
			line = strings.Replace(line, username+":"+old+"@", username+":"+newVal+"@", 1)
		} else if strings.HasPrefix(line, "snell://") {
			// Snell 链接里的 psk 是 base64url 形式，配置里是标准 base64：
			// 老链接（标准 base64）和新链接（base64url）两种写法都要认，
			// 替换后一律写 base64url。
			if strings.HasPrefix(line, "snell://"+old+"@") {
				line = strings.Replace(line, "snell://"+old+"@", "snell://"+snellLinkPSK(newVal)+"@", 1)
			} else if strings.HasPrefix(line, "snell://"+snellLinkPSK(old)+"@") {
				line = strings.Replace(line, "snell://"+snellLinkPSK(old)+"@", "snell://"+snellLinkPSK(newVal)+"@", 1)
			}
		} else if strings.HasPrefix(line, "ss://") {
			// v1.5.23：ss 链接的 userinfo 是 base64(method:密码)，解出来
			// 比对旧密码，对得上才换成新密码再编回去。
			rest := line[len("ss://"):]
			if at := strings.Index(rest, "@"); at > 0 {
				if raw, err := decodeSSUserinfo(rest[:at]); err == nil {
					if i := strings.Index(raw, ":"); i >= 0 && raw[i+1:] == old {
						if pw, ok := ssUserinfoPassword(rest[:at], newVal); ok {
							line = "ss://" + pw + rest[at:]
						}
					}
				}
			}
		} else if strings.HasPrefix(line, "shadowtls://"+old+"@") {
			// v1.5.23：ShadowTLS 链接的 userinfo 就是明文密码，直接换。
			line = strings.Replace(line, "shadowtls://"+old+"@", "shadowtls://"+newVal+"@", 1)
		} else {
			for _, scheme := range []string{"vless", "hysteria2", "anytls", "trojan", "socks", "hy2"} {
				if strings.HasPrefix(line, scheme+"://"+old+"@") {
					line = strings.Replace(line, scheme+"://"+old+"@", scheme+"://"+newVal+"@", 1)
					break
				}
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}

// setRealitySNI 改 Reality 伪装域名（脚本 modify_reality_domain）。
func setRealitySNI(file, sni string) error {
	sni = strings.TrimSpace(sni)
	if !validDomain(sni) {
		return fmt.Errorf("域名格式无效")
	}
	n, doc, err := loadNode(file)
	if err != nil {
		return err
	}
	ib := firstInbound(doc)
	tls := obj(ib["tls"])
	r := obj(tls["reality"])
	if tls == nil || r == nil || tls["enabled"] != true {
		return fmt.Errorf("这个入站不是 Reality 配置")
	}
	// 偷自己节点改伪装域名 = 切回普通 Reality：handshake 改回借第三方
	// 站点 443（不改的话还指着本机 8443，伪装站证书对不上新 SNI），
	// 链接地址从自己域名换回本机 IP。SNI 分流的只听回环，切不回去。
	selfSteal := n.SelfSteal
	host := ""
	if selfSteal {
		if n.SelfStealMode == selfStealModeSNI {
			return fmt.Errorf("SNI 分流的偷自己节点不能切回普通 Reality，请删掉重建")
		}
		if host = hostPublicIP(); host == "" {
			return fmt.Errorf("拿不到本机公网 IP，切不回普通 Reality")
		}
	}
	tls["server_name"] = sni
	hs := obj(r["handshake"])
	if hs == nil {
		hs = map[string]any{}
		r["handshake"] = hs
	}
	hs["server"] = sni
	if selfSteal {
		hs["server_port"] = 443
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return err
	}
	urlFile := nodeURLFile(n)
	if blob, err := os.ReadFile(urlFile); err == nil {
		body := replaceQueryParam(string(blob), "sni", sni)
		if selfSteal && n.SNI != "" {
			body = replaceLinkHost(body, n.SNI, host)
		}
		_ = writeFileAtomic(urlFile, []byte(body), 0644)
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	if selfSteal {
		if err := selfStealCleanupIfNoNodes(); err != nil {
			_ = applySingboxReload()
			return fmt.Errorf("已切回普通 Reality，但关伪装站失败: %w", err)
		}
	}
	return applySingboxReload()
}

// replaceLinkHost 把链接里「@旧主机:」换成「@新主机:」（IPv6 加方括号）。
func replaceLinkHost(text, oldHost, newHost string) string {
	if strings.Contains(newHost, ":") && !strings.HasPrefix(newHost, "[") {
		newHost = "[" + newHost + "]"
	}
	return strings.ReplaceAll(text, "@"+oldHost+":", "@"+newHost+":")
}

// replaceQueryParam 把所有链接里的某个参数换成新值（保留其余部分）。
func replaceQueryParam(text, key, value string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "vmess://") {
			if vm, ok := decodeVmess(line); ok && str(vm[key]) != "" {
				vm[key] = value
				frag := ""
				if i := strings.Index(line, "#"); i >= 0 {
					frag = "#" + line[i+1:]
				}
				out = append(out, vmessLink(vm)+frag)
				continue
			}
			out = append(out, line)
			continue
		}
		head, frag := line, ""
		if i := strings.Index(line, "#"); i >= 0 {
			head, frag = line[:i], line[i:]
		}
		parts := strings.Split(head, "&")
		for i, p := range parts {
			if strings.HasPrefix(p, key+"=") {
				parts[i] = key + "=" + value
			} else if strings.Contains(p, "?"+key+"=") {
				idx := strings.Index(p, "?"+key+"=")
				parts[i] = p[:idx] + "?" + key + "=" + value
			}
		}
		out = append(out, strings.Join(parts, "&")+frag)
	}
	return strings.Join(out, "\n") + "\n"
}

// ---- Hysteria2 端口跳跃 ----
//
// 与脚本 hy2_port_hopping 一致：nft 表 ip/ip6 hysteria_nat 的 prerouting 链里，
// 加一条 udp dport min-max dnat 到监听端口、comment "Hysteria2_Hop_<编号>" 的规则；
// 链接带 mport=<监听端口>,<min>-<max>。脚本靠这条 comment 判断开没开。

func hy2HopComment(number int) string { return fmt.Sprintf("Hysteria2_Hop_%d", number) }

// hy2HopEnabled 看 nft 里有没有这个入站的跳跃规则。
func hy2HopEnabled(number int) bool {
	comment := hy2HopComment(number)
	for _, fam := range []string{"ip", "ip6"} {
		out := nftChain(fam + " hysteria_nat prerouting")
		if strings.Contains(out, `"`+comment+`"`) {
			return true
		}
	}
	return false
}

var hy2HopRuleRe = regexp.MustCompile(`udp dport (\d+)-(\d+) .*comment "([^"]+)"`)
var hy2MportRe = regexp.MustCompile(`mport=\d+,(\d+)-(\d+)`)

// parseHy2HopRange 从 nft 链的输出里找某个入站的跳跃区间。
func parseHy2HopRange(nftOut string, number int) (int, int, bool) {
	comment := hy2HopComment(number)
	for _, line := range strings.Split(nftOut, "\n") {
		m := hy2HopRuleRe.FindStringSubmatch(line)
		if m == nil || m[3] != comment {
			continue
		}
		lo, _ := strconv.Atoi(m[1])
		hi, _ := strconv.Atoi(m[2])
		return lo, hi, true
	}
	return 0, 0, false
}

// hy2HopRange 读跳跃区间：先看 nft 规则，读不到再看链接里的 mport。
func hy2HopRange(n *node) (int, int, bool) {
	for _, fam := range []string{"ip", "ip6"} {
		if lo, hi, ok := parseHy2HopRange(nftChain(fam+" hysteria_nat prerouting"), n.Number); ok {
			return lo, hi, true
		}
	}
	for _, line := range readNodeLinks(n) {
		if m := hy2MportRe.FindStringSubmatch(line); m != nil {
			lo, _ := strconv.Atoi(m[1])
			hi, _ := strconv.Atoi(m[2])
			return lo, hi, true
		}
	}
	return 0, 0, false
}

// validateHy2HopRange 检查跳跃区间。
func validateHy2HopRange(minPort, maxPort int) error {
	if !validPort(minPort) || !validPort(maxPort) || maxPort <= minPort {
		return fmt.Errorf("跳跃区间无效：结束端口要大于起始端口")
	}
	if maxPort-minPort > 1000 {
		return fmt.Errorf("区间最多 1000 个端口")
	}
	return nil
}

// removeHy2HopRules 删掉某个入站的全部跳跃规则。
func removeHy2HopRules(number int) {
	if !haveCmd("nft") {
		return
	}
	comment := "\"" + hy2HopComment(number) + "\""
	for _, fam := range []string{"ip", "ip6"} {
		if nftChain(fam+" hysteria_nat prerouting") == "" {
			continue
		}
		out, err := adminExec("nft", "-a", "list", "chain", fam, "hysteria_nat", "prerouting")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			if !strings.Contains(line, comment) {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if _, err := strconv.Atoi(fields[len(fields)-1]); err != nil {
				continue
			}
			_, _ = adminExec("nft", "delete", "rule", fam, "hysteria_nat", "prerouting", "handle", fields[len(fields)-1])
		}
	}
	_ = saveNftRules()
}

// applyHy2HopRules 写 nft 跳跃规则（先删旧的，再按新区间 / 新监听端口加）。
func applyHy2HopRules(number, listen, minPort, maxPort int) error {
	if err := validateHy2HopRange(minPort, maxPort); err != nil {
		return err
	}
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令")
	}
	if listen == 0 {
		return fmt.Errorf("读不到监听端口")
	}
	comment := hy2HopComment(number)
	v6 := pathExists("/proc/net/if_inet6")
	for _, fam := range []string{"ip", "ip6"} {
		if fam == "ip6" && !v6 {
			continue
		}
		_, _ = adminExec("nft", "add", "table", fam, "hysteria_nat")
		_, _ = adminExec("nft", "add", "chain", fam, "hysteria_nat", "prerouting",
			"{ type nat hook prerouting priority -100; policy accept; }")
	}
	removeHy2HopRules(number)
	rng := fmt.Sprintf("%d-%d", minPort, maxPort)
	if out, err := adminExec("nft", "add", "rule", "ip", "hysteria_nat", "prerouting", "udp", "dport",
		rng, "dnat", "to", fmt.Sprintf(":%d", listen), "comment", comment); err != nil {
		return fmt.Errorf("添加跳跃规则失败：%s", trimOut(out))
	}
	if v6 {
		_, _ = adminExec("nft", "add", "rule", "ip6", "hysteria_nat", "prerouting", "udp", "dport",
			rng, "dnat", "to", fmt.Sprintf(":%d", listen), "comment", comment)
	}
	_ = saveNftRules()
	return nil
}

// setHy2LinkMport 直连链接去掉旧 mport、加上新的（保留 insecure / pinSHA256 / obfs）。
func setHy2LinkMport(n *node, listen, minPort, maxPort int) error {
	urlFile := nodeURLFile(n)
	blob, err := os.ReadFile(urlFile)
	if err != nil {
		return err
	}
	body := dropQueryParams(string(blob), "mport")
	if minPort > 0 {
		body = addQueryParams(body, fmt.Sprintf("mport=%d,%d-%d", listen, minPort, maxPort))
	}
	return writeFileAtomic(urlFile, []byte(body), 0644)
}

// setHy2Hopping 开 / 改端口跳跃：nft dnat 区间到监听端口，链接带 mport。
func setHy2Hopping(file string, minPort, maxPort int) error {
	n, _, err := loadNode(file)
	if err != nil {
		return err
	}
	if n.Kind != "hysteria2" {
		return fmt.Errorf("只有 Hysteria2 入站可以开端口跳跃")
	}
	if err := validateHy2HopRange(minPort, maxPort); err != nil {
		return err
	}
	if err := applyHy2HopRules(n.Number, n.Port, minPort, maxPort); err != nil {
		return err
	}
	if err := setHy2LinkMport(n, n.Port, minPort, maxPort); err != nil {
		return err
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	return applySingboxReload()
}

// disableHy2Hopping 关跳跃：删规则、链接去掉 mport。
func disableHy2Hopping(file string) error {
	n, _, err := loadNode(file)
	if err != nil {
		return err
	}
	if n.Kind != "hysteria2" {
		return fmt.Errorf("只有 Hysteria2 入站有端口跳跃")
	}
	removeHy2HopRules(n.Number)
	_ = setHy2LinkMport(n, 0, 0, 0)
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	return applySingboxReload()
}

// ---- Hysteria2 混淆（salamander / gecko） ----
//
// salamander 是 sing-box 标准混淆：obfs {type, password}，链接 obfs=salamander&obfs-password=…
// gecko 是 -xhttp-limiter 内核的混淆，与脚本 modify_hy2_obfs 一致：
// obfs {type: gecko, password, min_packet_size: 512, max_packet_size: 1200}，
// 链接 obfs=gecko&obfs-password=...&min_packet_size=512&max_packet_size=1200
// （Throne 认的参数名；旧版 obfs-min/obfs-max 只在解析/迁移时认，生成不再写）。

var hy2ObfsTypes = []string{"salamander", "gecko"}

var hy2ObfsLinkKeys = []string{"obfs", "obfs-password", "obfs-min", "obfs-max", "min_packet_size", "max_packet_size"}

// hy2PktSizes 是 Gecko 两组包长：服务端（配置）+ 客户端（链接）。
type hy2PktSizes struct {
	ServerMin, ServerMax int
	ClientMin, ClientMax int
}

const (
	hy2PktDefaultMin = 512
	hy2PktDefaultMax = 1200
)

// normalize 补默认值并校验：整组都为 0 用默认 512/1200，只填一半报错；
// 范围按 sing-quic 约束 0 < min <= max <= 2048。
func (p hy2PktSizes) normalize() (hy2PktSizes, error) {
	pair := func(name string, lo, hi int) (int, int, error) {
		if lo == 0 && hi == 0 {
			return hy2PktDefaultMin, hy2PktDefaultMax, nil
		}
		if lo <= 0 || hi <= 0 {
			return 0, 0, fmt.Errorf("%s包长 min 和 max 要一起填", name)
		}
		if lo > hi {
			return 0, 0, fmt.Errorf("%s包长 min 不能大于 max", name)
		}
		if hi > 2048 {
			return 0, 0, fmt.Errorf("%s包长 max 不能超过 2048", name)
		}
		return lo, hi, nil
	}
	var err error
	if p.ServerMin, p.ServerMax, err = pair("服务端", p.ServerMin, p.ServerMax); err != nil {
		return p, err
	}
	if p.ClientMin, p.ClientMax, err = pair("客户端", p.ClientMin, p.ClientMax); err != nil {
		return p, err
	}
	return p, nil
}

func (p hy2PktSizes) anySet() bool {
	return p.ServerMin != 0 || p.ServerMax != 0 || p.ClientMin != 0 || p.ClientMax != 0
}

// hy2ObfsConfig 生成入站配置里的 obfs；password 为空时随机生成。
// pkt 只对 gecko 用（调用方先 normalize）。
func hy2ObfsConfig(typ, password string, pkt hy2PktSizes) (map[string]any, error) {
	if password == "" {
		password = randomAPIKey(20)
	}
	switch typ {
	case "salamander":
		return map[string]any{"type": "salamander", "password": password}, nil
	case "gecko":
		return map[string]any{"type": "gecko", "password": password,
			"min_packet_size": pkt.ServerMin, "max_packet_size": pkt.ServerMax}, nil
	}
	return nil, fmt.Errorf("不支持的混淆类型 %q（只支持 salamander / gecko）", typ)
}

// hy2ObfsLinkParams 是链接里的混淆参数，顺序与脚本一致。
func hy2ObfsLinkParams(typ, password string, pkt hy2PktSizes) []string {
	if typ == "gecko" {
		return []string{"obfs=gecko", "obfs-password=" + password,
			"min_packet_size=" + strconv.Itoa(pkt.ClientMin), "max_packet_size=" + strconv.Itoa(pkt.ClientMax)}
	}
	return []string{"obfs=" + typ, "obfs-password=" + password}
}

// hy2ObfsSizes 读当前两组包长供界面回填：服务端从配置读、客户端先看
// node-meta 再看链接 min_packet_size/max_packet_size（旧 obfs-min/obfs-max 也认），
// 读不到用默认 512/1200。
func hy2ObfsSizes(n *node) hy2PktSizes {
	pkt := hy2PktSizes{hy2PktDefaultMin, hy2PktDefaultMax, hy2PktDefaultMin, hy2PktDefaultMax}
	if doc, err := readNodeDoc(n.File); err == nil {
		if o := obj(firstInbound(doc)["obfs"]); o != nil && str(o["type"]) == "gecko" {
			if v := num(o["min_packet_size"]); v > 0 {
				pkt.ServerMin = v
			}
			if v := num(o["max_packet_size"]); v > 0 {
				pkt.ServerMax = v
			}
		}
	}
	if m := loadNodeMeta(n.File); m.Hy2ClientMin > 0 && m.Hy2ClientMax > 0 {
		pkt.ClientMin, pkt.ClientMax = m.Hy2ClientMin, m.Hy2ClientMax
		return pkt
	}
	links := n.Links
	if len(links) == 0 {
		links = readNodeLinks(n)
	}
	for _, line := range links {
		lo := linkQueryInt(line, "min_packet_size")
		if lo == 0 {
			lo = linkQueryInt(line, "obfs-min")
		}
		hi := linkQueryInt(line, "max_packet_size")
		if hi == 0 {
			hi = linkQueryInt(line, "obfs-max")
		}
		if lo > 0 && hi > 0 {
			pkt.ClientMin, pkt.ClientMax = lo, hi
			break
		}
	}
	return pkt
}

// linkQueryInt 取链接 query 里某个整数参数，取不到返回 0。
func linkQueryInt(line, key string) int {
	i := strings.Index(line, "?")
	if i < 0 {
		return 0
	}
	rest := line[i+1:]
	if j := strings.Index(rest, "#"); j >= 0 {
		rest = rest[:j]
	}
	for _, kv := range strings.Split(rest, "&") {
		if strings.HasPrefix(kv, key+"=") {
			v, _ := strconv.Atoi(strings.TrimPrefix(kv, key+"="))
			return v
		}
	}
	return 0
}

// migrateHy2PktLinkParams 把链接里旧的 Gecko 包长参数名 obfs-min/obfs-max
// 改成 Throne 认的 min_packet_size/max_packet_size，数值不变；新名已存在时
// 旧名直接去掉，不留重复参数。非 HY2 行原样返回。
func migrateHy2PktLinkParams(line string) string {
	if !strings.HasPrefix(line, "hysteria2://") && !strings.HasPrefix(line, "hy2://") {
		return line
	}
	i := strings.Index(line, "?")
	if i < 0 {
		return line
	}
	head, rest := line[:i+1], line[i+1:]
	frag := ""
	if j := strings.Index(rest, "#"); j >= 0 {
		frag, rest = rest[j:], rest[:j]
	}
	parts := strings.Split(rest, "&")
	hasNew := map[string]bool{}
	for _, kv := range parts {
		if k, _, ok := strings.Cut(kv, "="); ok && (k == "min_packet_size" || k == "max_packet_size") {
			hasNew[k] = true
		}
	}
	rename := map[string]string{"obfs-min": "min_packet_size", "obfs-max": "max_packet_size"}
	var out []string
	for _, kv := range parts {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			if nk, isOld := rename[k]; isOld {
				if hasNew[nk] {
					continue
				}
				kv = nk + "=" + v
			}
		}
		out = append(out, kv)
	}
	return head + strings.Join(out, "&") + frag
}

// ensureHy2ObfsLinkParams 链接重建时兜底：配置里开了混淆但新行没带
// obfs 参数（旧链接丢了参数、carry 没带到），按配置类型/密码与
// node-meta 里的客户端包长补回去，mport 仍在最后。
func ensureHy2ObfsLinkParams(n *node, lines []string) []string {
	if n.Kind != "hysteria2" {
		return lines
	}
	typ, password := hy2ObfsOf(n)
	if typ == "" || password == "" {
		return lines
	}
	pkt := hy2ObfsSizes(n)
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = line
		if strings.HasPrefix(line, "hysteria2://") && !strings.Contains(line, "obfs=") {
			out[i] = strings.TrimSuffix(rewriteHy2ObfsLink(line, typ, password, pkt), "\n")
		} else {
			out[i] = migrateHy2PktLinkParams(line)
		}
	}
	return out
}

// hy2ObfsOf 读入站配置里的混淆类型和密码。
func hy2ObfsOf(n *node) (typ, password string) {
	doc, err := readNodeDoc(n.File)
	if err != nil {
		return "", ""
	}
	ib := firstInbound(doc)
	if ib == nil {
		return "", ""
	}
	if o := obj(ib["obfs"]); o != nil {
		return str(o["type"]), str(o["password"])
	}
	return "", ""
}

// hy2ObfsEnabled 看配置里有没有混淆（任一类型）；配置读不到时看链接。
func hy2ObfsEnabled(n *node) bool {
	if typ, _ := hy2ObfsOf(n); typ != "" {
		return true
	}
	for _, line := range n.Links {
		if strings.Contains(line, "obfs=gecko") || strings.Contains(line, "obfs=salamander") {
			return true
		}
	}
	return false
}

// hy2ObfsType 返回当前混淆类型（配置优先，其次链接）。
func hy2ObfsType(n *node) string {
	if typ, _ := hy2ObfsOf(n); typ != "" {
		return typ
	}
	for _, line := range n.Links {
		for _, t := range hy2ObfsTypes {
			if strings.Contains(line, "obfs="+t) {
				return t
			}
		}
	}
	return ""
}

// hy2ObfsPassword 读出现有的混淆密码，界面显示用。
func hy2ObfsPassword(n *node) string {
	_, pw := hy2ObfsOf(n)
	return pw
}

// setHy2Obfs 开 / 换 / 关混淆：typ 为空 = 关；password 为空时随机生成。
// pkt 是 gecko 两组包长（整组为 0 用默认）；校验不过不改任何东西。
// 链接里的 mport 等参数原样保留。
func setHy2Obfs(file, typ, password string, pkt hy2PktSizes) (string, error) {
	if typ == "gecko" {
		var err error
		if pkt, err = pkt.normalize(); err != nil {
			return "", err
		}
	} else if pkt.anySet() {
		return "", fmt.Errorf("只有 Gecko 混淆能设包长")
	}
	n, doc, err := loadNode(file)
	if err != nil {
		return "", err
	}
	if n.Kind != "hysteria2" {
		return "", fmt.Errorf("只有 Hysteria2 入站有混淆")
	}
	ib := firstInbound(doc)
	if ib == nil {
		return "", fmt.Errorf("入站配置为空")
	}
	urlFile := nodeURLFile(n)
	if typ == "" {
		delete(ib, "obfs")
		if err := saveNodeDoc(file, doc); err != nil {
			return "", err
		}
		if blob, err := os.ReadFile(urlFile); err == nil {
			_ = writeFileAtomic(urlFile, []byte(rewriteHy2ObfsLink(string(blob), "", "", hy2PktSizes{})), 0644)
		}
		meta := loadNodeMeta(file)
		meta.Hy2ClientMin, meta.Hy2ClientMax = 0, 0
		_ = saveNodeMeta(file, meta)
		_ = rebuildSubFile()
		_ = refreshUserSubs()
		return "", applySingboxReload()
	}
	o, err := hy2ObfsConfig(typ, password, pkt)
	if err != nil {
		return "", err
	}
	password = str(o["password"])
	ib["obfs"] = o
	if err := saveNodeDoc(file, doc); err != nil {
		return "", err
	}
	meta := loadNodeMeta(file)
	if typ == "gecko" {
		meta.Hy2ClientMin, meta.Hy2ClientMax = pkt.ClientMin, pkt.ClientMax
	} else {
		meta.Hy2ClientMin, meta.Hy2ClientMax = 0, 0
	}
	if err := saveNodeMeta(file, meta); err != nil {
		return "", fmt.Errorf("保存客户端包长失败: %w", err)
	}
	if blob, err := os.ReadFile(urlFile); err == nil {
		_ = writeFileAtomic(urlFile, []byte(rewriteHy2ObfsLink(string(blob), typ, password, pkt)), 0644)
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	return password, applySingboxReload()
}

// rewriteHy2ObfsLink 换链接里的混淆参数；mport 挪到最后（与脚本顺序一致：…&obfs…&mport=…）。
func rewriteHy2ObfsLink(text, typ, password string, pkt hy2PktSizes) string {
	mport := ""
	if m := regexp.MustCompile(`mport=[^&#\s]+`).FindString(text); m != "" {
		mport = m
	}
	body := dropQueryParams(text, append(append([]string{}, hy2ObfsLinkKeys...), "mport")...)
	var add []string
	if typ != "" {
		add = hy2ObfsLinkParams(typ, password, pkt)
	}
	if mport != "" {
		add = append(add, mport)
	}
	if len(add) > 0 {
		body = addQueryParams(body, add...)
	}
	return body
}

// splitLinkLines 把多行链接文本拆成非空行。
func splitLinkLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if s := strings.TrimSpace(line); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// dropQueryParams 去掉链接里的若干参数。
func dropQueryParams(text string, keys ...string) string {
	drop := map[string]bool{}
	for _, k := range keys {
		drop[k] = true
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		frag := ""
		if i := strings.Index(line, "#"); i >= 0 {
			line, frag = line[:i], line[i:]
		}
		base, query := line, ""
		if i := strings.Index(line, "?"); i >= 0 {
			base, query = line[:i], line[i+1:]
		}
		if query == "" {
			out = append(out, line+frag)
			continue
		}
		var kept []string
		for _, kv := range strings.Split(query, "&") {
			if kv == "" {
				continue
			}
			k := kv
			if j := strings.Index(kv, "="); j >= 0 {
				k = kv[:j]
			}
			if drop[k] {
				continue
			}
			kept = append(kept, kv)
		}
		if len(kept) > 0 {
			base += "?" + strings.Join(kept, "&")
		}
		out = append(out, base+frag)
	}
	return strings.Join(out, "\n") + "\n"
}

// addQueryParams 把若干 key=value 塞进 ? 之后（没有 ? 就补一个）。
func addQueryParams(text string, params ...string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		frag := ""
		if i := strings.Index(line, "#"); i >= 0 {
			line, frag = line[:i], line[i:]
		}
		add := strings.Join(params, "&")
		if strings.Contains(line, "?") {
			line += "&" + add
		} else {
			line += "?" + add
		}
		out = append(out, line+frag)
	}
	return strings.Join(out, "\n") + "\n"
}

// firstLinkLine 取文件里第一条非空链接。
func firstLinkLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) != "" {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// nodeConfigText 返回格式化后的入站 JSON。
func nodeConfigText(file string) (string, error) {
	doc, err := readNodeDoc(file)
	if err != nil {
		return "", err
	}
	blob, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(blob), nil
}

// resetV2RayUserStats 让统计服务把某个用户的计数清零（脚本 reset_v2ray_api_user_stats）。
func resetV2RayUserStats(name string) error {
	lp := panelPaths()
	grpcurl := filepath.Join(lp.UserManagerDir, "traffic", "grpcurl")
	proto := filepath.Join(lp.UserManagerDir, "traffic", "stats.proto")
	if name == "" || !pathExists(grpcurl) || !pathExists(proto) {
		return nil
	}
	body := fmt.Sprintf(`{"pattern":"user>>>%s>>>traffic>>>.*","reset":true,"regexp":true}`, name)
	out, err := adminExec(grpcurl, "-plaintext", "-import-path", filepath.Dir(proto),
		"-proto", proto, "-d", body, "127.0.0.1:9094",
		"v2ray.core.app.stats.command.StatsService/QueryStats")
	if err != nil {
		return fmt.Errorf("重置流量统计失败：%s", trimOut(out))
	}
	return nil
}

// deleteUserTrafficData 标记删除某个用户的流量数据（脚本 delete_user_traffic_data）。
func deleteUserTrafficData(name string) error {
	if !validUserName(name) {
		return nil
	}
	lp := panelPaths()
	dir := filepath.Join(lp.UserManagerDir, "traffic", "delete_requests")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0700)
	if err := writeFileAtomic(filepath.Join(dir, name), nil, 0600); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(lp.LimitsDir, name+".json"))
	return nil
}

// otherNodes 列出除 file 以外的入站（读不到就当没有）。
func otherNodes(file string) []*node {
	all, err := listNodes()
	if err != nil {
		return nil
	}
	out := make([]*node, 0, len(all))
	for _, x := range all {
		if x != nil && x.File != file {
			out = append(out, x)
		}
	}
	return out
}

func portUsedBy(nodes []*node, port int) bool {
	for _, x := range nodes {
		if x.Port == port {
			return true
		}
	}
	return false
}

func userUsedBy(nodes []*node, name string) bool {
	for _, x := range nodes {
		for _, u := range x.Users {
			if u.Name == name {
				return true
			}
		}
	}
	return false
}

// ---- 协议可选参数（v1.7.11）----
//
// TUIC 拥塞控制、Hysteria2 伪装站点 / bbr_profile / 带宽 / 忽略客户端带宽、
// VLESS 流控（TCP+TLS / TCP+Reality）、Trojan fallback。字段用指针区分“没传”（不动）与
// “传了空值 / 0”（恢复默认或关闭）。默认值与旧版写死值一致，存量节点
// 不打开编辑就不会被改动。

type nodeOptions struct {
	Congestion *string `json:"congestion"`
	// masquerade 用 RawMessage 区分没传（不动）/ null（关闭删字段）/
	// 字符串（Simple，旧传法）/ 对象（file/proxy/string），见 parseMasqueradeOption。
	Masquerade     json.RawMessage `json:"masquerade"`
	BBRProfile     *string         `json:"bbr_profile"`
	UpMbps         *int            `json:"up_mbps"`
	DownMbps       *int            `json:"down_mbps"`
	IgnoreClientBW *bool           `json:"ignore_client_bw"`
	Flow           *string         `json:"flow"`
	FallbackServer *string         `json:"fallback_server"`
	FallbackPort   *int            `json:"fallback_port"`
	MTU            *int            `json:"mtu"` // WireGuard MTU
}

// setNodeOptions 按指针字段改一个入站的可选参数：改配置 → sing-box check
// （不过回滚）→ 链接受影响时重建链接文件 → 重建订阅 → reload。
func setNodeOptions(file string, opts nodeOptions) (*node, error) {
	n, doc, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	// WireGuard 是 endpoint：只有 MTU 可改，链接里的 mtu 跟着重建。
	if n.Kind == wgKind {
		if opts.MTU == nil {
			return nil, fmt.Errorf("WireGuard 只能改 MTU")
		}
		mtu, err := validateWGMTU(*opts.MTU)
		if err != nil {
			return nil, err
		}
		ep := endpointOf(doc)
		if ep == nil {
			return nil, fmt.Errorf("入站配置为空")
		}
		ep["mtu"] = mtu
		if err := saveNodeDoc(file, doc); err != nil {
			return nil, err
		}
		return rebuildNodeLinkFile(n, file)
	}
	if opts.MTU != nil {
		return nil, fmt.Errorf("只有 WireGuard 能改 MTU")
	}
	ib := firstInbound(doc)
	if ib == nil {
		return nil, fmt.Errorf("入站配置为空")
	}
	linkChanged := false

	if opts.Congestion != nil {
		if n.Kind != "tuic" {
			return nil, fmt.Errorf("只有 TUIC 能选拥塞控制")
		}
		congestion := strings.TrimSpace(*opts.Congestion)
		switch congestion {
		case "cubic", "new_reno", "bbr":
		default:
			return nil, fmt.Errorf("不支持的拥塞控制 %q", congestion)
		}
		ib["congestion_control"] = congestion
		linkChanged = true // TUIC 链接带 congestion_control 参数
	}

	masqSet, masqSpec, err := parseMasqueradeOption(opts.Masquerade)
	if err != nil {
		return nil, err
	}
	hy2Touched := masqSet || opts.BBRProfile != nil ||
		opts.UpMbps != nil || opts.DownMbps != nil || opts.IgnoreClientBW != nil
	if hy2Touched && n.Kind != "hysteria2" {
		return nil, fmt.Errorf("只有 Hysteria2 能改伪装站点 / bbr_profile / 带宽等参数")
	}
	if masqSet {
		// 照 s-ui：关掉开关 = 从配置里删掉 masquerade 字段；打开按类型写
		// 字符串或对象。存量值界面会回显，保存别的参数时原样传回，不会被清。
		if masqSpec == nil {
			delete(ib, "masquerade")
		} else {
			ib["masquerade"] = masqSpec.inboundValue()
		}
	}
	if opts.BBRProfile != nil {
		profile := strings.TrimSpace(*opts.BBRProfile)
		switch profile {
		case "standard", "aggressive", "conservative":
		default:
			return nil, fmt.Errorf("不支持的 bbr_profile %q", profile)
		}
		ib["bbr_profile"] = profile
	}
	if opts.UpMbps != nil {
		if *opts.UpMbps < 0 {
			return nil, fmt.Errorf("带宽不能为负数")
		}
		if *opts.UpMbps == 0 {
			delete(ib, "up_mbps") // 0 = 不限速，不写字段
		} else {
			ib["up_mbps"] = *opts.UpMbps
		}
	}
	if opts.DownMbps != nil {
		if *opts.DownMbps < 0 {
			return nil, fmt.Errorf("带宽不能为负数")
		}
		if *opts.DownMbps == 0 {
			delete(ib, "down_mbps")
		} else {
			ib["down_mbps"] = *opts.DownMbps
		}
	}
	if opts.IgnoreClientBW != nil {
		ib["ignore_client_bandwidth"] = *opts.IgnoreClientBW
	}

	if opts.Flow != nil {
		if !flowKind(n.Kind) {
			return nil, fmt.Errorf("流控只对 VLESS TCP+TLS / TCP+Reality 开放")
		}
		flow, err := parseFlowValue(*opts.Flow)
		if err != nil {
			return nil, err
		}
		if flow != "" && n.EncOn && !visionEncSupported() {
			return nil, errVisionEncUnsupported
		}
		users, _ := ib["users"].([]any)
		if len(users) == 0 {
			return nil, fmt.Errorf("这个入站还没有用户")
		}
		// 全部用户（含占位用户）一起改，保持一致；之后加的用户按第一个用户复制，自动继承。
		setInboundFlow(ib, flow)
		linkChanged = true
	}

	if opts.FallbackServer != nil || opts.FallbackPort != nil {
		if n.Protocol != "trojan" {
			return nil, fmt.Errorf("只有 Trojan 能设 fallback")
		}
		server, port := n.FallbackServer, n.FallbackPort
		if opts.FallbackServer != nil {
			server = strings.TrimSpace(*opts.FallbackServer)
		}
		if opts.FallbackPort != nil {
			port = *opts.FallbackPort
		}
		if server == "" && port == 0 {
			delete(ib, "fallback") // 两项都清空 = 关闭 fallback
		} else {
			if server == "" || !validPort(port) {
				return nil, fmt.Errorf("Trojan fallback 要同时填地址和端口（1-65535）")
			}
			ib["fallback"] = map[string]any{"server": server, "server_port": port}
		}
	}

	if err := saveNodeDoc(file, doc); err != nil {
		return nil, err
	}
	if linkChanged {
		// 重建直连链接（CDN / 隧道行保留），内部连订阅与 reload 一起做。
		return rebuildNodeLinkFile(n, file)
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	reloadErr := applySingboxReloadSync()
	out, _, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	if reloadErr != nil {
		out.Remark = reloadErr.Error()
	}
	return out, nil
}
