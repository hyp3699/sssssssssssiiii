package main

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// VLESS 加密（XRAY VLESS encryption，见 ssssssssssiiii 的 vless-encryption 移植）：
// 开关按入站存，密钥只存在服务端入站配置里（decryption 字段），不打进日志。
// 客户端链接里的 encryption 是从 decryption 推导出来的公钥，不用另外存一份。

// vlessEncPrefix 是密钥字符串的前缀（ML-KEM-768 + X25519 混合密钥交换）。
const vlessEncPrefix = "mlkem768x25519plus"

// generateVLESSEncKeys 现生成一对密钥：服务端 decryption（64 字节种子）与
// 客户端 encryption（1184 字节封装密钥），都用 native 模式。
func generateVLESSEncKeys() (decryption, encryption string, err error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return "", "", fmt.Errorf("生成 VLESS 加密密钥失败: %w", err)
	}
	decryption = vlessEncPrefix + ".native.0s." + base64.RawURLEncoding.EncodeToString(dk.Bytes())
	encryption = vlessEncPrefix + ".native.1rtt." + base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	return decryption, encryption, nil
}

// encClientKeyFromDecryption 从入站的 decryption 字符串推导客户端 encryption。
// 只认上游解析器接受的两种密钥：64 字节 ML-KEM 种子、32 字节 X25519 私钥；
// mode 沿用原串里的（native/xorpub/random），seconds 固定 1rtt。
func encClientKeyFromDecryption(decryption string) (string, error) {
	parts := strings.Split(strings.TrimSpace(decryption), ".")
	if len(parts) < 4 || parts[0] != vlessEncPrefix {
		return "", fmt.Errorf("VLESS 加密密钥格式不对")
	}
	mode := parts[1]
	switch mode {
	case "native", "xorpub", "random":
	default:
		return "", fmt.Errorf("VLESS 加密模式未知: %s", mode)
	}
	for _, seg := range parts[3:] {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			return "", fmt.Errorf("VLESS 加密密钥里有空段")
		}
		if len(seg) < 20 {
			continue // padding 段
		}
		raw, err := base64.RawURLEncoding.DecodeString(seg)
		if err != nil {
			continue
		}
		switch len(raw) {
		case 64:
			dk, err := mlkem.NewDecapsulationKey768(raw)
			if err != nil {
				return "", fmt.Errorf("VLESS 加密密钥无效: %w", err)
			}
			return vlessEncPrefix + "." + mode + ".1rtt." +
				base64.RawURLEncoding.EncodeToString(dk.EncapsulationKey().Bytes()), nil
		case 32:
			k, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				return "", fmt.Errorf("VLESS 加密密钥无效: %w", err)
			}
			return vlessEncPrefix + "." + mode + ".1rtt." +
				base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), nil
		}
	}
	return "", fmt.Errorf("VLESS 加密密钥里没有可用的密钥")
}

// ---- 客户端密钥标记文件（与 sing-box-08.sh 共用） ----
//
// 文件：配置目录里与入站同名的 <类型>-<编号>.enc（如 /etc/sing-box/conf/vless-ws-1.enc），
// 权限 0600，内容一行：客户端 encryption 串（mlkem768x25519plus.<mode>.1rtt.<公钥>）。
// 只存客户端公钥串，绝不存 decryption（服务端私钥）。脚本重建链接时读它；
// 面板自己仍以 decryption 推导为准，推导不出来时才读它。

// encMarkerPath 是入站文件对应的 .enc 标记文件路径。
func encMarkerPath(file string) string {
	return filepath.Join(panelPaths().ConfDir, strings.TrimSuffix(filepath.Base(file), ".json")+".enc")
}

// validClientEnc 判断是不是客户端 encryption 串（不能等于服务端 decryption）。
func validClientEnc(v, dec string) bool {
	if !strings.HasPrefix(v, vlessEncPrefix+".") || v == dec {
		return false
	}
	parts := strings.Split(v, ".")
	return len(parts) >= 4 && (parts[2] == "1rtt" || parts[2] == "0rtt")
}

// readEncMarker 读 .enc 标记里的客户端密钥；不合法返回空。
func readEncMarker(file, dec string) string {
	blob, err := os.ReadFile(encMarkerPath(file))
	if err != nil {
		return ""
	}
	v := strings.TrimSpace(strings.SplitN(string(blob), "\n", 2)[0])
	if !validClientEnc(v, dec) {
		return ""
	}
	return v
}

// removeEncMarker 删掉入站的 .enc 标记。
func removeEncMarker(file string) {
	if validNodeFile(filepath.Base(file)) {
		_ = os.Remove(encMarkerPath(file))
	}
}

// syncEncMarker 按入站当前配置写/删 .enc 标记：开了加密且推导得出客户端
// 密钥就写，关了就删；推导不出来时不动已有的标记。
func syncEncMarker(file string) {
	if !validNodeFile(filepath.Base(file)) {
		return
	}
	n, _, err := loadNode(file)
	if err != nil || n == nil {
		return
	}
	if !n.EncOn {
		removeEncMarker(file)
		return
	}
	if !validClientEnc(n.encKey, "") {
		return
	}
	_ = writeFileAtomic(encMarkerPath(file), []byte(n.encKey+"\n"), 0600)
}

// vlessEncParam 是 vless:// 链接里的 encryption 参数：开了就带客户端密钥，否则 none。
func vlessEncParam(n *node) string {
	if n != nil && n.EncOn && n.encKey != "" {
		return "encryption=" + n.encKey
	}
	return "encryption=none"
}

// setNodeEnc 开/关一个 VLESS 入站的加密：改配置 → sing-box check → 改链接与订阅 → 重载。
// 开：现生成一对密钥，decryption 写进入站；关：去掉 decryption。密钥不记日志。
func setNodeEnc(file string, on bool) error {
	n, doc, err := loadNode(file)
	if err != nil {
		return err
	}
	if n.Protocol != "vless" {
		return fmt.Errorf("只有 VLESS 入站能开加密")
	}
	ib := firstInbound(doc)
	if ib == nil {
		return fmt.Errorf("入站配置为空")
	}
	var encKey string
	stripped := false
	if on {
		dec, enc, err := generateVLESSEncKeys()
		if err != nil {
			return err
		}
		ib["decryption"] = dec
		encKey = enc
		// v1.7.27：老内核上 Vision 在加密连接上起不来（实测），开加密同时去掉全部用户的 flow；
		// v1.7.28：内核支持 Vision + 加密（新构建标记）就保留 flow。
		if !visionEncSupported() {
			stripped = setInboundFlow(ib, "")
		}
	} else {
		delete(ib, "decryption")
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return err
	}
	syncEncMarker(file)
	// 链接文件里的 vless 链接跟着换 encryption 参数（直连、CDN、隧道链接都在这一个文件里），
	// 顺手把 WS 路径改成配置里的真实路径（老脚本留下的链接文件 path 还是写死的旧值）。
	urlFile := nodeURLFile(n)
	if blob, err := os.ReadFile(urlFile); err == nil {
		want := "none"
		if on {
			want = encKey
		}
		content := replaceEncInLinks(string(blob), want)
		if stripped {
			content = stripFlowInLinks(content)
		}
		content = fixWSPathInLinks(content, n.Path)
		_ = writeFileAtomic(urlFile, []byte(content), 0644)
	}
	_ = rebuildSubFile()
	_ = refreshUserSubs()
	// 之前版本开 enc 会把用户订阅里的旧链接丢掉（encryption 变了，对不上）：
	// 把这条入站的链接补回每个成员用户的订阅文件里（只补缺失的，不动已有的）。
	restoreNodeLinksForMembers(n)
	return applySingboxReload()
}

// restoreNodeLinksForMembers 把入站当前的链接补进成员用户的订阅文件。
// 只补 looseKey（忽略 encryption）对不上的缺失链接，已有的不动；
// 凭据换成该用户的 UUID，-sub 文件一起重写。
func restoreNodeLinksForMembers(n *node) {
	lp := panelPaths()
	links := readNodeLinks(n)
	if len(links) == 0 || len(n.Users) == 0 {
		return
	}
	var want []string
	var wantKeys []string
	for _, l := range links {
		sl := splitShareLink(l)
		if sl == nil {
			continue
		}
		want = append(want, l)
		wantKeys = append(wantKeys, looseKey(sl))
	}
	if len(want) == 0 {
		return
	}
	for _, u := range n.Users {
		name := u.Name
		if name == "" || !validUserName(name) || isXUserDir(name) {
			continue
		}
		dir := filepath.Join(lp.URLDir, name)
		uuidBlob, err := os.ReadFile(filepath.Join(dir, name+"-uuid"))
		if err != nil {
			continue // 不是订阅用户
		}
		parts := strings.Split(strings.TrimSpace(string(uuidBlob)), "\n")
		if len(parts) < 2 {
			continue
		}
		uuid := strings.TrimSpace(parts[1])
		if uuid == "" {
			continue
		}
		linksFile := filepath.Join(dir, name)
		blob, err := os.ReadFile(linksFile)
		if err != nil {
			continue
		}
		var lines []string
		have := map[string]bool{}
		for _, ln := range strings.Split(string(blob), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" {
				continue
			}
			lines = append(lines, ln)
			if sl := splitShareLink(ln); sl != nil {
				have[looseKey(sl)] = true
			}
		}
		changed := false
		for i, l := range want {
			if have[wantKeys[i]] {
				continue
			}
			lines = append(lines, applyUserCred(l, l, uuid))
			have[wantKeys[i]] = true
			changed = true
		}
		if !changed {
			continue
		}
		var sb strings.Builder
		for _, ln := range lines {
			sb.WriteString(ln)
			sb.WriteString("\n")
		}
		if err := writeFileAtomic(linksFile, []byte(sb.String()), 0644); err != nil {
			continue
		}
		writeSubscriberFile(name, lines)
	}
}

// replaceEncInLinks 把文本里所有 vless:// 链接的 encryption 参数换成指定值。
// 只动 vless 链接，vmess 的 encryption 字段（auto）不动。
// fixWSPathInLinks 把 vless WS 链接里的 path 参数改成入站配置里的真实路径。
// 链接文件可能是老脚本留下的，path 还是写死的 /asasbsbs-vless，
// 而配置里的实际路径是建节点时随机生成的（比如 /eaee6dbf302c-ws），
// 对不上服务端就 404。只改 type=ws 的 vless 链接，path 值里的 ?ed=2048 后缀保留。
// 路径已经对上时原样返回。
func fixWSPathInLinks(text, wantPath string) string {
	if wantPath == "" {
		return text
	}
	if !strings.HasPrefix(wantPath, "/") {
		wantPath = "/" + wantPath
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "vless://") {
			line = fixWSPathInLink(line, wantPath)
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}

func fixWSPathInLink(link, wantPath string) string {
	head, frag := link, ""
	if i := strings.Index(link, "#"); i >= 0 {
		head, frag = link[:i], link[i:]
	}
	// 只动 WS 链接；xhttp/tcp 等不动。
	if !strings.Contains(head, "type=ws") {
		return link
	}
	parts := strings.Split(head, "&")
	found := false
	for i, p := range parts {
		if strings.HasPrefix(p, "path=") {
			val := p[len("path="):]
			suffix := ""
			if j := strings.Index(val, "?"); j >= 0 {
				suffix = val[j:]
			}
			parts[i] = "path=" + wantPath + suffix
			found = true
		}
	}
	if !found {
		parts = append(parts, "path="+wantPath)
	}
	return strings.Join(parts, "&") + frag
}

func replaceEncInLinks(text, value string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "vless://") {
			line = replaceQueryParam(line, "encryption", value)
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n"
}
