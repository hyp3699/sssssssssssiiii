package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ZeroTrust MASQUE 注册（v1.7.79 粘贴 token，v1.7.81 加服务令牌）：
// 方式一：用户在 https://<team>.cloudflareaccess.com/warp 登录团队，
// 成功页源码里有 enrollment token（JWT，60 秒过期），粘贴回面板提取。
// 方式二：服务令牌（官方无浏览器注册路径）——面板带
// CF-Access-Client-Id/Secret 头 GET 同一地址，Cloudflare 302 跳回
// com.cloudflare.warp://…?token=JWT，提取后注册（对照开源实现
// DejavuMoe/warpsocks 的时序）。两种方式拿到 JWT 后流程一致，对照
// PeronGH/wgcf-teams-go 的 -m 模式（单步 POST
// api.devices.cloudflare.com/v0/reg，Cf-Access-Jwt-Assertion 头，
// P-256 密钥 key_type secp256r1 / tunnel_type masque）与
// Diniboy1123/usque 的 register --jwt。JWT 只用一次，绝不落盘、不进日志、
// 不回显；注册成功后默认把本次输入（team、mode、client_id 与服务令牌
// Secret 的 AES-256-GCM 密文）存到 warp-zt-saved.json（0600），前端只
// 拿掩码，可随时删除；device token 按现有规则存 0600。

var (
	// 注册接口完整 URL，单测里指向 httptest。
	warpZTRegURL = "https://api.devices.cloudflare.com/v0/reg"
	// 服务令牌换 JWT 的 Access 基地址；空 = https://<team>.cloudflareaccess.com，
	// 单测里指向 httptest。
	warpZTAccessBase = ""
	warpZTTeamRe     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	warpZTJWTRe      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
	warpZTClientIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+\.access$`)
)

func validWarpZTTeam(team string) bool {
	return warpZTTeamRe.MatchString(team)
}

// warpZTJWTValid 验 JWT 结构与时效：三段、header 有 alg、payload 是
// JSON 对象；有 exp 才验过期（留 30 秒时钟偏差），无 exp 接受
// （上游形态可能不带，过期与否交给注册接口判）；nbf 若有不能
// 在未来。返回 (结构合法, 已过期)。
func warpZTJWTValid(tok string) (bool, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false, false
	}
	decode := func(seg string) (map[string]any, bool) {
		raw, err := base64.RawURLEncoding.DecodeString(seg)
		if err != nil {
			// 有些来源带填充，再试标准 URL 编码。
			raw, err = base64.URLEncoding.DecodeString(seg)
			if err != nil {
				return nil, false
			}
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, false
		}
		return m, true
	}
	header, ok := decode(parts[0])
	if !ok {
		return false, false
	}
	if alg, _ := header["alg"].(string); alg == "" {
		return false, false
	}
	payload, ok := decode(parts[1])
	if !ok {
		return false, false
	}
	now := time.Now().Unix()
	if rawNbf, present := payload["nbf"]; present {
		nbf, ok := rawNbf.(float64)
		if !ok {
			return false, false
		}
		if int64(nbf) > now+30 {
			return false, false
		}
	}
	if rawExp, present := payload["exp"]; present {
		exp, ok := rawExp.(float64)
		if !ok || exp <= 0 {
			return false, false
		}
		if int64(exp) <= now-30 {
			return true, true
		}
	}
	return true, false
}

// extractWarpZTToken 从粘贴内容提取 JWT：完整成功页 HTML、
// com.cloudflare.warp://...?token=... 链接或裸 JWT 都行。支持一层
// URL 解码（链接被转义过的情况），多 JWT 时取结构合法且未过期的。
func extractWarpZTToken(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", fmt.Errorf("先粘贴登录成功页源码或令牌")
	}
	sources := []string{input}
	if decoded, err := url.QueryUnescape(input); err == nil && decoded != input {
		sources = append(sources, decoded)
	}
	seen := map[string]bool{}
	var candidates []string
	add := func(text string) {
		for _, tok := range warpZTJWTRe.FindAllString(text, -1) {
			if !seen[tok] {
				seen[tok] = true
				candidates = append(candidates, tok)
			}
		}
	}
	// token= 后面的优先（成功页里可能混着别的 JWT）。
	for _, src := range sources {
		if i := strings.Index(src, "token="); i >= 0 {
			add(src[i+len("token="):])
		}
	}
	for _, src := range sources {
		add(src)
	}
	expired := false
	for _, tok := range candidates {
		valid, exp := warpZTJWTValid(tok)
		if valid && !exp {
			return tok, nil
		}
		if valid && exp {
			expired = true
		}
	}
	if expired {
		return "", fmt.Errorf("令牌已过期（60 秒有效），请重新登录团队再粘贴一次")
	}
	if len(candidates) > 0 {
		return "", fmt.Errorf("找到的令牌结构不对或已过期，请重新登录团队粘贴完整成功页源码")
	}
	return "", fmt.Errorf("没找到令牌：请粘贴登录成功页的完整源码（右键查看源代码全选复制），或 com.cloudflare.warp:// 链接")
}

func validWarpZTClientID(id string) bool {
	return len(id) <= 128 && warpZTClientIDRe.MatchString(id)
}

const warpZTSvcDiag = "请检查：服务令牌是否建对、团队和资源 > 设备 > 设备配置文件 > 管理 的「设备注册权限」里是否添加了「操作：服务身份验证」「规则类型：包括」「选择器：服务令牌」的策略（选「允许」不行）、团队名是否正确"

// warpZTFetchJWT 用服务令牌换 enrollment JWT：带 CF-Access-Client-Id/
// Secret 头 GET https://<team>.cloudflareaccess.com/warp，成功时
// Cloudflare 302 跳 com.cloudflare.warp://…?token=JWT（也可能直接回
// 成功页 HTML）。手动跟重定向：相对路径先 ResolveReference 再校验；
// 只允许与初始请求相同 host，跨 host 直接拒绝、绝不把 Secret 带过去。
// Secret 只进请求头，错误信息绝不带 Secret/JWT/上游正文。
func warpZTFetchJWT(ctx context.Context, team, clientID, secret string) (string, error) {
	base := warpZTAccessBase
	if base == "" {
		base = "https://" + team + ".cloudflareaccess.com"
	}
	next, err := url.Parse(base + "/warp")
	if err != nil {
		return "", err
	}
	initialHost := next.Host
	initialScheme := next.Scheme
	client := &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	for hop := 0; hop <= 5; hop++ {
		if next.Host != initialHost || next.Scheme != initialScheme {
			return "", fmt.Errorf("Cloudflare 重定向到了不同地址，已拒绝（服务令牌不会带过去）")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("CF-Access-Client-Id", clientID)
		req.Header.Set("CF-Access-Client-Secret", secret)
		req.Header.Set("User-Agent", "WARP for Linux")
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("连不上 Cloudflare Access：%v", err)
		}
		loc := resp.Header.Get("Location")
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			resp.Body.Close()
			if strings.HasPrefix(loc, "com.cloudflare.warp://") {
				if tok, err := extractWarpZTToken(loc); err == nil {
					return tok, nil
				}
				return "", fmt.Errorf("Cloudflare 跳回的链接里没找到有效令牌（可能已过期）")
			}
			// 相对路径重定向先按当前 URL 解析，再做 host 校验，
			// 这样跳登录页的相对路径也能走到 Service Auth 诊断。
			u, err := next.Parse(loc)
			if err != nil {
				return "", fmt.Errorf("Cloudflare 重定向地址解析不了，已拒绝")
			}
			if u.Host != initialHost || u.Scheme != initialScheme {
				return "", fmt.Errorf("Cloudflare 重定向到了不同地址，已拒绝（服务令牌不会带过去）")
			}
			if strings.Contains(u.Path, "/cdn-cgi/access/login") ||
				strings.Contains(u.Path, "/login") {
				return "", fmt.Errorf("服务令牌没通过，被送去登录页了。%s", warpZTSvcDiag)
			}
			next = u
			continue
		}
		blob, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10+1))
		resp.Body.Close()
		if len(blob) > 256<<10 {
			return "", fmt.Errorf("Cloudflare 回答过大，已拒绝")
		}
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return "", fmt.Errorf("服务令牌被拒绝（HTTP %d）。%s", resp.StatusCode, warpZTSvcDiag)
		case resp.StatusCode == http.StatusNotFound:
			return "", fmt.Errorf("团队或注册地址不存在（HTTP 404），请检查团队名")
		case resp.StatusCode == http.StatusTooManyRequests:
			return "", &warpRateLimited{msg: "Cloudflare 限流了请求（HTTP 429），等一会儿再试"}
		case resp.StatusCode >= 500:
			return "", fmt.Errorf("Cloudflare Access 上游错误（HTTP %d），稍后再试", resp.StatusCode)
		case resp.StatusCode < 200 || resp.StatusCode > 299:
			return "", fmt.Errorf("换令牌失败（HTTP %d）", resp.StatusCode)
		}
		if tok, err := extractWarpZTToken(string(blob)); err == nil {
			return tok, nil
		}
		return "", fmt.Errorf("回答里没找到令牌（可能被送去登录页了）。%s", warpZTSvcDiag)
	}
	return "", fmt.Errorf("重定向次数过多")
}

// warpZTCleanupTarget 从注册 URL 推导注销用的 host/版本
// （默认 api.devices.cloudflare.com + v0；单测指向 httptest 时跟随）。
func warpZTCleanupTarget() (host, version string) {
	u, err := url.Parse(warpZTRegURL)
	if err != nil || u.Host == "" {
		return "api.devices.cloudflare.com", "v0"
	}
	host = u.Scheme + "://" + u.Host
	version = strings.Trim(strings.TrimSuffix(u.Path, "/reg"), "/")
	if version == "" {
		version = "v0"
	}
	// 生产默认地址存裸 host，与普通 WARP 身份口径一致。
	if warpZTRegURL == "https://api.devices.cloudflare.com/v0/reg" {
		host = "api.devices.cloudflare.com"
	}
	return host, version
}

// warpZTRegister 用 enrollment JWT 注册一台 ZeroTrust MASQUE 设备。
// 注册请求不跟随重定向（warpHTTP 已关），JWT 头不外带；回答校验
// 失败时注销刚建设备防孤儿；错误不回显上游正文。
func warpZTRegister(ctx context.Context, team, jwt string) (*warpIdentity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	// 请求形状照 wgcf-teams-go（官方 Linux 客户端同款，设备标识显式 null）。
	body, _ := json.Marshal(map[string]any{
		"type":               "linux",
		"key":                base64.StdEncoding.EncodeToString(pubDER),
		"key_type":           "secp256r1",
		"tunnel_type":        "masque",
		"tos":                time.Now().UTC().Format(time.RFC3339),
		"multi_user_enabled": true,
		"physical_device_id": nil,
		"hardware_id":        nil,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, warpZTRegURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cf-Access-Jwt-Assertion", jwt)
	req.Header.Set("CF-Client-Version", "linux-2026.7.1377.0")
	req.Header.Set("User-Agent", "WARP for Linux")
	resp, err := warpHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连不上 Cloudflare 注册接口：%v", err)
	}
	defer resp.Body.Close()
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &warpRateLimited{msg: "Cloudflare 限流了请求（HTTP 429），等一会儿再试"}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			return nil, &warpHTTPError{status: resp.StatusCode,
				msg: fmt.Sprintf("ZeroTrust 注册被拒绝（HTTP %d），令牌可能已过期（60 秒）或团队不对", resp.StatusCode)}
		case resp.StatusCode >= 500:
			return nil, &warpHTTPError{status: resp.StatusCode,
				msg: fmt.Sprintf("ZeroTrust 注册上游错误（HTTP %d），稍后再试", resp.StatusCode)}
		default:
			return nil, &warpHTTPError{status: resp.StatusCode,
				msg: fmt.Sprintf("ZeroTrust 注册失败（HTTP %d）", resp.StatusCode)}
		}
	}
	// 回答有 result 包裹（wgcf-teams-go 形态）与裸设备对象两种，都认。
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	devBlob := blob
	if json.Unmarshal(blob, &envelope) == nil && len(envelope.Result) > 0 &&
		string(envelope.Result) != "null" {
		devBlob = envelope.Result
	}
	host, version := warpZTCleanupTarget()
	dev, err := warpParseDevice(devBlob)
	if err != nil {
		if dev != nil && dev.ID != "" && dev.Token != "" {
			if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
				return nil, fmt.Errorf("%v（刚建的设备注销也失败，可能留了个孤儿注册）", err)
			}
			return nil, fmt.Errorf("%v（刚建的设备已注销）", err)
		}
		return nil, err
	}
	if verr := validateWarpDevice(dev, false); verr != nil {
		if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
			return nil, fmt.Errorf("%v（刚建的设备注销也失败，可能留了个孤儿注册）", verr)
		}
		return nil, fmt.Errorf("%v（刚建的设备已注销）", verr)
	}
	peerPub, err := warpParsePeerPublicKey(dev.PeerPublicKey)
	if err != nil {
		if cerr := warpCleanupDevice(ctx, host, version, dev.ID, dev.Token); cerr != nil {
			return nil, fmt.Errorf("%v（刚建的设备注销也失败，可能留了个孤儿注册）", err)
		}
		return nil, fmt.Errorf("%v（刚建的设备已注销）", err)
	}
	return &warpIdentity{
		Type:          "masque",
		ZeroTrust:     true,
		Team:          team,
		PrivateKey:    base64.StdEncoding.EncodeToString(privDER),
		PeerPublicKey: peerPub,
		IPv4:          dev.IPv4,
		IPv6:          dev.IPv6,
		Endpoint:      warpZTMasqueEndpoint,
		DeviceID:      dev.ID,
		DeviceToken:   dev.Token,
		APIHost:       host,
		APIVersion:    version,
	}, nil
}

type warpZTReq struct {
	Team           string `json:"team"`
	Token          string `json:"token"`                      // 粘贴内容（HTML/链接/JWT），只用一次不落盘
	ClientID       string `json:"client_id,omitempty"`        // 服务令牌 Client ID（与 Secret 二选一于 Token）
	Secret         string `json:"client_secret,omitempty"`    // 服务令牌 Secret，默认加密保存，绝不明文落盘/回传
	UseSavedSecret bool   `json:"use_saved_secret,omitempty"` // Secret 留空时沿用服务端已保存的密钥
	Name           string `json:"name,omitempty"`
	ReplaceID      string `json:"replace_id,omitempty"` // 重新生成时替换的旧身份 id
}

// handleWarpZeroTrust 注册 ZeroTrust MASQUE 身份；replace_id 非空时
// 替换旧身份（先注册新身份并落盘，成功后才注销旧的），id 与名字保留。
// 模式判定明确：粘贴令牌与服务令牌不能同带；复用已保存 Secret 必须
// 明确 use_saved_secret=true 且团队/Client ID 与保存记录一致。
func handleWarpZeroTrust(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpZTReq
	if !c.decode(&req) {
		return
	}
	warpNoStore(w)
	team := strings.TrimSpace(strings.ToLower(req.Team))
	if !validWarpZTTeam(team) {
		c.fail(http.StatusOK, "团队名格式不对：小写字母、数字和连字符（如 my-team）")
		return
	}
	if err := validWarpNameInput(req.Name); err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	name := sanitizeWarpName(req.Name)
	clientID := strings.TrimSpace(req.ClientID)
	secret := strings.TrimSpace(req.Secret)
	tokenPresent := strings.TrimSpace(req.Token) != ""
	svcMode := clientID != "" || secret != "" || req.UseSavedSecret
	if tokenPresent && svcMode {
		c.fail(http.StatusOK, "粘贴令牌与服务令牌不能同时填，请二选一")
		return
	}
	// 先抢 op 锁再读 saved：与 saved 删除互斥，关掉「注册读了
	// saved、删除删掉、注册成功又把 saved 写回」的复活窗口。
	opKey := warpOpZTGenerate
	if req.ReplaceID != "" {
		opKey = req.ReplaceID
	}
	release, ok := tryWarpOp(opKey)
	if !ok {
		c.fail(http.StatusOK, "%s", warpOpBusyError(opKey))
		return
	}
	defer release()
	releaseZT, ok := tryWarpOp(warpOpZTAny)
	if !ok {
		c.fail(http.StatusOK, "已有 ZeroTrust 注册正在进行，等它完成再试")
		return
	}
	defer releaseZT()
	authMode := "paste"
	var reusedSecretEnc string
	if svcMode {
		authMode = "service-token"
		if req.UseSavedSecret && secret != "" {
			c.fail(http.StatusOK, "已填客户端密钥就不要再勾沿用已保存密钥")
			return
		}
		if req.UseSavedSecret {
			sv, serr := loadWarpZTSavedChecked()
			if serr != nil {
				c.fail(http.StatusOK, "已保存的 ZeroTrust 注册信息读不了：%v，请删除保存后重填", serr)
				return
			}
			if sv == nil || sv.SecretEnc == "" {
				c.fail(http.StatusOK, "没有已保存的客户端密钥，请填写客户端密钥")
				return
			}
			if sv.Team != team {
				c.fail(http.StatusOK, "已保存的服务令牌属于团队「%s」，与本次团队不一致，不复用；请填写本次团队的客户端密钥", sv.Team)
				return
			}
			if clientID != "" && clientID != sv.ClientID {
				c.fail(http.StatusOK, "客户端 ID 与已保存记录不一致，不复用已保存密钥；请填写对应的客户端密钥")
				return
			}
			clientID = sv.ClientID
			plain, err := warpZTOpenSecret(sv.SecretEnc)
			if err != nil {
				c.fail(http.StatusOK, "已保存的客户端密钥解密失败（主密钥换了？），请重新填写客户端密钥")
				return
			}
			secret = plain
			reusedSecretEnc = sv.SecretEnc
		} else if secret == "" {
			c.fail(http.StatusOK, "客户端密钥没填或格式不对：沿用已保存密钥需明确勾选「沿用已保存密钥」")
			return
		}
		if !validWarpZTClientID(clientID) {
			c.fail(http.StatusOK, "客户端 ID 格式不对：应以 .access 结尾")
			return
		}
		if len(secret) > 512 || strings.ContainsAny(secret, " \t\r\n") {
			c.fail(http.StatusOK, "客户端密钥没填或格式不对")
			return
		}
	}
	// 注册前先确认存储可读、旧身份/名字没问题，免得 token 白白过期
	// 或注册完才发现存不下留孤儿。
	warpStoreMu.Lock()
	s, err := loadWarpStoreLocked()
	var old *warpIdentity
	if err == nil && req.ReplaceID != "" {
		if found := warpFindLocked(s, req.ReplaceID); found != nil {
			cp := *found
			old = &cp
		}
	}
	nameTaken := err == nil && req.ReplaceID == "" && name != "" && warpNameTaken(s, name, "")
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	if req.ReplaceID != "" {
		if old == nil {
			c.fail(http.StatusOK, "这个 WARP 节点不在了")
			return
		}
		if !old.ZeroTrust {
			c.fail(http.StatusOK, "只有 ZeroTrust 身份能用这个流程重新生成")
			return
		}
		if old.Team != "" && old.Team != team {
			c.fail(http.StatusOK, "ZeroTrust 重新生成不能换团队（旧身份属于「%s」），要换团队请删掉旧节点再新建", old.Team)
			return
		}
	} else if nameTaken {
		c.fail(http.StatusOK, "已经有叫「%s」的 WARP 节点了，换个名字", name)
		return
	}
	// 整链 90 秒：换 JWT（多跳重定向）+ 注册 + 落盘，慢网络
	// 60 秒容易截断；注销清理走独立 context 可超出此 deadline。
	ctx, cancel := warpWorkCtx(r, 90*time.Second)
	defer cancel()
	var jwt string
	if svcMode {
		jwt, err = warpZTFetchJWT(ctx, team, clientID, secret)
	} else {
		jwt, err = extractWarpZTToken(req.Token)
	}
	if err != nil {
		recordOp("ZeroTrust 注册", team, err)
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	fresh, err := warpZTRegister(ctx, team, jwt)
	jwt = "" // 用完即弃，不落盘不进日志
	if err != nil {
		recordOp("ZeroTrust 注册", team, err)
		msg := err.Error()
		if he, ok := err.(*warpHTTPError); ok &&
			(he.status == http.StatusUnauthorized || he.status == http.StatusForbidden) {
			if svcMode {
				msg += "。" + warpZTSvcDiag
			} else {
				msg += "，请重新登录团队再粘贴一次"
			}
		}
		c.fail(http.StatusOK, "%s", msg)
		return
	}
	fresh.ZTAuth = authMode
	// 先落盘，成功后才注销旧身份：落盘失败时旧身份原样保留。
	var nodes []warpPublic
	endpointNote := ""
	if old != nil {
		fresh.ID = old.ID
		fresh.Name = old.Name
		warpStoreMu.Lock()
		s, err = loadWarpStoreLocked()
		if err == nil {
			n := warpFindLocked(s, old.ID)
			if n == nil {
				err = fmt.Errorf("这个 WARP 节点不在了")
			} else {
				fresh.ID = n.ID
				fresh.Name = n.Name
				fresh.Transport = n.Transport
				if warpEndpointMatchesIdentity(n.Endpoint, true) {
					fresh.Endpoint = n.Endpoint
				} else if n.Endpoint != "" {
					endpointNote = fmt.Sprintf("旧 endpoint %s 与新身份不匹配，已改用默认 endpoint %s",
						n.Endpoint, fresh.Endpoint)
				}
				fresh.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
				*n = *fresh
				err = saveWarpStoreLocked(s)
			}
		}
		if err == nil {
			nodes = warpPublicList(s)
		}
		warpStoreMu.Unlock()
	} else {
		nodes, err = warpSaveNewIdentity(fresh, name, "zerotrust")
	}
	if err != nil {
		recordOp("ZeroTrust 注册", team, err)
		warpDiscardFresh(c, ctx, fresh, err)
		return
	}
	revoked := false
	revokeErr := ""
	revocable := false
	if old != nil {
		revocable = old.revocable()
		revoked, revokeErr = warpRevokeIdentity(ctx, old)
		if revokeErr != "" && old.revocable() {
			recordOp("ZeroTrust 重新生成注销旧身份", old.Name, fmt.Errorf("%s", revokeErr))
		}
	}
	// 注册成功后才加密保存本次输入：seal 失败只报 saved_error，
	// 不阻断已成功的注册。团队归属：保存记录的 team 与凭证必须同源，
	// 粘贴模式换团队时清掉旧团队凭证，绝不把旧 Secret 挂到新 team 下。
	var savedErr error
	if svcMode {
		enc := reusedSecretEnc
		if enc == "" {
			enc, savedErr = warpZTSealSecret(secret)
		}
		if savedErr == nil {
			savedErr = saveWarpZTSaved(&warpZTSaved{
				Team: team, Mode: "service", ClientID: clientID, SecretEnc: enc})
		}
	} else {
		sv := &warpZTSaved{Team: team, Mode: "paste"}
		if prev := loadWarpZTSaved(); prev != nil && prev.Team == team {
			sv.ClientID = prev.ClientID
			sv.SecretEnc = prev.SecretEnc
		}
		savedErr = saveWarpZTSaved(sv)
	}
	secret = ""
	req.Secret = ""
	recordOp("ZeroTrust 注册", fresh.Name+"（"+team+"）", nil)
	resp := map[string]any{"ok": true, "revoked": revoked, "revocable": revocable,
		"node": fresh.public(), "nodes": nodes, "zt_saved": savedErr == nil}
	if revokeErr != "" {
		resp["revoke_error"] = revokeErr
	}
	if savedErr != nil {
		// 只带原始错误，前端统一加「注册信息保存失败」前缀，
		// 避免双层前缀。
		resp["saved_error"] = savedErr.Error()
	}
	if endpointNote != "" {
		resp["endpoint_note"] = endpointNote
	}
	c.ok(resp)
}

// ---- ZeroTrust 注册信息默认保存（加密落盘，可删除） ----
//
// 注册成功后默认把本次输入保存到 warp-nodes.json 同目录的
// warp-zt-saved.json（0600）：team、mode、client_id 明文，client_secret
// 用面板现有的 AES-256-GCM 主密钥加密成 secret_enc 落盘（与 SSH 保存
// 共用 <workdir>/sshhosts.key），绝不明文落盘、绝不回传前端（连末 4 位
// 也不回）。删除接口把整个文件删掉。

const warpZTSavedFile = "warp-zt-saved.json"

var (
	warpZTSavedMu sync.Mutex
	warpZTSealAAD = []byte("fanout-warp-zt-v1")
)

type warpZTSaved struct {
	Team      string `json:"team"`
	Mode      string `json:"mode"`                 // service（服务令牌） / paste（粘贴令牌）
	ClientID  string `json:"client_id,omitempty"`  // 服务令牌 Client ID
	SecretEnc string `json:"secret_enc,omitempty"` // AES-256-GCM 密文（base64）
}

type warpZTSavedView struct {
	Saved       bool   `json:"saved"`
	Team        string `json:"team"`
	Mode        string `json:"mode"`
	ClientID    string `json:"client_id"`
	HasSecret   bool   `json:"has_secret"`
	SecretHint  string `json:"secret_hint"` // 恒为空：不再回显末 4 位
	SecretError string `json:"secret_error,omitempty"`
}

func warpZTSavedPath() string {
	wf := warpFilePath()
	if wf == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(wf), warpZTSavedFile)
}

// warpZTKeyPath 复用面板现有的 AES-256-GCM 主密钥（SSH 保存用的
// <workdir>/sshhosts.key）；单测 layout 没配 FanoutDir 时放 WARP 存储目录。
func warpZTKeyPath() string {
	lp := panelPaths()
	if lp.FanoutDir != "" {
		return filepath.Join(lp.FanoutDir, sshMasterKeyFile)
	}
	wf := warpFilePath()
	if wf != "" {
		return filepath.Join(filepath.Dir(wf), sshMasterKeyFile)
	}
	return ""
}

// warpZTMasterKey 读主密钥；没有就生成。走 ssh.go 的单一函数
// loadOrCreateMasterKey，与 SSH 保存共用同一把锁，防双锁竞态
// 各生成一把互相覆盖。
func warpZTMasterKey() ([]byte, error) {
	p := warpZTKeyPath()
	if p == "" {
		return nil, fmt.Errorf("找不到 ZeroTrust 保存密钥路径")
	}
	return loadOrCreateMasterKey(p)
}

// sealSecret 用 AES-256-GCM 加密一段明文，返回 base64(nonce||密文)。
func sealSecret(key, aad []byte, plain string) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("主密钥长度不对")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(plain), aad)), nil
}

// openSecret 解密 sealSecret 的结果。
func openSecret(key, aad []byte, enc string) (string, error) {
	if len(key) != 32 {
		return "", fmt.Errorf("主密钥长度不对")
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("密文损坏")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < g.NonceSize() {
		return "", fmt.Errorf("密文损坏")
	}
	out, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], aad)
	if err != nil {
		return "", fmt.Errorf("解密失败（主密钥换了？）")
	}
	return string(out), nil
}

func warpZTSealSecret(plain string) (string, error) {
	key, err := warpZTMasterKey()
	if err != nil {
		return "", err
	}
	return sealSecret(key, warpZTSealAAD, plain)
}

func warpZTOpenSecret(enc string) (string, error) {
	key, err := warpZTMasterKey()
	if err != nil {
		return "", err
	}
	return openSecret(key, warpZTSealAAD, enc)
}

// loadWarpZTSavedLocked 读已保存的 ZeroTrust 注册信息。
// 文件不存在返回 (nil, nil)；读/解析失败返回错误，调用方不能
// 当成「没保存过」去覆盖或误报没填。调用方须持 warpZTSavedMu。
func loadWarpZTSavedLocked() (*warpZTSaved, error) {
	p := warpZTSavedPath()
	if p == "" {
		return nil, fmt.Errorf("找不到 ZeroTrust 保存路径")
	}
	blob, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if st, serr := os.Stat(p); serr == nil && st.Mode().Perm()&0077 != 0 {
		_ = os.Chmod(p, 0600)
	}
	var sv warpZTSaved
	if err := json.Unmarshal(blob, &sv); err != nil {
		return nil, fmt.Errorf("保存文件损坏：%v", err)
	}
	if strings.TrimSpace(sv.Team) == "" && sv.Mode == "" && sv.ClientID == "" && sv.SecretEnc == "" {
		return nil, nil
	}
	return &sv, nil
}

func loadWarpZTSavedChecked() (*warpZTSaved, error) {
	warpZTSavedMu.Lock()
	defer warpZTSavedMu.Unlock()
	return loadWarpZTSavedLocked()
}

// loadWarpZTSaved 宽容版：读不了当没保存（只用于提示类场景）。
func loadWarpZTSaved() *warpZTSaved {
	sv, _ := loadWarpZTSavedChecked()
	return sv
}

func saveWarpZTSaved(s *warpZTSaved) error {
	p := warpZTSavedPath()
	if p == "" {
		return fmt.Errorf("找不到 ZeroTrust 保存路径")
	}
	blob, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	warpZTSavedMu.Lock()
	defer warpZTSavedMu.Unlock()
	return writeFileAtomicTmpPrefix(p, append(blob, '\n'), 0600, ".warp-tmp-*")
}

func deleteWarpZTSaved() error {
	p := warpZTSavedPath()
	if p == "" {
		return fmt.Errorf("找不到 ZeroTrust 保存路径")
	}
	warpZTSavedMu.Lock()
	defer warpZTSavedMu.Unlock()
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// handleWarpZTSaved 读取 / 删除已保存的 ZeroTrust 注册信息。
// GET 返回 {saved, team, mode, client_id, has_secret}（secret_hint 恒空）；
// DELETE（或 POST /api/warp/zerotrust/saved/delete）彻底删除保存文件。
// 鉴权与同源/CSRF 由 auth.Wrap 统一处理，绝不返回 client_secret 明文。
func handleWarpZTSaved(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	switch r.Method {
	case http.MethodGet:
		sv, serr := loadWarpZTSavedChecked()
		if serr != nil {
			c.ok(warpZTSavedView{SecretError: "已保存的注册信息读不了：" + serr.Error()})
			return
		}
		if sv == nil {
			c.ok(warpZTSavedView{})
			return
		}
		// 只回 has_secret，不回显 Secret 末 4 位。
		view := warpZTSavedView{Saved: true, Team: sv.Team, Mode: sv.Mode, ClientID: sv.ClientID}
		if sv.SecretEnc != "" {
			if plain, err := warpZTOpenSecret(sv.SecretEnc); err == nil && plain != "" {
				view.HasSecret = true
			} else {
				view.SecretError = "已保存的客户端密钥解密失败（主密钥换了？），请重新填写"
			}
		}
		c.ok(view)
	case http.MethodDelete:
		release, ok := tryWarpOp(warpOpZTAny)
		if !ok {
			c.fail(http.StatusOK, "ZeroTrust 注册正在进行，等它完成再删除保存")
			return
		}
		defer release()
		if err := deleteWarpZTSaved(); err != nil {
			c.fail(http.StatusOK, "删除失败：%v", err)
			return
		}
		c.ok(map[string]any{"ok": true})
	case http.MethodPost:
		// 只认 POST /api/warp/zerotrust/saved/delete；普通 POST /saved 返回 405。
		if !strings.HasSuffix(r.URL.Path, "/delete") {
			w.Header().Set("Allow", "GET, DELETE")
			c.fail(http.StatusMethodNotAllowed, "只支持 GET 或 DELETE")
			return
		}
		release, ok := tryWarpOp(warpOpZTAny)
		if !ok {
			c.fail(http.StatusOK, "ZeroTrust 注册正在进行，等它完成再删除保存")
			return
		}
		defer release()
		if err := deleteWarpZTSaved(); err != nil {
			c.fail(http.StatusOK, "删除失败：%v", err)
			return
		}
		c.ok(map[string]any{"ok": true})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		c.fail(http.StatusMethodNotAllowed, "只支持 GET 或 DELETE")
	}
}
