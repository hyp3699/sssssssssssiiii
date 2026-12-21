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

// extractWarpZTToken 从粘贴内容提取 JWT：完整成功页 HTML、
// com.cloudflare.warp://...?token=... 链接或裸 JWT 都行。
func extractWarpZTToken(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", fmt.Errorf("先粘贴登录成功页源码或令牌")
	}
	if i := strings.Index(input, "token="); i >= 0 {
		rest := input[i+len("token="):]
		if tok := warpZTJWTRe.FindString(rest); tok != "" {
			return tok, nil
		}
	}
	if tok := warpZTJWTRe.FindString(input); tok != "" {
		return tok, nil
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
// 成功页 HTML）。手动跟重定向：只允许 cloudflareaccess.com 域内或
// com.cloudflare.warp scheme，防 SSRF；跳登录页说明令牌/策略不对。
// Secret 只进请求头，错误信息绝不带 Secret/JWT。
func warpZTFetchJWT(ctx context.Context, team, clientID, secret string) (string, error) {
	base := warpZTAccessBase
	if base == "" {
		base = "https://" + team + ".cloudflareaccess.com"
	}
	next := base + "/warp"
	client := &http.Client{Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	for hop := 0; hop <= 5; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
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
				return "", fmt.Errorf("Cloudflare 跳回的链接里没找到令牌")
			}
			u, err := url.Parse(loc)
			if err != nil || (warpZTAccessBase == "" &&
				(u.Scheme != "https" ||
					(u.Host != team+".cloudflareaccess.com" &&
						!strings.HasSuffix(u.Host, ".cloudflareaccess.com")))) {
				return "", fmt.Errorf("Cloudflare 重定向到了意外地址，已拒绝")
			}
			if strings.Contains(u.Path, "/cdn-cgi/access/login") ||
				strings.Contains(u.Path, "/login") {
				return "", fmt.Errorf("服务令牌没通过，被送去登录页了。%s", warpZTSvcDiag)
			}
			next = u.String()
			continue
		}
		blob, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10+1))
		resp.Body.Close()
		if len(blob) > 256<<10 {
			return "", fmt.Errorf("Cloudflare 回答过大，已拒绝")
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", fmt.Errorf("服务令牌被拒绝（HTTP %d）。%s", resp.StatusCode, warpZTSvcDiag)
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return "", fmt.Errorf("换令牌失败（HTTP %d）。%s", resp.StatusCode, warpZTSvcDiag)
		}
		if tok, err := extractWarpZTToken(string(blob)); err == nil {
			return tok, nil
		}
		return "", fmt.Errorf("回答里没找到令牌（可能被送去登录页了）。%s", warpZTSvcDiag)
	}
	return "", fmt.Errorf("重定向次数过多。%s", warpZTSvcDiag)
}

// warpZTRegister 用 enrollment JWT 注册一台 ZeroTrust MASQUE 设备。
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
		// 错误回答里不含 JWT 本身；仍只回状态码与截断正文。
		return nil, fmt.Errorf("ZeroTrust 注册失败（HTTP %d），令牌可能已过期（60 秒）或团队不对，请重新登录再粘贴一次：%s",
			resp.StatusCode, trimOut(string(blob)))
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
	dev, err := warpParseDevice(devBlob)
	if err != nil {
		return nil, err
	}
	peerPub, err := warpParsePeerPublicKey(dev.PeerPublicKey)
	if err != nil {
		return nil, err
	}
	if dev.IPv4 == "" {
		return nil, fmt.Errorf("ZeroTrust 注册回答里没有内网地址")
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
		APIHost:       "api.devices.cloudflare.com",
		APIVersion:    "v0",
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
// 替换旧身份（先注销旧的，失败不阻断），id 与名字保留。
func handleWarpZeroTrust(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req warpZTReq
	if !c.decode(&req) {
		return
	}
	team := strings.TrimSpace(strings.ToLower(req.Team))
	if !validWarpZTTeam(team) {
		c.fail(http.StatusOK, "团队名格式不对：小写字母、数字和连字符（如 my-team）")
		return
	}
	clientID := strings.TrimSpace(req.ClientID)
	svcMode := clientID != "" || req.Secret != "" || req.UseSavedSecret
	authMode := "paste"
	var secret string
	var newSecretEnc, reusedSecretEnc string
	if svcMode {
		authMode = "service-token"
		if clientID == "" && req.UseSavedSecret {
			if sv := loadWarpZTSaved(); sv != nil {
				clientID = sv.ClientID
			}
		}
		if !validWarpZTClientID(clientID) {
			c.fail(http.StatusOK, "客户端 ID 格式不对：应以 .access 结尾")
			return
		}
		secret = req.Secret
		if secret == "" {
			// Secret 留空：沿用服务端已保存的密钥（team 与 client_id 必须对得上）。
			if sv := loadWarpZTSaved(); sv != nil && sv.SecretEnc != "" &&
				sv.ClientID == clientID && (sv.Team == "" || sv.Team == team) {
				if plain, err := warpZTOpenSecret(sv.SecretEnc); err == nil {
					secret = plain
					reusedSecretEnc = sv.SecretEnc
				}
			}
			if secret == "" {
				c.fail(http.StatusOK, "客户端密钥没填或格式不对")
				return
			}
		} else if len(secret) > 512 || strings.ContainsAny(secret, " \t\r\n") {
			c.fail(http.StatusOK, "客户端密钥没填或格式不对")
			return
		}
		if reusedSecretEnc == "" {
			enc, err := warpZTSealSecret(secret)
			if err != nil {
				c.fail(http.StatusOK, "加密保存客户端密钥失败：%v", err)
				return
			}
			newSecretEnc = enc
		}
	}
	// 替换模式先确认旧身份存在且是 ZeroTrust，免得 token 白白过期。
	var old *warpIdentity
	if req.ReplaceID != "" {
		warpStoreMu.Lock()
		s := loadWarpStoreLocked()
		if found := warpFindLocked(s, req.ReplaceID); found != nil {
			cp := *found
			old = &cp
		}
		warpStoreMu.Unlock()
		if old == nil {
			c.fail(http.StatusOK, "这个 WARP 节点不在了")
			return
		}
		if !old.ZeroTrust {
			c.fail(http.StatusOK, "只有 ZeroTrust 身份能用这个流程重新生成")
			return
		}
	}
	var jwt string
	var err error
	if svcMode {
		jwt, err = warpZTFetchJWT(r.Context(), team, clientID, secret)
		secret = ""     // 用完即弃，不落盘不进日志（需要保存的是密文）
		req.Secret = "" // 同上
	} else {
		jwt, err = extractWarpZTToken(req.Token)
	}
	if err != nil {
		recordOp("ZeroTrust 注册", team, err)
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	fresh, err := warpZTRegister(r.Context(), team, jwt)
	jwt = "" // 用完即弃，不落盘不进日志
	if err == nil {
		fresh.ZTAuth = authMode
	}
	if err != nil {
		recordOp("ZeroTrust 注册", team, err)
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	revoked := false
	revokeErr := ""
	if old != nil && old.revocable() {
		if err := warpRevoke(r.Context(), old); err != nil {
			revokeErr = err.Error()
			recordOp("ZeroTrust 重新生成注销旧身份", old.Name, err)
		} else {
			revoked = true
		}
	}
	warpStoreMu.Lock()
	s := loadWarpStoreLocked()
	if old != nil {
		n := warpFindLocked(s, old.ID)
		if n == nil {
			warpStoreMu.Unlock()
			c.fail(http.StatusOK, "这个 WARP 节点不在了")
			return
		}
		fresh.ID = n.ID
		fresh.Name = n.Name
		fresh.Transport = n.Transport
		if n.Endpoint != "" {
			fresh.Endpoint = n.Endpoint
		}
		fresh.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
		*n = *fresh
	} else {
		if name := sanitizeWarpName(req.Name); name != "" {
			fresh.Name = name
		} else {
			fresh.Name = warpNextName(s, "zerotrust")
		}
		uid, err := warpUUID()
		if err != nil {
			warpStoreMu.Unlock()
			c.fail(http.StatusOK, "生成 id 失败：%v", err)
			return
		}
		fresh.ID = uid
		fresh.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
		s.Nodes = append(s.Nodes, fresh)
	}
	err = saveWarpStoreLocked(s)
	warpStoreMu.Unlock()
	if err != nil {
		c.fail(http.StatusOK, "保存失败：%v", err)
		return
	}
	// 默认自动保存本次注册输入：服务令牌模式保存加密后的密钥；粘贴令牌
	// 模式只更新 team/mode，保留此前存过的 client_id/secret_enc 免得切模式误丢。
	var savedErr error
	if svcMode {
		sv := &warpZTSaved{Team: team, Mode: "service", ClientID: clientID, SecretEnc: newSecretEnc}
		if reusedSecretEnc != "" {
			sv.SecretEnc = reusedSecretEnc
		}
		savedErr = saveWarpZTSaved(sv)
	} else {
		sv := &warpZTSaved{Team: team, Mode: "paste"}
		if prev := loadWarpZTSaved(); prev != nil {
			sv.ClientID = prev.ClientID
			sv.SecretEnc = prev.SecretEnc
		}
		savedErr = saveWarpZTSaved(sv)
	}
	recordOp("ZeroTrust 注册", fresh.Name+"（"+team+"）", nil)
	resp := map[string]any{"ok": true, "revoked": revoked,
		"node": fresh.public(), "nodes": warpList(), "zt_saved": savedErr == nil}
	if revokeErr != "" {
		resp["revoke_error"] = revokeErr
	}
	if savedErr != nil {
		resp["saved_error"] = savedErr.Error()
	}
	c.ok(resp)
}

// ---- ZeroTrust 注册信息默认保存（加密落盘，可删除） ----
//
// 注册成功后默认把本次输入保存到 warp-nodes.json 同目录的
// warp-zt-saved.json（0600）：team、mode、client_id 明文，client_secret
// 用面板现有的 AES-256-GCM 主密钥加密成 secret_enc 落盘（与 SSH 保存
// 共用 <workdir>/sshhosts.key），绝不明文落盘、绝不回传前端，只给
// ****xxxx 掩码。删除接口把整个文件删掉。

const warpZTSavedFile = "warp-zt-saved.json"

var (
	warpZTSavedMu sync.Mutex
	warpZTKeyMu   sync.Mutex
	warpZTSealAAD = []byte("fanout-warp-zt-v1")
)

type warpZTSaved struct {
	Team      string `json:"team"`
	Mode      string `json:"mode"`                 // service（服务令牌） / paste（粘贴令牌）
	ClientID  string `json:"client_id,omitempty"`  // 服务令牌 Client ID
	SecretEnc string `json:"secret_enc,omitempty"` // AES-256-GCM 密文（base64）
}

type warpZTSavedView struct {
	Saved      bool   `json:"saved"`
	Team       string `json:"team"`
	Mode       string `json:"mode"`
	ClientID   string `json:"client_id"`
	HasSecret  bool   `json:"has_secret"`
	SecretHint string `json:"secret_hint"`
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

// warpZTMasterKey 读主密钥；没有就生成 32 字节随机密钥（0600）。
func warpZTMasterKey() ([]byte, error) {
	p := warpZTKeyPath()
	if p == "" {
		return nil, fmt.Errorf("找不到 ZeroTrust 保存密钥路径")
	}
	warpZTKeyMu.Lock()
	defer warpZTKeyMu.Unlock()
	if b, err := os.ReadFile(p); err == nil {
		if len(b) != 32 {
			return nil, fmt.Errorf("主密钥文件损坏（长度不对）")
		}
		return b, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(p, k, 0600); err != nil {
		return nil, err
	}
	return k, nil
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

// loadWarpZTSavedLocked 读已保存的 ZeroTrust 注册信息；没有/损坏返回 nil。
// 调用方须已持有 warpZTSavedMu。
func loadWarpZTSavedLocked() *warpZTSaved {
	p := warpZTSavedPath()
	if p == "" {
		return nil
	}
	blob, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var s warpZTSaved
	if err := json.Unmarshal(blob, &s); err != nil {
		return nil
	}
	if strings.TrimSpace(s.Team) == "" && s.Mode == "" && s.ClientID == "" && s.SecretEnc == "" {
		return nil
	}
	return &s
}

func loadWarpZTSaved() *warpZTSaved {
	warpZTSavedMu.Lock()
	defer warpZTSavedMu.Unlock()
	return loadWarpZTSavedLocked()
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
	return writeFileAtomic(p, append(blob, '\n'), 0600)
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

// maskSecretHint 只给末 4 位掩码（如 ****abcd），不泄漏前缀与长度。
func maskSecretHint(secret string) string {
	if len(secret) <= 4 {
		return "****"
	}
	return "****" + secret[len(secret)-4:]
}

// handleWarpZTSaved 读取 / 删除已保存的 ZeroTrust 注册信息。
// GET 返回 {saved, team, mode, client_id, has_secret, secret_hint}；
// DELETE（或 POST /api/warp/zerotrust/saved/delete）彻底删除保存文件。
// 鉴权与同源/CSRF 由 auth.Wrap 统一处理，绝不返回 client_secret 明文。
func handleWarpZTSaved(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	switch r.Method {
	case http.MethodGet:
		sv := loadWarpZTSaved()
		if sv == nil {
			c.ok(warpZTSavedView{})
			return
		}
		view := warpZTSavedView{Saved: true, Team: sv.Team, Mode: sv.Mode, ClientID: sv.ClientID}
		if sv.SecretEnc != "" {
			if plain, err := warpZTOpenSecret(sv.SecretEnc); err == nil && plain != "" {
				view.HasSecret = true
				view.SecretHint = maskSecretHint(plain)
			}
		}
		c.ok(view)
	case http.MethodDelete:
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
