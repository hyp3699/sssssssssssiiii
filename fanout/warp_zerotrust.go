package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ZeroTrust MASQUE 注册（v1.7.79）：用户在
// https://<team>.cloudflareaccess.com/warp 登录团队，成功页源码里有
// enrollment token（JWT，60 秒过期），粘贴回面板提取 token，用它向
// Cloudflare 客户端注册 API 注册一台 MASQUE 设备。流程对照参考实现
// PeronGH/wgcf-teams-go 的 -m 模式（单步 POST
// api.devices.cloudflare.com/v0/reg，Cf-Access-Jwt-Assertion 头，
// P-256 密钥 key_type secp256r1 / tunnel_type masque）与
// Diniboy1123/usque 的 register --jwt。用户粘贴的 JWT 只用一次，
// 绝不落盘、不进日志、不回显；device token 按现有规则存 0600。

var (
	// 注册接口完整 URL，单测里指向 httptest。
	warpZTRegURL = "https://api.devices.cloudflare.com/v0/reg"
	warpZTTeamRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	warpZTJWTRe  = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)
)

func validWarpZTTeam(team string) bool {
	return warpZTTeamRe.MatchString(team)
}

// extractWarpZTToken 从粘贴内容提取 JWT：完整成功页 HTML、
// com.cloudflare.warp://...?token=... 链接或裸 JWT 都行。
func extractWarpZTToken(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", fmt.Errorf("先粘贴登录成功页源码或 token")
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
	return "", fmt.Errorf("没找到 token：请粘贴登录成功页的完整源码（右键查看源代码全选复制），或 com.cloudflare.warp:// 链接")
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
		return nil, fmt.Errorf("ZeroTrust 注册失败（HTTP %d），token 可能已过期（60 秒）或团队不对，请重新登录再粘贴一次：%s",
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
	Team      string `json:"team"`
	Token     string `json:"token"` // 粘贴内容（HTML/链接/JWT），只用一次不落盘
	Name      string `json:"name,omitempty"`
	ReplaceID string `json:"replace_id,omitempty"` // 重新生成时替换的旧身份 id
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
	jwt, err := extractWarpZTToken(req.Token)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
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
	fresh, err := warpZTRegister(r.Context(), team, jwt)
	jwt = "" // 用完即弃，不落盘不进日志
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
	recordOp("ZeroTrust 注册", fresh.Name+"（"+team+"）", nil)
	resp := map[string]any{"ok": true, "revoked": revoked,
		"node": fresh.public(), "nodes": warpList()}
	if revokeErr != "" {
		resp["revoke_error"] = revokeErr
	}
	c.ok(resp)
}
