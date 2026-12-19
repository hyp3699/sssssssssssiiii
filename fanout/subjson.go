package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
)

// sing-box JSON 订阅（v1.5.24）：ShadowTLS 节点只能走这个订阅。
//
// 单条 shadowtls:// 链接表达不了一条 SS 出站 + 一条 ShadowTLS 出站
// （SS 出站 detour 到 ShadowTLS 出站）；Throne 官方文档说订阅支持
// “sing-box JSON：完整配置或 outbounds 数组”，每条 outbound 导入为
// 一个 profile，detour 是 outbound 自身字段所以保留。面板按这个格式
// 下发：顶层就是 outbounds 数组，每节点两条（SS 在前、ShadowTLS 在后）。
//
// 只认 sing-box JSON 的客户端能用：Throne（走订阅）、sing-box 客户端
// （把数组放进自己的配置里当 outbounds 用）；只认单条 shadowtls://
// 链接的客户端不能用——那种链接连上也走不通（没有内层 SS 携带目标地址）。
//  plain 文本订阅（base64 链接列表）里的 shadowtls:// 行保留原样，
// JSON 订阅是新增的第二条订阅，不是替换。
//
// 安全：路由只在 auth.Wrap 里对本机 loopback 放行（见 auth.go），
// 面板只听 127.0.0.1，外网打不到面板端口；唯一入口是订阅站 nginx 上
// 的随机路径 <subPath>-json（见 writeNginxUserConf），与现有 base64
// 订阅同一套“随机路径即密钥”的模型。
// S3：光这些不够——本机代理流量也能直接打到面板端口。
// handleSubJSON 额外校验每用户随机令牌 X-Fanout-Sub-Token
// （nginx 转发时带上，见 writeNginxUserConf），对不上就 403。

// handleSubJSON 处理 GET /sub-json/<用户名>，返回该用户全部
// ShadowTLS 节点的出站数组；一个 ShadowTLS 节点都没有返回 []。
func handleSubJSON(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/sub-json/"), "/")
	if !validUserName(name) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "用户名无效"})
		return
	}
	lp := panelPaths()
	if !pathExists(filepath.Join(lp.URLDir, name, name+"-uuid")) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "没有用户 " + name})
		return
	}
	// S3：只认 loopback 不够——本机任何进程（包括走代理上来的用户流量）
	// 都能直接打到面板端口。nginx 转发时带每用户随机令牌
	// X-Fanout-Sub-Token，对不上就 403。
	// 令牌文件不存在是 v1.5.40 之前的老用户，先放行；
	// 启动迁移（ensureSubTokenHeaders）会补令牌，之后按令牌校验。
	if !subTokenValid(name, r.Header.Get("X-Fanout-Sub-Token")) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "订阅令牌不对"})
		return
	}
	out := []map[string]any{}
	if userExpiredNow(name) {
		// 已过期：JSON 订阅不下发节点（入站凭据也已被对账摘掉，双保险）
	} else if mgr := xusers; mgr != nil && isXUserDir(name) {
		// 跨 VPS 用户：各台（本机与子机）的 ShadowTLS 出站，子机经 mTLS 实时取、离线用缓存
		if got, ok := mgr.subJSON(name); ok {
			out = got
		}
	} else {
		nodes, _ := listNodes()
		for _, n := range nodes {
			switch n.Protocol {
			case "shadowtls":
				out = append(out, shadowtlsOutboundsForUser(n, name)...)
			case "wireguard":
				if ep := wgEndpointOutbound(n, name); ep != nil {
					out = append(out, ep)
				}
			}
		}
	}
	blob, err := json.Marshal(out)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "生成订阅失败"})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(blob)
}

// userSubJSONURL 由普通订阅地址推出 JSON 订阅地址（路径后加 -json）。
func userSubJSONURL(name string) string {
	u := userSubURL(name)
	if u == "" {
		return ""
	}
	return u + "-json"
}
