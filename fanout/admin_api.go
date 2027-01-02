package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// 新增的网页面板接口（入站 / 用户 / Nginx / 证书 / 系统）共用的小工具。
// 所有路由都挂在 auth.Wrap 与 StripBasePath 之后，鉴权走原有会话。

const maxJSONBody = 2 << 20 // 2MB，配置文本再大也没这么大

// apiCtx 是一次请求的上下文，出错时统一返回 {"error": "..."}。
type apiCtx struct {
	w http.ResponseWriter
	r *http.Request
}

func newAPICtx(w http.ResponseWriter, r *http.Request) *apiCtx { return &apiCtx{w: w, r: r} }

func (c *apiCtx) fail(code int, format string, args ...any) {
	writeJSON(c.w, code, map[string]any{"error": fmt.Sprintf(format, args...)})
}

// failNode 与 fail 同款，但入站文件不存在时多带一个 gone 标记：
// 前端看到就关掉旧弹窗、刷新节点列表、告诉用户该入站已不存在，
// 而不是留着旧弹窗继续对一个已删的文件发操作（v1.5.29）。
func (c *apiCtx) failNode(err error) {
	m := map[string]any{"error": safeErrText(err.Error())}
	if isNodeGoneErr(err) {
		m["gone"] = true
	}
	writeJSON(c.w, http.StatusOK, m)
}

func (c *apiCtx) ok(v any) {
	if v == nil {
		v = map[string]any{"ok": true}
	}
	writeJSON(c.w, http.StatusOK, v)
}

// decode 读请求体里的 JSON。
func (c *apiCtx) decode(v any) bool {
	if c.r.Body == nil {
		c.fail(http.StatusBadRequest, "缺少请求内容")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(c.w, c.r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		c.fail(http.StatusBadRequest, "请求格式不对：%v", err)
		return false
	}
	return true
}

// needMethod 只接受 GET 或 POST。
func (c *apiCtx) needMethod(method string) bool {
	if c.r.Method != method {
		c.w.Header().Set("Allow", method)
		c.fail(http.StatusMethodNotAllowed, "只支持 %s", method)
		return false
	}
	return true
}

// ---- 操作日志 ----

// opEntry 是一次网页操作的记录，界面底部可以展开看。
type opEntry struct {
	Time   string `json:"time"`
	Action string `json:"action"`
	Detail string `json:"detail"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

var (
	opMu    sync.Mutex
	opRing  []opEntry
	opLimit = 200
)

// recordOp 记一条操作日志。detail 里绝不能放密码 / Token 原文。
func recordOp(action, detail string, err error) {
	e := opEntry{Time: time.Now().Format("01-02 15:04:05"), Action: action, Detail: detail, OK: err == nil}
	if err != nil {
		e.Error = err.Error()
	}
	opMu.Lock()
	opRing = append(opRing, e)
	if len(opRing) > opLimit {
		opRing = opRing[len(opRing)-opLimit:]
	}
	opMu.Unlock()
}

func recentOps() []opEntry {
	opMu.Lock()
	defer opMu.Unlock()
	out := make([]opEntry, len(opRing))
	copy(out, opRing)
	// 新的在前
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// opsSince 只取某个时间点之后的（界面轮询用）。
func opsSince(since string) []opEntry {
	all := recentOps()
	if since == "" {
		return all
	}
	var out []opEntry
	for _, e := range all {
		if e.Time > since {
			out = append(out, e)
		}
	}
	return out
}

// ---- 路由注册 ----

// registerAdminAPI 把新增面板的接口挂到 mux 上。
// 路径统一用 /api/ 前缀，跟原有接口一样走登录中间件。
func registerAdminAPI(mux *http.ServeMux) {
	// 入站
	// 面板先刷新、服务器再重载 sing-box（v1.8.7，见 reload_defer.go）
	mux.HandleFunc("/api/singbox/reload-ack", handleSingboxReloadAck)
	mux.HandleFunc("/api/singbox/reload-status", handleSingboxReloadStatus)
	mux.HandleFunc("/api/nodes", handleNodes)
	mux.HandleFunc("/api/nodes/create", handleNodeCreate)
	mux.HandleFunc("/api/nodes/detail", handleNodeDetail)
	mux.HandleFunc("/api/nodes/reality-keypair", handleNodeRealityKeypair)
	mux.HandleFunc("/api/nodes/config", handleNodeConfig)
	mux.HandleFunc("/api/nodes/delete", handleNodeDelete)
	mux.HandleFunc("/api/nodes/port", handleNodePort)
	mux.HandleFunc("/api/nodes/cred", handleNodeCred)
	mux.HandleFunc("/api/nodes/reality", handleNodeReality)
	mux.HandleFunc("/api/nodes/hy2", handleNodeHy2)
	mux.HandleFunc("/api/nodes/options", handleNodeOptions)
	mux.HandleFunc("/api/nodes/ip-limit", apiNodeIPLimit)
	mux.HandleFunc("/api/nodes/provinces", apiNodeProvinces)
	mux.HandleFunc("/api/nodes/provinces/refresh", apiNodeProvincesRefresh)
	mux.HandleFunc("/api/nodes/provinces/settings", apiNodeProvinceSettings)
	// 连接日志（节点 / 已放行端口，各 1 MiB 上限，见 connlog.go）
	mux.HandleFunc("/api/connlog", apiConnLog)
	mux.HandleFunc("/api/connlog/toggle", apiConnLogToggle)
	mux.HandleFunc("/api/connlog/clear", apiConnLogClear)
	mux.HandleFunc("/api/connlog/summary", apiConnLogSummary)
	mux.HandleFunc("/api/nodes/cdn", handleNodeCDN)
	mux.HandleFunc("/api/nodes/tunnel", handleNodeTunnel)
	mux.HandleFunc("/api/nodes/enc", handleNodeEnc)
	mux.HandleFunc("/api/nodes/cert-options", handleNodeCertOptions)
	mux.HandleFunc("/api/nodes/cert", handleNodeCert)
	// cf隧道
	mux.HandleFunc("/api/quick", handleQuickList)
	mux.HandleFunc("/api/quick/action", handleQuickAction)
	mux.HandleFunc("/api/quick/diag", handleQuickDiag)
	mux.HandleFunc("/api/quick/log", handleQuickLog)
	mux.HandleFunc("/api/quick/watchdog-log", handleQuickWatchdogLog)
	// 订阅用户
	mux.HandleFunc("/api/subs", handleSubs)
	mux.HandleFunc("/api/subs/add", handleSubAdd)
	mux.HandleFunc("/api/subs/delete", handleSubDelete)
	mux.HandleFunc("/api/subs/rebuild", handleSubRebuild)
	mux.HandleFunc("/api/subs/autojoin", handleSubAutoJoin)
	// Nginx
	mux.HandleFunc("/api/nginx/status", handleNginxStatus)
	mux.HandleFunc("/api/nginx/sites", handleNginxSites)
	mux.HandleFunc("/api/nginx/site", handleNginxSite)
	mux.HandleFunc("/api/nginx/subsite", handleNginxSubSite)
	mux.HandleFunc("/api/nginx/save", handleNginxSave)
	mux.HandleFunc("/api/nginx/delete", handleNginxDelete)
	mux.HandleFunc("/api/nginx/proxy", handleNginxProxy)
	mux.HandleFunc("/api/nginx/service", handleNginxService)
	mux.HandleFunc("/api/nginx/logs", handleNginxLogs)
	// 证书与 Cloudflare
	mux.HandleFunc("/api/certs", handleCerts)
	mux.HandleFunc("/api/certs/issue", handleCertIssue)
	mux.HandleFunc("/api/certs/delete", handleCertDelete)
	mux.HandleFunc("/api/certs/renew", handleCertRenew)
	mux.HandleFunc("/api/certs/renew-log", handleCertRenewLog)
	mux.HandleFunc("/api/certs/auto-renew", handleCertAutoRenew)
	mux.HandleFunc("/api/cf", handleCFStatus)
	mux.HandleFunc("/api/cf/cred", handleCFCred)
	mux.HandleFunc("/api/cf/creds", handleCFCreds)
	mux.HandleFunc("/api/cf/zones", handleCFZonesOnce)
	// v1.5.33：顶部 CF 按钮的管理弹窗（脚本 manage_cf 的面板版）。
	mux.HandleFunc("/api/cf/manage/tunnels", handleCFManageTunnels)
	mux.HandleFunc("/api/cf/manage/tunnel-create", handleCFManageTunnelCreate)
	mux.HandleFunc("/api/cf/manage/tunnel-ingress", handleCFManageTunnelIngress)
	mux.HandleFunc("/api/cf/manage/tunnel-route", handleCFManageTunnelRoute)
	mux.HandleFunc("/api/cf/manage/tunnel-route-delete", handleCFManageTunnelRouteDelete)
	mux.HandleFunc("/api/cf/manage/tunnel-delete", handleCFManageTunnelDelete)
	mux.HandleFunc("/api/cf/manage/dns-list", handleCFManageDNSList)
	mux.HandleFunc("/api/cf/manage/dns-add", handleCFManageDNSAdd)
	mux.HandleFunc("/api/cf/manage/dns-update", handleCFManageDNSUpdate)
	mux.HandleFunc("/api/cf/manage/dns-delete", handleCFManageDNSDelete)
	mux.HandleFunc("/api/cf/manage/zone-ssl", handleCFManageZoneSSL)
	mux.HandleFunc("/api/cf/manage/zone-ssl-set", handleCFManageZoneSSLSet)
	mux.HandleFunc("/api/cf/manage/origin-list", handleCFManageOriginList)
	mux.HandleFunc("/api/cf/manage/origin-list-all", handleCFManageOriginListAll)
	mux.HandleFunc("/api/cf/manage/origin-add", handleCFManageOriginAdd)
	mux.HandleFunc("/api/cf/manage/origin-update", handleCFManageOriginUpdate)
	mux.HandleFunc("/api/cf/manage/origin-delete", handleCFManageOriginDelete)
	mux.HandleFunc("/api/cf/manage/server-ip", handleCFManageServerIP)
	// WARP 节点生成（Throne 式，流量不经过服务器）
	mux.HandleFunc("/api/warp", handleWarpList)
	mux.HandleFunc("/api/warp/generate", handleWarpGenerate)
	mux.HandleFunc("/api/warp/delete", handleWarpDelete)
	mux.HandleFunc("/api/warp/endpoint", handleWarpEndpoint)
	mux.HandleFunc("/api/warp/transport", handleWarpTransport)
	mux.HandleFunc("/api/warp/regen", handleWarpRegen)
	mux.HandleFunc("/api/warp/license", handleWarpLicense)
	mux.HandleFunc("/api/warp/probe", handleWarpProbe)
	mux.HandleFunc("/api/warp/endpoints", handleWarpEndpoints)
	mux.HandleFunc("/api/warp/endpoints/update", handleWarpEndpointsUpdate)
	mux.HandleFunc("/api/warp/zerotrust", handleWarpZeroTrust)
	mux.HandleFunc("/api/warp/zerotrust/saved", handleWarpZTSaved)
	mux.HandleFunc("/api/warp/zerotrust/saved/delete", handleWarpZTSaved)
	// WARP 订阅（两组独立订阅：?kind=vpngate 为 WARP 直连+VPN Gate 全部出口；?kind=endpoints 为 WARP 直连+全部 WARP 端点）
	mux.HandleFunc("/api/warp/vpngate-sub", handleVPNGateSubStatus)
	mux.HandleFunc("/api/warp/vpngate-sub/refresh", handleVPNGateSubRefresh)
	mux.HandleFunc("/api/warp/vpngate-sub/select", handleVPNGateSubSelect)
	mux.HandleFunc("/api/warp/vpngate-sub/reset-token", handleVPNGateSubResetToken)
	mux.HandleFunc("/api/warp/vpngate-sub/config", handleVPNGateSubConfig)
	mux.HandleFunc("/api/warp/vpngate-sub/delete", handleVPNGateSubDelete)
	// Tsubasa 单节点（外部服务程序 fanout-tsubasa，最多一个，不进订阅）
	mux.HandleFunc("/api/tsubasa", handleTsubasaGet)
	mux.HandleFunc("/api/tsubasa/add", handleTsubasaAdd)
	mux.HandleFunc("/api/tsubasa/delete", handleTsubasaDelete)
	mux.HandleFunc("/api/tsubasa/restart", handleTsubasaRestart)
	mux.HandleFunc("/api/tsubasa/update", handleTsubasaUpdate)
	mux.HandleFunc("/api/tsubasa/log", handleTsubasaLog)
	// Reality 偷自己伪装站（测速/File Browser/Cloudreve 三选一）
	mux.HandleFunc("/api/selfsteal", handleSelfSteal)
	mux.HandleFunc("/api/selfsteal/enable", handleSelfStealEnable)
	mux.HandleFunc("/api/selfsteal/disable", handleSelfStealDisable)
	mux.HandleFunc("/api/selfsteal/update", handleSelfStealUpdate)
	mux.HandleFunc("/api/selfsteal/service", handleSelfStealService)
	mux.HandleFunc("/api/selfsteal/password", handleSelfStealPassword)
	mux.HandleFunc("/api/selfsteal/log", handleSelfStealLog)
	// 系统
	mux.HandleFunc("/api/system", handleSystem)
	mux.HandleFunc("/api/system/service", handleSystemService)
	mux.HandleFunc("/api/system/logs", handleSystemLogs)
	mux.HandleFunc("/api/system/oplog", handleOPLog)
	mux.HandleFunc("/api/firewall", handleFirewall)
	mux.HandleFunc("/api/firewall/provinces", apiFirewallProvinces)
	mux.HandleFunc("/api/fwmgr", handleFwMgr)
	mux.HandleFunc("/api/fwmgr/keys", handleFwKeys)
}

// safeErrText 去掉可能出现在错误里的敏感串（Token 之类）。
func safeErrText(s string) string {
	// 一次性凭证的值由 withCFOnce 在返回错误前换掉（scrubCredErr）
	return scrubNamedCredSecrets(s)
}
