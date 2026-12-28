package main

// 面板访问地区限制（v1.9.4；v1.10.0 支持三家 CDN）：只允许勾选省份的 IP 打开面板（含登录页）。
//
// 判定在面板层做，不在端口层：面板套 CDN 时端口层看到的是 CDN 边缘 IP，
// 判不了真实地区。真实 IP 还原口径（统一走 cdn_edge.go resolveCDNClientIP，
// 严格按对端所属厂商选头，直连伪造头一律不认）：
//   - 对端在 Cloudflare 官方段 → CF-Connecting-IP；
//   - 对端在 AWS CloudFront 回源段 → CloudFront-Viewer-Address（剥 :port），
//     没有/无效 → X-Forwarded-For 最右一个合法非边缘公网 IP；
//   - 对端在 Gcore 段 → 默认只信 X-Forwarded-For 最右一个合法非边缘公网
//     IP（FANOUT_GCORE_TRUST_X_REAL_IP=1 时才采信原始 X-Real-IP，经 nginx
//     反代时由 X-Fanout-Orig-Real-IP 透传 $http_x_real_ip）；
//   - 经本机 nginx 可信反代（X-Fanout-Proxy 密钥）进来时，对端以反代写入
//     的 X-Fanout-Peer（$realip_remote_addr，原始 TCP 对端，不被 server 级
//     real_ip_header 改写）为准判厂商；旧反代配置没配 X-Fanout-Peer 时
//     不信任链式厂商头，按 X-Real-IP 回退；SNI 分流 443 后端里
//     $realip_remote_addr 是本地 stream，X-Fanout-Peer 为回环时改用 nginx
//     经 PROXY protocol 还原进 X-Real-IP 的上游对端；
//   - 回环对端只有本机确有 cloudflared 隧道回源到面板站点端口时才采信
//     CF-Connecting-IP（v1.9.9，见 tunnel_ports.go），缺头/头值无效按无效
//     拒绝（v1.10.3），其余回环按本机管理豁免；
//   - CDN 对端缺头、头值无效或非公网（私网/回环/链路本地/未指定）一律
//     返回 cdnInvalidClientIP → 拒绝，不退回边缘 IP 也不命中私网豁免；
//   - 直连 nginx 的对端不在任何一家 CDN 段也不是回环，各种头都是客户端
//     自己带的，一律不认，按 X-Real-IP / 连接来源判定；
//   - 不经可信反代时用连接来源 IP，对端在任一家 CDN 段内才按该家头还原。
//   - 同名单值头重复出现（X-Real-IP / X-Fanout-Peer / CF-Connecting-IP /
//     CloudFront-Viewer-Address / X-Fanout-Orig-Real-IP）按无效处理；
//     X-Forwarded-For 多行合并后取最右。
//
// 只拦面板管理入口：订阅（/sub-json/、/sub-warp/）不拦，拉订阅的客户端
// 在哪都能更新；本机令牌（脚本 / 子机转发）不拦；子机反向连接 /_fo/rev
// 与 agent mTLS 监听根本不经过这条网页链，天然不受影响。
// 回环 / 私网 / 链路本地来源豁免，本机与局域网管理不锁死。
//
// 状态存 user_limits.json 的 panel_provinces（与 sb.sh 共用同一份文件）：
// SSH 菜单「清除 IP 和地区限制」清掉这个字段，面板下一次请求即放行，
// 两边天然一致。空/缺失 = 不限。
//
// 离线分省库缺失/损坏时不判定（fail-open）并在设置页提示：库坏了不能把
// 所有人锁死。保存启用时已有可用离线库直接保存，从没更新过/库损坏才先更新、
// 更新失败不保存（与节点/端口连接限制同口径）。离线库未命中的 IP（新号段）放行，与节点限制同口径；
// 命中境外段或非允许省份才拒绝。

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// panelRegionCache 按 user_limits.json 的 mtime 缓存允许省份：SSH 菜单
// 清除后文件 mtime 变化，下一次请求立即生效，不用重启面板。
var panelRegionCache struct {
	mu        sync.Mutex
	key       string
	provinces []string
}

func panelAllowedProvinces() []string {
	path := userLimitsPath()
	key := path + "|missing"
	if fi, err := os.Stat(path); err == nil {
		key = path + "|" + fi.ModTime().String() + "|" + strconv.FormatInt(fi.Size(), 10)
	}
	panelRegionCache.mu.Lock()
	defer panelRegionCache.mu.Unlock()
	if panelRegionCache.key == key {
		return panelRegionCache.provinces
	}
	provinces := cleanProvinceNames(loadUserLimits().PanelProvinces)
	panelRegionCache.key = key
	panelRegionCache.provinces = provinces
	return provinces
}

// panelHeaderSingleIP 取单行单值 IP 头（同名单值头多行 → 判无效返回空）。
// 只做合法性规范化，不做公网过滤（用于 nginx 写的对端地址，回环/私网合法）。
func panelHeaderSingleIP(r *http.Request, name string) string {
	vals := r.Header.Values(name)
	if len(vals) != 1 {
		return ""
	}
	v := strings.TrimSpace(vals[0])
	if v == "" || strings.ContainsAny(v, ", \t") {
		return ""
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.Unmap().String()
}

// panelRealIP 还原请求背后的真实客户端 IP（口径见文件头）。
// 三家 CDN 统一走 resolveCDNClientIP：只有对端在对应厂商边沿段内才采信
// 该家的头，直连（其他对端）伪造 CF-Connecting-IP / CloudFront-Viewer-Address
// / X-Real-IP / X-Forwarded-For 一律不认。CDN 对端缺头/头值无效/非公网
// 返回 cdnInvalidClientIP（拒绝），不再退回边缘 IP 或命中私网豁免。
func panelRealIP(a *Auth, r *http.Request) string {
	get := httpCDNHeaderGetter(r.Header)
	if a != nil && a.trustedProxy(r) {
		xri := panelHeaderSingleIP(r, "X-Real-IP")
		// legacy 旧反代配置（没配 X-Fanout-Peer）：不信任链式厂商头，
		// 按 nginx 写的 X-Real-IP 直接判（CF 的真实 IP 已由 server 级
		// real_ip 还原进 $remote_addr → X-Real-IP）；回环隧道仍按 CF 头。
		legacy := func() string {
			if xri == "" {
				return a.clientIP(r)
			}
			if isLoopbackSourceIP(xri) && panelTunnelTrusted() {
				if cf := parseCDNHeaderSingleIP(cdnHeaderSingle(get, "CF-Connecting-IP")); cf != "" {
					return cf
				}
				return cdnInvalidClientIP
			}
			return xri
		}
		if !panelSiteSetsPeerHeader() {
			return legacy()
		}
		peer := panelHeaderSingleIP(r, "X-Fanout-Peer")
		if peer == "" {
			return legacy()
		}
		// SNI 分流 443 后端块里 $realip_remote_addr 是本地 stream(127.0.0.1)，
		// 上游客户端经 PROXY protocol 还原进 $remote_addr（nginx 写进
		// X-Real-IP）：此时以 X-Real-IP 作为原始对端判厂商。
		if isLoopbackSourceIP(peer) && xri != "" && !isLoopbackSourceIP(xri) {
			peer = xri
		}
		origHdr := ""
		if gcoreTrustXRealIP() && panelSiteSetsOrigRealIP() {
			origHdr = "X-Fanout-Orig-Real-IP"
		}
		if ip, isCDN := resolveCDNClientIP(peer, get, origHdr); isCDN {
			if ip == "" {
				return cdnInvalidClientIP
			}
			return ip
		}
		// 回环对端：只有本机确有 cloudflared 隧道回源到面板站点端口时
		// 才采信 CF-Connecting-IP（隧道是 Cloudflare 的）；缺头/头值无效
		// 或非公网按无效拒绝，不能按回环豁免放过去。
		if isLoopbackSourceIP(peer) && panelTunnelTrusted() {
			if cf := parseCDNHeaderSingleIP(cdnHeaderSingle(get, "CF-Connecting-IP")); cf != "" {
				return cf
			}
			return cdnInvalidClientIP
		}
		if xri != "" {
			return xri
		}
		return a.clientIP(r)
	}
	host := remoteHost(r)
	if ip, isCDN := resolveCDNClientIP(host, get, "X-Real-IP"); isCDN {
		if ip == "" {
			return cdnInvalidClientIP
		}
		return ip
	}
	// 直连面板端口的回环请求：只有本机确有 cloudflared 隧道回源到面板
	// 端口时才采信 CF 头；其余回环（本机进程、代理用户经 direct 出站）
	// 不认 CF 头，按回环豁免——伪造头只会把自己从豁免变成按伪造 IP 判，
	// 拿不到更多权限，面板登录仍是最后一道门。
	if cfIP := parseCDNHeaderSingleIP(cdnHeaderSingle(get, "CF-Connecting-IP")); cfIP != "" &&
		isLoopbackSourceIP(host) && webSettingsCur.Port > 0 && tunnelTargetsAny(webSettingsCur.Port) {
		return cfIP
	}
	if a != nil {
		return a.clientIP(r)
	}
	return host
}

// panelSiteHeaderConfigured 本机面板反代站点是否都配置了指定
// proxy_set_header 指令（nginx 会用它覆盖客户端自带值）。没配的头可能由
// 客户端原样带进来，不能采信。
func panelSiteHeaderConfigured(directive string) bool {
	found := false
	for _, path := range panelSiteFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		re := rePanelProxy()
		if canonicalNginxPath(path) == canonicalNginxPath(panelNginxConf) {
			re = reProxyLocal
		}
		if !re.Match(blob) {
			continue
		}
		found = true
		if !strings.Contains(string(blob), directive) {
			return false
		}
	}
	return found
}

// panelSiteSetsPeerHeader 本机面板反代站点是否都配置了
// proxy_set_header X-Fanout-Peer $realip_remote_addr（原始 TCP 对端）。
func panelSiteSetsPeerHeader() bool {
	return panelSiteHeaderConfigured("proxy_set_header X-Fanout-Peer")
}

// panelSiteSetsOrigRealIP 本机面板反代站点是否都配置了把原始 X-Real-IP
// 透传到 X-Fanout-Orig-Real-IP（仅 Gcore 显式信任 X-Real-IP 的退路用）。
func panelSiteSetsOrigRealIP() bool {
	return panelSiteHeaderConfigured("proxy_set_header X-Fanout-Orig-Real-IP")
}

// panelTunnelTrusted 经 nginx 反代、对端是回环时能不能采信 CF 头：
// 本机 cloudflared 隧道回源到面板站点（fanout-panel.conf）服务的端口
// 才算（v1.9.9；以前回环一律采信，本机任意进程都能带这个头）。
func panelTunnelTrusted() bool {
	tp := tunnelTargetPorts()
	if len(tp) == 0 {
		return false
	}
	blob, err := os.ReadFile(panelNginxConf)
	if err != nil {
		return false
	}
	for _, blk := range nginxServerBlocks(strings.Split(string(blob), "\n")) {
		for _, p := range blk.effectivePorts() {
			if tp[p] {
				return true
			}
		}
	}
	return false
}

// panelRegionVerdict 判定一个真实 IP 能不能打开面板。
// 返回是否拒绝、识别到的省份（境外为空）、国家标记（CN/FOREIGN/空=未知）。
func panelRegionVerdict(ipStr string, allowed []string) (deny bool, province, country string) {
	if len(allowed) == 0 {
		return false, "", ""
	}
	if ipStr == cdnInvalidClientIP {
		return true, "", "" // CDN 对端缺头/头值无效/非公网：按安全口径拒绝
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || skipProvinceCheck(addr) {
		return false, "", ""
	}
	db := provinceDBCurrent()
	if db == nil || !db.loaded {
		return false, "", "" // 库缺失/损坏不判定，防锁死（设置页有提示）
	}
	c, prov, ok := lookupProvinceOffline(addr.Unmap())
	if !ok {
		return false, "", "" // 未命中（新号段）放行，与节点限制同口径
	}
	if c == "FOREIGN" {
		return true, "", "FOREIGN"
	}
	if provinceAllowed(prov, allowed) {
		return false, prov, c
	}
	return true, prov, c
}

// panelRegionExempt 这些入口不判定：订阅拉取、本机令牌（脚本/子机转发）。
func panelRegionExempt(a *Auth, r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/sub-json/") || strings.HasPrefix(r.URL.Path, "/sub-warp/") {
		return true
	}
	if lt := r.Header.Get("X-Fanout-Local"); lt != "" && a != nil && fromLoopback(r) && eqConst(lt, a.localToken) {
		return true
	}
	return false
}

// panelRegionGate 面板地区限制中间件：挂在 StripBasePath 之内（路径已剥干净）、
// auth.Wrap 之外，登录页与全部面板接口都判定。
func panelRegionGate(a *Auth, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowed := panelAllowedProvinces()
		if len(allowed) == 0 || panelRegionExempt(a, r) {
			next.ServeHTTP(w, r)
			return
		}
		ip := panelRealIP(a, r)
		deny, prov, country := panelRegionVerdict(ip, allowed)
		if !deny {
			next.ServeHTTP(w, r)
			return
		}
		where := prov
		if country == "FOREIGN" {
			where = "境外"
		}
		if panelRegionLogGate.allow(ip) {
			log.Printf("面板地区限制拒绝 %s（%s，允许 %s）%s", ip, where, strings.Join(allowed, "、"), r.URL.Path)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "当前地区不允许访问面板"})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\"><title>403</title></head><body><p>当前地区不允许访问。</p></body></html>"))
	})
}

// panelRegionLogGate 拒绝日志同 IP 一分钟一条，防扫描刷屏。
var panelRegionLogGate = &ipLogGate{seen: map[string]time.Time{}}

type ipLogGate struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (g *ipLogGate) allow(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if last, ok := g.seen[ip]; ok && now.Sub(last) < time.Minute {
		return false
	}
	if len(g.seen) > 4096 {
		g.seen = map[string]time.Time{}
	}
	g.seen[ip] = now
	return true
}

// apiPanelRegion 设置页「面板访问地区」：GET 看当前状态与本机识别结果，
// POST 保存（provinces 空 = 关闭；无离线库才先更新；当前 IP 不在允许
// 省份时要 confirm 二次确认，防一保存就把自己锁在外面）。
func apiPanelRegion(a *Auth) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := panelRealIP(a, r)
		curProv, curCountry := "", ""
		computeCur := func() {
			curProv, curCountry = "", ""
			if addr, err := netip.ParseAddr(ip); err == nil && !skipProvinceCheck(addr) {
				if c, prov, ok := lookupProvinceOffline(addr.Unmap()); ok {
					curCountry, curProv = c, prov
				}
			}
		}
		computeCur()
		db := provinceDBCurrent()
		state := func() map[string]any {
			return map[string]any{
				"provinces":        panelAllowedProvinces(),
				"current_ip":       ip,
				"current_province": curProv,
				"current_country":  curCountry,
				"db_loaded":        db != nil && db.loaded,
				"db_error":         dbErrText(db),
			}
		}
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, state())
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
			return
		}
		var body struct {
			Provinces []string `json:"provinces"`
			Confirm   bool     `json:"confirm"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式不对"})
			return
		}
		norm, err := normalizeProvinceList(body.Provinces)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		dbWarn := ""
		if len(norm) > 0 {
			// 启用/改省份：已有可用离线库直接保存；从没更新过/库损坏
			// 才先更新，更新失败不保存（与节点/端口限制同口径）。
			ctx, cancel := context.WithTimeout(r.Context(), 330*time.Second)
			dw, rerr := ensureProvinceDBForSave(ctx)
			cancel()
			dbWarn = dw
			if rerr != nil {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "更新离线库失败，未保存：" + rerr.Error()})
				return
			}
			db = provinceDBCurrent()
			computeCur() // 离线库刚刷新，当前省份按新库重算再给确认弹窗
			if db == nil || !db.loaded {
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "离线分省库不可用，未保存"})
				return
			}
			// 当前 IP 会被新限制挡住：要求二次确认。
			if deny, _, _ := panelRegionVerdict(ip, norm); deny && !body.Confirm {
				out := state()
				out["need_confirm"] = true
				writeJSON(w, http.StatusConflict, out)
				return
			}
		}
		userLimitMu.Lock()
		st := loadUserLimits()
		st.PanelProvinces = norm
		err = saveUserLimits(st)
		userLimitMu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存失败：" + err.Error()})
			return
		}
		recordOp("面板访问地区", panelRegionOpText(norm, ip), nil)
		out := state()
		if dbWarn != "" {
			out["warnings"] = []string{dbWarn}
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func dbErrText(db *provinceDBState) string {
	if db == nil || db.loaded {
		return ""
	}
	return db.loadErr
}

func panelRegionOpText(norm []string, ip string) string {
	if len(norm) == 0 {
		return "已关闭（" + ip + "）"
	}
	return "仅允许 " + strings.Join(norm, "、") + "（" + ip + "）"
}
