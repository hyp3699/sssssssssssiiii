package main

// Cloudflare 管理（v1.5.33）：顶部 CF 按钮打开的弹窗，脚本主菜单 manage_cf()
// 的面板版，共 6 项：查看隧道、添加隧道路由、添加/删除 DNS 解析、
// 新建/删除回源规则。凭证复用命名凭证（cred_id，走 withCFOnce；
// 弹窗顶部可切换，见 web/admin.js 的 cfmCred），只返回掩码、不进日志、
// 不把 token 写进响应；失败时把 Cloudflare 的错误原文（脱敏后）带回去。

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// parseOriginRuleDomain 从回源规则的 expression 里取出域名
// （形如 `(http.host eq "cdn.example.com")`）。
var reOriginHost = regexp.MustCompile(`http\.host eq "([^"]+)"`)

func parseOriginRuleDomain(expr string) string {
	m := reOriginHost.FindStringSubmatch(expr)
	if m == nil {
		return ""
	}
	return m[1]
}

// originRuleView 把一条回源规则转成界面要的字段。
func originRuleView(index int, rule any) map[string]any {
	o := obj(rule)
	if o == nil {
		return map[string]any{"index": index, "description": "", "domain": "", "port": 0, "enabled": false}
	}
	port := 0
	if ap := obj(o["action_parameters"]); ap != nil {
		if org := obj(ap["origin"]); org != nil {
			port = num(org["port"])
		}
	}
	enabled, _ := o["enabled"].(bool)
	return map[string]any{
		"index":       index,
		"id":          str(o["id"]),
		"description": str(o["description"]),
		"expression":  str(o["expression"]),
		"domain":      parseOriginRuleDomain(str(o["expression"])),
		"port":        port,
		"enabled":     enabled,
	}
}

// cfManageBody 是各管理接口的通用请求体：cfOnce 凭证字段 + 各操作自己的字段。
type cfManageBody struct {
	cfOnce
	Name       string         `json:"name"`
	TunnelID   string         `json:"tunnel_id"`
	Hostname   string         `json:"hostname"`
	Path       string         `json:"path"`
	Port       int            `json:"port"`
	HTTPS      bool           `json:"https"`
	Zone       string         `json:"zone"`
	Subdomain  string         `json:"subdomain"`
	IP         string         `json:"ip"`
	RecordID   string         `json:"record_id"`
	RecordType string         `json:"record_type"`
	RecordName string         `json:"record_name"`
	Content    string         `json:"content"`
	TTL        int            `json:"ttl"`
	Proxied    bool           `json:"proxied"`
	Priority   int            `json:"priority"`
	Data       map[string]any `json:"data"`
	Prefix     string         `json:"prefix"`
	SSL        string         `json:"ssl"` // keep / full / flexible（新建回源规则用）；off / flexible / full / strict（改域名 SSL 用）
	Index      int            `json:"index"`
	Domain     string         `json:"domain"`     // 删/改回源规则时核对用（旧域名）
	NewDomain  string         `json:"new_domain"` // 改回源规则：改后的匹配域名（空 = 不改）
	RuleID     string         `json:"rule_id"`    // 删/改回源规则时核对用（可空）
	Enabled    *bool          `json:"enabled"`    // 改回源规则：启用/停用（nil = 不改）
	Force      bool           `json:"force"`      // 删本机正在用的隧道时确认过
	Refresh    bool           `json:"refresh"`    // 列表查询：点刷新时强制重查，绕过短时缓存
}

// needTunnelID 校验请求里的 Tunnel id（拼进 API 路径前必须过）。
func (b *cfManageBody) needTunnelID(c *apiCtx) bool {
	b.TunnelID = strings.ToLower(strings.TrimSpace(b.TunnelID))
	if b.TunnelID == "" {
		c.fail(http.StatusBadRequest, "先选一个 Tunnel")
		return false
	}
	if !validCFID(b.TunnelID) {
		c.fail(http.StatusBadRequest, "Tunnel id 无效")
		return false
	}
	return true
}

// needRecordID 校验请求里的 DNS 记录 id。
func (b *cfManageBody) needRecordID(c *apiCtx) bool {
	b.RecordID = strings.ToLower(strings.TrimSpace(b.RecordID))
	if b.RecordID == "" {
		c.fail(http.StatusBadRequest, "先选一条 DNS 记录")
		return false
	}
	if !validCFID(b.RecordID) {
		c.fail(http.StatusBadRequest, "记录 id 无效")
		return false
	}
	return true
}

// validRecordName 记录名校验：TXT/CNAME 允许下划线（_dmarc 等），其余同域名。
func validRecordName(typ, name string) bool {
	switch typ {
	case "TXT", "CNAME":
		return validDNSName(name)
	}
	return validDomain(name)
}

func (b *cfManageBody) decodeZone(c *apiCtx, cr *cfCreds) (cfZone, bool) {
	zone := strings.TrimSpace(b.Zone)
	if zone == "" {
		c.fail(http.StatusOK, "先选域名")
		return cfZone{}, false
	}
	z, err := cfFindZoneCached(cr, zone)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return cfZone{}, false
	}
	return z, true
}

// handleCFManageTunnels 查看隧道：列出账号下的命名隧道（名、状态、
// 已连上来的出口 IP、ingress 里的域名）。ingress 读不到不影响整表，
// 那条隧道标 ingress_error、只显示不出域名。
// v1.7.49 加速：账号 id 缓存、逐隧道 ingress 有界并发、列表短时缓存
// （点刷新带 refresh 强制重查）；原来是 2+N 次串行请求。
func handleCFManageTunnels(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var out []map[string]any
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		if !body.Refresh {
			if e := cfListCacheGet(cr); e != nil && e.tunnels != nil && time.Since(e.tunnelsAt) < cfListCacheTTL {
				out = e.tunnels
				return nil
			}
		}
		acct, err := cfAccountIDCached(cr)
		if err != nil {
			return err
		}
		tunnels, err := cfListTunnels(cr, acct)
		if err != nil {
			return err
		}
		out = make([]map[string]any, len(tunnels))
		ingressErrs := make([]error, len(tunnels))
		hostsList := make([][]string, len(tunnels))
		cfParallel(len(tunnels), 8, func(i int) {
			t := tunnels[i]
			var hostnames []string
			ingress, err := cfTunnelIngress(cr, acct, t.ID)
			if err != nil {
				ingressErrs[i] = err
			} else {
				seen := map[string]bool{}
				for _, e := range ingress {
					if h := str(obj(e)["hostname"]); h != "" && !seen[h] {
						seen[h] = true
						hostnames = append(hostnames, h)
					}
				}
			}
			hostsList[i] = hostnames
			conns := t.Connections
			if conns == nil {
				conns = []string{}
			}
			v := map[string]any{
				"id": t.ID, "name": t.Name, "status": t.Status,
				"connections": conns, "conn_count": t.ConnCount,
				"hostnames": hostnames,
			}
			// v1.7.70：未运行隧道显示已停止多久；从未连接过给空串，界面显示“从未连接”。
			if !t.ConnsInactiveAt.IsZero() {
				v["conns_inactive_at"] = t.ConnsInactiveAt.UTC().Format(time.RFC3339)
			} else {
				v["conns_inactive_at"] = ""
			}
			if !t.CreatedAt.IsZero() {
				v["created_at"] = t.CreatedAt.UTC().Format(time.RFC3339)
			} else {
				v["created_at"] = ""
			}
			if ingressErrs[i] != nil {
				v["ingress_error"] = safeErrText(ingressErrs[i].Error())
			}
			out[i] = v
		})
		// v1.7.70：每条隧道近 24 小时流量（按绑定域名查 CF GraphQL）；
		// 失败只标 traffic_error，不影响列表返回。
		cfAttachTunnelTraffic(cr, out, hostsList)
		// 有隧道 ingress 读失败时不缓存，免得缓存期内一直看不到它的域名。
		clean := true
		for _, e := range ingressErrs {
			if e != nil {
				clean = false
			}
		}
		if clean {
			cached := out
			cfListCacheStore(cr, func(e *cfListCacheEntry) {
				e.tunnels, e.tunnelsAt = cached, time.Now()
			})
		}
		return nil
	})
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if out == nil {
		out = []map[string]any{}
	}
	c.ok(map[string]any{"tunnels": out})
}

// handleCFManageTunnelRoute 添加隧道路由：选隧道、填域名与回源
// （域名+路径 → 本地端口），同时把域名 CNAME 到该 Tunnel。
func handleCFManageTunnelRoute(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	hostname := strings.TrimSpace(body.Hostname)
	if hostname == "" || !validDomain(hostname) {
		c.fail(http.StatusBadRequest, "隧道域名无效")
		return
	}
	if !body.needTunnelID(c) {
		return
	}
	if !validPort(body.Port) {
		c.fail(http.StatusBadRequest, "端口无效")
		return
	}
	path := strings.TrimSpace(body.Path)
	if path == "" {
		path = "/"
	}
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		acct, err := cfAccountID(cr)
		if err != nil {
			return err
		}
		return cfAddTunnelRoute(cr, acct, body.TunnelID, hostname, path, body.Port, body.HTTPS)
	})
	recordOp("添加 Tunnel 路由", hostname+path, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"hostname": hostname, "path": path, "port": body.Port})
}

// normRoutePath 把路由路径归一化（空 → "/"，缺前导斜杠补上），
// 删除路由时用它比对，免得 "/ws" 与 "ws" 算成两条。
func normRoutePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// parseIngressService 从 ingress 规则的 service 里解析回源端口与协议。
// service 形如 http://127.0.0.1:8080 / https://127.0.0.1:8443。
func parseIngressService(service string) (port int, https bool) {
	u, err := url.Parse(service)
	if err != nil || u.Port() == "" {
		return 0, false
	}
	p, _ := strconv.Atoi(u.Port())
	return p, u.Scheme == "https"
}

// ingressRouteView 把一条 ingress 规则转成界面要的字段；
// 兜底 404 规则与空规则返回 nil（不列出来）。
func ingressRouteView(rule any) map[string]any {
	o := obj(rule)
	if o == nil {
		return nil
	}
	service := str(o["service"])
	if service == "" || service == "http_status:404" {
		return nil
	}
	port, https := parseIngressService(service)
	return map[string]any{
		"hostname": str(o["hostname"]),
		"path":     normRoutePath(str(o["path"])),
		"service":  service,
		"port":     port,
		"https":    https,
	}
}

// handleCFManageTunnelCreate 新建命名 Tunnel（v1.5.34：隧道管理页“添加隧道”）。
func handleCFManageTunnelCreate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		c.fail(http.StatusBadRequest, "隧道名不能为空")
		return
	}
	if len(name) > 64 {
		c.fail(http.StatusBadRequest, "隧道名太长（最多 64 个字符）")
		return
	}
	var created cfTunnel
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		acct, err := cfAccountID(cr)
		if err != nil {
			return err
		}
		created, err = cfCreateTunnel(cr, acct, name)
		return err
	})
	recordOp("新建 Tunnel", name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"id": created.ID, "name": created.Name, "status": created.Status})
}

// handleCFManageTunnelIngress 列出一个 Tunnel 的路由（去掉兜底 404）。
func handleCFManageTunnelIngress(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if !body.needTunnelID(c) {
		return
	}
	var routes []map[string]any
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		acct, err := cfAccountID(cr)
		if err != nil {
			return err
		}
		ingress, err := cfTunnelIngress(cr, acct, body.TunnelID)
		if err != nil {
			return err
		}
		for _, e := range ingress {
			if v := ingressRouteView(e); v != nil {
				routes = append(routes, v)
			}
		}
		return nil
	})
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if routes == nil {
		routes = []map[string]any{}
	}
	c.ok(map[string]any{"routes": routes})
}

// handleCFManageTunnelRouteDelete 删除一条隧道路由（域名+路径）；该域名
// 没有别的路由了才删它的 DNS 解析（CNAME），不留死记录。DNS 清理失败时路由已经删了，
// 用 dns_warn 带回原因，不把整件事报成失败。
func handleCFManageTunnelRouteDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	hostname := strings.TrimSpace(body.Hostname)
	if hostname == "" || !validDomain(hostname) {
		c.fail(http.StatusBadRequest, "隧道域名无效")
		return
	}
	if !body.needTunnelID(c) {
		return
	}
	path := normRoutePath(body.Path)
	var dnsWarn string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		acct, err := cfAccountID(cr)
		if err != nil {
			return err
		}
		ingress, err := cfTunnelIngress(cr, acct, body.TunnelID)
		if err != nil {
			return err
		}
		kept := []any{}
		removed := false
		hostStillUsed := false
		for _, e := range ingress {
			o := obj(e)
			if o == nil {
				continue
			}
			if str(o["service"]) == "http_status:404" {
				continue
			}
			if str(o["hostname"]) == hostname && normRoutePath(str(o["path"])) == path {
				removed = true
				continue
			}
			if strings.EqualFold(str(o["hostname"]), hostname) {
				hostStillUsed = true
			}
			kept = append(kept, e)
		}
		if !removed {
			return fmt.Errorf("路由不存在：%s%s", hostname, path)
		}
		kept = append(kept, map[string]any{"service": "http_status:404"})
		if err := cfPutTunnelIngress(cr, acct, body.TunnelID, kept); err != nil {
			return err
		}
		if hostStillUsed {
			return nil // 同域名还有别的路径路由，DNS 留着
		}
		if zone, err := cfFindZone(cr, hostname); err != nil {
			dnsWarn = "找不到该域名所在的 Zone：" + safeErrText(err.Error())
		} else if skipped, err := cfDeleteOwnDNS(cr, zone.ID, hostname); err != nil {
			dnsWarn = "DNS 没清掉：" + safeErrText(err.Error())
		} else if len(skipped) > 0 {
			// 面板建的 CNAME 已删；手写的记录留着，并告诉用户（P2 同款）。
			dnsWarn = "以下 DNS 记录不是面板建的，已保留：" + strings.Join(skipped, "、")
		}
		return nil
	})
	recordOp("删除隧道路由", hostname+path, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	resp := map[string]any{"hostname": hostname, "path": path}
	if dnsWarn != "" {
		resp["dns_warn"] = dnsWarn
	}
	c.ok(resp)
}

// errTunnelInUseLocal 本机 cloudflared 入站正连着这个隧道（前端认这句话弹确认）。
const errTunnelInUseLocal = "本机 cloudflared 正在用这个隧道"

// handleCFManageTunnelDelete 删除一个 Tunnel，并清理指向它的路由 DNS 记录
// （每个 ingress 域名对应的 A/AAAA/CNAME），否则留下死记录。DNS 清理失败
// 的域名列在 dns_failed 里带回，隧道本身已经删了。
func handleCFManageTunnelDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if !body.needTunnelID(c) {
		return
	}
	if local := localTunnelID(); local != "" && local == body.TunnelID && !body.Force {
		c.fail(http.StatusOK, "%s", errTunnelInUseLocal)
		return
	}
	var dnsFailed []string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		acct, err := cfAccountID(cr)
		if err != nil {
			return err
		}
		if body.Force {
			_ = cfCleanupTunnelConnections(cr, acct, body.TunnelID)
		}
		var hostnames []string
		if ingress, err := cfTunnelIngress(cr, acct, body.TunnelID); err == nil {
			seen := map[string]bool{}
			for _, e := range ingress {
				if h := str(obj(e)["hostname"]); h != "" && !seen[h] {
					seen[h] = true
					hostnames = append(hostnames, h)
				}
			}
		}
		if err := cfDeleteTunnel(cr, acct, body.TunnelID); err != nil {
			return err
		}
		for _, h := range hostnames {
			zone, err := cfFindZone(cr, h)
			if err != nil {
				dnsFailed = append(dnsFailed, h)
				continue
			}
			if err := cfDeleteDNS(cr, zone.ID, h); err != nil {
				dnsFailed = append(dnsFailed, h)
			}
		}
		return nil
	})
	recordOp("删除 Tunnel", body.TunnelID, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	resp := map[string]any{"tunnel_id": body.TunnelID}
	if len(dnsFailed) > 0 {
		resp["dns_failed"] = dnsFailed
	}
	c.ok(resp)
}

// handleCFManageDNSList 列出一个 Zone 的 DNS 记录（删除 DNS 用）。
// v1.7.59：列表缓存 3 分钟（同凭证同域名），点刷新带 refresh 强制重查；
// DNS 增删改成功后立即清缓存。
func handleCFManageDNSList(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	zoneName := strings.ToLower(strings.TrimSpace(body.Zone))
	var recs []map[string]any
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		if !body.Refresh {
			if cached, ok := cfDNSRecordsCacheGet(cr, zoneName); ok {
				recs = cached
				return nil
			}
		}
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		list, err := cfListDNS(cr, zone.ID)
		if err != nil {
			return err
		}
		for _, rec := range list {
			recs = append(recs, map[string]any{
				"id": rec.ID, "type": rec.Type, "name": rec.Name,
				"content": rec.Content, "proxied": rec.Proxied,
				"ttl": rec.TTL, "priority": rec.Priority, "data": rec.Data,
			})
		}
		cfDNSRecordsCacheStore(cr, zoneName, recs)
		return nil
	})
	if err != nil {
		if err == errZoneResolve {
			return // decodeZone 已经回过错了
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if recs == nil {
		recs = []map[string]any{}
	}
	c.ok(map[string]any{"records": recs})
}

// errZoneResolve 是 decodeZone 内部用的哨兵：zone 解析失败时错误已经
// 直接回给前端了，外层不要再回一次。
var errZoneResolve = fmt.Errorf("zone resolve failed")

// composeRecordName 把主机记录拼成完整域名：空或 @ 用根域名；
// 已经是完整域名（等于 zone 或以 .zone 结尾）直接用；否则拼上 zone。
func composeRecordName(zoneName, host string) string {
	sub := strings.Trim(strings.TrimSpace(host), ".")
	switch {
	case sub == "" || sub == "@":
		return zoneName
	case sub == zoneName || strings.HasSuffix(sub, "."+zoneName):
		return sub
	default:
		return sub + "." + zoneName
	}
}

// handleCFManageDNSAdd 添加 DNS 解析（多类型：A/AAAA/CNAME/TXT/MX/NS/SRV/CAA，
// 跟 Cloudflare 官网一样）。record_name 填主机记录（空或 @ 用根域名）；
// A/AAAA 内容留空时用本机公网 IP。老请求体（subdomain + ip）仍兼容：
// 没给 record_type 时按内容自动判 A/AAAA。
func handleCFManageDNSAdd(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	typ := strings.ToUpper(strings.TrimSpace(body.RecordType))
	host := strings.TrimSpace(body.RecordName)
	if host == "" {
		host = body.Subdomain
	}
	content := strings.TrimSpace(body.Content)
	if content == "" {
		content = strings.TrimSpace(body.IP)
	}
	if typ == "" {
		typ = "A"
		if strings.Contains(content, ":") {
			typ = "AAAA"
		}
	}
	if (typ == "A" || typ == "AAAA") && content == "" {
		content = hostPublicIP()
		if content == "" {
			c.fail(http.StatusBadRequest, "拿不到本机公网 IP，请手动填 IP")
			return
		}
	}
	var domain string
	var created map[string]any
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		domain = composeRecordName(zone.Name, host)
		if typ != "SRV" && !validRecordName(typ, domain) {
			return fmt.Errorf("域名无效：%s", domain)
		}
		var err error
		created, err = cfCreateDNSRecord(cr, zone.ID, cfDNSRecordInput{
			Type: typ, Name: domain, Content: content, TTL: body.TTL,
			Proxied: body.Proxied, Priority: body.Priority, Data: body.Data,
		})
		return err
	})
	recordOp("添加 DNS 解析", domain+" → "+content, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	// SRV 的记录名是拼出来的（_sip._tcp.example.com），以建好的记录为准。
	if n := str(created["name"]); n != "" {
		domain = n
	}
	c.ok(map[string]any{"domain": domain, "type": typ, "content": content, "ip": content, "id": str(created["id"])})
}

// handleCFManageDNSUpdate 修改一条 DNS 解析（按记录 ID；内容/TTL/小黄云开关等都能改）。
func handleCFManageDNSUpdate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if !body.needRecordID(c) {
		return
	}
	typ := strings.ToUpper(strings.TrimSpace(body.RecordType))
	if typ == "" {
		c.fail(http.StatusBadRequest, "先选解析类型")
		return
	}
	host := strings.TrimSpace(body.RecordName)
	if host == "" {
		host = body.Subdomain
	}
	content := strings.TrimSpace(body.Content)
	if content == "" {
		content = strings.TrimSpace(body.IP)
	}
	var domain string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		domain = composeRecordName(zone.Name, host)
		if typ != "SRV" && !validRecordName(typ, domain) {
			return fmt.Errorf("域名无效：%s", domain)
		}
		return cfUpdateDNSRecord(cr, zone.ID, body.RecordID, cfDNSRecordInput{
			Type: typ, Name: domain, Content: content, TTL: body.TTL,
			Proxied: body.Proxied, Priority: body.Priority, Data: body.Data,
		})
	})
	recordOp("修改 DNS 解析", domain, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"record_id": body.RecordID, "domain": domain, "type": typ})
}

// handleCFManageDNSDelete 删除 DNS 解析：按记录 ID 删一条。
func handleCFManageDNSDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if !body.needRecordID(c) {
		return
	}
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		return cfDeleteDNSRecord(cr, zone.ID, body.RecordID)
	})
	recordOp("删除 DNS 解析", body.RecordID, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(nil)
}

// handleCFManageZoneSSL 读一个域名的当前 SSL 模式（v1.5.34：DNS 域名页设 SSL）。
func handleCFManageZoneSSL(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var mode string
	var zoneName string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		zoneName = zone.Name
		var err error
		mode, err = cfGetSSL(cr, zone.ID)
		return err
	})
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"zone": zoneName, "ssl": mode})
}

// handleCFManageZoneSSLSet 改一个域名的 SSL 模式（off/flexible/full/strict，
// 跟 Cloudflare 官网的 SSL/TLS 加密模式一样），改完立即生效。
func handleCFManageZoneSSLSet(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	ssl := strings.TrimSpace(body.SSL)
	switch ssl {
	case "off", "flexible", "full", "strict":
	default:
		c.fail(http.StatusBadRequest, "SSL 模式无效")
		return
	}
	var zoneName string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		zoneName = zone.Name
		return cfSetSSL(cr, zone.ID, ssl)
	})
	recordOp("设置域名 SSL", zoneName+" → "+ssl, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"zone": zoneName, "ssl": ssl})
}

// handleCFManageOriginList 列出一个 Zone 的回源规则 + 当前 SSL 模式。
func handleCFManageOriginList(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var views []map[string]any
	ssl := ""
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		rules, err := cfGetOriginRules(cr, zone.ID)
		if err != nil {
			return err
		}
		for i, rule := range rules {
			views = append(views, originRuleView(i, rule))
		}
		if mode, err := cfGetSSL(cr, zone.ID); err == nil {
			ssl = mode
		}
		return nil
	})
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if views == nil {
		views = []map[string]any{}
	}
	c.ok(map[string]any{"rules": views, "ssl": ssl})
}

// handleCFManageOriginListAll 列出当前凭证下所有域名的回源规则（逐个 zone 汇总），
// 每条标明所属域名与该域名的 SSL 模式。zones 取不到时报错，前端回退到按 zone 查。
// v1.7.49 加速：逐域名有界并发（规则集查询带节流与 429 重试）、没规则的域名
// 不再白查 SSL、列表短时缓存（点刷新带 refresh 强制重查）；原来是 1+2N 次
// 串行请求。单个域名查失败不拖垮整表，失败项放 zone_errors 标明。
func handleCFManageOriginListAll(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	var views []map[string]any
	var zoneErrs []map[string]any
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		if !body.Refresh {
			if e := cfListCacheGet(cr); e != nil && e.originRules != nil && time.Since(e.originAt) < cfListCacheTTL {
				views = e.originRules
				return nil
			}
		}
		zones, err := cfZones(cr)
		if err != nil {
			return err
		}
		perZone := make([][]map[string]any, len(zones))
		errs := make([]error, len(zones))
		cfParallel(len(zones), 8, func(i int) {
			z := zones[i]
			rules, err := cfGetOriginRulesThrottled(cr, z.ID)
			if err != nil {
				errs[i] = err
				return
			}
			if len(rules) == 0 {
				return // 没规则就不用查 SSL，省一次请求
			}
			ssl := ""
			if mode, err := cfGetSSL(cr, z.ID); err == nil {
				ssl = mode
			}
			for j, rule := range rules {
				v := originRuleView(j, rule)
				v["zone"] = z.Name
				v["ssl"] = ssl
				perZone[i] = append(perZone[i], v)
			}
		})
		for i, z := range zones {
			if errs[i] != nil {
				zoneErrs = append(zoneErrs, map[string]any{
					"zone": z.Name, "error": safeErrText(errs[i].Error()),
				})
				continue
			}
			views = append(views, perZone[i]...)
		}
		// 有域名查失败时不缓存，免得缓存期内一直缺那个域名的规则。
		if len(zoneErrs) == 0 {
			cached := views
			if cached == nil {
				cached = []map[string]any{}
			}
			cfListCacheStore(cr, func(e *cfListCacheEntry) {
				e.originRules, e.originAt = cached, time.Now()
			})
		}
		return nil
	})
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if views == nil {
		views = []map[string]any{}
	}
	resp := map[string]any{"rules": views}
	if len(zoneErrs) > 0 {
		resp["zone_errors"] = zoneErrs
	}
	c.ok(resp)
}

// handleCFManageOriginAdd 新建回源规则：脚本 cf_add_origin_rule_menu 的
// 面板版——填回源端口、选 Zone、填域名前缀；可选改 SSL 模式；
// 先把域名 DNS 指到本机（开小黄云），再加回源端口规则。
func handleCFManageOriginAdd(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if !validPort(body.Port) {
		c.fail(http.StatusBadRequest, "端口无效")
		return
	}
	prefix := strings.Trim(strings.TrimSpace(body.Prefix), ".")
	if prefix == "" {
		c.fail(http.StatusBadRequest, "域名前缀不能为空")
		return
	}
	ssl := strings.TrimSpace(body.SSL)
	switch ssl {
	case "", "keep", "full", "flexible":
	default:
		c.fail(http.StatusBadRequest, "SSL 模式无效")
		return
	}
	var domain string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		domain = prefix + "." + zone.Name
		if !validDomain(domain) {
			return fmt.Errorf("域名无效：%s", domain)
		}
		if err := cfCheckOriginRoom(cr, zone.ID, domain); err != nil {
			return err
		}
		if ssl == "full" || ssl == "flexible" {
			if err := cfSetSSL(cr, zone.ID, ssl); err != nil {
				return err
			}
		}
		ip := hostPublicIP()
		if ip == "" {
			return fmt.Errorf("拿不到本机公网 IP，无法配 DNS")
		}
		if err := cfUpsertDNS(cr, zone.ID, domain, ip, true); err != nil {
			return err
		}
		return cfSetOriginPort(cr, zone.ID, domain, body.Port)
	})
	recordOp("新建回源规则", domain, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	if ssl == "" || ssl == "keep" {
		ssl = "保持当前"
	}
	c.ok(map[string]any{"domain": domain, "port": body.Port, "ssl": ssl})
}

// handleCFManageOriginUpdate 修改回源规则（v1.7.70）：按序号定位（核对域名/规则 id
// 与前端看到的一致才改），可改匹配域名（同步改写 expression 里的 http.host）、
// 回源端口与启用状态；整份 PUT 走 cfPutOriginRules，写后清 3 分钟列表缓存。
func handleCFManageOriginUpdate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	if !validPort(body.Port) {
		c.fail(http.StatusBadRequest, "端口无效")
		return
	}
	want := strings.ToLower(strings.Trim(strings.TrimSpace(body.Domain), "."))
	newDomain := strings.ToLower(strings.Trim(strings.TrimSpace(body.NewDomain), "."))
	if want == "" && strings.TrimSpace(body.RuleID) == "" {
		c.fail(http.StatusBadRequest, "缺少规则域名，请刷新")
		return
	}
	if newDomain != "" && !validDomain(newDomain) {
		c.fail(http.StatusBadRequest, "域名无效：%s", newDomain)
		return
	}
	var view map[string]any
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		rules, err := cfGetOriginRules(cr, zone.ID)
		if err != nil {
			return err
		}
		if body.Index < 0 || body.Index >= len(rules) {
			return fmt.Errorf("规则已变化，请刷新")
		}
		rule := obj(rules[body.Index])
		if rule == nil {
			return fmt.Errorf("无法读取回源规则")
		}
		oldDomain := parseOriginRuleDomain(str(rule["expression"]))
		// 列表可能过期：序号对应的规则必须还是前端看到的那条，否则不改。
		if (want != "" && !strings.EqualFold(oldDomain, want)) ||
			(body.RuleID != "" && str(rule["id"]) != body.RuleID) {
			return fmt.Errorf("规则已变化，请刷新")
		}
		updated := map[string]any{}
		for k, v := range rule {
			updated[k] = v
		}
		if newDomain != "" && !strings.EqualFold(newDomain, oldDomain) {
			expr := str(rule["expression"])
			if reOriginHost.MatchString(expr) {
				updated["expression"] = reOriginHost.ReplaceAllString(expr, `http.host eq "`+newDomain+`"`)
			} else {
				updated["expression"] = `(http.host eq "` + newDomain + `")`
			}
		}
		ap := map[string]any{}
		if oldAP := obj(rule["action_parameters"]); oldAP != nil {
			for k, v := range oldAP {
				ap[k] = v
			}
		}
		org := map[string]any{}
		if oldOrg := obj(ap["origin"]); oldOrg != nil {
			for k, v := range oldOrg {
				org[k] = v
			}
		}
		org["port"] = body.Port
		ap["origin"] = org
		updated["action_parameters"] = ap
		if body.Enabled != nil {
			updated["enabled"] = *body.Enabled
		}
		kept := append([]any{}, rules...)
		kept[body.Index] = updated
		if err := cfPutOriginRules(cr, zone.ID, kept); err != nil {
			return err
		}
		view = originRuleView(body.Index, updated)
		view["zone"] = zone.Name
		return nil
	})
	logged := newDomain
	if logged == "" {
		logged = want
	}
	recordOp("修改回源规则", logged, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"rule": view, "domain": view["domain"], "port": view["port"], "enabled": view["enabled"]})
}

// handleCFManageOriginDelete 删除回源规则：按序号删一条（核对域名/规则 id
// 与前端看到的一致才删），同时删掉
// 该域名的 DNS 解析（与脚本 cf_delete_origin_rule_menu 一致）。
func handleCFManageOriginDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body cfManageBody
	if !c.decode(&body) {
		return
	}
	want := strings.ToLower(strings.Trim(strings.TrimSpace(body.Domain), "."))
	if want == "" {
		c.fail(http.StatusBadRequest, "缺少规则域名，请刷新")
		return
	}
	var domain string
	var dnsWarn string
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		zone, ok := body.decodeZone(c, cr)
		if !ok {
			return errZoneResolve
		}
		rules, err := cfGetOriginRules(cr, zone.ID)
		if err != nil {
			return err
		}
		if body.Index < 0 || body.Index >= len(rules) {
			return fmt.Errorf("规则已变化，请刷新")
		}
		rule := obj(rules[body.Index])
		domain = parseOriginRuleDomain(str(rule["expression"]))
		if domain == "" {
			return fmt.Errorf("无法从回源规则中获取域名")
		}
		// 列表可能过期：序号对应的规则必须还是前端看到的那条，否则不删
		if !strings.EqualFold(domain, want) || (body.RuleID != "" && str(rule["id"]) != body.RuleID) {
			domain = ""
			return fmt.Errorf("规则已变化，请刷新")
		}
		kept := append(append([]any{}, rules[:body.Index]...), rules[body.Index+1:]...)
		if err := cfPutOriginRules(cr, zone.ID, kept); err != nil {
			return err
		}
		// DNS 只删面板自己建的那条（指向本机 IP 的 A/AAAA）；
		// 不是面板建的留着，并告诉用户（P2）。
		if skipped, err := cfDeleteOwnDNS(cr, zone.ID, domain); err != nil {
			return err
		} else if len(skipped) > 0 {
			dnsWarn = "以下 DNS 记录不是面板建的，已保留：" + strings.Join(skipped, "、")
		}
		return nil
	})
	recordOp("删除回源规则", domain, err)
	if err != nil {
		if err == errZoneResolve {
			return
		}
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	resp := map[string]any{"domain": domain}
	if dnsWarn != "" {
		resp["dns_warn"] = dnsWarn
	}
	c.ok(resp)
}

// handleCFManageServerIP 返回本机公网 IP（DNS 添加时默认填它）。
func handleCFManageServerIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ip": hostPublicIP()})
}
