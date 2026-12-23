package main

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
)

// Nginx、证书、Cloudflare 凭证的网页接口。

// ---- Nginx ----

func handleNginxStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	domain, port := nginxSubDomain()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     getNginxStatus(),
		"sub_domain": domain,
		"sub_port":   port,
		"has_sub":    pathExists(panelPaths().NginxSubConf),
	})
}

func handleNginxSites(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": listNginxSites()})
}

// handleNginxSubSite 修改订阅主站域名（证书 / 通配前缀 / 端口）。
// 改完立即生效：自动往新域名已有的 nginx 站点（普通站点、sites-enabled、
// 伪装站）注入订阅 include 并重载；所有用户的订阅地址由订阅主站配置现算，
// 导出一律同步成新域名。
func handleNginxSubSite(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Cert   string `json:"cert"`
		Prefix string `json:"prefix"`
		Port   int    `json:"port"`
	}
	if !c.decode(&body) {
		return
	}
	subMu.Lock()
	err := setSubSite(body.Cert, body.Prefix, body.Port)
	subMu.Unlock()
	detail := strings.TrimSpace(body.Cert)
	if body.Prefix != "" {
		detail += " / " + strings.TrimSpace(body.Prefix)
	}
	if body.Port > 0 {
		detail += fmt.Sprintf(":%d", body.Port)
	}
	recordOp("修改订阅域名", detail, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	domain, port := nginxSubDomain()
	c.ok(map[string]any{"sub_domain": domain, "sub_port": port, "sub_ready": subSiteReady()})
}

func handleNginxSite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	userSite := r.URL.Query().Get("user") == "1"
	content, err := readNginxSite(name, userSite)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "content": content,
		"protected": isProtectedSite(name)})
}

func handleNginxSave(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Name     string `json:"name"`
		Content  string `json:"content"`
		UserSite bool   `json:"user_site"`
	}
	if !c.decode(&body) {
		return
	}
	err := saveNginxSite(body.Name, body.Content, body.UserSite)
	recordOp("保存 Nginx 配置", body.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"status": getNginxStatus()})
}

func handleNginxDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Name     string `json:"name"`
		UserSite bool   `json:"user_site"`
	}
	if !c.decode(&body) {
		return
	}
	err := deleteNginxSite(body.Name, body.UserSite)
	recordOp("删除 Nginx 配置", body.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"sites": listNginxSites()})
}

func handleNginxProxy(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var spec proxySpec
	if !c.decode(&spec) {
		return
	}
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		name = strings.TrimPrefix(strings.TrimSpace(spec.Domain), "www.")
	}
	name = strings.NewReplacer(".", "-", " ", "-", ":", "-", "*", "wildcard").Replace(name)
	if !strings.HasSuffix(name, ".conf") {
		name += ".conf"
	}
	if !validConfName(name) {
		c.fail(http.StatusBadRequest, "文件名只能用字母、数字、- _ 和 .conf：%s", name)
		return
	}
	content, err := buildProxyConf(spec)
	if err != nil {
		c.fail(http.StatusBadRequest, "%s", err.Error())
		return
	}
	if err := saveNginxSite(name, content, false); err != nil {
		recordOp("新增反代站点", name, err)
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	recordOp("新增反代站点", fmt.Sprintf("%s → %s", spec.Domain, spec.Target), nil)
	c.ok(map[string]any{"name": name, "content": content, "sites": listNginxSites(),
		"status": getNginxStatus()})
}

func handleNginxService(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if !c.decode(&body) {
		return
	}
	err := nginxService(body.Action)
	if err == nil && body.Action != "stop" && body.Action != "disable" {
		// 启动/重载/重启 nginx 后确保默认 443 SNI 分流就绪。
		if e := ensureDefaultNginxSNI(); e != nil {
			log.Printf("nginx 服务 %s 后默认 SNI 443 分流未就绪: %v", body.Action, e)
		}
	}
	recordOp("nginx 服务", body.Action, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"status": getNginxStatus()})
}

func handleNginxLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	lines := 120
	if v := r.URL.Query().Get("lines"); v != "" {
		if n, err := parseIntSafe(v); err == nil {
			lines = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"log": nginxLogs(lines)})
}

// ---- 证书 ----

func handleCerts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		out := map[string]any{
			"certs":         listCerts(),
			"cf_configured": hasNamedCred(),
			"auto_renew":    certAutoRenewInfoForAPI(),
		}
		if first := firstNamedCredPublic(); first != nil {
			out["cf_hint"] = first.Hint
			if zones, err := cfZones(firstNamedCred()); err == nil {
				out["zones"] = zones
			} else {
				out["zones_error"] = safeErrText(err.Error())
			}
		}
		writeJSON(w, http.StatusOK, out)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
	}
}

// certIssueMu 防止两个人同时点「申请证书」把 acme.sh 搅在一起。
var certIssueMu sync.Mutex

func handleCertIssue(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var spec certIssueSpec
	if !c.decode(&spec) {
		return
	}
	if !certIssueMu.TryLock() {
		c.fail(http.StatusOK, "正在申请中，请等上一次结束")
		return
	}
	defer certIssueMu.Unlock()
	var item *certItem
	var logs string
	err := withCFOnce(spec.cfOnce, func(cr *cfCreds) error {
		var e error
		item, logs, e = issueCert(cr, spec)
		return e
	})
	if once, _ := spec.cfOnce.creds(); once != nil {
		logs = scrubCredText(logs, once)
	}
	recordOp("申请证书", func() string {
		if spec.Zone != "" {
			return spec.Zone + "/" + spec.Mode
		}
		return spec.Domain + "/" + spec.Mode
	}(), err)
	if err != nil {
		c.fail(http.StatusOK, "%s\n%s", safeErrText(err.Error()), logs)
		return
	}
	c.ok(map[string]any{"cert": item, "log": logs})
}

func handleCertDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Domain    string `json:"domain"`
		DeleteDNS bool   `json:"delete_dns"`
		cfOnce
	}
	if !c.decode(&body) {
		return
	}
	// 主面板操作子机时凭证按请求带来（cf_token / cf_email+cf_key），只用这一次。
	once, err := body.cfOnce.creds()
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	note, err := deleteCertWith(body.Domain, body.DeleteDNS, once)
	note = scrubCredText(note, once)
	err = scrubCredErr(err, once)
	recordOp("删除证书", body.Domain, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"note": note})
}

// handleCertRenew 立即续期一张证书。body 可带 cred_id（命名凭证 id）：
// 显式指定 > 该域名默认；续期成功后把用的命名凭证记为该域名默认。
func handleCertRenew(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Domain string `json:"domain"`
		CredID string `json:"cred_id"`
		cfOnce
	}
	if !c.decode(&body) {
		return
	}
	// 主面板操作子机时凭证按请求带来（cf_token / cf_email+cf_key），只用这一次。
	once, err := body.cfOnce.creds()
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	if !certIssueMu.TryLock() {
		c.fail(http.StatusOK, "正在处理证书操作，请等上一次结束")
		return
	}
	defer certIssueMu.Unlock()
	item, logs, credName, err := renewCertWith(body.Domain, body.CredID, once)
	logs = scrubCredText(logs, once)
	err = scrubCredErr(err, once)
	detail := body.Domain
	if credName != "" {
		detail += "（凭证：" + credName + "）"
	}
	recordOp("续期证书", detail, err)
	if err != nil {
		c.fail(http.StatusOK, "%s\n%s", safeErrText(err.Error()), safeErrText(logs))
		return
	}
	c.ok(map[string]any{"cert": item, "log": logs})
}

// handleCFCreds 管理命名凭证。
// GET：列出凭证（只返回 id、名字、kind 与掩码，不返回凭证值）+ 各域名默认映射。
// POST action=add：新增 {name, kind, token, email, key}（名字必填；
// 收到 global 字段也忽略，永远存命名凭证）；
// POST action=update：编辑凭证 {id, name, kind, token, email, key}（保留原 id；
// 同类型下 token / key 留空则保留原值；可改名、改类型、改令牌或密钥）；
// 返回脱敏后的 cred 与 acme_synced（是否顺手同步了本机 acme.sh account.conf）；
// POST action=rename：只改名 {id, name}（兼容保留）；
// POST action=delete：删除 {id}。id="global" 不存在，会报错
// （全局凭证已移除，旧的全局文件第一次读列表时已迁移成命名凭证）。
func handleCFCreds(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if r.Method == http.MethodGet {
		s := loadCredStore()
		public := make([]namedCredPublic, 0, len(s.Creds))
		for _, cred := range s.Creds {
			public = append(public, cred.public())
		}
		writeJSON(w, http.StatusOK, map[string]any{"creds": public, "defaults": s.Defaults})
		return
	}
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"` // add / update / rename / delete
		ID     string `json:"id"`
		Name   string `json:"name"`
		Kind   string `json:"kind"` // token / global（Global API Key 认证方式）
		Token  string `json:"token"`
		Email  string `json:"email"`
		Key    string `json:"key"`
		Global bool   `json:"global"` // 已废弃：收到也忽略，永远存命名凭证
	}
	if !c.decode(&body) {
		return
	}
	_ = body.Global
	switch body.Action {
	case "add":
		p, err := addNamedCred(&namedCred{Name: body.Name, Kind: body.Kind, Token: body.Token, Email: body.Email, Key: body.Key})
		if err != nil {
			c.fail(http.StatusBadRequest, "%s", err.Error())
			return
		}
		recordOp("添加凭证", body.Name, nil)
		c.ok(map[string]any{"cred": p})
	case "update":
		p, synced, err := updateNamedCred(&namedCred{ID: body.ID, Name: body.Name, Kind: body.Kind, Token: body.Token, Email: body.Email, Key: body.Key})
		if err != nil {
			c.fail(http.StatusBadRequest, "%s", err.Error())
			return
		}
		recordOp("修改凭证", body.Name, nil)
		c.ok(map[string]any{"cred": p, "acme_synced": synced})
	case "rename":
		if err := renameNamedCred(body.ID, body.Name); err != nil {
			c.fail(http.StatusBadRequest, "%s", err.Error())
			return
		}
		recordOp("凭证改名", body.Name, nil)
		c.ok(nil)
	case "delete":
		if err := deleteNamedCred(body.ID); err != nil {
			c.fail(http.StatusBadRequest, "%s", err.Error())
			return
		}
		recordOp("删除凭证", body.ID, nil)
		c.ok(nil)
	default:
		c.fail(http.StatusBadRequest, "未知操作")
	}
}

// ---- Cloudflare ----

// handleCFZonesOnce 用一次性凭证列出域名（填表用），凭证不保存。
// v1.7.59：同一凭证 3 分钟内走列表缓存（CF 管理 DNS 页切回 / 重开秒开），
// 点刷新带 refresh 强制重查。
func handleCFZonesOnce(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		cfOnce
		Refresh bool `json:"refresh"`
	}
	if !c.decode(&body) {
		return
	}
	// 已存命名凭证（cred_id）与一次性凭证二选一；都没给才报错
	if strings.TrimSpace(body.CredID) == "" {
		if cr, err := body.creds(); err != nil || cr == nil {
			if err == nil {
				err = fmt.Errorf("先填 Token 或 邮箱 + Global API Key")
			}
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
	}
	var zones []cfZone
	err := withCFOnce(body.cfOnce, func(cr *cfCreds) error {
		if !body.Refresh {
			if cached, ok := cfZonesCacheGet(cr); ok {
				zones = cached
				return nil
			}
		}
		if e := cfVerify(cr); e != nil {
			return e
		}
		z, e := cfZones(cr)
		if e != nil {
			return e
		}
		zones = z
		cfZonesCacheStore(cr, z)
		return nil
	})
	if err != nil {
		c.fail(http.StatusOK, "凭证不可用：%s", err.Error())
		return
	}
	if zones == nil {
		zones = []cfZone{}
	}
	c.ok(map[string]any{"zones": zones})
}

func handleCFStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	// configured = 至少有一条命名凭证；kind/hint 取按名字排序的第一条。
	first := firstNamedCredPublic()
	out := map[string]any{"configured": first != nil}
	if first == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["kind"] = first.Kind
	out["hint"] = first.Hint
	cr := firstNamedCred()
	if err := cfVerify(cr); err != nil {
		out["valid"] = false
		out["error"] = safeErrText(err.Error())
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["valid"] = true
	if zones, err := cfZones(cr); err == nil {
		out["zones"] = zones
	}
	if acct, err := cfAccountID(cr); err == nil {
		out["account"] = acct
		if tunnels, err := cfListTunnels(cr, acct); err == nil {
			var brief []map[string]any
			for _, t := range tunnels {
				brief = append(brief, map[string]any{
					"id": t.ID, "name": t.Name, "status": t.Status,
					"connections": len(t.Connections),
				})
			}
			out["tunnels"] = brief
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCFCred 是旧的单凭证保存接口，全局凭证已移除，不再接受保存/删除：
// 请用 /api/cf/creds（action=add/delete）管理命名凭证。
// 路由保留是为了让旧客户端拿到明确的提示，而不是静默失败。
func handleCFCred(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"` // save / delete
		Kind   string `json:"kind"`
		Token  string `json:"token"`
		Email  string `json:"email"`
		Key    string `json:"key"`
	}
	if !c.decode(&body) {
		return
	}
	switch body.Action {
	case "save", "delete":
		c.fail(http.StatusBadRequest, "全局凭证已移除，请在凭证列表里添加/删除命名凭证")
	default:
		c.fail(http.StatusBadRequest, "未知操作")
	}
}
