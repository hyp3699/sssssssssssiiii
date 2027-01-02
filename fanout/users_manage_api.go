package main

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
)

// 订阅用户相关的网页接口。

// handleSubs 列出订阅用户，顺带给出选中入站用的清单。
func handleSubs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	subs := listSubscribers()
	if subs == nil {
		subs = []subscriber{}
	}
	nodes, _ := listNodes()
	type nodeBrief struct {
		File  string `json:"file"`
		Tag   string `json:"tag"`
		Kind  string `json:"kind"`
		Port  int    `json:"port"`
		Users int    `json:"users"`
	}
	var briefs []nodeBrief
	for _, n := range nodes {
		// SNI 分流入站只听回环后端，对外端口是 PublicPort（443）。
		port := n.Port
		if n.PublicPort > 0 {
			port = n.PublicPort
		}
		briefs = append(briefs, nodeBrief{File: n.File, Tag: n.Tag, Kind: n.Kind,
			Port: port, Users: len(n.Users)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"subs": subs, "nodes": briefs, "sub_ready": subSiteReady(), "can_add_user": !isPairedSub()})
}

// handleSubAdd 添加用户：挂到选中的入站上，生成链接与订阅。
// 只许主面板添加：已配对的子机拒绝（切子机完整面板与直登子机面板都一样）。
func handleSubAdd(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	if isPairedSub() {
		c.fail(http.StatusForbidden, "子机不能添加用户，请到主面板添加")
		return
	}
	var req subAddRequest
	if !c.decode(&req) {
		return
	}
	subMu.Lock()
	sub, err := addSubscriber(req)
	subMu.Unlock()
	recordOp("添加用户", strings.Join(req.Files, ",")+" → "+req.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"sub": sub})
}

// handleSubDelete 删用户。
func handleSubDelete(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Name         string `json:"name"`
		PreserveData bool   `json:"preserve_data"`
	}
	if !c.decode(&body) {
		return
	}
	subMu.Lock()
	err := deleteSubscriber(body.Name, body.PreserveData)
	subMu.Unlock()
	recordOp("删除用户", body.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(nil)
}

// handleSubRebuild 重新把用户挂回全部入站（修「用户协议丢了」）。
func handleSubRebuild(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Name  string `json:"name"`
		Reset string `json:"reset"` // "" 重建 / uuid / path
	}
	if !c.decode(&body) {
		return
	}
	op := "重建用户订阅"
	switch body.Reset {
	case "uuid":
		op = "重置用户 UUID"
	case "path":
		op = "重置订阅路径"
	case "":
	default:
		c.fail(http.StatusOK, "未知操作")
		return
	}
	subMu.Lock()
	sub, err := rebuildSubscriberWith(body.Name, body.Reset == "uuid", body.Reset == "path")
	subMu.Unlock()
	recordOp(op, body.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"sub": sub})
}

// handleSubAutoJoin 开关「新节点自动加入」（默认开）。
func handleSubAutoJoin(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Name string `json:"name"`
		On   bool   `json:"on"`
	}
	if !c.decode(&body) {
		return
	}
	if !validUserName(body.Name) || isXUserDir(body.Name) ||
		!pathExists(filepath.Join(panelPaths().URLDir, body.Name, body.Name+"-uuid")) {
		c.fail(http.StatusOK, "用户不存在")
		return
	}
	subMu.Lock()
	err := setUserAutoJoin(body.Name, body.On)
	subMu.Unlock()
	recordOp("新节点自动加入", body.Name, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(map[string]any{"auto_join": body.On})
}

// ---- 操作日志 ----

func handleOPLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ops": opsSince(r.URL.Query().Get("since"))})
}

// ---- 系统 ----

// handleSystem 系统页数据：概览、服务状态、可选出站、防火墙。
func handleSystem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	out := map[string]any{
		"overview":  systemOverviewInfo(),
		"services":  serviceStates(),
		"quick":     listQuickTunnels(),
		"outbounds": foreignOutbounds(),
		"firewall":  firewallSnapshot(),
		"basepath":  currentBasePath(),
		"cf_global": pathExists(panelPaths().CFGlobalFile),
		"cf_token":  pathExists(panelPaths().CFTokenFile),
		// 已放行端口「管理 → 连接地区限制」复用离线分省库状态与全局开关（避免弹窗先闪一下缺库）。
		"province_db":       provinceDBStatusNow(),
		"province_settings": loadProvinceSettings(),
	}
	writeJSON(w, http.StatusOK, out)
}

// handleSystemService 启停 / 重启 / 重载 sing-box 与 nginx。
func handleSystemService(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Unit   string `json:"unit"`
		Action string `json:"action"`
	}
	if !c.decode(&body) {
		return
	}
	unit := strings.TrimSpace(body.Unit)
	switch unit {
	case singbox.Service, "nginx", "fanout":
	default:
		c.fail(http.StatusBadRequest, "只能操作 sing-box / nginx / fanout")
		return
	}
	err := controlService(unit, body.Action)
	invalidateServiceCaches()
	recordOp("服务操作", unit+" "+body.Action, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	// 重启 sing-box 之后再确认一次配置没坏
	if unit == singbox.Service && (body.Action == "restart" || body.Action == "start") {
		if err := singboxCheck(); err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
	}
	c.ok(map[string]any{"services": serviceStates()})
}

// handleSystemLogs 看服务日志。
func handleSystemLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	unit := strings.TrimSpace(r.URL.Query().Get("unit"))
	lines := 120
	if v := strings.TrimSpace(r.URL.Query().Get("lines")); v != "" {
		if n, err := parseIntSafe(v); err == nil {
			lines = n
		}
	}
	switch unit {
	case "", singbox.Service, "nginx", "fanout":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不支持的服务"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"log": serviceLogs(unit, lines)})
}

// handleFirewall 看端口放行状态；POST {action:"sync"} 一键补齐，
// {action:"allow"} 放行（file：单个节点；port：指定端口），
// {action:"close"} 关闭端口，{action:"setip"} 设置端口 IP 限制，
// {action:"listening"} 列出监听中未放行的端口。
func handleFirewall(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"firewall": firewallSnapshot()})
	case http.MethodPost:
		c := newAPICtx(w, r)
		var body struct {
			Action string   `json:"action"`
			File   string   `json:"file"`
			Port   int      `json:"port"`
			Proto  string   `json:"proto"`   // tcp | udp | both（空默认 both）
			IPMode string   `json:"ip_mode"` // none | custom | ipv4 | ipv6 | cdn（空默认 none）
			IPs    string   `json:"ips"`     // 特定 IP，空格/逗号分隔
			CDN    []string `json:"cdn"`     // CDN 厂商：cloudflare | gcore | aws（空表示全部）
			Both   *bool    `json:"both"`    // setcombine：true 两个都满足（与），false 满足一个（或）
		}
		if !c.decode(&body) {
			return
		}
		switch body.Action {
		case "sync":
			n, err := syncFirewall()
			recordOp("防火墙", fmt.Sprintf("补齐 %d 条放行", n), err)
			if err != nil {
				c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
				return
			}
			c.ok(map[string]any{"count": n, "firewall": firewallSnapshot()})
		case "allow":
			if body.File != "" {
				n, _, err := loadNode(body.File)
				if err != nil {
					c.fail(http.StatusOK, "%s", err.Error())
					return
				}
				if n.Quick {
					c.fail(http.StatusOK, "临时隧道端口只听本机回环、不对外放行，流量只经 cloudflared 隧道进来")
					return
				}
				// 与 setNodePort / 建节点同口径：按 kindNetProtos 判定 TCP/UDP/双协议
				// （WireGuard、Hysteria2、TUIC、QUIC 是 UDP；xhttp-udp-tls / naiveproxy 两个都放）。
				protos := kindNetProtos(n.Kind)
				// 放行对外端口：SNI 分流入站只听回环，放行 443 而不是后端端口。
				fwPort := n.Port
				if n.PublicPort > 0 {
					fwPort = n.PublicPort
				}
				for _, proto := range protos {
					err = allowPort(fwPort, proto)
					recordOp("放行端口", fmt.Sprintf("%d/%s", fwPort, proto), err)
					if err != nil {
						c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
						return
					}
				}
				c.ok(map[string]any{"firewall": firewallSnapshot()})
				return
			}
			if body.Port <= 0 {
				c.fail(http.StatusOK, "请传 file 或 port")
				return
			}
			if qn := quickPortNode(body.Port); qn != nil {
				c.fail(http.StatusOK, "端口 %d 是临时隧道入站端口，只听本机回环、不对外放行", body.Port)
				return
			}
			warning, syncRes, err := setPortIPRestriction(body.Port, body.Proto, body.IPMode, splitIPs(body.IPs), body.CDN)
			recordOp("放行端口", fmt.Sprintf("%d/%s/%s", body.Port, body.Proto, body.IPMode), err)
			if err != nil {
				c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
				return
			}
			// 同时启用了特定 IP 与地区限制：禁止「两个都满足」，自动改成「满足其一放行」。
			if w, oerr := autoPersistForcedCombineOr(body.Port); oerr != nil {
				warning = joinWarnText(warning, "同时启用了特定 IP 与地区限制，已按「满足其一放行」生效，但开关状态保存失败："+oerr.Error())
			} else if w != "" {
				warning = joinWarnText(warning, w)
			}
			if len(portAllowedProvincesOf(body.Port)) > 0 {
				if err := reapplyPortCombine(body.Port); err != nil {
					c.fail(http.StatusOK, "端口已放行，但重算连接限制组合规则失败：%s", safeErrText(err.Error()))
					return
				}
			}
			resp := map[string]any{"firewall": firewallSnapshot()}
			if syncRes != nil {
				resp["cdn_sync"] = syncRes
			}
			if warning != "" {
				resp["warning"] = warning
			}
			c.ok(resp)
		case "close":
			if body.Port <= 0 {
				c.fail(http.StatusOK, "端口无效")
				return
			}
			err := closePortProto(body.Port, body.Proto)
			recordOp("关闭端口", fmt.Sprintf("%d/%s", body.Port, body.Proto), err)
			if err != nil {
				c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
				return
			}
			c.ok(map[string]any{"firewall": firewallSnapshot()})
		case "setip":
			if body.Port <= 0 {
				c.fail(http.StatusOK, "端口无效")
				return
			}
			if isSSHPort(body.Port) {
				c.fail(http.StatusOK, "SSH 端口 %d 的 IP 限制不能改，怕断连", body.Port)
				return
			}
			if qn := quickPortNode(body.Port); qn != nil {
				c.fail(http.StatusOK, "端口 %d 是临时隧道入站端口，只听本机回环、不对外放行", body.Port)
				return
			}
			warning, syncRes, err := setPortIPRestriction(body.Port, body.Proto, body.IPMode, splitIPs(body.IPs), body.CDN)
			recordOp("设置端口 IP 限制", fmt.Sprintf("%d/%s/%s", body.Port, body.Proto, body.IPMode), err)
			if err != nil {
				c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
				return
			}
			// 同时启用了特定 IP 与地区限制：禁止「两个都满足」，自动改成「满足其一放行」。
			if w, oerr := autoPersistForcedCombineOr(body.Port); oerr != nil {
				warning = joinWarnText(warning, "同时启用了特定 IP 与地区限制，已按「满足其一放行」生效，但开关状态保存失败："+oerr.Error())
			} else if w != "" {
				warning = joinWarnText(warning, w)
			}
			if len(portAllowedProvincesOf(body.Port)) > 0 {
				if err := reapplyPortCombine(body.Port); err != nil {
					c.fail(http.StatusOK, "IP 限制已保存，但重算连接限制组合规则失败：%s", safeErrText(err.Error()))
					return
				}
			}
			resp := map[string]any{"firewall": firewallSnapshot()}
			if syncRes != nil {
				resp["cdn_sync"] = syncRes
			}
			if warning != "" {
				resp["warning"] = warning
			}
			c.ok(resp)
		case "setcombine":
			// 组合方式开关：both=true 两个都满足（与，默认），false 满足一个（或）
			if body.Port <= 0 || body.Both == nil {
				c.fail(http.StatusOK, "端口无效")
				return
			}
			if isSSHPort(body.Port) {
				c.fail(http.StatusOK, "SSH 端口 %d 的限制组合不能改，怕断连", body.Port)
				return
			}
			warning, err := setPortLimitCombine(body.Port, *body.Both)
			recordOp("端口限制组合", fmt.Sprintf("%d/%s", body.Port, map[bool]string{true: "两个都满足", false: "满足一个"}[*body.Both]), err)
			if err != nil {
				code := http.StatusOK
				if errors.Is(err, errCombineBothForbidden) {
					code = http.StatusBadRequest
				}
				c.fail(code, "%s", safeErrText(err.Error()))
				return
			}
			resp := map[string]any{"firewall": firewallSnapshot(), "limit_or": portLimitOr(body.Port)}
			if warning != "" {
				resp["warning"] = warning
			}
			c.ok(resp)
		case "listening":
			list, ssOK := listeningUnallowed()
			c.ok(map[string]any{"listening": list, "ss_ok": ssOK, "cdn": cdnSetsStatus(), "firewall": firewallSnapshot()})
		default:
			c.fail(http.StatusBadRequest, "未知操作")
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET / POST"})
	}
}

func parseIntSafe(s string) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("不是数字")
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}
