package main

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// 出口导出到手机：把出口的 OpenVPN 配置发给手机客户端直连，
// 流量不再经过服务器。配置原文一直存在 state.json 里
// （persistedTunnel.Config），存量出口也能直接导出。

var errExitGone = errors.New("这个出口不在了")
var errExitNoConfig = errors.New("这个出口没有存配置原文，重新创建出口后再导出")

type exitExport struct {
	Name     string `json:"name"`
	FileName string `json:"file_name"`
	Config   string `json:"config"`
}

// exportDropDirectives 是只对服务器本机有意义、手机客户端会拒绝或误用的指令：
// 读写本机文件、跑脚本、管理口、后台化。VPN Gate 原文里没有，防的是以后换来源。
var exportDropDirectives = map[string]bool{
	"management": true, "management-hold": true, "management-query-passwords": true,
	"log": true, "log-append": true, "status": true, "daemon": true, "writepid": true,
	"up": true, "down": true, "route-up": true, "route-pre-down": true, "ipchange": true,
	"script-security": true, "iproute": true, "ifconfig-noexec": true, "route-noexec": true,
	"route-nopull": true, "pull-filter": true, "setenv": true, "askpass": true,
	"auth-nocache": true, "chroot": true, "user": true, "group": true, "cd": true,
}

// buildExportOVPN 把建隧道用的配置改成手机能直接导入的单文件：
//   - 去注释、去空行、统一 LF：VPN Gate 原文 CRLF 且 2/3 是注释，粘贴导入更稳；
//   - 凭据内嵌成 <auth-user-pass>（面板起 openvpn 时走 --auth-user-pass 文件，
//     手机上没有那个文件）；
//   - data-ciphers 一定带上 cipher 指定的老算法（VPN Gate 是 AES-128-CBC，
//     不带的话 OpenVPN 2.6 内核的客户端协商失败）；
//   - 去掉只在服务器上有意义的指令。
//
// 实测（v1.7.34）：导出文件在 OpenVPN 2.6.14 与 Throne 1.4.6 内核上都能连上 VPN Gate。
func buildExportOVPN(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errExitNoConfig
	}
	lines := strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n")
	hasRemote := false
	hasAuthBlock := false
	cipher := ""
	inBlock := ""
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if inBlock != "" {
			if t == "</"+inBlock+">" {
				inBlock = ""
			}
			continue
		}
		if tag, ok := inlineOpenTag(t); ok {
			inBlock = tag
			if tag == "auth-user-pass" {
				hasAuthBlock = true
			}
			continue
		}
		f := strings.Fields(t)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "remote":
			hasRemote = true
		case "cipher":
			if len(f) > 1 {
				cipher = strings.ToUpper(f[1])
			}
		}
	}
	if !hasRemote {
		return "", errors.New("出口配置不完整（没有 remote），重新创建出口后再导出")
	}

	authBlock := []string{"<auth-user-pass>", "vpn", "vpn", "</auth-user-pass>"}
	out := make([]string, 0, len(lines))
	authDone := hasAuthBlock
	hasDataCiphers := false
	hasDCLine := hasDirective(lines, "data-ciphers") || hasDirective(lines, "ncp-ciphers")
	inBlock = ""
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if inBlock != "" {
			if t == "</"+inBlock+">" {
				inBlock = ""
				out = append(out, t)
			} else if t != "" {
				out = append(out, t)
			}
			continue
		}
		if tag, ok := inlineOpenTag(t); ok {
			inBlock = tag
			out = append(out, t)
			continue
		}
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		f := strings.Fields(t)
		key := f[0]
		if exportDropDirectives[key] {
			continue
		}
		switch key {
		case "auth-user-pass":
			if !authDone {
				out = append(out, authBlock...)
				authDone = true
			}
			continue
		case "data-ciphers", "ncp-ciphers":
			list := ""
			if len(f) > 1 {
				list = f[1]
			}
			if cipher != "" && !cipherListHas(list, cipher) {
				if list == "" {
					list = cipher
				} else {
					list += ":" + cipher
				}
			}
			if list == "" {
				continue
			}
			out = append(out, "data-ciphers "+list)
			hasDataCiphers = true
			continue
		}
		out = append(out, t)
		if key == "cipher" && !hasDataCiphers && !hasDCLine {
			out = append(out, "data-ciphers "+exportDataCiphers(cipher))
			hasDataCiphers = true
		}
	}
	if !authDone {
		out = append(out, authBlock...)
	}
	return strings.Join(out, "\n") + "\n", nil
}

// inlineOpenTag 识别 <ca>、<auth-user-pass> 这类内嵌块的开头行。
func inlineOpenTag(t string) (string, bool) {
	if len(t) < 3 || t[0] != '<' || t[len(t)-1] != '>' || strings.HasPrefix(t, "</") {
		return "", false
	}
	tag := strings.TrimSpace(t[1 : len(t)-1])
	if tag == "" || strings.ContainsAny(tag, " \t<>") {
		return "", false
	}
	return tag, true
}

func cipherListHas(list, cipher string) bool {
	for _, c := range strings.Split(list, ":") {
		if strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(c), "?"), cipher) {
			return true
		}
	}
	return false
}

// hasDirective 看配置里有没有（未注释的）某指令，用来避免 cipher 行后重复补。
func hasDirective(lines []string, key string) bool {
	for _, ln := range lines {
		f := strings.Fields(ln)
		if len(f) > 0 && f[0] == key {
			return true
		}
	}
	return false
}

// exportDataCiphers 与面板命令行传的一致，并保证含 cipher 指定的算法。
func exportDataCiphers(cipher string) string {
	list := "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
	if cipher != "" && !cipherListHas(list, cipher) {
		list += ":" + cipher
	}
	return list
}

func (m *Manager) exportExit(slot int) (exitExport, error) {
	for _, t := range m.Tunnels() {
		if t.Slot != slot {
			continue
		}
		node := t.node()
		cfg, err := buildExportOVPN(node.Config)
		if err != nil {
			return exitExport{}, err
		}
		name := exitLabel(t)
		fileName := node.CountryCode + "-" + node.HostName
		fileName = strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
				r == '.', r == '-', r == '_':
				return r
			default:
				return '-'
			}
		}, fileName)
		return exitExport{
			Name:     name,
			FileName: fileName + ".ovpn",
			Config:   cfg,
		}, nil
	}
	return exitExport{}, errExitGone
}

// apiExitExport 导出一个出口的 OpenVPN 配置给手机直连。
// 路由在 auth.Wrap + unlockGate 之后，仅管理员可达；
// 配置含凭据，不写日志。
func apiExitExport(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slot, err := strconv.Atoi(r.URL.Query().Get("slot"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slot 参数无效"})
			return
		}
		exp, err := m.exportExit(slot)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errExitGone) {
				status = http.StatusNotFound
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, exp)
	}
}
