package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
)

// VLESS 流控（v1.7.27）。
//
// 参照 s-ui / 3x-ui：flow 是每个用户（client）上的字段，入站里全部用户保持一致；
// 选项只有 无 / xtls-rprx-vision（sing-box 不认 Xray 的 xtls-rprx-vision-udp443）。
// Vision 只能跑在 TCP 无传输层 + TLS / Reality 上：ws / grpc / http / httpupgrade /
// xhttp / quic 都不行。本构建（v1.14.9-xhttp-limiter）实测：
//   - TCP 无 TLS + vision：连接时报 "vision: not a valid supported TLS connection"；
//   - TLS / Reality + VLESS 加密 + vision：同样报错（加密把连接包成 *encryption.CommonConn），
//     而 sing-box check 全部通过，所以只能在面板里挡。
// 因此只开放 vless-reality（TCP）与 vless-tcp-tls 两种入站（vless-tcp-tls 的自签证书走 pcs 固定校验，
// 正规证书与自签证书均可，默认流控为无、显式选 vision 才开），且 VLESS 加密开着时一律无流控。
//
// v1.7.28：sing-box 分支（hyp3699/sssssssssssiiii 16094ac 起的 -xhttp-limiter 构建，Release v1.14.9-xhttp-limiter 已重发）
// 照 Xray 做了 Vision over VLESS 加密（TLS / Reality / 裸 TCP 均可，与 Xray 客户端互通实测通过）。
// 版本号不变（仍是 v1.14.9），新构建在 `sing-box version` 的 Tags 里带标记
// with_vless_vision_encryption：本机内核带这个标记才允许 加密 + Vision，
// 老内核照旧（开加密去 flow、加密时拒 vision）。判断按二进制大小 / 修改时间缓存。

const visionFlow = "xtls-rprx-vision"

// visionEncBuildTag 是 sing-box 分支构建里表示「支持 Vision + VLESS 加密」的标记 build tag。
const visionEncBuildTag = "with_vless_vision_encryption"

// visionEncSupported 报告本机 sing-box 内核是否支持 Vision + VLESS 加密（单测可替换）。
var visionEncSupported = func() bool { return singboxBinVisionEnc(panelPaths().Bin) }

var visionEncCache struct {
	sync.Mutex
	key string
	val bool
}

// singboxBinVisionEnc 跑一次 `sing-box version` 看 Tags 行有没有标记，按二进制大小 / 修改时间缓存；
// 换内核后自动重查。跑不起来算不支持（不缓存，下次再试）。
func singboxBinVisionEnc(bin string) bool {
	fi, err := os.Stat(bin)
	if err != nil {
		return false
	}
	key := bin + "|" + strconv.FormatInt(fi.Size(), 10) + "|" + strconv.FormatInt(fi.ModTime().UnixNano(), 10)
	visionEncCache.Lock()
	defer visionEncCache.Unlock()
	if visionEncCache.key == key {
		return visionEncCache.val
	}
	out, err := adminExec(bin, "version")
	if err != nil {
		return false
	}
	visionEncCache.key, visionEncCache.val = key, versionOutHasVisionEnc(out)
	return visionEncCache.val
}

// versionOutHasVisionEnc 从 `sing-box version` 输出的 "Tags: a,b,c" 行里找标记。
func versionOutHasVisionEnc(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Tags:") {
			continue
		}
		for _, tag := range strings.Split(strings.TrimPrefix(line, "Tags:"), ",") {
			if strings.TrimSpace(tag) == visionEncBuildTag {
				return true
			}
		}
	}
	return false
}

// flowKinds 是能选流控的入站类型。
func flowKind(kind string) bool { return kind == "vless-reality" || kind == "vless-tcp-tls" }

// parseFlowValue 把界面 / API 传来的值规范成 "" 或 visionFlow；"none" / "无" 视为空。
func parseFlowValue(v string) (string, error) {
	switch strings.TrimSpace(v) {
	case "", "none", "无":
		return "", nil
	case visionFlow:
		return visionFlow, nil
	}
	return "", fmt.Errorf("不支持的流控 %q", strings.TrimSpace(v))
}

// resolveCreateFlow 决定新建入站时用户的 flow。
// raw 为空 = 该类型默认：Reality+TCP 是 vision（与脚本 xtls-reality 模板一致），
// TCP+TLS 是无（与 v1.7.11 起的旧行为一致）；开了 VLESS 加密默认无。
// raw = "none" 显式无；raw = vision 显式开（加密开着且内核不支持 Vision + 加密时报错）。
func resolveCreateFlow(kind, raw string, enc bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw != "" && !flowKind(kind) {
		return "", fmt.Errorf("流控只对 VLESS TCP+TLS / TCP+Reality 开放")
	}
	flow, err := parseFlowValue(raw)
	if err != nil {
		return "", err
	}
	if raw == "" && kind == "vless-reality" {
		flow = visionFlow
	}
	if flow != "" && enc {
		if raw == "" {
			return "", nil // 默认值遇到加密：自动无流控（Vision + 加密要显式选）
		}
		if !visionEncSupported() {
			return "", errVisionEncUnsupported
		}
	}
	return flow, nil
}

// errVisionEncUnsupported：本机内核是老构建，不支持 Vision + VLESS 加密。
var errVisionEncUnsupported = fmt.Errorf("本机 sing-box 内核不支持 VLESS 加密 + Vision 流控，请先更新 sing-box 内核（脚本 sb → 8 → 3 限速版）")

// setInboundFlow 把入站全部用户（含占位用户）的 flow 改成同一个值；
// 之后加的用户按第一个用户复制字段，自然继承。返回是否有改动。
func setInboundFlow(ib map[string]any, flow string) bool {
	users, _ := ib["users"].([]any)
	changed := false
	for _, u := range users {
		m := obj(u)
		if m == nil {
			continue
		}
		if flow == "" {
			if _, ok := m["flow"]; ok {
				delete(m, "flow")
				changed = true
			}
		} else if str(m["flow"]) != flow {
			m["flow"] = flow
			changed = true
		}
	}
	return changed
}

// stripFlowInLinks 去掉 vless:// 链接里的 flow 参数（开 VLESS 加密时用）。
func stripFlowInLinks(content string) string {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "vless://") {
			continue
		}
		q := strings.IndexByte(line, '?')
		if q < 0 {
			continue
		}
		end := len(line)
		if h := strings.IndexByte(line[q:], '#'); h >= 0 {
			end = q + h
		}
		parts := strings.Split(line[q+1:end], "&")
		kept := parts[:0]
		for _, p := range parts {
			if strings.HasPrefix(p, "flow=") {
				continue
			}
			kept = append(kept, p)
		}
		lines[i] = line[:q+1] + strings.Join(kept, "&") + line[end:]
	}
	return strings.Join(lines, "\n")
}
