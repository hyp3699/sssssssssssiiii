package main

// X-Forwarded-For 采信开关下发。
//
// 新内核缺省不采信 XFF（来源 IP = TCP 对端），直连节点客户端
// 伪造不了来源 IP，IP 限制认得准。经 CDN / 固定隧道 / 临时隧道
// 进来的连接 TCP 对端是 Cloudflare 边缘，真实 IP 只在 XFF 里：
// 这类节点显式下发 trusted_x_forwarded_for=true 还原真实 IP
// （日志、路由 source 规则用；CDN 节点 IP 限制仍禁用，见
// nodeIPLimitBlockReason，不因为能还原就解禁）。
// 旧内核没有这个字段（下发会 FATAL），且旧内核采信客户端自带
// XFF——HTTP 类传输节点设 IP 限制时给警告（nodeIPLimitWarn）。
//
// 字段写在入站文件里：transport 类（http/ws/grpc/httpupgrade/
// xhttp）在 transport.trusted_x_forwarded_for，naive 在入站顶层
// 同名字段。CDN 开关只改链接文件、不碰入站，所以靠对账收敛：
// 开/关 CDN、隧道后立刻对账一次，后台每分钟再对账（存量 CDN
// 节点在内核升级后自动补上，内核降级 / 关 CDN 后自动摘掉，
// 不留旧内核会 FATAL 的字段）。直连节点上的同名字段一律摘掉
// （含手改的）：默认不信任是既定口径，要采信就得走面板的
// CDN / 隧道标记。

import (
	"log"
	"strings"
)

// xffTransportTypes 是支持 transport.trusted_x_forwarded_for 的传输。
var xffTransportTypes = map[string]bool{
	"http": true, "ws": true, "grpc": true, "httpupgrade": true, "xhttp": true,
}

// nodeBehindProxy 节点流量是否经 CDN / 隧道进来（TCP 对端不是
// 真实客户端，真实 IP 只在 XFF 里）。
func nodeBehindProxy(n *node) bool {
	if len(n.CDNDomains) > 0 || n.Quick {
		return true
	}
	for _, l := range n.Links {
		if strings.Contains(l, "Tunnel-") {
			return true
		}
	}
	return false
}

// nodeWantsTrustedXFF 该节点入站要不要下发 trusted_x_forwarded_for=true。
func nodeWantsTrustedXFF(n *node) bool {
	return trustedXFFReady() && nodeBehindProxy(n)
}

// applyTrustedXFF 按 want 改一份入站文档的采信开关，返回有没有改动。
// want=false 时摘掉字段（回到缺省不采信）；没有 transport 的
// 入站（tcp/quic 等）不碰，naive 字段在入站顶层。
func applyTrustedXFF(doc map[string]any, want bool) bool {
	changed := false
	for _, ib := range inboundsOf(doc) {
		if str(ib["type"]) == "naive" {
			if want {
				if ib["trusted_x_forwarded_for"] != true {
					ib["trusted_x_forwarded_for"] = true
					changed = true
				}
			} else if _, ok := ib["trusted_x_forwarded_for"]; ok {
				delete(ib, "trusted_x_forwarded_for")
				changed = true
			}
			continue
		}
		tr := obj(ib["transport"])
		if tr == nil || !xffTransportTypes[str(tr["type"])] {
			continue
		}
		if want {
			if tr["trusted_x_forwarded_for"] != true {
				tr["trusted_x_forwarded_for"] = true
				changed = true
			}
		} else if _, ok := tr["trusted_x_forwarded_for"]; ok {
			delete(tr, "trusted_x_forwarded_for")
			changed = true
		}
	}
	return changed
}

// syncTrustedXFF 对账全部节点的 XFF 采信开关：该开的补上、
// 不该开的摘掉，改了的走 saveNodeDoc（check 不过回滚），
// 有改动 reload 一次。单个节点失败只记日志，不挡别的节点。
func syncTrustedXFF() {
	confMu.Lock()
	defer confMu.Unlock()
	nodes, err := listNodes()
	if err != nil {
		return
	}
	changed := false
	for _, n := range nodes {
		doc, err := readNodeDoc(n.File)
		if err != nil {
			continue
		}
		if !applyTrustedXFF(doc, nodeWantsTrustedXFF(n)) {
			continue
		}
		if err := saveNodeDoc(n.File, doc); err != nil {
			log.Printf("同步 %s 的 XFF 采信开关失败: %v", n.File, err)
			continue
		}
		changed = true
	}
	if changed {
		_ = applySingboxReload()
	}
}

// nodeHTTPTransport 节点是不是 HTTP 类传输（XFF 能进来的那类）：
// http/ws/grpc/httpupgrade/xhttp 传输、naive、http 入站。
func nodeHTTPTransport(n *node) bool {
	return xffTransportTypes[n.Transport] || n.Protocol == "naive" || n.Protocol == "http"
}

// nodeIPLimitWarn 旧内核期间的 IP 限制警告（空 = 无警告）。
// 旧内核采信客户端自带的 X-Forwarded-For，HTTP 类传输的来源 IP
// 可被伪造、限制可被绕过——是警告不是禁用：这类节点已有在用
// 的限制，禁用会砸现有配置；换新内核（缺省不采信 XFF）后警告
// 自动消失。已被 nodeIPLimitBlockReason 禁用的节点不重复警告。
func nodeIPLimitWarn(n *node) string {
	if trustedXFFReady() || !nodeHTTPTransport(n) {
		return ""
	}
	if nodeIPLimitBlockReason(n) != "" {
		return ""
	}
	return "警告：当前内核版本旧，会采信客户端自带的 X-Forwarded-For，这类 HTTP 传输的来源 IP 可被伪造，IP 限制可被绕过；换成新版 -xhttp-limiter 内核后默认不采信，警告自动消失"
}
