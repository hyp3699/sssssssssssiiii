package main

// v1.7.41：Cloudflare 凭证只存在主面板，操作子机时按请求经 mTLS 带过去。
//
// 凭证列表 / 状态 / 读域名这类纯 Cloudflare API 的接口带着
// X-Fanout-Server 也在主面板本机处理（不出主机）；要在子机本地落地的
// 操作（申请/续期证书、开 CDN、开固定隧道、CF 管理里用到子机 IP 或本机
// 隧道的那些）照旧转给子机，主面板把请求体里的 cred_id 换成该凭证的值
// （cf_token / cf_email + cf_key，即子机早就认的一次性凭证字段）。子机按
// 一次性凭证用：只在内存里用这一次，acme.sh 的保存用完即删，错误里的
// 凭证值换成 ***，不落盘、不进日志。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// cfChildMinVersion 续期证书 / 删证书顺带删 DNS / 删入站顺带删 CDN
// 这三处子机从 v1.7.41 起才认一次性凭证字段，老子机会忽略掉再报「先选凭证」。
const cfChildMinVersion = "v1.7.41"

// selfStealChildMinVersion 建偷自己节点子机最低版本：更老的子机不认
// self_steal 字段，会悄悄建成借第三方站点的普通 Reality。
const selfStealChildMinVersion = "v1.7.40"

// nodeExtrasChildMinVersion 建节点新细项（备注 / 监听 / 外部地址 / 传输与 TLS /
// Reality 细项 / 嗅探 / 绑定出站 / 限额）子机最低版本：更老的子机不认识
// 这些字段，会悄悄建成默认参数的节点。
const nodeExtrasChildMinVersion = "v1.7.63"

func rawNumNonZero(m map[string]json.RawMessage, k string) bool {
	v, ok := m[k]
	if !ok {
		return false
	}
	var f float64
	if json.Unmarshal(v, &f) == nil {
		return f != 0
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		s = strings.TrimSpace(s)
		return s != "" && s != "0"
	}
	return false
}

// createBodyNeedsV1763 判断建节点请求体里有没有新细项的非默认值。
// 界面每次都会带 listen="::"、remark=""、sniff=false 这类默认值，不能算。
func createBodyNeedsV1763(m map[string]json.RawMessage) bool {
	if l := rawString(m, "listen"); l != "" && l != "::" {
		return true
	}
	if fp := rawString(m, "reality_fp"); fp != "" && fp != "firefox" {
		return true
	}
	for _, k := range []string{"remark", "external_host", "path", "host", "xhttp_mode", "service_name",
		"alpn", "tls_min", "tls_max", "reality_private_key", "reality_short_ids", "reality_max_time_diff", "bound_outbound"} {
		if rawString(m, k) != "" {
			return true
		}
	}
	for _, k := range []string{"tcp_fast_open", "disable_sni", "allow_insecure", "ech", "sniff"} {
		if rawBool(m, k) {
			return true
		}
	}
	for _, k := range []string{"external_port", "traffic_gb", "expire_days"} {
		if rawNumNonZero(m, k) {
			return true
		}
	}
	return false
}

// masterCFPath 这些接口只读写主面板的凭证 / 只调 Cloudflare API，
// 选了子机也在主面板本机处理。
func masterCFPath(p string) bool {
	switch p {
	case "/api/cf", "/api/cf/cred", "/api/cf/creds", "/api/cf/zones":
		return true
	}
	return false
}

// cfForwardRule 转给子机时要不要补凭证：
// implicit 没带任何凭证时按主面板的默认补（同 withCFOnce / 续期的默认规则）；
// needNew 子机要 ≥ cfChildMinVersion 才认。
type cfForwardRule struct {
	implicit func(m map[string]json.RawMessage) *cfCreds
	needNew  bool
}

func rawString(m map[string]json.RawMessage, k string) string {
	var s string
	if v, ok := m[k]; ok {
		_ = json.Unmarshal(v, &s)
	}
	return strings.TrimSpace(s)
}

func rawBool(m map[string]json.RawMessage, k string) bool {
	var b bool
	if v, ok := m[k]; ok {
		_ = json.Unmarshal(v, &b)
	}
	return b
}

func firstCredImplicit(map[string]json.RawMessage) *cfCreds { return firstNamedCred() }

func cfForwardRuleFor(p string) (cfForwardRule, bool) {
	switch {
	case p == "/api/cf/manage/server-ip":
		return cfForwardRule{}, false
	case strings.HasPrefix(p, "/api/cf/manage/"),
		p == "/api/nodes/cdn", p == "/api/nodes/tunnel":
		return cfForwardRule{implicit: firstCredImplicit}, true
	case p == "/api/certs/issue":
		return cfForwardRule{implicit: func(m map[string]json.RawMessage) *cfCreds {
			switch rawString(m, "mode") {
			case "ip", "self":
				return nil
			}
			return firstNamedCred()
		}}, true
	case p == "/api/certs/renew":
		return cfForwardRule{needNew: true, implicit: func(m map[string]json.RawMessage) *cfCreds {
			cr, _, _, err := resolveRenewCreds(rawString(m, "domain"), "")
			if err != nil {
				return nil
			}
			return cr
		}}, true
	case p == "/api/certs/delete":
		return cfForwardRule{needNew: true, implicit: func(m map[string]json.RawMessage) *cfCreds {
			if !rawBool(m, "delete_dns") {
				return nil
			}
			return firstNamedCred()
		}}, true
	case p == "/api/nodes/delete":
		return cfForwardRule{needNew: true, implicit: func(m map[string]json.RawMessage) *cfCreds {
			if !rawBool(m, "remove_cdn") {
				return nil
			}
			return firstNamedCred()
		}}, true
	case p == "/api/nodes/create":
		return cfForwardRule{}, true
	}
	return cfForwardRule{}, false
}

// childVersionOK 子机版本 ≥ min；版本未知（老心跳没带 / dev 构建）放行。
func childVersionOK(ver, min string) bool {
	ver = strings.TrimSpace(ver)
	if ver == "" || ver == "dev" {
		return true
	}
	if _, ok := parseSemver(ver); !ok {
		return true
	}
	return !versionLess(ver, min)
}

// rewriteForwardBody 改写转给子机的请求体：cred_id 换成凭证值、
// 没带凭证时补默认凭证、偷自己建节点检查子机版本。
// 返回 nil 表示原样转发。错误信息不含凭证值。
func rewriteForwardBody(p string, raw []byte, childVer string) ([]byte, error) {
	rule, ok := cfForwardRuleFor(p)
	if !ok || len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, nil
	}
	if p == "/api/nodes/create" {
		if rawBool(m, "self_steal") && !childVersionOK(childVer, selfStealChildMinVersion) {
			return nil, fmt.Errorf("子机版本 %s 太旧，偷自己要先升级到 %s 以上", childVer, selfStealChildMinVersion)
		}
		if createBodyNeedsV1763(m) && !childVersionOK(childVer, nodeExtrasChildMinVersion) {
			return nil, fmt.Errorf("子机版本 %s 太旧，添加节点的新选项（备注 / 监听 / 外部地址 / 传输与 TLS / Reality 细项 / 嗅探 / 绑定出站 / 限额）要先升级到 %s 以上", childVer, nodeExtrasChildMinVersion)
		}
		return nil, nil
	}
	// 自己填了一次性凭证：原样转（子机早就认这几个字段）。
	if rawString(m, "cf_token") != "" || rawString(m, "cf_email") != "" || rawString(m, "cf_key") != "" {
		if rule.needNew && !childVersionOK(childVer, cfChildMinVersion) {
			return nil, fmt.Errorf("子机版本 %s 太旧，这个操作要先升级到 %s 以上", childVer, cfChildMinVersion)
		}
		return nil, nil
	}
	var cr *cfCreds
	if id := rawString(m, "cred_id"); id != "" {
		c := namedCredByID(id)
		if c == nil {
			return nil, fmt.Errorf("凭证不存在（可能已被删除）")
		}
		cr = c.toCF()
	} else if rule.implicit != nil {
		cr = rule.implicit(m)
	}
	if cr == nil {
		return nil, nil
	}
	if rule.needNew && !childVersionOK(childVer, cfChildMinVersion) {
		return nil, fmt.Errorf("子机版本 %s 太旧，这个操作要先升级到 %s 以上", childVer, cfChildMinVersion)
	}
	delete(m, "cred_id")
	put := func(k, v string) {
		b, _ := json.Marshal(v)
		m[k] = b
	}
	if cr.Kind == "global" {
		put("cf_email", cr.Email)
		put("cf_key", cr.Key)
	} else {
		put("cf_token", cr.Token)
	}
	return json.Marshal(m)
}

// prepareChildForward 读出并按需改写转给子机的请求体（只处理
// cfForwardRuleFor 列出的 POST 接口，其余不读 body，大上传照样流式）。
// 返回 false 时已写好错误响应。
func (s *serverStore) prepareChildForward(w http.ResponseWriter, r *http.Request, e serverEntry, p string) bool {
	if r.Method != http.MethodPost || r.Body == nil {
		return true
	}
	if _, ok := cfForwardRuleFor(p); !ok {
		return true
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, agentMaxBody))
	_ = r.Body.Close()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求太大"})
		return false
	}
	ver := ""
	if st := s.statusOf(e.ID); st.Info != nil {
		ver = st.Info.Version
	}
	next, err := rewriteForwardBody(p, raw, ver)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": e.Name + "：" + err.Error()})
		return false
	}
	if next == nil {
		next = raw
	}
	r.Body = io.NopCloser(bytes.NewReader(next))
	r.ContentLength = int64(len(next))
	return true
}
