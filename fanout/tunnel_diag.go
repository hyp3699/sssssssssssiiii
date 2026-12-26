package main

// 隧道自查（v1.5.29）：vless-xhttp 在系统页显示运行中、有域名，
// 但客户端走这条隧道连不上。本地侧逐项验证，断在哪一步就写清楚；
// 公网探测只报实际状态码，不把“边缘有响应”说成“隧道能用”
// （quickTunnelProbe 只看状态码不是 502/530/1033 就算通的老毛病）。

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type quickDiagStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

var quickDiagProbeTimeout = 8 * time.Second
var quickDiagListenTimeout = 2 * time.Second

// quickProbeBaseURL 可测：默认打公网域名，测试时指到本地 httptest 服务。
var quickProbeBaseURL = func(domain string) string { return "https://" + domain + "/" }

// quickDiagLookupHost 可测：默认走系统 DNS，测试时桩掉
// （沙箱的 DNS 对任意域名都返回地址，测“解析失败”只能桩）。
var quickDiagLookupHost = net.LookupHost

// v1.8.9：新单元写 127.0.0.1（入站只听 IPv4 回环，localhost 可能先解析到
// ::1 连不上），旧单元是 localhost，两种都认。
var quickDiagURLPortRe = regexp.MustCompile(`--url https?://(?:localhost|127\.0\.0\.1):(\d+)`)

// quickDiag 按顺序验证一条 cf隧道，返回每一步的通过/失败与人话原因。
// 入站文件不存在时直接返回错误（调用方按 gone 处理：关旧弹窗、刷新列表）。
func quickDiag(file string) ([]quickDiagStep, error) {
	n, _, err := loadNode(file)
	if err != nil {
		return nil, err
	}
	lp := panelPaths()
	steps := []quickDiagStep{
		{Name: "入站文件存在", OK: true,
			Detail: fmt.Sprintf("配置文件 %s 正常，%s，监听 %s:%d", n.File, n.Kind, n.Listen, n.Port)},
	}
	// 2. 配置校验：整个配置目录过 sing-box check，不过就整个都载入不了。
	if err := singboxCheck(); err != nil {
		steps = append(steps, quickDiagStep{Name: "配置校验通过", OK: false,
			Detail: fmt.Sprintf("sing-box check 没过，sing-box 可能没载入任何新配置：%v", err)})
	} else {
		steps = append(steps, quickDiagStep{Name: "配置校验通过", OK: true,
			Detail: "sing-box check -C 全部通过"})
	}
	// 3. 监听端口真的在监听：sing-box 载入了这个入站才会在 127.0.0.1 上监听。
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(n.Port))
	conn, err := net.DialTimeout("tcp", addr, quickDiagListenTimeout)
	if err != nil {
		steps = append(steps, quickDiagStep{Name: "监听端口在监听", OK: false,
			Detail: fmt.Sprintf("%s 没在监听：sing-box 可能没载入这个入站（重载没生效或进程用的还是旧配置），先点重载或重启 sing-box 再试", addr)})
	} else {
		_ = conn.Close()
		steps = append(steps, quickDiagStep{Name: "监听端口在监听", OK: true,
			Detail: fmt.Sprintf("%s 已监听，sing-box 载入了这个入站", addr)})
	}
	// 4. 单元文件里的 --url 端口与入站端口一致（v1.5.27 的旧 bug 就是
	// 单元里没有 --url，切换报成功、隧道却没起来）。
	unit := quickUnitForNode(n)
	unitBlob, err := os.ReadFile(filepath.Join(lp.QuickUnitDir, unit+".service"))
	if err != nil {
		steps = append(steps, quickDiagStep{Name: "单元回源端口一致", OK: false,
			Detail: "单元文件不存在，隧道没启动过，先点启动"})
	} else if m := quickDiagURLPortRe.FindStringSubmatch(string(unitBlob)); m == nil {
		steps = append(steps, quickDiagStep{Name: "单元回源端口一致", OK: false,
			Detail: "单元文件里没有 --url，cloudflared 不知道把流量转给哪个端口（单元文件损坏），先点重启重建单元"})
	} else if m[1] != fmt.Sprint(n.Port) {
		steps = append(steps, quickDiagStep{Name: "单元回源端口一致", OK: false,
			Detail: fmt.Sprintf("单元回源到本机端口 %s，但入站监听的是 %d，两边对不上，先点重启重建单元", m[1], n.Port)})
	} else {
		steps = append(steps, quickDiagStep{Name: "单元回源端口一致", OK: true,
			Detail: fmt.Sprintf("单元 --url 指向本机回环端口 %d，与入站端口一致", n.Port)})
	}
	// 5. 域名已拿到。
	domain, _, _ := quickTunnelState(unit)
	if domain == "" {
		detail := "还没有分配域名：隧道没起来或正在等域名，先看日志/守护日志里的失败原因"
		if lf := quickReadFail(unit); lf != "" {
			detail += "（最后失败原因：" + quickFailReason(lf) + "）"
		}
		steps = append(steps, quickDiagStep{Name: "域名已拿到", OK: false, Detail: detail})
	} else {
		steps = append(steps, quickDiagStep{Name: "域名已拿到", OK: true, Detail: domain})
	}
	// 6. 链接与入站一致：链接文件里的隧道链接逐项对照入站配置
	// （uuid、path、域名、连接地址）与面板当前应生成的格式。
	// 7. 公网域名探测：只报实际状态码。502/530/1033 是 Cloudflare 边缘
	// 没接通隧道；其他状态码只是“边缘已响应”，不能证明 VLESS 通，
	// 也不能证明不通——VLESS 通不通用客户端实际连一次才算。
	if domain != "" {
		steps = append(steps, quickDiagLinkStep(n, domain))
		steps = append(steps, quickDiagProbe(domain))
	}
	// 8. 链接里的连接地址能不能解析：隧道链接的 add 是优选域名
	// （cdnPreferredHost），它解析不了，所有隧道都连不上。
	if addrs, err := quickDiagLookupHost(cdnPreferredHost); err != nil || len(addrs) == 0 {
		steps = append(steps, quickDiagStep{Name: "链接连接地址可解析", OK: false,
			Detail: fmt.Sprintf("链接里的连接地址 %s 解析失败：%v（客户端连的第一个地址就找不到）", cdnPreferredHost, err)})
	} else {
		steps = append(steps, quickDiagStep{Name: "链接连接地址可解析", OK: true,
			Detail: fmt.Sprintf("%s 解析到 %s", cdnPreferredHost, strings.Join(addrs, "、"))})
	}
	return steps, nil
}

// quickFailReason 取 .lastfail 里的原因行（格式是 时间\n原因\n日志…，
// 第一行是时间，第二行才是原因）。
func quickFailReason(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) >= 2 {
		return lines[1]
	}
	return s
}

// parseQuickLinkFields 把一条隧道链接拆成字段表（备注 fragment 不参与
// 比对：它只是显示用的国旗+名字，不影响连通）。vmess 是 base64 JSON，
// vless/trojan 是标准 URI。uuid 统一叫 "uuid"，trojan 的密码叫 "password"。
func parseQuickLinkFields(link string) (map[string]string, error) {
	if strings.HasPrefix(link, "vmess://") {
		raw := strings.TrimPrefix(link, "vmess://")
		if i := strings.IndexByte(raw, '#'); i >= 0 {
			raw = raw[:i]
		}
		blob, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			blob, err = base64.RawURLEncoding.DecodeString(raw)
			if err != nil {
				return nil, fmt.Errorf("vmess 链接解不开")
			}
		}
		var vm map[string]any
		if err := json.Unmarshal(blob, &vm); err != nil {
			return nil, fmt.Errorf("vmess 链接解不开")
		}
		out := map[string]string{}
		for k, v := range vm {
			if k == "ps" {
				continue
			}
			out[k] = fmt.Sprint(v)
		}
		if id, ok := out["id"]; ok {
			out["uuid"] = id
			delete(out, "id")
		}
		return out, nil
	}
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("链接解析失败：%v", err)
	}
	out := map[string]string{}
	if u.User != nil {
		if name := u.User.Username(); name != "" {
			if u.Scheme == "trojan" {
				out["password"] = name
			} else {
				out["uuid"] = name
			}
		}
	}
	if u.Hostname() != "" {
		out["add"] = u.Hostname()
	}
	if u.Port() != "" {
		out["port"] = u.Port()
	}
	for k, vs := range u.Query() {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out, nil
}

// quickDiagLinkStep 比对链接文件里的隧道链接与入站配置：
// uuid/path/域名/连接地址逐项对照，还要发现“链接与面板当前应生成的
// 格式不一致”（比如多了 mode=auto——quickRefreshLink 从来不加它，
// 只有 xhttp-reality 那种直连链接才带；mode=auto 本身是合法默认值，
// 一般不是不通的原因，但说明这条链接不是面板刚生成的干净链接）。
func quickDiagLinkStep(n *node, domain string) quickDiagStep {
	const name = "链接与入站一致"
	urlFile := nodeURLFile(n)
	blob, err := os.ReadFile(urlFile)
	if err != nil {
		return quickDiagStep{Name: name, OK: false,
			Detail: "读不到链接文件，先点重载/启动重新生成链接"}
	}
	var actual string
	for _, line := range strings.Split(string(blob), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && isQuickLink(line) {
			actual = line
		}
	}
	if actual == "" {
		return quickDiagStep{Name: name, OK: false,
			Detail: "链接文件里没有隧道链接，先点重载/启动重新生成链接"}
	}
	expected, err := quickTunnelLink(n, domain)
	if err != nil {
		return quickDiagStep{Name: name, OK: false, Detail: fmt.Sprintf("生成对照链接失败：%v", err)}
	}
	actualFields, err := parseQuickLinkFields(actual)
	if err != nil {
		return quickDiagStep{Name: name, OK: false,
			Detail: fmt.Sprintf("链接文件里的隧道链接解析失败（%v），建议点重载重新生成一份干净的链接", err)}
	}
	expectedFields, err := parseQuickLinkFields(expected)
	if err != nil {
		return quickDiagStep{Name: name, OK: false, Detail: fmt.Sprintf("生成对照链接失败：%v", err)}
	}
	var problems []string
	describe := func(key, a, e string) string {
		switch key {
		case "uuid":
			return fmt.Sprintf("uuid 对不上：链接里是 %s，入站里是 %s（凭据不对，服务端直接拒绝，客户端怎么都连不上）", a, e)
		case "password":
			return "密码对不上：链接里的密码与入站里的不一致（凭据不对，服务端直接拒绝）"
		case "path":
			return fmt.Sprintf("path 对不上：链接里是 %s，入站里是 %s（路径不对，入站认不出这次请求）", a, e)
		case "sni", "host":
			return fmt.Sprintf("%s 对不上：链接里是 %s，当前隧道域名是 %s（域名换了，链接还是旧的，点重载重新生成）", key, a, e)
		case "add":
			return fmt.Sprintf("连接地址对不上：链接里是 %s，面板用的是 %s", a, e)
		default:
			return fmt.Sprintf("%s 对不上：链接里是 %s，应是 %s", key, a, e)
		}
	}
	for k, e := range expectedFields {
		a, ok := actualFields[k]
		if !ok {
			problems = append(problems, fmt.Sprintf("链接里少了 %s（应是 %s）", k, e))
			continue
		}
		if a != e {
			problems = append(problems, describe(k, a, e))
		}
	}
	for k, a := range actualFields {
		if _, ok := expectedFields[k]; !ok {
			if k == "mode" {
				problems = append(problems, fmt.Sprintf("链接里多了 mode=%s：面板当前生成的不带这个参数（可能是旧版或客户端改过的链接）；mode=auto 本身是合法默认值，一般不是不通的原因，但建议点重载重新生成一份干净的链接", a))
			} else {
				problems = append(problems, fmt.Sprintf("链接里多了 %s=%s（面板当前不会生成这个参数，可能是旧版或手改的链接，建议点重载重新生成）", k, a))
			}
		}
	}
	if len(problems) > 0 {
		return quickDiagStep{Name: name, OK: false, Detail: strings.Join(problems, "；")}
	}
	return quickDiagStep{Name: name, OK: true,
		Detail: "链接与入站一致（uuid、path、域名、连接地址都对得上）"}
}

func quickDiagProbe(domain string) quickDiagStep {
	client := &http.Client{Timeout: quickDiagProbeTimeout}
	resp, err := client.Get(quickProbeBaseURL(domain))
	if err != nil {
		return quickDiagStep{Name: "公网域名探测", OK: false,
			Detail: fmt.Sprintf("打不到 https://%s/：%v（可能是本机出口问题，也可能是域名还没生效）", domain, err)}
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 502, 530, 1033:
		return quickDiagStep{Name: "公网域名探测", OK: false,
			Detail: fmt.Sprintf("状态码 %d：Cloudflare 边缘没接通这条隧道（回源失败），本地侧没问题的话就是边缘/隧道链路断了", resp.StatusCode)}
	default:
		return quickDiagStep{Name: "公网域名探测", OK: true,
			Detail: fmt.Sprintf("状态码 %d：边缘已响应；这是入站对非 VLESS 探测请求的回答，不能证明 VLESS 通，也不能证明不通——VLESS 通不通以客户端实际连一次为准", resp.StatusCode)}
	}
}

// handleQuickDiag GET /api/quick/diag?file=...：返回自查步骤。
func handleQuickDiag(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	file := strings.TrimSpace(r.URL.Query().Get("file"))
	steps, err := quickDiag(file)
	if err != nil {
		m := map[string]any{"error": safeErrText(err.Error())}
		if isNodeGoneErr(err) {
			m["gone"] = true
		}
		writeJSON(w, http.StatusOK, m)
		return
	}
	ok := true
	for _, s := range steps {
		if !s.OK {
			ok = false
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"steps": steps, "ok": ok})
}
