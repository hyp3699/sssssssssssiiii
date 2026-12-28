package main

// 443 SNI 分流 stream 层判定（v1.9.9）。
//
// SNI 分流时 nginx stream 收 443：默认分支（其他 SNI）带 PROXY 头转给
// 回环上的 http 站点，由 http 层按真实 IP（CF 感知）判定；但偷自己
// 域名分支直转 Reality 入站、无 SNI 分支转伪装站，都不经过 http server
// 块。443 的地区/特定 IP 限制改走 nginx 层（防火墙 TCP 不再 drop）后，
// 这两条分支以前完全不受限。现在在 stream 里对这两条分支也判：
//   - 判定文件 fanout-stream-limit.conf（stream 上下文，被分流配置
//     include）：geo 按 $remote_addr（stream 没有 CF 头；直连 Reality/
//     扫描的对端就是真实来源）算出 $fanout_stream_allow_443，省份、
//     特定 IP、或模式来源与 http 层同一份状态、同一套与/或口径；
//   - 分流配置多两张 map：只对「无 SNI / 偷自己域名」分支看判定结果，
//     不允许就转到 fanout_stream_deny（唯一 server 标 down，nginx 不发
//     起连接、直接关闭客户端连接）；默认分支（http 站点，含 CDN 回源，
//     CDN 流量到 stream 时对端是 CF 段）不在 stream 判，交 http 层。
// 判定文件随 http 层 geo 一起由 syncNginxProvince 重写（保存/清除/
// 离线库刷新/CF 段刷新/分钟对账），校验失败一起回滚；分流配置重写
// 时（prepareNginxSNIForm）同一事务带上判定文件，保证 include 不落空。

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const (
	streamJudgePort     = 443
	streamDenyUpstream  = "fanout_stream_deny"
	streamAllowVar      = "fanout_stream_allow_443"
	streamJudgedVar     = "fanout_selfsteal_judged"
	streamUpstreamVar   = "fanout_selfsteal_upstream"
	streamLimitConfName = "fanout-stream-limit.conf"
)

func nginxStreamLimitConfPath() string {
	return filepath.Join(filepath.Dir(nginxStreamConfFile()), streamLimitConfName)
}

// streamLimitInputs 443 stream 判定要用的状态（与 http 层同源）。
type streamLimitInputs struct {
	provs  []string    // nginx 判定的允许省份（空 = 不限）
	custom []string    // 特定 IP（空 = 不限）
	or     bool        // 或模式（双设才生效）
	orSrc  *ipRestrict // 或模式下非特定 IP 的来源限制
}

func currentStreamLimitInputs() streamLimitInputs {
	var in streamLimitInputs
	if portProvinceModeOf(streamJudgePort) == "nginx" {
		in.provs = portAllowedProvincesOf(streamJudgePort)
	}
	in.custom = portCustomIPsOf(streamJudgePort)
	if len(in.provs) > 0 && orActiveProto(streamJudgePort, "tcp") {
		in.or = true
		if len(in.custom) == 0 {
			tcp, _, _, _ := portSourceRestricts(streamJudgePort)
			// 「仅 CDN IP」来源限制不参与 stream 和的或放行：CDN 回源走默认
			// SNI 分支交 http 层判，Reality/无 SNI 分支的正常客户端从不来自
			// CDN 边缘段；若按 CDN 源放行，等于给 CF Workers connect()
			// （对端是 CF 段）留门直接进 Reality/无 SNI（v1.10.3）。
			if tcp.Mode != "" && tcp.Mode != ipModeNone && tcp.Mode != ipModeCDN {
				r := tcp
				in.orSrc = &r
			}
		}
	}
	return in
}

func (in streamLimitInputs) active() bool { return len(in.provs) > 0 || len(in.custom) > 0 }

// renderNginxStreamLimit 生成 stream 判定文件（stream 上下文，无外壳）。
func renderNginxStreamLimit(in streamLimitInputs, db *provinceDBState) (string, error) {
	var b strings.Builder
	b.WriteString("# fanout 生成：443 SNI 分流 stream 层判定（偷自己 Reality / 无 SNI 伪装站分支），\n")
	b.WriteString("# 按对端 IP 判省份/特定 IP；其他 SNI（http 站点、含 CDN 回源）交给 http 层判。勿手改。\n")
	if !in.active() {
		fmt.Fprintf(&b, "geo $remote_addr $%s {\n    default 1;\n}\n", streamAllowVar)
		return b.String(), nil
	}
	exempt := append(append([]string{}, portProvExemptV4...), portProvExemptV6...)
	a, c := "1", "1"
	if len(in.provs) > 0 {
		v4, v6, err := provinceRangesToCIDRs(db, in.provs)
		if err != nil {
			return "", err
		}
		if len(v4) == 0 && len(v6) == 0 {
			return "", fmt.Errorf("所选省份在离线分省库里没有可用的 IP 段，请先更新离线分省库")
		}
		b.WriteString("geo $remote_addr $fanout_stream_prov_443 {\n    default 0;\n")
		for _, cidr := range append(append([]string{}, exempt...), append(v4, v6...)...) {
			fmt.Fprintf(&b, "    %s 1;\n", cidr)
		}
		b.WriteString("}\n")
		a = "$fanout_stream_prov_443"
	}
	if len(in.custom) > 0 {
		b.WriteString("geo $remote_addr $fanout_stream_custom_443 {\n    default 0;\n")
		seen := map[string]bool{}
		for _, cidr := range append(append([]string{}, exempt...), in.custom...) {
			if seen[cidr] || !validIPOrCIDR(cidr) || nginxGeoBadIP(cidr) {
				continue
			}
			seen[cidr] = true
			fmt.Fprintf(&b, "    %s 1;\n", cidr)
		}
		b.WriteString("}\n")
		if !in.or {
			c = "$fanout_stream_custom_443"
		}
	}
	if in.or && len(in.provs) > 0 {
		other := ""
		switch {
		case len(in.custom) > 0:
			other = "$fanout_stream_custom_443"
		case in.orSrc != nil && in.orSrc.Mode != ipModeCDN:
			switch in.orSrc.Mode {
			case ipModeIPv4:
				b.WriteString("map $remote_addr $fanout_stream_src_443 {\n    \"~:\" 0;\n    default 1;\n}\n")
			case ipModeIPv6:
				b.WriteString("map $remote_addr $fanout_stream_src_443 {\n    \"~:\" 1;\n    default 0;\n}\n")
			default:
				b.WriteString("geo $remote_addr $fanout_stream_src_443 {\n    default 0;\n")
				seen := map[string]bool{}
				for _, cidr := range sourceGeoRanges(*in.orSrc) {
					if seen[cidr] {
						continue
					}
					seen[cidr] = true
					fmt.Fprintf(&b, "    %s 1;\n", cidr)
				}
				b.WriteString("}\n")
			}
			other = "$fanout_stream_src_443"
		}
		if other != "" {
			fmt.Fprintf(&b, "map \"$fanout_stream_prov_443:%s\" $fanout_stream_or_443 {\n    \"0:0\" 0;\n    default 1;\n}\n", other)
			a = "$fanout_stream_or_443"
		}
	}
	fmt.Fprintf(&b, "map \"%s:%s\" $%s {\n    \"1:1\" 1;\n    default 0;\n}\n", a, c, streamAllowVar)
	return b.String(), nil
}

// renderStreamLimitCurrent 按当前状态渲染；离线库坏等渲染失败时返回错误。
func renderStreamLimitCurrent() (string, error) {
	return renderNginxStreamLimit(currentStreamLimitInputs(), provinceDBCurrent())
}

// streamLimitForSNIPlan 分流配置重写时同一事务要带上的判定文件内容。
// 渲染失败（比如离线库坏了）时保留现有文件；连文件都没有才写一份
// 不限的（include 不能落空，http 层同样判不了，界面/日志会报）。
func streamLimitForSNIPlan() (string, bool) {
	path := nginxStreamLimitConfPath()
	old, rerr := os.ReadFile(path)
	want, err := renderStreamLimitCurrent()
	if err != nil {
		if rerr == nil {
			return "", false
		}
		log.Printf("443 stream 层判定渲染失败，先写不限的占位（http 层判定同样未生效）: %v", err)
		want, _ = renderNginxStreamLimit(streamLimitInputs{}, nil)
	}
	if rerr == nil && string(old) == want {
		return "", false
	}
	return want, true
}

// streamConfHasJudgedBranches 现分流配置有没有不经 http 层的分支
// （无 SNI → 伪装站 / 偷自己域名 → Reality）。
func streamConfHasJudgedBranches(text string) bool {
	return strings.Contains(text, "\"\" 127.0.0.1:")
}

// streamJudgeInstalled 分流配置已接上 stream 判定（include + 判定 map）。
func streamJudgeInstalled(text string) bool {
	return strings.Contains(text, "$"+streamJudgedVar) && strings.Contains(text, streamLimitConfName)
}

// streamSNIActive SNI 分流 stream 配置在盘上生效。
func streamSNIActive() (string, bool) {
	if !selfStealStreamPresent() {
		return "", false
	}
	blob, err := os.ReadFile(nginxStreamConfFile())
	if err != nil {
		return "", false
	}
	return string(blob), true
}

// streamJudgeReady 443 的 nginx 层限制能不能完整生效：没有 SNI 分流，
// 或分流只有默认分支（全走 http 层），或分流已接上 stream 判定。
func streamJudgeReady() bool {
	text, ok := streamSNIActive()
	if !ok || !streamConfHasJudgedBranches(text) {
		return true
	}
	return streamJudgeInstalled(text)
}

var errStreamJudgeNotReady = fmt.Errorf("443 是 SNI 分流（偷自己 Reality / 无 SNI 伪装站分支不经 http 站点），stream 层判定还没装上（分流配置待重写），443 的地区/特定 IP 限制对这两条分支暂不生效；稍后重试或在系统页重新应用 SNI 分流")

// streamJudgeNotReadyErr 保存 443 nginx 层限制前的门：stream 判定没
// 装上时拒绝（不放任 Reality/无 SNI 分支不受限，旧状态不动）。
func streamJudgeNotReadyErr(port int) error {
	if port == streamJudgePort && !streamJudgeReady() {
		return errStreamJudgeNotReady
	}
	return nil
}

// streamLimitResidual 状态已无 443 限制（比如 SSH 菜单清了状态但没改成
// 文件）而 stream 判定文件还带限制：分钟对账据此重写成不限。
func streamLimitResidual() bool {
	if currentStreamLimitInputs().active() {
		return false
	}
	blob, err := os.ReadFile(nginxStreamLimitConfPath())
	if err != nil {
		return false
	}
	t := string(blob)
	return strings.Contains(t, "fanout_stream_prov_443") || strings.Contains(t, "fanout_stream_custom_443")
}
