package main

// 端口「允许连接的 IP」（IP 来源限制）与「连接地区限制」的组合方式
// （v1.9.5）：界面开关「两个都满足」默认开启 = 与逻辑（两个都满足才
// 放行，v1.9.4 现状）；关闭 = 或逻辑（满足其中一个就放行，两个都
// 不满足才拒绝）。状态存 user_limits.json 的 port_limit_or（只记或
// 模式的端口，缺失 = 与，老数据升级语义不变）。
//
// 或逻辑只在同一协议上两项限制都实际设置时生效：某协议 IP 来源
// 不限制（或该协议没放行）时，该协议仍只按地区限制判定，开关不
// 影响单项限制。实现办法是给每一层判定补上「另一项的放行」：
//
//   - nftables 地区判定：地区 drop 链 fanout_prov_input 里，drop 之前
//     先加来源命中 accept（口径与 script_input 的来源 accept 一致），
//     来源命中跳过地区 drop；script_input 里另加地区集合 accept
//     （comment fanout_prov_or_<port>），地区命中但来源不命中时靠它
//     过防火墙拦截的默认 drop。两个都不命中被地区 drop 丢弃。
//     base chain 的 accept 只结束本链判定，后面的 input/script_input
//     与 fail2ban 等别的 base chain 照常判定，不绕过其他防护。
//   - nginx 地区判定：geo 地区变量与来源变量取或（map 合并，来源
//     按原始对端 $realip_remote_addr 判定，与防火墙来源限制同口径），
//     两个都为 0 才 403；防火墙侧同样补地区集合 accept，让地区命中
//     但来源不命中的连接能到达 nginx。
//
// 任一项变更（来源/地区/开关/CDN 段同步/离线库刷新）都重算该端口
// 规则；SSH 菜单清除限制时开关状态与或规则一并清掉。

import (
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
)

// errCombineBothForbidden 同时启用特定 IP 与地区限制时不允许「两个都满足」
// （与模式）。用户明确要求：这种组合只允许「满足其一放行」（或模式）。
var errCombineBothForbidden = errors.New("同时开启特定 IP 与地区限制时，不能启用「两个都满足」，请改为满足其一或先关闭其中一项")

// combineAutoOrWarnText 后开启第二项限制时自动切回或模式的提示文案。
const combineAutoOrWarnText = "该端口同时启用了特定 IP 与地区限制，不能用「两个都满足」，已自动改为「满足其一放行」"

// portLimitOrStored 状态文件里实际存的开关（true = 或模式）。
func portLimitOrStored(port int) bool {
	if !validPort(port) {
		return false
	}
	return loadUserLimits().PortLimitOr[strconv.Itoa(port)]
}

// portHasCustomIPLimit 该端口是否启用了「特定 IP」限制：nginx 网页端口的
// port_custom_ips，或防火墙来源模式为 custom。
func portHasCustomIPLimit(port int) bool {
	if len(portCustomIPsOf(port)) > 0 {
		return true
	}
	tcp, udp, _, _ := portSourceRestricts(port)
	return tcp.Mode == ipModeCustom || udp.Mode == ipModeCustom
}

// portCombineForcedOr 该端口是否「特定 IP + 地区限制」同时启用（强制或模式、
// 禁止「两个都满足」）。
func portCombineForcedOr(port int) bool {
	if len(portAllowedProvincesOf(port)) == 0 {
		return false
	}
	return portHasCustomIPLimit(port)
}

// portLimitOr 该端口实际生效是否或模式（开关「两个都满足」关闭）：状态里
// 记为或，或同时启用了特定 IP 与地区限制（强制按或口径，存量数据也不会
// 因 or=false 而锁死）。
func portLimitOr(port int) bool {
	if !validPort(port) {
		return false
	}
	if loadUserLimits().PortLimitOr[strconv.Itoa(port)] {
		return true
	}
	return portCombineForcedOr(port)
}

// setPortLimitOrState 写开关状态（false = 删除该项，恢复默认与）。
func setPortLimitOrState(port int, or bool) error {
	userLimitMu.Lock()
	defer userLimitMu.Unlock()
	st := loadUserLimits()
	if st.PortLimitOr == nil {
		st.PortLimitOr = map[string]bool{}
	}
	key := strconv.Itoa(port)
	if or {
		st.PortLimitOr[key] = true
	} else {
		delete(st.PortLimitOr, key)
	}
	return saveUserLimits(st)
}

// autoPersistForcedCombineOr 同时启用了特定 IP 与地区限制、或开关还没
// 落盘时补写 port_limit_or=true，返回要告诉用户的提示（不需要时为空）。
func autoPersistForcedCombineOr(port int) (string, error) {
	if !portCombineForcedOr(port) || portLimitOrStored(port) {
		return "", nil
	}
	if err := setPortLimitOrState(port, true); err != nil {
		return "", err
	}
	return combineAutoOrWarnText, nil
}

// joinWarnText 把两段提示拼成一段（空串跳过）。
func joinWarnText(a, b string) string {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "；" + b
	}
}

// normalizeForcedPortLimitOr 分钟对账：同时启用特定 IP 与地区限制的端口
// 把存量 or=false 补写成 true（渲染/判定已按有效或口径，这里让状态一致）。
func normalizeForcedPortLimitOr() {
	for ps := range portAllowedProvinces() {
		port, err := strconv.Atoi(ps)
		if err != nil || !validPort(port) {
			continue
		}
		if !portCombineForcedOr(port) || portLimitOrStored(port) {
			continue
		}
		if err := setPortLimitOrState(port, true); err != nil {
			log.Printf("端口 %d 同时启用特定 IP 与地区限制，自动切或模式状态保存失败: %v", port, err)
			continue
		}
		if err := reapplyPortCombine(port); err != nil {
			log.Printf("端口 %d 自动切或模式后重算规则失败: %v", port, err)
		}
	}
}

// portSourceRestricts 读某端口当前 IP 来源限制（解析 script_input 的
// accept 规则；地区或规则不算来源限制，parseAcceptRule 已排除）。
// tcpOn/udpOn 表示该协议有放行规则。
func portSourceRestricts(port int) (tcp, udp ipRestrict, tcpOn, udpOn bool) {
	tcp, udp = ipRestrict{Mode: ipModeNone}, ipRestrict{Mode: ipModeNone}
	for _, ap := range parseAllowedPorts(nftChain("inet filter script_input")) {
		if ap.Port == port {
			tcp, udp, tcpOn, udpOn = ap.TCPIP, ap.UDPIP, ap.TCP, ap.UDP
			break
		}
	}
	if ips := portCustomIPsOf(port); len(ips) > 0 {
		tcp = ipRestrict{Mode: ipModeCustom, Detail: strings.Join(ips, " ")}
		tcpOn = true
	}
	return tcp, udp, tcpOn, udpOn
}

// orActiveProtos 或模式下真正双设的协议（地区已设 + 该协议来源受限）。
// 与模式或地区未设返回空。nginx 判定只涉及 tcp。
// 同时启用了特定 IP 与地区限制时 portLimitOr 恒为真（强制或口径），
// 渲染时不会误走与模式。
func orActiveProtos(port int) []string {
	if len(portAllowedProvincesOf(port)) == 0 || !portLimitOr(port) {
		return nil
	}
	tcp, udp, tcpOn, udpOn := portSourceRestricts(port)
	var out []string
	if tcpOn && tcp.Mode != "" && tcp.Mode != ipModeNone {
		out = append(out, "tcp")
	}
	if udpOn && udp.Mode != "" && udp.Mode != ipModeNone {
		out = append(out, "udp")
	}
	return out
}

func orActiveProto(port int, proto string) bool {
	for _, p := range orActiveProtos(port) {
		if p == proto {
			return true
		}
	}
	return false
}

// cdnVendorsFromDetail 把来源限制 Detail（"Cloudflare" / "Gcore IPv4" /
// "Cloudflare + AWS IPv6"）拆回厂商 → 是否含 v4/v6。
func cdnVendorsFromDetail(detail string) map[string][2]bool {
	out := map[string][2]bool{}
	for _, part := range strings.Split(detail, " + ") {
		part = strings.TrimSpace(part)
		for _, v := range cdnVendors {
			switch part {
			case v.label:
				out[v.key] = [2]bool{true, true}
			case v.label + " IPv4":
				cur := out[v.key]
				cur[0] = true
				out[v.key] = cur
			case v.label + " IPv6":
				cur := out[v.key]
				cur[1] = true
				out[v.key] = cur
			}
		}
	}
	return out
}

// sourceMatchExprs 来源限制对应的 nft 匹配表达式（不含 dport/accept），
// 与 buildAllowSpecs 生成的 accept 规则同口径。custom 按族分组，
// 某族没有 IP 时该族来源永不命中（不生成表达式）。
func sourceMatchExprs(r ipRestrict) []string {
	switch r.Mode {
	case ipModeCustom:
		var v4, v6 []string
		for _, ip := range strings.Fields(r.Detail) {
			if !validIPOrCIDR(ip) {
				continue
			}
			if strings.Contains(ip, ":") {
				v6 = append(v6, ip)
			} else {
				v4 = append(v4, ip)
			}
		}
		var out []string
		if len(v4) > 0 {
			out = append(out, "ip saddr { "+strings.Join(v4, ", ")+" }")
		}
		if len(v6) > 0 {
			out = append(out, "ip6 saddr { "+strings.Join(v6, ", ")+" }")
		}
		return out
	case ipModeCDN:
		vendors := cdnVendorsFromDetail(r.Detail)
		var out []string
		for _, v := range cdnVendors {
			fams, ok := vendors[v.key]
			if !ok {
				continue
			}
			if fams[0] {
				out = append(out, "ip saddr @"+v.set4)
			}
			if fams[1] {
				out = append(out, "ip6 saddr @"+v.set6)
			}
		}
		return out
	case ipModeIPv4:
		return []string{"meta nfproto ipv4"}
	case ipModeIPv6:
		return []string{"meta nfproto ipv6"}
	}
	return nil
}

// orSourceAcceptSpecs 或模式下地区 drop 链里要加的来源命中 accept
// 规则原文（匹配部分 + dport，不含 accept/comment）。只含双设协议。
func orSourceAcceptSpecs(port int) []string {
	return orSourceAcceptSpecsProtos(port, nil)
}

// orSourceAcceptSpecsProtos 同 orSourceAcceptSpecs，只含指定协议
// （nginx 判定端口 UDP 走 nft 时只加 UDP 的来源命中 accept）。
func orSourceAcceptSpecsProtos(port int, only []string) []string {
	protos := orActiveProtos(port)
	if len(only) > 0 {
		var f []string
		for _, pr := range protos {
			for _, o := range only {
				if pr == o {
					f = append(f, pr)
				}
			}
		}
		protos = f
	}
	if len(protos) == 0 {
		return nil
	}
	tcp, udp, _, _ := portSourceRestricts(port)
	byProto := map[string]ipRestrict{"tcp": tcp, "udp": udp}
	var out []string
	for _, proto := range protos {
		for _, expr := range sourceMatchExprs(byProto[proto]) {
			out = append(out, fmt.Sprintf("%s %s dport %d", expr, proto, port))
		}
	}
	return out
}

// orRegionAcceptComment script_input 里地区集合 accept 的 comment 标记。
func orRegionAcceptComment(port int) string {
	return "fanout_prov_or_" + strconv.Itoa(port)
}

// orRegionAcceptSpecs 或模式下 script_input 里要有的地区集合 accept
// 规则原文（不含 accept/comment），每双设协议 v4/v6 各一条。
func orRegionAcceptSpecs(port int) []string {
	var out []string
	for _, proto := range orActiveProtos(port) {
		out = append(out,
			fmt.Sprintf("ip saddr @%s %s dport %d", provSetName(false, port), proto, port),
			fmt.Sprintf("ip6 saddr @%s %s dport %d", provSetName(true, port), proto, port))
	}
	return out
}

// orRegionAcceptExisting script_input 里现有地区集合 accept 的
// spec → handle（按 comment 认）。
func orRegionAcceptExisting(port int) map[string]string {
	out := map[string]string{}
	if !haveCmd("nft") {
		return out
	}
	raw, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", "script_input")
	if err != nil {
		return out
	}
	marker := `comment "` + orRegionAcceptComment(port) + `"`
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, marker) {
			continue
		}
		// spec 是 accept 之前的部分，归一化空白后与期望 spec 比对
		i := strings.Index(line, " accept")
		if i < 0 {
			continue
		}
		spec := strings.Join(strings.Fields(line[:i]), " ")
		if h := ruleHandle(line); h != "" {
			out[spec] = h
		}
	}
	return out
}

// orRegionAcceptScriptLines 生成把 script_input 地区集合 accept 同步到
// 期望集合的事务行（删多余、补缺失；已一致返回空）。
func orRegionAcceptScriptLines(port int, want []string) []string {
	existing := orRegionAcceptExisting(port)
	wantSet := map[string]bool{}
	for _, s := range want {
		wantSet[s] = true
	}
	var lines []string
	var delHandles []string
	for spec, h := range existing {
		if !wantSet[spec] {
			delHandles = append(delHandles, h)
		}
	}
	sort.Strings(delHandles)
	for _, h := range delHandles {
		lines = append(lines, fmt.Sprintf("delete rule inet filter script_input handle %s", h))
	}
	for _, spec := range want {
		if _, ok := existing[spec]; !ok {
			lines = append(lines, fmt.Sprintf("add rule inet filter script_input %s accept comment \"%s\"",
				spec, orRegionAcceptComment(port)))
		}
	}
	return lines
}

// syncOrRegionAccepts 把 script_input 地区集合 accept 同步到当前期望
// （或模式双设协议才有；否则清掉）。集合不存在时先按当前省份建集合
// （nginx 判定端口或模式需要 nft 集合给地区 accept 用）；refreshSets
// 为真时强制刷新集合内容（离线库/省份变更后）。
// 调用方须持有 portProvMu 或 nginxRealIPMu 之一串行化。
func syncOrRegionAccepts(port int, refreshSets bool) error {
	if !haveCmd("nft") {
		return nil
	}
	want := orRegionAcceptSpecs(port)
	if len(want) == 0 {
		lines := orRegionAcceptScriptLines(port, nil)
		if len(lines) == 0 {
			return nil
		}
		if err := applyNftScript(strings.Join(lines, "\n") + "\n"); err != nil {
			return err
		}
		return saveNftRules()
	}
	// 期望有地区 accept：省份集合必须存在且内容最新（nginx 模式平时
	// 不建 nft 集合）。集合已存在且是 nft 模式时 applyPortProvincesNft
	// 已在同一事务里处理 accept，这里只补 nginx 模式。
	if portProvinceModeOf(port) == "nginx" {
		if err := ensureProvSetsNft(port, refreshSets); err != nil {
			return err
		}
	}
	lines := orRegionAcceptScriptLines(port, want)
	if len(lines) == 0 {
		return nil
	}
	if err := applyNftScript(strings.Join(lines, "\n") + "\n"); err != nil {
		return err
	}
	return saveNftRules()
}

// ensureProvSetsNft 建/刷新某端口省份集合（不加 drop 规则，nginx 或
// 模式给 script_input 地区 accept 用）。集合都在且不强制刷新时跳过，
// 免得分钟对账反复 flush 几万个 CIDR。
func ensureProvSetsNft(port int, force bool) error {
	norm := portAllowedProvincesOf(port)
	if len(norm) == 0 {
		return nil
	}
	// 集合存在但元素为空（被外部 flush/异常重载）不能跳过：accept 规则
	// 还在但永不命中，省内直连会被防火墙默认 drop 且对账修不回来。
	// 豁免段恒并入集合，正常集合元素永不为空。
	if !force && nftSetExists(provSetName(false, port)) && nftSetExists(provSetName(true, port)) &&
		len(cdnSetElements(provSetName(false, port))) > 0 &&
		len(cdnSetElements(provSetName(true, port))) > 0 {
		return nil
	}
	db := provinceDBCurrent()
	v4, v6, err := provinceRangesToCIDRs(db, norm)
	if err != nil {
		return err
	}
	v4 = append(v4, portProvExemptV4...)
	v6 = append(v6, portProvExemptV6...)
	if err := ensureNftBase(); err != nil {
		return err
	}
	var b strings.Builder
	for _, fam := range []struct {
		set, typ string
		cidrs    []string
	}{
		{provSetName(false, port), "ipv4_addr", v4},
		{provSetName(true, port), "ipv6_addr", v6},
	} {
		if !nftSetExists(fam.set) {
			fmt.Fprintf(&b, "add set inet filter %s { type %s; flags interval; auto-merge; }\n", fam.set, fam.typ)
		}
		buildPortProvElemLines(&b, fam.set, fam.cidrs)
	}
	if err := applyNftScript(b.String()); err != nil {
		return err
	}
	return saveNftRules()
}

// orRegionAcceptPorts script_input 里有地区集合 accept 的全部端口。
func orRegionAcceptPorts() []int {
	if !haveCmd("nft") {
		return nil
	}
	raw, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", "script_input")
	if err != nil {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, line := range strings.Split(raw, "\n") {
		i := strings.Index(line, `comment "fanout_prov_or_`)
		if i < 0 {
			continue
		}
		rest := line[i+len(`comment "fanout_prov_or_`):]
		j := strings.Index(rest, `"`)
		if j < 0 {
			continue
		}
		if port, err := strconv.Atoi(rest[:j]); err == nil && validPort(port) && !seen[port] {
			seen[port] = true
			out = append(out, port)
		}
	}
	sort.Ints(out)
	return out
}

// removeOrRegionAccepts 清掉 script_input 里该端口全部地区集合 accept。
// 调用方须持有 portProvMu。
func removeOrRegionAccepts(port int) error {
	if !haveCmd("nft") {
		return nil
	}
	lines := orRegionAcceptScriptLines(port, nil)
	if len(lines) == 0 {
		return nil
	}
	return applyNftScript(strings.Join(lines, "\n") + "\n")
}

// reapplyPortCombine 按当前开关/来源/地区重算某端口判定规则。
// 地区未设时只清或规则残留。调用方须持有 portProvMu。
func reapplyPortCombineLocked(port int) error {
	norm := portAllowedProvincesOf(port)
	if len(norm) == 0 {
		return removeOrRegionAccepts(port)
	}
	if portProvinceModeOf(port) == "nginx" {
		// syncNginxProvince 内部已同步地区集合 accept
		if err := syncNginxProvince(); err != nil {
			return err
		}
		// 或/与切换后防火墙形态要跟上（或模式整端口放行到 nginx 层、
		// 切回与/单设收紧回特定 IP ∪ CDN 段），不等分钟对账。
		if ips := portCustomIPsOf(port); len(ips) > 0 {
			return ensureNginxCustomFirewall(port, ips)
		}
		return nil
	}
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令，无法重算端口 %d 限制规则", port)
	}
	if _, err := applyPortProvincesNft(port, norm); err != nil {
		return err
	}
	return saveNftRules()
}

// reapplyPortCombine reapplyPortCombineLocked 的加锁版（来源限制变更后调用）。
func reapplyPortCombine(port int) error {
	portProvMu.Lock()
	defer portProvMu.Unlock()
	return reapplyPortCombineLocked(port)
}

// orCDNNodeOK 或模式下 CDN 节点流量能靠来源命中放行：开关关闭（或）
// 且 TCP 来源是含 Cloudflare 的「仅 CDN IP」。此时端口地区限制与
// CDN 节点不再互斥。
func orCDNNodeOK(port int) bool {
	if !portLimitOr(port) {
		return false
	}
	tcp, _, tcpOn, _ := portSourceRestricts(port)
	if !tcpOn || tcp.Mode != ipModeCDN {
		return false
	}
	_, ok := cdnVendorsFromDetail(tcp.Detail)["cloudflare"]
	return ok
}

// setPortLimitCombine 设置组合方式开关：both=true 两个都满足（与，
// 默认），both=false 满足一个（或）。返回需要明说的警告。
// 同时启用了特定 IP 与地区限制时禁止「两个都满足」：both=true 直接报
// errCombineBothForbidden；要求或模式时把状态落盘为 true。
func setPortLimitCombine(port int, both bool) (string, error) {
	if !validPort(port) {
		return "", fmt.Errorf("端口无效: %d", port)
	}
	portProvMu.Lock()
	defer portProvMu.Unlock()
	if both && portCombineForcedOr(port) {
		return "", errCombineBothForbidden
	}
	oldOr := portLimitOr(port)
	newOr := !both
	if oldOr == newOr {
		// 同值也重算一遍自愈（规则被外部改过时点开关能修复）；
		// 强制或模式还没落盘时顺手补写。
		if newOr && !portLimitOrStored(port) {
			if err := setPortLimitOrState(port, true); err != nil {
				return "", err
			}
		}
		if err := reapplyPortCombineLocked(port); err != nil {
			return "", err
		}
		return "", nil
	}
	if err := setPortLimitOrState(port, newOr); err != nil {
		return "", err
	}
	if err := reapplyPortCombineLocked(port); err != nil {
		_ = setPortLimitOrState(port, oldOr)
		_ = reapplyPortCombineLocked(port)
		return "", err
	}
	if both && len(portAllowedProvincesOf(port)) > 0 && portProvinceModeOf(port) != "nginx" {
		tcp, udp, _, _ := portSourceRestricts(port)
		if tcp.Mode == ipModeCDN || udp.Mode == ipModeCDN {
			return "已切回两个都满足：该端口来源是 CDN 边缘 IP，地区限制会把 CDN 回源全部丢弃", nil
		}
	}
	return "", nil
}
