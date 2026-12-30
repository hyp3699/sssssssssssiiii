package main

// 端口级「连接地区限制」（nftables 防火墙层，对任意服务生效）。
//
// 与节点级 node_provinces（sing-box 内核 inbound_allowed_provinces + 在线兜底）
// 互相独立、互不干扰：
//   - 节点页「连接限制」= 单个 sing-box 节点；
//   - 系统页「已放行端口 → 管理 → 连接地区限制」= 按端口（TCP/UDP、IPv4/IPv6）
//     用 nftables 统一限制，挂在这个端口上的所有服务（节点 / SSH / 网页等）都生效。
//
// 状态存 user_limits.json 的 port_provinces（端口号字符串 → 省份简称列表，
// 空/缺失 = 不限）。离线分省库（cn_province_db.bin，FCPDB3）里的区间转换成
// 最小 CIDR 列表后写进 inet filter 表里的两个 interval 集合：
//
//	prov_v4_<port>（ipv4_addr）/ prov_v6_<port>（ipv6_addr），flags interval + auto-merge。
//
// drop 规则放在独立 base chain fanout_prov_input（hook input priority -10，
// 在 input/script_input 的 priority 0 之前判定），对每个受限端口加 4 条：
//
//	iifname != "lo" ip  saddr != @prov_v4_<port> tcp|udp dport <port> drop
//	iifname != "lo" ip6 saddr != @prov_v6_<port> tcp|udp dport <port> drop
//
// 位置钉死在独立链里：防火墙「开启拦截」往 script_input 链首 insert 的
// Fanout_Keep accept、SSH_Port/PortManager accept 都排在它后面，绕不过去
// （旧版 drop 插在 script_input 链首，开启拦截后 accept 插到更前面会绕过）。
// 来源不在集合内直接丢弃（fail-closed：只信任离线库，境外/未收录新号段/
// 无 IPv6 段时的全部 IPv6 都丢弃，需更新离线库）。回环（lo）不判定，
// 私网/链路本地段并入集合豁免（与节点级连接限制同口径，防局域网锁死）。
// 只管直达本机 input 的连接：Docker 发布端口 / DNAT 转发走 forward 链，
// 不经过这里（界面有提示）。
// 所有 nft 改动都走事务文件：先 nft -c -f 校验再 nft -f 原子提交，失败不会把
// 原有规则删空；成功后 saveNftRules() 持久化进 /etc/nftables.conf。

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"math/bits"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// portProvCIDRChunk 是一条 add element 最多带多少个 CIDR：全 34 省好几万条，
	// 切成小块免得单条 netlink 消息过大。
	portProvCIDRChunk = 256
	// portProvChain 是端口地区限制 drop 规则所在的独立 base chain：
	// hook input priority -10，先于 input/script_input（priority 0）判定，
	// 防火墙开启拦截 insert 到 script_input 链首的 accept 绕不过去。
	portProvChain = "fanout_prov_input"
)

// portProvMu 串行化端口地区限制的全部保存/清理/对账：并发保存时后完成者
// 的回滚不能把先完成者的状态与内核规则盖掉（状态与内核始终同序落盘）。
var portProvMu sync.Mutex

// portProvExemptV4/V6 是并入省份集合的豁免段：回环、私网、链路本地
// （与节点级 skipProvinceCheck 同口径）。局域网/本机来源不判定，
// 免得设了限制把内网管理也锁死；公网来源伪造私网地址通常在上游被丢。
var (
	portProvExemptV4 = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
	portProvExemptV6 = []string{"::1/128", "fc00::/7", "fe80::/10"}
)

// provSetName 是端口级地区限制的 nft 集合名。
func provSetName(v6 bool, port int) string {
	if v6 {
		return "prov_v6_" + strconv.Itoa(port)
	}
	return "prov_v4_" + strconv.Itoa(port)
}

// provRuleComment 是端口级地区限制 drop 规则的 comment 标记（按端口区分，
// 清理时按它找 handle，不碰别的规则）。
func provRuleComment(port int) string {
	return "fanout_prov_" + strconv.Itoa(port)
}

// ---- 区间 → 最小 CIDR 列表 ----

// rangeV4ToCIDRs 把一个 IPv4 闭区间 [start, end] 拆成最少的前缀块（CIDR）。
func rangeV4ToCIDRs(start, end uint32) []string {
	if start > end {
		return nil
	}
	var out []string
	s := uint64(start)
	e := uint64(end)
	for s <= e {
		// 当前地址能对齐的最大块：s 末尾 0 的个数（s==0 时可到 2^32）。
		maxSize := uint64(1) << 32
		if s != 0 {
			maxSize = uint64(1) << uint(bits.TrailingZeros64(s))
		}
		remain := e - s + 1
		size := maxSize
		for size > remain {
			size >>= 1
		}
		prefix := 32 - bits.TrailingZeros64(size)
		b := [4]byte{byte(s >> 24), byte(s >> 16), byte(s >> 8), byte(s)}
		out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), prefix).String())
		s += size
	}
	return out
}

// bigTrailingZeroBits 返回非负 big.Int 末尾 0 的个数（0 返回 totalBits）；
// 用来算当前地址能对齐到多大的 2^k 块。
func bigTrailingZeroBits(x *big.Int, totalBits int) int {
	if x.Sign() == 0 {
		return totalBits
	}
	words := x.Bits() // 小端字序
	tz := 0
	for _, w := range words {
		if w == 0 {
			tz += bits.UintSize
			continue
		}
		tz += bits.TrailingZeros(uint(w))
		break
	}
	if tz > totalBits {
		tz = totalBits
	}
	return tz
}

// rangeV6ToCIDRs 把一个 IPv6 闭区间 [start, end]（网络字节序 16 字节）拆成最少 CIDR。
func rangeV6ToCIDRs(start, end [16]byte) []string {
	s := new(big.Int).SetBytes(start[:])
	e := new(big.Int).SetBytes(end[:])
	if s.Cmp(e) > 0 {
		return nil
	}
	one := big.NewInt(1)
	var out []string
	for s.Cmp(e) <= 0 {
		maxAlign := bigTrailingZeroBits(s, 128)
		remain := new(big.Int).Sub(e, s)
		remain.Add(remain, one)
		fit := remain.BitLen() - 1 // 2^fit <= remain
		k := maxAlign
		if fit < k {
			k = fit
		}
		var b [16]byte
		s.FillBytes(b[:])
		out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), 128-k).String())
		s.Add(s, new(big.Int).Lsh(one, uint(k)))
	}
	return out
}

// provinceRangesToCIDRs 从离线分省库取出给定省份的 IPv4/IPv6 段并转成最小 CIDR。
func provinceRangesToCIDRs(db *provinceDBState, provinces []string) (v4, v6 []string, err error) {
	if db == nil || !db.loaded {
		return nil, nil, fmt.Errorf("离线分省库未下载，请先在「连接地区限制」弹窗里点「更新离线库」")
	}
	allowed := map[uint8]bool{}
	for _, p := range provinces {
		idx, ok := cnProvinceIndex[p]
		if !ok {
			return nil, nil, fmt.Errorf("不认识的省份：%s", p)
		}
		allowed[idx] = true
	}
	if len(allowed) == 0 {
		return nil, nil, fmt.Errorf("没有选择省份")
	}
	for _, r := range db.ranges {
		if allowed[r.prov] {
			v4 = append(v4, rangeV4ToCIDRs(r.start, r.end)...)
		}
	}
	for _, r := range db.rangesV6 {
		if allowed[r.prov] {
			v6 = append(v6, rangeV6ToCIDRs(r.start, r.end)...)
		}
	}
	return v4, v6, nil
}

// ---- user_limits.json 里的 port_provinces ----

// portAllowedProvinces 返回 端口号字符串 → 允许省份列表（只含有效的非空项；没有返回 nil）。
func portAllowedProvinces() map[string][]string {
	st := loadUserLimits()
	if len(st.PortProvinces) == 0 {
		return nil
	}
	out := map[string][]string{}
	for raw, list := range st.PortProvinces {
		port, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || !validPort(port) {
			continue
		}
		if p := cleanProvinceNames(list); len(p) > 0 {
			out[strconv.Itoa(port)] = p
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// portProvincesMap 总是返回非 nil map（接口响应用）。
func portProvincesMap() map[string][]string {
	if m := portAllowedProvinces(); m != nil {
		return m
	}
	return map[string][]string{}
}

// portAllowedProvincesOf 取一个端口允许的省份列表（空 = 不限）。
func portAllowedProvincesOf(port int) []string {
	if !validPort(port) {
		return nil
	}
	return cleanProvinceNames(loadUserLimits().PortProvinces[strconv.Itoa(port)])
}

// setPortProvinceState 写入/清除一个端口的地区限制状态（nil/空 = 删除该项）。
func setPortProvinceState(port int, norm []string) error {
	return setPortProvinceStateMode(port, norm, "")
}

// setPortProvinceStateMode 同 setPortProvinceState，并记判定方式
// （"nginx" = nginx 层判定，空 = nftables 防火墙判定）。
func setPortProvinceStateMode(port int, norm []string, mode string) error {
	userLimitMu.Lock()
	defer userLimitMu.Unlock()
	st := loadUserLimits()
	if st.PortProvinces == nil {
		st.PortProvinces = map[string][]string{}
	}
	if st.PortProvinceModes == nil {
		st.PortProvinceModes = map[string]string{}
	}
	key := strconv.Itoa(port)
	if len(norm) == 0 {
		delete(st.PortProvinces, key)
		delete(st.PortProvinceModes, key)
	} else {
		st.PortProvinces[key] = norm
		if mode == "nginx" {
			st.PortProvinceModes[key] = "nginx"
		} else {
			delete(st.PortProvinceModes, key)
		}
	}
	return saveUserLimits(st)
}

// ---- nftables 事务 ----

// applyNftScript 把 nft 脚本写临时文件，先 nft -c -f 校验再 nft -f 原子提交。
// 校验失败或提交失败都原样返回错误，事务未提交时内核规则不变。
func applyNftScript(script string) error {
	if strings.TrimSpace(script) == "" {
		return nil
	}
	tmp, err := os.CreateTemp("", "fanout-prov-*.nft")
	if err != nil {
		return fmt.Errorf("写 nft 事务文件失败: %v", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(script); err != nil {
		tmp.Close()
		return fmt.Errorf("写 nft 事务文件失败: %v", err)
	}
	tmp.Close()
	if out, err := adminExec("nft", "-c", "-f", name); err != nil {
		msg := trimOut(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft 校验失败，原有规则未改动: %s", msg)
	}
	if out, err := adminExec("nft", "-f", name); err != nil {
		msg := trimOut(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft 提交失败，原有规则未改动: %s", msg)
	}
	return nil
}

// nftSetExists 判断 inet filter 表里有没有指定集合。
func nftSetExists(name string) bool {
	if !haveCmd("nft") {
		return false
	}
	_, err := adminExec("nft", "list", "set", "inet", "filter", name)
	return err == nil
}

// nftPortProvRuleHandlesIn 从指定链（带 handle）里找出某端口地区限制
// drop 规则的 handle（按 comment 标记认，绝不碰别的规则）。
func nftPortProvRuleHandlesIn(chain string, port int) []string {
	if !haveCmd("nft") || port <= 0 {
		return nil
	}
	out, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", chain)
	if err != nil {
		return nil
	}
	marker := `comment "` + provRuleComment(port) + `"`
	var handles []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, marker) {
			continue
		}
		if h := ruleHandle(line); h != "" {
			handles = append(handles, h)
		}
	}
	return handles
}

// nftPortProvRuleHandles 取独立链 fanout_prov_input 里该端口的 drop handle。
func nftPortProvRuleHandles(port int) []string {
	return nftPortProvRuleHandlesIn(portProvChain, port)
}

// nftPortProvLegacyHandles 取旧版留在 script_input 链里的 drop handle
// （升级迁移时一并清掉，免得两处规则并存）。
func nftPortProvLegacyHandles(port int) []string {
	return nftPortProvRuleHandlesIn("script_input", port)
}

// nftPortProvChainExists 判断独立 base chain 是否已建。
func nftPortProvChainExists() bool {
	if !haveCmd("nft") {
		return false
	}
	_, err := adminExec("nft", "list", "chain", "inet", "filter", portProvChain)
	return err == nil
}

// nftPortProvOrphanPorts 扫独立链与 script_input（旧版）里全部
// fanout_prov_<port> drop 规则的端口（对账清孤儿用）。
func nftPortProvOrphanPorts() []int {
	if !haveCmd("nft") {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, chain := range []string{portProvChain, "script_input"} {
		raw, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", chain)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(raw, "\n") {
			i := strings.Index(line, `comment "fanout_prov_`)
			if i < 0 {
				continue
			}
			rest := line[i+len(`comment "fanout_prov_`):]
			j := strings.Index(rest, `"`)
			if j < 0 {
				continue
			}
			if port, err := strconv.Atoi(rest[:j]); err == nil && validPort(port) && !seen[port] {
				seen[port] = true
				out = append(out, port)
			}
		}
	}
	sort.Ints(out)
	return out
}

// portProvNFTEnablePlan 是一个端口启用地区限制时要写的 nft 改动。
type portProvNFTEnablePlan struct {
	port          int
	v4, v6        []string
	set4Exists    bool
	set6Exists    bool
	chainExists   bool
	deleteHandles []string // 独立链里该端口的旧 drop handle
	legacyHandles []string // 旧版留在 script_input 里的 drop handle（迁移清理）
	// logOn：该端口开了连接日志（v1.8.9 三）。每条 drop 前加一条限速 log
	// （前缀 fanout-pd-<port>，内核日志里读），drop 本身带 counter，日志被
	// 限速漏记时也能从计数器知道总共丢了多少包。
	logOn bool
	// rulesOnly：两个集合都已存在、内容不变（只是开关日志），只重建规则，
	// 不再 flush/重填几万个 CIDR。
	rulesOnly bool
	// orAccepts：或模式（开关「两个都满足」关闭）下 drop 之前加的
	// 来源命中 accept 规则原文（见 port_limit_combine.go）；与模式为空。
	orAccepts []string
	// orRegionLines：同步 script_input 地区集合 accept 的事务行
	// （或模式补、与模式清），与主事务一起原子提交。
	orRegionLines []string
	// protos：要下 drop 的协议（空 = tcp+udp；nginx 判定端口 TCP 走
	// nginx 层、只下 udp，免得同端口 UDP 服务地区限制失效）。
	protos []string
}

// portProvLogLimit 地区丢弃日志 / 新连接日志的限速（每条规则各自一份）。
const portProvLogLimit = "limit rate 20/second burst 40 packets"

// portProvDropLogPrefix / portConnNewLogPrefix 内核日志前缀（末尾留空格，
// 与 IN= 等字段隔开）；connlog_kernel.go 按它认行。
func portProvDropLogPrefix(port int) string { return "fanout-pd-" + strconv.Itoa(port) + " " }
func portConnNewLogPrefix(port int) string  { return "fanout-pc-" + strconv.Itoa(port) + " " }

// buildPortProvElemLines 生成 flush set + 分块 add element 的行。
func buildPortProvElemLines(b *strings.Builder, set string, cidrs []string) {
	fmt.Fprintf(b, "flush set inet filter %s\n", set)
	for i := 0; i < len(cidrs); i += portProvCIDRChunk {
		j := i + portProvCIDRChunk
		if j > len(cidrs) {
			j = len(cidrs)
		}
		fmt.Fprintf(b, "add element inet filter %s { %s }\n", set, strings.Join(cidrs[i:j], ", "))
	}
}

// buildPortProvNFTEnableScript 生成启用/更新某端口地区限制的完整 nft 事务脚本：
// 建独立 base chain（priority -10）→ 建/填集合 → 删该端口旧 drop 规则
// （独立链 + 旧版 script_input 残留）→ 在独立链里加 4 条 drop 规则
// （该端口开了连接日志时每条 drop 前多一条限速 log、drop 带 counter，共 8 条）。
func buildPortProvNFTEnableScript(p portProvNFTEnablePlan) string {
	var b strings.Builder
	if !p.chainExists {
		fmt.Fprintf(&b, "add chain inet filter %s { type filter hook input priority -10; policy accept; }\n", portProvChain)
	}
	for _, fam := range []struct {
		set, typ string
		cidrs    []string
		exists   bool
	}{
		{provSetName(false, p.port), "ipv4_addr", p.v4, p.set4Exists},
		{provSetName(true, p.port), "ipv6_addr", p.v6, p.set6Exists},
	} {
		if p.rulesOnly && fam.exists {
			continue
		}
		if !fam.exists {
			fmt.Fprintf(&b, "add set inet filter %s { type %s; flags interval; auto-merge; }\n", fam.set, fam.typ)
		}
		buildPortProvElemLines(&b, fam.set, fam.cidrs)
	}
	buildPortProvRuleLines(&b, p)
	return b.String()
}

// buildPortProvRuleLines 删该端口旧规则并按 logOn 加 4 条（或 8 条）新规则；
// 或模式先加来源命中 accept（跳过地区 drop），再加 drop，最后同步
// script_input 的地区集合 accept。
func buildPortProvRuleLines(b *strings.Builder, p portProvNFTEnablePlan) {
	for _, h := range p.deleteHandles {
		fmt.Fprintf(b, "delete rule inet filter %s handle %s\n", portProvChain, h)
	}
	for _, h := range p.legacyHandles {
		fmt.Fprintf(b, "delete rule inet filter script_input handle %s\n", h)
	}
	comment := provRuleComment(p.port)
	for _, spec := range p.orAccepts {
		fmt.Fprintf(b, "add rule inet filter %s iifname != \"lo\" %s accept comment \"%s\"\n",
			portProvChain, spec, comment)
	}
	for _, fam := range []struct {
		set, kw string
	}{
		{provSetName(false, p.port), "ip"},
		{provSetName(true, p.port), "ip6"},
	} {
		protos := p.protos
		if len(protos) == 0 {
			protos = []string{"tcp", "udp"}
		}
		for _, proto := range protos {
			if p.logOn {
				fmt.Fprintf(b, "add rule inet filter %s iifname != \"lo\" %s saddr != @%s %s dport %d %s log prefix \"%s\" level info comment \"%s\"\n",
					portProvChain, fam.kw, fam.set, proto, p.port, portProvLogLimit, portProvDropLogPrefix(p.port), comment)
				fmt.Fprintf(b, "add rule inet filter %s iifname != \"lo\" %s saddr != @%s %s dport %d counter drop comment \"%s\"\n",
					portProvChain, fam.kw, fam.set, proto, p.port, comment)
				continue
			}
			fmt.Fprintf(b, "add rule inet filter %s iifname != \"lo\" %s saddr != @%s %s dport %d drop comment \"%s\"\n",
				portProvChain, fam.kw, fam.set, proto, p.port, comment)
		}
	}
	for _, line := range p.orRegionLines {
		b.WriteString(line + "\n")
	}
}

// buildPortProvRuleDeleteScript 只删该端口地区限制的 drop 规则
// （独立链 handles + 旧版 script_input legacyHandles）。
func buildPortProvRuleDeleteScript(handles, legacyHandles []string) string {
	var b strings.Builder
	for _, h := range handles {
		fmt.Fprintf(&b, "delete rule inet filter %s handle %s\n", portProvChain, h)
	}
	for _, h := range legacyHandles {
		fmt.Fprintf(&b, "delete rule inet filter script_input handle %s\n", h)
	}
	return b.String()
}

// buildPortProvSetDeleteScript 删该端口的两个省份集合。
func buildPortProvSetDeleteScript(port int, exists4, exists6 bool) string {
	var b strings.Builder
	if exists4 {
		fmt.Fprintf(&b, "delete set inet filter %s\n", provSetName(false, port))
	}
	if exists6 {
		fmt.Fprintf(&b, "delete set inet filter %s\n", provSetName(true, port))
	}
	return b.String()
}

// applyPortProvincesNft 把某端口的地区限制写进 nftables（norm 必须非空），
// 返回需要明说给用户的警告（如某族无段将全部拒绝）。任何一步失败都原样
// 返回错误，事务失败时内核规则不变。调用方须持有 portProvMu。
func applyPortProvincesNft(port int, norm []string) ([]string, error) {
	return applyPortProvincesNftProtos(port, norm, nil)
}

// applyPortProvincesNftProtos 同 applyPortProvincesNft，只下指定协议
// 的 drop（nginx 判定端口传 ["udp"]：TCP 走 nginx 层，UDP 保持 nft）。
func applyPortProvincesNftProtos(port int, norm []string, protos []string) ([]string, error) {
	db := provinceDBCurrent()
	v4, v6, err := provinceRangesToCIDRs(db, norm)
	if err != nil {
		return nil, err
	}
	if len(v4) == 0 && len(v6) == 0 {
		return nil, fmt.Errorf("所选省份在离线分省库里没有可用的 IP 段，请先更新离线分省库")
	}
	var warnings []string
	if len(v4) == 0 {
		warnings = append(warnings, "所选省份在离线分省库里没有 IPv4 段：IPv4 来源将被全部拒绝（回环/私网除外），请先点「更新离线库」")
	}
	if len(v6) == 0 {
		warnings = append(warnings, "所选省份在离线分省库里没有 IPv6 段（或离线库还没有 IPv6 表）：IPv6 来源将被全部拒绝（回环/私网除外），请先点「更新离线库」")
	}
	// 回环/私网/链路本地豁免段并入集合（与节点级同口径）。
	v4 = append(v4, portProvExemptV4...)
	v6 = append(v6, portProvExemptV6...)
	plan := portProvNFTEnablePlan{
		port:          port,
		v4:            v4,
		v6:            v6,
		set4Exists:    nftSetExists(provSetName(false, port)),
		set6Exists:    nftSetExists(provSetName(true, port)),
		chainExists:   nftPortProvChainExists(),
		deleteHandles: nftPortProvRuleHandles(port),
		legacyHandles: nftPortProvLegacyHandles(port),
		logOn:         connLogEnabledPorts()[port],
		orAccepts:     orSourceAcceptSpecsProtos(port, protos),
		orRegionLines: orRegionAcceptScriptLines(port, orRegionAcceptSpecs(port)),
		protos:        protos,
	}
	if err := applyNftScript(buildPortProvNFTEnableScript(plan)); err != nil {
		return nil, err
	}
	return warnings, nil
}

// applyPortProvLogToggle 端口连接日志开/关后，按新开关重建该端口地区限制
// 规则（加/去掉限速 log 与 counter）。没有地区限制什么都不做；两个集合
// 都在时只重建规则（不重填几万个 CIDR），否则走完整重建。成功后持久化。
func applyPortProvLogToggle(port int) error {
	if !haveCmd("nft") {
		return nil
	}
	portProvMu.Lock()
	defer portProvMu.Unlock()
	norm := portAllowedProvincesOf(port)
	if len(norm) == 0 {
		return nil
	}
	if portProvinceModeOf(port) == "nginx" {
		if _, err := applyPortProvincesNftProtos(port, norm, []string{"udp"}); err != nil {
			return err
		}
		return saveNftRules()
	}
	ex4, ex6 := nftSetExists(provSetName(false, port)), nftSetExists(provSetName(true, port))
	if ex4 && ex6 && nftPortProvChainExists() {
		plan := portProvNFTEnablePlan{
			port: port, set4Exists: true, set6Exists: true, chainExists: true, rulesOnly: true,
			deleteHandles: nftPortProvRuleHandles(port),
			legacyHandles: nftPortProvLegacyHandles(port),
			logOn:         connLogEnabledPorts()[port],
			orAccepts:     orSourceAcceptSpecs(port),
			orRegionLines: orRegionAcceptScriptLines(port, orRegionAcceptSpecs(port)),
		}
		if err := applyNftScript(buildPortProvNFTEnableScript(plan)); err != nil {
			return err
		}
	} else if _, err := applyPortProvincesNft(port, norm); err != nil {
		return err
	}
	return saveNftRules()
}

// portProvRulesMatch 核对独立链里某端口规则（nft -a list 的行，已按
// comment 筛过）与日志开关是否一致：关 = 4 条 drop、无 log 无 counter；
// 开 = 4 条限速 log + 4 条带 counter 的 drop。
func portProvRulesMatch(lines []string, logOn bool) bool {
	return portProvRulesMatchOr(lines, logOn, 0)
}

// portProvRulesMatchOr 同 portProvRulesMatch，另算或模式的来源命中
// accept 条数（orAccepts）。
func portProvRulesMatchOr(lines []string, logOn bool, orAccepts int) bool {
	return portProvRulesMatchProtos(lines, logOn, orAccepts, 2)
}

// portProvRulesMatchProtos 同 portProvRulesMatchOr，protoCount 是下
// drop 的协议数（nginx 判定端口只有 udp = 1）。
func portProvRulesMatchProtos(lines []string, logOn bool, orAccepts int, protoCount int) bool {
	logs, counters, accepts := 0, 0, 0
	for _, l := range lines {
		if strings.Contains(l, `log prefix "fanout-pd-`) {
			logs++
		}
		if strings.Contains(l, " counter ") {
			counters++
		}
		if strings.Contains(l, " accept ") || strings.HasSuffix(strings.TrimSpace(l), "accept") {
			accepts++
		}
	}
	if accepts != orAccepts {
		return false
	}
	drops := 2 * protoCount
	if logOn {
		return len(lines) == 2*drops+orAccepts && logs == drops && counters == drops
	}
	return len(lines) == drops+orAccepts && logs == 0 && counters == 0
}

// nftPortProvRuleLines 独立链里带该端口 comment 的规则原文行。
func nftPortProvRuleLines(port int) []string {
	if !haveCmd("nft") || port <= 0 {
		return nil
	}
	out, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", portProvChain)
	if err != nil {
		return nil
	}
	return portProvLinesOf(out, port)
}

// portProvLinesOf 从 nft list 输出里挑出某端口（comment 精确匹配）的规则行。
func portProvLinesOf(listing string, port int) []string {
	marker := `comment "` + provRuleComment(port) + `"`
	var lines []string
	for _, line := range strings.Split(listing, "\n") {
		if strings.Contains(line, marker) {
			lines = append(lines, line)
		}
	}
	return lines
}

// removePortProvincesNft 清掉某端口的地区限制 drop 规则与集合（只动内核，
// 不碰状态文件；独立链与旧版 script_input 残留都清）。先删规则再删集合
// （两次事务），集合引用释放后再删不会 EBUSY。持久化失败不吞：规则虽已
// 从内核删掉，/etc/nftables.conf 里还是旧的，重启会复活，必须报错让
// 用户重试关闭（重试时无规则可删、只重存持久化即可成功）。
// 调用方须持有 portProvMu。
func removePortProvincesNft(port int) error {
	if !haveCmd("nft") {
		return nil
	}
	handles := nftPortProvRuleHandles(port)
	legacy := nftPortProvLegacyHandles(port)
	orLines := orRegionAcceptScriptLines(port, nil)
	ex4 := nftSetExists(provSetName(false, port))
	ex6 := nftSetExists(provSetName(true, port))
	if len(handles) == 0 && len(legacy) == 0 && len(orLines) == 0 && !ex4 && !ex6 {
		// 内核里已经没有残留：持久化文件里还留着该端口旧规则时才重存
		// （上次关闭时 save 失败留下的），失败照样报错；conf 里也没有
		// 就什么都不做，免得无谓重写 /etc/nftables.conf。
		if nftConfHasPortProv(port) {
			if err := saveNftRules(); err != nil {
				return fmt.Errorf("保存 nft 规则失败（端口 %d 地区限制可能在重启后复活，请重试关闭）: %w", port, err)
			}
		}
		return nil
	}
	if len(handles) > 0 || len(legacy) > 0 || len(orLines) > 0 {
		script := buildPortProvRuleDeleteScript(handles, legacy)
		for _, line := range orLines {
			script += line + "\n"
		}
		if err := applyNftScript(script); err != nil {
			return fmt.Errorf("清除端口 %d 地区限制规则失败：%v", port, err)
		}
	}
	if ex4 || ex6 {
		if err := applyNftScript(buildPortProvSetDeleteScript(port, ex4, ex6)); err != nil {
			// 规则已经删掉了，限制实际已关闭；集合删不掉只是留个空集合，记日志不挡操作。
			log.Printf("清除端口 %d 地区限制集合失败（限制已关闭，不影响生效）: %v", port, err)
		}
	}
	if err := saveNftRules(); err != nil {
		return fmt.Errorf("保存 nft 规则失败（端口 %d 地区限制可能在重启后复活，请重试关闭）: %w", port, err)
	}
	return nil
}

// nftConfHasPortProv 判断持久化文件里是否还留着该端口的地区限制规则/集合。
func nftConfHasPortProv(port int) bool {
	blob, err := os.ReadFile(nftablesConfPath)
	if err != nil {
		return false
	}
	body := string(blob)
	return strings.Contains(body, provRuleComment(port)) ||
		strings.Contains(body, provSetName(false, port)) ||
		strings.Contains(body, provSetName(true, port))
}

// setPortProvinces 设置/关闭某个端口的连接地区限制（nftables 层）。
// 空 provinces = 关闭该端口地区限制并清理集合/规则（状态本来就空时也清
// 内核孤儿规则，孤儿 drop 关得掉）。同值重存不跳过：按当前离线库重建
// 内核规则自愈（flush/重启丢规则后同值保存即可恢复）。新开/改选只允许
// 已放行端口，未放行端口在 API 层直接拦截，免得存一条永远等不到 accept
// 的假限制（关闭不受此限）。全程持 portProvMu 串行化，防并发回滚互盖。
func setPortProvinces(port int, provinces []string) ([]string, error) {
	if !validPort(port) {
		return nil, fmt.Errorf("端口无效: %d", port)
	}
	norm, err := normalizeProvinceList(provinces)
	if err != nil {
		return nil, err
	}
	portProvMu.Lock()
	defer portProvMu.Unlock()
	old := portAllowedProvincesOf(port)
	oldMode := portProvinceModeOf(port)
	if len(norm) == 0 {
		if err := removePortProvincesNft(port); err != nil {
			return nil, err
		}
		if err := setPortProvinceState(port, nil); err != nil {
			return nil, err
		}
		if oldMode == "nginx" {
			if err := syncNginxProvince(); err != nil {
				return nil, err
			}
			// 地区关掉后只剩特定 IP：防火墙从或模式整端口放行收紧回
			// 「特定 IP ∪ 三家 CDN 段」，不等分钟对账。
			if ips := portCustomIPsOf(port); len(ips) > 0 {
				if err := ensureNginxCustomFirewall(port, ips); err != nil {
					return nil, err
				}
			}
		}
		return nil, nil
	}
	// 端口上是 nginx http 站点：走 nginx 层判定（real_ip 还原真实 IP 后
	// 按省份放行/拒绝），套 CDN 也能判，不走 nftables。
	if nginxListensOnPort(port) {
		if !portHasAcceptRule(port) {
			return nil, fmt.Errorf("端口 %d 还没放行：请先在「已放行端口」里放行该端口，再设置连接地区限制", port)
		}
		if err := streamJudgeNotReadyErr(port); err != nil {
			return nil, err
		}
		db := provinceDBCurrent()
		if _, _, err := provinceRangesToCIDRs(db, norm); err != nil {
			return nil, err
		}
		if err := setPortProvinceStateMode(port, norm, "nginx"); err != nil {
			return nil, err
		}
		warnings, err := syncNginxProvinceWarn()
		if err != nil {
			_ = setPortProvinceStateMode(port, old, oldMode)
			_ = syncNginxProvince()
			return nil, err
		}
		// TCP 走 nginx 层；同端口 UDP 保持 nft drop（HY2/TUIC/QUIC
		// 地区限制不失效），旧 TCP drop 一并被替换掉。或模式的地区
		// 集合 accept 由 syncNginxProvince 与本次事务共同维护。
		if !haveCmd("nft") {
			warnings = append(warnings, "没有 nft 命令：同端口 UDP 地区限制未生效")
		} else {
			if err := ensureNftBase(); err != nil {
				return nil, err
			}
			if _, err := applyPortProvincesNftProtos(port, norm, []string{"udp"}); err != nil {
				_ = setPortProvinceStateMode(port, old, oldMode)
				_ = syncNginxProvince()
				return nil, err
			}
			if err := saveNftRules(); err != nil {
				return nil, fmt.Errorf("保存 nft 规则失败: %w", err)
			}
		}
		if err := syncNginxProvince(); err != nil {
			return nil, err
		}
		// 双设或模式：防火墙 TCP 整端口放行到 nginx 层统一判「特定 IP
		// 或 地区」，保存即生效不等分钟对账（单设地区无特定 IP 不动）。
		if ips := portCustomIPsOf(port); len(ips) > 0 {
			if err := ensureNginxCustomFirewall(port, ips); err != nil {
				return nil, err
			}
		}
		if w, oerr := autoPersistForcedCombineOr(port); oerr != nil {
			warnings = append(warnings, "同时启用了特定 IP 与地区限制，应改为「满足其一放行」，但开关状态保存失败："+oerr.Error())
		} else if w != "" {
			warnings = append(warnings, w)
		}
		return append([]string{"该端口是 nginx 网页服务，走 nginx 层判定：套 CDN（Cloudflare / AWS CloudFront / Gcore）按还原的真实 IP 判省份；直连同样判定；同端口 UDP 走防火墙判定"}, warnings...), nil
	}
	if !haveCmd("nft") {
		return nil, fmt.Errorf("没有 nft 命令，无法设置端口连接地区限制")
	}
	if !portHasAcceptRule(port) {
		return nil, fmt.Errorf("端口 %d 还没放行：请先在「已放行端口」里放行该端口，再设置连接地区限制", port)
	}
	// CDN 端口 / 挂着 CDN 节点的端口：地区限制会把 CDN 回源全丢，直接拒绝。
	if err := portProvinceCDNBlock(port); err != nil {
		return nil, err
	}
	// 先把离线库算出来（缺库/缺段在这里就报错，不写状态也不动 nft）。
	db := provinceDBCurrent()
	if _, _, err := provinceRangesToCIDRs(db, norm); err != nil {
		return nil, err
	}
	if err := ensureNftBase(); err != nil {
		return nil, err
	}
	if err := setPortProvinceState(port, norm); err != nil {
		return nil, err
	}
	warnings, err := applyPortProvincesNft(port, norm)
	if err != nil {
		_ = setPortProvinceState(port, old)
		return nil, err
	}
	if err := saveNftRules(); err != nil {
		_ = revertPortProvincesNft(port, old)
		_ = setPortProvinceState(port, old)
		return nil, fmt.Errorf("保存 nft 规则失败，已回滚: %w", err)
	}
	if oldMode == "nginx" {
		// 判定方式从 nginx 切回 nft：清掉 geo 注入残留
		if err := syncNginxProvince(); err != nil {
			return warnings, err
		}
	}
	if w, oerr := autoPersistForcedCombineOr(port); oerr != nil {
		warnings = append(warnings, "同时启用了特定 IP 与地区限制，应改为「满足其一放行」，但开关状态保存失败："+oerr.Error())
	} else if w != "" {
		warnings = append(warnings, w)
	}
	return warnings, nil
}

// revertPortProvincesNft 把某端口的 nft 改动恢复到 old 状态（空 = 清掉）。
func revertPortProvincesNft(port int, old []string) error {
	if len(old) == 0 {
		return removePortProvincesNft(port)
	}
	_, err := applyPortProvincesNft(port, old)
	return err
}

// syncAllPortProvinceNft 按当前离线分省库重建所有已启用的端口地区限制集合/规则。
// 离线库更新后调用（refreshProvinceDB），以及状态与内核可能不一致时兜底。
func syncAllPortProvinceNft() error {
	portProvMu.Lock()
	defer portProvMu.Unlock()
	return syncAllPortProvinceNftLocked()
}

func syncAllPortProvinceNftLocked() error {
	provs := portAllowedProvinces()
	modes := loadUserLimits().PortProvinceModes
	if len(provs) == 0 {
		return nil
	}
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令")
	}
	if err := ensureNftBase(); err != nil {
		return err
	}
	ports := make([]string, 0, len(provs))
	for p := range provs {
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool {
		a, _ := strconv.Atoi(ports[i])
		b, _ := strconv.Atoi(ports[j])
		return a < b
	})
	var firstErr error
	applied := 0
	for _, ps := range ports {
		port, err := strconv.Atoi(ps)
		if err != nil || !validPort(port) {
			continue
		}
		var warnings []string
		if modes[ps] == "nginx" {
			// TCP 走 nginx 层，UDP 保持 nft drop
			warnings, err = applyPortProvincesNftProtos(port, provs[ps], []string{"udp"})
		} else {
			warnings, err = applyPortProvincesNft(port, provs[ps])
		}
		for _, w := range warnings {
			log.Printf("端口 %d 连接地区限制警告: %s", port, w)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("端口 %d：%v", port, err)
			}
			continue
		}
		applied++
	}
	if applied > 0 {
		if err := saveNftRules(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("保存 nft 规则失败：%v", err)
		}
	}
	return firstErr
}

// reconcilePortProvinceNft 状态与内核对账：按状态文件重建全部已启用端口
// 的 drop 规则/集合（flush、防火墙停止/重载、重启丢规则后自愈），并清掉
// 状态里没有的孤儿 drop 规则（旧版残留/手工残留）。面板启动与防火墙
// 动作（开启/关闭拦截、停止、重载、清理）之后调用；无状态且无孤儿时
// 不动 nft。离线库缺失时重建会失败并返回错误（状态保留，库回来后
// 同值保存或下次对账恢复），孤儿清理照常做。
func reconcilePortProvinceNft() error {
	if !haveCmd("nft") {
		return nil
	}
	portProvMu.Lock()
	defer portProvMu.Unlock()
	provs := portAllowedProvinces()
	var orphans []int
	for _, port := range nftPortProvOrphanPorts() {
		if len(provs[strconv.Itoa(port)]) == 0 {
			orphans = append(orphans, port)
		}
	}
	if len(provs) == 0 && len(orphans) == 0 {
		return nil
	}
	var firstErr error
	if len(provs) > 0 {
		if err := syncAllPortProvinceNftLocked(); err != nil {
			firstErr = err
		}
	}
	for _, port := range orphans {
		if err := removePortProvincesNft(port); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("清理端口 %d 孤儿地区限制规则失败：%v", port, err)
		} else if err == nil {
			log.Printf("已清理端口 %d 的孤儿连接地区限制规则（状态里没有该端口）", port)
		}
	}
	return firstErr
}

// portProvinceKernelInSync 轻量核对：每个已启用端口在独立链里都有
// 4 条 drop 规则且两个集合都在、没有孤儿端口。分钟对账用它决定要不要
// 全量重建（集合内容被 flush 的情形靠同值保存/离线库刷新/启动对账修）。
func portProvinceKernelInSync() bool {
	provs := portAllowedProvinces()
	modes := loadUserLimits().PortProvinceModes
	if len(provs) == 0 {
		return len(nftPortProvOrphanPorts()) == 0
	}
	if !haveCmd("nft") || !nftPortProvChainExists() {
		return false
	}
	for ps := range provs {
		port, err := strconv.Atoi(ps)
		if err != nil || !validPort(port) {
			continue
		}
		protoCount, orSpecs := 2, orSourceAcceptSpecs(port)
		if modes[ps] == "nginx" {
			protoCount, orSpecs = 1, orSourceAcceptSpecsProtos(port, []string{"udp"})
		}
		if !portProvRulesMatchProtos(nftPortProvRuleLines(port), connLogEnabledPorts()[port], len(orSpecs), protoCount) ||
			!nftSetExists(provSetName(false, port)) || !nftSetExists(provSetName(true, port)) ||
			len(cdnSetElements(provSetName(false, port))) == 0 ||
			len(cdnSetElements(provSetName(true, port))) == 0 ||
			len(orRegionAcceptScriptLines(port, orRegionAcceptSpecs(port))) > 0 {
			return false
		}
	}
	for _, port := range nftPortProvOrphanPorts() {
		if len(provs[strconv.Itoa(port)]) == 0 {
			return false
		}
	}
	return true
}

// maybeReconcilePortProvinceNft 分钟对账：状态与内核不一致才全量重建。
func maybeReconcilePortProvinceNft() {
	// server 级真实 IP 注入自愈（脚本重写面板站点会冲掉注入；没变不动）
	if nginxInstalled() {
		if err := ensureNginxRealIP(); err != nil {
			log.Printf("nginx 真实 IP 还原对账失败: %v", err)
		}
	}
	// AWS / Gcore 段文件缺失或过期时后台异步重拉（仅真有功能用到时）。
	maybeRefreshAuxCDNRanges()
	// 同时启用特定 IP 与地区限制的端口强制或口径：存量数据 or=false 的补写。
	normalizeForcedPortLimitOr()
	migrateNginxPortLimits()
	// nginx 判定对账：有 nginx 判定端口，或状态被外部清除后还留着
	// 或模式地区 accept 残留时同步自愈。
	needNginxSync := len(nginxProvincePorts()) > 0 || len(nginxCustomPorts()) > 0 || streamLimitResidual()
	if !needNginxSync {
		for _, port := range orRegionAcceptPorts() {
			if len(portAllowedProvincesOf(port)) == 0 {
				needNginxSync = true
				break
			}
		}
	}
	if needNginxSync {
		if err := syncNginxProvince(); err != nil {
			log.Printf("端口地区限制 nginx 判定对账失败: %v", err)
		}
	}
	// 特定 IP nginx 判定端口：CDN 集合被外部清空时补回（规则引用集合，
	// 集合空着会静默断开 CDN 回源）。
	if len(nginxCustomPorts()) > 0 && haveCmd("nft") {
		if err := ensureNginxCustomCDNSets(); err != nil {
			log.Printf("对账补齐 nginx 特定 IP 端口 CDN 集合失败: %v", err)
		}
	}
	// 特定 IP nginx 判定端口的防火墙 TCP 放行对成「特定 IP ∪ 三家 CDN 段」：
	// 被外部删掉时补回、CF 段刷新后跟上、v1.9.6–v1.9.8 改成的不限制放行
	// 收紧回来（判定在 nginx 层，CF 回源要能进来；其余来源防火墙先挡）。
	for port, ips := range nginxCustomPorts() {
		if err := ensureNginxCustomFirewall(port, ips); err != nil {
			log.Printf("对账端口 %d 特定 IP 防火墙放行失败: %v", port, err)
		}
	}
	if len(portAllowedProvinces()) == 0 && !haveCmd("nft") {
		return
	}
	if portProvinceKernelInSync() {
		return
	}
	if err := reconcilePortProvinceNft(); err != nil {
		log.Printf("端口连接地区限制对账失败: %v", err)
	}
}

// portHasAcceptRule 判断某端口在 script_input 链里是否还有 accept 放行规则。
func portHasAcceptRule(port int) bool {
	for _, ap := range parseAllowedPorts(nftChain("inet filter script_input")) {
		if ap.Port == port {
			return true
		}
	}
	return false
}

// cleanupPortProvincesIfClosed 端口已经没有任何放行协议时，清掉它的地区限制
// 规则、集合与持久化状态（关闭端口放行 / 节点改端口删端口时调用）。
// 状态本来就空时也清内核孤儿；清理失败返回错误不吞（调用方决定是否
// 把部分失败报给用户），状态在内核清理成功后才清，失败可重试关闭。
func cleanupPortProvincesIfClosed(port int) error {
	if port <= 0 {
		return nil
	}
	portProvMu.Lock()
	defer portProvMu.Unlock()
	if portHasAcceptRule(port) {
		return nil
	}
	wasNginx := portProvinceModeOf(port) == "nginx"
	if err := removePortProvincesNft(port); err != nil {
		return err
	}
	if err := setPortProvinceState(port, nil); err != nil {
		return err
	}
	if err := setPortLimitOrState(port, false); err != nil {
		return err
	}
	hadCustom := len(portCustomIPsOf(port)) > 0
	if err := setPortCustomIPsState(port, nil); err != nil {
		return err
	}
	if wasNginx || hadCustom {
		return syncNginxProvince()
	}
	return nil
}

// portProvinceRiskHint 给前端弹窗的醒目提示：面板/网页端口设错地区可能
// 把自己锁在外面；已设「仅 CDN IP」放行的端口来源是 CDN 边缘 IP，地区
// 限制会把回源一起丢弃；cloudflared 隧道进程的端口来源是回环（豁免），
// 地区限制对隧道流量不起作用。
func portProvinceRiskHint(port int, process string, tcpIP, udpIP ipRestrict) string {
	return portProvinceRiskHintWith(port, process, tcpIP, udpIP, portCDNNodeTags(port))
}

// portProvinceRiskHintWith 同 portProvinceRiskHint，cdnTags 由调用方预先算好
// （listAllowedPorts 一次列出全部节点按端口分组，免得每个端口都 listNodes 一遍）。
func portProvinceRiskHintWith(port int, process string, tcpIP, udpIP ipRestrict, cdnTags []string) string {
	var parts []string
	low := strings.ToLower(process)
	if (webSettingsCur.Port > 0 && port == webSettingsCur.Port) ||
		strings.Contains(low, "nginx") || strings.Contains(low, "fanout") {
		parts = append(parts, "这是面板/网页服务端口：设错省份可能导致管理页面或站点打不开，请先确认自己所在省份再保存")
	}
	if nginxListensOnPort(port) {
		parts = append(parts, "该端口是 nginx 网页服务：地区限制走 nginx 层判定，套 CDN 按还原的真实 IP 判省份")
	} else if tcpIP.Mode == ipModeCDN || udpIP.Mode == ipModeCDN {
		if portLimitOr(port) {
			parts = append(parts, "该端口是或模式（「两个都满足」已关闭）：CDN 回源靠来源命中放行，直连靠地区命中放行")
		} else {
			parts = append(parts, "该端口已设「仅 CDN IP」放行且不是 nginx 网页服务：回源来源是 CDN 边缘 IP（多为境外地址），防火墙地区限制会把 CDN 回源全部丢弃、站点/节点打不开，因此不能再开端口地区限制（关掉「两个都满足」开关改或模式则可以）；节点请改用节点页的「连接限制」（按 CF-Connecting-IP 还原真实客户端 IP 判定）")
		}
	}
	if len(cdnTags) > 0 && !orCDNNodeOK(port) && !nginxListensOnPort(port) {
		parts = append(parts, "该端口上有开启 CDN 的节点（"+strings.Join(cdnTags, "、")+
			"）：经 CDN 进来的连接来源是 CDN 边缘 IP（多为境外地址），端口地区限制会把 CDN 回源全部丢弃，因此不能开端口地区限制；请改用该节点的「连接限制」（按 CF-Connecting-IP 还原真实客户端 IP 判定）")
	}
	if (portProvinceModeOf(port) == "nginx" || len(portCustomIPsOf(port)) > 0) && !nginxListensOnPort(port) {
		parts = append(parts, "该端口的 nginx 站点已不存在或未识别：地区/特定 IP 限制判定无处注入、当前未生效，请恢复站点或关闭限制")
	}
	if nginxListensOnPort(port) && nginxHasForeignRealIPHeader() {
		parts = append(parts, "nginx 主配置或站点里有别的 real_ip_header：nginx 层判定可能不准，请检查")
	}
	if strings.Contains(low, "cloudflared") {
		parts = append(parts, "该端口由 cloudflared 隧道进程监听：隧道流量来源是本机回环（豁免不判定），连接地区限制对经隧道进来的连接不起作用")
	}
	return strings.Join(parts, "；")
}

// listNodesForPortProv 可在测试里替换（不必造完整入站配置文件）。
var listNodesForPortProv = listNodes

// nodeMatchesPort：节点的入站端口或对外端口（SNI 分流时的 443）就是 port。
func nodeMatchesPort(n *node, port int) bool {
	return n != nil && port > 0 && (n.Port == port || n.PublicPort == port)
}

// portCDNNodeTagsAll 按端口列出开了 CDN（CDNDomains 非空）的节点 tag。
// 列节点失败时返回空表（风险提示宁缺，但 setPortProvinces 里另行拦截报错）。
func portCDNNodeTagsAll() map[int][]string {
	nodes, err := listNodesForPortProv()
	if err != nil {
		return nil
	}
	out := map[int][]string{}
	for _, n := range nodes {
		if n == nil || len(n.CDNDomains) == 0 {
			continue
		}
		name := n.Tag
		if name == "" {
			name = n.File
		}
		seen := map[int]bool{}
		for _, p := range []int{n.Port, n.PublicPort} {
			if p > 0 && !seen[p] {
				seen[p] = true
				out[p] = append(out[p], name)
			}
		}
	}
	return out
}

func portCDNNodeTags(port int) []string {
	return portCDNNodeTagsAll()[port]
}

// portProvinceCDNBlock 端口地区限制与 CDN 不兼容，开启（非空省份）前拦截：
//   - 端口防火墙设了「仅 CDN IP」放行：能进来的只有 CDN 边缘 IP（基本都是
//     境外），叠加地区限制 = 全部回源被丢弃；
//   - 端口上挂着开启 CDN 的节点：经 CDN 进来的连接来源同样是边缘 IP，
//     会被一并丢弃（直连流量能过、CDN 流量全断，最难排查）。
//
// 两种都直接拒绝，引导用节点级「连接限制」（sing-box 按 CF-Connecting-IP
// 还原真实客户端 IP 判定）。关闭（空省份）不经过这里，永远可以关。
func portProvinceCDNBlock(port int) error {
	// 或模式（「两个都满足」关闭）下 CDN 回源靠来源命中放行，不互斥。
	if !portLimitOr(port) {
		for _, ap := range parseAllowedPorts(nftChain("inet filter script_input")) {
			if ap.Port == port && (ap.TCPIP.Mode == ipModeCDN || ap.UDPIP.Mode == ipModeCDN) {
				return fmt.Errorf("端口 %d 设了「仅 CDN IP」放行：回源来源是 CDN 边缘 IP（多为境外），端口地区限制会把回源全部丢弃，不能开启（关掉「两个都满足」开关改或模式则可以）；节点请改用节点页的「连接限制」（按 CF-Connecting-IP 还原真实客户端 IP 判定）", port)
			}
		}
	}
	nodes, err := listNodesForPortProv()
	if err != nil {
		return fmt.Errorf("读取节点列表失败，无法确认端口 %d 上有没有开 CDN 的节点，未保存：%v", port, err)
	}
	var tags []string
	for _, n := range nodes {
		if nodeMatchesPort(n, port) && len(n.CDNDomains) > 0 {
			name := n.Tag
			if name == "" {
				name = n.File
			}
			tags = append(tags, name)
		}
	}
	if len(tags) > 0 && !orCDNNodeOK(port) {
		return fmt.Errorf("端口 %d 上有开启 CDN 的节点（%s）：经 CDN 进来的连接来源是 CDN 边缘 IP（多为境外），端口地区限制会把 CDN 回源全部丢弃，不能开启；请改用该节点的「连接限制」（按 CF-Connecting-IP 还原真实客户端 IP 判定）", port, strings.Join(tags, "、"))
	}
	return nil
}

// nodeCDNPortProvinceConflict 节点的入站端口（含 SNI 分流时的对外
// PublicPort）里第一个设置了连接地区限制的端口及其允许省份（无冲突返回
// 0, nil）。enableCDN 与 setNodePort（带 CDN 域名）用它与端口地区限制做
// 反向互斥：CDN 回源来源是境外边缘 IP，会被端口省份限制全部丢弃。
func nodeCDNPortProvinceConflict(n *node) (int, []string) {
	if n == nil {
		return 0, nil
	}
	seen := map[int]bool{}
	for _, p := range []int{n.Port, n.PublicPort} {
		if p <= 0 || seen[p] {
			continue
		}
		seen[p] = true
		if provs := portAllowedProvincesOf(p); len(provs) > 0 && !orCDNNodeOK(p) {
			return p, provs
		}
	}
	return 0, nil
}

// portProvinceModesMap 端口 → 判定方式（只含 nginx 判定的端口）。
func portProvinceModesMap() map[string]string {
	out := map[string]string{}
	for ps, m := range loadUserLimits().PortProvinceModes {
		if m == "nginx" && len(portAllowedProvincesOf(mustAtoi(ps))) > 0 {
			out[ps] = m
		}
	}
	return out
}

func mustAtoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// nginxPortList nginx http 站点监听的端口（保存时走 nginx 层判定）。
func nginxPortList() []int {
	out := []int{}
	for p := range nginxHTTPPorts() {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// ---- HTTP：GET/POST /api/firewall/provinces ----

// apiFirewallProvinces 读取/设置端口级连接地区限制（nftables 防火墙层）。
// GET 返回 port_provinces（全部端口的限制）、province_db、province_settings；
// POST {port, provinces} 设置某端口（空数组 = 关闭并清理集合/规则），
// 成功时 warnings 带需要明说的警告（如 IPv6 无段将全部拒绝）。
func apiFirewallProvinces(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                  true,
			"port_provinces":      portProvincesMap(),
			"port_province_modes": portProvinceModesMap(),
			"nginx_ports":         nginxPortList(),
			"province_db":         provinceDBStatusNow(),
			"province_settings":   loadProvinceSettings(),
		})
	case http.MethodPost:
		var in struct {
			Port      int      `json:"port"`
			Provinces []string `json:"provinces"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "请求格式错误", "port_provinces": portProvincesMap(), "port_province_modes": portProvinceModesMap(), "nginx_ports": nginxPortList(),
				"province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings(),
			})
			return
		}
		// 已有完整可用离线库直接保存；从没更新过/库损坏/缺 IPv6/过期才
		// 先更新，更新失败且无可用库不保存（与节点/面板地区限制同口径；
		// 清空关闭不依赖离线库）。
		dbWarn := ""
		if len(in.Provinces) > 0 {
			ctx, cancel := context.WithTimeout(r.Context(), 330*time.Second)
			dw, rerr := ensureProvinceDBForSave(ctx)
			cancel()
			dbWarn = dw
			if rerr != nil {
				recordOp("端口连接地区限制", fmt.Sprintf("端口 %d", in.Port), rerr)
				writeJSON(w, http.StatusBadGateway, map[string]any{
					"error": "更新离线库失败，未保存：" + rerr.Error(), "port_provinces": portProvincesMap(), "port_province_modes": portProvinceModesMap(), "nginx_ports": nginxPortList(),
					"province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings(),
				})
				return
			}
		}
		warnings, err := setPortProvinces(in.Port, in.Provinces)
		if dbWarn != "" {
			warnings = append([]string{dbWarn}, warnings...)
		}
		detail := fmt.Sprintf("端口 %d", in.Port)
		if err == nil {
			if norm := portAllowedProvincesOf(in.Port); len(norm) > 0 {
				detail += " → " + strings.Join(norm, ",")
			} else {
				detail += " → 关闭"
			}
		}
		recordOp("端口连接地区限制", detail, err)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": err.Error(), "port_provinces": portProvincesMap(), "port_province_modes": portProvinceModesMap(), "nginx_ports": nginxPortList(),
				"province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings(),
			})
			return
		}
		resp := map[string]any{
			"ok":                  true,
			"port_provinces":      portProvincesMap(),
			"port_province_modes": portProvinceModesMap(),
			"nginx_ports":         nginxPortList(),
			"limit_or":            portLimitOr(in.Port),
			"province_db":         provinceDBStatusNow(),
			"province_settings":   loadProvinceSettings(),
		}
		if len(warnings) > 0 {
			resp["warnings"] = warnings
		}
		writeJSON(w, http.StatusOK, resp)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET / POST"})
	}
}
