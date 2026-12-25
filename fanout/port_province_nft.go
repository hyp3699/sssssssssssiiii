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
// 规则插在 script_input 链最前面（insert rule），对每个受限端口加 4 条：
//
//	iifname != "lo" ip  saddr != @prov_v4_<port> tcp|udp dport <port> drop
//	iifname != "lo" ip6 saddr != @prov_v6_<port> tcp|udp dport <port> drop
//
// 来源不在集合内直接丢弃（只信任离线库，不在库里的新号段需更新离线库）。
// 回环（lo）不判定；script_input 里原有 accept 规则仍在其后照常放行。
// 所有 nft 改动都走事务文件：先 nft -c -f 校验再 nft -f 原子提交，失败不会把
// 原有规则删空；成功后 saveNftRules() 持久化进 /etc/nftables.conf。

import (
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
)

const (
	// portProvCIDRChunk 是一条 add element 最多带多少个 CIDR：全 34 省好几万条，
	// 切成小块免得单条 netlink 消息过大。
	portProvCIDRChunk = 256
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
	userLimitMu.Lock()
	defer userLimitMu.Unlock()
	st := loadUserLimits()
	if st.PortProvinces == nil {
		st.PortProvinces = map[string][]string{}
	}
	key := strconv.Itoa(port)
	if len(norm) == 0 {
		delete(st.PortProvinces, key)
	} else {
		st.PortProvinces[key] = norm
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

// nftPortProvRuleHandles 从 script_input 链（带 handle）里找出某端口地区限制
// drop 规则的 handle（按 comment 标记认，绝不碰别的规则）。
func nftPortProvRuleHandles(port int) []string {
	if !haveCmd("nft") || port <= 0 {
		return nil
	}
	out, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", "script_input")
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

// portProvNFTEnablePlan 是一个端口启用地区限制时要写的 nft 改动。
type portProvNFTEnablePlan struct {
	port          int
	v4, v6        []string
	set4Exists    bool
	set6Exists    bool
	deleteHandles []string
}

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
// 建/填集合 → 删该端口旧 drop 规则 → 在 script_input 最前面插 4 条 drop 规则。
func buildPortProvNFTEnableScript(p portProvNFTEnablePlan) string {
	var b strings.Builder
	for _, fam := range []struct {
		set, typ string
		cidrs    []string
		exists   bool
	}{
		{provSetName(false, p.port), "ipv4_addr", p.v4, p.set4Exists},
		{provSetName(true, p.port), "ipv6_addr", p.v6, p.set6Exists},
	} {
		if !fam.exists {
			fmt.Fprintf(&b, "add set inet filter %s { type %s; flags interval; auto-merge; }\n", fam.set, fam.typ)
		}
		buildPortProvElemLines(&b, fam.set, fam.cidrs)
	}
	for _, h := range p.deleteHandles {
		fmt.Fprintf(&b, "delete rule inet filter script_input handle %s\n", h)
	}
	comment := provRuleComment(p.port)
	for _, fam := range []struct {
		set, kw string
	}{
		{provSetName(false, p.port), "ip"},
		{provSetName(true, p.port), "ip6"},
	} {
		for _, proto := range []string{"tcp", "udp"} {
			fmt.Fprintf(&b, "insert rule inet filter script_input iifname != \"lo\" %s saddr != @%s %s dport %d drop comment \"%s\"\n",
				fam.kw, fam.set, proto, p.port, comment)
		}
	}
	return b.String()
}

// buildPortProvRuleDeleteScript 只删该端口地区限制的 drop 规则。
func buildPortProvRuleDeleteScript(handles []string) string {
	var b strings.Builder
	for _, h := range handles {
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

// applyPortProvincesNft 把某端口的地区限制写进 nftables（norm 必须非空）。
// 任何一步失败都原样返回错误，事务失败时内核规则不变。
func applyPortProvincesNft(port int, norm []string) error {
	db := provinceDBCurrent()
	v4, v6, err := provinceRangesToCIDRs(db, norm)
	if err != nil {
		return err
	}
	if len(v4) == 0 && len(v6) == 0 {
		return fmt.Errorf("所选省份在离线分省库里没有可用的 IP 段，请先更新离线分省库")
	}
	plan := portProvNFTEnablePlan{
		port:          port,
		v4:            v4,
		v6:            v6,
		set4Exists:    nftSetExists(provSetName(false, port)),
		set6Exists:    nftSetExists(provSetName(true, port)),
		deleteHandles: nftPortProvRuleHandles(port),
	}
	return applyNftScript(buildPortProvNFTEnableScript(plan))
}

// removePortProvincesNft 清掉某端口的地区限制 drop 规则与集合（只动内核，不碰状态文件）。
// 先删规则再删集合（两次事务），集合引用释放后再删不会 EBUSY。
func removePortProvincesNft(port int) error {
	if !haveCmd("nft") {
		return nil
	}
	handles := nftPortProvRuleHandles(port)
	ex4 := nftSetExists(provSetName(false, port))
	ex6 := nftSetExists(provSetName(true, port))
	if len(handles) == 0 && !ex4 && !ex6 {
		return nil
	}
	if len(handles) > 0 {
		if err := applyNftScript(buildPortProvRuleDeleteScript(handles)); err != nil {
			return fmt.Errorf("清除端口 %d 地区限制规则失败：%v", port, err)
		}
	}
	if ex4 || ex6 {
		if err := applyNftScript(buildPortProvSetDeleteScript(port, ex4, ex6)); err != nil {
			// 规则已经删掉了，限制实际已关闭；集合删不掉只是留个空集合，记日志不挡操作。
			log.Printf("清除端口 %d 地区限制集合失败（限制已关闭，不影响生效）: %v", port, err)
		}
	}
	_ = saveNftRules()
	return nil
}

// setPortProvinces 设置/关闭某个端口的连接地区限制（nftables 层）。
// 空 provinces = 关闭该端口地区限制并清理集合/规则。
func setPortProvinces(port int, provinces []string) error {
	if !validPort(port) {
		return fmt.Errorf("端口无效: %d", port)
	}
	norm, err := normalizeProvinceList(provinces)
	if err != nil {
		return err
	}
	old := portAllowedProvincesOf(port)
	if equalProvinceList(old, norm) {
		return nil
	}
	if len(norm) == 0 {
		if err := removePortProvincesNft(port); err != nil {
			return err
		}
		return setPortProvinceState(port, nil)
	}
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令，无法设置端口连接地区限制")
	}
	// 先把离线库算出来（缺库/缺段在这里就报错，不写状态也不动 nft）。
	db := provinceDBCurrent()
	if _, _, err := provinceRangesToCIDRs(db, norm); err != nil {
		return err
	}
	if err := ensureNftBase(); err != nil {
		return err
	}
	if err := setPortProvinceState(port, norm); err != nil {
		return err
	}
	if err := applyPortProvincesNft(port, norm); err != nil {
		_ = setPortProvinceState(port, old)
		return err
	}
	if err := saveNftRules(); err != nil {
		_ = revertPortProvincesNft(port, old)
		_ = setPortProvinceState(port, old)
		return fmt.Errorf("保存 nft 规则失败，已回滚: %w", err)
	}
	return nil
}

// revertPortProvincesNft 把某端口的 nft 改动恢复到 old 状态（空 = 清掉）。
func revertPortProvincesNft(port int, old []string) error {
	if len(old) == 0 {
		return removePortProvincesNft(port)
	}
	return applyPortProvincesNft(port, old)
}

// syncAllPortProvinceNft 按当前离线分省库重建所有已启用的端口地区限制集合/规则。
// 离线库更新后调用（refreshProvinceDB），以及状态与内核可能不一致时兜底。
func syncAllPortProvinceNft() error {
	provs := portAllowedProvinces()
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
		if err := applyPortProvincesNft(port, provs[ps]); err != nil {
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
func cleanupPortProvincesIfClosed(port int) {
	if port <= 0 || len(portAllowedProvincesOf(port)) == 0 {
		return
	}
	if portHasAcceptRule(port) {
		return
	}
	if err := removePortProvincesNft(port); err != nil {
		log.Printf("端口 %d 已关闭但清理地区限制失败: %v", port, err)
		return
	}
	if err := setPortProvinceState(port, nil); err != nil {
		log.Printf("端口 %d 已关闭但清除地区限制状态失败: %v", port, err)
	}
}

// portProvinceRiskHint 给前端弹窗的醒目提示：SSH / 面板 / 网页端口设错地区
// 可能把自己锁在外面。
func portProvinceRiskHint(port int, process string) string {
	if isSSHPort(port) {
		return "这是 SSH 端口：设错省份可能导致你自己连不上服务器，请先确认所在省份再保存"
	}
	low := strings.ToLower(process)
	if (webSettingsCur.Port > 0 && port == webSettingsCur.Port) ||
		strings.Contains(low, "nginx") || strings.Contains(low, "fanout") {
		return "这是面板/网页服务端口：设错省份可能导致管理页面或站点打不开，请先确认自己所在省份再保存"
	}
	return ""
}

// ---- HTTP：GET/POST /api/firewall/provinces ----

// apiFirewallProvinces 读取/设置端口级连接地区限制（nftables 防火墙层）。
// GET 返回 port_provinces（全部端口的限制）、province_db、province_settings；
// POST {port, provinces} 设置某端口（空数组 = 关闭并清理集合/规则）。
func apiFirewallProvinces(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"port_provinces":    portProvincesMap(),
			"province_db":       provinceDBStatusNow(),
			"province_settings": loadProvinceSettings(),
		})
	case http.MethodPost:
		var in struct {
			Port      int      `json:"port"`
			Provinces []string `json:"provinces"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error": "请求格式错误", "port_provinces": portProvincesMap(),
				"province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings(),
			})
			return
		}
		err := setPortProvinces(in.Port, in.Provinces)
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
				"error": err.Error(), "port_provinces": portProvincesMap(),
				"province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings(),
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"port_provinces":    portProvincesMap(),
			"province_db":       provinceDBStatusNow(),
			"province_settings": loadProvinceSettings(),
		})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET / POST"})
	}
}
