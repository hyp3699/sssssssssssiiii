package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// nftables 操作。与 sing-box-08.sh 的 allow_port / close_port 完全同一套：
// 放行规则写在 inet filter script_input 链，命令带 comment "ScriptManaged"，
// 持久化只写 inet filter 表进 /etc/nftables.conf（不写全量 flush ruleset，
// 免得加载时冲掉 Docker 等别的表）。

// nftChain 取一条链的完整输出；链不存在时返回空串。
func nftChain(chain string) string {
	if !haveCmd("nft") {
		return ""
	}
	out, err := adminExec("nft", "list", "chain", chain)
	if err != nil {
		return ""
	}
	return out
}

// nftPortOpen 判断某个端口在链里是否已经 accept。
// 用词界匹配，删/查 80 时不会误中 8080；按行判断且必须是 accept 规则，
// 免得把端口级地区限制的 drop 规则（同样带 dport）当成已放行。
func nftPortOpen(chain string, port int, proto string) bool {
	if chain == "" || port <= 0 {
		return false
	}
	pat := regexp.MustCompile(`(^|[[:space:]])` + proto + ` dport ` + strconv.Itoa(port) + `([[:space:],;]|$)`)
	for _, line := range strings.Split(chain, "\n") {
		if strings.Contains(line, "fanout_prov_or_") {
			continue // 或模式地区集合 accept 不是端口放行本身
		}
		if pat.MatchString(line) && strings.Contains(line, "accept") {
			return true
		}
	}
	return false
}

// ensureNftBase 建好 inet filter 表和 script_input 链（脚本 ensure_nft_env 的最小版）。
// 顺序与脚本一致：input 链已有跳转就不重复插。
func ensureNftBase() error {
	if _, err := adminExec("nft", "add", "table", "inet", "filter"); err != nil {
		// 表已存在也会返回非零，用 list 确认一次
		if nftChain("inet filter input") == "" {
			return fmt.Errorf("创建 nft 表失败: %s", trimOut(err.Error()))
		}
	}
	if nftChain("inet filter input") == "" {
		if _, err := adminExec("nft", "add", "chain", "inet", "filter", "input",
			"{ type filter hook input priority 0; policy accept; }"); err != nil {
			return fmt.Errorf("创建 input 链失败")
		}
	}
	if nftChain("inet filter script_input") == "" {
		if _, err := adminExec("nft", "add", "chain", "inet", "filter", "script_input"); err != nil {
			return fmt.Errorf("创建 script_input 链失败")
		}
	}
	if !strings.Contains(nftChain("inet filter input"), "script_input") {
		_, _ = adminExec("nft", "add", "rule", "inet", "filter", "input", "jump", "script_input")
	}
	return nil
}

// allowPort 放行一个端口（与脚本 allow_port 行为一致）。
func allowPort(port int, proto string) error {
	if !validPort(port) {
		return fmt.Errorf("端口无效: %d", port)
	}
	if proto != "tcp" && proto != "udp" {
		return fmt.Errorf("协议无效: %s", proto)
	}
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令，无法放行端口")
	}
	if err := ensureNftBase(); err != nil {
		return err
	}
	if nftPortOpen(nftChain("inet filter script_input"), port, proto) {
		return nil
	}
	out, err := adminExec("nft", "add", "rule", "inet", "filter", "script_input",
		proto, "dport", strconv.Itoa(port), "accept", "comment", "ScriptManaged")
	if err != nil {
		return fmt.Errorf("nft 放行失败: %s", trimOut(out))
	}
	_ = saveNftRules()
	return nil
}

// purgePortRules 删掉某个端口的放行规则（script_input + input 两条链都查）。
func purgePortRules(port int) {
	if !haveCmd("nft") || port <= 0 {
		return
	}
	word := regexp.MustCompile(`\b(dport|sport) ` + strconv.Itoa(port) + `\b`)
	for _, chain := range []string{"script_input", "input"} {
		out, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", chain)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			if !word.MatchString(line) {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[len(fields)-1] == "" {
				continue
			}
			handle := fields[len(fields)-1]
			if _, err := strconv.Atoi(handle); err != nil {
				continue
			}
			_, _ = adminExec("nft", "delete", "rule", "inet", "filter", chain, "handle", handle)
		}
	}
	_ = saveNftRules()
	if err := cleanupPortProvincesIfClosed(port); err != nil {
		log.Printf("端口 %d 已关闭但清理地区限制失败: %v", port, err)
	}
	if err := cleanupPortConnLogIfClosed(port); err != nil {
		log.Printf("端口 %d 已关闭但清理连接日志规则失败: %v", port, err)
	}
}

// saveNftRules 把当前规则集写进 /etc/nftables.conf，重启后还在。
//
// 只写面板自己的 inet filter 表，不写全量 flush ruleset：
// 开机时 nftables.service 加载这个文件，表不存在，add table 直接建出来；
// 文件里要是还带着 flush ruleset，加载时会先清空全部表——快照里没有的
// Docker 规则（快照时 Docker 没跑、或快照后新起的容器）就被冲掉了，
// 容器断网直到 dockerd 重启重建。只写 filter 表，Docker 的 ip filter/nat
// 表、fail2ban 的 f2b-table 等一概不受影响。面板自己只写文件不加载
// （只做 nft -c 校验），加载是开机或手动 systemctl restart nftables 时的事。
func saveNftRules() error {
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令")
	}
	out, err := adminExec("nft", "list", "ruleset")
	if err != nil || strings.TrimSpace(out) == "" {
		return fmt.Errorf("读取 nft 规则失败")
	}
	body := extractFilterTable(out)
	tmp := nftablesConfPath + ".tmp"
	if err := writeFileAtomic(tmp, []byte(body), 0644); err != nil {
		return err
	}
	if _, err := adminExec("nft", "-c", "-f", tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("nftables.conf 校验失败，未替换")
	}
	blob, err := os.ReadFile(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(tmp)
	return writeFileAtomic(nftablesConfPath, blob, 0644)
}

// extractFilterTable 从 nft list ruleset 的输出里只取 inet filter 表那一段。
// 别的表（Docker 的 ip filter/nat、fail2ban 的 f2b-table 等）一律不要。
// 返回的文本可以直接给 nft -f 加载：表不存在时建表；表已存在时 add 会报错
// 中止加载——宁可加载失败，也不要冲掉别的表。
func extractFilterTable(ruleset string) string {
	var kept []string
	depth := 0
	inFilter := false
	for _, line := range strings.Split(ruleset, "\n") {
		trimmed := strings.TrimSpace(line)
		if !inFilter {
			if filterTableHeader.MatchString(trimmed) {
				inFilter = true
				depth = 1
				kept = append(kept, line)
			}
			continue
		}
		kept = append(kept, line)
		depth += countBraces(line)
		if depth <= 0 {
			break
		}
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n") + "\n"
}

// filterTableHeader 匹配 nft list ruleset 里的 inet filter 表头。
var filterTableHeader = regexp.MustCompile(`^table inet filter\s*\{$`)

// countBraces 数一行里花括号的净增量，引号里的不算。
func countBraces(line string) int {
	n := 0
	inQuote := false
	for _, c := range line {
		switch {
		case c == '"':
			inQuote = !inQuote
		case c == '{' && !inQuote:
			n++
		case c == '}' && !inQuote:
			n--
		}
	}
	return n
}

// firewallPolicy 返回 input 链的默认策略（accept / drop）。
func firewallPolicy() string {
	chain := nftChain("inet filter input")
	i := strings.LastIndex(chain, "policy ")
	if i < 0 {
		return ""
	}
	rest := strings.TrimSpace(chain[i+len("policy "):])
	rest = strings.NewReplacer(";", " ", "}", " ", "{", " ").Replace(rest)
	for _, f := range strings.Fields(rest) {
		return strings.TrimSpace(f)
	}
	return ""
}

// firewallBlocking 防火墙是不是真的在拦（v1.7.4）。服务在跑不等于在拦：
// nftables 在跑但 input 链策略是 accept（或根本没有规则）就什么都没挡；
// ufw 看 ufw status（ufw disable 后 ufw.service 仍是 active）；
// firewalld 看 firewall-cmd --state（单元 active 不等于 daemon 在管）。
func firewallBlocking(name string) bool {
	switch name {
	case "ufw":
		out, err := adminExec("ufw", "status")
		return err == nil && strings.Contains(out, "Status: active")
	case "firewalld":
		out, err := adminExec("firewall-cmd", "--state")
		return err == nil && strings.TrimSpace(out) == "running"
	default:
		return firewallPolicy() == "drop"
	}
}

// ---- 已放行端口（解析 + IP 限制）----
//
// 放行规则都在 inet filter script_input 链，IP 限制与 sing-box-08.sh 同一套：
//   不限制：tcp dport <port> accept
//   特定 IP：ip saddr <ip> tcp dport <port> accept（IPv6 用 ip6 saddr）
//   仅 IPv4：meta nfproto ipv4 tcp dport <port> accept
//   仅 IPv6：meta nfproto ipv6 tcp dport <port> accept
//   仅 CDN：ip saddr @cf_ipv4 tcp dport <port> accept（同理 gcore/aws，v6 用 ip6 saddr）

// IP 限制方式。
const (
	ipModeNone   = "none"
	ipModeCustom = "custom"
	ipModeIPv4   = "ipv4"
	ipModeIPv6   = "ipv6"
	ipModeCDN    = "cdn"
)

// ipRestrict 是一条放行规则的 IP 限制。
type ipRestrict struct {
	Mode   string `json:"mode"`   // none | custom | ipv4 | ipv6 | cdn
	Detail string `json:"detail"` // custom：IP/CIDR 空格分隔；cdn：厂商名（+ 连接）；其它为空
}

// allowedPort 是一组已放行端口（按端口分组）。
type allowedPort struct {
	Port    int        `json:"port"`
	TCP     bool       `json:"tcp"`
	UDP     bool       `json:"udp"`
	TCPIP   ipRestrict `json:"tcp_ip"`
	UDPIP   ipRestrict `json:"udp_ip"`
	Process string     `json:"process"` // 监听该端口的程序名（ss 看到的；取不到为空）
	// 端口级连接地区限制（nftables 层，见 port_province_nft.go）：允许的中国省份，空 = 不限。
	AllowedProvinces []string `json:"allowed_provinces,omitempty"`
	// LimitOr 组合方式：true = 或（满足一个放行，开关「两个都满足」关闭）；
	// 缺失/false = 与（两个都满足，默认）。
	LimitOr bool `json:"limit_or,omitempty"`
	// 设错地区可能把自己锁在外面的醒目提示（SSH / 面板 / 网页端口）。
	RiskHint string `json:"risk_hint,omitempty"`
}

// cdnVendor 是一家 CDN 的两个集合。
type cdnVendor struct {
	key, label, set4, set6 string
}

var cdnVendors = []cdnVendor{
	{"cloudflare", "Cloudflare", "cf_ipv4", "cf_ipv6"},
	{"gcore", "Gcore", "gcore_ipv4", "gcore_ipv6"},
	{"aws", "AWS", "aws_ipv4", "aws_ipv6"},
}

// cdnVendorBySet 按集合名找厂商（返回厂商 key 与 v4/v6）。
func cdnVendorBySet(set string) (key, family string, ok bool) {
	for _, v := range cdnVendors {
		if set == v.set4 {
			return v.key, "IPv4", true
		}
		if set == v.set6 {
			return v.key, "IPv6", true
		}
	}
	return "", "", false
}

// cdnVendorLabel 厂商 key → 显示名。
func cdnVendorLabel(key string) string {
	for _, v := range cdnVendors {
		if v.key == key {
			return v.label
		}
	}
	return key
}

// parseAcceptRule 解析 script_input 链里的一行 accept 规则。
// 返回端口、协议、IP 限制与规则原文（accept 之前的部分）；不是 accept 规则返回 ok=false。
func parseAcceptRule(line string) (port int, proto string, mode ipRestrict, spec string, ok bool) {
	// 或模式地区集合 accept（comment fanout_prov_or_<port> / saddr
	// @prov_v4_<port>）不是 IP 来源限制，不能解析成不限制/特定 IP，
	// 改来源限制时也不能被 deletePortProtoRules 删掉。
	if strings.Contains(line, "fanout_prov_or_") || strings.Contains(line, "@prov_v4_") || strings.Contains(line, "@prov_v6_") {
		return 0, "", ipRestrict{}, "", false
	}
	f := strings.Fields(line)
	acc, dp := -1, -1
	for i, tok := range f {
		if tok == "accept" && acc < 0 {
			acc = i
		}
		if tok == "dport" && dp < 0 {
			dp = i
		}
	}
	if acc < 0 || dp < 0 || dp+1 >= len(f) || dp == 0 {
		return 0, "", ipRestrict{}, "", false
	}
	p, err := strconv.Atoi(f[dp+1])
	if err != nil || !validPort(p) {
		return 0, "", ipRestrict{}, "", false
	}
	proto = f[dp-1]
	if proto != "tcp" && proto != "udp" {
		return 0, "", ipRestrict{}, "", false
	}
	spec = strings.Join(f[:acc], " ")
	mode = ipRestrict{Mode: ipModeNone}
	for i := 0; i < dp-1; i++ {
		switch f[i] {
		case "saddr":
			if i+1 >= dp-1 {
				continue
			}
			v := f[i+1]
			switch {
			case strings.HasPrefix(v, "@"):
				if key, family, ok := cdnVendorBySet(strings.TrimPrefix(v, "@")); ok {
					mode.Mode = ipModeCDN
					mode.Detail = cdnVendorLabel(key) + " " + family
				}
			case v == "0.0.0.0/0":
				mode.Mode = ipModeIPv4
			case v == "::/0":
				mode.Mode = ipModeIPv6
			case v == "{":
				// saddr { ip1, ip2 } 集合写法，取括号里的内容
				var ips []string
				for j := i + 2; j < dp-1 && f[j] != "}"; j++ {
					ips = append(ips, strings.TrimSuffix(f[j], ","))
				}
				if len(ips) > 0 {
					mode.Mode = ipModeCustom
					mode.Detail = strings.Join(ips, " ")
				}
			default:
				mode.Mode = ipModeCustom
				mode.Detail = v
			}
		case "nfproto":
			if i+1 < dp-1 {
				if f[i+1] == "ipv4" {
					mode.Mode = ipModeIPv4
				} else if f[i+1] == "ipv6" {
					mode.Mode = ipModeIPv6
				}
			}
		}
	}
	return p, proto, mode, spec, true
}

// portProtoAcc 是同一个（端口，协议）的规则汇总。
type portProtoAcc struct {
	hasNone bool
	custom  map[string]bool
	cdn     map[string]map[string]bool // 厂商 -> IPv4/IPv6 -> 有
	ipv4    bool
	ipv6    bool
}

// resolve 把汇总转成一条 IP 限制（不限制优先，其次特定 IP、CDN、仅 v4、仅 v6）。
func (a *portProtoAcc) resolve() ipRestrict {
	if a.hasNone {
		return ipRestrict{Mode: ipModeNone}
	}
	if len(a.custom) > 0 {
		var ips []string
		for ip := range a.custom {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		return ipRestrict{Mode: ipModeCustom, Detail: strings.Join(ips, " ")}
	}
	if len(a.cdn) > 0 {
		var parts []string
		for _, v := range cdnVendors {
			fams, ok := a.cdn[v.key]
			if !ok {
				continue
			}
			switch {
			case fams["IPv4"] && fams["IPv6"]:
				parts = append(parts, v.label)
			case fams["IPv4"]:
				parts = append(parts, v.label+" IPv4")
			case fams["IPv6"]:
				parts = append(parts, v.label+" IPv6")
			}
		}
		return ipRestrict{Mode: ipModeCDN, Detail: strings.Join(parts, " + ")}
	}
	if a.ipv4 {
		return ipRestrict{Mode: ipModeIPv4}
	}
	if a.ipv6 {
		return ipRestrict{Mode: ipModeIPv6}
	}
	return ipRestrict{Mode: ipModeNone}
}

// parseAllowedPorts 解析链输出里的全部 accept 放行规则，按端口分组。
func parseAllowedPorts(chain string) []allowedPort {
	byPort := map[int]*allowedPort{}
	acc := map[int]map[string]*portProtoAcc{}
	add := func(port int, proto string, mode ipRestrict) {
		ap, ok := byPort[port]
		if !ok {
			ap = &allowedPort{Port: port}
			byPort[port] = ap
			acc[port] = map[string]*portProtoAcc{}
		}
		pa, ok := acc[port][proto]
		if !ok {
			pa = &portProtoAcc{custom: map[string]bool{}, cdn: map[string]map[string]bool{}}
			acc[port][proto] = pa
		}
		switch mode.Mode {
		case ipModeNone:
			pa.hasNone = true
		case ipModeCustom:
			for _, ip := range strings.Fields(mode.Detail) {
				pa.custom[ip] = true
			}
		case ipModeCDN:
			// Detail 形如 "Cloudflare IPv4" 或 "Gcore IPv6"，拆回厂商+版本
			for _, part := range strings.Split(mode.Detail, " + ") {
				for _, v := range cdnVendors {
					if part == v.label {
						if pa.cdn[v.key] == nil {
							pa.cdn[v.key] = map[string]bool{}
						}
						pa.cdn[v.key]["IPv4"] = true
						pa.cdn[v.key]["IPv6"] = true
					} else if part == v.label+" IPv4" || part == v.label+" IPv6" {
						if pa.cdn[v.key] == nil {
							pa.cdn[v.key] = map[string]bool{}
						}
						pa.cdn[v.key][strings.TrimPrefix(part, v.label+" ")] = true
					}
				}
			}
		case ipModeIPv4:
			pa.ipv4 = true
		case ipModeIPv6:
			pa.ipv6 = true
		}
	}
	for _, line := range strings.Split(chain, "\n") {
		port, proto, mode, _, ok := parseAcceptRule(line)
		if !ok {
			continue
		}
		add(port, proto, mode)
	}
	var out []allowedPort
	for port, ap := range byPort {
		if pa := acc[port]["tcp"]; pa != nil {
			ap.TCP = true
			ap.TCPIP = pa.resolve()
		}
		if pa := acc[port]["udp"]; pa != nil {
			ap.UDP = true
			ap.UDPIP = pa.resolve()
		}
		out = append(out, *ap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// listAllowedPorts 列出 script_input 链里已放行的全部端口（SSH 端口除外，怕误关断连）。
func listAllowedPorts() []allowedPort {
	out := parseAllowedPorts(nftChain("inet filter script_input"))
	listeners, _ := ssListeners()
	ssh := map[int]bool{}
	for _, p := range sshPortsFrom(listeners) {
		ssh[p] = true
	}
	var kept []allowedPort
	cdnTags := portCDNNodeTagsAll()
	for _, ap := range out {
		if ssh[ap.Port] {
			continue
		}
		ap.Process = combineProcess(listeners["tcp:"+strconv.Itoa(ap.Port)], listeners["udp:"+strconv.Itoa(ap.Port)], ap.TCP, ap.UDP)
		ap.AllowedProvinces = portAllowedProvincesOf(ap.Port)
		ap.LimitOr = portLimitOr(ap.Port)
		if ips := portCustomIPsOf(ap.Port); len(ips) > 0 {
			// nginx 层特定 IP 判定：防火墙是「特定 IP ∪ 三家 CDN 段」，显示按状态（只列特定 IP）
			ap.TCP = true
			ap.TCPIP = ipRestrict{Mode: ipModeCustom, Detail: strings.Join(ips, " ")}
		}
		ap.RiskHint = portProvinceRiskHintWith(ap.Port, ap.Process, ap.TCPIP, ap.UDPIP, cdnTags[ap.Port])
		kept = append(kept, ap)
	}
	return kept
}

// ---- ss 监听表：端口 → 进程名；SSH 端口判定 ----

var ssProcRe = regexp.MustCompile(`users:\(\("([^"]+)"`)

// sshdConfigPath 是 sshd 配置文件路径（测试可改到临时文件）。
var sshdConfigPath = "/etc/ssh/sshd_config"

// ssListeners 读 ss 监听表，返回 "tcp:端口"/"udp:端口" → 进程名（取不到为空串）。
// 优先用 ss -lntup（带进程），失败回退 ss -lntu（只有端口）；ss 没有或两次都失败返回 ok=false。
func ssListeners() (map[string]string, bool) {
	if !haveCmd("ss") {
		return nil, false
	}
	out, err := adminExec("ss", "-lntup")
	if err != nil {
		out, err = adminExec("ss", "-lntu")
		if err != nil {
			return nil, false
		}
	}
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		var proto string
		switch f[0] {
		case "tcp":
			proto = "tcp"
		case "udp":
			proto = "udp"
		default:
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		p, err := strconv.Atoi(local[i+1:])
		if err != nil || !validPort(p) {
			continue
		}
		proc := ""
		if mm := ssProcRe.FindStringSubmatch(line); mm != nil {
			proc = mm[1]
		}
		key := proto + ":" + strconv.Itoa(p)
		if cur, ok := m[key]; !ok || cur == "" {
			m[key] = proc
		}
	}
	return m, true
}

// sshPortsFrom 从监听表与 sshd 配置里找 SSH 端口：
// 监听表里进程名是 sshd 的端口，加上 sshd_config 里 Port 指定的端口；
// 两边都没有默认 22。
func sshPortsFrom(listeners map[string]string) []int {
	set := map[int]bool{}
	for key, proc := range listeners {
		if proc != "sshd" {
			continue
		}
		if i := strings.LastIndex(key, ":"); i >= 0 {
			if p, err := strconv.Atoi(key[i+1:]); err == nil && validPort(p) {
				set[p] = true
			}
		}
	}
	if blob, err := os.ReadFile(sshdConfigPath); err == nil {
		for _, line := range strings.Split(string(blob), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			f := strings.Fields(line)
			if len(f) >= 2 && strings.EqualFold(f[0], "Port") {
				if p, err := strconv.Atoi(f[1]); err == nil && validPort(p) {
					set[p] = true
				}
			}
		}
	}
	if len(set) == 0 {
		return []int{22}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// sshPorts 返回本机 SSH 端口（ss 监听 + sshd_config，默认 22）。
func sshPorts() []int {
	listeners, _ := ssListeners()
	return sshPortsFrom(listeners)
}

// isSSHPort 判断一个端口是不是 SSH 端口（不能在面板里关闭/改 IP 限制）。
func isSSHPort(port int) bool {
	for _, p := range sshPorts() {
		if p == port {
			return true
		}
	}
	return false
}

// combineProcess 合并同一端口 TCP/UDP 两个监听进程：相同只显示一次，
// 不同用 " / " 连接，都没有返回 ""。
func combineProcess(tcpProc, udpProc string, hasTCP, hasUDP bool) string {
	var names []string
	seen := map[string]bool{}
	for _, item := range []struct {
		name string
		ok   bool
	}{{tcpProc, hasTCP}, {udpProc, hasUDP}} {
		if !item.ok || item.name == "" || seen[item.name] {
			continue
		}
		seen[item.name] = true
		names = append(names, item.name)
	}
	return strings.Join(names, " / ")
}

// nftablesConfPath 是持久化规则集的文件路径（测试可改到临时目录）。
var nftablesConfPath = "/etc/nftables.conf"

// ruleHandle 从 nft -a 输出的一行里取 handle 号。
func ruleHandle(line string) string {
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "handle" {
			return f[i+1]
		}
	}
	return ""
}

// deletePortProtoRules 删掉两条链里该端口+协议的 accept 放行规则，
// 返回删掉的规则原文（供回滚；只含实际删掉的，不含删失败的）。
func deletePortProtoRules(port int, proto string) ([]string, error) {
	var deleted []string
	for _, chain := range []string{"script_input", "input"} {
		out, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", chain)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			p, pr, _, spec, ok := parseAcceptRule(line)
			if !ok || p != port || pr != proto {
				continue
			}
			if h := ruleHandle(line); h != "" {
				if _, err := adminExec("nft", "delete", "rule", "inet", "filter", chain, "handle", h); err != nil {
					return deleted, fmt.Errorf("删除规则失败: %s", trimOut(err.Error()))
				}
				deleted = append(deleted, spec)
			}
		}
	}
	return deleted, nil
}

// nftAddSpec 在 script_input 链追加一条 accept 规则（spec 是 accept 之前的部分）。
func nftAddSpec(spec string) error {
	args := append([]string{"add", "rule", "inet", "filter", "script_input"}, strings.Fields(spec)...)
	args = append(args, "accept", "comment", "ScriptManaged")
	out, err := adminExec("nft", args...)
	if err != nil {
		return fmt.Errorf("nft 添加规则失败: %s", trimOut(out))
	}
	return nil
}

// restoreSpecs 把一批规则原文重新加回 script_input 链（失败回滚用）。
func restoreSpecs(specs []string) {
	for _, spec := range specs {
		_ = nftAddSpec(spec)
	}
}

// parseProtoList 把 tcp/udp/both 转成协议列表（空默认 both）。
func parseProtoList(proto string) ([]string, error) {
	switch proto {
	case "tcp":
		return []string{"tcp"}, nil
	case "udp":
		return []string{"udp"}, nil
	case "", "both":
		return []string{"tcp", "udp"}, nil
	}
	return nil, fmt.Errorf("协议无效: %s（只能是 tcp / udp / both）", proto)
}

// validIPOrCIDR 判断单个 IP 或 CIDR 是否合法。
func validIPOrCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// nginxGeoBadIP 会被 nginx geo 模块拒绝、导致 nginx -t 失败的地址：
// 255.255.255.255 与 255.255.255.255/32（v1.10.3 在保存入口直接拦，
// 不等到下发配置 nginx -t 失败再回滚）。
func nginxGeoBadIP(s string) bool {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		return ip.Equal(net.IPv4bcast)
	}
	if ip, _, err := net.ParseCIDR(s); err == nil {
		return ip.Equal(net.IPv4bcast)
	}
	return false
}

// validCDNVendor 判断厂商 key 是否合法。
func validCDNVendor(v string) bool {
	for _, c := range cdnVendors {
		if c.key == v {
			return true
		}
	}
	return false
}

// validateIPMode 校验 IP 模式与参数。
func validateIPMode(ipMode string, customIPs, cdn []string) error {
	switch ipMode {
	case "", ipModeNone, ipModeIPv4, ipModeIPv6:
	case ipModeCustom:
		// v1.5.23：custom 模式 IP 列表为空时直接报错。之前空列表直接通过，
		// buildAllowSpecs 会退化成不带 saddr 子句的规则，等于放行全网，
		// 界面上明明选了“特定 IP”却实际不限制。
		if len(customIPs) == 0 {
			return fmt.Errorf("“特定 IP”模式请至少填一个 IP，留空等于放行全网；不限制请改回“放行全部”")
		}
		for _, ip := range customIPs {
			if !validIPOrCIDR(ip) {
				return fmt.Errorf("IP/CIDR 无效: %s", ip)
			}
			if nginxGeoBadIP(ip) {
				return fmt.Errorf("IP/CIDR 无效: %s（nginx 地区判定不支持 255.255.255.255，请换一个地址）", ip)
			}
		}
	case ipModeCDN:
		for _, v := range cdn {
			if !validCDNVendor(v) {
				return fmt.Errorf("CDN 厂商无效: %s", v)
			}
		}
	default:
		return fmt.Errorf("IP 模式无效: %s", ipMode)
	}
	return nil
}

// splitIPs 把空格/逗号分隔的 IP 串拆成列表。
func splitIPs(s string) []string {
	return strings.Fields(strings.ReplaceAll(s, ",", " "))
}

// buildAllowSpecs 生成放行某端口+协议的规则原文（accept 之前部分）。
// cdn 为空表示全部三家都选。
func buildAllowSpecs(port int, proto, ipMode string, customIPs, cdn []string) ([]string, error) {
	base := proto + " dport " + strconv.Itoa(port)
	switch ipMode {
	case "", ipModeNone:
		return []string{base}, nil
	case ipModeCustom:
		if len(customIPs) == 0 {
			return []string{base}, nil
		}
		var out []string
		for _, ip := range customIPs {
			if strings.Contains(ip, ":") {
				out = append(out, "ip6 saddr "+ip+" "+base)
			} else {
				out = append(out, "ip saddr "+ip+" "+base)
			}
		}
		return out, nil
	case ipModeIPv4:
		return []string{"meta nfproto ipv4 " + base}, nil
	case ipModeIPv6:
		return []string{"meta nfproto ipv6 " + base}, nil
	case ipModeCDN:
		vendors := cdn
		if len(vendors) == 0 {
			for _, v := range cdnVendors {
				vendors = append(vendors, v.key)
			}
		}
		var out []string
		for _, key := range vendors {
			for _, v := range cdnVendors {
				if v.key != key {
					continue
				}
				out = append(out, "ip saddr @"+v.set4+" "+base)
				out = append(out, "ip6 saddr @"+v.set6+" "+base)
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("IP 模式无效: %s", ipMode)
}

// ensureCDNSets 保证 6 个 CDN 集合存在（不存在就建空集合）。
func ensureCDNSets() error {
	for _, v := range cdnVendors {
		for _, set := range []struct{ name, typ string }{{v.set4, "ipv4_addr"}, {v.set6, "ipv6_addr"}} {
			if _, err := adminExec("nft", "list", "set", "inet", "filter", set.name); err != nil {
				if _, err := adminExec("nft", "add", "set", "inet", "filter", set.name,
					"{ type "+set.typ+"; flags interval; }"); err != nil {
					return fmt.Errorf("创建 CDN 集合 %s 失败: %s", set.name, trimOut(err.Error()))
				}
			}
		}
	}
	return nil
}

// cdnStatus 是 CDN 集合的状态。
type cdnStatus struct {
	Ready      bool              `json:"ready"`                 // 6 个集合都在且元素总数 > 0
	Total      int               `json:"total"`                 // 元素总数
	Sets       map[string]int    `json:"sets"`                  // 集合名 -> 元素数
	Vendors    map[string][2]int `json:"vendors"`               // 厂商 key -> [IPv4 段数, IPv6 段数]
	LastUpdate string            `json:"last_update,omitempty"` // 上次三家全同步成功时间
}

// countSetElements 数 nft list set 输出里 elements = { ... } 的元素个数。
func countSetElements(out string) int {
	i := strings.Index(out, "elements")
	if i < 0 {
		return 0
	}
	j := strings.Index(out[i:], "{")
	if j < 0 {
		return 0
	}
	k := strings.Index(out[i+j:], "}")
	if k < 0 {
		return 0
	}
	body := out[i+j+1 : i+j+k]
	n := 0
	for _, part := range strings.Split(body, ",") {
		if strings.TrimSpace(part) != "" {
			n++
		}
	}
	return n
}

// cdnSetsStatus 统计 6 个 CDN 集合的元素数。
func cdnSetsStatus() cdnStatus {
	st := cdnStatus{Sets: map[string]int{}, Vendors: map[string][2]int{}, LastUpdate: cdnLastUpdate()}
	if !haveCmd("nft") {
		return st
	}
	for _, v := range cdnVendors {
		for _, set := range []string{v.set4, v.set6} {
			out, err := adminExec("nft", "list", "set", "inet", "filter", set)
			if err != nil {
				continue
			}
			n := countSetElements(out)
			st.Sets[set] = n
			st.Total += n
		}
		st.Vendors[v.key] = [2]int{st.Sets[v.set4], st.Sets[v.set6]}
	}
	st.Ready = len(st.Sets) == 6 && st.Total > 0
	return st
}

// allowPortIP 放行端口，可选协议与 IP 限制（allowPortIPSync 的简版）。
func allowPortIP(port int, proto, ipMode string, customIPs, cdn []string) error {
	_, err := allowPortIPSync(port, proto, ipMode, customIPs, cdn)
	return err
}

// allowPortIPSync 放行端口，可选协议与 IP 限制。先删该端口+协议的旧规则再写新规则，
// 写完 saveNftRules；失败回滚到操作前。
//
// 选「仅 CDN IP」时先后台把 Cloudflare / Gcore / AWS 三家回源 IP 一起同步
// （syncCDNIPs），再应用限制：某家同步失败但集合里还有旧数据就用旧数据继续，
// 所选厂商同步失败且集合为空才中止（不写空集合规则、旧规则不动），
// 免得把端口锁死。同步结果随返回值给前端拼提示。
func allowPortIPSync(port int, proto, ipMode string, customIPs, cdn []string) (*cdnSyncResult, error) {
	if !validPort(port) {
		return nil, fmt.Errorf("端口无效: %d", port)
	}
	protos, err := parseProtoList(proto)
	if err != nil {
		return nil, err
	}
	if err := validateIPMode(ipMode, customIPs, cdn); err != nil {
		return nil, err
	}
	if !haveCmd("nft") {
		return nil, fmt.Errorf("没有 nft 命令，无法放行端口")
	}
	if err := ensureNftBase(); err != nil {
		return nil, err
	}
	var syncRes *cdnSyncResult
	if ipMode == ipModeCDN {
		if err := ensureCDNSets(); err != nil {
			return nil, err
		}
		syncRes = syncCDNIPs()
		selected := cdn
		if len(selected) == 0 {
			for _, v := range cdnVendors {
				selected = append(selected, v.key)
			}
		}
		st := cdnSetsStatus()
		for _, key := range selected {
			for _, v := range cdnVendors {
				if v.key != key {
					continue
				}
				// 同步成功算有数据（集合计数可能还没刷新）；失败看旧集合。
				if _, ok := syncRes.Counts[key]; ok {
					continue
				}
				if st.Sets[v.set4]+st.Sets[v.set6] == 0 {
					return syncRes, fmt.Errorf("CDN IP 同步失败（%s：%s），且集合为空，未应用 IP 限制，旧规则不变",
						v.label, syncRes.Failed[key])
				}
			}
		}
	}
	rollback := func(prev []string, protos []string) {
		for _, pr := range protos {
			_, _ = deletePortProtoRules(port, pr)
		}
		restoreSpecs(prev)
		_ = saveNftRules()
	}
	// 先把新规则都算好，再删旧规则（算规则失败时旧规则不动）。
	var newSpecs map[string][]string = map[string][]string{}
	for _, pr := range protos {
		specs, err := buildAllowSpecs(port, pr, ipMode, customIPs, cdn)
		if err != nil {
			return syncRes, err
		}
		newSpecs[pr] = specs
	}
	var prev []string
	for _, pr := range protos {
		specs, err := deletePortProtoRules(port, pr)
		if err != nil {
			restoreSpecs(prev)
			_ = saveNftRules()
			return syncRes, err
		}
		prev = append(prev, specs...)
	}
	for _, pr := range protos {
		for _, spec := range newSpecs[pr] {
			if err := nftAddSpec(spec); err != nil {
				rollback(prev, protos)
				return syncRes, err
			}
		}
	}
	if err := saveNftRules(); err != nil {
		rollback(prev, protos)
		return syncRes, fmt.Errorf("保存 nft 规则失败，已回滚: %w", err)
	}
	return syncRes, nil
}

// reapplyIPRestrict 按解析出的限制重写某协议放行规则（回滚用）。
func reapplyIPRestrict(port int, proto string, r ipRestrict) error {
	switch r.Mode {
	case ipModeCustom:
		_, err := allowPortIPSync(port, proto, ipModeCustom, strings.Fields(r.Detail), nil)
		return err
	case ipModeCDN:
		var vendors []string
		for key := range cdnVendorsFromDetail(r.Detail) {
			vendors = append(vendors, key)
		}
		_, err := allowPortIPSync(port, proto, ipModeCDN, nil, vendors)
		return err
	case ipModeIPv4, ipModeIPv6:
		_, err := allowPortIPSync(port, proto, r.Mode, nil, nil)
		return err
	default:
		_, err := allowPortIPSync(port, proto, ipModeNone, nil, nil)
		return err
	}
}

// setPortIPRestriction 保存端口 IP 来源限制。nginx 网页端口的 TCP
// 「特定 IP」改走 nginx 层判定（按还原的真实 IP，套 CDN 也能认）：
// 状态存 port_custom_ips，防火墙 TCP 只放「特定 IP ∪ 三家 CDN 段」
// （Cloudflare / AWS CloudFront / Gcore，v1.10.0 起三家；v1.9.9 只放
// CF 段）——只放特定 IP 的话 CDN 回源来源是边缘 IP、与填的真实 IP 不符，
// 合法访问会被防火墙丢弃（2026-12-27 huang 报告：443 只设特定 IP 面板
// 打不开）。UDP 与非 nginx 端口保持防火墙判定。返回给用户的说明（可空）。
func setPortIPRestriction(port int, proto, ipMode string, customIPs, cdn []string) (string, *cdnSyncResult, error) {
	protos, err := parseProtoList(proto)
	if err != nil {
		return "", nil, err
	}
	hasTCP, hasUDP := false, false
	for _, pr := range protos {
		if pr == "tcp" {
			hasTCP = true
		}
		if pr == "udp" {
			hasUDP = true
		}
	}
	nginxCustom := hasTCP && ipMode == ipModeCustom && nginxListensOnPort(port)
	oldCustom := portCustomIPsOf(port)
	if nginxCustom {
		if err := validateIPMode(ipMode, customIPs, cdn); err != nil {
			return "", nil, err
		}
		if err := streamJudgeNotReadyErr(port); err != nil {
			return "", nil, err
		}
		prevTCP, prevUDP, _, _ := portSourceRestricts(port)
		// UDP 先行：失败时 TCP 还没动，不会出现报失败但 TCP 已生效。
		if hasUDP {
			if _, err := allowPortIPSync(port, "udp", ipMode, customIPs, cdn); err != nil {
				return "", nil, err
			}
		}
		rollbackUDP := func() {
			if hasUDP {
				_ = reapplyIPRestrict(port, "udp", prevUDP)
			}
		}
		if err := setPortCustomIPsState(port, customIPs); err != nil {
			rollbackUDP()
			return "", nil, err
		}
		warnings, err := syncNginxProvinceWarn()
		if err != nil {
			_ = setPortCustomIPsState(port, oldCustom)
			_ = syncNginxProvince()
			rollbackUDP()
			return "", nil, fmt.Errorf("特定 IP nginx 判定未生效，已回滚: %w", err)
		}
		// 防火墙 TCP 只放「特定 IP ∪ 三家 CDN 官方段」（v1.9.9 起特定 IP ∪ CF
		// 段，v1.10.0 补 AWS CloudFront / Gcore；以前改成不限制放行，SNI 分流
		// 时 Reality/无 SNI 直连对全网开放）：CDN 回源进 nginx 按该家还原的
		// 真实 IP 判，直连非特定 IP 防火墙先挡。
		if err := applyNginxCustomFirewall(port, customIPs); err != nil {
			_ = setPortCustomIPsState(port, oldCustom)
			_ = syncNginxProvince()
			_ = reapplyIPRestrict(port, "tcp", prevTCP)
			rollbackUDP()
			return "", nil, err
		}
		msg := "该端口是 nginx 网页服务，特定 IP 按还原的真实 IP 判定，套 CDN（Cloudflare / AWS CloudFront / Gcore）也能认；防火墙只放特定 IP 与三家 CDN 回源段"
		if portProvinceModeOf(port) == "nginx" && orActiveProto(port, "tcp") {
			msg = "该端口是 nginx 网页服务，同时启用了特定 IP 与地区限制（满足其一放行）：防火墙放行到 nginx 层统一判定，特定 IP 或允许地区满足一个即可，套 CDN 按还原的真实 IP 判"
		}
		if len(warnings) > 0 {
			msg += "；" + strings.Join(warnings, "；")
		}
		return msg, nil, nil
	}
	syncRes, err := allowPortIPSync(port, proto, ipMode, customIPs, cdn)
	if err != nil {
		return "", syncRes, err
	}
	if hasTCP && len(oldCustom) > 0 {
		// 已改成别的模式：清掉 nginx 特定 IP 状态与判定
		if err := setPortCustomIPsState(port, nil); err != nil {
			return "", syncRes, err
		}
		if err := syncNginxProvince(); err != nil {
			return "", syncRes, err
		}
	}
	return "", syncRes, nil
}

// closePortProto 关闭端口的指定协议（删掉对应放行规则），失败回滚。
// SSH 端口拒绝关闭（怕断连）。
func closePortProto(port int, proto string) error {
	if !validPort(port) {
		return fmt.Errorf("端口无效: %d", port)
	}
	if isSSHPort(port) {
		return fmt.Errorf("SSH 端口 %d 不能关闭，怕断连", port)
	}
	protos, err := parseProtoList(proto)
	if err != nil {
		return err
	}
	if !haveCmd("nft") {
		return fmt.Errorf("没有 nft 命令，无法关闭端口")
	}
	var prev []string
	for _, pr := range protos {
		specs, err := deletePortProtoRules(port, pr)
		if err != nil {
			restoreSpecs(prev)
			_ = saveNftRules()
			return err
		}
		prev = append(prev, specs...)
	}
	if err := saveNftRules(); err != nil {
		restoreSpecs(prev)
		_ = saveNftRules()
		return fmt.Errorf("保存 nft 规则失败，已回滚: %w", err)
	}
	// 该端口已没有任何放行协议：同步清掉它的端口级地区限制规则与集合，
	// 以及端口连接日志开关/nft log 规则/读取器（旧日志文件保留）。
	// 清理失败不吞：放行已关，但残留规则要报给用户重试。
	var errs []string
	for _, pr := range protos {
		if pr == "tcp" && len(portCustomIPsOf(port)) > 0 {
			if err := setPortCustomIPsState(port, nil); err != nil {
				errs = append(errs, "清理特定 IP 限制失败: "+err.Error())
			} else if err := syncNginxProvince(); err != nil {
				errs = append(errs, "清理特定 IP nginx 判定失败: "+err.Error())
			}
		}
	}
	if err := cleanupPortProvincesIfClosed(port); err != nil {
		errs = append(errs, "清理连接地区限制失败（请重试关闭或在地区限制里手动关闭）: "+err.Error())
	} else if portHasAcceptRule(port) && len(portAllowedProvincesOf(port)) > 0 {
		// 还剩一个协议放行：按剩余协议重算组合规则（已关协议的或规则清掉）
		if err := reapplyPortCombine(port); err != nil {
			errs = append(errs, "重算连接限制组合规则失败: "+err.Error())
		}
	}
	if err := cleanupPortConnLogIfClosed(port); err != nil {
		errs = append(errs, "清理连接日志规则失败（请重试关闭或在连接日志里手动关闭）: "+err.Error())
	}
	if len(errs) > 0 {
		return fmt.Errorf("端口放行已关闭，但%s", strings.Join(errs, "；"))
	}
	return nil
}

// listeningPort 是监听中未放行的端口。
type listeningPort struct {
	Port    int    `json:"port"`
	TCP     bool   `json:"tcp"`
	UDP     bool   `json:"udp"`
	Tag     string `json:"tag"`     // sing-box 入站名（如果有）
	Source  string `json:"source"`  // ss | sing-box | both
	Process string `json:"process"` // 监听该端口的程序名（ss 看到的；只在 sing-box 入站里出现时填 sing-box；取不到为空）
}

// listeningUnallowed 列出监听中但还没放行的端口（ss 监听 + sing-box 入站，去掉已放行的）。
// SSH 端口不列出（怕误关断连）。第二个返回值是 ss 是否可用。
func listeningUnallowed() ([]listeningPort, bool) {
	allowed := map[int]map[string]bool{}
	for _, ap := range listAllowedPorts() {
		m := map[string]bool{}
		if ap.TCP {
			m["tcp"] = true
		}
		if ap.UDP {
			m["udp"] = true
		}
		allowed[ap.Port] = m
	}
	found := map[int]*listeningPort{}
	// 偷自己伪装站与 SNI 分流的后端全只听 127.0.0.1（对外靠 443），
	// 这些端口天生不需要放行，不该出现在「监听中未放行」里。
	loopbackOnly := map[int]bool{}
	if st := loadSelfStealState(); st.Enabled || st.StreamInstalled {
		for _, p := range []int{st.NginxPort, st.RealityPort, st.HTTPSPort,
			st.StripNginxPort, st.StripRealityPort, st.SpeedPort, st.FB.Port, st.CR.Port} {
			if p > 0 {
				loopbackOnly[p] = true
			}
		}
	}
	add := func(port int, proto, source, tag string) {
		if !validPort(port) {
			return
		}
		lp, ok := found[port]
		if !ok {
			lp = &listeningPort{Port: port, Source: source}
			found[port] = lp
		}
		if proto == "tcp" {
			lp.TCP = true
		} else {
			lp.UDP = true
		}
		if lp.Source == "" {
			lp.Source = source
		} else if lp.Source != source && lp.Source != "both" {
			lp.Source = "both"
		}
		if tag != "" && lp.Tag == "" {
			lp.Tag = tag
		}
	}
	listeners, ssOK := ssListeners()
	procByKey := map[string]string{}
	if ssOK {
		for key, proc := range listeners {
			parts := strings.SplitN(key, ":", 2)
			if len(parts) != 2 {
				continue
			}
			p, err := strconv.Atoi(parts[1])
			if err != nil || !validPort(p) {
				continue
			}
			if loopbackOnly[p] {
				continue
			}
			add(p, parts[0], "ss", "")
			procByKey[key] = proc
		}
	}
	if nodes, err := listNodes(); err == nil {
		for _, n := range nodes {
			if n.Port <= 0 {
				continue
			}
			// SNI 分流入站只听回环后端端口，要放行的是对外 443。
			fwPort := n.Port
			if n.PublicPort > 0 {
				fwPort = n.PublicPort
			}
			// 与建节点 / setNodePort / firewall allow 同口径：
			// WireGuard 等 UDP、xhttp-udp-tls / naiveproxy 双协议。
			need := kindNetProtos(n.Kind)
			for _, pr := range need {
				add(fwPort, pr, "sing-box", n.Tag)
			}
		}
	}
	ssh := map[int]bool{}
	for _, p := range sshPortsFrom(listeners) {
		ssh[p] = true
	}
	var out []listeningPort
	for port, lp := range found {
		if ssh[port] {
			continue
		}
		if allowed[port]["tcp"] {
			lp.TCP = false
		}
		if allowed[port]["udp"] {
			lp.UDP = false
		}
		if !lp.TCP && !lp.UDP {
			continue
		}
		if lp.Source == "sing-box" {
			// 只在 sing-box 入站里出现、ss 没看到的，监听者就是 sing-box
			lp.Process = "sing-box"
		} else {
			lp.Process = combineProcess(procByKey["tcp:"+strconv.Itoa(port)], procByKey["udp:"+strconv.Itoa(port)], lp.TCP, lp.UDP)
		}
		out = append(out, *lp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, ssOK
}
