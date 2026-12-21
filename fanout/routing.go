package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// 分流规则。
//
// 一条规则 = 若干个用户（入站里的用户名，sing-box auth_user）+ 匹配条件 → 一个目标。
// 目标是 fanout 的出口（fanout-exit-*），或者配置目录里已有的出站 / 端点（direct、warp 等）。
// 条件是"自定义域名"和"规则集"两类，命中任意一条就走目标：
//
//	用户匹配 && (任一域名 || 任一规则集)
//
// 规则集可以是 geosite:/geoip: 简写、远程地址（fanout 自己定义 fanout-rs-*），
// 也可以直接引用配置目录里已有的 route.rule_set tag（不重复定义）。
// 整条入站都走目标必须显式勾「全部流量」，不会因为条件留空就把整条入站带走。
//
// 规则按顺序写进 fanout-route.json，排在第三方 route.json 之前，先匹配先生效。

// RouteRule 是一条分流规则，存在工作目录的 native.json 里。
type RouteRule struct {
	ID      int    `json:"id"`
	Name    string `json:"name,omitempty"`
	Enabled bool   `json:"enabled"`
	// Users 是用户名列表（配置目录里入站的 users[].name），生成 auth_user
	Users []string `json:"users"`
	// InboundTags 是整节点匹配的入站 tag（目前只有 WireGuard endpoint：
	// peer 没有用户名、auth_user 匹配不到，只能按 inbound tag 整节点分流）。
	// 与 Users 是「或」关系，生成时拆成两组规则，不能写进同一条
	// （sing-box 同一条规则里 auth_user 与 inbound 是「与」，WG 流量
	// 没有 auth_user，写一起永远不命中）。
	InboundTags []string `json:"inbound_tags,omitempty"`
	// Inbounds 是老版本按入站 tag 匹配留下的字段，只在加载时迁移成 Users，不再写回
	Inbounds []string `json:"inbounds,omitempty"`
	// Exit 是出口节点主机名经 sanitizeTag 后的形式，对应出站 fanout-exit-<Exit>。
	// 与 Outbound 二选一。
	Exit string `json:"exit"`
	// Outbound 是配置目录里已有的出站 / 端点 tag（direct、warp 等）。与 Exit 二选一。
	Outbound string `json:"outbound,omitempty"`
	// Domains 是规范化后的域名条目：
	//   example.com        domain_suffix（含自身和所有子域）
	//   .example.com       domain_suffix（只匹配子域）
	//   full:a.example.com domain
	//   keyword:netflix    domain_keyword
	//   regex:^.+\.cn$     domain_regex
	//   1.2.3.0/24         ip_cidr
	Domains  []string     `json:"domains,omitempty"`
	RuleSets []RuleSetRef `json:"rule_sets,omitempty"`
	// LocalRuleSets 是直接引用的、配置目录里已有的 route.rule_set tag
	LocalRuleSets []string `json:"local_rule_sets,omitempty"`
	// All 表示这条规则不看条件，入站的全部流量都走出口。必须显式勾选。
	All bool `json:"all,omitempty"`
	// ResolveIP 表示先把域名解析成 IP 再匹配一遍 IP 类条件。
	// 有 ip_cidr 条目或 geoip: 规则集时自动开启；自定义规则集里有 IP 段时手动勾。
	ResolveIP bool `json:"resolve_ip,omitempty"`
	// Notice 是保存成功时带回界面的一句说明（如 warp 后端已自动补装），
	// 只出现在 SaveRule 的返回值里，不落盘（存盘前清掉）。
	Notice string `json:"notice,omitempty"`
}

// RuleSetRef 是规则里引用的一个规则集。
type RuleSetRef struct {
	// Source 是 geosite:<名字>、geoip:<名字> 简写，或 http(s) 地址
	Source string `json:"source"`
	// Format 是 binary / source；留空按地址扩展名判断（.srs / .json）
	Format string `json:"format,omitempty"`
}

// RuleInput 是界面提交的一条规则（新建或修改）。
type RuleInput struct {
	ID      int      `json:"id"`
	Name    string   `json:"name"`
	Enabled *bool    `json:"enabled"`
	Users   []string `json:"users"`
	// InboundTags 整节点匹配的入站 tag（WireGuard 节点），与 Users 至少选一个
	InboundTags []string     `json:"inbound_tags"`
	Exit        string       `json:"exit"`     // 出口的节点主机名；与 Outbound 二选一
	Outbound    string       `json:"outbound"` // 已有出站 / 端点的 tag；与 Exit 二选一
	Domains     string       `json:"domains"`  // 文本框原文：一行一个，也容忍逗号和空格
	RuleSets    []RuleSetRef `json:"rule_sets"`
	// LocalRuleSets 是勾选的已有规则集 tag
	LocalRuleSets []string `json:"local_rule_sets"`
	All           bool     `json:"all"`
	// ResolveIP 见 RouteRule.ResolveIP
	ResolveIP bool `json:"resolve_ip"`
}

const (
	ruleSetTagPrefix = fanoutTagPrefix + "rs-"
	// 规则集的更新间隔。sing-box 自己按这个周期重新下载
	ruleSetUpdateInterval = "1d"

	geositeURL = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-%s.srs"
	geoipURL   = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-%s.srs"
)

var geoNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9!@._-]*$`)

// ---- 域名条目 ----

// splitEntries 把文本框内容拆成条目：按行、逗号、分号、空白切，# 开头的行当注释。
func splitEntries(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		out = append(out, strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == '，' || r == '；' || r == '、' || unicode.IsSpace(r)
		})...)
	}
	return out
}

// parseDomainEntries 把文本框内容转成规范化的域名条目。
//
// 顺手收下误填进来的 geosite:/geoip: 简写和 .srs/.json 地址，转成规则集，
// 免得用户因为填错了框而被拒绝。
func parseDomainEntries(text string) (domains []string, sets []RuleSetRef, err error) {
	seen := map[string]bool{}
	add := func(d string) {
		if !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	for _, raw := range splitEntries(text) {
		d, rs, err := normalizeDomainEntry(raw)
		if err != nil {
			return nil, nil, err
		}
		if rs != nil {
			sets = append(sets, *rs)
			continue
		}
		add(d)
	}
	return domains, sets, nil
}

func normalizeDomainEntry(raw string) (string, *RuleSetRef, error) {
	entry := strings.TrimSpace(raw)
	prefix, value := "", entry
	if i := strings.Index(entry, ":"); i > 0 {
		p := strings.ToLower(entry[:i])
		switch p {
		case "full", "domain", "suffix", "keyword", "regex", "regexp", "ip", "cidr", "ip_cidr", "geosite", "geoip":
			prefix, value = p, strings.TrimSpace(entry[i+1:])
		}
	}
	if value == "" {
		return "", nil, fmt.Errorf("条目 %q 是空的", raw)
	}
	switch prefix {
	case "geosite", "geoip":
		return "", &RuleSetRef{Source: prefix + ":" + strings.ToLower(value)}, nil
	case "regex", "regexp":
		if _, err := regexp.Compile(value); err != nil {
			return "", nil, fmt.Errorf("正则 %q 写得不对: %v", value, err)
		}
		return "regex:" + value, nil, nil
	case "keyword":
		v := strings.ToLower(value)
		if strings.ContainsAny(v, " \t/") {
			return "", nil, fmt.Errorf("关键字 %q 里不能有空格或斜杠", value)
		}
		return "keyword:" + v, nil, nil
	case "ip", "cidr", "ip_cidr":
		c, ok := normalizeCIDR(value)
		if !ok {
			return "", nil, fmt.Errorf("%q 不是合法的 IP 或 CIDR", value)
		}
		return c, nil, nil
	}

	// 没有前缀：可能是网址、IP/CIDR 或域名
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(value)
		if err != nil || u.Host == "" {
			return "", nil, fmt.Errorf("%q 不是合法的网址", value)
		}
		ext := strings.ToLower(path.Ext(u.Path))
		if prefix == "" && (ext == ".srs" || ext == ".json") {
			return "", &RuleSetRef{Source: value}, nil
		}
		lower = strings.ToLower(u.Hostname())
	}
	if prefix == "" {
		if c, ok := normalizeCIDR(lower); ok {
			return c, nil, nil
		}
	}
	d, err := normalizeHost(lower)
	if err != nil {
		return "", nil, err
	}
	if prefix == "full" {
		return "full:" + strings.TrimPrefix(d, "."), nil, nil
	}
	return d, nil, nil
}

// normalizeHost 规范化一个域名后缀。"*.a.com" 写法转成 ".a.com"（只匹配子域）。
func normalizeHost(s string) (string, error) {
	orig := s
	s = strings.TrimSuffix(s, ".")
	lead := ""
	if strings.HasPrefix(s, "*.") {
		s, lead = s[2:], "."
	} else if strings.HasPrefix(s, ".") {
		s, lead = s[1:], "."
	}
	if s == "" {
		return "", fmt.Errorf("%q 不是合法的域名", orig)
	}
	for _, r := range s {
		ok := r == '.' || r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r > 0x7f
		if !ok {
			return "", fmt.Errorf("%q 不是合法的域名（需要通配请用 keyword: 或 regex: 前缀）", orig)
		}
	}
	if strings.Contains(s, "..") {
		return "", fmt.Errorf("%q 不是合法的域名", orig)
	}
	return lead + s, nil
}

// normalizeCIDR 把 IP 或 CIDR 规范化成 CIDR，裸 IP 补成 /32 或 /128。
func normalizeCIDR(s string) (string, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		return p.Masked().String(), true
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32", true
	}
	return ip.String() + "/128", true
}

// domainFields 把规范化条目分到 sing-box 的各个匹配字段里。
func domainFields(entries []string) map[string][]string {
	f := map[string][]string{}
	for _, e := range entries {
		switch {
		case strings.HasPrefix(e, "full:"):
			f["domain"] = append(f["domain"], strings.TrimPrefix(e, "full:"))
		case strings.HasPrefix(e, "keyword:"):
			f["domain_keyword"] = append(f["domain_keyword"], strings.TrimPrefix(e, "keyword:"))
		case strings.HasPrefix(e, "regex:"):
			f["domain_regex"] = append(f["domain_regex"], strings.TrimPrefix(e, "regex:"))
		case strings.Contains(e, "/"):
			f["ip_cidr"] = append(f["ip_cidr"], e)
		default:
			f["domain_suffix"] = append(f["domain_suffix"], e)
		}
	}
	return f
}

// ---- 规则集 ----

// resolvedRuleSet 是展开后的规则集：tag、下载地址、格式。
type resolvedRuleSet struct {
	Tag    string
	URL    string
	Format string // binary | source
	IP     bool   // geoip：按 IP 匹配
	Domain bool   // geosite：只有域名，解析之后不必再匹配
	// cacheName 是预下载文件名用的 tag（跟第三方撞名加后缀之前的那个）
	cacheName string
}

// normalizeRuleSetRef 校验并规范化一个规则集引用。
func normalizeRuleSetRef(r RuleSetRef) (RuleSetRef, error) {
	src := strings.TrimSpace(r.Source)
	format := strings.ToLower(strings.TrimSpace(r.Format))
	switch format {
	case "", "auto":
		format = ""
	case "binary", "srs":
		format = "binary"
	case "source", "json":
		format = "source"
	default:
		return r, fmt.Errorf("规则集格式只能是 binary 或 source，收到 %q", r.Format)
	}
	low := strings.ToLower(src)
	for _, kind := range []string{"geosite:", "geoip:"} {
		if strings.HasPrefix(low, kind) {
			name := strings.TrimSpace(low[len(kind):])
			if !geoNameRe.MatchString(name) {
				return r, fmt.Errorf("%q 的名字不合法，形如 geosite:netflix、geoip:jp", src)
			}
			// SagerNet 的 geosite/geoip 规则集只有 .srs
			return RuleSetRef{Source: kind + name}, nil
		}
	}
	u, err := url.Parse(src)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return r, fmt.Errorf("规则集 %q 既不是 geosite:/geoip: 简写，也不是 http(s) 地址", src)
	}
	if format == "" {
		switch strings.ToLower(path.Ext(u.Path)) {
		case ".srs":
		case ".json":
		default:
			return r, fmt.Errorf("规则集 %s 看不出格式（不是 .srs / .json 结尾），请选 binary 或 source", src)
		}
	}
	return RuleSetRef{Source: src, Format: format}, nil
}

// resolveRuleSet 把规则集引用展开成 sing-box 需要的字段。引用必须已经规范化。
func resolveRuleSet(r RuleSetRef) resolvedRuleSet {
	low := strings.ToLower(r.Source)
	switch {
	case strings.HasPrefix(low, "geosite:"):
		name := low[len("geosite:"):]
		return withCache(resolvedRuleSet{Tag: ruleSetTag("geosite-"+name, r.Source), URL: fmt.Sprintf(geositeURL, name), Format: "binary", Domain: true})
	case strings.HasPrefix(low, "geoip:"):
		name := low[len("geoip:"):]
		return withCache(resolvedRuleSet{Tag: ruleSetTag("geoip-"+name, r.Source), URL: fmt.Sprintf(geoipURL, name), Format: "binary", IP: true})
	}
	format := r.Format
	if format == "" {
		if strings.EqualFold(path.Ext(urlPath(r.Source)), ".json") {
			format = "source"
		} else {
			format = "binary"
		}
	}
	base := strings.TrimSuffix(path.Base(urlPath(r.Source)), path.Ext(urlPath(r.Source)))
	if base == "" || base == "." || base == "/" {
		base = "url"
	}
	// 地址各不相同但文件名常常一样（geosite-netflix.srs 有好几家镜像），带上哈希
	return withCache(resolvedRuleSet{Tag: ruleSetTag(base+"-"+ruleHash(r.Source+"|"+format), ""), URL: r.Source, Format: format})
}

func withCache(rs resolvedRuleSet) resolvedRuleSet {
	rs.cacheName = rs.Tag
	return rs
}

func urlPath(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Path
	}
	return s
}

// ruleSetTag 生成 fanout-rs- 前缀的 tag。名字收敛后跟原来不一样（比如 geolocation-!cn）
// 时补一段哈希，免得两个不同的名字收敛成同一个 tag。
func ruleSetTag(name, orig string) string {
	clean := sanitizeTag(strings.ToLower(name))
	if orig != "" && clean != strings.ToLower(name) {
		clean += "-" + ruleHash(orig)
	}
	return ruleSetTagPrefix + clean
}

func ruleHash(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:3])
}

// ---- 规则校验 ----

// ruleEnv 是校验规则时可选的东西。
type ruleEnv struct {
	Users       map[string]bool // 配置目录里入站中现有的用户名
	InboundTags map[string]bool // 可整节点匹配的入站 tag（WireGuard endpoint）
	Exits       map[string]bool // fanout 的出口（sanitizeTag 后的主机名）
	Outbounds   map[string]bool // 配置目录里已有的、能当目标的出站 / 端点 tag
	RuleSets    map[string]bool // 配置目录里已有的规则集 tag
}

// normalizeRule 校验界面提交的规则并转成存盘形态。
//
// prev 是修改前的规则（新建时为 nil）：出口停掉、已有出站或规则集被别的脚本删掉之后，
// 仍允许保存这条规则的其它改动（生成配置时会跳过不存在的引用）。
func normalizeRule(in RuleInput, env ruleEnv, prev *RouteRule) (*RouteRule, error) {
	r := &RouteRule{ID: in.ID, Enabled: true, All: in.All, ResolveIP: in.ResolveIP}
	if in.Enabled != nil {
		r.Enabled = *in.Enabled
	} else if prev != nil {
		r.Enabled = prev.Enabled
	}
	r.Name = strings.TrimSpace(in.Name)
	if len([]rune(r.Name)) > 64 {
		return nil, fmt.Errorf("规则名太长（最多 64 个字）")
	}

	seen := map[string]bool{}
	for _, name := range in.Users {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		if !env.Users[name] && (prev == nil || !strIn(prev.Users, name)) {
			return nil, fmt.Errorf("用户 %s 不存在（只能选配置目录里入站中已有的用户名）", name)
		}
		seen[name] = true
		r.Users = append(r.Users, name)
	}
	seenTag := map[string]bool{}
	for _, tag := range in.InboundTags {
		tag = strings.TrimSpace(tag)
		if tag == "" || seenTag[tag] {
			continue
		}
		if !env.InboundTags[tag] && (prev == nil || !strIn(prev.InboundTags, tag)) {
			return nil, fmt.Errorf("入站 %s 不存在或不支持整节点分流（目前只有 WireGuard 节点可以）", tag)
		}
		seenTag[tag] = true
		r.InboundTags = append(r.InboundTags, tag)
	}
	if len(r.Users) == 0 && len(r.InboundTags) == 0 {
		return nil, fmt.Errorf("至少选一个用户或 WireGuard 节点")
	}

	exit, outbound := strings.TrimSpace(in.Exit), strings.TrimSpace(in.Outbound)
	switch {
	case exit != "" && outbound != "":
		return nil, fmt.Errorf("出口和已有出站只能选一个")
	case exit != "":
		r.Exit = sanitizeTag(exit)
		if !env.Exits[r.Exit] && (prev == nil || prev.Exit != r.Exit) {
			return nil, fmt.Errorf("出口 %s 不存在，先在上面开出口", exit)
		}
	case outbound != "":
		if strings.HasPrefix(outbound, fanoutTagPrefix) {
			return nil, fmt.Errorf("%s 是 fanout 自己的出站，请在「fanout 出口」里选", outbound)
		}
		if !env.Outbounds[outbound] && (prev == nil || prev.Outbound != outbound) {
			return nil, fmt.Errorf("出站 %s 在配置目录里不存在", outbound)
		}
		r.Outbound = outbound
	default:
		return nil, fmt.Errorf("要选一个出口或已有出站")
	}

	domains, extra, err := parseDomainEntries(in.Domains)
	if err != nil {
		return nil, err
	}
	r.Domains = domains

	seenRS := map[string]bool{}
	for _, ref := range append(append([]RuleSetRef{}, in.RuleSets...), extra...) {
		if strings.TrimSpace(ref.Source) == "" {
			continue
		}
		n, err := normalizeRuleSetRef(ref)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(n.Source) + "|" + n.Format
		if seenRS[key] {
			continue
		}
		seenRS[key] = true
		r.RuleSets = append(r.RuleSets, n)
	}
	prevLocal := map[string]bool{}
	if prev != nil {
		for _, t := range prev.LocalRuleSets {
			prevLocal[t] = true
		}
	}
	seenLocal := map[string]bool{}
	for _, tag := range in.LocalRuleSets {
		tag = strings.TrimSpace(tag)
		if tag == "" || seenLocal[tag] {
			continue
		}
		if !env.RuleSets[tag] && !prevLocal[tag] {
			return nil, fmt.Errorf("规则集 %s 在配置目录里不存在", tag)
		}
		seenLocal[tag] = true
		r.LocalRuleSets = append(r.LocalRuleSets, tag)
	}
	if len(r.RuleSets)+len(r.LocalRuleSets) > 32 {
		return nil, fmt.Errorf("一条规则最多 32 个规则集")
	}

	hasCond := len(r.Domains) > 0 || len(r.RuleSets) > 0 || len(r.LocalRuleSets) > 0
	if r.All && hasCond {
		return nil, fmt.Errorf("勾了「全部流量」就不要再填域名或规则集；只想分流部分流量请取消勾选")
	}
	if !r.All && !hasCond {
		return nil, fmt.Errorf("至少填一个域名或规则集；确实要把整条入站都送过去，请勾选「全部流量」")
	}
	if r.All {
		r.ResolveIP = false
	}
	return r, nil
}

// needsResolve 判断这条规则要不要先解析域名再匹配 IP 类条件。
func (r *RouteRule) needsResolve() bool {
	if r.All {
		return false
	}
	if r.ResolveIP {
		return true
	}
	for _, d := range r.Domains {
		if strings.Contains(d, "/") && !strings.HasPrefix(d, "regex:") {
			return true
		}
	}
	for _, rs := range r.RuleSets {
		if resolveRuleSet(rs).IP {
			return true
		}
	}
	return false
}

// strictIPFamilyForOutbound 判断规则的目标出站是不是「仅 IPv4 / 仅 IPv6」这类单栈出站。
//
// 这两个出站是 direct + domain_resolver(strategy)：客户端发来域名时能按单栈解析；
// 但客户端没开 FakeDNS 时会先在本地把域名解成 IP，发给服务器的是裸 IP，单栈出站的
// domain_resolver 就不起作用了，流量会走服务器另一栈 IP 直连出去（偷跑）。
// 所以命中这两个出站的规则要在服务端加硬拦截：强制嗅探拿到域名、按单栈策略 resolve，
// 再把对端协议栈的 CIDR 一律 reject。
//
//	仅IPv6 → strategy=ipv6_only，reject 0.0.0.0/0
//	仅IPv4 → strategy=ipv4_only，reject ::/0
func strictIPFamilyForOutbound(outbound string) (strategy, rejectCIDR string, ok bool) {
	switch outbound {
	case "仅IPv6":
		return "ipv6_only", "0.0.0.0/0", true
	case "仅IPv4":
		return "ipv4_only", "::/0", true
	}
	return "", "", false
}

// ---- 生成 sing-box 路由 ----

// buildOptions 是生成路由时依赖的环境信息。
type buildOptions struct {
	// InboundUsers 是入站 tag -> 用户名，老规则（按入站 tag）靠它展开成用户名
	InboundUsers map[string][]string
	// InboundTags 是现存可整节点匹配的入站 tag（WireGuard endpoint），
	// 规则引用了已删节点的 tag 时跳过那部分，不留悬空引用。
	InboundTags map[string]bool
	// RuleSetDir 存放 fanout 预先下载好的规则集文件，存在时写进 initial_path，
	// sing-box 启动时下载不到也能用它起来。空表示不写。
	RuleSetDir string
	// LegacyRuleSet 表示 sing-box 早于 1.14：没有 http_client / initial_path，
	// 只能用 download_detour。
	LegacyRuleSet bool
	// ForeignRuleSetTags 是别的脚本已经定义的规则集 tag，fanout 的 tag 要避开
	ForeignRuleSetTags map[string]bool
	// Foreign 是配置目录里别的文件定义的出站、规则集和 final
	Foreign foreignConf
	// DirectTag 是直连出站的 tag（已有的 direct，没有时是 fanout-direct），由 buildFanoutFiles 填
	DirectTag string
	// WarpBackend 是 warp-40000 自动补装的 WARP 身份（managed 时由 apply 填）。
	// 有启用的规则指向 warp-40000 时，生成 endpoint + 本机 socks 入站 + 路由。
	WarpBackend *warpIdentity
	// NodeSniffTags 是建节点时开了「流量嗅探」的入站 tag：生成时在最前面写
	// route action sniff（sing-box 1.14 的写法，入站顶层 sniff 字段已移除）。
	NodeSniffTags []string
}

// buildRouteRules 由分流规则生成 route.rules 与 route.rule_set。
//
// live 是连通出口：sanitizeTag(主机名) -> 出站 tag。existing 是配置目录里入站中现有的用户名。
// 出口没连通、禁用、用户全不在了的规则直接跳过（流量保持原走向），保证配置一定能过 check。
// 目标是已有出站的规则不看隧道，始终生效；已有出站或引用的已有规则集在配置目录里不见了时，
// 跳过（或去掉那个规则集）并记日志。
func buildRouteRules(rules []*RouteRule, live map[string]string, existing map[string]bool, opts buildOptions) (outRules []any, outSets []any) {
	type activeRule struct {
		r     *RouteRule
		users []any
		// inboundTags 是整节点匹配的入站 tag（WireGuard），与 users 是「或」
		inboundTags []any
		outbound    string
		sets        []resolvedRuleSet
		// local 是引用的已有规则集；localIP 是其中需要解析后再匹配一遍的
		local, localIP []string
		// strict 表示目标是「仅IPv4 / 仅IPv6」单栈出站，需要服务端强制单栈拦截
		strict bool
		// strategy / rejectCIDR 是单栈拦截用的解析策略与要拦掉的对端协议栈 CIDR
		strategy, rejectCIDR string
	}
	foreignOut := opts.Foreign.outboundTags()
	var active []activeRule
	// 节点级嗅探（建节点时勾的 sniff）：不依赖域名 / 规则集，直接按 inbound 写 sniff 动作。
	var nodeSniff []any
	for _, t := range opts.NodeSniffTags {
		if opts.InboundTags[t] {
			nodeSniff = append(nodeSniff, t)
		}
	}
	sniffSeen := map[string]bool{}
	var sniff []string
	sniffTagSeen := map[string]bool{}
	var sniffTags []string

	// 规则集 tag 按来源去重；跟第三方撞名时加后缀
	setTag := map[string]string{}
	usedTag := map[string]bool{}
	for t := range opts.ForeignRuleSetTags {
		usedTag[t] = true
	}
	for t := range opts.Foreign.ruleSetTags() {
		usedTag[t] = true
	}
	var setDefs []any

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		var outbound string
		if r.Outbound != "" {
			if !foreignOut[r.Outbound] {
				log.Printf("分流规则 %s 跳过：出站 %s 在配置目录里已经不存在", ruleName(r), r.Outbound)
				continue
			}
			outbound = r.Outbound
		} else {
			o, ok := live[r.Exit]
			if !ok {
				continue
			}
			outbound = o
		}
		strategy, rejectCIDR, strict := strictIPFamilyForOutbound(outbound)
		var tags []string
		for _, t := range ruleUsers(r, opts.InboundUsers) {
			if existing[t] {
				tags = append(tags, t)
			}
		}
		// 整节点匹配（WireGuard）：节点已删的 tag 跳过，不留悬空引用。
		var inTags []string
		for _, t := range r.InboundTags {
			if opts.InboundTags[t] {
				inTags = append(inTags, t)
			}
		}
		if len(tags) == 0 && len(inTags) == 0 {
			continue
		}
		a := activeRule{r: r, users: toAnySlice(tags), inboundTags: toAnySlice(inTags), outbound: outbound,
			strict: strict, strategy: strategy, rejectCIDR: rejectCIDR}
		if !r.All {
			for _, t := range r.LocalRuleSets {
				frs, ok := opts.Foreign.ruleSet(t)
				if !ok {
					log.Printf("分流规则 %s：规则集 %s 在配置目录里已经不存在，先不引用它", ruleName(r), t)
					continue
				}
				a.local = append(a.local, t)
				if ip, domain := frs.kind(); ip || (!domain && r.ResolveIP) {
					a.localIP = append(a.localIP, t)
				}
			}
		}
		if !r.All && len(r.Domains) == 0 && len(r.RuleSets) == 0 && len(a.local) == 0 {
			// 老数据、手改出来的、或引用的规则集都不在了的空条件规则，绝不能退化成整条入站转发
			if len(r.LocalRuleSets) > 0 {
				log.Printf("分流规则 %s 跳过：引用的规则集都不在了", ruleName(r))
			}
			continue
		}
		for _, ref := range r.RuleSets {
			rs := resolveRuleSet(ref)
			key := rs.URL + "|" + rs.Format
			if tag, ok := setTag[key]; ok {
				rs.Tag = tag
			} else {
				base := rs.Tag
				for i := 2; usedTag[rs.Tag]; i++ {
					rs.Tag = fmt.Sprintf("%s-%d", base, i)
				}
				usedTag[rs.Tag] = true
				setTag[key] = rs.Tag
				setDefs = append(setDefs, ruleSetDef(rs, opts))
			}
			a.sets = append(a.sets, rs)
		}
		active = append(active, a)
		// 单栈出站（仅IPv4 / 仅IPv6）即使是「全部流量」也必须嗅探：
		// 客户端发来裸 IP 时靠 SNI / Host 拿回域名，才能按单栈重解析并拦住对端栈。
		if !r.All || a.strict {
			for _, t := range tags {
				if !sniffSeen[t] {
					sniffSeen[t] = true
					sniff = append(sniff, t)
				}
			}
			for _, t := range inTags {
				if !sniffTagSeen[t] {
					sniffTagSeen[t] = true
					sniffTags = append(sniffTags, t)
				}
			}
		}
	}

	outRules = []any{}
	if len(nodeSniff) > 0 {
		outRules = append(outRules, map[string]any{"inbound": nodeSniff, "action": "sniff"})
	}
	// 域名匹配要靠嗅探拿到 SNI / Host。sing-box 1.11 起嗅探是路由动作，
	// 对已经嗅探过的连接再嗅一次没有副作用，也不改目标地址，不影响第三方的规则。
	if len(sniff) > 0 {
		outRules = append(outRules, map[string]any{"auth_user": toAnySlice(sniff), "action": "sniff"})
	}
	if len(sniffTags) > 0 {
		outRules = append(outRules, map[string]any{"inbound": toAnySlice(sniffTags), "action": "sniff"})
	}
	for _, a := range active {
		// 匹配主体有两组：auth_user（普通入站用户）与 inbound（WireGuard
		// 整节点）。两组是「或」，必须拆成两条规则分别生成——写进同一条
		// sing-box 按「与」匹配，WG 流量没有 auth_user 永远不命中。
		type matcher struct {
			key  string
			vals []any
		}
		var matchers []matcher
		if len(a.users) > 0 {
			matchers = append(matchers, matcher{"auth_user", a.users})
		}
		if len(a.inboundTags) > 0 {
			matchers = append(matchers, matcher{"inbound", a.inboundTags})
		}
		route := func(m map[string]any) []any {
			out := make([]any, 0, len(matchers))
			for _, mt := range matchers {
				cp := map[string]any{}
				for k, v := range m {
					cp[k] = v
				}
				cp[mt.key] = mt.vals
				cp["action"] = "route"
				cp["outbound"] = a.outbound
				out = append(out, cp)
			}
			return out
		}
		if a.strict {
			// 目标是「仅IPv4 / 仅IPv6」单栈出站：每个条件块发射
			// resolve(单栈策略) → reject(对端栈 CIDR) → route。
			//
			// resolve 只对域名目标生效（客户端发裸 IP 时 destination 已经是 IP，
			// resolve 不改写它）；这时 reject 把对端栈 IP 直接拦掉，绝不偷跑。
			resolveBlock := func(m map[string]any) []any {
				out := make([]any, 0, len(matchers))
				for _, mt := range matchers {
					cp := map[string]any{}
					for k, v := range m {
						cp[k] = v
					}
					cp[mt.key] = mt.vals
					cp["action"] = "resolve"
					cp["strategy"] = a.strategy
					out = append(out, cp)
				}
				return out
			}
			// rejectBlock：条件 m 命中，且目标 IP 落在对端协议栈 CIDR 里 → reject。
			// m 为空表示 All 规则（整条入站），直接按匹配主体拦对端栈 IP。
			rejectBlock := func(m map[string]any) []any {
				out := make([]any, 0, len(matchers))
				if len(m) == 0 {
					for _, mt := range matchers {
						out = append(out, map[string]any{
							mt.key:    mt.vals,
							"ip_cidr": []any{a.rejectCIDR},
							"action":  "reject",
						})
					}
					return out
				}
				// sing-box 的默认规则里域名条件和 ip_cidr 同属目标地址组，是「或」
				// 关系：直接往 m 里塞 ip_cidr 会变成「命中域名 或 任意对端栈 IP」，
				// 把没命中该规则的流量也拦掉。所以用 logical(and) 把匹配主体、
				// 条件 m、对端栈 CIDR 串成「与」。匹配主体只能放进子规则
				// （sing-box 的 logical 规则外层没有 auth_user / inbound 字段）。
				for _, mt := range matchers {
					cond := map[string]any{}
					for k, v := range m {
						cond[k] = v
					}
					out = append(out, map[string]any{
						"type": "logical",
						"mode": "and",
						"rules": []any{
							map[string]any{mt.key: mt.vals},
							cond,
							map[string]any{"ip_cidr": []any{a.rejectCIDR}},
						},
						"action": "reject",
					})
				}
				return out
			}
			emitBlock := func(m map[string]any) {
				outRules = append(outRules, resolveBlock(m)...)
				outRules = append(outRules, rejectBlock(m)...)
				outRules = append(outRules, route(m)...)
			}

			if a.r.All {
				emitBlock(nil)
				continue
			}
			fields := domainFields(a.r.Domains)
			if len(fields) > 0 {
				m := map[string]any{}
				for _, k := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"} {
					if len(fields[k]) > 0 {
						m[k] = toAnySlice(fields[k])
					}
				}
				emitBlock(m)
			}
			setTags := append([]string{}, a.local...)
			ipSetTags := append([]string{}, a.localIP...)
			for _, rs := range a.sets {
				setTags = append(setTags, rs.Tag)
				if rs.IP || (!rs.Domain && a.r.ResolveIP) {
					ipSetTags = append(ipSetTags, rs.Tag)
				}
			}
			if len(setTags) > 0 {
				emitBlock(map[string]any{"rule_set": toAnySlice(setTags)})
			}
			if a.r.needsResolve() || len(a.localIP) > 0 {
				// 第三段：IP 类条件（ip_cidr、geoip）要先把域名解析出来再匹配。
				// 已经走过单栈 resolve + reject，这里沿用单栈策略（不能用
				// prefer_ipv4，会把流量带偏到另一栈）；匹配 ip_cidr / ipSetTags
				// 之前先把同样条件下的对端栈 IP reject 掉。
				outRules = append(outRules, resolveBlock(nil)...)
				if cidr := fields["ip_cidr"]; len(cidr) > 0 {
					ipCond := map[string]any{"ip_cidr": toAnySlice(cidr)}
					outRules = append(outRules, rejectBlock(ipCond)...)
					outRules = append(outRules, route(ipCond)...)
				}
				if len(ipSetTags) > 0 {
					setCond := map[string]any{"rule_set": toAnySlice(ipSetTags)}
					outRules = append(outRules, rejectBlock(setCond)...)
					outRules = append(outRules, route(setCond)...)
				}
			}
			continue
		}
		if a.r.All {
			outRules = append(outRules, route(map[string]any{})...)
			continue
		}
		fields := domainFields(a.r.Domains)
		if len(fields) > 0 {
			m := map[string]any{}
			for _, k := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr"} {
				if len(fields[k]) > 0 {
					m[k] = toAnySlice(fields[k])
				}
			}
			outRules = append(outRules, route(m)...)
		}
		setTags := append([]string{}, a.local...)
		ipSetTags := append([]string{}, a.localIP...)
		for _, rs := range a.sets {
			setTags = append(setTags, rs.Tag)
			// 解析之后只需再匹配可能含 IP 段的规则集：geoip，以及勾了「含 IP 段」的自定义规则集
			if rs.IP || (!rs.Domain && a.r.ResolveIP) {
				ipSetTags = append(ipSetTags, rs.Tag)
			}
		}
		// 域名规则和规则集分成两条：同一条里规则集是否与域名字段"合并"取决于规则集的形状，
		// 分开写语义最清楚，两条都送到同一个出口
		if len(setTags) > 0 {
			outRules = append(outRules, route(map[string]any{"rule_set": toAnySlice(setTags)})...)
		}
		if a.r.needsResolve() || len(a.localIP) > 0 {
			// 目标是域名时 IP 类条件（ip_cidr、geoip）匹配不到，先解析再匹配一遍。
			// 解析只作用于这些入站里前面没命中的流量；prefer_ipv4 照顾隧道里没有 IPv6。
			for _, mt := range matchers {
				outRules = append(outRules, map[string]any{mt.key: mt.vals, "action": "resolve", "strategy": "prefer_ipv4"})
			}
			if cidr := fields["ip_cidr"]; len(cidr) > 0 {
				outRules = append(outRules, route(map[string]any{"ip_cidr": toAnySlice(cidr)})...)
			}
			if len(ipSetTags) > 0 {
				outRules = append(outRules, route(map[string]any{"rule_set": toAnySlice(ipSetTags)})...)
			}
		}
	}
	return outRules, setDefs
}

// ruleUsers 返回规则的用户名；老规则只有入站 tag 时，展开成那些入站里的全部用户。
func ruleUsers(r *RouteRule, inboundUsers map[string][]string) []string {
	if len(r.Users) > 0 || len(r.Inbounds) == 0 {
		return r.Users
	}
	var out []string
	seen := map[string]bool{}
	for _, tag := range r.Inbounds {
		for _, u := range inboundUsers[tag] {
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

func strIn(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func ruleName(r *RouteRule) string {
	if r.Name != "" {
		return fmt.Sprintf("#%d「%s」", r.ID, r.Name)
	}
	return fmt.Sprintf("#%d", r.ID)
}

// ruleSetDef 生成一个 route.rule_set 条目。
func ruleSetDef(rs resolvedRuleSet, opts buildOptions) map[string]any {
	def := map[string]any{
		"type":            "remote",
		"tag":             rs.Tag,
		"format":          rs.Format,
		"url":             rs.URL,
		"update_interval": ruleSetUpdateInterval,
	}
	if opts.LegacyRuleSet {
		// 1.14 之前只有 download_detour，指向直连出站（已有的 direct，没有时是 fanout-direct）
		d := opts.DirectTag
		if d == "" {
			d = fanoutDirectTag
		}
		def["download_detour"] = d
		return def
	}
	// 1.14 起 download_detour 废弃，换成 http_client。
	// 写成内联对象并带一个字段：空对象会被当成"没配"，退回已废弃的隐式默认客户端；
	// 也不能 detour 到 direct 出站（sing-box 拒绝 detour 到空的 direct 出站）。
	// 不带 detour 的内联客户端就是从本机直连下载，和直连出站一样。
	def["http_client"] = map[string]any{"connect_timeout": "30s"}
	if opts.RuleSetDir != "" {
		if p := ruleSetCachePath(opts.RuleSetDir, rs); fileExists(p) {
			// 启动时还没有缓存就先用 fanout 预下载的这份，下载失败也不会让 sing-box 起不来
			def["initial_path"] = p
		}
	}
	return def
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir() && st.Size() > 0
}

// ruleSetCachePath 是规则集预下载文件的位置。
func ruleSetCachePath(dir string, rs resolvedRuleSet) string {
	ext := ".srs"
	if rs.Format == "source" {
		ext = ".json"
	}
	name := rs.cacheName
	if name == "" {
		name = rs.Tag
	}
	return filepath.Join(dir, name+ext)
}

// ruleSetDir 是规则集预下载目录：放在 sing-box 自己的目录下（不在 -C 加载的配置目录里，
// 免得 .json 规则集被当成配置合并；也保证以别的用户跑的 sing-box 读得到）。
func ruleSetDir() string { return filepath.Join(filepath.Dir(singbox.Bin), "fanout-rulesets") }

// fetchURL 下载 url 到 dst。走母机网络命名空间里的 curl（见 netnsguard.go），测试里可替换。
var fetchURL = func(rawURL, dst string) error {
	out, err := cmdCombined(exec.Command("curl", "-fsSL", "--max-time", "30", "--retry", "1", "-o", dst, rawURL))
	if err != nil {
		return fmt.Errorf("%s", trimOutput(out))
	}
	return nil
}

// prefetchRuleSets 把规则集先下载一份并校验。
//
// 两个目的：一是保存规则时就发现地址写错（404、不是规则集文件），而不是等 sing-box
// 启动时下载失败直接起不来；二是留一份本地文件作 initial_path。
// 已经下过的不再下载，sing-box 自己会按 update_interval 更新。
func prefetchRuleSets(dir string, refs []RuleSetRef) error {
	if len(refs) == 0 {
		return nil
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建规则集目录失败: %w", err)
	}
	for _, ref := range refs {
		rs := resolveRuleSet(ref)
		dst := ruleSetCachePath(dir, rs)
		if fileExists(dst) {
			continue
		}
		tmp := dst + ".tmp"
		if err := fetchURL(rs.URL, tmp); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("规则集 %s 下载失败（%s）: %v", ref.Source, rs.URL, err)
		}
		if err := validateRuleSetFile(tmp, rs.Format); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("规则集 %s（%s）不可用: %v", ref.Source, rs.URL, err)
		}
		_ = os.Chmod(tmp, 0644)
		if err := os.Rename(tmp, dst); err != nil {
			return err
		}
	}
	return nil
}

// validateRuleSetFile 粗查文件确实是对应格式的规则集。
func validateRuleSetFile(p, format string) error {
	blob, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if len(blob) == 0 {
		return fmt.Errorf("下载到的是空文件")
	}
	if format == "binary" {
		if len(blob) < 4 || string(blob[:3]) != "SRS" {
			return fmt.Errorf("不是 sing-box 二进制规则集（.srs）；源码格式请选 source")
		}
		return nil
	}
	var doc struct {
		Version *int              `json:"version"`
		Rules   []json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(blob, &doc); err != nil || doc.Version == nil {
		return fmt.Errorf("不是 sing-box 源码规则集（JSON，含 version 和 rules）")
	}
	return nil
}

// pruneRuleSetCache 删掉不再被任何规则引用的预下载文件。
func pruneRuleSetCache(dir string, rules []*RouteRule) {
	keep := map[string]bool{}
	for _, r := range rules {
		for _, ref := range r.RuleSets {
			keep[filepath.Base(ruleSetCachePath(dir, resolveRuleSet(ref)))] = true
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), ruleSetTagPrefix) && !keep[e.Name()] {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}
