package main

// P0 回归：fanout-province-geo.conf 的 map 不能把直连/CF 请求里伪造的
// X-Forwarded-For 当成真实客户端 IP。
//
// 旧配置先把 AWS/Gcore 厂商头算成 $fanout_aws_cfva / $fanout_gcore_xri
// （peer=0 时为空串），再拼 "$fanout_aws_cfva:$fanout_xff_last"，key 形如
// ":9.9.9.9" 命中 "~^:(.+)$"，把伪造 XFF 最右段当真实 IP。修复后把
// peer 门控与厂商头、XFF 放在同一个 | 分隔的 key 里，且门控为 0 时默认
// 空串（后续回退 $remote_addr）。
//
// 本测试按 nginx map / geo 的真实求值语义解析 renderNginxProvinceGeo 生成
// 的整份配置：map 的精确匹配优先、正则按配置出现顺序、最后 default；
// source 里的变量先展开（含 $1..$9 捕获）；geo 按 CIDR 最长前缀。断言
// 最终变量 $fanout_client_ip（以及特定 IP 的门变量），不是只 grep 字符串。

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

type simMapEntry struct {
	re  *regexp.Regexp
	val string
	pat string // 原文（报错提示用）
}

type simMapDef struct {
	source  string
	exact   map[string]string
	regexes []simMapEntry
	def     string
	wasDef  bool
}

type simGeoEntry struct {
	p   netip.Prefix
	val string
}

type simGeoDef struct {
	source string
	prefs  []simGeoEntry
	def    string
}

type nginxMapSim struct {
	maps  map[string]*simMapDef
	geos  map[string]*simGeoDef
	order []string // 按配置出现顺序（便于报错）
}

// nginxConfigTokens 按 nginx 配置分词：支持双/单引号包裹，引号内只把
// \" \' \\ \t \r \n 当转义，其余（\. \s \| 等正则转义）保留反斜杠——
// nginx 配置解析器同样保留，PCRE 才能看到 \| 这样的写法。
func nginxConfigTokens(s string) []string {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ';') {
			i++
		}
		if i >= len(s) {
			break
		}
		var sb strings.Builder
		quote := byte(0)
		if s[i] == '"' || s[i] == '\'' {
			quote = s[i]
			i++
		}
		for i < len(s) {
			c := s[i]
			if quote != 0 {
				if c == '\\' && i+1 < len(s) {
					n := s[i+1]
					switch n {
					case '"', '\'', '\\':
						sb.WriteByte(n)
						i += 2
					case 't':
						sb.WriteByte('\t')
						i += 2
					case 'r':
						sb.WriteByte('\r')
						i += 2
					case 'n':
						sb.WriteByte('\n')
						i += 2
					default:
						sb.WriteByte('\\')
						sb.WriteByte(n)
						i += 2
					}
					continue
				}
				if c == quote {
					i++
					break
				}
				sb.WriteByte(c)
				i++
				continue
			}
			if c == ' ' || c == '\t' || c == ';' {
				break
			}
			if c == '\\' && i+1 < len(s) {
				n := s[i+1]
				if n == ' ' || n == '\t' || n == ';' || n == '"' || n == '\'' || n == '\\' {
					sb.WriteByte(n)
					i += 2
					continue
				}
				sb.WriteByte(c)
				i++
				continue
			}
			sb.WriteByte(c)
			i++
		}
		out = append(out, sb.String())
	}
	return out
}

func parseNginxMapSim(t *testing.T, conf string) *nginxMapSim {
	t.Helper()
	sim := &nginxMapSim{maps: map[string]*simMapDef{}, geos: map[string]*simGeoDef{}}
	lines := strings.Split(conf, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasSuffix(line, "{") {
			t.Fatalf("geo 配置第 %d 行不是块头: %q", i+1, lines[i])
		}
		head := nginxConfigTokens(strings.TrimSuffix(line, "{"))
		if len(head) != 3 {
			t.Fatalf("geo 配置第 %d 行块头字段数不对: %q", i+1, lines[i])
		}
		target := strings.TrimPrefix(head[2], "$")
		source := head[1]
		switch head[0] {
		case "map":
			m := &simMapDef{source: source, exact: map[string]string{}}
			for i++; i < len(lines); i++ {
				b := strings.TrimSpace(lines[i])
				if b == "" || strings.HasPrefix(b, "#") {
					continue
				}
				if b == "}" {
					break
				}
				if !strings.HasSuffix(b, ";") {
					t.Fatalf("map %s 体行缺分号: %q", target, lines[i])
				}
				bt := nginxConfigTokens(strings.TrimSuffix(b, ";"))
				if len(bt) != 2 {
					t.Fatalf("map %s 体行解析失败: %q", target, lines[i])
				}
				pat, val := bt[0], bt[1]
				switch {
				case pat == "default":
					m.def = val
					m.wasDef = true
				case strings.HasPrefix(pat, "~*"):
					re, err := regexp.Compile("(?i)" + pat[2:])
					if err != nil {
						t.Fatalf("map %s 正则 %q 编译失败: %v", target, pat, err)
					}
					m.regexes = append(m.regexes, simMapEntry{re: re, val: val, pat: pat})
				case strings.HasPrefix(pat, "~"):
					re, err := regexp.Compile(pat[1:])
					if err != nil {
						t.Fatalf("map %s 正则 %q 编译失败: %v", target, pat, err)
					}
					m.regexes = append(m.regexes, simMapEntry{re: re, val: val, pat: pat})
				default:
					// nginx map 精确匹配表按小写比较（ngx_hash_strlow）
					m.exact[strings.ToLower(pat)] = val
				}
			}
			if _, dup := sim.maps[target]; dup {
				t.Fatalf("map 目标变量 %s 重复定义", target)
			}
			if _, dup := sim.geos[target]; dup {
				t.Fatalf("变量 %s 同时有 map 与 geo", target)
			}
			sim.maps[target] = m
			sim.order = append(sim.order, "map "+target)
		case "geo":
			g := &simGeoDef{source: source}
			for i++; i < len(lines); i++ {
				b := strings.TrimSpace(lines[i])
				if b == "" || strings.HasPrefix(b, "#") {
					continue
				}
				if b == "}" {
					break
				}
				if !strings.HasSuffix(b, ";") {
					t.Fatalf("geo %s 体行缺分号: %q", target, lines[i])
				}
				bt := nginxConfigTokens(strings.TrimSuffix(b, ";"))
				if len(bt) != 2 {
					t.Fatalf("geo %s 体行解析失败: %q", target, lines[i])
				}
				if bt[0] == "default" {
					g.def = bt[1]
					continue
				}
				addr, cidr := bt[0], bt[0]
				if !strings.Contains(addr, "/") {
					a, err := netip.ParseAddr(addr)
					if err != nil {
						t.Fatalf("geo %s 条目 %q 解析失败: %v", target, addr, err)
					}
					a = a.Unmap()
					cidr = fmt.Sprintf("%s/%d", a, a.BitLen())
				}
				p, err := netip.ParsePrefix(cidr)
				if err != nil {
					t.Fatalf("geo %s 条目 %q 解析失败: %v", target, bt[0], err)
				}
				g.prefs = append(g.prefs, simGeoEntry{p: p.Masked(), val: bt[1]})
			}
			if _, dup := sim.geos[target]; dup {
				t.Fatalf("geo 目标变量 %s 重复定义", target)
			}
			if _, dup := sim.maps[target]; dup {
				t.Fatalf("变量 %s 同时有 map 与 geo", target)
			}
			sim.geos[target] = g
			sim.order = append(sim.order, "geo "+target)
		default:
			t.Fatalf("未知块类型 %q（第 %d 行）", head[0], i+1)
		}
	}
	return sim
}

type nginxMapSession struct {
	sim     *nginxMapSim
	vars    map[string]string
	cache   map[string]string
	busy    map[string]bool
	missing map[string]bool
}

func (sim *nginxMapSim) session(vars map[string]string) *nginxMapSession {
	return &nginxMapSession{
		sim:     sim,
		vars:    vars,
		cache:   map[string]string{},
		busy:    map[string]bool{},
		missing: map[string]bool{},
	}
}

func (s *nginxMapSession) val(name string) string {
	if v, ok := s.vars[name]; ok {
		return v
	}
	if v, ok := s.cache[name]; ok {
		return v
	}
	if s.busy[name] {
		return ""
	}
	s.busy[name] = true
	defer delete(s.busy, name)
	var out string
	if m, ok := s.sim.maps[name]; ok {
		out = s.evalMap(name, m)
	} else if g, ok := s.sim.geos[name]; ok {
		out = s.evalGeo(name, g)
	} else {
		s.missing[name] = true
	}
	s.cache[name] = out
	return out
}

// expand 展开模板里的 $1..$9 捕获与 $变量名（与 nginx map 结果、map 源
// 的变量展开一致）。
func (s *nginxMapSession) expand(tmpl string, caps []string) string {
	var b strings.Builder
	for i := 0; i < len(tmpl); {
		c := tmpl[i]
		if c != '$' || i+1 >= len(tmpl) {
			b.WriteByte(c)
			i++
			continue
		}
		n := tmpl[i+1]
		if n >= '0' && n <= '9' {
			idx := int(n - '0')
			if idx > 0 && idx < len(caps) {
				b.WriteString(caps[idx])
			}
			i += 2
			continue
		}
		if (n >= 'a' && n <= 'z') || (n >= 'A' && n <= 'Z') || n == '_' {
			j := i + 1
			for j < len(tmpl) {
				cj := tmpl[j]
				if (cj >= 'a' && cj <= 'z') || (cj >= 'A' && cj <= 'Z') || (cj >= '0' && cj <= '9') || cj == '_' {
					j++
					continue
				}
				break
			}
			b.WriteString(s.val(tmpl[i+1 : j]))
			i = j
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// evalMap 严格按 nginx map 求值：源字符串展开 → 精确匹配（哈希表，
// 小写比较，先于正则）→ 源非空时正则按配置顺序取第一个命中 → default。
// 命中正则时 $1..$9 是本次捕获（与 ngx_http_map_find 一致）。
func (s *nginxMapSession) evalMap(name string, m *simMapDef) string {
	key := s.expand(m.source, nil)
	if v, ok := m.exact[strings.ToLower(key)]; ok {
		return s.expand(v, nil)
	}
	if key == "" {
		// ngx_http_map_find：len==0 时直接跳过正则
		if m.wasDef {
			return s.expand(m.def, nil)
		}
		return ""
	}
	for _, e := range m.regexes {
		sub := e.re.FindStringSubmatch(key)
		if sub == nil {
			continue
		}
		caps := make([]string, 10)
		for i := 0; i < len(sub) && i < len(caps); i++ {
			caps[i] = sub[i]
		}
		return s.expand(e.val, caps)
	}
	if m.wasDef {
		return s.expand(m.def, nil)
	}
	return ""
}

// evalGeo 按 CIDR 最长前缀匹配，未命中用 default。
func (s *nginxMapSession) evalGeo(name string, g *simGeoDef) string {
	raw := strings.TrimSpace(s.expand(g.source, nil))
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return s.expand(g.def, nil)
	}
	addr = addr.Unmap().WithZone("")
	best := -1
	out := g.def
	for _, e := range g.prefs {
		a := addr
		if e.p.Addr().Is4() != a.Is4() {
			continue
		}
		if e.p.Contains(a) && e.p.Bits() > best {
			best = e.p.Bits()
			out = e.val
		}
	}
	return s.expand(out, nil)
}

// nginxGeoReq 一次请求的 nginx 变量快照（外部输入）。
type nginxGeoReq struct {
	remote    string
	realipRem string // $realip_remote_addr；空则与 remote 相同
	cfIP      string
	cfva      string
	xRealIP   string
	xff       string
	uri       string
}

func (r nginxGeoReq) vars() map[string]string {
	realip := r.realipRem
	if realip == "" {
		realip = r.remote
	}
	uri := r.uri
	if uri == "" {
		uri = "/"
	}
	return map[string]string{
		"remote_addr":                    r.remote,
		"realip_remote_addr":             realip,
		"http_cf_connecting_ip":          r.cfIP,
		"http_cloudfront_viewer_address": r.cfva,
		"http_x_real_ip":                 r.xRealIP,
		"http_x_forwarded_for":           r.xff,
		"uri":                            uri,
	}
}

// 模拟器自检：验证精确匹配先于正则、正则按配置顺序、default 与 $1 捕获。
func TestNginxMapSimulatorSemantics(t *testing.T) {
	conf := `map "$a:$b" $out {
    "~^1:(.+)$" r1:$1;
    "0:x" exact;
    default def;
}
`
	sim := parseNginxMapSim(t, conf)
	check := func(a, b, want string) {
		t.Helper()
		s := sim.session(map[string]string{"a": a, "b": b})
		if got := s.val("out"); got != want {
			t.Errorf("map(%q,%q)=%q，期望 %q", a, b, got, want)
		}
		if len(s.missing) > 0 {
			t.Errorf("出现未知变量: %v", s.missing)
		}
	}
	check("0", "x", "exact") // 精确匹配优先于排在后面的正则；但这里正则没命中
	check("1", "hello", "r1:hello")
	check("0", "y", "def")
	check("1", "", "def") // (.+) 至少要一个字符
	// 精确匹配即使排在正则之后也优先（nginx 精确表单独查）
	conf2 := `map "$a" $out {
    "~^x" regex;
    "x" exact;
    default def;
}
`
	sim2 := parseNginxMapSim(t, conf2)
	if got := sim2.session(map[string]string{"a": "x"}).val("out"); got != "exact" {
		t.Fatalf("精确匹配应先于正则，实际 %q", got)
	}
}

func setupThreeCDNGeoForSim(t *testing.T, custom map[int][]string) (*nginxMapSim, string) {
	t.Helper()
	_, _ = setupPanel(t)
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	geo, _, err := renderNginxProvinceGeo(nil, nil, nil, custom, nil)
	if err != nil {
		t.Fatal(err)
	}
	sim := parseNginxMapSim(t, geo)
	// 旧漏洞的两段 map/变量必须已删除，生成结果里不再有裸 XFF 兜底正则。
	for _, banned := range []string{
		`"~^:(.+)$"`,
		"$fanout_aws_cfva",
		"$fanout_gcore_xri",
		`map "$fanout_aws_cfva:$fanout_xff_last"`,
		`map "$fanout_gcore_xri:$fanout_xff_last"`,
	} {
		if strings.Contains(geo, banned) {
			t.Errorf("生成配置仍含旧漏洞写法 %q:\n%s", banned, geo)
		}
	}
	return sim, geo
}

func evalGeoVar(t *testing.T, sim *nginxMapSim, req nginxGeoReq, name string) string {
	t.Helper()
	s := sim.session(req.vars())
	v := s.val(name)
	if len(s.missing) > 0 {
		t.Fatalf("求值 %s 时引用了未定义变量 %v", name, s.missing)
	}
	return v
}

// P0：直连 / CF / AWS / Gcore 各场景下 $fanout_client_ip 的最终还原结果。
func TestNginxGeoClientIPThreeCDNMapSimulation(t *testing.T) {
	// 特定 IP 放行 9.9.9.9：直连伪造 XFF=9.9.9.9 时不能命中自定义白名单。
	sim, geo := setupThreeCDNGeoForSim(t, map[int][]string{443: {"9.9.9.9"}})
	// 新门控 map 应原样存在，且用 | 分隔（IPv6 的冒号在字段里不会被截断）。
	for _, want := range []string{
		`map "$fanout_peer_aws|$fanout_cfva_ok|$fanout_xff_ip" $fanout_aws_ip {`,
		`map "$fanout_peer_gcore|$fanout_xff_ip" $fanout_gcore_ip {`,
		`"~^1\|([^|]+)\|.*$" $1;`,
		`"~^1\|\|(.+)$" $1;`,
		`"~^1\|" 0.0.0.0;`,
		`"~^1\|(.+)$" $1;`,
	} {
		if !strings.Contains(geo, want) {
			t.Errorf("生成配置缺 %q:\n%s", want, geo)
		}
	}

	type tc struct {
		name  string
		req   nginxGeoReq
		want  string
		extra map[string]string // 顺带断言的其他变量
	}
	cases := []tc{
		// 1. 直连（peer 非 CF/AWS/Gcore）+ 全套伪造头 → 必须回 $remote_addr
		{
			name: "直连_伪造全套头_IPv4",
			req: nginxGeoReq{remote: "203.0.113.7",
				cfIP: "1.1.1.1", cfva: "8.8.8.8:1234", xRealIP: "7.7.7.7", xff: "9.9.9.9"},
			want: "203.0.113.7",
			extra: map[string]string{
				"fanout_peer_trusted": "0", "fanout_peer_aws": "0", "fanout_peer_gcore": "0",
				"fanout_aws_ip": "", "fanout_gcore_ip": "", "fanout_xff_ip": "9.9.9.9",
				// 伪造的 9.9.9.9 在特定 IP 白名单里，门变量必须仍是 0
				"fanout_custom_443": "0", "fanout_gate_443": "0",
			},
		},
		// 关键测试：peer 三家全 0、伪造 XFF 9.9.9.9 → 绝不返回 9.9.9.9
		{
			name: "关键_直连_XFF伪造9_9_9_9",
			req:  nginxGeoReq{remote: "198.51.100.10", xff: "9.9.9.9"},
			want: "198.51.100.10",
			extra: map[string]string{
				"fanout_peer_trusted": "0", "fanout_peer_aws": "0", "fanout_peer_gcore": "0",
				"fanout_gate_443": "0",
			},
		},
		{
			name: "直连_伪造全套头_IPv6",
			req: nginxGeoReq{remote: "2001:db8:abcd::7",
				cfIP: "1.1.1.1", cfva: "[2001:db8::99]:443", xRealIP: "2001:db8::98", xff: "2001:db8::97"},
			want: "2001:db8:abcd::7",
			extra: map[string]string{
				"fanout_peer_trusted": "0", "fanout_peer_aws": "0", "fanout_peer_gcore": "0",
			},
		},
		// 2. CF 回源（peer=CF，SNI 后端 PROXY 形态：$remote_addr 是 CF 边缘）→ 采信 CF-Connecting-IP
		{
			name: "CF回源_SNI_PROXY形态_伪造AWS_Gcore_XFF",
			req: nginxGeoReq{remote: "173.245.48.10", realipRem: "127.0.0.1",
				cfIP: "1.2.3.4", cfva: "8.8.8.8:1234", xRealIP: "7.7.7.7", xff: "9.9.9.9"},
			want: "1.2.3.4",
			extra: map[string]string{
				"fanout_peer_trusted": "1", "fanout_peer_aws": "0", "fanout_peer_gcore": "0",
				"fanout_aws_ip": "", "fanout_gcore_ip": "",
				"fanout_custom_443": "0", "fanout_gate_443": "0",
			},
		},
		// CF 回源（无 real_ip 还原形态）
		{
			name: "CF回源_未还原remote_addr",
			req: nginxGeoReq{remote: "173.245.48.10", realipRem: "173.245.48.10",
				cfIP: "1.2.3.4", cfva: "8.8.8.8:1234", xRealIP: "7.7.7.7", xff: "9.9.9.9"},
			want: "1.2.3.4",
		},
		// CF 回源（server 级 real_ip 已把 $remote_addr 还原成客户端 IP；$realip_remote_addr 是 CF 边缘）
		{
			name: "CF回源_server级realip已还原",
			req: nginxGeoReq{remote: "1.2.3.4", realipRem: "173.245.48.10",
				cfIP: "1.2.3.4", cfva: "8.8.8.8:1234", xRealIP: "7.7.7.7", xff: "9.9.9.9"},
			want: "1.2.3.4",
			extra: map[string]string{
				"fanout_peer_trusted": "0", "fanout_peer_aws": "0", "fanout_peer_gcore": "0",
			},
		},
		// 3. AWS 回源（peer=AWS）
		{
			name: "AWS_CloudFrontViewerAddress_IPv4",
			req: nginxGeoReq{remote: "52.84.1.2", cfva: "1.2.3.4:56789",
				cfIP: "4.4.4.4", xRealIP: "7.7.7.7", xff: "9.9.9.9"},
			want: "1.2.3.4",
			extra: map[string]string{
				"fanout_peer_aws": "1", "fanout_peer_gcore": "0", "fanout_peer_trusted": "0",
				"fanout_aws_ip": "1.2.3.4", "fanout_gcore_ip": "",
			},
		},
		{
			name: "AWS_CloudFrontViewerAddress_IPv6",
			req: nginxGeoReq{remote: "2600:9000::1", cfva: "[2001:db8::1]:443",
				xff: "9.9.9.9"},
			want: "2001:db8::1",
			extra: map[string]string{
				"fanout_peer_aws": "1", "fanout_aws_ip": "2001:db8::1",
			},
		},
		{
			name: "AWS_缺CloudFrontViewerAddress_回退XFF_IPv4",
			req: nginxGeoReq{remote: "52.84.1.2", xff: "1.1.1.1, 198.51.100.7",
				cfIP: "4.4.4.4", xRealIP: "7.7.7.7"},
			want:  "198.51.100.7",
			extra: map[string]string{"fanout_aws_ip": "198.51.100.7"},
		},
		{
			name: "AWS_缺CloudFrontViewerAddress_回退XFF_IPv6",
			req:  nginxGeoReq{remote: "52.84.1.2", xff: "1.1.1.1, 2001:db8::9"},
			want: "2001:db8::9",
		},
		{
			name: "AWS_CFVA纯IPv4_采信",
			req:  nginxGeoReq{remote: "52.84.1.2", cfva: "1.2.3.4", xff: "1.1.1.1, 198.51.100.8"},
			want: "1.2.3.4",
		},
		{
			name: "AWS_CFVA无方括号IPv6带5位端口",
			req:  nginxGeoReq{remote: "2600:9000::1", cfva: "2001:db8::1:46532", xff: "9.9.9.9"},
			want: "2001:db8::1",
		},
		{
			name: "AWS_CFVA歧义值1到4位端口_判无效回退XFF",
			req:  nginxGeoReq{remote: "2600:9000::1", cfva: "2001:db8::1:443", xff: "1.0.0.8"},
			want: "1.0.0.8",
		},
		{
			name: "AWS_CFVA格式无效_回退XFF",
			req:  nginxGeoReq{remote: "52.84.1.2", cfva: "not-an-ip", xff: "1.1.1.1, 198.51.100.8"},
			want: "198.51.100.8",
		},
		{
			name: "AWS_CFVA私网_判无效回退XFF",
			req:  nginxGeoReq{remote: "52.84.1.2", cfva: "10.0.0.5:443", xff: "1.0.0.8, 52.84.1.2"},
			want: "1.0.0.8",
		},
		{
			name: "AWS_CFVA私网且无XFF_哨兵拒绝",
			req:  nginxGeoReq{remote: "52.84.1.2", cfva: "10.0.0.5:443"},
			want: "0.0.0.0",
		},
		{
			name: "AWS_XFF带端口_剥端口",
			req:  nginxGeoReq{remote: "52.84.1.2", xff: "1.1.1.1, 198.51.100.7:5689"},
			want: "198.51.100.7",
		},
		{
			name: "AWS_XFF尾项是CDN边缘_跳过取前一项",
			req:  nginxGeoReq{remote: "52.84.1.2", xff: "198.51.100.7, 52.84.0.1"},
			want: "198.51.100.7",
		},
		{
			name: "AWS_XFF尾项私网_跳过取前一项",
			req:  nginxGeoReq{remote: "52.84.1.2", xff: "1.1.1.1, 10.0.0.5"},
			want: "1.1.1.1",
		},
		{
			name:  "AWS_缺CFVA与XFF_不采信Gcore头_哨兵拒绝",
			req:   nginxGeoReq{remote: "52.84.1.2", xRealIP: "7.7.7.7", cfIP: "4.4.4.4"},
			want:  "0.0.0.0",
			extra: map[string]string{"fanout_aws_ip": "0.0.0.0", "fanout_gcore_ip": ""},
		},
		// CF 回源缺头/头值私网/重复行：不能退回边缘地址或命中豁免，哨兵拒绝。
		{
			name:  "CF缺头_哨兵拒绝",
			req:   nginxGeoReq{remote: "173.245.48.10", realipRem: "173.245.48.10"},
			want:  "0.0.0.0",
			extra: map[string]string{"fanout_cf_ok": "0.0.0.0"},
		},
		{
			name:  "CF头值私网_哨兵拒绝",
			req:   nginxGeoReq{remote: "173.245.48.10", realipRem: "173.245.48.10", cfIP: "10.0.0.1"},
			want:  "0.0.0.0",
			extra: map[string]string{"fanout_cf_ok": "0.0.0.0"},
		},
		{
			name: "CF头值回环_哨兵拒绝",
			req:  nginxGeoReq{remote: "173.245.48.10", realipRem: "173.245.48.10", cfIP: "127.0.0.1"},
			want: "0.0.0.0",
		},
		{
			name: "CF头重复行逗号拼接_哨兵拒绝",
			req:  nginxGeoReq{remote: "173.245.48.10", realipRem: "173.245.48.10", cfIP: "1.2.3.4, 5.6.7.8"},
			want: "0.0.0.0",
		},
		// 4. Gcore 回源（peer=Gcore）：默认不信 X-Real-IP，只认 XFF。
		{
			name: "Gcore_忽略XRealIP_取XFF",
			req: nginxGeoReq{remote: "92.223.84.5", xRealIP: "5.6.7.8",
				cfva: "8.8.8.8:1234", cfIP: "4.4.4.4", xff: "9.9.9.9"},
			want: "9.9.9.9",
			extra: map[string]string{
				"fanout_peer_gcore": "1", "fanout_peer_aws": "0", "fanout_peer_trusted": "0",
				"fanout_gcore_ip": "9.9.9.9", "fanout_aws_ip": "",
			},
		},
		{
			name: "Gcore_只带XRealIP无XFF_哨兵拒绝",
			req:  nginxGeoReq{remote: "92.223.84.5", xRealIP: "2001:db8::2"},
			want: "0.0.0.0",
		},
		{
			name: "Gcore_IPv6边缘_取XFF",
			req:  nginxGeoReq{remote: "2a03:90c0:62::72", xRealIP: "5.6.7.8", xff: "5.6.7.8"},
			want: "5.6.7.8",
		},
		{
			name: "Gcore_缺XRealIP_回退XFF_IPv4",
			req:  nginxGeoReq{remote: "92.223.84.5", xff: "1.1.1.1, 203.0.113.55"},
			want: "203.0.113.55",
		},
		{
			name: "Gcore_缺XRealIP_回退XFF_IPv6",
			req:  nginxGeoReq{remote: "92.223.84.5", xff: "1.1.1.1, 2001:db8::9"},
			want: "2001:db8::9",
		},
		{
			name:  "Gcore_缺XRealIP与XFF_不采信AWS头_哨兵拒绝",
			req:   nginxGeoReq{remote: "92.223.84.5", cfva: "8.8.8.8:1234", cfIP: "4.4.4.4"},
			want:  "0.0.0.0",
			extra: map[string]string{"fanout_gcore_ip": "0.0.0.0", "fanout_aws_ip": ""},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evalGeoVar(t, sim, c.req, "fanout_client_ip")
			if got != c.want {
				t.Errorf("$fanout_client_ip = %q，期望 %q", got, c.want)
			}
			for k, want := range c.extra {
				if g := evalGeoVar(t, sim, c.req, k); g != want {
					t.Errorf("$%s = %q，期望 %q", k, g, want)
				}
			}
		})
	}

	// 直连真实客户端恰好是被伪造的 9.9.9.9：应正常命中特定 IP 白名单（反向确认门变量有效）。
	t.Run("直连真实客户端9_9_9_9_正常放行", func(t *testing.T) {
		req := nginxGeoReq{remote: "9.9.9.9", xff: "1.1.1.1"}
		if got := evalGeoVar(t, sim, req, "fanout_client_ip"); got != "9.9.9.9" {
			t.Fatalf("client_ip = %q，期望 9.9.9.9", got)
		}
		if got := evalGeoVar(t, sim, req, "fanout_custom_443"); got != "1" {
			t.Fatalf("custom_443 = %q，期望 1", got)
		}
		if got := evalGeoVar(t, sim, req, "fanout_gate_443"); got != "1" {
			t.Fatalf("gate_443 = %q，期望 1", got)
		}
	})

	// 直连伪造 XFF 9.9.9.9 的另一面：gate 必须拒绝（0）。
	t.Run("直连伪造XFF不能绕过特定IP", func(t *testing.T) {
		req := nginxGeoReq{remote: "203.0.113.7", xff: "9.9.9.9"}
		if got := evalGeoVar(t, sim, req, "fanout_custom_443"); got != "0" {
			t.Fatalf("custom_443 = %q，期望 0", got)
		}
		if got := evalGeoVar(t, sim, req, "fanout_gate_443"); got != "0" {
			t.Fatalf("gate_443 = %q，期望 0", got)
		}
	})

	// $fanout_xff_ip 对 IPv6 最右段提取（不因冒号截断）。
	t.Run("xff_IPv6最右段", func(t *testing.T) {
		req := nginxGeoReq{remote: "203.0.113.7", xff: "1.1.1.1, 2001:db8::9"}
		if got := evalGeoVar(t, sim, req, "fanout_xff_ip"); got != "2001:db8::9" {
			t.Fatalf("xff_ip = %q，期望 2001:db8::9", got)
		}
		req2 := nginxGeoReq{remote: "203.0.113.7"}
		if got := evalGeoVar(t, sim, req2, "fanout_xff_ip"); got != "" {
			t.Fatalf("空 XFF 时 xff_ip = %q，期望空", got)
		}
	})
}

// 顺手核查 renderNginxProvinceGeoT 生成的全部 map/geo 行：带省份 + 或模式
// 来源 + 特定 IP + 隧道端口的完整配置能被模拟器解析（所有正则可编译、
// 所有变量都有定义），并验证地区/来源门变量同样不会被伪造头绕过。
func TestNginxGeoAllMapLinesAudit(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	ports := map[int][]string{443: {"广东"}}
	orSrc := map[int]ipRestrict{443: {Mode: ipModeCustom, Detail: "1.2.3.4 2001:db8::/32"}}
	custom := map[int][]string{8443: {"9.9.9.9"}}
	geo, _, err := renderNginxProvinceGeoT(ports, provinceDBCurrent(), orSrc, custom,
		map[int]bool{443: true}, map[int]bool{8443: true})
	if err != nil {
		t.Fatal(err)
	}
	sim := parseNginxMapSim(t, geo)
	// 样本离线库：广东段含 1.0.0.0/23；或模式来源放行 1.2.3.4。
	cases := []struct {
		name string
		req  nginxGeoReq
		ip   string
		gate string
	}{
		{
			name: "直连伪造XFF和CF头_不在广东_不能过门",
			req: nginxGeoReq{remote: "203.0.113.7", cfIP: "1.2.3.4",
				cfva: "1.0.0.6:443", xRealIP: "1.0.0.7", xff: "1.0.0.8"},
			ip: "203.0.113.7", gate: "0",
		},
		{
			name: "直连广东IP_过门",
			req:  nginxGeoReq{remote: "1.0.0.5"},
			ip:   "1.0.0.5", gate: "1",
		},
		{
			name: "直连或模式来源IP_过门",
			req:  nginxGeoReq{remote: "1.2.3.4"},
			ip:   "1.2.3.4", gate: "1",
		},
		{
			name: "CF回源_realip已还原到广东IP_过门",
			req: nginxGeoReq{remote: "1.0.0.5", realipRem: "173.245.48.10",
				cfIP: "1.0.0.5", xff: "9.9.9.9"},
			ip: "1.0.0.5", gate: "1",
		},
		{
			name: "AWS回源_CFVA广东IP_过门",
			req:  nginxGeoReq{remote: "52.84.1.2", cfva: "1.0.0.5:443"},
			ip:   "1.0.0.5", gate: "1",
		},
		{
			name: "Gcore回源_XFF广东IP_过门",
			req:  nginxGeoReq{remote: "92.223.84.5", xRealIP: "9.9.9.9", xff: "1.0.0.5"},
			ip:   "1.0.0.5", gate: "1",
		},
		{
			name: "Gcore回源_只带XRealIP_哨兵且有门拒",
			req:  nginxGeoReq{remote: "92.223.84.5", xRealIP: "1.0.0.5"},
			ip:   "0.0.0.0", gate: "0",
		},
		{
			name: "CF回源_realip被私网头改写_最终兜底拒",
			req:  nginxGeoReq{remote: "10.0.0.5", realipRem: "173.245.48.10", cfIP: "10.0.0.5"},
			ip:   "0.0.0.0", gate: "0",
		},
		{
			name: "CF回源_realip已是广东IP_忽略伪造私网头照常过门",
			req:  nginxGeoReq{remote: "1.0.0.5", realipRem: "173.245.48.10", cfIP: "10.0.0.5"},
			ip:   "1.0.0.5", gate: "1",
		},
		{
			name: "AWS回源_头值私网无XFF_不能过门",
			req:  nginxGeoReq{remote: "52.84.1.2", cfva: "10.0.0.5:443"},
			ip:   "0.0.0.0", gate: "0",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := evalGeoVar(t, sim, c.req, "fanout_client_ip"); got != c.ip {
				t.Errorf("client_ip = %q，期望 %q", got, c.ip)
			}
			if got := evalGeoVar(t, sim, c.req, "fanout_gate_443"); got != c.gate {
				t.Errorf("gate_443 = %q，期望 %q", got, c.gate)
			}
		})
	}
	// 隧道端口（回环对端）走 $fanout_client_ip_tun，全部变量仍可求值。
	t.Run("隧道端口_回环采信CF头", func(t *testing.T) {
		req := nginxGeoReq{remote: "127.0.0.1", realipRem: "127.0.0.1", cfIP: "9.9.9.9", xff: "1.1.1.1"}
		if got := evalGeoVar(t, sim, req, "fanout_client_ip_tun"); got != "9.9.9.9" {
			t.Fatalf("client_ip_tun = %q，期望 9.9.9.9", got)
		}
		if got := evalGeoVar(t, sim, req, "fanout_gate_8443"); got != "1" {
			t.Fatalf("gate_8443 = %q，期望 1", got)
		}
		// 非回环、非 CF 直连对端伪造 CF 头：不能过特定 IP 门。
		req2 := nginxGeoReq{remote: "203.0.113.7", cfIP: "9.9.9.9"}
		if got := evalGeoVar(t, sim, req2, "fanout_client_ip_tun"); got != "203.0.113.7" {
			t.Fatalf("直连伪造 CF 头时 client_ip_tun = %q，期望 203.0.113.7", got)
		}
		if got := evalGeoVar(t, sim, req2, "fanout_gate_8443"); got != "0" {
			t.Fatalf("直连伪造 CF 头 gate_8443 = %q，期望 0", got)
		}
	})
}
