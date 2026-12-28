package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestRenderNginxRealIPConf(t *testing.T) {
	conf := renderNginxRealIPConf([]string{"104.16.0.0/13", "2400:cb00::/32", "垃圾", "104.16.0.0/13", " 172.64.0.0/13 "})
	if strings.Count(conf, "set_real_ip_from") != 3 {
		t.Fatalf("应只写合法去重段:\n%s", conf)
	}
	if !strings.Contains(conf, "real_ip_header CF-Connecting-IP;") {
		t.Fatalf("缺 real_ip_header:\n%s", conf)
	}
	if strings.Contains(conf, "127.0.0.1") {
		t.Fatalf("不应信任回环:\n%s", conf)
	}
}

func TestEnsureNginxRealIPWriteIdempotentAndRollback(t *testing.T) {
	lp, fake := setupPanel(t)
	// fanout 生成的站点（文件头 # fanout）与用户站点各一个
	ours := filepath.Join(lp.NginxConfDir, "rp.conf")
	oursConf := "# fanout 生成的反向代理：a → b\nserver {\n    listen 8443 ssl;\n    location / { proxy_pass http://127.0.0.1:1; }\n}\n"
	user := filepath.Join(lp.NginxConfDir, "user.conf")
	userConf := "server {\n    listen 8080;\n    allow 173.245.48.0/20;\n    deny all;\n}\n"
	_ = os.WriteFile(ours, []byte(oursConf), 0644)
	_ = os.WriteFile(user, []byte(userConf), 0644)
	// 旧 http 级文件（我们写的）启动时删掉
	_ = os.WriteFile(nginxRealIPConfPath(), []byte("# fanout 生成：Cloudflare 回源真实 IP 还原，只信任 CF 官方段来源。\nreal_ip_header CF-Connecting-IP;\n"), 0644)
	if err := ensureNginxRealIP(); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(nginxRealIPSnippetPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "set_real_ip_from 104.16.0.0/13;") ||
		!strings.Contains(string(blob), "real_ip_header CF-Connecting-IP;") {
		t.Fatalf("real-ip 片段不对:\n%s", blob)
	}
	if strings.HasPrefix(nginxRealIPSnippetPath(), lp.NginxConfDir) {
		t.Fatal("片段不能放在 conf.d（会被 http 级 include 带上）")
	}
	if pathExists(nginxRealIPConfPath()) {
		t.Fatal("旧 http 级文件应删掉")
	}
	b, _ := os.ReadFile(ours)
	if !strings.Contains(string(b), "include "+nginxRealIPSnippetPath()+";") {
		t.Fatalf("fanout 站点应注入 server 级 include:\n%s", b)
	}
	if b, _ := os.ReadFile(user); string(b) != userConf {
		t.Fatalf("用户站点不应被动:\n%s", b)
	}
	// 幂等：再跑不重写
	n := len(fake.calls)
	if err := ensureNginxRealIP(); err != nil {
		t.Fatal(err)
	}
	if len(fake.calls) != n {
		t.Fatalf("没变化不应再 nginx -t/reload: %v", fake.calls[n:])
	}
	// nginx -t 失败回滚：删掉片段与注入后让校验失败，全部还原
	_ = os.Remove(nginxRealIPSnippetPath())
	_ = os.WriteFile(ours, []byte(oursConf), 0644)
	fake.fail = []string{"nginx -t"}
	if err := ensureNginxRealIP(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if pathExists(nginxRealIPSnippetPath()) {
		t.Fatal("校验失败应回滚删除新片段")
	}
	if b, _ := os.ReadFile(ours); string(b) != oursConf {
		t.Fatalf("校验失败站点应回滚:\n%s", b)
	}
	fake.fail = nil
}

// 已有自己 real_ip 指令的块（含 include 进来的）、SNI 后端块、只听
// 回环的块不注入；主配置 http 级的 real_ip_header 也认得出（警告）。
func TestRealIPInjectionSkipsAndForeignScan(t *testing.T) {
	lp, _ := setupPanel(t)
	inc := filepath.Join(filepath.Dir(lp.NginxConfDir), "cf.conf")
	_ = os.WriteFile(inc, []byte("set_real_ip_from 1.1.1.1;\nreal_ip_header X-Real-IP;\n"), 0644)
	conf := "# fanout x\n" +
		"server {\n    listen 8443 ssl;\n    include " + inc + ";\n}\n" +
		"server {\n    listen 8444 ssl;\n    real_ip_header X-Forwarded-For;\n}\n" +
		sniBackendSite +
		"server {\n    listen 127.0.0.1:18445 ssl;\n}\n" +
		"server {\n    listen 8446 ssl;\n}\n"
	out := string(injectRealIPIncludes([]byte(conf), "/x/snip.conf"))
	if strings.Count(out, realIPInjectBegin) != 1 || !strings.Contains(out, "server {\n    # fanout-realip begin\n    include /x/snip.conf;\n    # fanout-realip end\n    listen 8446 ssl;") {
		t.Fatalf("只应注入普通块:\n%s", out)
	}
	if again := string(injectRealIPIncludes([]byte(out), "/x/snip.conf")); again != out {
		t.Fatalf("注入应幂等:\n%s", again)
	}
	// 主配置 http 级 real_ip_header（经 include 链）认得出
	if nginxHasForeignRealIPHeader() {
		t.Fatal("还没有 foreign 配置")
	}
	main := "events {}\nhttp {\n    include " + lp.NginxConfDir + "/*.conf;\n    include " + inc + ";\n}\n"
	_ = os.WriteFile(lp.NginxMainConf, []byte(main), 0644)
	if !nginxHasForeignRealIPHeader() {
		t.Fatal("nginx.conf include 的 real_ip_header 应识别为 foreign")
	}
	// SNI 分流挪 443 前剥掉注入，不与 real_ip_header proxy_protocol 重复
	site := "server {\n    # fanout-realip begin\n    include /x/snip.conf;\n    # fanout-realip end\n    listen 443 ssl;\n    server_name a.example.com;\n}\n"
	rw, _, err := rewrite443SitesInText(site, 18444, "t")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rw, "fanout-realip") || !strings.Contains(rw, "real_ip_header proxy_protocol;") {
		t.Fatalf("挪 443 时应剥掉真实 IP 注入:\n%s", rw)
	}
}

func TestNginxProvinceInjection(t *testing.T) {
	conf := "server {\n    listen 443 ssl;\n    server_name a.example.com;\n    location / { return 200; }\n}\n" +
		"server {\n    listen 8443 ssl;\n    location / { return 200; }\n}\n" +
		"server {\n    listen 127.0.0.1:9443 proxy_protocol;\n    location / { return 200; }\n}\n"
	ports := map[int][]string{443: {"广东"}}
	out := string(injectProvinceChecksBytes([]byte(conf), ports, nil, nil))
	if strings.Count(out, "if ($fanout_gate_443 = 0) { return 403; }") != 1 {
		t.Fatalf("应只注入 443 块一次:\n%s", out)
	}
	// 幂等
	out2 := string(injectProvinceChecksBytes([]byte(out), ports, nil, nil))
	if out2 != out {
		t.Fatalf("注入应幂等:\n%s\n---\n%s", out, out2)
	}
	// 清除
	clean := string(injectProvinceChecksBytes([]byte(out), nil, nil, nil))
	if strings.Contains(clean, "fanout-province") || clean != conf {
		t.Fatalf("清除后应还原:\n%s", clean)
	}
}

func TestSetPortProvincesNginxMode(t *testing.T) {
	lp, _ := setupPortProvTest(t)
	installSampleDB(t)
	site := filepath.Join(lp.NginxConfDir, "web.conf")
	conf := "server {\n    listen 443 ssl;\n    server_name web.example.com;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	warnings, err := setPortProvinces(443, []string{"广东"})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "nginx") {
		t.Fatalf("应说明走 nginx 判定: %v", warnings)
	}
	if portProvinceModeOf(443) != "nginx" {
		t.Fatalf("模式应为 nginx，实际 %q", portProvinceModeOf(443))
	}
	geo, err := os.ReadFile(nginxProvinceGeoConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(geo), "geo $fanout_client_ip $fanout_prov_443") ||
		!strings.Contains(string(geo), "1.0.0.0/23 1;") ||
		!strings.Contains(string(geo), "127.0.0.0/8 1;") {
		t.Fatalf("geo 配置不对:\n%s", geo)
	}
	siteBlob, _ := os.ReadFile(site)
	if !strings.Contains(string(siteBlob), "if ($fanout_gate_443 = 0) { return 403; }") {
		t.Fatalf("站点应注入判定行:\n%s", siteBlob)
	}
	if _, err := os.Stat(nginxRealIPSnippetPath()); err != nil {
		t.Fatalf("应同时写 real-ip 片段: %v", err)
	}
	// 关闭：注入与 geo 清掉，模式清掉
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	siteBlob, _ = os.ReadFile(site)
	if strings.Contains(string(siteBlob), "fanout-province") {
		t.Fatalf("关闭后注入应清除:\n%s", siteBlob)
	}
	geo, _ = os.ReadFile(nginxProvinceGeoConfPath())
	if strings.Contains(string(geo), "fanout_prov_443") {
		t.Fatalf("关闭后 geo 应清除:\n%s", geo)
	}
	if portProvinceModeOf(443) != "" || len(portAllowedProvincesOf(443)) != 0 {
		t.Fatal("关闭后状态应清空")
	}
}

func TestSyncNginxProvinceRollback(t *testing.T) {
	lp, fake := setupPortProvTest(t)
	installSampleDB(t)
	site := filepath.Join(lp.NginxConfDir, "web.conf")
	conf := "server {\n    listen 443 ssl;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	st := loadUserLimits()
	st.PortProvinces = map[string][]string{"443": {"广东"}}
	st.PortProvinceModes = map[string]string{"443": "nginx"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	fake.fail = []string{"nginx -t"}
	if err := syncNginxProvince(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	siteBlob, _ := os.ReadFile(site)
	if string(siteBlob) != conf {
		t.Fatalf("校验失败站点应回滚:\n%s", siteBlob)
	}
	if _, err := os.Stat(nginxProvinceGeoConfPath()); !os.IsNotExist(err) {
		t.Fatal("校验失败 geo 文件应回滚删除")
	}
}

// v1.10.0：生成的 fanout-province-geo.conf 包含三家 CDN 的 geo/map，
// 正则合法（剥 :port、IPv6 剥 []、XFF 最右段）。
func TestRenderNginxGeoThreeCDNBlocks(t *testing.T) {
	_, _ = setupPanel(t)
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	geo, _, err := renderNginxProvinceGeo(nil, nil, nil,
		map[int][]string{443: {"1.2.3.4"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"geo $remote_addr $fanout_peer_trusted {",
		"geo $fanout_peer_ip $fanout_peer_aws {",
		"    52.84.0.0/15 1;",
		"    2600:9000::/28 1;",
		"geo $fanout_peer_ip $fanout_peer_gcore {",
		"    92.223.84.0/24 1;",
		"    2a03:90c0:62::72/128 1;",
		`map $http_cloudfront_viewer_address $fanout_cfva_ip {`,
		`"~^([0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]{1,5}$" $1;`,
		`"~^\[([0-9a-fA-F:]+)\]:[0-9]{1,5}$" $1;`,
		`"~^([0-9a-fA-F]*:[0-9a-fA-F:]*[0-9a-fA-F]):[0-9]{5}$" $1;`,
		`map $http_x_forwarded_for $fanout_xff_last_raw {`,
		`"~([^,\s]+)\s*$" $1;`,
		`map $http_x_forwarded_for $fanout_xff_prev_raw {`,
		`map "$fanout_peer_aws|$fanout_cfva_ok|$fanout_xff_ip" $fanout_aws_ip {`,
		`"~^1\|([^|]+)\|.*$" $1;`,
		`"~^1\|\|(.+)$" $1;`,
		`"~^1\|" 0.0.0.0;`,
		`map "$fanout_peer_gcore|$fanout_xff_ip" $fanout_gcore_ip {`,
		`map $fanout_gcore_ip $fanout_cdn_after_gcore {`,
		`map $fanout_aws_ip $fanout_cdn_after_aws {`,
		`map "$fanout_cf_ok|$fanout_cdn_after_aws" $fanout_client_ip_chain {`,
		`map "$fanout_peer_any_cdn|$fanout_client_ip_chain_nonpub" $fanout_client_ip {`,
		"    default $fanout_cdn_after_aws;",
		"geo $fanout_cf_hdr_ip $fanout_cf_hdr_nonpub {",
		"geo $fanout_xff_last_ip $fanout_xff_last_edge {",
		"geo $fanout_cfva_ip $fanout_cfva_edge {",
	} {
		if !strings.Contains(geo, want) {
			t.Errorf("geo 缺 %q:\n%s", want, geo)
		}
	}
	// 确认生成的 map 正则能被正则引擎编译（无语法错误）。
	for _, pat := range []string{
		`^([0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]{1,5}$`,
		`^\[([0-9a-fA-F:]+)\]:[0-9]{1,5}$`,
		`^([0-9a-fA-F]*:[0-9a-fA-F:]*[0-9a-fA-F]):[0-9]{5}$`,
		`([^,\s]+)\s*$`,
		`^1\|([^|]+)$`,
		`^1\|([^|]+)\|.*$`,
		`^1\|\|(.+)$`,
		`^([^|]+)\|0$`,
		`^([^|]+)\|0\|0$`,
	} {
		if _, err := regexp.Compile(pat); err != nil {
			t.Errorf("正则 %q 编译失败: %v", pat, err)
		}
	}
	// 同一文件里不能出现第二个 real_ip_header（server 级片段只有
	// CF-Connecting-IP，AWS/Gcore 走 map+geo）。
	if strings.Contains(geo, "real_ip_header") {
		t.Errorf("geo 文件不应包含 real_ip_header:\n%s", geo)
	}
}

// v1.10.0：特定 IP 端口防火墙放行 = 特定 IP ∪ 三家 CDN 集合
// （Gcore 公开段上千个 /32，用集合而不是逐条展开规则），集合为空时
// 用当前段（CF 内置快照 / 已同步文件）补上。
func TestNginxCustomFirewallSpecsThreeCDNs(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	specs := nginxCustomFirewallSpecs(443, []string{"1.2.3.4", "1.2.3.4/32", "2001:DB8::1", "2001:db8::1", "垃圾"})
	got := map[string]bool{}
	for _, s := range specs {
		got[nginxCustomFirewallSpecKey(s)] = true
	}
	for _, want := range []string{
		"ip saddr 1.2.3.4 tcp dport 443",
		"ip6 saddr 2001:db8::1 tcp dport 443",
		"ip saddr @cf_ipv4 tcp dport 443",
		"ip6 saddr @cf_ipv6 tcp dport 443",
		"ip saddr @gcore_ipv4 tcp dport 443",
		"ip6 saddr @gcore_ipv6 tcp dport 443",
		"ip saddr @aws_ipv4 tcp dport 443",
		"ip6 saddr @aws_ipv6 tcp dport 443",
	} {
		if !got[want] {
			t.Errorf("放行规则缺 %q: %v", want, specs)
		}
	}
	if len(specs) != 8 {
		t.Errorf("特定 IP 去重规范化后应 2 条 + 6 条集合规则，实际 %d: %v", len(specs), specs)
	}
	// 集合为空时 ensureNginxCustomCDNSets 用当前段补上。
	scripts, restore := captureNftApply(t, fake)
	defer restore()
	if err := ensureNginxCustomCDNSets(); err != nil {
		t.Fatal(err)
	}
	if len(*scripts) == 0 {
		t.Fatal("空集合应写 nft 事务补段")
	}
	sc := (*scripts)[len(*scripts)-1]
	for _, want := range []string{
		"flush set inet filter cf_ipv4",
		"add element inet filter cf_ipv4 {",
		"104.16.0.0/13",
		"flush set inet filter aws_ipv4",
		"add element inet filter aws_ipv4 { 52.84.0.0/15 }",
		"add element inet filter gcore_ipv4 { 92.223.84.0/24 }",
	} {
		if !strings.Contains(sc, want) {
			t.Errorf("补集合脚本缺 %q:\n%s", want, sc)
		}
	}
}
