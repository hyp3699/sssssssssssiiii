package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// 三家 CDN 边沿段统一读取/替换 helper（cdn_edge.go）的回归测试。

func TestCDNEdgeRangesFromFilesAndCache(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	// 刚装好：AWS/Gcore 没同步过 → 安全空列表；CF 用内置快照。
	if got := currentAWSEdgeCIDRs(); len(got) != 0 {
		t.Fatalf("没同步过 AWS 段应为空: %v", got)
	}
	if got := currentGcoreEdgeCIDRs(); len(got) != 0 {
		t.Fatalf("没同步过 Gcore 段应为空: %v", got)
	}
	if got := currentCFEdgeCIDRs(); len(got) < 10 || !containsStr(strings.Join(got, ","), "104.16.0.0/13") {
		t.Fatalf("CF 内置快照不对: %v", got)
	}
	if isAnyCDNEdgeIP("52.84.0.1") || isCloudFrontEdgeIP("52.84.0.1") || isGcoreEdgeIP("92.223.84.1") {
		t.Fatal("没同步 AWS/Gcore 段时不应命中")
	}
	// 严格校验：有一条垃圾就整批拒绝，不落盘。
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15", "not-a-cidr"}, []string{"2600:9000::/28"}); err == nil {
		t.Fatal("非法 CIDR 应拒绝落盘")
	}
	if _, err := os.Stat(cdnRangeFilePath("aws")); !os.IsNotExist(err) {
		t.Fatal("拒绝落盘后不应留下文件")
	}
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15", "52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if got := currentAWSEdgeCIDRs(); strings.Join(got, ",") != "52.84.0.0/15,2600:9000::/28" {
		t.Fatalf("AWS 段去重排序不对: %v", got)
	}
	if !isCloudFrontEdgeIP("52.84.1.2") || !isCloudFrontEdgeIP("2600:9000::1") || !isCloudFrontEdgeIP("::ffff:52.84.1.2") {
		t.Fatal("AWS 段（含 IPv6 与 IPv4 映射）应命中")
	}
	if isCloudflareEdgeIP("52.84.1.2") || !isAnyCDNEdgeIP("52.84.1.2") {
		t.Fatal("AWS 段不该算 CF，但应算任意 CDN 边缘")
	}
	// Gcore（含单 IP 与 __/128）与文件内垃圾过滤、IPv4 映射前缀归一。
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	if got := currentGcoreEdgeCIDRs(); strings.Join(got, ",") != "92.223.84.0/24,2a03:90c0:62::72/128" {
		t.Fatalf("Gcore 段不对: %v", got)
	}
	if !isGcoreEdgeIP("92.223.84.5") || !isGcoreEdgeIP("2a03:90c0:62::72") {
		t.Fatal("Gcore 段应命中")
	}
	blob, _ := json.Marshal(cloudflareRangesFile{
		FetchedAt: "2026-12-27T00:00:00Z",
		IPv4:      []string{"198.51.100.0/24", "垃圾段", "198.51.100.0/24", "::ffff:203.0.113.0/120", "203.0.113.7"},
		IPv6:      []string{"2001:db8::/32", "198.51.100.0/24"},
	})
	if err := os.WriteFile(cdnRangeFilePath("aws"), blob, 0644); err != nil {
		t.Fatal(err)
	}
	got := currentAWSEdgeCIDRs()
	want := []string{"198.51.100.0/24", "203.0.113.0/24", "203.0.113.7/32", "2001:db8::/32"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("文件内垃圾过滤/去重/映射归一不对: got %v want %v", got, want)
	}
	// 文件内容变化（mtime/size 指纹变）后缓存要失效重读。
	blob2, _ := json.Marshal(cloudflareRangesFile{
		FetchedAt: "2026-12-27T00:00:00Z",
		IPv4:      []string{"192.0.2.0/24"},
		IPv6:      []string{"2001:db8:1::/48"},
	})
	if err := os.WriteFile(cdnRangeFilePath("aws"), blob2, 0644); err != nil {
		t.Fatal(err)
	}
	if got := currentAWSEdgeCIDRs(); strings.Join(got, ",") != "192.0.2.0/24,2001:db8:1::/48" {
		t.Fatalf("改文件后缓存未失效: %v", got)
	}
	// 坏文件安全降级为空列表，不影响 CF。
	if err := os.WriteFile(cdnRangeFilePath("aws"), []byte("{bad"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := currentAWSEdgeCIDRs(); len(got) != 0 {
		t.Fatalf("坏文件应安全返回空: %v", got)
	}
	if !isCloudflareEdgeIP("104.16.0.1") {
		t.Fatal("AWS 文件坏了不该影响 CF 段")
	}
}

func TestParseCloudFrontViewerAddressAndResolve(t *testing.T) {
	_, _ = setupPanel(t)
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ in, want string }{
		{"1.2.3.4:56789", "1.2.3.4"},
		{"[2001:240e:1::5]:443", "2001:240e:1::5"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"[::ffff:1.2.3.4]:443", "1.2.3.4"},
		{"1.2.3.4", "1.2.3.4"},
		// 无方括号 IPv6:port：尾段 5 位不可能是 IPv6 十六进制组 → 无歧义剥端口。
		{"2001:db8::1:46532", "2001:db8::1"},
		// 纯 IPv6 尾段像端口但前缀非法（2001:db8:）→ 按纯 IPv6 接受。
		{"2001:db8::1234", "2001:db8::1234"},
		// 两种解释都合法（纯 IPv6 或 2001:db8::1 的 :443）→ 判无效退回 XFF。
		{"2001:db8::1:443", ""},
		// 非公网/回环/私网头值无效。
		{"10.0.0.1:1234", ""},
		{"127.0.0.1:443", ""},
		{"garbage", ""},
		{"", ""},
	} {
		if got := parseCloudFrontViewerAddress(c.in); got != c.want {
			t.Errorf("CloudFront-Viewer-Address %q → %q，期望 %q", c.in, got, c.want)
		}
	}
	// XFF 取最右一个合法公网非边缘 IP；私网/回环伪造值跳过。
	for _, c := range []struct{ in, want string }{
		{"9.9.9.9, 1.0.0.5", "1.0.0.5"},
		{"1.0.0.5, 52.84.0.1", "1.0.0.5"}, // 尾部是 CDN 边缘（本机 nginx 追加的）跳过
		{"伪造, 2.0.0.7, 92.223.84.9", "2.0.0.7"},
		{"52.84.0.1", "52.84.0.1"},
		{"garbage, 2.0.0.8", "2.0.0.8"},
		{"1.0.0.5, 10.0.0.1", "1.0.0.5"},  // 私网伪造跳过
		{"1.0.0.5, 127.0.0.1", "1.0.0.5"}, // 回环伪造跳过
		{"10.0.0.1, 192.168.1.1", ""},     // 全私网 → 无效
		{"", ""},
	} {
		if got := xffRightmostClientIP(c.in); got != c.want {
			t.Errorf("XFF %q → %q，期望 %q", c.in, got, c.want)
		}
	}
	hdr := func(kv map[string]string) cdnHeaderGetter {
		return func(k string) []string {
			if v, ok := kv[k]; ok {
				return []string{v}
			}
			return nil
		}
	}
	// 直连：任何头都不认。
	if ip, isCDN := resolveCDNClientIP("8.8.8.8", hdr(map[string]string{
		"CF-Connecting-IP": "1.0.0.5", "CloudFront-Viewer-Address": "1.0.0.5:1111",
		"X-Real-IP": "1.0.0.5", "X-Forwarded-For": "1.0.0.5",
	}), "X-Real-IP"); isCDN || ip != "" {
		t.Fatalf("直连伪造头不该被认: ip=%q isCDN=%v", ip, isCDN)
	}
	// Cloudflare。
	if ip, ok := resolveCDNClientIP("104.16.0.1", hdr(map[string]string{"CF-Connecting-IP": "1.0.0.5"}), ""); !ok || ip != "1.0.0.5" {
		t.Fatalf("CF 头应采信: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("104.16.0.1", hdr(map[string]string{"CF-Connecting-IP": "1.0.0.5, 2.2.2.2"}), ""); !ok || ip != "" {
		t.Fatalf("CF 头不是单个 IP 应回退对端: %q %v", ip, ok)
	}
	// 私网/回环/未指定头值无效；单值头重复出现无效。
	dup := cdnHeaderGetter(func(k string) []string {
		switch k {
		case "CF-Connecting-IP":
			return []string{"1.0.0.5", "2.2.2.2"}
		}
		return nil
	})
	if ip, ok := resolveCDNClientIP("104.16.0.1", dup, ""); !ok || ip != "" {
		t.Fatalf("CF-Connecting-IP 重复行应判无效: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("104.16.0.1", hdr(map[string]string{"CF-Connecting-IP": "10.0.0.1"}), ""); !ok || ip != "" {
		t.Fatalf("CF 头为私网应判无效: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("104.16.0.1", hdr(map[string]string{"CF-Connecting-IP": "127.0.0.1"}), ""); !ok || ip != "" {
		t.Fatalf("CF 头为回环应判无效: %q %v", ip, ok)
	}
	// AWS CloudFront：优先 CloudFront-Viewer-Address，剥端口；无效/缺失用 XFF。
	if ip, ok := resolveCDNClientIP("52.84.0.1", hdr(map[string]string{"CloudFront-Viewer-Address": "1.0.0.5:56789"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "1.0.0.5" {
		t.Fatalf("CloudFront-Viewer-Address 剥端口失败: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("2600:9000::1", hdr(map[string]string{"CloudFront-Viewer-Address": "[240e:1::5]:443"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "240e:1::5" {
		t.Fatalf("CloudFront IPv6 剥端口失败: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("2600:9000::1", hdr(map[string]string{"CloudFront-Viewer-Address": "2001:db8::9:46532"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "2001:db8::9" {
		t.Fatalf("CloudFront 无方括号 IPv6:port 解析失败: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("52.84.0.1", hdr(map[string]string{"CloudFront-Viewer-Address": "bad", "X-Forwarded-For": "9.9.9.9, 2.0.0.6, 52.84.0.1"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "2.0.0.6" {
		t.Fatalf("CloudFront 无有效 Viewer-Address 应取 XFF 最右非边缘: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("52.84.0.1", hdr(map[string]string{"CF-Connecting-IP": "1.0.0.5"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "" {
		t.Fatalf("AWS 对端带上 CF 头不该被采信: %q %v", ip, ok)
	}
	// AWS 缺头/无效头且无 XFF → ip 空、isCDN=true（调用方按安全口径拒绝）。
	if ip, ok := resolveCDNClientIP("52.84.0.1", hdr(map[string]string{"X-Forwarded-For": "10.0.0.1"}), ""); !ok || ip != "" {
		t.Fatalf("AWS XFF 全私网应判无效: %q %v", ip, ok)
	}
	// Gcore：默认不信 X-Real-IP，只取 XFF 最右非边缘公网 IP。
	if ip, ok := resolveCDNClientIP("92.223.84.9", hdr(map[string]string{"X-Real-IP": "1.0.0.8", "X-Fanout-Orig-Real-IP": "1.0.0.7"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "" {
		t.Fatalf("Gcore 默认不应采信 X-Real-IP: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("92.223.84.9", hdr(map[string]string{"X-Real-IP": "1.0.0.8", "X-Forwarded-For": "1.0.0.7, 92.223.84.9"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "1.0.0.7" {
		t.Fatalf("Gcore 默认应取 XFF 最右非边缘: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("92.223.84.9", hdr(map[string]string{"X-Real-IP": "92.223.84.9", "X-Fanout-Orig-Real-IP": "1.0.0.7, 2.0.0.9", "X-Forwarded-For": "1.0.0.7, 92.223.84.9"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "1.0.0.7" {
		t.Fatalf("Gcore 默认忽略透传 X-Real-IP 应取 XFF: %q %v", ip, ok)
	}
	// Gcore 显式打开退路时才用 X-Real-IP / 透传头优先。
	t.Setenv("FANOUT_GCORE_TRUST_X_REAL_IP", "1")
	if ip, ok := resolveCDNClientIP("92.223.84.9", hdr(map[string]string{"X-Real-IP": "92.223.84.9", "X-Fanout-Orig-Real-IP": "1.0.0.7"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "1.0.0.7" {
		t.Fatalf("Gcore 开关打开后原 X-Real-IP 透传头应采信: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("92.223.84.9", hdr(map[string]string{"X-Real-IP": "92.223.84.9", "X-Fanout-Orig-Real-IP": "1.0.0.7, 2.0.0.9", "X-Forwarded-For": "1.0.0.9, 92.223.84.9"}), "X-Fanout-Orig-Real-IP"); !ok || ip != "1.0.0.9" {
		t.Fatalf("Gcore 开关打开后透传头无效应回退 XFF: %q %v", ip, ok)
	}
	if ip, ok := resolveCDNClientIP("92.223.84.9", hdr(map[string]string{"X-Real-IP": "1.0.0.8"}), "X-Real-IP"); !ok || ip != "1.0.0.8" {
		t.Fatalf("Gcore 开关打开后直连 X-Real-IP 应采信: %q %v", ip, ok)
	}
}

// syncCDNIPs 三家同步成功后三家段文件都落盘（AWS/Gcore 供面板与 nginx 层用）。
func TestSyncCDNIPsSavesAllVendorRangeFiles(t *testing.T) {
	_, _ = setupFwTest(t, "", "")
	stubCDNFetch(t)
	res := syncCDNIPs()
	if len(res.Failed) != 0 {
		t.Fatalf("三家都该同步成功: %+v", res.Failed)
	}
	if got := currentAWSEdgeCIDRs(); strings.Join(got, ",") != "52.84.0.0/15,2600:9000::/28" {
		t.Fatalf("AWS 段文件应已落盘: %v", got)
	}
	if got := currentGcoreEdgeCIDRs(); strings.Join(got, ",") != "92.223.118.220/32,93.123.17.145/32,2a03:90c0:62::72/128" {
		t.Fatalf("Gcore 段文件应已落盘: %v", got)
	}
	if got := currentCFEdgeCIDRs(); strings.Join(got, ",") != "103.21.244.0/22,173.245.48.0/20,2400:cb00::/32" {
		t.Fatalf("CF 段文件应已落盘: %v", got)
	}
}

// 部分失败：成功厂商照常落盘，失败厂商段文件不写（getter 安全为空）。
func TestSyncCDNIPsPartialFailureRangeFiles(t *testing.T) {
	lp, _ := setupFwTest(t, "", "")
	// Gcore 集合有旧数据（会被标记 kept_old），但段文件不存在。
	if err := os.Remove(cdnRangeFilePath("gcore")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	stubCDNFetch(t, "gcore")
	res := syncCDNIPs()
	if res.Failed["gcore"] == "" {
		t.Fatalf("Gcore 应失败: %+v", res)
	}
	if got := currentGcoreEdgeCIDRs(); len(got) != 0 {
		t.Fatalf("Gcore 同步失败不该有段文件: %v", got)
	}
	if got := currentAWSEdgeCIDRs(); len(got) == 0 {
		t.Fatal("AWS 成功应照常落盘")
	}
	_ = lp
}

// cdnAuxRangesInUse / cdnAuxRangesStale 判定：只有功能用到时才拉。
func TestCDNAuxRangesInUseAndStale(t *testing.T) {
	_, _ = setupPanel(t)
	if cdnAuxRangesInUse() {
		t.Fatal("什么都没开不应算在用")
	}
	if !cdnAuxRangesStale(nowForTest()) {
		t.Fatal("没同步过应算过期")
	}
	st := loadUserLimits()
	st.PanelProvinces = []string{"广东"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if !cdnAuxRangesInUse() {
		t.Fatal("只开面板地区也应算在用")
	}
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	if cdnAuxRangesStale(nowForTest()) {
		t.Fatal("刚落盘应不算过期")
	}
}

func nowForTest() time.Time { return time.Now() }
