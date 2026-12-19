package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// stubCDNFetch 用固定样本替换数据源；fail 里的 URL 子串命中就报错。
func stubCDNFetch(t *testing.T, fail ...string) {
	t.Helper()
	old := cdnFetch
	t.Cleanup(func() { cdnFetch = old })
	cdnFetch = func(url string) ([]byte, error) {
		for _, f := range fail {
			if strings.Contains(url, f) {
				return nil, fmt.Errorf("fake: %s 拉不到", f)
			}
		}
		switch {
		case strings.HasSuffix(url, "ips-v4"):
			return []byte("173.245.48.0/20\n103.21.244.0/22\n"), nil
		case strings.HasSuffix(url, "ips-v6"):
			return []byte("2400:cb00::/32\n"), nil
		case strings.Contains(url, "gcore"):
			return []byte(`{"addresses":["93.123.17.145/32","92.223.118.220/32"],"addresses_v6":["2a03:90c0:62::72/128"]}`), nil
		case strings.Contains(url, "ip-ranges"):
			return []byte(`{"prefixes":[
				{"ip_prefix":"52.84.0.0/15","service":"CLOUDFRONT_ORIGIN_FACING"},
				{"ip_prefix":"3.0.0.0/8","service":"AMAZON"}],
				"ipv6_prefixes":[
				{"ipv6_prefix":"2600:9000::/28","service":"CLOUDFRONT_ORIGIN_FACING"},
				{"ipv6_prefix":"2600:1f00::/24","service":"EC2"}]}`), nil
		}
		return nil, fmt.Errorf("fake: 未知 URL %s", url)
	}
}

func TestParseCDNSources(t *testing.T) {
	v4, err := parseCloudflareIPs([]byte("173.245.48.0/20\n103.21.244.0/22\n"), false)
	if err != nil || len(v4) != 2 {
		t.Fatalf("Cloudflare v4 解析不对: %v %v", v4, err)
	}
	if _, err := parseCloudflareIPs([]byte("not-a-cidr\n"), false); err == nil {
		t.Error("非法 CIDR 应该拒绝")
	}
	if _, err := parseCloudflareIPs([]byte("\n\n"), false); err == nil {
		t.Error("空数据应该拒绝")
	}
	if _, err := parseCloudflareIPs([]byte("2400:cb00::/32\n"), false); err == nil {
		t.Error("地址族不对应该拒绝")
	}
	g4, g6, err := parseGcoreIPs([]byte(`{"addresses":["1.2.3.4/32"],"addresses_v6":["2001:db8::/32"]}`))
	if err != nil || len(g4) != 1 || len(g6) != 1 {
		t.Fatalf("Gcore 解析不对: %v %v %v", g4, g6, err)
	}
	if _, _, err := parseGcoreIPs([]byte(`{"addresses":[],"addresses_v6":[]}`)); err == nil {
		t.Error("Gcore 空数据应该拒绝")
	}
	// AWS 只取 CLOUDFRONT_ORIGIN_FACING，其余服务过滤掉。
	a4, a6, err := parseAWSIPs([]byte(`{"prefixes":[
		{"ip_prefix":"52.84.0.0/15","service":"CLOUDFRONT_ORIGIN_FACING"},
		{"ip_prefix":"3.0.0.0/8","service":"AMAZON"}],
		"ipv6_prefixes":[{"ipv6_prefix":"2600:9000::/28","service":"CLOUDFRONT_ORIGIN_FACING"}]}`))
	if err != nil || len(a4) != 1 || a4[0] != "52.84.0.0/15" || len(a6) != 1 {
		t.Fatalf("AWS 过滤不对: %v %v %v", a4, a6, err)
	}
}

func TestSyncCDNIPsAllSuccess(t *testing.T) {
	lp, fake := setupFwTest(t, "", "")
	stubCDNFetch(t)
	res := syncCDNIPs()
	if len(res.Failed) != 0 {
		t.Fatalf("三家都该同步成功: %+v", res.Failed)
	}
	if res.Counts["cloudflare"] != [2]int{2, 1} || res.Counts["gcore"] != [2]int{2, 1} || res.Counts["aws"] != [2]int{1, 1} {
		t.Errorf("段数不对: %+v", res.Counts)
	}
	if !fake.has("nft -c -f") || !fake.has("nft -f") {
		t.Errorf("应该先校验再应用 nft 事务: %v", fake.calls)
	}
	if blob, err := os.ReadFile(lp.CDNLastUpdateFile); err != nil || strings.TrimSpace(string(blob)) == "" {
		t.Errorf("全成功应写上次同步时间: %v %q", err, blob)
	}
	if blob, err := os.ReadFile(lp.CDNCountsFile); err != nil || !strings.Contains(string(blob), "CF4=") {
		t.Errorf("应写脚本共用的计数文件: %v %q", err, blob)
	}
}

func TestSyncCDNIPsPartialFailure(t *testing.T) {
	lp, fake := setupFwTest(t, "", "")
	// Gcore 集合里有旧数据，同步失败应保留并标记 kept_old。
	fake.out["nft list set inet filter gcore_ipv4"] = "table inet filter {\n\tset gcore_ipv4 {\n\t\telements = { 9.9.9.9 }\n\t}\n}\n"
	stubCDNFetch(t, "gcore")
	res := syncCDNIPs()
	if res.Failed["gcore"] == "" {
		t.Fatalf("Gcore 应该同步失败: %+v", res)
	}
	if _, ok := res.Counts["cloudflare"]; !ok {
		t.Error("Gcore 失败不该连累 Cloudflare")
	}
	if _, ok := res.Counts["aws"]; !ok {
		t.Error("Gcore 失败不该连累 AWS")
	}
	if !res.KeptOld["gcore"] {
		t.Error("Gcore 集合有旧数据应标记 kept_old")
	}
	if _, err := os.Stat(lp.CDNLastUpdateFile); !os.IsNotExist(err) {
		t.Error("部分失败不该更新上次同步时间")
	}
}

// 保存选 CDN 时集合原本是空的：自动同步三家后照样应用限制。
func TestAllowPortIPCDNAutoSync(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	for _, set := range []string{"cf_ipv4", "cf_ipv6", "gcore_ipv4", "gcore_ipv6", "aws_ipv4", "aws_ipv6"} {
		fake.out["nft list set inet filter "+set] = "table inet filter {\n\tset " + set + " {\n\t\telements = { }\n\t}\n}\n"
	}
	stubCDNFetch(t)
	res, err := allowPortIPSync(8443, "tcp", "cdn", nil, nil)
	if err != nil {
		t.Fatalf("自动同步后应该能保存: %v", err)
	}
	if len(res.Counts) != 3 {
		t.Errorf("三家都应同步: %+v", res)
	}
	if !fake.has("nft add rule inet filter script_input ip saddr @cf_ipv4 tcp dport 8443") {
		t.Errorf("应该写 CDN 规则: %v", fake.calls)
	}
}

// 所选厂商同步失败且集合为空：中止、不写规则；其他厂商照样同步。
func TestAllowPortIPCDNSyncFailEmptyAborts(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	for _, set := range []string{"cf_ipv4", "cf_ipv6", "gcore_ipv4", "gcore_ipv6", "aws_ipv4", "aws_ipv6"} {
		fake.out["nft list set inet filter "+set] = "table inet filter {\n\tset " + set + " {\n\t\telements = { }\n\t}\n}\n"
	}
	stubCDNFetch(t, "gcore")
	res, err := allowPortIPSync(8443, "tcp", "cdn", nil, []string{"gcore"})
	if err == nil || !strings.Contains(err.Error(), "Gcore") {
		t.Fatalf("所选厂商同步失败且集合为空应中止: %v", err)
	}
	if res == nil || res.Counts["cloudflare"] == [2]int{} {
		t.Errorf("其他厂商应照样同步: %+v", res)
	}
	if fake.has("nft add rule") {
		t.Errorf("中止时不该写规则: %v", fake.calls)
	}
}

// 所选厂商同步失败但集合有旧数据：用旧数据继续保存。
func TestAllowPortIPCDNSyncFailKeepsOld(t *testing.T) {
	_, fake := setupFwTest(t, "", "")
	fake.out["nft list set inet filter gcore_ipv4"] = "table inet filter {\n\tset gcore_ipv4 {\n\t\telements = { 9.9.9.9 }\n\t}\n}\n"
	fake.out["nft list set inet filter gcore_ipv6"] = "table inet filter {\n\tset gcore_ipv6 {\n\t\telements = { 2001:db8::1 }\n\t}\n}\n"
	stubCDNFetch(t, "gcore")
	res, err := allowPortIPSync(8443, "tcp", "cdn", nil, []string{"gcore"})
	if err != nil {
		t.Fatalf("有旧数据应继续保存: %v", err)
	}
	if !res.KeptOld["gcore"] {
		t.Errorf("应标记保留旧数据: %+v", res)
	}
	if !fake.has("nft add rule inet filter script_input ip saddr @gcore_ipv4 tcp dport 8443") {
		t.Errorf("应该写 Gcore 规则: %v", fake.calls)
	}
}
