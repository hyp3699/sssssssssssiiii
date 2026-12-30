package main

import (
	"strings"
	"testing"
)

// 2026-12-30 huang 实测：443 特定 IP + 四川地区 + 或模式（两个都满足
// 关），直连四川 IP 打不开面板。根源在防火墙预筛：或模式下 TCP 只放
// 「特定 IP ∪ 三家 CDN 段 ∪ 地区集合 accept」，地区集合被 flush/内容
// 过期时 accept 永不命中，省内非名单 IP 在到达 nginx OR 判定前被
// 默认 drop，且对账只查集合存在不查元素、修不回来。修复：或模式
// 防火墙整端口放行到 nginx 层统一判（http gate + stream 判定 +
// 豁免路径），集合空时对账重填。

func TestOrModeNginxFirewallPassesToNginxLayer(t *testing.T) {
	_, _ = setupPortProvTest(t)
	installSampleDB(t)
	// 单设特定 IP（无地区）：旧预筛口径不变。
	if err := setPortCustomIPsState(8443, []string{"1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	specs := nginxCustomFirewallSpecs(8443, []string{"1.2.3.4"})
	joined := strings.Join(specs, "\n")
	if !strings.Contains(joined, "ip saddr 1.2.3.4 tcp dport 8443") ||
		!strings.Contains(joined, "@cf_ipv4") {
		t.Fatalf("单设特定 IP 应保持特定 IP ∪ CDN 段预筛: %v", specs)
	}
	// 双设或模式（nginx 判定）：整端口放行到 nginx 层统一判。
	if err := setPortProvinceStateMode(8443, []string{"广东"}, "nginx"); err != nil {
		t.Fatal(err)
	}
	if !orActiveProto(8443, "tcp") {
		t.Fatal("双设应为或模式 tcp")
	}
	specs = nginxCustomFirewallSpecs(8443, []string{"1.2.3.4"})
	if len(specs) != 1 || specs[0] != "tcp dport 8443" {
		t.Fatalf("或模式防火墙应整端口放行到 nginx 层，实际 %v", specs)
	}
	// 关掉地区只剩特定 IP：收紧回预筛口径。
	if err := setPortProvinceStateMode(8443, nil, ""); err != nil {
		t.Fatal(err)
	}
	specs = nginxCustomFirewallSpecs(8443, []string{"1.2.3.4"})
	if len(specs) == 1 && specs[0] == "tcp dport 8443" {
		t.Fatalf("关地区后不应再整端口放行: %v", specs)
	}
}

func TestEnsureProvSetsNftRefillsEmptySets(t *testing.T) {
	_, fake := setupPortProvTest(t)
	installSampleDB(t)
	scripts, restore := captureNftApply(t, fake)
	defer restore()
	if err := setPortProvinceStateMode(8443, []string{"广东"}, "nginx"); err != nil {
		t.Fatal(err)
	}
	// 集合存在但元素为空（被 flush）：不能跳过，必须重填。
	for _, set := range []string{provSetName(false, 8443), provSetName(true, 8443)} {
		fake.out["nft list set inet filter "+set] =
			"table inet filter {\n\tset " + set + " {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n}\n"
	}
	if err := ensureProvSetsNft(8443, false); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*scripts, "\n")
	if !strings.Contains(joined, "add element inet filter "+provSetName(false, 8443)) {
		t.Fatalf("空集合应重填元素，脚本:\n%s", joined)
	}
	// 集合有元素时不强制刷新仍跳过（不反复 flush 几万个 CIDR）。
	for _, set := range []string{provSetName(false, 8443), provSetName(true, 8443)} {
		fake.out["nft list set inet filter "+set] =
			"table inet filter {\n\tset " + set + " {\n\t\telements = { 127.0.0.0/8 }\n\t}\n}\n"
	}
	n := len(*scripts)
	if err := ensureProvSetsNft(8443, false); err != nil {
		t.Fatal(err)
	}
	if len(*scripts) != n {
		t.Fatalf("集合有元素时不应重填，脚本 %v", (*scripts)[n:])
	}
}
