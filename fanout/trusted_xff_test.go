package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rulesKernelMarkers = newKernelMarkers + " trusted_source_rules"

// 内核能力门控：trusted_source_rules 标记在才 trustedRulesReady；
// v1.10.0 起已把 trustedRulesReady 加进 kernelMissingMarkers（新内核
// 已编完发布、固定哈希已更新），缺此标记的同版本旧内核会被更新检查
// 提示重装。
func TestTrustedRulesKernelProbe(t *testing.T) {
	lp, _ := setupPanel(t)
	v1728VisionEnc(t, true)
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	if trustedRulesReady() {
		t.Fatal("单头内核（无 trusted_source_rules 标记）不应 trustedRulesReady")
	}
	if !kernelMissingMarkers() {
		t.Fatal("单头内核缺 trusted_source_rules 标记，kernelMissingMarkers 应为 true")
	}
	writeFakeKernel(t, lp, strings.Fields(rulesKernelMarkers)...)
	if !trustedRulesReady() || !trustedSourceReady() {
		t.Fatal("带 trusted_source_rules 标记的内核应 trustedRulesReady + trustedSourceReady")
	}
	if kernelMissingMarkers() {
		t.Fatal("标记齐全（含 trusted_source_rules）kernelMissingMarkers 应为 false")
	}
	// 旧内核（只有 bandwidth-limiter）+ 规则标记：trustedRulesReady 只看标记，
	// 但其余标记仍缺，kernelMissingMarkers 仍为 true。
	writeFakeKernel(t, lp, "bandwidth-limiter")
	if !kernelMissingMarkers() {
		t.Fatal("旧内核 kernelMissingMarkers 应为 true")
	}
	writeFakeKernel(t, lp, "bandwidth-limiter", "trusted_source_rules")
	if trustedRulesReady() != true {
		t.Fatal("仅规则标记时 trustedRulesReady 应为 true（探针只看标记）")
	}
	if !kernelMissingMarkers() {
		t.Fatal("只补 trusted_source_rules 仍缺其余标记，kernelMissingMarkers 应仍为 true")
	}
	_ = os.Remove(lp.Bin)
	if trustedRulesReady() {
		t.Fatal("内核文件不存在时 trustedRulesReady 应为 false")
	}
}

// 三家规则组装：CF/AWS/Gcore 头、段、strip_port/fallback_xff；
// 回环只进 CF 规则（隧道节点），AWS/Gcore 规则绝不带回环；AWS/Gcore
// 段为空时不写空 peers 规则；直连节点不写规则（旧单头 CF 字段保留）；
// 单头内核（无 trusted_source_rules 标记）不下发规则。
func TestNodeTrustedRulesAssembly(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, strings.Fields(rulesKernelMarkers)...)
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	cdn := &node{Kind: "vless-ws", Transport: "ws", CDNDomains: []string{"cdn.example.com"}}
	direct := &node{Kind: "vless-ws", Transport: "ws"}
	tunnel := &node{Kind: "vless-ws", Transport: "ws", Links: []string{"vless://x@h:443#🌐Tunnel-vless-ws"}}
	tunnelCDN := &node{Kind: "vless-ws", Transport: "ws", CDNDomains: []string{"cdn.example.com"},
		Links: []string{"vless://x@h:443#🌐Tunnel-vless-ws"}}
	quick := &node{Kind: "vless-ws", Transport: "ws", Quick: true}

	cfJoined := strings.Join(cloudflareTrustedPeers(), ",")
	awsJoined := strings.Join(currentAWSEdgeCIDRs(), ",")
	gcoreJoined := strings.Join(currentGcoreEdgeCIDRs(), ",")
	if awsJoined != "52.84.0.0/15,2600:9000::/28" || gcoreJoined != "92.223.84.0/24,2a03:90c0:62::72/128" {
		t.Fatalf("段文件不对: aws=%s gcore=%s", awsJoined, gcoreJoined)
	}

	plan := nodeTrustedSourcePlan(cdn)
	if plan.legacy || strings.Join(plan.peers, ",") != cfJoined {
		t.Fatalf("CDN 节点旧单头 CF 字段应保留（CF 段、无回环）: %+v", plan)
	}
	if len(plan.rules) != 3 {
		t.Fatalf("CDN 节点应下发三家规则，实际 %d: %+v", len(plan.rules), plan.rules)
	}
	cf, aws, gcore := plan.rules[0], plan.rules[1], plan.rules[2]
	if cf.Header != "CF-Connecting-IP" || strings.Join(cf.Peers, ",") != cfJoined ||
		cf.StripPort || cf.FallbackXFF {
		t.Errorf("CF 规则不对: %+v", cf)
	}
	if aws.Header != "CloudFront-Viewer-Address" || strings.Join(aws.Peers, ",") != awsJoined ||
		!aws.StripPort || !aws.FallbackXFF {
		t.Errorf("AWS 规则不对: %+v", aws)
	}
	if gcore.Header != "X-Forwarded-For" || strings.Join(gcore.Peers, ",") != gcoreJoined ||
		gcore.StripPort || !gcore.FallbackXFF {
		t.Errorf("Gcore 默认规则应只信 X-Forwarded-For: %+v", gcore)
	}
	// 显式打开退路时才改回 X-Real-IP。
	t.Setenv("FANOUT_GCORE_TRUST_X_REAL_IP", "1")
	if p := nodeTrustedSourcePlan(cdn); len(p.rules) != 3 || p.rules[2].Header != "X-Real-IP" {
		t.Errorf("Gcore 开关打开后应改回 X-Real-IP 优先: %+v", p.rules)
	}
	t.Setenv("FANOUT_GCORE_TRUST_X_REAL_IP", "")

	// 隧道节点（含 Quick）：回环只进 CF 规则，AWS/Gcore 规则绝不带回环。
	for name, n := range map[string]*node{"固定隧道": tunnel, "CDN+隧道": tunnelCDN, "专用Quick": quick} {
		plan = nodeTrustedSourcePlan(n)
		if len(plan.rules) != 3 {
			t.Fatalf("%s 应下发三家规则: %+v", name, plan.rules)
		}
		cf, aws, gcore = plan.rules[0], plan.rules[1], plan.rules[2]
		if strings.Join(cf.Peers, ",") != cfJoined+",127.0.0.1/32,::1/128" {
			t.Errorf("%s CF 规则应带 CF 段 + 回环: %v", name, cf.Peers)
		}
		for _, p := range append(append([]string{}, aws.Peers...), gcore.Peers...) {
			if p == "127.0.0.1/32" || p == "::1/128" {
				t.Errorf("%s AWS/Gcore 规则不应带回环: aws=%v gcore=%v", name, aws.Peers, gcore.Peers)
			}
		}
	}

	// 直连节点（没开任何依赖真实 IP 的限制）：只发旧单头 CF 字段，不写规则
	// （也不把三家段表塞进每个配置）。
	plan = nodeTrustedSourcePlan(direct)
	if len(plan.rules) != 0 || strings.Join(plan.peers, ",") != cfJoined {
		t.Errorf("直连节点不应下发规则: %+v", plan)
	}

	// v1.10.0 真机反馈：直连（未被识别为 CDN）但开了依赖真实客户端 IP 的
	// 限制（地区白名单 / 节点设备 IP 上限 / 用户设备 IP 上限）→ 照样下发
	// 三家规则（不带回环：回环只属于确有隧道回源的节点）。
	directLim := &node{Kind: "vless-ws", Transport: "ws", File: "direct-lim.json"}
	setLimits := func(fn func(st *userLimitStore)) {
		t.Helper()
		st := loadUserLimits()
		fn(st)
		if err := saveUserLimits(st); err != nil {
			t.Fatal(err)
		}
	}
	checkDirectRules := func(name string) {
		t.Helper()
		p := nodeTrustedSourcePlan(directLim)
		if len(p.rules) != 3 {
			t.Fatalf("%s：直连开了限制应下发三家规则: %+v", name, p.rules)
		}
		if strings.Join(p.rules[0].Peers, ",") != cfJoined {
			t.Errorf("%s：直连规则 CF peers 不应带回环: %v", name, p.rules[0].Peers)
		}
		if p.rules[1].Header != "CloudFront-Viewer-Address" || !p.rules[1].StripPort || !p.rules[1].FallbackXFF ||
			p.rules[2].Header != "X-Forwarded-For" || p.rules[2].StripPort || !p.rules[2].FallbackXFF {
			t.Errorf("%s：AWS/Gcore 规则不对: %+v", name, p.rules)
		}
		for _, r := range p.rules {
			for _, peer := range r.Peers {
				if peer == "127.0.0.1/32" || peer == "::1/128" {
					t.Errorf("%s：直连规则不应带回环: %+v", name, r)
				}
			}
		}
	}
	setLimits(func(st *userLimitStore) { st.NodeProvinces[directLim.File] = []string{"广东"} })
	checkDirectRules("节点地区白名单")
	setLimits(func(st *userLimitStore) { delete(st.NodeProvinces, directLim.File) })
	if p := nodeTrustedSourcePlan(directLim); len(p.rules) != 0 {
		t.Errorf("清掉限制后直连应恢复不写规则: %+v", p)
	}
	setLimits(func(st *userLimitStore) { st.Nodes[directLim.File] = 2 })
	checkDirectRules("节点设备 IP 上限")
	setLimits(func(st *userLimitStore) { delete(st.Nodes, directLim.File) })
	setLimits(func(st *userLimitStore) { st.Users["alice"] = &userLimitEntry{IPLimit: 2} })
	checkDirectRules("用户设备 IP 上限")
	setLimits(func(st *userLimitStore) { delete(st.Users, "alice") })
	if p := nodeTrustedSourcePlan(directLim); len(p.rules) != 0 {
		t.Errorf("清掉用户 IP 上限后直连应恢复不写规则: %+v", p)
	}

	// 段为空（没同步过 / 文件坏了）时不写空 peers 规则：只留 CF 规则。
	if err := os.Remove(cdnRangeFilePath("aws")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cdnRangeFilePath("gcore")); err != nil {
		t.Fatal(err)
	}
	plan = nodeTrustedSourcePlan(cdn)
	if len(plan.rules) != 1 || plan.rules[0].Header != "CF-Connecting-IP" {
		t.Fatalf("AWS/Gcore 段为空时应只写 CF 规则: %+v", plan.rules)
	}
	for _, r := range plan.rules {
		if len(r.Peers) == 0 {
			t.Errorf("规则 peers 不能为空: %+v", r)
		}
	}
	// 只有一家段有也照写。
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	plan = nodeTrustedSourcePlan(cdn)
	if len(plan.rules) != 2 || plan.rules[1].Header != "CloudFront-Viewer-Address" {
		t.Fatalf("只有 AWS 段时应写 CF + AWS 规则: %+v", plan.rules)
	}
	if strings.Join(plan.rules[1].Peers, ",") != "52.84.0.0/15,2600:9000::/28" {
		t.Errorf("AWS 规则 peers 不对: %v", plan.rules[1].Peers)
	}

	// 单头内核（当前线上内核，无 trusted_source_rules）：绝不下发规则。
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	if plan = nodeTrustedSourcePlan(cdn); len(plan.rules) != 0 || strings.Join(plan.peers, ",") != cfJoined {
		t.Errorf("单头内核不应下发规则字段: %+v", plan)
	}
	if plan = nodeTrustedSourcePlan(tunnel); len(plan.rules) != 0 {
		t.Errorf("单头内核隧道也不应下发规则字段: %+v", plan)
	}
	// 中间版 / 旧内核形态不变。
	writeFakeKernel(t, lp, strings.Fields(midKernelMarkers)...)
	for _, n := range []*node{cdn, tunnel, quick} {
		if plan = nodeTrustedSourcePlan(n); !plan.legacy || len(plan.peers) != 0 || len(plan.rules) != 0 {
			t.Errorf("中间版应退旧布尔: %+v", plan)
		}
	}
	if plan = nodeTrustedSourcePlan(direct); plan.legacy || len(plan.peers) != 0 || len(plan.rules) != 0 {
		t.Errorf("中间版直连不应下发任何还原字段: %+v", plan)
	}
	writeFakeKernel(t, lp, "bandwidth-limiter")
	if plan = nodeTrustedSourcePlan(cdn); plan.legacy || len(plan.peers) != 0 || len(plan.rules) != 0 {
		t.Errorf("旧内核不应下发任何还原字段: %+v", plan)
	}
}

// applyTrustedSource 写 / 摘 trusted_source_rules：只在 plan.rules 非空
// 且入站带得了字段（transport 类 / naive 顶层）时写；不支持字段的入站
// 与传输摘掉；幂等；手改的规则（空 peers / 多余键 / 非面板口径）被改回；
// 降级回单头内核时规则字段被摘干净。
func TestApplyTrustedSourceRules(t *testing.T) {
	cfRule := trustedSourceRule{Header: "CF-Connecting-IP", Peers: []string{"173.245.48.0/20"}}
	awsRule := trustedSourceRule{Header: "CloudFront-Viewer-Address", Peers: []string{"52.84.0.0/15"}, StripPort: true, FallbackXFF: true}
	gcoreRule := trustedSourceRule{Header: "X-Real-IP", Peers: []string{"92.223.84.0/24"}, FallbackXFF: true}
	plan := trustedSourcePlan{
		peers: []string{"173.245.48.0/20"},
		rules: []trustedSourceRule{cfRule, awsRule, gcoreRule},
	}
	doc := map[string]any{"inbounds": []any{
		map[string]any{"type": "vless", "tag": "a",
			"transport": map[string]any{"type": "ws", "path": "/x"}},
		map[string]any{"type": "naive", "tag": "b"},
		map[string]any{"type": "vless", "tag": "c", "trusted_source_rules": []any{}},
		map[string]any{"type": "vless", "tag": "d",
			"transport": map[string]any{"type": "quic", "trusted_source_rules": []any{
				map[string]any{"header": "CF-Connecting-IP", "peers": []any{"0.0.0.0/0"}},
			}}},
		map[string]any{"type": "trojan", "tag": "e",
			"transport": map[string]any{"type": "grpc",
				"trusted_source_rules": []any{
					map[string]any{"header": "CF-Connecting-IP", "peers": []any{"0.0.0.0/0"}, "bogus": true},
				}}},
	}}
	if !applyTrustedSource(doc, plan, true) {
		t.Fatal("应有改动")
	}
	ibs := inboundsOf(doc)
	tr := obj(ibs[0]["transport"])
	if !trustedRulesEqual(tr["trusted_source_rules"], plan.rules) {
		t.Errorf("ws transport 应带三家规则: %v", tr["trusted_source_rules"])
	}
	if tr["trusted_source_header"] != "CF-Connecting-IP" {
		t.Errorf("旧单头 CF 字段应保留: %v", tr)
	}
	if !trustedRulesEqual(ibs[1]["trusted_source_rules"], plan.rules) {
		t.Errorf("naive 入站顶层应带三家规则: %v", ibs[1]["trusted_source_rules"])
	}
	for _, i := range []int{2, 3} {
		if _, ok := ibs[i]["trusted_source_rules"]; ok {
			t.Errorf("带不了字段的入站 %d 顶层手改规则应摘掉: %v", i, ibs[i])
		}
	}
	if _, ok := obj(ibs[3]["transport"])["trusted_source_rules"]; ok {
		t.Errorf("quic transport 手改规则应摘掉: %v", obj(ibs[3]["transport"]))
	}
	if !trustedRulesEqual(obj(ibs[4]["transport"])["trusted_source_rules"], plan.rules) {
		t.Errorf("grpc transport 手改规则（0.0.0.0/0 + 多余键）应改回面板口径: %v", obj(ibs[4]["transport"]))
	}
	blob, _ := json.Marshal(doc)
	for _, want := range []string{`"trusted_source_rules"`, `"header":"CloudFront-Viewer-Address"`, `"strip_port":true`, `"fallback_xff":true`} {
		if !strings.Contains(string(blob), want) {
			t.Errorf("文档 JSON 缺 %s: %s", want, blob)
		}
	}
	if applyTrustedSource(doc, plan, true) {
		t.Error("幂等：第二次不应再改")
	}

	// 降级回单头内核（plan.rules 为空）：规则字段摘干净，旧单头字段留着。
	if !applyTrustedSource(doc, trustedSourcePlan{peers: plan.peers}, true) {
		t.Fatal("摘规则应有改动")
	}
	blob, _ = json.Marshal(doc)
	if strings.Contains(string(blob), "trusted_source_rules") {
		t.Errorf("plan.rules 为空时应摘掉规则字段: %s", blob)
	}
	if !strings.Contains(string(blob), `"trusted_source_header":"CF-Connecting-IP"`) {
		t.Errorf("旧单头字段应保留: %s", blob)
	}
	if applyTrustedSource(doc, trustedSourcePlan{peers: plan.peers}, true) {
		t.Error("幂等：摘完后不应再改")
	}

	// 手改空 peers 规则被改回（不会让内核启动报错）。
	tr["trusted_source_rules"] = []any{map[string]any{"header": "CF-Connecting-IP", "peers": []any{}}}
	if !applyTrustedSource(doc, plan, true) {
		t.Fatal("空 peers 手改规则应被改回")
	}
	if !trustedRulesEqual(obj(inboundsOf(doc)[0]["transport"])["trusted_source_rules"], plan.rules) {
		t.Error("空 peers 规则未被改回面板口径")
	}

	// 只有规则没有单头字段的 plan：规则照写，单头字段摘掉。
	doc2 := map[string]any{"inbounds": []any{
		map[string]any{"type": "vless", "tag": "a",
			"transport": map[string]any{"type": "ws", "trusted_source_header": "CF-Connecting-IP",
				"trusted_source_peers": []any{"173.245.48.0/20"}}},
	}}
	if !applyTrustedSource(doc2, trustedSourcePlan{rules: []trustedSourceRule{cfRule}}, true) {
		t.Fatal("应写入规则并摘旧单头字段")
	}
	tr2 := obj(inboundsOf(doc2)[0]["transport"])
	if _, ok := tr2["trusted_source_header"]; ok {
		t.Errorf("plan.peers 为空时旧单头字段应摘掉: %v", tr2)
	}
	if !trustedRulesEqual(tr2["trusted_source_rules"], []trustedSourceRule{cfRule}) {
		t.Errorf("规则应写入: %v", tr2)
	}

	// legacy 旧布尔下规则字段也必须摘干净（旧内核不认 unknown field）。
	doc3 := map[string]any{"inbounds": []any{
		map[string]any{"type": "vless", "tag": "a",
			"transport": map[string]any{"type": "ws", "trusted_source_rules": trustedRulesAny(plan.rules)}},
	}}
	if !applyTrustedSource(doc3, trustedSourcePlan{legacy: true}, true) {
		t.Fatal("退 legacy 应有改动")
	}
	blob, _ = json.Marshal(doc3)
	if strings.Contains(string(blob), "trusted_source_rules") || !strings.Contains(string(blob), `"trusted_x_forwarded_for":true`) {
		t.Errorf("legacy 应只留旧布尔: %s", blob)
	}
}

// 对账集成：规则内核下 CDN/隧道节点补三家规则、直连不写规则、降级回
// 单头内核摘规则、重新升级回规则；段文件为空时不写空 peers 规则。
func TestSyncTrustedSourceRulesReconcile(t *testing.T) {
	lp, _ := setupPanel(t)
	writeFakeKernel(t, lp, strings.Fields(rulesKernelMarkers)...)
	if err := saveCDNVendorRanges("aws", []string{"52.84.0.0/15"}, []string{"2600:9000::/28"}); err != nil {
		t.Fatal(err)
	}
	if err := saveCDNVendorRanges("gcore", []string{"92.223.84.0/24"}, []string{"2a03:90c0:62::72/128"}); err != nil {
		t.Fatal(err)
	}
	wsNode := func(tag string) string {
		return `{"inbounds":[{"type":"vless","tag":"` + tag + `","listen":"::","listen_port":23456,` +
			`"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"}],` +
			`"transport":{"type":"ws","path":"/alicepath"}}]}`
	}
	writeTestNode(t, lp, "vless-ws-1.json", wsNode("vless-ws-1"))
	writeTestNode(t, lp, "vless-ws-2.json", wsNode("vless-ws-2"))
	writeTestNode(t, lp, "vless-ws-3.json", wsNode("vless-ws-3"))
	// 1 = CDN，2 = 直连，3 = 固定隧道（备注 Tunnel-）。
	cdnLink := "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=/alicepath#%F0%9F%8C%90_vless-ws_cdn\n"
	directLink := "vless://11111111-2222-3333-4444-555555555555@example.com:23456#vless-ws-2\n"
	tunnelLink := "vless://11111111-2222-3333-4444-555555555555@h:443#🌐Tunnel-vless-ws-3\n"
	for name, link := range map[string]string{
		"vless-ws-1.txt": cdnLink, "vless-ws-2.txt": directLink, "vless-ws-3.txt": tunnelLink,
	} {
		if err := os.WriteFile(filepath.Join(lp.URLDir, name), []byte(link), 0644); err != nil {
			t.Fatal(err)
		}
	}
	readDoc := func(file string) map[string]any {
		t.Helper()
		doc, err := readNodeDoc(file)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	rulesOf := func(file string) []map[string]any {
		t.Helper()
		doc := readDoc(file)
		var out []map[string]any
		for _, ib := range inboundsOf(doc) {
			if tr := obj(ib["transport"]); tr != nil {
				if list, ok := tr["trusted_source_rules"].([]any); ok {
					for _, item := range list {
						if m := obj(item); m != nil {
							out = append(out, m)
						}
					}
				}
			}
		}
		return out
	}

	syncTrustedSource()

	cdnRules := rulesOf("vless-ws-1.json")
	if len(cdnRules) != 3 {
		t.Fatalf("CDN 节点应对账出三家规则: %v", cdnRules)
	}
	if cdnRules[0]["header"] != "CF-Connecting-IP" || cdnRules[1]["header"] != "CloudFront-Viewer-Address" ||
		cdnRules[2]["header"] != "X-Forwarded-For" {
		t.Errorf("CDN 规则顺序/头名不对: %v", cdnRules)
	}
	if boolVal(cdnRules[1]["strip_port"]) != true || boolVal(cdnRules[1]["fallback_xff"]) != true ||
		boolVal(cdnRules[2]["strip_port"]) != false || boolVal(cdnRules[2]["fallback_xff"]) != true {
		t.Errorf("CDN 规则 strip_port/fallback_xff 不对: %v", cdnRules)
	}
	if strings.Contains(strings.Join(strList(cdnRules[0]["peers"]), ","), "127.0.0.1") {
		t.Errorf("CDN（非隧道）CF 规则不应带回环: %v", cdnRules[0]["peers"])
	}
	cdnDoc := readDoc("vless-ws-1.json")
	blob, _ := json.Marshal(cdnDoc)
	if !strings.Contains(string(blob), `"trusted_source_header":"CF-Connecting-IP"`) ||
		strings.Contains(string(blob), "trusted_x_forwarded_for") {
		t.Errorf("CDN 旧单头 CF 字段应保留、旧布尔不出现: %s", blob)
	}

	// 直连节点：有旧单头 CF 字段，但没有任何规则字段。
	directBlob, _ := json.Marshal(readDoc("vless-ws-2.json"))
	if strings.Contains(string(directBlob), "trusted_source_rules") {
		t.Errorf("直连节点不应写规则: %s", directBlob)
	}
	if !strings.Contains(string(directBlob), `"trusted_source_header":"CF-Connecting-IP"`) {
		t.Errorf("直连节点旧单头 CF 字段应保留: %s", directBlob)
	}

	// 隧道节点：回环只在 CF 规则里。
	tunnelRules := rulesOf("vless-ws-3.json")
	if len(tunnelRules) != 3 {
		t.Fatalf("隧道节点应对账出三家规则: %v", tunnelRules)
	}
	if !strings.Contains(strings.Join(strList(tunnelRules[0]["peers"]), ","), "127.0.0.1/32") ||
		!strings.Contains(strings.Join(strList(tunnelRules[0]["peers"]), ","), "::1/128") {
		t.Errorf("隧道节点 CF 规则应带回环: %v", tunnelRules[0]["peers"])
	}
	for _, r := range tunnelRules[1:] {
		for _, p := range strList(r["peers"]) {
			if p == "127.0.0.1/32" || p == "::1/128" {
				t.Errorf("隧道节点 AWS/Gcore 规则不应带回环: %v", r)
			}
		}
	}

	// 幂等：字段已就位再对账不写盘（文件内容不变）。
	before, _ := os.ReadFile(filepath.Join(lp.ConfDir, "vless-ws-1.json"))
	syncTrustedSource()
	after, _ := os.ReadFile(filepath.Join(lp.ConfDir, "vless-ws-1.json"))
	if string(before) != string(after) {
		t.Errorf("规则已就位时对账不应改动配置:\n before=%s\n after=%s", before, after)
	}

	// 直连节点（vless-ws-2）开了限制（地区白名单）：对账补三家规则（不带回环）；
	// 清掉限制后再对账摘干净（v1.10.0 真机反馈：手动套 AWS/Gcore 域名没被
	// 识别为 CDN，限制按边缘 IP 判）。
	st := loadUserLimits()
	st.NodeProvinces["vless-ws-2.json"] = []string{"广东"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	syncTrustedSource()
	directLimRules := rulesOf("vless-ws-2.json")
	if len(directLimRules) != 3 {
		t.Fatalf("直连节点开了地区限制应对账出三家规则: %v", directLimRules)
	}
	if strings.Contains(strings.Join(strList(directLimRules[0]["peers"]), ","), "127.0.0.1") {
		t.Errorf("直连节点规则 CF 不应带回环: %v", directLimRules[0]["peers"])
	}
	if directLimRules[1]["header"] != "CloudFront-Viewer-Address" || directLimRules[2]["header"] != "X-Forwarded-For" {
		t.Errorf("直连节点规则头名不对: %v", directLimRules)
	}
	st = loadUserLimits()
	delete(st.NodeProvinces, "vless-ws-2.json")
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	syncTrustedSource()
	if got := rulesOf("vless-ws-2.json"); len(got) != 0 {
		t.Errorf("清掉地区限制后直连节点应摘掉规则: %v", got)
	}

	// 降级回单头内核（无 trusted_source_rules）：规则字段摘干净，旧单头留着。
	writeFakeKernel(t, lp, strings.Fields(newKernelMarkers)...)
	syncTrustedSource()
	blob, _ = json.Marshal(readDoc("vless-ws-1.json"))
	if strings.Contains(string(blob), "trusted_source_rules") {
		t.Errorf("降级回单头内核应摘掉规则字段: %s", blob)
	}
	if !strings.Contains(string(blob), `"trusted_source_header":"CF-Connecting-IP"`) {
		t.Errorf("降级回单头内核应保留旧单头字段: %s", blob)
	}

	// 升级回规则内核、但 AWS/Gcore 段文件没了：只写 CF 规则，不写空 peers。
	writeFakeKernel(t, lp, strings.Fields(rulesKernelMarkers)...)
	if err := os.Remove(cdnRangeFilePath("aws")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cdnRangeFilePath("gcore")); err != nil {
		t.Fatal(err)
	}
	syncTrustedSource()
	if got := rulesOf("vless-ws-1.json"); len(got) != 1 || got[0]["header"] != "CF-Connecting-IP" {
		t.Errorf("AWS/Gcore 段为空时应只写 CF 规则: %v", got)
	}
	for _, r := range rulesOf("vless-ws-1.json") {
		if len(strList(r["peers"])) == 0 {
			t.Errorf("不能写空 peers 规则: %v", r)
		}
	}
}
