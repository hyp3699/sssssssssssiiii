package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Gecko 包长两组独立设置：服务端进配置、客户端进链接 + node-meta。

func TestHy2GeckoPktCreateCustom(t *testing.T) {
	lp, _ := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23456,
		HopMin: 20000, HopMax: 20100, Obfs: "gecko",
		ServerMin: 400, ServerMax: 1100, ClientMin: 350, ClientMax: 1050})
	if err != nil {
		t.Fatalf("建 hy2 失败: %v", err)
	}
	if n.ObfsServerMin != 400 || n.ObfsServerMax != 1100 || n.ObfsClientMin != 350 || n.ObfsClientMax != 1050 {
		t.Fatalf("返回包长不对: %+v", n)
	}
	doc, _ := readNodeDoc("hysteria2-1.json")
	o := obj(firstInbound(doc)["obfs"])
	if num(o["min_packet_size"]) != 400 || num(o["max_packet_size"]) != 1100 {
		t.Fatalf("配置服务端包长不对: %v", o)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	link := string(blob)
	if !strings.Contains(link, "obfs=gecko&obfs-password=") ||
		!strings.Contains(link, "&min_packet_size=350&max_packet_size=1050&mport=23456,20000-20100#") {
		t.Errorf("链接客户端包长/顺序不对: %s", link)
	}
	if m := loadNodeMeta("hysteria2-1.json"); m.Hy2ClientMin != 350 || m.Hy2ClientMax != 1050 {
		t.Errorf("node-meta 客户端包长不对: %+v", m)
	}
	n2, _, err := loadNode("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if n2.ObfsServerMin != 400 || n2.ObfsServerMax != 1100 || n2.ObfsClientMin != 350 || n2.ObfsClientMax != 1050 {
		t.Errorf("读回包长不对: %+v", n2)
	}
}

func TestHy2GeckoPktSetAndInvalid(t *testing.T) {
	lp, _ := setupPanel(t)
	if _, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23456, Obfs: "gecko"}); err != nil {
		t.Fatal(err)
	}
	// 默认值
	n, _, _ := loadNode("hysteria2-1.json")
	if n.ObfsServerMin != 512 || n.ObfsServerMax != 1200 || n.ObfsClientMin != 512 || n.ObfsClientMax != 1200 {
		t.Fatalf("默认包长不对: %+v", n)
	}
	// 改两组
	if _, err := setHy2Obfs("hysteria2-1.json", "gecko", "", hy2PktSizes{300, 1000, 320, 1250}); err != nil {
		t.Fatal(err)
	}
	doc, _ := readNodeDoc("hysteria2-1.json")
	o := obj(firstInbound(doc)["obfs"])
	if num(o["min_packet_size"]) != 300 || num(o["max_packet_size"]) != 1000 {
		t.Fatalf("改后配置包长不对: %v", o)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "&min_packet_size=320&max_packet_size=1250") {
		t.Errorf("改后链接包长不对: %s", blob)
	}
	// 非法范围：拒绝且原值不变
	for _, bad := range []hy2PktSizes{
		{1200, 512, 512, 1200}, // 服务端 min > max
		{512, 2049, 512, 1200}, // max 超 2048
		{512, 0, 512, 1200},    // 只填一半
		{512, 1200, 0, 1200},   // 客户端只填一半
		{-1, 1200, 512, 1200},  // 负数
	} {
		if _, err := setHy2Obfs("hysteria2-1.json", "gecko", "", bad); err == nil {
			t.Errorf("非法包长 %+v 应当报错", bad)
		}
	}
	doc, _ = readNodeDoc("hysteria2-1.json")
	o = obj(firstInbound(doc)["obfs"])
	if num(o["min_packet_size"]) != 300 || num(o["max_packet_size"]) != 1000 {
		t.Errorf("非法提交后配置被改了: %v", o)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "&min_packet_size=320&max_packet_size=1250") {
		t.Errorf("非法提交后链接被改了: %s", blob)
	}
	// salamander 带包长拒绝；正常切 salamander 清除包长参数与 meta
	if _, err := setHy2Obfs("hysteria2-1.json", "salamander", "", hy2PktSizes{512, 1200, 512, 1200}); err == nil {
		t.Error("salamander 带包长应当报错")
	}
	if _, err := setHy2Obfs("hysteria2-1.json", "salamander", "", hy2PktSizes{}); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if strings.Contains(string(blob), "obfs-min") || strings.Contains(string(blob), "obfs-max") ||
		strings.Contains(string(blob), "min_packet_size") || strings.Contains(string(blob), "max_packet_size") {
		t.Errorf("切 salamander 后链接不该有包长: %s", blob)
	}
	if m := loadNodeMeta("hysteria2-1.json"); m.Hy2ClientMin != 0 || m.Hy2ClientMax != 0 {
		t.Errorf("切 salamander 后 meta 客户端包长应清掉: %+v", m)
	}
}

func TestHy2GeckoPktRebuildKeepsClient(t *testing.T) {
	lp, _ := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23456, Obfs: "gecko",
		ServerMin: 400, ServerMax: 1100, ClientMin: 350, ClientMax: 1050})
	if err != nil {
		t.Fatal(err)
	}
	// 换证书/换凭据走的链接重建：客户端包长保留
	if _, err := rebuildNodeLinkFile(n, "hysteria2-1.json"); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "&min_packet_size=350&max_packet_size=1050") {
		t.Errorf("链接重建后客户端包长丢了: %s", blob)
	}
	// 旧链接丢了 obfs 参数：重建按配置 + meta 补回
	urlFile := filepath.Join(lp.URLDir, "hysteria2-1.txt")
	blob, _ = os.ReadFile(urlFile)
	stripped := rewriteHy2ObfsLink(string(blob), "", "", hy2PktSizes{})
	if err := os.WriteFile(urlFile, []byte(stripped), 0644); err != nil {
		t.Fatal(err)
	}
	n3, _, _ := loadNode("hysteria2-1.json")
	if _, err := rebuildNodeLinkFile(n3, "hysteria2-1.json"); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(urlFile)
	if !strings.Contains(string(blob), "obfs=gecko&obfs-password=") ||
		!strings.Contains(string(blob), "&min_packet_size=350&max_packet_size=1050") {
		t.Errorf("旧链接丢参数后重建没补回: %s", blob)
	}
	// 改端口：链接文本替换，包长保留
	if _, err := setNodePort("hysteria2-1.json", 23457); err != nil {
		t.Fatal(err)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "hysteria2-1.txt"))
	if !strings.Contains(string(blob), "&min_packet_size=350&max_packet_size=1050") || !strings.Contains(string(blob), ":23457") {
		t.Errorf("改端口后链接不对: %s", blob)
	}
}

func TestHy2GeckoPktStockLinkReadback(t *testing.T) {
	lp, _ := setupPanel(t)
	if _, err := createNode(nodeCreateSpec{Kind: "hysteria2", Port: 23456, Obfs: "gecko"}); err != nil {
		t.Fatal(err)
	}
	// 存量节点（脚本建的）：没有 node-meta，客户端包长只在链接里
	_ = removeNodeMeta("hysteria2-1.json")
	urlFile := filepath.Join(lp.URLDir, "hysteria2-1.txt")
	blob, _ := os.ReadFile(urlFile)
	blob = []byte(strings.Replace(string(blob), "min_packet_size=512&max_packet_size=1200", "obfs-min=333&obfs-max=1111", 1))
	if err := os.WriteFile(urlFile, blob, 0644); err != nil {
		t.Fatal(err)
	}
	n, _, err := loadNode("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if n.ObfsClientMin != 333 || n.ObfsClientMax != 1111 {
		t.Errorf("存量链接客户端包长读回不对: %+v", n)
	}
	// 面板加载自愈：旧参数名迁移成 Throne 认的新名，数值不变、不重复
	blob, _ = os.ReadFile(urlFile)
	if !strings.Contains(string(blob), "&min_packet_size=333&max_packet_size=1111") ||
		strings.Contains(string(blob), "obfs-min") || strings.Contains(string(blob), "obfs-max") {
		t.Errorf("存量旧链接没迁移成新参数名: %s", blob)
	}
}

func TestHy2GeckoPktCreateInvalid(t *testing.T) {
	setupPanel(t)
	if _, _, err := buildInboundDoc(nodeCreateSpec{Kind: "hysteria2", Obfs: "gecko", ServerMin: 1300, ServerMax: 1200}, 1, 20001); err == nil {
		t.Error("新建 gecko 非法包长应当报错")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Kind: "hysteria2", Obfs: "salamander", ClientMin: 512, ClientMax: 1200}, 1, 20001); err == nil {
		t.Error("新建 salamander 带包长应当报错")
	}
	if _, _, err := buildInboundDoc(nodeCreateSpec{Kind: "tuic", ServerMin: 512, ServerMax: 1200}, 1, 20001); err == nil {
		t.Error("非 Hysteria2 带包长应当报错")
	}
}

func TestHy2GeckoPktParamNameMigration(t *testing.T) {
	old := "hysteria2://pw@1.2.3.4:23456?sni=www.bing.com&alpn=h3&obfs=gecko&obfs-password=abc&obfs-min=286&obfs-max=956&mport=23456,20000-20100#r"
	want := "hysteria2://pw@1.2.3.4:23456?sni=www.bing.com&alpn=h3&obfs=gecko&obfs-password=abc&min_packet_size=286&max_packet_size=956&mport=23456,20000-20100#r"
	if got := migrateHy2PktLinkParams(old); got != want {
		t.Errorf("旧参数名迁移不对:\n got %s\nwant %s", got, want)
	}
	// 新旧都在：旧的去掉，不重复
	both := "hysteria2://pw@1.2.3.4:23456?obfs=gecko&obfs-min=111&min_packet_size=286&obfs-max=222&max_packet_size=956#r"
	got := migrateHy2PktLinkParams(both)
	if strings.Contains(got, "obfs-min") || strings.Count(got, "min_packet_size=") != 1 ||
		!strings.Contains(got, "min_packet_size=286") || !strings.Contains(got, "max_packet_size=956") {
		t.Errorf("新旧并存时迁移不对: %s", got)
	}
	// 非 HY2 行不动
	if migrateHy2PktLinkParams("vless://x@1.2.3.4:443?obfs-min=1#r") != "vless://x@1.2.3.4:443?obfs-min=1#r" {
		t.Error("非 HY2 行不该被改")
	}
	// 换证书 carry：旧名带过去时改成新名
	params := certLinkExtraParams(old)
	joined := strings.Join(params, "&")
	if !strings.Contains(joined, "min_packet_size=286") || !strings.Contains(joined, "max_packet_size=956") ||
		strings.Contains(joined, "obfs-min") || !strings.Contains(joined, "mport=23456,20000-20100") {
		t.Errorf("carry 参数迁移不对: %s", joined)
	}
	// 用户订阅匹配：旧行与新源行 loose key 一致，不会被刷新刷掉
	slOld, slNew := splitShareLink(old), splitShareLink(want)
	if slOld == nil || slNew == nil || looseKey(slOld) != looseKey(slNew) {
		t.Error("新旧参数名 loose key 应一致")
	}
}
