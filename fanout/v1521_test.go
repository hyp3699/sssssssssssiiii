package main

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.5.21：Snell 链接的 psk 是标准 base64（含 +、/、=），直接拼进 URI userinfo
// 会打断解析——Throne 把第一个 / 之前当成 host，既找不到 server_port 也找
// 不到 psk，导入失败（用户 2026-12-05 21:57 截图）。
// 修法：链接里的 psk 改用 base64url。
// v1.5.23 补充：只改链接不够——sing-box 把 psk 当原样字符串做密钥，
// 配置里还是标准 base64 时两边不一致，全连不上（cipher 认证失败）。
// 所以配置里的 psk 也改成 base64url，与链接保持同一个字符串。

// 用户截图里的 psk（标准 base64，32 字节，含 /、+、=）。
const snellReportedPSK = "CrtgWWFXtnvMK/SkDNzg4s/YykTI+hgskV/Ubvcqiqc="
const snellReportedPSKURL = "CrtgWWFXtnvMK_SkDNzg4s_YykTI-hgskV_Ubvcqiqc"

func TestSnellLinkPSKBase64URL(t *testing.T) {
	got := snellLinkPSK(snellReportedPSK)
	if got != snellReportedPSKURL {
		t.Fatalf("snellLinkPSK(%q)=%q，期望 %q", snellReportedPSK, got, snellReportedPSKURL)
	}
	if strings.ContainsAny(got, "+/=") {
		t.Fatalf("转出来的 psk 仍含 URI 保留字符: %q", got)
	}
	rawStd, _ := base64.StdEncoding.DecodeString(snellReportedPSK)
	rawURL, err := base64.RawURLEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("base64url psk 解不出来: %v", err)
	}
	if len(rawStd) != 32 || len(rawURL) != 32 || string(rawStd) != string(rawURL) {
		t.Fatalf("往返解码不一致：标准 %d 字节，base64url %d 字节", len(rawStd), len(rawURL))
	}
	// 已经是 base64url 的值原样返回；解不出来的陌生值也原样返回。
	if snellLinkPSK(snellReportedPSKURL) != snellReportedPSKURL {
		t.Error("已是 base64url 的 psk 应该原样返回")
	}
	if snellLinkPSK("!!!not-base64!!!") != "!!!not-base64!!!" {
		t.Error("解不出来的 psk 应该原样返回")
	}
}

// buildSnellLinkForTest 用用户截图里的 psk 建一条 Snell 链接。
func buildSnellLinkForTest(t *testing.T, psk string) string {
	t.Helper()
	doc, user, err := buildInboundDoc(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default"}, 1, 35423)
	if err != nil {
		t.Fatalf("建 Snell 入站失败: %v", err)
	}
	ib := firstInbound(doc)
	ib["psk"] = psk
	user.Password = psk
	n := describeNode("snell-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("Snell 链接应为 1 条，实际 %d 条: %v", len(links), links)
	}
	return links[0]
}

func TestSnellLinkParses(t *testing.T) {
	setupPanel(t)
	link := buildSnellLinkForTest(t, snellReportedPSK)
	if !strings.Contains(link, "snell://"+snellReportedPSKURL+"@") {
		t.Fatalf("链接里的 psk 应该是 base64url 形式，实际链接: %s", link)
	}
	u, err := url.Parse(link)
	if err != nil {
		t.Fatalf("修后链接解析失败: %v", err)
	}
	if u.Hostname() != "203.0.113.9" {
		t.Fatalf("解析后 host 不对: %q", u.Hostname())
	}
	if u.Port() == "" {
		t.Fatalf("解析后没有端口: %s", link)
	}
	raw, err := base64.RawURLEncoding.DecodeString(u.User.Username())
	if err != nil || len(raw) != 32 {
		t.Fatalf("userinfo 解不出 32 字节 psk: %q err=%v", u.User.Username(), err)
	}
	want, _ := base64.StdEncoding.DecodeString(snellReportedPSK)
	if string(raw) != string(want) {
		t.Fatal("链接里的 psk 解出来与服务端配置里的 32 字节密钥不一致")
	}
}

func TestSnellOldLinkMisparses(t *testing.T) {
	// 回归护栏：旧格式（标准 base64 psk 直接拼进 URI）确实解析失败，
	// 与用户 Throne 截图的报错一致（缺 server_port、psk 为必填项）。
	old := fmt.Sprintf("snell://%s@192.255.175.7:35423?version=6&mode=default#%%F0%%9F%%87%%BA%%F0%%9F%%87%%B8snell", snellReportedPSK)
	u, err := url.Parse(old)
	if err != nil {
		t.Fatalf("旧链接解析居然报错: %v", err)
	}
	if u.Port() != "" {
		t.Fatalf("旧链接本应解析不出端口，实际 port=%q", u.Port())
	}
	if u.User != nil {
		t.Fatalf("旧链接本应解析不出 userinfo，实际 user=%v", u.User)
	}
	if u.Hostname() != "CrtgWWFXtnvMK" {
		t.Fatalf("旧链接 host 应为被 / 截断的第一段，实际 %q", u.Hostname())
	}
}

func TestFixSnellPSKInLink(t *testing.T) {
	old := fmt.Sprintf("snell://%s@192.255.175.7:35423?version=6&mode=default#%%F0%%9F%%87%%BA%%F0%%9F%%87%%B8snell", snellReportedPSK)
	fixed := fixSnellPSKInLink(old)
	if !strings.Contains(fixed, "snell://"+snellReportedPSKURL+"@") {
		t.Fatalf("旧链接没修成 base64url: %s", fixed)
	}
	if u, err := url.Parse(fixed); err != nil || u.Port() != "35423" {
		t.Fatalf("修后链接解析仍有问题: %v port=%q", err, u.Port())
	}
	// 已修好的链接不再动。
	if fixSnellPSKInLink(fixed) != fixed {
		t.Error("已是 base64url 的链接应该原样返回")
	}
	// 非 Snell 链接不动。
	other := "vless://11111111-2222-3333-4444-555555555555@203.0.113.9:443?security=tls#x"
	if fixSnellPSKInLink(other) != other {
		t.Error("非 Snell 链接不应该被动")
	}
	// psk 解不出来的 Snell 链接不动。
	bad := "snell://not-a-psk!!!@203.0.113.9:1234?version=6&mode=default#x"
	if fixSnellPSKInLink(bad) != bad {
		t.Error("psk 解不出来的链接应该原样返回")
	}
	// 没有 @ 的残缺链接不动。
	if fixSnellPSKInLink("snell://garbage-no-at-sign") != "snell://garbage-no-at-sign" {
		t.Error("没有 @ 的链接应该原样返回")
	}
}

func TestRewriteCredSnellRotation(t *testing.T) {
	oldPSK := snellReportedPSK
	newRaw := make([]byte, 32)
	for i := range newRaw {
		newRaw[i] = byte(0xA0 + i)
	}
	newPSK := base64.StdEncoding.EncodeToString(newRaw)
	newPSKURL := base64.RawURLEncoding.EncodeToString(newRaw)
	if strings.ContainsAny(newPSK, "+/=") == false {
		t.Fatal("测试用的新 psk 应该含 URI 保留字符，否则测不到转换")
	}
	// 旧格式链接（标准 base64）轮换后写 base64url。
	oldLine := fmt.Sprintf("snell://%s@203.0.113.9:35423?version=6&mode=default#x", oldPSK)
	out := rewriteCredInText(oldLine+"\n", oldPSK, newPSK, map[string]any{})
	if !strings.Contains(out, "snell://"+newPSKURL+"@") {
		t.Fatalf("旧格式链接轮换后应写 base64url 新 psk，实际: %s", out)
	}
	// 已是新格式的链接轮换后同样写 base64url。
	newLine := fmt.Sprintf("snell://%s@203.0.113.9:35423?version=6&mode=default#x", snellReportedPSKURL)
	out = rewriteCredInText(newLine+"\n", oldPSK, newPSK, map[string]any{})
	if !strings.Contains(out, "snell://"+newPSKURL+"@") {
		t.Fatalf("新格式链接轮换后应写 base64url 新 psk，实际: %s", out)
	}
	if u, err := url.Parse(strings.TrimSpace(strings.Split(out, "\n")[0])); err != nil || u.Port() != "35423" {
		t.Fatalf("轮换后的链接解析失败: %v", err)
	}
}

// TestSnellOldLinkHealedOnLoad：已建 Snell 入站的旧格式链接，
// 面板加载节点列表时自动修成 base64url，订阅文件跟着重建。
func TestSnellOldLinkHealedOnLoad(t *testing.T) {
	lp, _ := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Protocol: "snell", Transport: "native", Security: "default"})
	if err != nil {
		t.Fatalf("建 Snell 入站失败: %v", err)
	}
	linkFile := filepath.Join(lp.URLDir, n.File[:len(n.File)-len(".json")]+".txt")
	blob, err := os.ReadFile(linkFile)
	if err != nil {
		t.Fatalf("读链接文件失败: %v", err)
	}
	// 新建时已是 base64url；模拟老版本：把 userinfo 还原成标准 base64。
	newLine := strings.TrimSpace(string(blob))
	u, err := url.Parse(newLine)
	if err != nil {
		t.Fatalf("新建的 Snell 链接解析失败: %v", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(u.User.Username())
	oldPSK := base64.StdEncoding.EncodeToString(raw)
	oldLine := strings.Replace(newLine, u.User.Username(), oldPSK, 1)
	if oldLine == newLine {
		t.Fatal("测试用的旧 psk 应该含 URI 保留字符，否则模拟不出旧格式")
	}
	if err := os.WriteFile(linkFile, []byte(oldLine+"\n"), 0644); err != nil {
		t.Fatalf("写旧格式链接失败: %v", err)
	}
	// 面板加载节点列表（走 fillNodeRuntime 自愈）。
	if _, _, err := loadNode(n.File); err != nil {
		t.Fatalf("loadNode 失败: %v", err)
	}
	fixed, err := os.ReadFile(linkFile)
	if err != nil {
		t.Fatalf("重读链接文件失败: %v", err)
	}
	fixedLine := strings.TrimSpace(string(fixed))
	if fixedLine != newLine {
		t.Fatalf("旧链接没修成新格式：\n旧: %s\n修后: %s\n期望: %s", oldLine, fixedLine, newLine)
	}
	if u2, err := url.Parse(fixedLine); err != nil || u2.Port() == "" {
		t.Fatalf("修后链接仍解析失败: %v", err)
	}
	// 订阅文件也跟着重建：解开 sub.txt，应含修好的链接、不含旧链接。
	sub, err := os.ReadFile(lp.SubFile)
	if err != nil {
		t.Fatalf("读订阅文件失败: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(sub))
	if err != nil {
		t.Fatalf("订阅文件解不出来: %v", err)
	}
	if !strings.Contains(string(decoded), fixedLine) {
		t.Fatalf("订阅里没有修好的 Snell 链接: %s", decoded)
	}
	if strings.Contains(string(decoded), oldPSK+"@") {
		t.Fatalf("订阅里还有旧格式的 Snell 链接: %s", decoded)
	}
}
