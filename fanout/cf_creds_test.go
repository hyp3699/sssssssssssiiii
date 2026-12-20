package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- 多凭证：增删改名与校验 ----

func TestNamedCredCRUD(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp

	// 正常新增 token 凭证
	p1, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"})
	if err != nil {
		t.Fatalf("新增 token 凭证失败: %v", err)
	}
	if p1.ID == "" || p1.Name != "主站" || p1.Kind != "token" {
		t.Errorf("新增返回的凭证不对: %+v", p1)
	}
	// public() 只给掩码，不能含完整凭证值
	if strings.Contains(p1.Hint, "named-token-1234567890abcdef") {
		t.Errorf("掩码里出现了完整凭证值: %q", p1.Hint)
	}
	if p1.Hint == "" {
		t.Error("掩码不应为空")
	}

	// 正常新增 global 凭证
	p2, err := addNamedCred(&namedCred{Name: "博客", Kind: "global", Email: "a@example.com", Key: "global-key-1234567890abcdef"})
	if err != nil {
		t.Fatalf("新增 global 凭证失败: %v", err)
	}
	if p2.Kind != "global" {
		t.Errorf("global 凭证 kind 不对: %+v", p2)
	}

	// 名字去重
	if _, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "other-token-1234567890abcdef"}); err == nil {
		t.Error("同名凭证应该被拒绝")
	}
	// 名字为空
	if _, err := addNamedCred(&namedCred{Name: "  ", Kind: "token", Token: "other-token-1234567890abcdef"}); err == nil {
		t.Error("空名字应该被拒绝")
	}
	// Token 太短
	if _, err := addNamedCred(&namedCred{Name: "短", Kind: "token", Token: "short"}); err == nil {
		t.Error("不足 20 位的 Token 应该被拒绝")
	}
	// Global Key 太短 / 邮箱不对
	if _, err := addNamedCred(&namedCred{Name: "坏key", Kind: "global", Email: "a@example.com", Key: "short"}); err == nil {
		t.Error("不足 20 位的 Global Key 应该被拒绝")
	}
	if _, err := addNamedCred(&namedCred{Name: "坏邮箱", Kind: "global", Email: "not-an-email", Key: "global-key-1234567890abcdef"}); err == nil {
		t.Error("非法邮箱应该被拒绝")
	}
	// kind 非法
	if _, err := addNamedCred(&namedCred{Name: "坏kind", Kind: "weird", Token: "other-token-1234567890abcdef"}); err == nil {
		t.Error("非法 kind 应该被拒绝")
	}

	// 改名
	if err := renameNamedCred(p1.ID, "主站新"); err != nil {
		t.Fatalf("改名失败: %v", err)
	}
	if c := namedCredByID(p1.ID); c == nil || c.Name != "主站新" {
		t.Errorf("改名后名字不对: %+v", c)
	}
	// 改名撞名
	if err := renameNamedCred(p1.ID, "博客"); err == nil {
		t.Error("改名撞已有名字应该被拒绝")
	}
	// 改名空名字
	if err := renameNamedCred(p1.ID, ""); err == nil {
		t.Error("改名空名字应该被拒绝")
	}

	// 删掉不存在的
	if err := deleteNamedCred("deadbeefdeadbeef"); err == nil {
		t.Error("删除不存在的凭证应该报错")
	}
	// 正常删除
	if err := deleteNamedCred(p2.ID); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	if c := namedCredByID(p2.ID); c != nil {
		t.Error("删除后按 id 应该找不到")
	}
	if got := loadCredStore(); len(got.Creds) != 1 {
		t.Errorf("删除后应剩 1 条，实际 %d 条", len(got.Creds))
	}

	// 落盘文件 0600
	st, err := os.Stat(lp.CFCredsFile)
	if err != nil {
		t.Fatalf("凭证文件不存在: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("凭证文件权限应为 0600，实际 %o", st.Mode().Perm())
	}
}

// ---- 解析优先级：显式 > 域名默认；都没有就报错，不再回落全局 ----

func TestResolveRenewCredsPriority(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	const (
		namedTok = "named-token-1234567890abcdef"
		otherTok = "other-token-1234567890abcdef"
	)

	// 什么都没有 → 报错“先选一个凭证”
	if _, _, _, err := resolveRenewCreds("a.example.com", ""); err == nil || !strings.Contains(err.Error(), "先选一个凭证") {
		t.Errorf("没有任何凭证时应该报“先选一个凭证”，实际 %v", err)
	}

	// 加两个命名凭证
	p1, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: namedTok})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := addNamedCred(&namedCred{Name: "博客", Kind: "token", Token: otherTok})
	if err != nil {
		t.Fatal(err)
	}

	// 显式指定 → 用显式的（哪怕域名默认是另一个）
	if err := setDefaultCred("a.example.com", p1.ID); err != nil {
		t.Fatal(err)
	}
	creds, name, id, err := resolveRenewCreds("a.example.com", p2.ID)
	if err != nil || creds.Token != otherTok || name != "博客" || id != p2.ID {
		t.Errorf("显式指定应优先，实际 creds=%+v name=%q id=%q err=%v", creds, name, id, err)
	}
	// 不指定 → 用域名默认
	creds, name, id, err = resolveRenewCreds("a.example.com", "")
	if err != nil || creds.Token != namedTok || name != "主站" || id != p1.ID {
		t.Errorf("不指定时应用域名默认，实际 creds=%+v name=%q id=%q err=%v", creds, name, id, err)
	}
	// 没默认的域名 → 报错，不再回落任何兜底（哪怕有别的命名凭证）
	if _, _, _, err := resolveRenewCreds("b.example.com", ""); err == nil || !strings.Contains(err.Error(), "先选一个凭证") {
		t.Errorf("没默认的域名应该报“先选一个凭证”，实际 %v", err)
	}
	// 显式指定不存在的 id → 报错
	if _, _, _, err := resolveRenewCreds("a.example.com", "deadbeefdeadbeef"); err == nil {
		t.Error("显式指定不存在的凭证应该报错")
	}
	// 旧的 "global" id 也不再是合法选择
	if _, _, _, err := resolveRenewCreds("a.example.com", "global"); err == nil {
		t.Error("显式指定 global 应该报错（全局凭证已移除）")
	}
}

// ---- 删凭证清空指向它的域名默认 ----

func TestDeleteCredClearsDefault(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred("a.example.com", p.ID); err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred("b.example.com", p.ID); err != nil {
		t.Fatal(err)
	}
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Fatalf("默认没记上: %q", got)
	}
	if err := deleteNamedCred(p.ID); err != nil {
		t.Fatal(err)
	}
	if got := defaultCredID("a.example.com"); got != "" {
		t.Errorf("删凭证后 a.example.com 的默认应清空，实际 %q", got)
	}
	if got := defaultCredID("b.example.com"); got != "" {
		t.Errorf("删凭证后 b.example.com 的默认应清空，实际 %q", got)
	}
}

// ---- 续期用指定凭证（真走 acme.sh），并记为域名默认 ----

func TestRenewUsesNamedCredAndRemembersDefault(t *testing.T) {
	lp, _ := setupPanel(t)
	const namedTok = "named-token-1234567890abcdef"
	domain := "acme.example.com"
	certPEM, keyPEM := makeCAIssuedCert(t, domain, "Test CA")
	dir := writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: namedTok})
	if err != nil {
		t.Fatal(err)
	}

	// 显式用命名凭证续期
	item, logs, credName, err := renewCert(domain, p.ID)
	if err != nil {
		t.Fatalf("续期失败: %v 日志: %s", err, logs)
	}
	if item == nil || item.Domain != domain {
		t.Errorf("续期后证书信息不对: %+v", item)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是新签发的那张")
	}
	// 续期日志写清凭证名字（只写名字）
	if !strings.Contains(logs, "使用凭证「主站」续期") {
		t.Errorf("续期日志应写清凭证名字，实际: %s", logs)
	}
	if strings.Contains(logs, namedTok) {
		t.Errorf("续期日志里出现了完整凭证值: %s", logs)
	}
	if credName != "主站" {
		t.Errorf("返回的凭证名应为「主站」，实际 %q", credName)
	}
	// 假 acme.sh 收到的环境变量应是命名凭证的 token
	envBlob, err := os.ReadFile(filepath.Join(home, "acme-env.log"))
	if err != nil {
		t.Fatalf("读不到 acme-env.log: %v", err)
	}
	if !strings.Contains(string(envBlob), "CF_Token="+namedTok) {
		t.Errorf("acme.sh 应收到命名凭证的 token，实际环境日志: %s", envBlob)
	}
	// 续期成功后记为该域名默认
	if got := defaultCredID(domain); got != p.ID {
		t.Errorf("续期后域名默认应记为命名凭证，实际 %q", got)
	}
	// 下次不指定也走它
	creds, _, id, err := resolveRenewCreds(domain, "")
	if err != nil || creds.Token != namedTok || id != p.ID {
		t.Errorf("下次不指定时应用域名默认，实际 creds=%+v id=%q err=%v", creds, id, err)
	}
}

// ---- 续期不指定凭证时报错，不再回落任何兜底 ----
// （只针对 Cloudflare DNS-01 证书：acme.sh 配置里 Le_Webroot='dns_cf'）

func TestRenewWithoutCredErrors(t *testing.T) {
	lp, _ := setupPanel(t)
	domain := "acme.example.com"
	certPEM, keyPEM := makeCAIssuedCert(t, domain, "Test CA")
	dir := writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, domain, domain+".conf"), []byte("Le_Domain='"+domain+"'\nLe_Webroot='dns_cf'\n"), 0644); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)

	// 没有任何凭证：续期必须报错，且旧证书不能被动
	before, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if _, _, _, err := renewCert(domain, ""); err == nil || !strings.Contains(err.Error(), "先选一个凭证") {
		t.Errorf("没有任何凭证时续期应该报“先选一个凭证”，实际 %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(before) != string(after) {
		t.Error("续期失败时旧证书不能被动")
	}

	// 有命名凭证、但不是该域名的默认：不指定时同样报错（不自动拿第一条）
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	_ = p
	if _, _, _, err := renewCert(domain, ""); err == nil || !strings.Contains(err.Error(), "先选一个凭证") {
		t.Errorf("有命名凭证但无域名默认时续期应该报“先选一个凭证”，实际 %v", err)
	}
	// 显式指定它就能续期
	if _, _, _, err := renewCert(domain, p.ID); err != nil {
		t.Fatalf("显式指定命名凭证续期失败: %v", err)
	}
	after, _ = os.ReadFile(filepath.Join(dir, "fullchain.pem"))
	if string(after) != string(newCert) {
		t.Error("续期后证书文件应该是新签发的那张")
	}
}

// ---- v1.5.24：申请证书时明确用的命名凭证才成为该域名的默认；
// 一次性临时凭证（CredID 为空）不记；别的域名不受影响 ----
func TestRecordIssueDefaultCred(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	// 命名凭证申请 → 记为该域名的默认
	recordIssueDefaultCred(p.ID, "a.example.com")
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Errorf("用命名凭证申请后该域名默认应为 %q，实际 %q", p.ID, got)
	}
	// 别的域名不受影响
	if got := defaultCredID("b.example.com"); got != "" {
		t.Errorf("别的域名默认应仍为空，实际 %q", got)
	}
	// 一次性临时凭证申请 → 不记
	recordIssueDefaultCred("", "c.example.com")
	if got := defaultCredID("c.example.com"); got != "" {
		t.Errorf("一次性凭证申请不应记默认，实际 %q", got)
	}
	// 不存在的凭证 id → 不记，也不影响已有的默认
	recordIssueDefaultCred("0123456789abcdef", "d.example.com")
	if got := defaultCredID("d.example.com"); got != "" {
		t.Errorf("不存在的凭证不应记默认，实际 %q", got)
	}
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Errorf("记默认失败不应影响已有的默认，实际 %q", got)
	}
}

// ---- 续期显式选 "global" id：全局凭证已移除，应该报错 ----

func TestRenewExplicitGlobalIDErrors(t *testing.T) {
	lp, _ := setupPanel(t)
	const namedTok = "named-token-1234567890abcdef"
	domain := "acme.example.com"
	certPEM, keyPEM := makeCAIssuedCert(t, domain, "Test CA")
	writeTestCertDir(t, lp, domain, certPEM, keyPEM)
	home := filepath.Dir(lp.AcmeSh)
	if err := os.MkdirAll(filepath.Join(home, domain), 0755); err != nil {
		t.Fatal(err)
	}
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: namedTok})
	if err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred(domain, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := renewCert(domain, "global"); err == nil {
		t.Error("显式选 global 应该报错（全局凭证已移除）")
	}
	// 域名默认不受影响：不指定仍走它
	creds, _, id, err := resolveRenewCreds(domain, "")
	if err != nil || creds == nil || creds.Token != namedTok || id != p.ID {
		t.Errorf("报错后域名默认应仍在，实际 creds=%+v id=%q err=%v", creds, id, err)
	}
}

// ---- 凭证值不出现在任何返回与日志里 ----

func TestCredSecretNotLeaked(t *testing.T) {
	lp, _ := setupPanel(t)
	_ = lp
	const secret = "named-token-1234567890abcdef"
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: secret})
	if err != nil {
		t.Fatal(err)
	}
	// public() 掩码
	if strings.Contains(p.Hint, secret) {
		t.Errorf("掩码含完整凭证值: %q", p.Hint)
	}
	// scrub：把凭证值从任意文本里脱敏
	scrubbed := scrubNamedCredSecrets("renew 失败：token=" + secret + " 结束")
	if strings.Contains(scrubbed, secret) {
		t.Errorf("scrub 后仍含完整凭证值: %q", scrubbed)
	}
	// safeErrText：错误信息里也不出现
	if got := safeErrText("acme 报错：CF_Token=" + secret); strings.Contains(got, secret) {
		t.Errorf("safeErrText 后仍含完整凭证值: %q", got)
	}
	// 前端列表（loadCredStore 的 public 形态）也不含
	for _, c := range loadCredStore().Creds {
		if strings.Contains(c.public().Hint, secret) {
			t.Errorf("列表掩码含完整凭证值: %q", c.public().Hint)
		}
	}
	// 但落盘文件里当然有完整值（0600 存着才能用）——这里只确认能读回来
	if c := namedCredByID(p.ID); c == nil || c.Token != secret {
		t.Errorf("按 id 取回的凭证值不对: %+v", c)
	}
}

// ---- 全局凭证迁移：token / cf-global.json → 命名凭证，文件删掉，幂等 ----

func TestMigrateGlobalToken(t *testing.T) {
	lp, _ := setupPanel(t)
	const globalTok = "global-token-1234567890abcdef"
	// 模拟旧版：只有 token 文件，没有 cf-creds.json
	if err := os.WriteFile(lp.CFTokenFile, []byte(globalTok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := loadCredStore()
	if len(s.Creds) != 1 {
		t.Fatalf("迁移后应有 1 条命名凭证，实际 %d", len(s.Creds))
	}
	c := s.Creds[0]
	if c.Name != "默认凭证" || c.Kind != "token" || c.Token != globalTok {
		t.Errorf("迁移出的凭证不对: %+v", c)
	}
	if c.ID == "" || c.ID == "global" {
		t.Errorf("迁移出的凭证应有随机 id，实际 %q", c.ID)
	}
	if strings.Contains(c.public().Hint, globalTok) {
		t.Errorf("迁移后掩码含完整凭证值: %q", c.public().Hint)
	}
	if pathExists(lp.CFTokenFile) || pathExists(lp.CFGlobalFile) {
		t.Error("迁移后两个全局文件都应被删掉")
	}
	// 落盘文件 0600，且 global_name 不再写回去
	st, err := os.Stat(lp.CFCredsFile)
	if err != nil {
		t.Fatalf("凭证文件不存在: %v", err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("凭证文件权限应为 0600，实际 %o", st.Mode().Perm())
	}
	blob, _ := os.ReadFile(lp.CFCredsFile)
	if strings.Contains(string(blob), "global_name") {
		t.Errorf("迁移后落盘文件不应再有 global_name: %s", blob)
	}
	// 幂等：再读一次，不重复追加
	if s := loadCredStore(); len(s.Creds) != 1 {
		t.Errorf("再次读取不应重复迁移，实际 %d 条", len(s.Creds))
	}
	// 迁移出的凭证能直接用来续期解析（显式指定）
	if creds, name, _, err := resolveRenewCreds("a.example.com", c.ID); err != nil || creds.Token != globalTok || name != "默认凭证" {
		t.Errorf("迁移出的凭证应能解析，实际 creds=%+v name=%q err=%v", creds, name, err)
	}
}

func TestMigrateGlobalKeyWithName(t *testing.T) {
	lp, _ := setupPanel(t)
	// 模拟旧版：cf-global.json + cf-creds.json 里存了全局显示名
	blob, _ := json.Marshal(map[string]string{"email": "me@example.com", "key": "global-key-1234567890abcdef"})
	if err := os.WriteFile(lp.CFGlobalFile, append(blob, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	old := `{"creds": [], "defaults": {}, "global_name": "主号"}` + "\n"
	if err := os.WriteFile(lp.CFCredsFile, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	s := loadCredStore()
	if len(s.Creds) != 1 {
		t.Fatalf("迁移后应有 1 条命名凭证，实际 %d", len(s.Creds))
	}
	c := s.Creds[0]
	if c.Name != "主号" || c.Kind != "global" || c.Email != "me@example.com" || c.Key != "global-key-1234567890abcdef" {
		t.Errorf("迁移出的凭证不对: %+v", c)
	}
	if pathExists(lp.CFGlobalFile) {
		t.Error("迁移后 cf-global.json 应被删掉")
	}
	// 幂等
	if s := loadCredStore(); len(s.Creds) != 1 {
		t.Errorf("再次读取不应重复迁移，实际 %d 条", len(s.Creds))
	}
}

func TestMigrateGlobalDedupAndNameCollision(t *testing.T) {
	lp, _ := setupPanel(t)
	const tok = "named-token-1234567890abcdef"
	// 同值凭证已存在：只删文件，不重复追加
	if _, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: tok}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lp.CFTokenFile, []byte(tok+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if s := loadCredStore(); len(s.Creds) != 1 {
		t.Errorf("同值已存在时不应重复追加，实际 %d 条", len(s.Creds))
	}
	if pathExists(lp.CFTokenFile) {
		t.Error("同值已存在时全局文件仍应被删掉")
	}

	// 不同值、名字撞了：加“（迁移 …）”后缀，不顶掉已有的
	const tok2 = "other-token-1234567890abcdef"
	if err := os.WriteFile(lp.CFTokenFile, []byte(tok2+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// cf-creds.json 里写一个 global_name 与已有名字相同：先把文件改成带 global_name 的
	raw, _ := os.ReadFile(lp.CFCredsFile)
	var store map[string]any
	_ = json.Unmarshal(raw, &store)
	store["global_name"] = "主站"
	blob, _ := json.Marshal(store)
	if err := os.WriteFile(lp.CFCredsFile, append(blob, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	s := loadCredStore()
	if len(s.Creds) != 2 {
		t.Fatalf("名字撞了也应迁移进来，实际 %d 条", len(s.Creds))
	}
	if s.Creds[1].Name == "主站" || s.Creds[1].Token != tok2 {
		t.Errorf("撞名迁移出的凭证不对: %+v", s.Creds[1])
	}
	if pathExists(lp.CFTokenFile) {
		t.Error("迁移后 token 文件应被删掉")
	}
}

// ---- 编辑凭证：保留原 id 与域名默认绑定、留空保原密文、改类型、重名拒绝 ----

func TestUpdateNamedCred(t *testing.T) {
	_, _ = setupPanel(t)
	const (
		oldTok  = "named-token-1234567890abcdef"
		newTok  = "updated-token-0987654321fedcba"
		globKey = "global-key-1234567890abcdef"
	)
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: oldTok})
	if err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred("a.example.com", p.ID); err != nil {
		t.Fatal(err)
	}

	// 1) 只改名，令牌留空 → 原令牌保留、id 与默认绑定不变
	pub, synced, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站新", Kind: "token"})
	if err != nil {
		t.Fatalf("改名失败: %v", err)
	}
	if synced {
		t.Error("只改名不应同步 acme account.conf")
	}
	if pub.ID != p.ID || pub.Name != "主站新" || pub.Kind != "token" {
		t.Errorf("改名后公开信息不对: %+v", pub)
	}
	if strings.Contains(pub.Hint, oldTok) || pub.Hint == "" {
		t.Errorf("掩码不应含完整令牌且不能为空: %q", pub.Hint)
	}
	if c := namedCredByID(p.ID); c == nil || c.Token != oldTok {
		t.Errorf("令牌留空应保留原令牌: %+v", c)
	}
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Errorf("改名后默认绑定应保留: %q", got)
	}

	// 2) 改名 + 换令牌 → 保留原 id 与默认域名绑定
	pub, synced, err = updateNamedCred(&namedCred{ID: p.ID, Name: "主站二号", Kind: "token", Token: newTok})
	if err != nil {
		t.Fatalf("换令牌失败: %v", err)
	}
	if synced {
		t.Error("没有 account.conf 时不该报同步成功")
	}
	if pub.ID != p.ID || pub.Name != "主站二号" || pub.Kind != "token" {
		t.Errorf("换令牌后公开信息不对: %+v", pub)
	}
	if strings.Contains(pub.Hint, newTok) {
		t.Errorf("掩码不应含完整新令牌: %q", pub.Hint)
	}
	if c := namedCredByID(p.ID); c == nil || c.Token != newTok {
		t.Errorf("换令牌后存储不对: %+v", c)
	}
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Errorf("换令牌后默认绑定应保留: %q", got)
	}
	cr, name, id, err := resolveRenewCreds("a.example.com", "")
	if err != nil || cr.Token != newTok || name != "主站二号" || id != p.ID {
		t.Errorf("默认解析应拿到新令牌与改名后的名字: creds=%+v name=%q id=%q err=%v", cr, name, id, err)
	}

	// 3) 重名拒绝；保持自身名字允许；空名字拒绝；不存在的 id 报错
	if _, err := addNamedCred(&namedCred{Name: "副站", Kind: "token", Token: "other-token-1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "副站", Kind: "token"}); err == nil {
		t.Error("改成已有名字应该被拒绝")
	}
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站二号", Kind: "token"}); err != nil {
		t.Errorf("保持自身名字应允许: %v", err)
	}
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "  ", Kind: "token"}); err == nil {
		t.Error("空名字应该被拒绝")
	}
	if _, _, err := updateNamedCred(&namedCred{ID: "deadbeefdeadbeef", Name: "x", Kind: "token"}); err == nil {
		t.Error("不存在的 id 应该报错")
	}

	// 4) 改类型 token → global：没给邮箱+Key 应拒绝且原凭证不动
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站二号", Kind: "global"}); err == nil {
		t.Error("换类型却没给新凭证值应该被拒绝")
	}
	if c := namedCredByID(p.ID); c == nil || c.Kind != "token" || c.Token != newTok {
		t.Errorf("换类型失败后原凭证不应被改: %+v", c)
	}
	// 给齐邮箱+Key → 成功，id 与默认绑定仍保留，旧 Token 清掉
	pub, _, err = updateNamedCred(&namedCred{ID: p.ID, Name: "主站二号", Kind: "global", Email: "me@example.com", Key: globKey})
	if err != nil {
		t.Fatalf("换到 global 失败: %v", err)
	}
	if pub.Kind != "global" || !strings.Contains(pub.Hint, "me@example.com") || strings.Contains(pub.Hint, globKey) {
		t.Errorf("换到 global 后掩码不对: %+v", pub)
	}
	if c := namedCredByID(p.ID); c == nil || c.Kind != "global" || c.Email != "me@example.com" || c.Key != globKey || c.Token != "" {
		t.Errorf("换到 global 后存储不对: %+v", c)
	}
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Errorf("换类型后默认绑定应保留: %q", got)
	}

	// 5) global 同类型留空保原值；只改邮箱时 Key 保留
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站三号", Kind: "global"}); err != nil {
		t.Fatalf("global 留空保原值失败: %v", err)
	}
	if c := namedCredByID(p.ID); c == nil || c.Email != "me@example.com" || c.Key != globKey {
		t.Errorf("global 留空应保留邮箱和 Key: %+v", c)
	}
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站三号", Kind: "global", Email: "new@example.com"}); err != nil {
		t.Fatalf("只改邮箱失败: %v", err)
	}
	if c := namedCredByID(p.ID); c == nil || c.Email != "new@example.com" || c.Key != globKey {
		t.Errorf("只改邮箱时 Key 应保留: %+v", c)
	}

	// 6) global → token 留空拒绝，给新值成功
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站三号", Kind: "token"}); err == nil {
		t.Error("global 换成 token 却没给 Token 应该被拒绝")
	}
	pub, _, err = updateNamedCred(&namedCred{ID: p.ID, Name: "主站三号", Kind: "token", Token: "switched-token-1234567890abcd"})
	if err != nil {
		t.Fatalf("换回 token 失败: %v", err)
	}
	if pub.Kind != "token" || strings.Contains(pub.Hint, "switched-token-1234567890abcd") {
		t.Errorf("换回 token 后掩码不对: %+v", pub)
	}
	if c := namedCredByID(p.ID); c == nil || c.Kind != "token" || c.Token != "switched-token-1234567890abcd" || c.Email != "" || c.Key != "" {
		t.Errorf("换回 token 后应清掉旧 global 字段: %+v", c)
	}
	if got := defaultCredID("a.example.com"); got != p.ID {
		t.Errorf("多次修改后默认绑定应仍保留: %q", got)
	}
}

// ---- 编辑凭证后清掉该凭证在 cfListCache 里的 3 分钟缓存（新旧键都清） ----

func TestUpdateNamedCredClearsCache(t *testing.T) {
	_, _ = setupPanel(t)
	cfListCacheClearForTest()
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "old-token-1234567890abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	oldCr := namedCredByID(p.ID).toCF()
	cfListCacheStore(oldCr, func(e *cfListCacheEntry) {
		e.zones = []cfZone{{ID: "z1", Name: "example.com"}}
		e.zonesAt = time.Now()
		e.tunnels = []map[string]any{{"id": "t1"}}
		e.tunnelsAt = time.Now()
	})
	if _, ok := cfZonesCacheGet(oldCr); !ok {
		t.Fatal("准备缓存失败")
	}
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站", Kind: "token", Token: "new-token-1234567890abcdef"}); err != nil {
		t.Fatal(err)
	}
	newCr := namedCredByID(p.ID).toCF()
	if _, ok := cfZonesCacheGet(oldCr); ok {
		t.Error("换令牌后旧凭证键下的缓存应清掉")
	}
	if _, ok := cfZonesCacheGet(newCr); ok {
		t.Error("新凭证不应复用旧缓存")
	}
	// 只改名（值没变）也要清缓存
	cfListCacheStore(newCr, func(e *cfListCacheEntry) {
		e.zones = []cfZone{{ID: "z1", Name: "example.com"}}
		e.zonesAt = time.Now()
	})
	if _, ok := cfZonesCacheGet(newCr); !ok {
		t.Fatal("准备缓存失败（第二次）")
	}
	if _, _, err := updateNamedCred(&namedCred{ID: p.ID, Name: "改名", Kind: "token"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfZonesCacheGet(newCr); ok {
		t.Error("只改名也应清该凭证的缓存")
	}
	cfListCacheClearForTest()
}

// ---- 同步本机 acme.sh account.conf 的旧令牌 ----

func TestUpdateNamedCredSyncsAcmeAccountConf(t *testing.T) {
	lp, _ := setupPanel(t)
	conf := filepath.Join(filepath.Dir(lp.AcmeSh), "account.conf")
	if err := os.MkdirAll(filepath.Dir(conf), 0755); err != nil {
		t.Fatal(err)
	}
	const (
		oldTok = "old-token-1234567890abcdef"
		newTok = "new-token-1234567890abcdef"
	)

	// 1) account.conf 存的正是旧令牌 → 换令牌时同步替换，其他行原样保留
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: oldTok})
	if err != nil {
		t.Fatal(err)
	}
	content := "LOG_FILE='/root/.acme.sh/acme.sh.log'\nSAVED_CF_Token='" + oldTok + "'\nSAVED_CF_Account_ID='acc123'\n"
	if err := os.WriteFile(conf, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	_, synced, err := updateNamedCred(&namedCred{ID: p.ID, Name: "主站", Kind: "token", Token: newTok})
	if err != nil {
		t.Fatalf("换令牌失败: %v", err)
	}
	if !synced {
		t.Error("account.conf 是旧令牌时应同步并返回 synced=true")
	}
	blob, _ := os.ReadFile(conf)
	s := string(blob)
	if !strings.Contains(s, "SAVED_CF_Token='"+newTok+"'") || strings.Contains(s, oldTok) {
		t.Errorf("account.conf 里的旧令牌应替换成新令牌: %s", s)
	}
	if !strings.Contains(s, "LOG_FILE='/root/.acme.sh/acme.sh.log'") || !strings.Contains(s, "SAVED_CF_Account_ID='acc123'") {
		t.Errorf("account.conf 其他行不应被改: %s", s)
	}
	if st, err := os.Stat(conf); err != nil || st.Mode().Perm() != 0600 {
		t.Errorf("account.conf 权限应为 0600: %v", st)
	}

	// 2) account.conf 存的是别的令牌 → 不误改，synced=false
	other := "SAVED_CF_Token='someone-elses-token-1234567890'\n"
	if err := os.WriteFile(conf, []byte(other), 0600); err != nil {
		t.Fatal(err)
	}
	const tok3 = "third-token-1234567890abcdef"
	_, synced, err = updateNamedCred(&namedCred{ID: p.ID, Name: "主站", Kind: "token", Token: tok3})
	if err != nil {
		t.Fatalf("换令牌失败: %v", err)
	}
	if synced {
		t.Error("account.conf 不是旧令牌时不应同步")
	}
	blob, _ = os.ReadFile(conf)
	if string(blob) != other {
		t.Errorf("不匹配时不应改 account.conf: %s", blob)
	}

	// 3) 只改名字（值没变）→ synced=false，account.conf 不动
	matched := "SAVED_CF_Token='" + tok3 + "'\n"
	if err := os.WriteFile(conf, []byte(matched), 0600); err != nil {
		t.Fatal(err)
	}
	_, synced, err = updateNamedCred(&namedCred{ID: p.ID, Name: "改名", Kind: "token"})
	if err != nil || synced {
		t.Errorf("只改名不应同步: synced=%v err=%v", synced, err)
	}
	blob, _ = os.ReadFile(conf)
	if string(blob) != matched {
		t.Error("只改名不应改 account.conf")
	}

	// 4) account.conf 不存在 → 凭证照样能改好，synced=false，不报错
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	_, synced, err = updateNamedCred(&namedCred{ID: p.ID, Name: "改名", Kind: "token", Token: "fourth-token-1234567890abcdef"})
	if err != nil || synced {
		t.Errorf("account.conf 不存在不应阻断保存: synced=%v err=%v", synced, err)
	}

	// 5) Global Key：SAVED_CF_Email + SAVED_CF_Key 都匹配旧值时一起替换
	g, err := addNamedCred(&namedCred{Name: "Global号", Kind: "global", Email: "old@example.com", Key: "old-global-key-1234567890abcd"})
	if err != nil {
		t.Fatal(err)
	}
	gConf := "SAVED_CF_Email='old@example.com'\nSAVED_CF_Key='old-global-key-1234567890abcd'\nOTHER='keep'\n"
	if err := os.WriteFile(conf, []byte(gConf), 0600); err != nil {
		t.Fatal(err)
	}
	_, synced, err = updateNamedCred(&namedCred{ID: g.ID, Name: "Global号", Kind: "global", Email: "new@example.com", Key: "new-global-key-1234567890abcd"})
	if err != nil {
		t.Fatalf("改 Global Key 失败: %v", err)
	}
	if !synced {
		t.Error("Global Key 旧值匹配时应同步 account.conf")
	}
	blob, _ = os.ReadFile(conf)
	s = string(blob)
	if !strings.Contains(s, "SAVED_CF_Email='new@example.com'") || !strings.Contains(s, "SAVED_CF_Key='new-global-key-1234567890abcd'") {
		t.Errorf("Global Key 应替换为新值: %s", s)
	}
	if strings.Contains(s, "old@example.com") || strings.Contains(s, "old-global-key-1234567890abcd") || !strings.Contains(s, "OTHER='keep'") {
		t.Errorf("Global Key 旧值应清掉且保留其他行: %s", s)
	}

	// 6) Global：只有 Key 匹配但 Email 不匹配 → 不误改
	half := "SAVED_CF_Email='other@example.com'\nSAVED_CF_Key='new-global-key-1234567890abcd'\n"
	if err := os.WriteFile(conf, []byte(half), 0600); err != nil {
		t.Fatal(err)
	}
	_, synced, err = updateNamedCred(&namedCred{ID: g.ID, Name: "Global号", Kind: "global", Key: "third-global-key-1234567890abcd"})
	if err != nil || synced {
		t.Errorf("Global 只有 Key 匹配不应同步: synced=%v err=%v", synced, err)
	}
	blob, _ = os.ReadFile(conf)
	if string(blob) != half {
		t.Errorf("Global 不匹配时不应改 account.conf: %s", blob)
	}
}

// ---- API：POST /api/cf/creds action=update 返回脱敏凭证与 acme_synced ----

func TestCFCredsAPIUpdate(t *testing.T) {
	lp, _ := setupPanel(t)
	mux := newAdminMux()
	const (
		oldTok = "api-old-token-1234567890abcd"
		newTok = "api-new-token-1234567890abcd"
	)
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: oldTok})
	if err != nil {
		t.Fatal(err)
	}
	if err := setDefaultCred("a.example.com", p.ID); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(filepath.Dir(lp.AcmeSh), "account.conf")
	if err := os.MkdirAll(filepath.Dir(conf), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("SAVED_CF_Token='"+oldTok+"'\n"), 0600); err != nil {
		t.Fatal(err)
	}

	body := fmt.Sprintf(`{"action":"update","id":%q,"name":"主站改","kind":"token","token":%q}`, p.ID, newTok)
	_, out := callAPI(t, mux, http.MethodPost, "/api/cf/creds", body)
	if out["error"] != nil {
		t.Fatalf("update 应成功: %+v", out)
	}
	if out["acme_synced"] != true {
		t.Errorf("acme_synced 应为 true: %+v", out)
	}
	cred, _ := out["cred"].(map[string]any)
	if cred["id"] != p.ID || cred["name"] != "主站改" || cred["kind"] != "token" {
		t.Errorf("返回的公开凭证不对: %+v", cred)
	}
	if hint, _ := cred["hint"].(string); hint == "" || strings.Contains(hint, newTok) {
		t.Errorf("返回的 hint 应是掩码且不含完整令牌: %q", hint)
	}
	for _, k := range []string{"token", "key", "email"} {
		if _, ok := cred[k]; ok {
			t.Errorf("返回的公开凭证不应含字段 %q: %+v", k, cred)
		}
	}
	// GET 列表同样不回传完整令牌，默认绑定仍在
	_, got := callAPI(t, mux, http.MethodGet, "/api/cf/creds", "")
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), newTok) || strings.Contains(string(raw), oldTok) {
		t.Errorf("GET /api/cf/creds 不应回传完整令牌: %s", raw)
	}
	defs, _ := got["defaults"].(map[string]any)
	if defs["a.example.com"] != p.ID {
		t.Errorf("默认绑定应保留: %+v", defs)
	}

	// 留空令牌只改名 → 原令牌保留，acme_synced=false
	body = fmt.Sprintf(`{"action":"update","id":%q,"name":"主站再改","kind":"token"}`, p.ID)
	_, out = callAPI(t, mux, http.MethodPost, "/api/cf/creds", body)
	if out["error"] != nil {
		t.Fatalf("留空令牌 update 应成功: %+v", out)
	}
	if out["acme_synced"] == true {
		t.Error("只改名不应 acme_synced=true")
	}
	if c := namedCredByID(p.ID); c == nil || c.Token != newTok || c.Name != "主站再改" {
		t.Errorf("留空应保持原令牌: %+v", c)
	}

	// action=rename 兼容保留
	body = fmt.Sprintf(`{"action":"rename","id":%q,"name":"兼容改名"}`, p.ID)
	_, out = callAPI(t, mux, http.MethodPost, "/api/cf/creds", body)
	if out["error"] != nil {
		t.Fatalf("rename 兼容应成功: %+v", out)
	}
	if c := namedCredByID(p.ID); c == nil || c.Name != "兼容改名" || c.Token != newTok {
		t.Errorf("rename 后名字或令牌不对: %+v", c)
	}
}

// ---- 申请证书用命名凭证 cred_id → 记为该域名的默认凭证（续期默认跟着走） ----

func TestIssueCertWithNamedCredRecordsDefault(t *testing.T) {
	setupCF(t)
	lp := panelPaths()
	const domain = "example.com"
	newCert, newKey := makeCAIssuedCert(t, domain, "Test CA")
	writeFakeAcme(t, lp, newCert, newKey)
	p, err := addNamedCred(&namedCred{Name: "主站", Kind: "token", Token: "named-token-1234567890abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	if got := defaultCredID(domain); got != "" {
		t.Fatalf("申请前不应已有默认凭证: %q", got)
	}
	item, logs, err := issueCert(namedCredByID(p.ID).toCF(), certIssueSpec{Zone: domain, Mode: "root", cfOnce: cfOnce{CredID: p.ID}})
	if err != nil {
		t.Fatalf("用命名凭证申请证书失败: %v\n日志: %s", err, logs)
	}
	if item == nil || item.Domain != domain {
		t.Errorf("申请后证书信息不对: %+v", item)
	}
	if got := defaultCredID(domain); got != p.ID {
		t.Errorf("用命名凭证 cred_id 申请后应记为该域名默认 %q，实际 %q", p.ID, got)
	}
	// 下次不指定凭证续期解析默认能直接拿到这个凭证
	creds, name, id, err := resolveRenewCreds(domain, "")
	if err != nil || creds.Token != "named-token-1234567890abcdef" || name != "主站" || id != p.ID {
		t.Errorf("默认解析不对: creds=%+v name=%q id=%q err=%v", creds, name, id, err)
	}
}
