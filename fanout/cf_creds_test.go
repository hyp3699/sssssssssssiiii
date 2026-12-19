package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
