package main

// v1.5.37：代码审查（v1.5.2..v1.5.36）修复的回归测试。

import (
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	tunA = "11111111-1111-1111-1111-111111111111"
	tunB = "22222222-2222-2222-2222-222222222222"
)

// 凭证按参数传：并发的两个请求各用各的账号，不会串用。
func TestV1537ConcurrentCredsDoNotLeak(t *testing.T) {
	_, _ = setupCF(t)
	p1, err := addNamedCred(&namedCred{Name: "甲", Kind: "token", Token: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01"})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := addNamedCred(&namedCred{Name: "乙", Kind: "token", Token: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb02"})
	if err != nil {
		t.Fatal(err)
	}
	inA := make(chan struct{})
	release := make(chan struct{})
	var wg sync.WaitGroup
	var seenA, seenB *cfCreds
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = withCFOnce(cfOnce{CredID: p1.ID}, func(cr *cfCreds) error {
			close(inA)
			<-release // 甲的操作还没结束时，乙的请求进来
			seenA = cr
			return nil
		})
	}()
	go func() {
		defer wg.Done()
		<-inA
		// 乙用一次性凭证，不应等甲结束，也不应影响甲
		_ = withCFOnce(cfOnce{CFToken: strings.Repeat("c", 40)}, func(cr *cfCreds) error {
			seenB = cr
			return nil
		})
		close(release)
	}()
	wg.Wait()
	if seenA == nil || seenA.Token != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01" {
		t.Errorf("甲应一直用自己的凭证，实际 %+v", seenA)
	}
	if seenB == nil || seenB.Token != strings.Repeat("c", 40) {
		t.Errorf("乙应用一次性凭证，实际 %+v", seenB)
	}
	// 没指定凭证时用按名字排序的第一条
	var def *cfCreds
	_ = withCFOnce(cfOnce{}, func(cr *cfCreds) error { def = cr; return nil })
	if def == nil || def.Token != firstNamedCred().Token {
		t.Errorf("没指定凭证应用第一条命名凭证，实际 %+v", def)
	}
	_ = p2
}

// 一次性凭证值不出现在返回的错误里。
func TestV1537OnceCredScrubbedFromError(t *testing.T) {
	setupPanel(t)
	tok := strings.Repeat("z", 40)
	err := withCFOnce(cfOnce{CFToken: tok}, func(cr *cfCreds) error {
		return fmt.Errorf("bad token %s", cr.Token)
	})
	if err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("错误里不应带一次性凭证：%v", err)
	}
}

func fullOriginRules(n int) []any {
	var rules []any
	for i := 0; i < n; i++ {
		d := fmt.Sprintf("n%d.example.com", i)
		rules = append(rules, map[string]any{
			"id":          fmt.Sprintf("rule-%d", i),
			"description": "Auto_Script:VLESS_WSTLS_CDN_" + d,
			"expression":  `(http.host eq "` + d + `")`,
		})
	}
	return rules
}

// 回源规则满 10 条：新建直接报错，不删别人的规则，也不动 DNS/SSL。
func TestV1537OriginRuleLimit(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.origin = fullOriginRules(10)
	mock.sslMode = "flexible"
	out := callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "new", "port": 8443, "ssl": "full"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "回源规则已达上限（10 条），请先删除再添加") {
		t.Fatalf("满了应报上限错误，实际 %v", out["error"])
	}
	if len(mock.origin) != 10 || str(obj(mock.origin[0])["id"]) != "rule-0" {
		t.Errorf("不应删掉任何规则，实际 %v", mock.origin)
	}
	if len(mock.dns) != 0 {
		t.Errorf("满了不应改 DNS，实际 %v", mock.dns)
	}
	if mock.sslMode != "flexible" {
		t.Errorf("满了不应改 SSL，实际 %s", mock.sslMode)
	}
	// 同域名已有规则：替换，不占新位置
	out = callCFManage(t, handleCFManageOriginAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "prefix": "n3", "port": 9999})
	if out["error"] != nil {
		t.Fatalf("替换同域名规则应成功，实际 %v", out["error"])
	}
	if len(mock.origin) != 10 {
		t.Errorf("替换后仍应是 10 条，实际 %d", len(mock.origin))
	}
	// cfPutOriginRules 本身也拒绝超过上限
	cr := firstNamedCred()
	if err := cfPutOriginRules(cr, "zone-example", fullOriginRules(11)); err == nil {
		t.Error("超过 10 条应报错")
	}
	if err := cfSetOriginPort(cr, "zone-example", "brand.example.com", 8080); err == nil {
		t.Error("满了 cfSetOriginPort 应报错")
	}
	if len(mock.origin) != 10 {
		t.Errorf("报错后规则数不应变，实际 %d", len(mock.origin))
	}
}

// 开 CDN 时回源规则满了：直接失败，不写 DNS、不删别的节点的规则。
func TestV1537EnableCDNOriginFull(t *testing.T) {
	mock, _ := setupCF(t)
	lp, _ := setupPanel(t)
	cr := setupNamedCredForCF(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	mock.origin = fullOriginRules(10)
	domain, _, err := enableCDN(cr, "vless-ws-1.json", "example.com", "cdn")
	if err == nil || !strings.Contains(err.Error(), "回源规则已达上限") {
		t.Fatalf("满了应报上限错误，实际 %v", err)
	}
	if domain != "" {
		t.Errorf("失败时不应返回域名，实际 %s", domain)
	}
	if len(mock.dns) != 0 || len(mock.origin) != 10 {
		t.Errorf("满了不应改 DNS 或规则，DNS=%v 规则数=%d", mock.dns, len(mock.origin))
	}
}

// 删回源规则：列表过期（序号对应的已经不是前端看到的那条）时不删。
func TestV1537OriginDeleteVerifiesDomain(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	// 面板建的 DNS 指向本机公网 IP（P2：只有这种记录才会被顺带删掉），
	// 测试里把本机 IP 定死成 mock 里的 1.2.3.4。
	setPublicIPOverride("1.2.3.4")
	t.Cleanup(func() { setPublicIPOverride("") })
	mock.origin = fullOriginRules(3)
	mock.dns = []map[string]any{{"id": "r1", "type": "A", "name": "n0.example.com", "content": "1.2.3.4"}}
	out := callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "n1.example.com"})
	if out["error"] == nil || !strings.Contains(out["error"].(string), "规则已变化") {
		t.Fatalf("域名对不上应拒绝，实际 %v", out)
	}
	if len(mock.origin) != 3 || len(mock.dns) != 1 {
		t.Errorf("拒绝时规则和 DNS 都不应动，规则=%d DNS=%v", len(mock.origin), mock.dns)
	}
	// 规则 id 对不上也拒绝
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "n0.example.com", "rule_id": "rule-9"})
	if out["error"] == nil {
		t.Fatal("规则 id 对不上应拒绝")
	}
	// 没带域名拒绝
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0})
	if out["error"] == nil {
		t.Fatal("没带域名应拒绝")
	}
	// 对得上才删
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 0, "domain": "N0.example.com", "rule_id": "rule-0"})
	if out["error"] != nil {
		t.Fatalf("对得上应删除成功，实际 %v", out["error"])
	}
	if len(mock.origin) != 2 || len(mock.dns) != 0 {
		t.Errorf("应删掉规则与 DNS，规则=%d DNS=%v", len(mock.origin), mock.dns)
	}
	// 序号越界
	out = callCFManage(t, handleCFManageOriginDelete, map[string]any{
		"cred_id": credID, "zone": "example.com", "index": 9, "domain": "n1.example.com"})
	if out["error"] == nil {
		t.Fatal("序号越界应报错")
	}
}

// 删一条路由：同域名还有别的 path 路由时 DNS 留着。
func TestV1537RouteDeleteKeepsSharedDNS(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.ingress = []any{
		map[string]any{"hostname": "a.example.com", "path": "/ws", "service": "http://127.0.0.1:8080"},
		map[string]any{"hostname": "a.example.com", "path": "/xh", "service": "http://127.0.0.1:8081"},
		map[string]any{"service": "http_status:404"},
	}
	mock.dns = []map[string]any{{"id": "a-rec", "type": "CNAME", "name": "a.example.com", "content": tunA + ".cfargotunnel.com"}}
	out := callCFManage(t, handleCFManageTunnelRouteDelete, map[string]any{
		"cred_id": credID, "tunnel_id": tunA, "hostname": "a.example.com", "path": "/ws"})
	if out["error"] != nil {
		t.Fatalf("删路由应成功，实际 %v", out["error"])
	}
	if len(mock.dns) != 1 {
		t.Fatalf("同域名还有 /xh 路由，DNS 不应删，实际 %v", mock.dns)
	}
	out = callCFManage(t, handleCFManageTunnelRouteDelete, map[string]any{
		"cred_id": credID, "tunnel_id": tunA, "hostname": "a.example.com", "path": "/xh"})
	if out["error"] != nil {
		t.Fatalf("删路由应成功，实际 %v", out["error"])
	}
	if len(mock.dns) != 0 {
		t.Errorf("最后一条路由删掉后 DNS 应删，实际 %v", mock.dns)
	}
}

// 新路由插到同域名更泛的规则前面（cloudflared path 是不锚定的正则）。
func TestV1537TunnelRouteInsertOrder(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	mock.ingress = []any{
		map[string]any{"hostname": "b.example.com", "path": "/", "service": "http://127.0.0.1:7000"},
		map[string]any{"hostname": "a.example.com", "path": "/", "service": "http://127.0.0.1:8080"},
		map[string]any{"service": "http_status:404"},
	}
	out := callCFManage(t, handleCFManageTunnelRoute, map[string]any{
		"cred_id": credID, "tunnel_id": tunA, "hostname": "a.example.com", "path": "/ws", "port": 9090})
	if out["error"] != nil {
		t.Fatalf("加路由应成功，实际 %v", out["error"])
	}
	var order []string
	for _, e := range mock.ingress {
		o := obj(e)
		order = append(order, str(o["hostname"])+str(o["path"]))
	}
	want := []string{"b.example.com/", "a.example.com/ws", "a.example.com/", ""}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("新路由应插在 a.example.com/ 前面，实际 %v", order)
	}
	// 没有更泛的规则时追加在末尾（404 前）
	got := insertIngressRule([]any{map[string]any{"hostname": "a.example.com", "path": "/ws"}},
		map[string]any{"hostname": "a.example.com", "path": "/"})
	if str(obj(got[1])["path"]) != "/" {
		t.Errorf("更泛的新路由应追加在后面，实际 %v", got)
	}
	// "/ws" 也会吃掉 "/ws2"
	got = insertIngressRule([]any{map[string]any{"hostname": "a.example.com", "path": "/ws"}},
		map[string]any{"hostname": "a.example.com", "path": "/ws2"})
	if str(obj(got[0])["path"]) != "/ws2" {
		t.Errorf("/ws2 应插在 /ws 前面，实际 %v", got)
	}
}

// TXT / CNAME 的记录名允许下划线（_dmarc、_acme-challenge）。
func TestV1537UnderscoreRecordNames(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	out := callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_type": "TXT", "record_name": "_dmarc", "content": "v=DMARC1; p=none"})
	if out["error"] != nil {
		t.Fatalf("_dmarc TXT 应能添加，实际 %v", out["error"])
	}
	out = callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_type": "CNAME", "record_name": "_acme-challenge.www", "content": "x._acme.example.net"})
	if out["error"] != nil {
		t.Fatalf("_acme-challenge CNAME 应能添加，实际 %v", out["error"])
	}
	if len(mock.dns) != 2 {
		t.Errorf("应写入 2 条记录，实际 %v", mock.dns)
	}
	// A 记录仍按普通域名校验
	out = callCFManage(t, handleCFManageDNSAdd, map[string]any{
		"cred_id": credID, "zone": "example.com", "record_type": "A", "record_name": "_bad", "content": "203.0.113.9"})
	if out["error"] == nil {
		t.Error("A 记录名带下划线应拒绝")
	}
	if !validDNSName("s1._domainkey.example.com") || validDNSName("a/b.example.com") || validDNSName("_.") {
		t.Error("validDNSName 判断不对")
	}
}

// TunnelID / RecordID 必须是 CF 的 id 格式，防止拼出别的 API 路径。
func TestV1537CFIDValidation(t *testing.T) {
	_, _ = setupCF(t)
	credID := setupManageCred(t)
	for _, bad := range []string{"../zones", "abc?x=1", "tun-1", strings.Repeat("g", 32)} {
		out := callCFManage(t, handleCFManageTunnelIngress, map[string]any{"cred_id": credID, "tunnel_id": bad})
		if out["error"] == nil || !strings.Contains(out["error"].(string), "Tunnel id 无效") {
			t.Errorf("tunnel_id %q 应拒绝，实际 %v", bad, out["error"])
		}
		out = callCFManage(t, handleCFManageDNSDelete, map[string]any{"cred_id": credID, "zone": "example.com", "record_id": bad})
		if out["error"] == nil || !strings.Contains(out["error"].(string), "记录 id 无效") {
			t.Errorf("record_id %q 应拒绝，实际 %v", bad, out["error"])
		}
	}
	if !validCFID("0123456789abcdef0123456789abcdef") || !validCFID(tunA) {
		t.Error("合法 id 应通过")
	}
}

// 删本机 cloudflared 正在用的隧道：先拒绝，确认（force）后才删。
func TestV1537DeleteLocalTunnelRefused(t *testing.T) {
	mock, _ := setupCF(t)
	credID := setupManageCred(t)
	lp := panelPaths()
	tok := base64.StdEncoding.EncodeToString([]byte(`{"a":"acc-1","t":"` + tunA + `","s":"c2VjcmV0"}`))
	if err := os.MkdirAll(lp.ConfDir, 0755); err != nil {
		t.Fatal(err)
	}
	doc := `{"inbounds":[{"type":"cloudflared","tag":"cloudflared-in","token":"` + tok + `"}]}`
	if err := os.WriteFile(filepath.Join(lp.ConfDir, "cloudflared.json"), []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	if got := localTunnelID(); got != tunA {
		t.Fatalf("应从 token 解出本机隧道 id，实际 %q", got)
	}
	mock.tunnels = []map[string]any{
		{"id": tunA, "name": "本机", "status": "healthy"},
		{"id": tunB, "name": "别的", "status": "down"},
	}
	out := callCFManage(t, handleCFManageTunnelDelete, map[string]any{"cred_id": credID, "tunnel_id": tunA})
	if out["error"] == nil || !strings.Contains(out["error"].(string), errTunnelInUseLocal) {
		t.Fatalf("删本机在用的隧道应先拒绝，实际 %v", out["error"])
	}
	if len(mock.tunnels) != 2 {
		t.Fatal("拒绝时不应删隧道")
	}
	// 别的隧道照常删
	out = callCFManage(t, handleCFManageTunnelDelete, map[string]any{"cred_id": credID, "tunnel_id": tunB})
	if out["error"] != nil {
		t.Fatalf("删别的隧道应成功，实际 %v", out["error"])
	}
	// 确认后删
	out = callCFManage(t, handleCFManageTunnelDelete, map[string]any{"cred_id": credID, "tunnel_id": tunA, "force": true})
	if out["error"] != nil {
		t.Fatalf("确认后应能删，实际 %v", out["error"])
	}
	if len(mock.tunnels) != 0 {
		t.Errorf("确认后本机隧道应已删除，实际 %v", mock.tunnels)
	}
}

// 「检查更新」只读：不装依赖、不写源、不 apt-get update，直接读仓库索引。
func TestV1537CheckNginxUpdateNoSideEffects(t *testing.T) {
	lp, fake := setupPanel(t)
	srcPath, keyPath, _, osPath := nginxTestLayout(t, lp, fake)
	_ = os.Remove(srcPath) // 源还没配
	_ = os.Remove(keyPath)
	if err := os.WriteFile(osPath, []byte("ID=debian\nVERSION_CODENAME=bookworm\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fake.out["dpkg --print-architecture"] = "amd64\n"
	fake.out["nginx -v"] = "nginx version: nginx/1.22.1\n"
	var gotPath string
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte("Package: nginx\nVersion: 1.27.3-1~bookworm\n\nPackage: nginx-module-njs\nVersion: 9.9.9-1~bookworm\n\nPackage: nginx\nVersion: 1.27.4-1~bookworm\n"))
		_ = zw.Close()
	}))
	defer repo.Close()
	nginxRepoBaseURL = repo.URL
	st, err := checkNginxUpdate()
	if err != nil {
		t.Fatalf("检查更新失败: %v", err)
	}
	if st.Latest != "1.27.4-1~bookworm" || !st.HasUpdate {
		t.Errorf("应读到仓库最新版 1.27.4-1~bookworm，实际 %+v", st)
	}
	if gotPath != "/debian/dists/bookworm/nginx/binary-amd64/Packages.gz" {
		t.Errorf("仓库索引路径不对：%s", gotPath)
	}
	for _, bad := range []string{"apt install", "apt-get update", "gpg", "apt-get install"} {
		if fake.has(bad) {
			t.Errorf("检查更新不应跑 %s，实际 %v", bad, fake.calls)
		}
	}
	if pathExists(srcPath) || pathExists(keyPath) {
		t.Error("检查更新不应写 apt 源或密钥")
	}
}

// 升级后正在跑的还是旧二进制（/proc/pid/exe 带 deleted）：重启一次再确认。
func TestV1537NginxUpdateRestartsStaleMaster(t *testing.T) {
	lp, fake := setupPanel(t)
	nginxTestLayout(t, lp, fake)
	stubHasCmd(t, true)
	fake.out["nginx -v"] = "nginx version: nginx/1.27.4\n"
	fake.out["apt-cache policy nginx"] = "nginx:\n  Candidate: 1.27.4-1~bookworm\n"
	restarted := false
	nginxRunningExe = func() (string, error) {
		if fake.has("systemctl restart nginx") {
			restarted = true
			return "/usr/sbin/nginx", nil
		}
		return "/usr/sbin/nginx (deleted)", nil
	}
	j := &updateJob{Kind: "nginx"}
	applyNginxUpdate(j)
	if j.Err != "" {
		t.Fatalf("升级应成功，实际 %s", j.Err)
	}
	if !restarted {
		t.Error("master 还是旧二进制时应 systemctl restart nginx")
	}
	// 重启后还是旧的：报错
	fake2 := fake
	fake2.calls = nil
	nginxRunningExe = func() (string, error) { return "/usr/sbin/nginx (deleted)", nil }
	j = &updateJob{Kind: "nginx"}
	applyNginxUpdate(j)
	if !strings.Contains(j.Err, "旧版本") {
		t.Errorf("重启后仍是旧版本应报错，实际 %q", j.Err)
	}
}

func TestV1537ParseRepoPackagesLatest(t *testing.T) {
	text := "Package: nginx\nVersion: 1.9.0-1\n\nPackage: nginx\nVersion: 1.10.0-1\n\nPackage: nginx-dbg\nVersion: 2.0-1\n"
	if v := parseRepoPackagesLatest(text); v != "1.10.0-1" {
		t.Errorf("应取 nginx 包最高版本 1.10.0-1，实际 %q", v)
	}
}

// cloudflared 回滚走 .new + rename：不原地覆盖正在跑的二进制。
func TestV1537ReplaceBinaryAtomic(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "cloudflared")
	src := filepath.Join(dir, "cloudflared.bak")
	if err := os.WriteFile(dst, []byte("NEW-RUNNING"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte("OLD"), 0755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dst) // 模拟正在跑的进程拿着旧 inode
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := replaceBinaryAtomic(src, dst); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(dst)
	if string(blob) != "OLD" {
		t.Errorf("替换后内容不对：%q", blob)
	}
	held, _ := io.ReadAll(f)
	if string(held) != "NEW-RUNNING" {
		t.Errorf("应换 inode 而不是原地覆盖，旧句柄读到 %q", held)
	}
	if pathExists(dst + ".new") {
		t.Error(".new 不应残留")
	}
	// 源不存在：报错，目标不动
	if err := replaceBinaryAtomic(filepath.Join(dir, "nope"), dst); err == nil {
		t.Error("源不存在应报错")
	}
	if blob, _ := os.ReadFile(dst); string(blob) != "OLD" {
		t.Error("失败时目标不应被改动")
	}
}

// adminExec 有超时：卡住的命令会被杀掉并报超时。
func TestV1537AdminExecTimeout(t *testing.T) {
	if adminExecTimeout("apt") < 10*time.Minute || adminExecTimeout("/usr/bin/apt-get") < 10*time.Minute {
		t.Error("apt 要给足 10 分钟")
	}
	if adminExecTimeout("systemctl") > 2*time.Minute {
		t.Error("systemctl 超时应较短")
	}
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("没有 sleep")
	}
	ctxStart := time.Now()
	old := adminExecTimeoutOverride
	adminExecTimeoutOverride = 200 * time.Millisecond
	defer func() { adminExecTimeoutOverride = old }()
	_, err := runAdminCmd(nil, "", false, "sleep", "5")
	if err == nil || !strings.Contains(err.Error(), "超时") {
		t.Errorf("应报超时，实际 %v", err)
	}
	if time.Since(ctxStart) > 4*time.Second {
		t.Error("超时后应很快返回")
	}
}

// 守护同步：activating 的单元不打断，其余非 active 的用 --no-block 排队重启。
func TestV1537QuickWatchdogNoBlock(t *testing.T) {
	_, fake := setupPanel(t)
	lp := panelPaths()
	if err := os.MkdirAll(lp.QuickDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vmess-ws-1.want"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	fake.out["systemctl is-active"] = "activating\n"
	mark := fake.snapshot()
	quickSyncWatchdog()
	if fake.hasSince(mark, "systemctl restart") {
		t.Errorf("activating 的单元不应重启，实际 %v", fake.calls)
	}
	fake.out["systemctl is-active"] = "failed\n"
	mark = fake.snapshot()
	quickSyncWatchdog()
	if !fake.hasSince(mark, "systemctl restart --no-block cf-quick-vmess-ws-1") {
		t.Errorf("非 active 的单元应 --no-block 重启，实际 %v", fake.calls)
	}
}

// 并发新建同类型入站：编号各不相同（confMu 包住选编号到写文件）。
func TestV1537ConcurrentCreateDistinctNumbers(t *testing.T) {
	setupPanel(t)
	var wg sync.WaitGroup
	files := make([]string, 4)
	errs := make([]error, 4)
	for i := range files {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n, err := createNode(nodeCreateSpec{Kind: "vless-ws"})
			errs[i] = err
			if n != nil {
				files[i] = n.File
			}
		}(i)
	}
	wg.Wait()
	seen := map[string]bool{}
	for i, f := range files {
		if errs[i] != nil {
			t.Fatalf("新建失败: %v", errs[i])
		}
		if seen[f] {
			t.Errorf("编号撞了：%v", files)
		}
		seen[f] = true
	}
}

func TestV1537ConfMuSerializesNumberPick(t *testing.T) {
	confMu.Lock()
	done := make(chan struct{})
	go func() {
		confMu.Lock()
		confMu.Unlock()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("confMu 被持有时别的流程应等待")
	case <-time.After(50 * time.Millisecond):
	}
	confMu.Unlock()
	<-done
}

// VLESS 加密：.enc 标记只存客户端公钥串（与脚本共用），开写、关删、删入站删；
// decryption 推导不出来时读标记；链接里永远不出现服务端 decryption。
func TestV1537VLESSEncMarker(t *testing.T) {
	lp, _ := setupPanel(t)
	n, err := createNode(nodeCreateSpec{Kind: "vless-ws"})
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(lp.ConfDir, "vless-ws-1.enc")
	if pathExists(marker) {
		t.Fatal("没开加密不应有 .enc")
	}
	if err := setNodeEnc(n.File, true); err != nil {
		t.Fatalf("开加密失败: %v", err)
	}
	_, doc, _ := loadNode(n.File)
	dec := str(firstInbound(doc)["decryption"])
	blob, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("开加密后应写 .enc: %v", err)
	}
	enc := strings.TrimSpace(string(blob))
	if !validClientEnc(enc, dec) || strings.Contains(enc, ".0s.") {
		t.Errorf(".enc 应是客户端公钥串，实际 %q", enc)
	}
	if st, _ := os.Stat(marker); st.Mode().Perm() != 0600 {
		t.Errorf(".enc 权限应是 0600，实际 %v", st.Mode().Perm())
	}
	links, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if strings.Contains(string(links), dec) || strings.Contains(string(links), strings.Split(dec, ".")[3]) {
		t.Error("链接里不应出现服务端 decryption")
	}
	if !strings.Contains(string(links), "encryption="+enc) {
		t.Errorf("链接应带 .enc 里的客户端密钥: %s", links)
	}
	// decryption 是推导不出来的陌生格式时，用标记里的客户端密钥
	ib := firstInbound(doc)
	ib["decryption"] = vlessEncPrefix + ".native.600s.unknownformat"
	n2 := describeNode(n.File, doc)
	if n2.encKey != enc {
		t.Errorf("推导不出时应读 .enc，实际 %q", n2.encKey)
	}
	// 标记里误存了 decryption（服务端私钥）：不认
	if err := os.WriteFile(marker, []byte(str(ib["decryption"])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if n3 := describeNode(n.File, doc); n3.encKey != "" {
		t.Errorf("标记里是 decryption 时不应采用，实际 %q", n3.encKey)
	}
	// 关加密删标记
	if err := setNodeEnc(n.File, true); err != nil {
		t.Fatal(err)
	}
	if err := setNodeEnc(n.File, false); err != nil {
		t.Fatal(err)
	}
	if pathExists(marker) {
		t.Error("关加密后应删 .enc")
	}
	// 删入站也删标记
	if err := setNodeEnc(n.File, true); err != nil {
		t.Fatal(err)
	}
	if !pathExists(marker) {
		t.Fatal("重新开加密应写回 .enc")
	}
	if err := deleteNode(n.File, false); err != nil {
		t.Fatal(err)
	}
	if pathExists(marker) {
		t.Error("删入站后应删 .enc")
	}
}
