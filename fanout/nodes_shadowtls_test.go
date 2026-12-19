package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---- v1.5.24：ShadowTLS 内层 SS ----

// writeTestShadowTLSNode 建一个 ShadowTLS 入站文件，返回主用户。
func writeTestShadowTLSNode(t *testing.T, lp panelLayout, port int) nodeUser {
	t.Helper()
	doc, user, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowtls", Port: port, Security: "v3", Handshake: "www.bing.com"}, 1, port)
	if err != nil {
		t.Fatalf("建 ShadowTLS 入站失败: %v", err)
	}
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "shadowtls-1.json", string(blob))
	return user
}

func readTestInnerDoc(t *testing.T, lp panelLayout) map[string]any {
	t.Helper()
	doc, err := readNodeDoc("shadowtls-inner-1.json")
	if err != nil {
		t.Fatalf("读不到内层文件: %v", err)
	}
	_ = lp
	return doc
}

func TestInnerSSFileInvisibleToList(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestShadowTLSNode(t, lp, 22401)
	if _, err := ensureInnerSS(&node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}); err != nil {
		t.Fatal(err)
	}
	if knownNodeFile("shadowtls-inner-1.json") {
		t.Error("内层文件不应被当成节点（knownNodeFile 应为 false）")
	}
	if !validNodeFile("shadowtls-inner-1.json") {
		t.Error("内层文件应能过 validNodeFile（readNodeDoc/saveNodeDoc 要能读写它）")
	}
	nodes, err := listNodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].File != "shadowtls-1.json" {
		t.Fatalf("节点列表应只有 shadowtls-1.json，实际 %v", nodes)
	}
}

func TestEnsureInnerSSCreatesDetour(t *testing.T) {
	lp, _ := setupPanel(t)
	user := writeTestShadowTLSNode(t, lp, 22402)
	n := &node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}
	changed, err := ensureInnerSS(n)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Error("第一次应返回 changed=true")
	}
	// ShadowTLS 入站有了 detour。
	doc, _ := readNodeDoc("shadowtls-1.json")
	if got := str(firstInbound(doc)["detour"]); got != "shadowtls-inner-1" {
		t.Errorf("detour 应为 shadowtls-inner-1，实际 %q", got)
	}
	// 内层文件：SS、只听 127.0.0.1、aes-256-gcm、users 与 ShadowTLS 逐字相同。
	inner := readTestInnerDoc(t, lp)
	iib := firstInbound(inner)
	if str(iib["type"]) != "shadowsocks" || str(iib["tag"]) != "shadowtls-inner-1" {
		t.Errorf("内层入站类型/tag 不对: %v", iib)
	}
	if str(iib["listen"]) != "127.0.0.1" {
		t.Errorf("内层应只听 127.0.0.1，实际 %q", str(iib["listen"]))
	}
	if str(iib["method"]) != "aes-256-gcm" {
		t.Errorf("内层方法应为 aes-256-gcm，实际 %q", str(iib["method"]))
	}
	if p := num(iib["listen_port"]); p <= 0 || p == 22402 {
		t.Errorf("内层端口应是新挑的空闲端口，实际 %v", p)
	}
	users := inboundUserMaps(iib)
	if len(users) != 1 || str(users[0]["name"]) != user.Name || str(users[0]["password"]) != user.Password {
		t.Errorf("内层 users 应与 ShadowTLS 主用户逐字相同，实际 %+v，想要 %+v", users, user)
	}
	if str(iib["password"]) != user.Password {
		t.Errorf("内层顶层 password 应与主用户相同，实际 %q", str(iib["password"]))
	}
	// 幂等：再调一次不写盘。
	if changed, err := ensureInnerSS(n); err != nil || changed {
		t.Errorf("第二次应返回 changed=false，实际 changed=%v err=%v", changed, err)
	}
}

func TestEnsureInnerSSMigratesBareNode(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestShadowTLSNode(t, lp, 22403)
	// 裸节点：没有 detour、没有内层文件。走一遍 listNodes（fillNodeRuntime 自愈）。
	nodes, err := listNodes()
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 {
		t.Fatalf("应有 1 个节点，实际 %d", len(nodes))
	}
	doc, _ := readNodeDoc("shadowtls-1.json")
	if got := str(firstInbound(doc)["detour"]); got != "shadowtls-inner-1" {
		t.Errorf("自愈后 detour 应为 shadowtls-inner-1，实际 %q", got)
	}
	if !pathExists(filepath.Join(lp.ConfDir, "shadowtls-inner-1.json")) {
		t.Error("自愈后应有内层文件")
	}
}

func TestRotateSyncsInnerSS(t *testing.T) {
	lp, _ := setupPanel(t)
	user := writeTestShadowTLSNode(t, lp, 22404)
	n := &node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}
	if _, err := ensureInnerSS(n); err != nil {
		t.Fatal(err)
	}
	newPW := "RotatedPass123456"
	if _, err := rotateNodeCred("shadowtls-1.json", user.Name, newPW); err != nil {
		t.Fatalf("轮换失败: %v", err)
	}
	inner := readTestInnerDoc(t, lp)
	users := inboundUserMaps(firstInbound(inner))
	if len(users) != 1 || str(users[0]["password"]) != newPW {
		t.Errorf("轮换后内层 users 口令应同步，实际 %+v", users)
	}
	if str(firstInbound(inner)["password"]) != newPW {
		t.Errorf("轮换后内层顶层 password 应同步，实际 %q", str(firstInbound(inner)["password"]))
	}
}

func TestDeleteNodeRemovesInner(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestShadowTLSNode(t, lp, 22405)
	n := &node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}
	if _, err := ensureInnerSS(n); err != nil {
		t.Fatal(err)
	}
	if err := deleteNode("shadowtls-1.json", false); err != nil {
		t.Fatalf("删入站失败: %v", err)
	}
	if pathExists(filepath.Join(lp.ConfDir, "shadowtls-inner-1.json")) {
		t.Error("删 ShadowTLS 入站后内层文件应一起清掉")
	}
}

func TestAddSubscriberSyncsInner(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	user := writeTestShadowTLSNode(t, lp, 22406)
	n := &node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}
	if _, err := ensureInnerSS(n); err != nil {
		t.Fatal(err)
	}
	// 入站链接文件：没有它 addSubscriber 会跳过链接，但加人本身不受影响。
	links := buildNodeLinks(describeNode("shadowtls-1.json", mustReadDoc(t, "shadowtls-1.json")), user, nil)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(strings.Join(links, "\n")+"\n"), 0644)
	sub, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"shadowtls-1.json"}})
	if err != nil {
		t.Fatalf("加用户失败: %v", err)
	}
	// ShadowTLS 入站里多了 alice，口令是她的 uuid。
	doc, _ := readNodeDoc("shadowtls-1.json")
	found := false
	for _, u := range inboundUserMaps(firstInbound(doc)) {
		if str(u["name"]) == "alice" {
			found = true
			if str(u["password"]) != sub.UUID {
				t.Errorf("ShadowTLS 里 alice 的口令应为 uuid，实际 %q", str(u["password"]))
			}
		}
	}
	if !found {
		t.Fatal("ShadowTLS 入站里没加上 alice")
	}
	// 内层 SS 里也多了 alice，口令逐字相同。
	inner := readTestInnerDoc(t, lp)
	found = false
	for _, u := range inboundUserMaps(firstInbound(inner)) {
		if str(u["name"]) == "alice" {
			found = true
			if str(u["password"]) != sub.UUID {
				t.Errorf("内层 SS 里 alice 的口令应与 ShadowTLS 相同，实际 %q", str(u["password"]))
			}
		}
	}
	if !found {
		t.Fatal("内层 SS 里没加上 alice")
	}
}

func mustReadDoc(t *testing.T, file string) map[string]any {
	t.Helper()
	doc, err := readNodeDoc(file)
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestShadowTLSOutboundsForUser(t *testing.T) {
	lp, _ := setupPanel(t)
	user := writeTestShadowTLSNode(t, lp, 22407)
	n := describeNode("shadowtls-1.json", mustReadDoc(t, "shadowtls-1.json"))
	// 链接文件：outbound 的 server 取链接里的 host。
	links := buildNodeLinks(n, user, nil)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(strings.Join(links, "\n")+"\n"), 0644)
	outs := shadowtlsOutboundsForUser(n, user.Name)
	if len(outs) != 2 {
		t.Fatalf("应拼出 2 条出站，实际 %d", len(outs))
	}
	ss, st := outs[0], outs[1]
	if str(ss["type"]) != "shadowsocks" || str(ss["detour"]) != "shadowtls-1" {
		t.Errorf("SS 出站应 detour 到 shadowtls-1，实际 %+v", ss)
	}
	if str(ss["method"]) != "aes-256-gcm" || str(ss["password"]) != user.Password {
		t.Errorf("SS 出站方法/口令不对: %+v", ss)
	}
	if str(ss["server"]) != "203.0.113.9" || num(ss["server_port"]) != 22407 {
		t.Errorf("SS 出站地址应为 203.0.113.9:22407，实际 %v:%v", ss["server"], ss["server_port"])
	}
	if str(st["type"]) != "shadowtls" || str(st["tag"]) != "shadowtls-1" {
		t.Errorf("ShadowTLS 出站 tag 不对: %+v", st)
	}
	if num(st["version"]) != 3 || str(st["password"]) != user.Password {
		t.Errorf("ShadowTLS 出站版本/口令不对: %+v", st)
	}
	tls := obj(st["tls"])
	if tls == nil || tls["enabled"] != true || str(tls["server_name"]) != "www.bing.com" {
		t.Errorf("ShadowTLS 出站 tls 应为 server_name=www.bing.com，实际 %+v", tls)
	}
	// 不在节点上的用户拼不出出站。
	if outs := shadowtlsOutboundsForUser(n, "nobody"); len(outs) != 0 {
		t.Errorf("不在节点上的用户应拼不出出站，实际 %v", outs)
	}
}

func TestHandleSubJSON(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	user := writeTestShadowTLSNode(t, lp, 22408)
	n := &node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}
	if _, err := ensureInnerSS(n); err != nil {
		t.Fatal(err)
	}
	nn := describeNode("shadowtls-1.json", mustReadDoc(t, "shadowtls-1.json"))
	links := buildNodeLinks(nn, user, nil)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(strings.Join(links, "\n")+"\n"), 0644)
	if _, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"shadowtls-1.json"}}); err != nil {
		t.Fatal(err)
	}
	// alice 的 JSON 订阅：两条出站。
	// S3：直接调 handleSubJSON 也要带订阅令牌（nginx 转发时带上）。
	tok, err := subTokenFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/sub-json/alice", nil)
	req.Header.Set("X-Fanout-Sub-Token", tok)
	rec := httptest.NewRecorder()
	handleSubJSON(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("应返回 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	var outs []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &outs); err != nil {
		t.Fatalf("返回的不是 JSON 数组: %v", err)
	}
	if len(outs) != 2 {
		t.Fatalf("应有 2 条出站，实际 %d：%s", len(outs), rec.Body.String())
	}
	if str(outs[0]["type"]) != "shadowsocks" || str(outs[1]["type"]) != "shadowtls" {
		t.Fatalf("出站顺序/类型不对: %v", outs)
	}
	// 没有 ShadowTLS 节点的用户返回空数组。
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=tls&sni=node.example.com&type=ws&path=/abcd-ws#t\n"), 0644)
	if _, err := addSubscriber(subAddRequest{Name: "carol", Files: []string{"vless-ws-1.json"}}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/sub-json/carol", nil)
	carolTok, err := subTokenFor("carol")
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Fanout-Sub-Token", carolTok)
	rec = httptest.NewRecorder()
	handleSubJSON(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("carol 应返回 200，实际 %d", rec.Code)
	}
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("没有 ShadowTLS 节点的用户应返回 []，实际 %s", rec.Body.String())
	}
	// 未知用户 404。
	req = httptest.NewRequest(http.MethodGet, "/sub-json/ghost", nil)
	rec = httptest.NewRecorder()
	handleSubJSON(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("未知用户应返回 404，实际 %d", rec.Code)
	}
}

func TestSubJSONURLAndFragment(t *testing.T) {
	lp, fake := setupPanel(t)
	_ = fake
	writeTestSubSite(t, lp)
	writeTestShadowTLSNode(t, lp, 22409)
	n := &node{File: "shadowtls-1.json", Kind: "shadowtls", Number: 1, Protocol: "shadowtls"}
	if _, err := ensureInnerSS(n); err != nil {
		t.Fatal(err)
	}
	links := buildNodeLinks(describeNode("shadowtls-1.json", mustReadDoc(t, "shadowtls-1.json")),
		nodeUser{Name: "shadowtls-user1", Password: "x"}, nil)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(strings.Join(links, "\n")+"\n"), 0644)
	sub, err := addSubscriber(subAddRequest{Name: "alice", Files: []string{"shadowtls-1.json"}})
	if err != nil {
		t.Fatal(err)
	}
	// 新用户的 nginx 片段里有 -json location，且指到面板端口的 /sub-json/。
	conf, err := os.ReadFile(filepath.Join(lp.NginxUserDir, "alice.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "location = "+sub.Path+"-json") {
		t.Errorf("片段里应有 -json location，实际:\n%s", conf)
	}
	if !strings.Contains(string(conf), "/sub-json/alice") {
		t.Errorf("片段里的 -json 应反代到面板 /sub-json/alice，实际:\n%s", conf)
	}
	if !strings.Contains(string(conf), "X-Forwarded-Proto https") {
		t.Errorf("片段里的 -json 应带 X-Forwarded-Proto https（httpsOnly 放行），实际:\n%s", conf)
	}
	// 用户详情里有 JSON 订阅地址。
	detail, err := subscriberDetail("alice")
	if err != nil {
		t.Fatal(err)
	}
	if !detail.HasShadowTLS {
		t.Error("挂在 ShadowTLS 节点上的用户 HasShadowTLS 应为 true")
	}
	if detail.SubJSONURL == "" || !strings.HasSuffix(detail.SubJSONURL, sub.Path+"-json") {
		t.Errorf("SubJSONURL 应为订阅地址 + -json，实际 %q", detail.SubJSONURL)
	}
	// 老用户片段缺 -json 时（v1.5.24 之前建的，只有 base64 订阅那个
	// location），打开用户列表能自愈补上。
	old := string(conf)
	if i := strings.Index(old, "location = "+sub.Path+"-json"); i >= 0 {
		old = old[:i]
	}
	_ = os.WriteFile(filepath.Join(lp.NginxUserDir, "alice.conf"), []byte(old), 0644)
	ensureSubJSONLocation("alice")
	conf2, _ := os.ReadFile(filepath.Join(lp.NginxUserDir, "alice.conf"))
	if !strings.Contains(string(conf2), "location = "+sub.Path+"-json {") {
		t.Errorf("自愈后片段应有 -json location，实际:\n%s", conf2)
	}
}

// TestV1524ShadowTLSLiveConnect：面板新建的 ShadowTLS 节点端到端联通实测。
// 服务端用面板生成的两个文件（ShadowTLS detour → 内层 SS）；客户端用
// JSON 订阅下发的两条出站（SS detour → ShadowTLS），SS 出站的
// server/server_port 填 ShadowTLS 对外端口（不是内层端口）——
// detour 生效时 SS 出站不直连自己的 server，远程客户端就是这么用的。
// 覆盖：正确口令通、错口令不通、轮换后新通旧不通、裸节点迁移后通。
func TestV1524ShadowTLSLiveConnect(t *testing.T) {
	bin := v1523LiveBin(t)
	lp, _ := setupPanel(t)
	srvPort := v1523FreePort(t)
	doc, user, err := buildInboundDoc(nodeCreateSpec{Kind: "shadowtls", Port: srvPort, Security: "v3", Handshake: "www.bing.com"}, 1, srvPort)
	if err != nil {
		t.Fatalf("建 ShadowTLS 入站失败: %v", err)
	}
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "shadowtls-1.json", string(blob))
	n := describeNode("shadowtls-1.json", doc)
	links := buildNodeLinks(n, user, nil)
	if len(links) != 1 {
		t.Fatalf("ShadowTLS 链接应为 1 条，实际 %v", links)
	}
	if err := os.WriteFile(filepath.Join(lp.URLDir, "shadowtls-1.txt"), []byte(links[0]+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// 面板建站：配内层 SS + detour。
	if _, err := ensureInnerSS(n); err != nil {
		t.Fatalf("配内层 SS 失败: %v", err)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ST-OK"))
	}))
	defer target.Close()
	tu, _ := url.Parse(target.URL)
	targetPort := 0
	_, _ = fmt.Sscanf(tu.Port(), "%d", &targetPort)

	startServer := func() func() {
		stDoc := mustReadDoc(t, "shadowtls-1.json")
		inDoc := mustReadDoc(t, "shadowtls-inner-1.json")
		srvCfg := map[string]any{
			"log":      map[string]any{"level": "error"},
			"inbounds": []any{firstInbound(stDoc), firstInbound(inDoc)},
			"outbounds": []any{map[string]any{
				"type": "direct", "tag": "direct",
			}},
			"route": map[string]any{"final": "direct"},
		}
		return v1523StartRun(t, bin, srvCfg, srvPort)
	}
	mkClient := func(pw string) int {
		mixedPort := v1523FreePort(t)
		nn := describeNode("shadowtls-1.json", mustReadDoc(t, "shadowtls-1.json"))
		outs := shadowtlsOutboundsForUser(nn, user.Name)
		if len(outs) != 2 {
			t.Fatalf("JSON 订阅应拼出 2 条出站，实际 %d", len(outs))
		}
		for _, o := range outs {
			// 实测跑在本机：server 换成 127.0.0.1；端口保持 ShadowTLS
			// 对外端口（不是内层端口），验证 detour 下 SS 不直连自己 server。
			o["server"] = "127.0.0.1"
			o["password"] = pw
		}
		all := append(append([]any{}, outs[0], outs[1]), map[string]any{"type": "direct", "tag": "direct"})
		cli := map[string]any{
			"log":       map[string]any{"level": "error"},
			"inbounds":  []any{map[string]any{"type": "mixed", "tag": "mix", "listen": "127.0.0.1", "listen_port": mixedPort}},
			"outbounds": all,
			"route": map[string]any{
				"rules": []any{map[string]any{"outbound": "shadowtls-1-ss", "port": []any{targetPort}}},
				"final": "direct",
			},
		}
		v1523StartRun(t, bin, cli, mixedPort)
		return mixedPort
	}
	mustConnect := func(pw, why string) {
		if body, err := v1523HTTPViaMixed(mkClient(pw), target.URL); err != nil || body != "ST-OK" {
			t.Fatalf("%s应连通：body=%q err=%v", why, body, err)
		}
	}
	mustNotConnect := func(pw, why string) {
		if body, err := v1523HTTPViaMixed(mkClient(pw), target.URL); err == nil && body == "ST-OK" {
			t.Fatalf("%s居然还能连", why)
		}
	}

	stop := startServer()
	// 正确口令通、错口令不通。
	mustConnect(user.Password, "正确口令")
	mustNotConnect("WrongPass123456", "错口令")

	// 轮换：新口令通、旧口令不通。
	newPW := "RotatedPass123456"
	if _, err := rotateNodeCred("shadowtls-1.json", user.Name, newPW); err != nil {
		t.Fatalf("轮换失败: %v", err)
	}
	stop()
	stop = startServer()
	mustConnect(newPW, "轮换后新口令")
	mustNotConnect(user.Password, "轮换后旧口令")

	// 裸节点迁移：拆掉 detour 与内层文件，模拟 v1.5.24 之前的裸入站；
	// 面板加载自愈（ensureInnerSS）后应恢复联通。
	stop()
	bareDoc := mustReadDoc(t, "shadowtls-1.json")
	delete(firstInbound(bareDoc), "detour")
	if err := saveNodeDoc("shadowtls-1.json", bareDoc); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(lp.ConfDir, "shadowtls-inner-1.json")); err != nil {
		t.Fatal(err)
	}
	if changed, err := ensureInnerSS(describeNode("shadowtls-1.json", mustReadDoc(t, "shadowtls-1.json"))); err != nil || !changed {
		t.Fatalf("裸节点自愈应返回 changed=true，实际 changed=%v err=%v", changed, err)
	}
	stop = startServer()
	mustConnect(newPW, "裸节点迁移后新口令")
}
