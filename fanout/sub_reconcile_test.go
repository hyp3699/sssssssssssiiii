package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSubUser(t *testing.T, lp panelLayout, name, uuid, links string) {
	t.Helper()
	dir := filepath.Join(lp.URLDir, name)
	_ = os.MkdirAll(dir, 0755)
	_ = os.WriteFile(filepath.Join(dir, name+"-uuid"), []byte(name+"\n"+uuid+"\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, name), []byte(links), 0644)
	_ = os.WriteFile(filepath.Join(dir, name+"-sub"), []byte("old"), 0644)
}

// 缺口 3：换路径 / 备注 / 主机后旧行匹配不上，身份重建仍更新而不是刷掉。
func TestRefreshUserSubsIdentityRebuild(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23457,"users":[{"name":"main1","uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},{"name":"alice","uuid":"user-uuid-1"}],"transport":{"type":"ws","path":"/newpath"}}]}`)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=tls&sni=new.example.com&type=ws&path=/newpath#新备注\n"), 0644)
	writeSubUser(t, lp, "alice", "user-uuid-1",
		"vless://user-uuid-1@198.51.100.1:443?security=tls&sni=old.example.com&type=ws&path=/oldpath#旧备注\n")
	if err := refreshUserSubs(); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	text := string(blob)
	if !strings.Contains(text, "path=/newpath") || !strings.Contains(text, "user-uuid-1") || strings.Contains(text, "old.example.com") {
		t.Fatalf("身份重建没跟上新链接: %s", text)
	}
	st, ok := loadUserNodeStore("alice")
	if !ok || len(st.Files) != 1 || st.Files[0] != "vless-ws-1.json" {
		t.Fatalf("节点身份没落盘: %+v ok=%v", st, ok)
	}
	if !userAutoJoin("alice") {
		t.Fatal("存量用户自动加入应默认开")
	}
}

// 缺口 1：面板外改配置（端口+路径），对账重生成直连链接、保留 CDN 行、
// 用户订阅跟上。
func TestReconcileExternalConfigEdit(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#node\n"+
			"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cdn.example.com:443?security=tls&sni=cdn.example.com&type=ws&path=/abcd-ws#node_cdn\n"), 0644)
	reconcileSubNodes() // 建基线
	// 面板外改端口与路径，并把 alice 加进配置（脚本改节点同款）
	edited := strings.Replace(vlessWSSample, "23457", "34567", 1)
	edited = strings.Replace(edited, "/abcd-ws", "/xyz-ws", 1)
	edited = strings.Replace(edited, `{"name": "vless-ws-user1", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}`,
		`{"name": "vless-ws-user1", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}, {"name": "alice", "uuid": "user-uuid-1"}`, 1)
	writeTestNode(t, lp, "vless-ws-1.json", edited)
	writeSubUser(t, lp, "alice", "user-uuid-1",
		"vless://user-uuid-1@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#node\n")
	reconcileSubNodes()
	links, _ := os.ReadFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !strings.Contains(string(links), ":34567?") || !strings.Contains(string(links), "path=/xyz-ws") {
		t.Fatalf("直连链接没按新配置重生成: %s", links)
	}
	if !strings.Contains(string(links), "cdn.example.com:443") {
		t.Fatalf("CDN 行被误删: %s", links)
	}
	user, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	if !strings.Contains(string(user), ":34567?") || !strings.Contains(string(user), "user-uuid-1") {
		t.Fatalf("用户订阅没跟上外部改动: %s", user)
	}
	// 再跑一轮无变化不重复写
	before, _ := os.Stat(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	reconcileSubNodes()
	after, _ := os.Stat(filepath.Join(lp.URLDir, "vless-ws-1.txt"))
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("无变化时不该重写链接文件")
	}
}

// 缺口 2：新节点自动加入默认开的用户，关掉的不加。
func TestReconcileAutoJoinNewNode(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#node\n"), 0644)
	writeSubUser(t, lp, "alice", "user-uuid-1", "")
	writeSubUser(t, lp, "bob", "user-uuid-2", "")
	if err := setUserAutoJoin("bob", false); err != nil {
		t.Fatal(err)
	}
	reconcileSubNodes() // 基线：存量节点不回溯
	doc, _ := readNodeDoc("vless-ws-1.json")
	if docHasUser(doc, "alice") {
		t.Fatal("首次建基线不该回溯自动加入")
	}
	// 新节点出现
	writeTestNode(t, lp, "vless-ws-2.json", strings.ReplaceAll(vlessWSSample, "vless-ws-1", "vless-ws-2"))
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-2.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=none&type=ws&path=/abcd-ws#node2\n"), 0644)
	reconcileSubNodes()
	doc, _ = readNodeDoc("vless-ws-2.json")
	if !docHasUser(doc, "alice") {
		t.Fatal("默认开的用户应自动加入新节点")
	}
	if docHasUser(doc, "bob") {
		t.Fatal("关掉自动加入的用户不该被加")
	}
	user, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	if !strings.Contains(string(user), "user-uuid-1") {
		t.Fatalf("自动加入后订阅没新节点链接: %s", user)
	}
}

// 缺口 2 跨 VPS：新节点加进默认开的跨 VPS 用户并标待同步，关掉的不加。
func TestXUserAutoJoinNewNode(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	m := &xuserMgr{dir: t.TempDir(), be: realXBackend{}}
	m.data.Users = []*xUser{
		{Name: "alice", UUID: "user-uuid-1", Nodes: []xNode{{Server: "local", File: "vless-ws-1.json"}}, Servers: map[string]*xServerState{}},
		{Name: "bob", UUID: "user-uuid-2", AutoJoinOff: true, Nodes: []xNode{{Server: "local", File: "vless-ws-1.json"}}, Servers: map[string]*xServerState{}},
	}
	m.autoJoinNewNodes() // 首次建基线不回溯
	writeTestNode(t, lp, "vless-ws-2.json", strings.ReplaceAll(vlessWSSample, "vless-ws-1", "vless-ws-2"))
	m.autoJoinNewNodes()
	if len(m.data.Users[0].Nodes) != 2 {
		t.Fatalf("默认开的跨 VPS 用户应自动加入新节点: %+v", m.data.Users[0].Nodes)
	}
	if m.data.Users[0].Servers["local"] == nil || m.data.Users[0].Servers["local"].Pending != "apply" {
		t.Fatal("自动加入后应标待同步")
	}
	if len(m.data.Users[1].Nodes) != 1 {
		t.Fatalf("关掉自动加入的跨 VPS 用户不该被加: %+v", m.data.Users[1].Nodes)
	}
}

// 流量周期：到期清零并恢复，离线机 pending 排队；调高上限恢复对称。
type stubXBackend struct {
	down    bool
	applied map[string][]string
	briefs  []xNodeBrief
}

func (b *stubXBackend) apply(server string, req xApplyReq) (xApplyResp, error) {
	if b.down {
		return xApplyResp{}, errStubDown
	}
	if b.applied == nil {
		b.applied = map[string][]string{}
	}
	b.applied[server] = append([]string{}, req.Files...)
	return xApplyResp{Files: req.Files}, nil
}
func (b *stubXBackend) status(server string, req xStatusReq) (xStatusResp, error) {
	return xStatusResp{Users: map[string]xUserStat{}}, nil
}
func (b *stubXBackend) nodes(server string) ([]xNodeBrief, error) { return b.briefs, nil }

var errStubDown = &stubErr{"离线"}

type stubErr struct{ s string }

func (e *stubErr) Error() string { return e.s }

// 旧版到量停用的跨 VPS 用户：限额功能去掉后载入即恢复，各台标待同步，
// 第一轮 check 把凭据加回；落盘后旧限额字段消失。
func TestXUserLegacyDisabledRestoredOnLoad(t *testing.T) {
	setupPanel(t)
	dir := t.TempDir()
	legacy := `{"users":[{"name":"dave","uuid":"user-uuid-1","path":"p","limit_bytes":100,"disabled":true,"period":"day","period_end":1,` +
		`"nodes":[{"server":"local","file":"vless-ws-1.json"}],` +
		`"servers":{"local":{"used":500,"base":0,"seen":true}},"created":1}]}`
	if err := os.WriteFile(filepath.Join(dir, xusersFile), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := newXUserMgr(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	be := &stubXBackend{}
	m.be = be
	u := m.data.Users[0]
	if u.Servers["local"].Pending != "apply" {
		t.Fatal("原停用用户各台应标待同步恢复")
	}
	m.check()
	if got := be.applied["local"]; len(got) != 1 || got[0] != "vless-ws-1.json" {
		t.Fatalf("第一轮 check 应恢复入站: %v", got)
	}
	blob, _ := os.ReadFile(filepath.Join(dir, xusersFile))
	for _, k := range []string{"limit_bytes", "disabled", "period"} {
		if strings.Contains(string(blob), k) {
			t.Fatalf("落盘不应再有旧字段 %s: %s", k, blob)
		}
	}
}

// 审计修复：SS 单用户 / 临时隧道专用入站不进跨 VPS 清单、不自动加入。
func TestAutoJoinSkipsUnaddableNodes(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	writeSubUser(t, lp, "alice", "user-uuid-1", "")
	reconcileSubNodes() // 基线
	// SS 单用户新节点 + 临时隧道专用新节点
	writeTestNode(t, lp, "shadowsocks-1.json", `{"inbounds":[{"type":"shadowsocks","tag":"shadowsocks-1","listen":"::","listen_port":23458,"method":"2022-blake3-chacha20-poly1305","password":"AAAAAAAAAAAAAAAAAAAAAA=="}]}`)
	writeTestNode(t, lp, "vless-ws-2.json", strings.ReplaceAll(vlessWSSample, "vless-ws-1", "vless-ws-2"))
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "vless-ws-2.dedicated"), nil, 0644)
	reconcileSubNodes()
	for _, f := range []string{"shadowsocks-1.json", "vless-ws-2.json"} {
		doc, _ := readNodeDoc(f)
		if docHasUser(doc, "alice") {
			t.Fatalf("%s 不该自动加入订阅用户", f)
		}
	}
	briefs, err := xuserNodesLocal()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range briefs {
		if b.File == "shadowsocks-1.json" || b.File == "vless-ws-2.json" {
			t.Fatalf("加不了人的入站不该进跨 VPS 清单: %+v", briefs)
		}
	}
}

// 审计修复：节点链接 txt 缺失时身份重建不清空用户订阅。
func TestIdentityRebuildKeepsLinesWhenTxtMissing(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", `{"inbounds":[{"type":"vless","tag":"vless-ws-1","listen":"::","listen_port":23457,"users":[{"name":"main1","uuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},{"name":"alice","uuid":"user-uuid-1"}],"transport":{"type":"ws","path":"/abcd-ws"}}]}`)
	// 不写 vless-ws-1.txt
	old := "vless://user-uuid-1@203.0.113.9:23457?security=tls&sni=node.example.com&type=ws&path=/abcd-ws#node\n"
	writeSubUser(t, lp, "alice", "user-uuid-1", old)
	if err := refreshUserSubs(); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice"))
	if !strings.Contains(string(blob), "user-uuid-1") {
		t.Fatalf("txt 缺失时订阅被清空: %s", blob)
	}
}
