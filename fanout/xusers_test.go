package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
)

// fakeXAgent 子机上 /api/xuser/* 的内存版：记谁挂在哪些入站、各用户累计流量。
type fakeXAgent struct {
	mu     sync.Mutex
	down   bool
	nodes  []string
	users  map[string]map[string]bool
	uuid   map[string]string
	totals map[string]int64
	calls  []string
}

func newFakeXAgent(nodes ...string) *fakeXAgent {
	return &fakeXAgent{nodes: nodes, users: map[string]map[string]bool{}, uuid: map[string]string{}, totals: map[string]int64{}}
}

func (f *fakeXAgent) links(name string) []string {
	var out []string
	for file := range f.users[name] {
		out = append(out, "vless://"+f.uuid[name]+"@198.51.100.7:443?security=tls&sni=r.example.com#"+strings.TrimSuffix(file, ".json"))
	}
	sort.Strings(out)
	return out
}

// jsonOut ShadowTLS 入站给的 JSON 订阅出站（形状同 shadowtlsOutboundsForUser）。
func (f *fakeXAgent) jsonOut(name string) []map[string]any {
	var out []map[string]any
	for file := range f.users[name] {
		if strings.HasPrefix(file, "shadowtls-") {
			tag := strings.TrimSuffix(file, ".json")
			out = append(out,
				map[string]any{"type": "shadowsocks", "tag": tag + "-ss", "server": "198.51.100.7", "detour": tag},
				map[string]any{"type": "shadowtls", "tag": tag, "server": "198.51.100.7"})
		}
	}
	return out
}

func (f *fakeXAgent) files(name string) []string {
	out := []string{}
	for file := range f.users[name] {
		out = append(out, file)
	}
	sort.Strings(out)
	return out
}

func (f *fakeXAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.URL.Path)
	if f.down {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "离线"})
		return
	}
	switch r.URL.Path {
	case "/api/xuser/nodes":
		var out []xNodeBrief
		for _, n := range f.nodes {
			out = append(out, xNodeBrief{File: n, Tag: strings.TrimSuffix(n, ".json"), Port: 443})
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
	case "/api/xuser/apply":
		var req xApplyReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		set := map[string]bool{}
		resp := xApplyResp{Links: []string{}, Files: []string{}}
		if !req.Delete {
			for _, file := range req.Files {
				if strIn(f.nodes, file) {
					set[file] = true
				} else {
					resp.Missing = append(resp.Missing, file)
				}
			}
		}
		if len(set) == 0 {
			delete(f.users, req.Name)
		} else {
			f.users[req.Name] = set
			f.uuid[req.Name] = req.UUID
		}
		if req.Delete {
			delete(f.totals, req.Name)
		}
		resp.Files = f.files(req.Name)
		if l := f.links(req.Name); l != nil {
			resp.Links = l
		}
		resp.JSON = f.jsonOut(req.Name)
		writeJSON(w, http.StatusOK, resp)
	case "/api/xuser/status":
		var req xStatusReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		out := xStatusResp{Users: map[string]xUserStat{}}
		for _, u := range req.Users {
			out.Users[u.Name] = xUserStat{Total: f.totals[u.Name], Files: f.files(u.Name), Links: f.links(u.Name), JSON: f.jsonOut(u.Name)}
		}
		writeJSON(w, http.StatusOK, out)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeXAgent) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

type xTestEnv struct {
	lp    panelLayout
	m     *xuserMgr
	store *serverStore
	a, b  *fakeXAgent
	ida   string
	idb   string
}

func newXTestEnv(t *testing.T) *xTestEnv {
	t.Helper()
	lp, _ := setupPanel(t)
	writeTestSubSite(t, lp)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=tls&sni=node.example.com&type=ws#🇯🇵vless_ws\n"), 0644)
	store := mustStore(t)
	fa, fb := newFakeXAgent("vless-reality-1.json", "trojan-1.json"), newFakeXAgent("hysteria2-1.json")
	pair := func(f *fakeXAgent, name string) string {
		dir, _, port := startTestAgent(t, f)
		eR, err := store.pairWith(context.Background(), testConn(t, dir, port), name)
		e := eR.Entry
		if err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	ida, idb := pair(fa, "东京"), pair(fb, "大阪")
	m, err := newXUserMgr(t.TempDir(), store)
	if err != nil {
		t.Fatal(err)
	}
	return &xTestEnv{lp: lp, m: m, store: store, a: fa, b: fb, ida: ida, idb: idb}
}

func (e *xTestEnv) setLocalTraffic(t *testing.T, name string, total int64) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(e.lp.TrafficState), 0700)
	b, _ := json.Marshal(map[string]any{"users": map[string]any{name: map[string]any{"total": total}}})
	if err := os.WriteFile(e.lp.TrafficState, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func localHasUser(t *testing.T, name string) bool {
	t.Helper()
	doc, err := readNodeDoc("vless-ws-1.json")
	if err != nil {
		t.Fatal(err)
	}
	return docHasUser(doc, name)
}

func readSub(t *testing.T, lp panelLayout, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(lp.URLDir, name, name+"-sub"))
	if err != nil {
		t.Fatal(err)
	}
	dec, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return string(dec)
}

func TestXUserCreateMergedLinksAndEdit(t *testing.T) {
	e := newXTestEnv(t)
	v, res, err := e.m.save(xSaveReq{Name: "alice", Nodes: []xNode{
		{Server: "local", File: "vless-ws-1.json"},
		{Server: e.ida, File: "vless-reality-1.json"},
		{Server: e.ida, File: "trojan-1.json"},
		{Server: e.idb, File: "hysteria2-1.json"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if !r.OK {
			t.Fatalf("同步失败: %+v", r)
		}
	}
	if !localHasUser(t, "alice") || len(e.a.files("alice")) != 2 || len(e.b.files("alice")) != 1 {
		t.Fatal("每台都应挂上用户")
	}
	if e.a.uuid["alice"] != v.UUID || e.b.uuid["alice"] != v.UUID {
		t.Fatal("各台 UUID 应一致")
	}
	if len(v.Links) != 4 || !strings.Contains(v.Links[0], "203.0.113.9") || !strings.Contains(v.Links[0], v.UUID) {
		t.Fatalf("合并链接不对（本机在前、用本机地址）: %v", v.Links)
	}
	sub := readSub(t, e.lp, "alice")
	if !strings.Contains(sub, "📊") || strings.Count(sub, v.UUID) != 4 || !strings.Contains(sub, "198.51.100.7") {
		t.Fatalf("订阅内容不对: %s", sub)
	}
	for _, f := range []string{"alice-uuid", "alice-path", "alice-subtoken", "alice-xvps"} {
		if !pathExists(filepath.Join(e.lp.URLDir, "alice", f)) {
			t.Fatalf("缺 %s", f)
		}
	}
	if conf, _ := os.ReadFile(filepath.Join(e.lp.NginxUserDir, "alice.conf")); !strings.Contains(string(conf), "/sub/alice") {
		t.Fatal("nginx 片段没写")
	}
	if v.SubURL == "" || !strings.HasPrefix(v.SubURL, "https://sub.example.com/") {
		t.Fatalf("订阅地址: %q", v.SubURL)
	}
	// 单机用户列表里不出现跨 VPS 用户；单机删除接口也删不了它
	for _, s := range listSubscribers() {
		if s.Name == "alice" {
			t.Fatal("跨 VPS 用户不该出现在单机列表")
		}
	}
	if err := deleteSubscriber("alice", false); err == nil {
		t.Fatal("单机删除不能删跨 VPS 用户")
	}
	// 重名
	if _, _, err := e.m.save(xSaveReq{Name: "alice", Nodes: []xNode{{Server: "local", File: "vless-ws-1.json"}}}); err == nil {
		t.Fatal("重名应拒绝")
	}
	// 编辑：取消大阪、取消本机，东京只留一个
	v, _, err = e.m.save(xSaveReq{Name: "alice", Edit: true, Nodes: []xNode{{Server: e.ida, File: "trojan-1.json"}}})
	if err != nil {
		t.Fatal(err)
	}
	if localHasUser(t, "alice") || len(e.b.files("alice")) != 0 || strings.Join(e.a.files("alice"), ",") != "trojan-1.json" {
		t.Fatal("取消勾选的入站应摘掉，只摘那一个")
	}
	if len(v.Links) != 1 || len(v.Servers) != 1 {
		t.Fatalf("编辑后链接 / VPS 数不对: %+v", v)
	}
	// 订阅文件跟着变
	if sub := readSub(t, e.lp, "alice"); strings.Contains(sub, "203.0.113.9") || !strings.Contains(sub, "trojan-1") {
		t.Fatalf("订阅没更新: %s", sub)
	}
	// 没有选入站 / 不存在的 VPS
	if _, _, err := e.m.save(xSaveReq{Name: "bob"}); err == nil {
		t.Fatal("至少一个入站")
	}
	if _, _, err := e.m.save(xSaveReq{Name: "bob", Nodes: []xNode{{Server: "nope", File: "a-1.json"}}}); err == nil {
		t.Fatal("不存在的 VPS 应拒绝")
	}
}

func TestXUserPartialFailureAndOfflineCache(t *testing.T) {
	e := newXTestEnv(t)
	e.b.set(func() { e.b.down = true })
	vp, res, err := e.m.save(xSaveReq{Name: "carol", Nodes: []xNode{
		{Server: "local", File: "vless-ws-1.json"},
		{Server: e.ida, File: "vless-reality-1.json"},
		{Server: e.idb, File: "hysteria2-1.json"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	okN, bad := 0, ""
	for _, r := range res {
		if r.OK {
			okN++
		} else {
			bad = r.Name
		}
	}
	if okN != 2 || bad != "大阪" {
		t.Fatalf("应 2 台成功、大阪失败: %+v", res)
	}
	v := *vp
	var osaka xServerView
	for _, s := range v.Servers {
		if s.ID == e.idb {
			osaka = s
		}
	}
	if !osaka.Pending || osaka.Error == "" || len(v.Links) != 2 {
		t.Fatalf("大阪应待同步，链接只有两条: %+v %v", osaka, v.Links)
	}
	// 恢复在线：后台检查补上
	e.b.set(func() { e.b.down = false })
	e.m.check()
	if len(e.b.files("carol")) != 1 {
		t.Fatal("恢复后应补上")
	}
	v = e.m.views()[0]
	if len(v.Links) != 3 {
		t.Fatalf("应有 3 条链接: %v", v.Links)
	}
	// 再掉线：订阅保留缓存链接并标记
	e.b.set(func() { e.b.down = true })
	e.m.check()
	v = e.m.views()[0]
	if len(v.Links) != 3 {
		t.Fatalf("掉线不应丢节点: %v", v.Links)
	}
	for _, s := range v.Servers {
		if s.ID == e.idb && !s.Stale {
			t.Fatal("掉线的 VPS 应标为缓存")
		}
	}
	if sub := readSub(t, e.lp, "carol"); !strings.Contains(sub, "hysteria2-1") {
		t.Fatal("订阅里应保留离线 VPS 的缓存链接")
	}
	// 子机上被手动摘掉：下一轮检查自动重做
	e.b.set(func() { e.b.down = false; delete(e.b.users, "carol") })
	e.m.check()
	e.m.check()
	if len(e.b.files("carol")) != 1 {
		t.Fatal("实际入站与所选不一致时应重做")
	}
	// 落盘权限
	if fileMode(t, filepath.Join(e.m.dir, xusersFile)) != 0600 {
		t.Fatal("xusers.json 应 0600")
	}
	// 重新载入保持状态
	m2, err := newXUserMgr(e.m.dir, e.store)
	if err != nil || len(m2.views()) != 1 || len(m2.views()[0].Links) != 3 {
		t.Fatalf("重新载入失败: %v", err)
	}
}

func TestXUserTrafficSumAndLimitAcrossVPS(t *testing.T) {
	e := newXTestEnv(t)
	e.setLocalTraffic(t, "dave", 1000) // 建之前已有的读数不算
	_, _, err := e.m.save(xSaveReq{Name: "dave", Nodes: []xNode{
		{Server: "local", File: "vless-ws-1.json"},
		{Server: e.ida, File: "vless-reality-1.json"},
		{Server: e.idb, File: "hysteria2-1.json"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	e.m.check() // 第一次读数当基线
	mb := int64(1 << 20)
	e.setLocalTraffic(t, "dave", 1000+300*mb)
	e.a.set(func() { e.a.totals["dave"] = 400 * mb })
	e.b.set(func() { e.b.totals["dave"] = 200 * mb })
	e.m.check()
	v := e.m.views()[0]
	if v.Used != 900*mb {
		t.Fatalf("合计应 900MB，实际 %d", v.Used/mb)
	}
	if sub := readSub(t, e.lp, "dave"); !strings.Contains(sub, urlEscape("已用: 900.00 MB")) {
		t.Fatalf("订阅流量行应是合计: %s", sub)
	}
	xv, _ := os.ReadFile(filepath.Join(e.lp.URLDir, "dave", "dave-xvps"))
	if !strings.Contains(string(xv), `"used":943718400`) {
		t.Fatalf("-xvps 应写合计: %s", xv)
	}
	// 某台计数器归零（统计服务重置）：之前的量不丢
	e.b.set(func() { e.b.totals["dave"] = 10 * mb })
	e.m.check()
	if v = e.m.views()[0]; v.Used != 910*mb {
		t.Fatalf("计数器归零后应 910MB，实际 %d", v.Used/mb)
	}
	// 限额 1GB：未超
	if _, err := e.m.setLimit("dave", "1"); err != nil {
		t.Fatal(err)
	}
	if v = e.m.views()[0]; v.Disabled || v.LimitBytes != 1<<30 {
		t.Fatalf("未超不应停用: %+v", v)
	}
	// 东京离线时超量：在线的立即停用，东京下一轮补
	e.a.set(func() { e.a.down = true })
	e.setLocalTraffic(t, "dave", 1000+800*mb)
	e.m.check() // 读不到东京，按它的缓存读数合计
	if v = e.m.views()[0]; !v.Disabled {
		t.Fatalf("合计超 1GB 应停用: %d MB", v.Used/mb)
	}
	if localHasUser(t, "dave") || len(e.b.files("dave")) != 0 {
		t.Fatal("在线的 VPS 应已停用")
	}
	if len(e.a.files("dave")) != 1 {
		t.Fatal("离线的东京此时还没摘")
	}
	e.a.set(func() { e.a.down = false })
	e.m.check()
	if len(e.a.files("dave")) != 0 {
		t.Fatal("东京恢复后应补停用")
	}
	if sub := readSub(t, e.lp, "dave"); !strings.Contains(sub, urlEscape("剩余流量: 0 B")) {
		t.Fatalf("订阅应显示剩余 0: %s", sub)
	}
	// 停用时链接仍在订阅里（与单机到量停用一致）
	if v = e.m.views()[0]; len(v.Links) != 3 {
		t.Fatalf("停用不丢链接缓存: %v", v.Links)
	}
	// 重置：清零并在每台恢复
	if _, err := e.m.reset("dave"); err != nil {
		t.Fatal(err)
	}
	v = e.m.views()[0]
	if v.Disabled || v.Used != 0 || !localHasUser(t, "dave") || len(e.a.files("dave")) != 1 || len(e.b.files("dave")) != 1 {
		t.Fatalf("重置后应全部恢复: %+v", v)
	}
	// 限额格式
	if _, err := e.m.setLimit("dave", "abc"); err == nil {
		t.Fatal("格式不对应报错")
	}
	if n, _ := parseLimit("500MB"); n != 500*mb {
		t.Fatal("500MB")
	}
	if n, _ := parseLimit("0"); n != 0 {
		t.Fatal("0 不限")
	}
}

// fastCheck 快速轮询：有限额用户用量一到量，同一轮就下发各台摘除，
// 不等整分钟 check；未到量不摘。
func TestXUserFastCheckCutsImmediately(t *testing.T) {
	e := newXTestEnv(t)
	if _, _, err := e.m.save(xSaveReq{Name: "erin", Nodes: []xNode{
		{Server: e.ida, File: "vless-reality-1.json"},
		{Server: e.idb, File: "hysteria2-1.json"},
	}}); err != nil {
		t.Fatal(err)
	}
	e.m.check() // 基线
	if _, err := e.m.setLimit("erin", "1"); err != nil {
		t.Fatal(err)
	}
	mb := int64(1 << 20)
	e.a.set(func() { e.a.totals["erin"] = 600 * mb })
	e.m.fastCheck()
	if e.m.views()[0].Disabled || len(e.a.files("erin")) != 1 {
		t.Fatal("未到量不应停用")
	}
	e.b.set(func() { e.b.totals["erin"] = 500 * mb })
	e.m.fastCheck() // 合计 1100MB > 1GB，这一轮就摘
	if !e.m.views()[0].Disabled || len(e.a.files("erin")) != 0 || len(e.b.files("erin")) != 0 {
		t.Fatal("到量应同一轮下发各台摘除")
	}
	// 恢复同样即时：调高限额后 fastCheck 不重复摘、状态保持恢复
	if _, err := e.m.setLimit("erin", "2"); err != nil {
		t.Fatal(err)
	}
	if e.m.views()[0].Disabled || len(e.a.files("erin")) != 1 || len(e.b.files("erin")) != 1 {
		t.Fatal("调高限额应立即恢复各台")
	}
}

func TestXUserDeleteEverywhereWithOfflineRetry(t *testing.T) {
	e := newXTestEnv(t)
	_, _, err := e.m.save(xSaveReq{Name: "erin", Nodes: []xNode{
		{Server: "local", File: "vless-ws-1.json"},
		{Server: e.ida, File: "vless-reality-1.json"},
		{Server: e.idb, File: "hysteria2-1.json"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	e.b.set(func() { e.b.down = true })
	res, err := e.m.remove("erin")
	if err != nil {
		t.Fatal(err)
	}
	fails := 0
	for _, r := range res {
		if !r.OK {
			fails++
		}
	}
	if fails != 1 || localHasUser(t, "erin") || len(e.a.files("erin")) != 0 {
		t.Fatalf("在线的应删掉，大阪失败: %+v", res)
	}
	if len(e.m.views()) != 0 || pathExists(filepath.Join(e.lp.URLDir, "erin")) || pathExists(filepath.Join(e.lp.NginxUserDir, "erin.conf")) {
		t.Fatal("主面板上的用户与订阅应删掉")
	}
	if _, _, err := e.m.save(xSaveReq{Name: "erin", Nodes: []xNode{{Server: e.ida, File: "trojan-1.json"}}}); err == nil {
		t.Fatal("还在删除中不能重建")
	}
	e.b.set(func() { e.b.down = false })
	e.m.check()
	if len(e.b.files("erin")) != 0 || len(e.m.data.Tombs) != 0 {
		t.Fatal("恢复后应补删")
	}
}

// 每台 VPS 上真实的那一半：只动给定入站，与单机订阅用户重名拒绝。
func TestXUserApplyLocalReal(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	writeTestNode(t, lp, "vless-reality-1.json", vlessRealitySample)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-ws-1.txt"),
		[]byte("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@203.0.113.9:23457?security=tls&sni=node.example.com&type=ws#ws\n"), 0644)
	uuid := "12345678-1234-1234-1234-123456789abc"
	resp, err := xuserApplyLocal(xApplyReq{Name: "zed", UUID: uuid, Files: []string{"vless-ws-1.json", "vless-reality-1.json", "gone-1.json"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(resp.Files, ",") != "vless-reality-1.json,vless-ws-1.json" || strings.Join(resp.Missing, ",") != "gone-1.json" {
		t.Fatalf("入站 / 缺失不对: %+v", resp)
	}
	if len(resp.Links) != 1 || !strings.Contains(resp.Links[0], uuid) {
		t.Fatalf("链接应换上用户 UUID: %v", resp.Links)
	}
	st := xuserStatusLocal(xStatusReq{Users: []xStatusUser{{Name: "zed", UUID: uuid}}})
	if len(st.Users["zed"].Files) != 2 {
		t.Fatalf("status 入站: %+v", st)
	}
	// 取消一个：只摘那一个，原有用户不动
	if _, err := xuserApplyLocal(xApplyReq{Name: "zed", UUID: uuid, Files: []string{"vless-ws-1.json"}}); err != nil {
		t.Fatal(err)
	}
	doc, _ := readNodeDoc("vless-reality-1.json")
	if docHasUser(doc, "zed") || !docHasUser(doc, "vless-reality-user1") {
		t.Fatal("应只摘 zed")
	}
	// 再应用一次不重复加
	_, _ = xuserApplyLocal(xApplyReq{Name: "zed", UUID: uuid, Files: []string{"vless-ws-1.json"}})
	doc, _ = readNodeDoc("vless-ws-1.json")
	n := 0
	for _, u := range inboundUserMaps(firstInbound(doc)) {
		if userDisplayName(u) == "zed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("重复应用不该重复加: %d", n)
	}
	// 删除
	if _, err := xuserApplyLocal(xApplyReq{Name: "zed", Delete: true}); err != nil {
		t.Fatal(err)
	}
	if len(xuserFilesWith("zed")) != 0 {
		t.Fatal("删除后不应还在")
	}
	// 与单机订阅用户重名
	_ = os.MkdirAll(filepath.Join(lp.URLDir, "local-user"), 0755)
	if _, err := xuserApplyLocal(xApplyReq{Name: "local-user", UUID: uuid, Files: []string{"vless-ws-1.json"}}); err == nil {
		t.Fatal("与单机用户重名应拒绝")
	}
	if _, err := xuserApplyLocal(xApplyReq{Name: "bad/name", UUID: uuid}); err == nil {
		t.Fatal("非法用户名")
	}
	if _, err := xuserApplyLocal(xApplyReq{Name: "y", UUID: "x y"}); err == nil {
		t.Fatal("非法 UUID")
	}
}

// 主面板经真实 mTLS 调子机的 /api/xuser/*（子机是同一套处理器）。
func TestXUserRealBackendOverMTLS(t *testing.T) {
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/xuser/nodes", handleXUserNodes)
	mux.HandleFunc("/api/xuser/apply", handleXUserApply)
	mux.HandleFunc("/api/xuser/status", handleXUserStatus)
	dir, _, port := startTestAgent(t, mux)
	store := mustStore(t)
	entR, err := store.pairWith(context.Background(), testConn(t, dir, port), "子机")
	ent := entR.Entry
	if err != nil {
		t.Fatal(err)
	}
	be := realXBackend{store: store}
	nodes, err := be.nodes(ent.ID)
	if err != nil || len(nodes) != 1 || nodes[0].File != "vless-ws-1.json" {
		t.Fatalf("取入站: %v %v", nodes, err)
	}
	if _, err := be.apply(ent.ID, xApplyReq{Name: "q", UUID: "12345678-aaaa-bbbb-cccc-123456789abc", Files: []string{"vless-ws-1.json"}}); err != nil {
		t.Fatal(err)
	}
	st, err := be.status(ent.ID, xStatusReq{Users: []xStatusUser{{Name: "q"}}})
	if err != nil || len(st.Users["q"].Files) != 1 {
		t.Fatalf("status: %+v %v", st, err)
	}
	if _, err := be.apply(ent.ID, xApplyReq{Name: "q", UUID: "bad uuid"}); err == nil || !strings.Contains(err.Error(), "UUID") {
		t.Fatalf("子机的错误要传回来: %v", err)
	}
	// 老版本子机（没有这些接口）
	dir2, _, port2 := startTestAgent(t, http.NotFoundHandler())
	ent2R, _ := store.pairWith(context.Background(), testConn(t, dir2, port2), "老")
	ent2 := ent2R.Entry
	if _, err := be.nodes(ent2.ID); err != errAgentOld {
		t.Fatalf("老子机应提示升级: %v", err)
	}
}
