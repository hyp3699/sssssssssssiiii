package main

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const expiryVlessNode = `{"inbounds":[{"type":"vless","tag":"vless-1","listen":"::","listen_port":23456,
"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555"},
{"name":"bob","uuid":"22222222-3333-4444-5555-666666666666"}]}]}`

const expiryTuicNode = `{"inbounds":[{"type":"tuic","tag":"tuic-1","listen":"::","listen_port":23457,
"users":[{"name":"alice","uuid":"11111111-2222-3333-4444-555555555555","password":"pw-alice"}]}]}`

func setupExpiryUser(t *testing.T) panelLayout {
	t.Helper()
	lp, _ := setupPanel(t)
	writeTestNode(t, lp, "vless-1.json", expiryVlessNode)
	writeTestNode(t, lp, "tuic-1.json", expiryTuicNode)
	dir := filepath.Join(lp.URLDir, "alice")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "alice-uuid"), []byte("alice\n11111111-2222-3333-4444-555555555555\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "alice-path"), []byte("/alicepath"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "alice"), []byte("vless://11111111-2222-3333-4444-555555555555@example.com:23456#vless-1\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "alice-sub"), []byte("old"), 0644)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-1.txt"),
		[]byte("vless://22222222-3333-4444-5555-666666666666@example.com:23456#vless-1\n"), 0644)
	return lp
}

func nodeHasUser(t *testing.T, lp panelLayout, file, name string) bool {
	t.Helper()
	doc, err := readNodeDoc(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, ib := range inboundsOf(doc) {
		for _, u := range inboundUserMaps(ib) {
			if userDisplayName(u) == name {
				return true
			}
		}
	}
	return false
}

func TestExpireDisableAndRenewRestore(t *testing.T) {
	lp := setupExpiryUser(t)
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	if err := setUserLimit("alice", yesterday, 0); err != nil {
		t.Fatalf("设置过期日期失败: %v", err)
	}
	if nodeHasUser(t, lp, "vless-1.json", "alice") || nodeHasUser(t, lp, "tuic-1.json", "alice") {
		t.Fatal("过期后 alice 还在入站里")
	}
	if !nodeHasUser(t, lp, "vless-1.json", "bob") {
		t.Fatal("bob 被误摘")
	}
	e := userLimitOf("alice")
	if !e.DisabledByExpire || len(e.Saved) != 2 {
		t.Fatalf("备份不对: %+v", e)
	}
	// 列表里能看到已过期（才能续期）
	found := false
	for _, u := range listUsers().Users {
		if u.Name == "alice" {
			found = true
			if !u.Expired || !u.Missing {
				t.Fatalf("alice 应标已过期且不在入站: %+v", u)
			}
		}
		if u.Name == "bob" && (u.Expired || u.DaysLeft != -1 || u.IPLimit != 0) {
			t.Fatalf("存量用户 bob 默认应不限期不限 IP: %+v", u)
		}
	}
	if !found {
		t.Fatal("过期用户没出现在用户列表")
	}
	for _, s := range listSubscribers() {
		if s.Name == "alice" && !s.Expired {
			t.Fatal("订阅用户 alice 应标已过期")
		}
	}
	// 订阅文件只剩备注行，不下发节点
	blob, _ := os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice-sub"))
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(blob)))
	if err != nil || strings.Contains(string(dec), "example.com") || !strings.Contains(string(dec), "已过期") {
		t.Fatalf("过期订阅文件不对: %q err=%v", dec, err)
	}
	// JSON 订阅不下发
	rec := httptest.NewRecorder()
	handleSubJSON(rec, httptest.NewRequest(http.MethodGet, "/sub-json/alice", nil))
	if strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("过期 JSON 订阅应为 []，实际 %s", rec.Body.String())
	}
	// 对账幂等：再跑一次不重复备份
	if err := reconcileUserLimits(time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := len(userLimitOf("alice").Saved); got != 2 {
		t.Fatalf("对账重复备份: %d", got)
	}

	// 续期恢复
	future := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	if err := setUserLimit("alice", future, 0); err != nil {
		t.Fatalf("续期失败: %v", err)
	}
	if !nodeHasUser(t, lp, "vless-1.json", "alice") || !nodeHasUser(t, lp, "tuic-1.json", "alice") {
		t.Fatal("续期后 alice 没恢复到入站")
	}
	e = userLimitOf("alice")
	if e.DisabledByExpire || len(e.Saved) != 0 {
		t.Fatalf("恢复后备份应清掉: %+v", e)
	}
	if e.ExpireAt != future || expireDaysLeft(&e, time.Now()) <= 0 {
		t.Fatalf("续期日期/剩余天数不对: %+v", e)
	}
	blob, _ = os.ReadFile(filepath.Join(lp.URLDir, "alice", "alice-sub"))
	dec, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(string(blob)))
	if !strings.Contains(string(dec), "example.com") {
		t.Fatalf("续期后订阅应恢复节点: %q", dec)
	}
}

func TestExpireDeletedUserNotResurrected(t *testing.T) {
	lp := setupExpiryUser(t)
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	if err := setUserLimit("alice", yesterday, 0); err != nil {
		t.Fatal(err)
	}
	if err := deleteSubscriber("alice", false); err != nil {
		t.Fatalf("删用户失败: %v", err)
	}
	if _, ok := loadUserLimits().Users["alice"]; ok {
		t.Fatal("删用户后到期记录应清掉")
	}
	if err := reconcileUserLimits(time.Now()); err != nil {
		t.Fatal(err)
	}
	if nodeHasUser(t, lp, "vless-1.json", "alice") {
		t.Fatal("已删用户被到期恢复复活")
	}
}

func TestExpireWhileTrafficDisabled(t *testing.T) {
	lp := setupExpiryUser(t)
	// 模拟流量到量先停用：alice 已不在入站（手动摘掉 vless 里的，tuic 同理）
	for _, f := range []string{"vless-1.json", "tuic-1.json"} {
		doc, _ := readNodeDoc(f)
		for _, ib := range inboundsOf(doc) {
			var kept []any
			for _, u := range ib["users"].([]any) {
				if userDisplayName(obj(u)) != "alice" {
					kept = append(kept, u)
				}
			}
			ib["users"] = kept
		}
		if err := saveNodeDoc(f, doc); err != nil {
			t.Fatal(err)
		}
	}
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	if err := setUserLimit("alice", yesterday, 0); err != nil {
		t.Fatal(err)
	}
	e := userLimitOf("alice")
	if !e.DisabledByExpire || len(e.Saved) != 0 {
		t.Fatalf("流量停用期间到期不应生成自己的备份: %+v", e)
	}
	// 续期不该把流量停用的用户放回来
	future := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	if err := setUserLimit("alice", future, 0); err != nil {
		t.Fatal(err)
	}
	if nodeHasUser(t, lp, "vless-1.json", "alice") {
		t.Fatal("续期把流量停用的用户误恢复")
	}
}

func TestExpireDateBoundaryAndDefaults(t *testing.T) {
	now := time.Date(2026, 12, 18, 15, 0, 0, 0, time.Local)
	cases := []struct {
		expire  string
		expired bool
		days    int
	}{
		{"", false, -1},
		{"2026-12-18", false, 1}, // 到期日当天有效
		{"2026-12-17", true, 0},
		{"2026-12-25", false, 8},
		{"bad-date", false, -1},
	}
	for _, c := range cases {
		e := &userLimitEntry{ExpireAt: c.expire}
		if got := entryExpired(e, now); got != c.expired {
			t.Errorf("entryExpired(%q)=%v，想要 %v", c.expire, got, c.expired)
		}
		if got := expireDaysLeft(e, now); got != c.days {
			t.Errorf("expireDaysLeft(%q)=%d，想要 %d", c.expire, got, c.days)
		}
	}
	// 存量用户（无记录）对账不做任何事
	lp := setupExpiryUser(t)
	if err := reconcileUserLimits(time.Now()); err != nil {
		t.Fatal(err)
	}
	if !nodeHasUser(t, lp, "vless-1.json", "alice") {
		t.Fatal("无记录用户被对账动了")
	}
	if err := setUserLimit("alice", "2027-13-40", 0); err == nil {
		t.Fatal("非法日期应报错")
	}
	if err := setUserLimit("alice", "", 101); err == nil {
		t.Fatal("IP 上限超范围应报错")
	}
	// 内核不支持 bandwidth-limiter 时设 IP 限制应明确报错，不做假限制
	if err := setUserLimit("alice", "", 2); err == nil || !strings.Contains(err.Error(), "bandwidth-limiter") {
		t.Fatalf("无 limiter 内核设 IP 限制应报错，实际 %v", err)
	}
}

func TestIPLimitKicks(t *testing.T) {
	base := time.Date(2026, 12, 18, 10, 0, 0, 0, time.Local)
	conns := []clashConn{
		{ID: "a1", User: "alice", SourceIP: "1.1.1.1", Start: base},
		{ID: "a2", User: "alice", SourceIP: "2.2.2.2", Start: base.Add(time.Minute)},
		{ID: "a3", User: "alice", SourceIP: "3.3.3.3", Start: base.Add(2 * time.Minute)},
		{ID: "a4", User: "alice", SourceIP: "3.3.3.3", Start: base.Add(3 * time.Minute)},
		{ID: "a5", User: "alice", SourceIP: "1.1.1.1", Start: base.Add(4 * time.Minute)},
		{ID: "b1", User: "bob", SourceIP: "9.9.9.9", Start: base},
		{ID: "b2", User: "bob", SourceIP: "8.8.8.8", Start: base},
		{ID: "x1", User: "", SourceIP: "7.7.7.7", Start: base},
	}
	kick, online := ipLimitKicks(conns, map[string]int{"alice": 2}, nil)
	if strings.Join(kick, ",") != "a3,a4" {
		t.Fatalf("应踢最新 IP 的连接 a3,a4，实际 %v", kick)
	}
	if len(online["alice"]) != 3 || online["alice"][0] != "1.1.1.1" {
		t.Fatalf("在线 IP 不对: %v", online)
	}
	// 上限内不踢
	kick, _ = ipLimitKicks(conns, map[string]int{"alice": 3}, nil)
	if len(kick) != 0 {
		t.Fatalf("上限内不应踢: %v", kick)
	}
}

func TestParseClashConns(t *testing.T) {
	blob := []byte(`{"connections":[
		{"id":"id1","rule":"auth_user=alice => route(limit-users)","start":"2026-12-18T08:44:32.938048003Z",
		 "metadata":{"sourceIP":"203.0.113.7","type":"vless/vless-1"}},
		{"id":"id2","rule":"final","start":"2026-12-18T08:44:33Z",
		 "metadata":{"sourceIP":"203.0.113.8","type":"vless/vless-1"}}]}`)
	conns := parseClashConns(blob)
	if len(conns) != 2 || conns[0].User != "alice" || conns[0].SourceIP != "203.0.113.7" {
		t.Fatalf("解析不对: %+v", conns)
	}
	if conns[1].User != "" {
		t.Fatalf("final 规则不该认出用户: %+v", conns[1])
	}
}

func TestLimiterDocIncludesIPUser(t *testing.T) {
	lp := setupExpiryUser(t)
	st := &userLimitStore{Users: map[string]*userLimitEntry{"alice": {IPLimit: 2}}}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	doc := buildLimiterDoc(lp.ConfDir, map[string]map[string]any{
		"bob": {"speed": "10MB", "mode": "upload"},
	})
	if doc == nil {
		t.Fatal("有 IP 受限用户时 limiter 文档不应为空")
	}
	blob, _ := json.Marshal(doc)
	s := string(blob)
	for _, want := range []string{`"name":"alice"`, `"speed":"10000MB"`, `"name":"bob"`, `"speed":"10MB"`,
		`"auth_user":["alice"]`, `"auth_user":["bob"]`} {
		if !strings.Contains(s, want) {
			t.Errorf("limiter 文档缺 %s: %s", want, s)
		}
	}
	// 没有任何限速/IP 用户时仍为 nil（存量行为不变）
	_ = os.Remove(userLimitsPath())
	if doc := buildLimiterDoc(lp.ConfDir, nil); doc != nil {
		t.Fatalf("无限制用户时应返回 nil: %v", doc)
	}
}

// 到期停用必须连 WireGuard peer 一起摘（否则过期用户走 WG 还能连），
// 续期恢复同一身份（密钥/地址不变）。
func TestExpireDisablesWGPeer(t *testing.T) {
	lp := setupExpiryUser(t)
	// 手工造一个 WG 节点 + alice peer（走真实存储与配置形态）
	priv, pub, err := newWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	peerPriv, peerPub, err := newWGKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, subnet, _ := net.ParseCIDR("10.66.66.0/24")
	doc := buildWGDoc("wireguard-1", 51820, 1280, subnet, priv,
		[]wgPeer{{Name: "alice", PrivateKey: peerPriv, PublicKey: peerPub, Address: "10.66.66.2"}})
	blob, _ := json.Marshal(doc)
	writeTestNode(t, lp, "wireguard-1.json", string(blob))
	if err := saveWGStore(wgStore{Nodes: map[string][]wgPeer{
		"wireguard-1": {{Name: "alice", PrivateKey: peerPriv, PublicKey: peerPub, Address: "10.66.66.2"}},
	}}); err != nil {
		t.Fatal(err)
	}
	_ = pub
	wgPeerCount := func() int {
		d, err := readNodeDoc("wireguard-1.json")
		if err != nil {
			t.Fatal(err)
		}
		peers, _ := endpointOf(d)["peers"].([]any)
		return len(peers)
	}
	if wgPeerCount() != 1 {
		t.Fatal("初始 WG peer 应为 1")
	}
	yesterday := time.Now().AddDate(0, 0, -1).Format("2006-01-02")
	if err := setUserLimit("alice", yesterday, 0); err != nil {
		t.Fatalf("设置过期失败: %v", err)
	}
	if wgPeerCount() != 0 {
		t.Fatal("过期后 WG peer 还在 endpoint 里，过期用户还能连")
	}
	p, ok := wgPeerOf("wireguard-1", "alice")
	if !ok || !p.Disabled || p.PrivateKey != peerPriv || p.Address != "10.66.66.2" {
		t.Fatalf("peer 身份应保留且标停用: %+v ok=%v", p, ok)
	}
	tomorrow := time.Now().AddDate(0, 0, 30).Format("2006-01-02")
	if err := setUserLimit("alice", tomorrow, 0); err != nil {
		t.Fatalf("续期失败: %v", err)
	}
	if wgPeerCount() != 1 {
		t.Fatal("续期后 WG peer 没恢复")
	}
	p, _ = wgPeerOf("wireguard-1", "alice")
	if p.Disabled || p.PrivateKey != peerPriv {
		t.Fatalf("续期后 peer 应恢复且身份不变: %+v", p)
	}
}
