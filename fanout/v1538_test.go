package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 切换协议后单元留在旧 kind-number 上：新建同 kind 入站不能复用那个编号，
// 删除新入站也不能拆掉别人的隧道单元。
func TestDeleteNodeKeepsOtherQuickUnit(t *testing.T) {
	lp, _ := setupPanel(t)
	n1, err := createNode(nodeCreateSpec{Kind: "vless-ws"})
	if err != nil {
		t.Fatal(err)
	}
	// vless-ws-N 由 cf-quick-vmess-ws-1 服务
	unit := "cf-quick-vmess-ws-1"
	_ = os.MkdirAll(lp.QuickUnitDir, 0755)
	_ = os.MkdirAll(lp.QuickDir, 0755)
	if err := os.WriteFile(filepath.Join(lp.QuickUnitDir, unit+".service"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(quickDedicatedPath(n1.Kind, n1.Number), []byte(unit+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if got := nextNodeNumber("vmess-ws"); got != 2 {
		t.Fatalf("编号 1 的单元被占用，应跳到 2，实际 %d", got)
	}
	// 老数据里已经有撞名的 vmess-ws-1：删它不能拆掉别人的单元
	n2, err := createNode(nodeCreateSpec{Kind: "vmess-ws"})
	if err != nil {
		t.Fatal(err)
	}
	if n2.Number == 1 {
		t.Fatalf("新入站不应拿到编号 1")
	}
	if err := os.Rename(filepath.Join(lp.ConfDir, n2.File), filepath.Join(lp.ConfDir, "vmess-ws-1.json")); err != nil {
		t.Fatal(err)
	}
	_ = deleteNode("vmess-ws-1.json", false)
	if !pathExists(filepath.Join(lp.QuickUnitDir, unit+".service")) {
		t.Fatal("删别的入站把隧道单元也拆了")
	}
	if !pathExists(quickDedicatedPath(n1.Kind, n1.Number)) {
		t.Fatal("绑定标记被删了")
	}
}

func TestDeleteNodeKeepsSharedUserAndPort(t *testing.T) {
	setupPanel(t)
	others := []*node{{File: "a.json", Port: 2053, Users: []nodeUser{{Name: "alice"}}}}
	if !portUsedBy(others, 2053) || portUsedBy(others, 2054) {
		t.Fatal("portUsedBy 不对")
	}
	if !userUsedBy(others, "alice") || userUsedBy(others, "bob") {
		t.Fatal("userUsedBy 不对")
	}
}
