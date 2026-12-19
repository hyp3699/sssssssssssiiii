package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// v1.7.4：防火墙服务在跑不等于在拦。nftables input 策略是 accept（或没有规则）
// 时就什么都没挡，卡片要报「未拦截」而不是「运行」。
func TestV174FirewallBriefBlocking(t *testing.T) {
	oldInstalled, oldActive, oldBlocking := unitInstalledFn, unitActiveFn, firewallBlockingFn
	blocking := false
	unitInstalledFn = func(u string) bool { return u == "nftables" }
	unitActiveFn = func(u string) bool { return u == "nftables" }
	firewallBlockingFn = func(string) bool { return blocking }
	t.Cleanup(func() {
		unitInstalledFn, unitActiveFn, firewallBlockingFn = oldInstalled, oldActive, oldBlocking
		invalidateServiceCaches()
	})
	invalidateServiceCaches()

	fw := firewallBrief()
	if fw.Name != "nftables" || !fw.Running || fw.Blocking == nil || *fw.Blocking {
		t.Fatalf("policy accept 时应在跑但不算在拦: %+v", fw)
	}

	// 真的在拦：Blocking true
	blocking = true
	invalidateServiceCaches()
	fw = firewallBrief()
	if fw.Blocking == nil || !*fw.Blocking {
		t.Fatalf("policy drop 时应算在拦: %+v", fw)
	}

	// 装着 ufw 就报 ufw；运行与拦截分开
	unitInstalledFn = func(u string) bool { return u == "ufw" }
	unitActiveFn = func(string) bool { return true }
	blocking = false
	invalidateServiceCaches()
	fw = firewallBrief()
	if fw.Name != "ufw" || !fw.Running || fw.Blocking == nil || *fw.Blocking {
		t.Fatalf("ufw 没启用时应在跑但不算在拦: %+v", fw)
	}
}

// 真命令输出怎么判：nft 看 input 链策略，ufw 看 ufw status，firewalld 看 firewall-cmd --state。
func TestV174FirewallBlockingDetectsState(t *testing.T) {
	_, fake := setupPanel(t)
	fake.out["nft list chain inet filter input"] = "chain input {\n\ttype filter hook input priority filter; policy accept; \n}\n"
	if firewallBlocking("nftables") {
		t.Fatal("policy accept 不该算在拦")
	}
	fake.out["nft list chain inet filter input"] = "chain input {\n\ttype filter hook input priority filter; policy drop; \n}\n"
	if !firewallBlocking("nftables") {
		t.Fatal("policy drop 应算在拦")
	}
	fake.out["ufw status"] = "Status: inactive\n"
	if firewallBlocking("ufw") {
		t.Fatal("ufw 没启用不该算在拦")
	}
	fake.out["ufw status"] = "Status: active\n"
	if !firewallBlocking("ufw") {
		t.Fatal("ufw 启用应算在拦")
	}
	fake.out["firewall-cmd --state"] = "running\n"
	if !firewallBlocking("firewalld") {
		t.Fatal("firewalld 在跑应算在拦")
	}
	fake.out["firewall-cmd --state"] = "not running\n"
	if firewallBlocking("firewalld") {
		t.Fatal("firewalld 没在跑不该算在拦")
	}
}

// 卡片 JSON：只有防火墙这一项带 blocking，别的服务不带（老面板读到也不受影响）。
func TestV174SvcBriefBlockingJSON(t *testing.T) {
	no := false
	b, _ := json.Marshal([]svcBrief{
		{Name: "nginx", Running: true},
		{Name: "nftables", Running: true, Blocking: &no},
	})
	s := string(b)
	if !strings.Contains(s, `"blocking":false`) {
		t.Fatalf("防火墙应带 blocking:false: %s", s)
	}
	if strings.Contains(s, `"name":"nginx","running":true,"blocking"`) {
		t.Fatalf("别的服务不该带 blocking: %s", s)
	}
}
