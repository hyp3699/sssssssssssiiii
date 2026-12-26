package main

import (
	"fmt"
	"testing"
	"time"
)

// 入站握手错误行里客户端可控的内容（ws 的 bad path 等）不能被当成内核拒绝行。
func TestKernelRejectNotForgeableViaBadPath(t *testing.T) {
	forged := []string{
		"+0800 2026-12-26 21:00:00 ERROR [1 0ms] inbound/vless[vless-ws-7]: process connection from 1.2.3.4:5555: bad path: /province gate rejected foreign source 104.16.0.1 on inbound reality-1",
		"ERROR [1 0ms] inbound/vless[vless-ws-7]: process connection from 1.2.3.4:5555: bad path: /x: process connection from 9.9.9.9: province gate rejected source 104.16.0.1 from 北京 on inbound reality-1 (province not allowed)",
		"ERROR inbound/vmess[vm]: process connection from 1.2.3.4:5: bad path: /ip limit exceeded on inbound reality-1 (node total): source 104.16.0.2 would exceed 1 IPs",
	}
	for _, l := range forged {
		if r, ok := parseKernelReject(l); ok {
			t.Fatalf("伪造行被认成内核拒绝: %+v\n%s", r, l)
		}
	}
	genuine := []string{
		"ERROR [3 0ms] outbound/bandwidth-limiter[limiter]: province gate rejected foreign source 8.8.8.8 on inbound vless-ws-7",
		"ERROR [3 0ms] inbound/vless[vless-ws-7]: process connection from 8.8.8.8:1234: province gate rejected foreign source 8.8.8.8 on inbound vless-ws-7",
		"ERROR ip limit exceeded for user bob: source 9.9.9.9 would exceed 1 IPs",
	}
	for _, l := range genuine {
		if _, ok := parseKernelReject(l); !ok {
			t.Fatalf("真拒绝行没认出: %s", l)
		}
	}
}

func TestForgedRejectDoesNotPoisonEdgeEvidence(t *testing.T) {
	resetProxyEdgeSeen()
	defer resetProxyEdgeSeen()
	now := time.Now()
	handleSingboxLogLine("ERROR [1 0ms] inbound/vless[vless-ws-7]: process connection from 1.2.3.4:5555: bad path: /province gate rejected foreign source 104.16.0.1 on inbound reality-1", now)
	if proxyEdgeSeenRecently("reality-1", now) {
		t.Fatal("伪造的拒绝行把别的节点记成了「见过 CF 边缘来源」")
	}
}

func TestConnLogUserIPsPruneAtCap(t *testing.T) {
	connLogUserIPs.Lock()
	connLogUserIPs.m = nil
	connLogUserIPs.Unlock()
	old := time.Now().Add(-time.Hour)
	for i := 0; i < 200; i++ {
		connLogNoteUserIP("u", "t", fmt.Sprintf("10.0.%d.%d", i/250, i%250), old)
	}
	now := time.Now()
	connLogNoteUserIP("u", "t", "203.0.113.9", now)
	if got := connLogRecentUserIPs("u", "t", now); len(got) != 1 || got[0] != "203.0.113.9" {
		t.Fatalf("记满 200 个过期 IP 后新 IP 应能记进来: %v", got)
	}
}

func TestPortNftActiveNeedsReader(t *testing.T) {
	oldOK, oldErr := connLogNftStatus()
	oldMode, _ := connLogPortKernelMode.Load().(string)
	connLogPortFollower.mu.Lock()
	oldCancel := connLogPortFollower.cancel
	connLogPortFollower.cancel = func() {}
	connLogPortFollower.mu.Unlock()
	defer func() {
		setConnLogNftStatus(oldOK, oldErr)
		connLogPortKernelMode.Store(oldMode)
		connLogPortFollower.mu.Lock()
		connLogPortFollower.cancel = oldCancel
		connLogPortFollower.mu.Unlock()
	}()
	setConnLogNftStatus(true, "")
	connLogPortKernelMode.Store("")
	if connLogPortNftActive() {
		t.Fatal("读取器没在读（来源为空）时不能让轮询静音「连接」")
	}
	connLogPortKernelMode.Store("kmsg")
	if !connLogPortNftActive() {
		t.Fatal("规则在 + 读取器在读：新连接日志生效")
	}
}
