package main

import (
	"net"
	"testing"
)

// TestFilterLocalIPs：IPv4 与全局 IPv6 都留；回环、链路本地、多播不要；去重；IPv4 在前。
func TestFilterLocalIPs(t *testing.T) {
	mustIPNet := func(s string) *net.IPNet {
		t.Helper()
		ip, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("解析 %s 失败: %v", s, err)
		}
		// ParseCIDR 返回的 ipnet.IP 是掩码后的网段地址，要用解析出的主机 IP
		return &net.IPNet{IP: ip, Mask: ipnet.Mask}
	}
	addrs := []net.Addr{
		mustIPNet("127.0.0.1/8"),
		mustIPNet("10.0.0.5/24"),
		mustIPNet("203.0.113.9/24"),
		mustIPNet("203.0.113.9/24"), // 重复
		mustIPNet("::1/128"),
		mustIPNet("fe80::1/64"),           // 链路本地，不列
		mustIPNet("169.254.10.20/16"),     // 链路本地，不列
		mustIPNet("2001:db8::1/64"),       // 全局 IPv6，列
		mustIPNet("2400:cb00:1234::1/64"), // 全局 IPv6，列
		mustIPNet("ff02::1/8"),            // 多播，不列
	}
	got := filterLocalIPs(addrs)
	want := []string{"10.0.0.5", "203.0.113.9", "2001:db8::1", "2400:cb00:1234::1"}
	if len(got) != len(want) {
		t.Fatalf("应为 %v，实际 %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 个应为 %s，实际 %s（完整 %v）", i, want[i], got[i], got)
		}
	}
}

// TestCertIPOptions：公网 IP 在最前，后面是本机网卡上的公网地址（去重），
// IPv6 也在里面；内网/私有地址（10/172.16/192.168 等）不列。
func TestCertIPOptions(t *testing.T) {
	_, _ = setupPanel(t)
	setPublicIPOverride("203.0.113.9")
	t.Cleanup(func() { setPublicIPOverride("") })
	old := localIPAddrs
	localIPAddrs = func() ([]net.Addr, error) {
		mk := func(s string) *net.IPNet {
			ip, ipnet, err := net.ParseCIDR(s)
			if err != nil {
				t.Fatalf("解析 %s 失败: %v", s, err)
			}
			return &net.IPNet{IP: ip, Mask: ipnet.Mask}
		}
		return []net.Addr{mk("10.0.0.5/24"), mk("2001:db8::1/64"), mk("fe80::1/64"), mk("203.0.113.9/24")}, nil
	}
	t.Cleanup(func() { localIPAddrs = old })
	got := certIPOptions()
	want := []string{"203.0.113.9", "2001:db8::1"}
	if len(got) != len(want) {
		t.Fatalf("应为 %v，实际 %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 个应为 %s，实际 %s（完整 %v）", i, want[i], got[i], got)
		}
	}
}

// TestCertIPOptionsFiltersPrivate：申请 IP 证书的列表只留公网 IP，
// 10/8、172.16/12、192.168/16、127/8、169.254/16、::1、fe80::/10、fc00::/7
// 这些私有/保留段全部滤掉，公网 IPv4/IPv6 保留。
func TestCertIPOptionsFiltersPrivate(t *testing.T) {
	_, _ = setupPanel(t)
	setPublicIPOverride("203.0.113.9")
	t.Cleanup(func() { setPublicIPOverride("") })
	old := localIPAddrs
	localIPAddrs = func() ([]net.Addr, error) {
		mk := func(s string) *net.IPNet {
			ip, ipnet, err := net.ParseCIDR(s)
			if err != nil {
				t.Fatalf("解析 %s 失败: %v", s, err)
			}
			return &net.IPNet{IP: ip, Mask: ipnet.Mask}
		}
		return []net.Addr{
			mk("10.0.0.5/24"),          // 私有，不列
			mk("172.16.0.9/16"),        // 私有，不列
			mk("172.17.0.1/16"),        // Docker 网桥，不列
			mk("172.31.255.1/16"),      // 私有，不列
			mk("192.168.1.100/24"),     // 私有，不列
			mk("169.254.1.1/16"),       // 链路本地，不列
			mk("127.0.0.1/8"),          // 回环，不列
			mk("::1/128"),              // 回环，不列
			mk("fe80::1/64"),           // 链路本地，不列
			mk("fc00::1/7"),            // 唯一本地，不列
			mk("fd00::5/8"),            // 唯一本地，不列
			mk("8.8.8.8/24"),           // 公网 IPv4，列
			mk("2001:db8::1/64"),       // 公网 IPv6，列
			mk("2400:cb00:1234::1/64"), // 公网 IPv6，列
		}, nil
	}
	t.Cleanup(func() { localIPAddrs = old })
	got := certIPOptions()
	want := []string{"203.0.113.9", "8.8.8.8", "2001:db8::1", "2400:cb00:1234::1"}
	if len(got) != len(want) {
		t.Fatalf("应为 %v，实际 %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 个应为 %s，实际 %s（完整 %v）", i, want[i], got[i], got)
		}
	}
}

// TestCertIPOptionsNoPublicIP：一个公网 IP 都没有时返回空（前端提示
// “未检测到公网 IP”），连显式指定的私有 override 也不列。
func TestCertIPOptionsNoPublicIP(t *testing.T) {
	_, _ = setupPanel(t)
	setPublicIPOverride("10.1.2.3")
	t.Cleanup(func() { setPublicIPOverride("") })
	old := localIPAddrs
	localIPAddrs = func() ([]net.Addr, error) {
		mk := func(s string) *net.IPNet {
			ip, ipnet, err := net.ParseCIDR(s)
			if err != nil {
				t.Fatalf("解析 %s 失败: %v", s, err)
			}
			return &net.IPNet{IP: ip, Mask: ipnet.Mask}
		}
		return []net.Addr{mk("10.0.0.5/24"), mk("172.17.0.1/16"), mk("192.168.1.1/24"), mk("fc00::1/7")}, nil
	}
	t.Cleanup(func() { localIPAddrs = old })
	if got := certIPOptions(); len(got) != 0 {
		t.Fatalf("没有公网 IP 时应返回空，实际 %v", got)
	}
}
