package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// tunnelDNSServer 是隧道内 DNS 服务器（S2）：域名解析必须在隧道内做，
// 直接问这个地址，不走母机解析器——以前 Go 解析器在母机 netns 里
// 读母机 /etc/resolv.conf，访问的域名全暴露给母机 DNS。
// 与 /etc/netns/<ns>/resolv.conf 里的地址一致；S1 的防泄漏开关
// 也放行去它的 UDP/53。做成变量是为让单测能指到本地假 DNS。
var tunnelDNSServer = "8.8.8.8:53"

// dialerInNetns 返回一个在指定 netns 内建立出站连接的 dial 函数。
// 每次拨号都要切一次 netns，因为 socket 的归属在创建时确定。
func dialerInNetns(nsName string) func(network, addr string) (net.Conn, error) {
	return func(network, addr string) (net.Conn, error) {
		type result struct {
			conn net.Conn
			err  error
		}
		ch := make(chan result, 1)

		go func() {
			runtime.LockOSThread()

			origin, err := os.Open("/proc/self/ns/net")
			if err != nil {
				ch <- result{nil, err}
				return
			}
			defer origin.Close()

			target, err := os.Open("/var/run/netns/" + nsName)
			if err != nil {
				ch <- result{nil, err}
				return
			}
			defer target.Close()

			if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
				ch <- result{nil, err}
				return
			}

			// S2：域名先在隧道内解析成 IP 再拨号。net.Dial 自带的解析
			// 会跑到别的 goroutine/线程上，用的是母机解析器——
			// 域名就泄漏了。这里解析失败就直接报错，不回退到母机解析。
			dialAddr := addr
			if resolved, rerr := resolveAddrInNetns(addr); rerr != nil {
				_ = unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET)
				runtime.UnlockOSThread()
				ch <- result{nil, fmt.Errorf("隧道内解析 %s 失败: %w", addr, rerr)}
				return
			} else {
				dialAddr = resolved
			}

			// 隧道内只有 IPv4 路由。不限定的话 net.Dial 可能选中 AAAA 记录，
			// 那条连接会绕开隧道从母机的 IPv6 出去，暴露真实地址。
			conn, dialErr := net.Dial(forceIPv4Network(network), dialAddr)

			if err := unix.Setns(int(origin.Fd()), unix.CLONE_NEWNET); err != nil {
				if conn != nil {
					conn.Close()
				}
				ch <- result{nil, err}
				return
			}

			runtime.UnlockOSThread()
			ch <- result{conn, dialErr}
		}()

		r := <-ch
		return r.conn, r.err
	}
}

// resolveAddrInNetns 把 "域名:端口" 里的域名在当前线程的 netns 内
// 解析成 IP。已经是 IP 字面量、或地址拆不开时原样返回。
// 调用方必须已经切进目标 netns（dialerInNetns 里 Setns 之后调）。
func resolveAddrInNetns(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, nil
	}
	if host == "" || net.ParseIP(host) != nil {
		return addr, nil
	}
	ip, err := dnsQueryA(tunnelDNSServer, host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// dnsDial 是 DNS 查询用的 UDP 拨号（变量版：单测里换成内存管道，
// 沙箱禁了 UDP 回环，真实 UDP 在服务器上验）。
var dnsDial = func(network, address string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, address, timeout)
}

// dnsQueryA 向 server 发一次手写 DNS A 查询（UDP），返回第一个 A 记录。
// 不用 net.Resolver：它会按母机 /etc/resolv.conf 走，还可能起 cgo
// 解析——那正是 S2 要修的泄漏。只问 A，不问 AAAA（隧道内无 IPv6）。
func dnsQueryA(server, host string) (net.IP, error) {
	id := make([]byte, 2)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	var q bytes.Buffer
	_ = binary.Write(&q, binary.BigEndian, uint16(id[0])<<8|uint16(id[1]))
	_ = binary.Write(&q, binary.BigEndian, uint16(0x0100)) // RD
	_ = binary.Write(&q, binary.BigEndian, uint16(1))      // QDCOUNT
	_ = binary.Write(&q, binary.BigEndian, uint16(0))      // ANCOUNT
	_ = binary.Write(&q, binary.BigEndian, uint16(0))      // NSCOUNT
	_ = binary.Write(&q, binary.BigEndian, uint16(0))      // ARCOUNT
	for _, label := range splitDNSLabels(host) {
		q.WriteByte(byte(len(label)))
		q.WriteString(label)
	}
	q.WriteByte(0)
	_ = binary.Write(&q, binary.BigEndian, uint16(1)) // QTYPE A
	_ = binary.Write(&q, binary.BigEndian, uint16(1)) // QCLASS IN

	conn, err := dnsDial("udp", server, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(q.Bytes()); err != nil {
		return nil, err
	}
	resp := make([]byte, 2048)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	return parseDNSAResponse(resp[:n], binary.BigEndian.Uint16(id))
}

func splitDNSLabels(host string) []string {
	var out []string
	for _, l := range bytes.Split([]byte(host), []byte(".")) {
		if len(l) > 0 {
			out = append(out, string(l))
		}
	}
	if len(out) == 0 {
		return []string{host}
	}
	return out
}

// dnsSkipName 跳过 DNS 报文里的一个域名（含压缩指针），返回跳过后的偏移。
func dnsSkipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, fmt.Errorf("DNS 报文截断")
		}
		b := msg[off]
		switch {
		case b == 0:
			return off + 1, nil
		case b&0xC0 == 0xC0:
			// 压缩指针：两字节，到此为止
			if off+1 >= len(msg) {
				return 0, fmt.Errorf("DNS 报文截断")
			}
			return off + 2, nil
		default:
			off += 1 + int(b)
		}
	}
}

// parseDNSAResponse 从 DNS 响应里取第一个 A 记录（处理压缩指针与 CNAME）。
func parseDNSAResponse(msg []byte, wantID uint16) (net.IP, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("DNS 响应太短")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != wantID {
		return nil, fmt.Errorf("DNS 响应 ID 对不上")
	}
	if msg[3]&0x0F != 0 {
		return nil, fmt.Errorf("DNS 查询失败（RCODE %d）", msg[3]&0x0F)
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		var err error
		off, err = dnsSkipName(msg, off)
		if err != nil {
			return nil, err
		}
		off += 4 // QTYPE + QCLASS
		if off > len(msg) {
			return nil, fmt.Errorf("DNS 报文截断")
		}
	}
	for i := 0; i < an; i++ {
		var err error
		off, err = dnsSkipName(msg, off)
		if err != nil {
			return nil, err
		}
		if off+10 > len(msg) {
			return nil, fmt.Errorf("DNS 报文截断")
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, fmt.Errorf("DNS 报文截断")
		}
		if typ == 1 && rdlen == 4 {
			return net.IPv4(msg[off], msg[off+1], msg[off+2], msg[off+3]), nil
		}
		off += rdlen // CNAME 等其他类型跳过，继续找 A 记录
	}
	return nil, fmt.Errorf("DNS 响应里没有 A 记录")
}

// forceIPv4Network 把 tcp/udp 收敛成 tcp4/udp4，已经指定版本的原样返回。
func forceIPv4Network(network string) string {
	switch network {
	case "tcp":
		return "tcp4"
	case "udp":
		return "udp4"
	}
	return network
}
