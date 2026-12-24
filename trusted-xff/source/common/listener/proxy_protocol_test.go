package listener

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// proxyTestServer starts a wrapped listener on loopback and returns
// its address plus a channel of accepted connections (or errors).
func proxyTestServer(t *testing.T, acceptNoHeader bool) (string, chan net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := wrapProxyProtocolListener(listener, acceptNoHeader, nil)
	t.Cleanup(func() { wrapped.Close() })
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			conn, err := wrapped.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	return listener.Addr().String(), accepted
}

func dialAndWrite(t *testing.T, addr string, payload []byte) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	return conn
}

func acceptOne(t *testing.T, accepted chan net.Conn) net.Conn {
	t.Helper()
	select {
	case conn := <-accepted:
		t.Cleanup(func() { conn.Close() })
		return conn
	case <-time.After(3 * time.Second):
		t.Fatal("no connection accepted within 3s")
		return nil
	}
}

func expectRejected(t *testing.T, accepted chan net.Conn, client net.Conn) {
	t.Helper()
	select {
	case conn := <-accepted:
		t.Fatalf("connection accepted with remote %s, want rejection", conn.RemoteAddr())
	case <-time.After(300 * time.Millisecond):
	}
	// The server side must have closed the connection.
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("rejected connection still readable")
	}
}

func TestProxyProtocolV1(t *testing.T) {
	addr, accepted := proxyTestServer(t, false)
	dialAndWrite(t, addr, []byte("PROXY TCP4 203.0.113.55 127.0.0.1 54321 443\r\nHELLO"))
	conn := acceptOne(t, accepted)
	if got := conn.RemoteAddr().String(); got != "203.0.113.55:54321" {
		t.Errorf("remote = %s, want 203.0.113.55:54321", got)
	}
	if got := conn.LocalAddr().String(); got != "127.0.0.1:443" {
		t.Errorf("local = %s, want 127.0.0.1:443", got)
	}
	payload := make([]byte, 5)
	if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "HELLO" {
		t.Errorf("payload = %q err=%v, want HELLO", payload, err)
	}
}

func TestProxyProtocolV1IPv6AndUnknown(t *testing.T) {
	addr, accepted := proxyTestServer(t, false)
	dialAndWrite(t, addr, []byte("PROXY TCP6 2001:db8::9 ::1 1234 8443\r\n"))
	if got := acceptOne(t, accepted).RemoteAddr().String(); got != "[2001:db8::9]:1234" {
		t.Errorf("remote = %s, want [2001:db8::9]:1234", got)
	}
	client := dialAndWrite(t, addr, []byte("PROXY UNKNOWN\r\n"))
	conn := acceptOne(t, accepted)
	if got := conn.RemoteAddr().String(); got != client.LocalAddr().String() {
		t.Errorf("UNKNOWN remote = %s, want peer %s", got, client.LocalAddr())
	}
}

func proxyV2Header(command, family byte, block []byte) []byte {
	header := make([]byte, 16)
	copy(header, proxyProtocolV2Signature)
	header[12] = 0x20 | command
	header[13] = family<<4 | 1 // stream
	binary.BigEndian.PutUint16(header[14:16], uint16(len(block)))
	return append(header, block...)
}

func TestProxyProtocolV2(t *testing.T) {
	addr, accepted := proxyTestServer(t, false)
	block := []byte{203, 0, 113, 55, 127, 0, 0, 1, 0xd4, 0x31, 0x01, 0xbb}
	dialAndWrite(t, addr, append(proxyV2Header(1, 1, block), []byte("WORLD")...))
	conn := acceptOne(t, accepted)
	if got := conn.RemoteAddr().String(); got != "203.0.113.55:54321" {
		t.Errorf("remote = %s, want 203.0.113.55:54321", got)
	}
	payload := make([]byte, 5)
	if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "WORLD" {
		t.Errorf("payload = %q err=%v, want WORLD", payload, err)
	}

	// IPv6 with a trailing TLV that must be skipped.
	v6 := make([]byte, 36)
	copy(v6[0:16], net.ParseIP("2001:db8::9").To16())
	copy(v6[16:32], net.ParseIP("::1").To16())
	binary.BigEndian.PutUint16(v6[32:34], 1234)
	binary.BigEndian.PutUint16(v6[34:36], 8443)
	v6 = append(v6, 0x03, 0x00, 0x04, 1, 2, 3, 4) // fake TLV
	dialAndWrite(t, addr, proxyV2Header(1, 2, v6))
	if got := acceptOne(t, accepted).RemoteAddr().String(); got != "[2001:db8::9]:1234" {
		t.Errorf("v6 remote = %s, want [2001:db8::9]:1234", got)
	}

	// LOCAL command keeps the peer address.
	client := dialAndWrite(t, addr, proxyV2Header(0, 0, nil))
	if got := acceptOne(t, accepted).RemoteAddr().String(); got != client.LocalAddr().String() {
		t.Errorf("LOCAL remote = %s, want peer %s", got, client.LocalAddr())
	}
}

func TestProxyProtocolStrictRejects(t *testing.T) {
	addr, accepted := proxyTestServer(t, false)
	// Plain HTTP bytes, no header.
	expectRejected(t, accepted, dialAndWrite(t, addr, []byte("GET / HTTP/1.1\r\n\r\n")))
	// Malformed v1.
	expectRejected(t, accepted, dialAndWrite(t, addr, []byte("PROXY TCP4 not-an-ip 127.0.0.1 1 2\r\n")))
	// Bad v2 signature tail.
	bad := proxyV2Header(1, 1, make([]byte, 12))
	bad[11] = 'X'
	expectRejected(t, accepted, dialAndWrite(t, addr, bad))
}

func TestProxyProtocolAcceptNoHeader(t *testing.T) {
	addr, accepted := proxyTestServer(t, true)
	// Plain connection passes through untouched, bytes preserved.
	client := dialAndWrite(t, addr, []byte("GET / HTTP/1.1\r\n\r\n"))
	conn := acceptOne(t, accepted)
	if got := conn.RemoteAddr().String(); got != client.LocalAddr().String() {
		t.Errorf("remote = %s, want peer %s", got, client.LocalAddr())
	}
	head := make([]byte, 18)
	if _, err := io.ReadFull(conn, head); err != nil || string(head) != "GET / HTTP/1.1\r\n\r\n" {
		t.Errorf("head = %q err=%v", head, err)
	}
	// A malformed PROXY header is still rejected in this mode.
	expectRejected(t, accepted, dialAndWrite(t, addr, []byte("PROXY TCP4 bogus 127.0.0.1 1 2\r\n")))
	// A valid header still asserts the source.
	dialAndWrite(t, addr, []byte("PROXY TCP4 203.0.113.55 127.0.0.1 54321 443\r\n"))
	if got := acceptOne(t, accepted).RemoteAddr().String(); got != "203.0.113.55:54321" {
		t.Errorf("remote = %s, want 203.0.113.55:54321", got)
	}
}

func waitForParseSlots(t *testing.T, l *proxyProtocolListener, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(l.parseSlots) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("parse slots = %d, want %d", len(l.parseSlots), want)
}

// Parse concurrency is capped: when every slot is held by a slow
// connection, a further connection is closed immediately instead of
// spawning another goroutine; once slow connections go away slots are
// released and normal connections are accepted again.
func TestProxyProtocolParseConcurrencyLimit(t *testing.T) {
	oldMax := maxProxyProtocolParses
	oldTimeout := proxyProtocolReadTimeout
	maxProxyProtocolParses = 2
	proxyProtocolReadTimeout = 5 * time.Second
	defer func() {
		maxProxyProtocolParses = oldMax
		proxyProtocolReadTimeout = oldTimeout
	}()

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	wrapped := wrapProxyProtocolListener(raw, false, nil).(*proxyProtocolListener)
	t.Cleanup(func() { wrapped.Close() })
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			conn, err := wrapped.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	addr := raw.Addr().String()

	// Two silent connections occupy both parse slots up to the read
	// timeout.
	var slow []net.Conn
	for i := 0; i < 2; i++ {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		slow = append(slow, conn)
	}
	waitForParseSlots(t, wrapped, 2)

	// A third connection over the cap is dropped right away, even if it
	// presents a valid PROXY header: it must not be accepted and must
	// not leak a slot.
	extra, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { extra.Close() })
	_, _ = extra.Write([]byte("PROXY TCP4 203.0.113.55 127.0.0.1 54321 443\r\n"))
	extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection over the parse cap still readable, want immediate close")
	}
	select {
	case conn := <-accepted:
		t.Fatalf("connection over the parse cap accepted with remote %s", conn.RemoteAddr())
	case <-time.After(200 * time.Millisecond):
	}
	waitForParseSlots(t, wrapped, 2)

	// Closing the slow connections ends their parses and frees the slots.
	for _, conn := range slow {
		conn.Close()
	}
	waitForParseSlots(t, wrapped, 0)

	// Normal connections are accepted again after slots are released,
	// and the slot is freed once parsing completes.
	dialAndWrite(t, addr, []byte("PROXY TCP4 203.0.113.55 127.0.0.1 54321 443\r\n"))
	conn := acceptOne(t, accepted)
	if got := conn.RemoteAddr().String(); got != "203.0.113.55:54321" {
		t.Errorf("remote = %s, want 203.0.113.55:54321", got)
	}
	waitForParseSlots(t, wrapped, 0)
}

// A silent connection must not stall acceptance of later connections
// that present their header immediately.
func TestProxyProtocolSlowConnectionDoesNotBlock(t *testing.T) {
	addr, accepted := proxyTestServer(t, false)
	dialAndWrite(t, addr, nil) // connects, sends nothing
	start := time.Now()
	dialAndWrite(t, addr, []byte("PROXY TCP4 203.0.113.55 127.0.0.1 54321 443\r\n"))
	conn := acceptOne(t, accepted)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("accept took %v behind a silent connection", elapsed)
	}
	if got := conn.RemoteAddr().String(); got != "203.0.113.55:54321" {
		t.Errorf("remote = %s, want 203.0.113.55:54321", got)
	}
	// Silent connection is dropped after the read timeout.
	oldTimeout := proxyProtocolReadTimeout
	proxyProtocolReadTimeout = 200 * time.Millisecond
	defer func() { proxyProtocolReadTimeout = oldTimeout }()
	silent := dialAndWrite(t, addr, nil)
	silent.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil {
		t.Error("silent connection not dropped after header timeout")
	}
}
