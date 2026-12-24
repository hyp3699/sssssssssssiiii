package listener

// PROXY protocol (v1 text and v2 binary) receiving side, revived for
// the fanout kernel patch (see trusted-xff/README.md in the fanout
// repository). Upstream sing-box removed this in 1.6.0 and left the
// proxy_protocol / proxy_protocol_accept_no_header listen fields as
// deprecated stubs; ListenTCP now wraps the TCP listener with this
// parser when proxy_protocol is set, so the asserted source flows
// into connection metadata via conn.RemoteAddr() as usual.
//
// The fanout_proxy_protocol_v1 marker in error strings is deliberate:
// the panel scans the kernel binary for it to detect PROXY protocol
// support (the bare proxy_protocol string exists in old binaries too).

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// proxyProtocolReadTimeout bounds how long a connection may take to
// present its PROXY header. The sender is expected to be a local
// reverse proxy (nginx stream proxy_protocol) that writes the header
// immediately on connect.
var proxyProtocolReadTimeout = 5 * time.Second

// maxProxyProtocolParses caps how many connections may be parsing
// their PROXY header at the same time. Each parse runs in its own
// goroutine and may sit in the read timeout for proxyProtocolReadTimeout,
// so without a cap a flood of silent connections could pile up
// goroutines. A connection arriving when every parse slot is busy is
// closed immediately (see acceptLoop).
var maxProxyProtocolParses = 256

var proxyProtocolV2Signature = []byte("\r\n\r\n\x00\r\nQUIT\n")

type proxyProtocolListener struct {
	net.Listener
	acceptNoHeader bool
	logger         logger.ContextLogger
	results        chan proxyProtocolAcceptResult
	done           chan struct{}
	closeOnce      sync.Once
	parseSlots     chan struct{}
}

type proxyProtocolAcceptResult struct {
	conn net.Conn
	err  error
}

// wrapProxyProtocolListener parses a PROXY header on every accepted
// connection. Parsing runs in a per-connection goroutine so one slow
// or silent connection cannot stall Accept for the others; results
// are delivered to Accept in completion order.
func wrapProxyProtocolListener(listener net.Listener, acceptNoHeader bool, log logger.ContextLogger) net.Listener {
	limit := maxProxyProtocolParses
	if limit <= 0 {
		limit = 256
	}
	wrapped := &proxyProtocolListener{
		Listener:       listener,
		acceptNoHeader: acceptNoHeader,
		logger:         log,
		results:        make(chan proxyProtocolAcceptResult, 128),
		done:           make(chan struct{}),
		parseSlots:     make(chan struct{}, limit),
	}
	go wrapped.acceptLoop()
	return wrapped
}

func (l *proxyProtocolListener) acceptLoop() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.results <- proxyProtocolAcceptResult{err: err}:
			case <-l.done:
				return
			}
			if netErr, isNetError := err.(net.Error); isNetError && netErr.Temporary() { //nolint:staticcheck
				continue
			}
			return
		}
		select {
		case l.parseSlots <- struct{}{}:
			go l.parseConn(conn)
		default:
			// Parse slots exhausted: do not spawn another goroutine.
			// Drop the connection now; the peer can retry once a
			// slot frees up.
			if l.logger != nil {
				l.logger.Debug("fanout_proxy_protocol_v1: too many concurrent PROXY header parses, rejected connection from ", conn.RemoteAddr())
			}
			conn.Close()
		}
	}
}

func (l *proxyProtocolListener) parseConn(conn net.Conn) {
	defer func() { <-l.parseSlots }()
	parsed, err := readProxyProtocolHeader(conn, l.acceptNoHeader)
	if err != nil {
		conn.Close()
		if l.logger != nil {
			l.logger.Debug("fanout_proxy_protocol_v1: rejected connection from ", conn.RemoteAddr(), ": ", err)
		}
		return
	}
	select {
	case l.results <- proxyProtocolAcceptResult{conn: parsed}:
	case <-l.done:
		parsed.Close()
	}
}

func (l *proxyProtocolListener) Accept() (net.Conn, error) {
	select {
	case result := <-l.results:
		return result.conn, result.err
	case <-l.done:
		// Drain one already-delivered result if present so a
		// connection parsed just before Close is not leaked.
		select {
		case result := <-l.results:
			if result.conn != nil {
				result.conn.Close()
			}
		default:
		}
		return nil, net.ErrClosed
	}
}

func (l *proxyProtocolListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}

// proxyProtocolConn replays any bytes buffered while parsing the
// header and reports the asserted source/destination addresses.
type proxyProtocolConn struct {
	net.Conn
	reader *bufio.Reader
	remote net.Addr
	local  net.Addr
}

func (c *proxyProtocolConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *proxyProtocolConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

func (c *proxyProtocolConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return c.Conn.LocalAddr()
}

func (c *proxyProtocolConn) CloseWrite() error {
	if closeWriter, isCloseWriter := c.Conn.(interface{ CloseWrite() error }); isCloseWriter {
		return closeWriter.CloseWrite()
	}
	return nil
}

func (c *proxyProtocolConn) CloseRead() error {
	if closeReader, isCloseReader := c.Conn.(interface{ CloseRead() error }); isCloseReader {
		return closeReader.CloseRead()
	}
	return nil
}

// readProxyProtocolHeader consumes one PROXY header from conn.
// Strict mode (acceptNoHeader=false): a missing or malformed header
// is an error and the caller drops the connection. With
// acceptNoHeader, a connection that plainly does not start with a
// PROXY header is passed through with its peer address; a header
// that starts like PROXY but is malformed is still an error.
func readProxyProtocolHeader(conn net.Conn, acceptNoHeader bool) (net.Conn, error) {
	reader := bufio.NewReaderSize(conn, 1024)
	conn.SetReadDeadline(time.Now().Add(proxyProtocolReadTimeout))
	defer conn.SetReadDeadline(time.Time{})

	prefix, peekErr := reader.Peek(6)
	isV1 := len(prefix) == 6 && string(prefix) == "PROXY "
	isV2 := len(prefix) == 6 && bytes.Equal(prefix, proxyProtocolV2Signature[:6])
	if !isV1 && !isV2 {
		if looksLikeProxyPrefix(prefix) {
			// Partial header ("PROX", half a v2 signature, ...)
			// that stalled or died: malformed either way.
			return nil, E.New("fanout_proxy_protocol_v1: incomplete PROXY header")
		}
		if peekErr != nil && !isTimeout(peekErr) {
			// EOF / reset before 6 bytes: the connection is dead
			// regardless of mode.
			return nil, E.Cause(peekErr, "fanout_proxy_protocol_v1: read PROXY header")
		}
		// No header: plain protocol bytes (or a peer that has not
		// sent 6 bytes within the timeout; peeked bytes stay
		// buffered in reader either way).
		if !acceptNoHeader {
			return nil, E.New("fanout_proxy_protocol_v1: missing PROXY header")
		}
		return &proxyProtocolConn{Conn: conn, reader: reader}, nil
	}

	var (
		remote net.Addr
		local  net.Addr
		err    error
	)
	if isV1 {
		remote, local, err = readProxyProtocolV1(reader)
	} else {
		remote, local, err = readProxyProtocolV2(reader)
	}
	if err != nil {
		return nil, err
	}
	return &proxyProtocolConn{Conn: conn, reader: reader, remote: remote, local: local}, nil
}

// looksLikeProxyPrefix reports whether prefix is a proper prefix of
// the v1 or v2 header start, i.e. the peer began a PROXY header but
// fewer than 6 bytes arrived.
func looksLikeProxyPrefix(prefix []byte) bool {
	if len(prefix) == 0 || len(prefix) >= 6 {
		return false
	}
	return strings.HasPrefix("PROXY ", string(prefix)) ||
		bytes.HasPrefix(proxyProtocolV2Signature, prefix)
}

func isTimeout(err error) bool {
	netErr, isNetError := err.(net.Error)
	return isNetError && netErr.Timeout()
}

// readProxyProtocolV1 parses "PROXY TCP4|TCP6 src dst sport dport\r\n"
// or "PROXY UNKNOWN ...\r\n" (peer address kept). Nil addresses mean
// "keep the TCP peer".
func readProxyProtocolV1(reader *bufio.Reader) (remote net.Addr, local net.Addr, err error) {
	line, err := readProxyProtocolLine(reader)
	if err != nil {
		return nil, nil, E.Cause(err, "fanout_proxy_protocol_v1: read v1 header")
	}
	fields := strings.Fields(strings.TrimRight(line, "\r\n"))
	if len(fields) < 2 || fields[0] != "PROXY" {
		return nil, nil, E.New("fanout_proxy_protocol_v1: malformed v1 header: ", line)
	}
	if fields[1] == "UNKNOWN" {
		return nil, nil, nil
	}
	if fields[1] != "TCP4" && fields[1] != "TCP6" {
		return nil, nil, E.New("fanout_proxy_protocol_v1: unsupported v1 family: ", fields[1])
	}
	if len(fields) != 6 {
		return nil, nil, E.New("fanout_proxy_protocol_v1: malformed v1 header: ", line)
	}
	src, err := netip.ParseAddr(fields[2])
	if err != nil {
		return nil, nil, E.New("fanout_proxy_protocol_v1: invalid v1 source address: ", fields[2])
	}
	dst, err := netip.ParseAddr(fields[3])
	if err != nil {
		return nil, nil, E.New("fanout_proxy_protocol_v1: invalid v1 destination address: ", fields[3])
	}
	if fields[1] == "TCP4" && (!src.Is4() && !src.Is4In6() || !dst.Is4() && !dst.Is4In6()) {
		return nil, nil, E.New("fanout_proxy_protocol_v1: v1 TCP4 header with non-IPv4 address")
	}
	srcPort, err := parseProxyProtocolPort(fields[4])
	if err != nil {
		return nil, nil, err
	}
	dstPort, err := parseProxyProtocolPort(fields[5])
	if err != nil {
		return nil, nil, err
	}
	return &net.TCPAddr{IP: src.Unmap().AsSlice(), Port: srcPort},
		&net.TCPAddr{IP: dst.Unmap().AsSlice(), Port: dstPort}, nil
}

func readProxyProtocolLine(reader *bufio.Reader) (string, error) {
	// The v1 spec caps the line at 107 bytes including CRLF; allow
	// some slack but never buffer without bound.
	const maxLine = 256
	var line []byte
	for {
		fragment, err := reader.ReadSlice('\n')
		line = append(line, fragment...)
		if len(line) > maxLine {
			return "", E.New("v1 header line too long")
		}
		switch err {
		case nil:
			return string(line), nil
		case bufio.ErrBufferFull:
			continue
		default:
			return "", err
		}
	}
}

func parseProxyProtocolPort(value string) (int, error) {
	port, err := strconv.Atoi(value)
	if err != nil || port < 0 || port > 65535 {
		return 0, E.New("fanout_proxy_protocol_v1: invalid port: ", value)
	}
	return port, nil
}

// readProxyProtocolV2 parses the binary header: 12-byte signature,
// version/command, family/protocol, 16-bit length, then the address
// block (plus optional TLVs, skipped). LOCAL command and
// UNSPEC/UNIX families keep the peer address.
func readProxyProtocolV2(reader *bufio.Reader) (remote net.Addr, local net.Addr, err error) {
	header := make([]byte, 16)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, nil, E.Cause(err, "fanout_proxy_protocol_v1: read v2 header")
	}
	if !bytes.Equal(header[:12], proxyProtocolV2Signature) {
		return nil, nil, E.New("fanout_proxy_protocol_v1: invalid v2 signature")
	}
	version := header[12] >> 4
	command := header[12] & 0x0f
	if version != 2 {
		return nil, nil, E.New("fanout_proxy_protocol_v1: unsupported version: ", version)
	}
	if command != 0 && command != 1 {
		return nil, nil, E.New("fanout_proxy_protocol_v1: unsupported command: ", command)
	}
	family := header[13] >> 4
	length := int(binary.BigEndian.Uint16(header[14:16]))
	if length > 4096 {
		return nil, nil, E.New("fanout_proxy_protocol_v1: v2 address block too large: ", length)
	}
	block := make([]byte, length)
	if _, err := io.ReadFull(reader, block); err != nil {
		return nil, nil, E.Cause(err, "fanout_proxy_protocol_v1: read v2 address block")
	}
	if command == 0 {
		// LOCAL: health checks and the like; peer address stands.
		return nil, nil, nil
	}
	switch family {
	case 0, 3:
		// UNSPEC / UNIX: no IP source to assert.
		return nil, nil, nil
	case 1:
		if length < 12 {
			return nil, nil, E.New("fanout_proxy_protocol_v1: short v2 IPv4 address block")
		}
		src := netip.AddrFrom4([4]byte(block[0:4]))
		dst := netip.AddrFrom4([4]byte(block[4:8]))
		return &net.TCPAddr{IP: src.AsSlice(), Port: int(binary.BigEndian.Uint16(block[8:10]))},
			&net.TCPAddr{IP: dst.AsSlice(), Port: int(binary.BigEndian.Uint16(block[10:12]))}, nil
	case 2:
		if length < 36 {
			return nil, nil, E.New("fanout_proxy_protocol_v1: short v2 IPv6 address block")
		}
		src := netip.AddrFrom16([16]byte(block[0:16]))
		dst := netip.AddrFrom16([16]byte(block[16:32]))
		return &net.TCPAddr{IP: src.Unmap().AsSlice(), Port: int(binary.BigEndian.Uint16(block[32:34]))},
			&net.TCPAddr{IP: dst.Unmap().AsSlice(), Port: int(binary.BigEndian.Uint16(block[34:36]))}, nil
	default:
		return nil, nil, E.New("fanout_proxy_protocol_v1: unsupported v2 family: ", family)
	}
}
