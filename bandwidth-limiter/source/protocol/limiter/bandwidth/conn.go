package bandwidth

import (
	"context"
	"io"
	"net"
	"os"
	"sync"

	"github.com/sagernet/sing-box/common/onclose"
)

type connWithDownloadBandwidthLimiter struct {
	net.Conn
	ctx     context.Context
	limiter BandwidthLimiter
}

func NewConnWithDownloadBandwidthLimiter(ctx context.Context, conn net.Conn, limiter BandwidthLimiter) *connWithDownloadBandwidthLimiter {
	return &connWithDownloadBandwidthLimiter{conn, ctx, limiter}
}

func (conn *connWithDownloadBandwidthLimiter) Write(p []byte) (n int, err error) {
	err = conn.limiter.WaitN(conn.ctx, len(p))
	if err != nil {
		return
	}
	return conn.Conn.Write(p)
}

type connWithUploadBandwidthLimiter struct {
	net.Conn
	ctx     context.Context
	limiter BandwidthLimiter
}

func NewConnWithUploadBandwidthLimiter(ctx context.Context, conn net.Conn, limiter BandwidthLimiter) *connWithUploadBandwidthLimiter {
	return &connWithUploadBandwidthLimiter{conn, ctx, limiter}
}

func (conn *connWithUploadBandwidthLimiter) Read(p []byte) (n int, err error) {
	n, err = conn.Conn.Read(p)
	if err != nil {
		return
	}
	err = conn.limiter.WaitN(conn.ctx, n)
	if err != nil {
		return
	}
	return n, err
}

type connWithCloseHandler struct {
	net.Conn
	onClose onclose.CloseHandlerFunc
}

func NewConnWithCloseHandler(conn net.Conn, onClose onclose.CloseHandlerFunc) *connWithCloseHandler {
	return &connWithCloseHandler{conn, onClose}
}

func (conn *connWithCloseHandler) Close() error {
	conn.onClose()
	return conn.Conn.Close()
}

type packetConnWithDownloadBandwidthLimiter struct {
	net.PacketConn
	ctx     context.Context
	limiter BandwidthLimiter
}

func NewPacketConnWithDownloadBandwidthLimiter(ctx context.Context, conn net.PacketConn, limiter BandwidthLimiter) *packetConnWithDownloadBandwidthLimiter {
	return &packetConnWithDownloadBandwidthLimiter{conn, ctx, limiter}
}

func (conn *packetConnWithDownloadBandwidthLimiter) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	err = conn.limiter.WaitN(conn.ctx, len(p))
	if err != nil {
		return
	}
	return conn.PacketConn.WriteTo(p, addr)
}

type packetConnWithUploadBandwidthLimiter struct {
	net.PacketConn
	ctx     context.Context
	limiter BandwidthLimiter
}

func NewPacketConnWithUploadBandwidthLimiter(ctx context.Context, conn net.PacketConn, limiter BandwidthLimiter) *packetConnWithUploadBandwidthLimiter {
	return &packetConnWithUploadBandwidthLimiter{conn, ctx, limiter}
}

func (conn *packetConnWithUploadBandwidthLimiter) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addr, err = conn.PacketConn.ReadFrom(p)
	if err != nil {
		return
	}
	err = conn.limiter.WaitN(conn.ctx, n)
	if err != nil {
		return
	}
	return
}

type packetConnWithCloseHandler struct {
	net.PacketConn
	onClose onclose.CloseHandlerFunc
}

func NewPacketConnWithCloseHandler(conn net.PacketConn, onClose onclose.CloseHandlerFunc) *packetConnWithCloseHandler {
	return &packetConnWithCloseHandler{conn, onClose}
}

func (conn *packetConnWithCloseHandler) Close() error {
	conn.onClose()
	return conn.PacketConn.Close()
}

func connWithDownloadBandwidthWrapper(ctx context.Context, conn net.Conn, limiter BandwidthLimiter, reverse bool) net.Conn {
	if reverse {
		return NewConnWithUploadBandwidthLimiter(ctx, conn, limiter)
	}
	return NewConnWithDownloadBandwidthLimiter(ctx, conn, limiter)
}

func connWithUploadBandwidthWrapper(ctx context.Context, conn net.Conn, limiter BandwidthLimiter, reverse bool) net.Conn {
	if reverse {
		return NewConnWithDownloadBandwidthLimiter(ctx, conn, limiter)
	}
	return NewConnWithUploadBandwidthLimiter(ctx, conn, limiter)
}

func connWithBidirectionalBandwidthWrapper(ctx context.Context, conn net.Conn, limiter BandwidthLimiter, reverse bool) net.Conn {
	return NewConnWithUploadBandwidthLimiter(ctx, NewConnWithDownloadBandwidthLimiter(ctx, conn, limiter), limiter)
}

func packetConnWithDownloadBandwidthWrapper(ctx context.Context, conn net.PacketConn, limiter BandwidthLimiter, reverse bool) net.PacketConn {
	if reverse {
		return NewPacketConnWithUploadBandwidthLimiter(ctx, conn, limiter)
	}
	return NewPacketConnWithDownloadBandwidthLimiter(ctx, conn, limiter)
}

func packetConnWithUploadBandwidthWrapper(ctx context.Context, conn net.PacketConn, limiter BandwidthLimiter, reverse bool) net.PacketConn {
	if reverse {
		return NewPacketConnWithDownloadBandwidthLimiter(ctx, conn, limiter)
	}
	return NewPacketConnWithUploadBandwidthLimiter(ctx, conn, limiter)
}

func packetConnWithBidirectionalBandwidthWrapper(ctx context.Context, conn net.PacketConn, limiter BandwidthLimiter, reverse bool) net.PacketConn {
	return NewPacketConnWithUploadBandwidthLimiter(ctx, NewPacketConnWithDownloadBandwidthLimiter(ctx, conn, limiter), limiter)
}

// connWithIPLimitActivity keeps an IP-limit slot's lastActivity fresh
// while the connection moves traffic and releases the slot reference on
// close. Without the traffic touch, a slot could only be released by
// Close, and an idle half-open connection (phone switched node/network,
// neither peer closes) would hold its slot forever. Existing
// connections are never kicked when their slot expires; they just stop
// blocking new IPs, and their touches land on the pruned orphan slot.
type connWithIPLimitActivity struct {
	net.Conn
	touch   func()
	onClose func()
}

func (conn *connWithIPLimitActivity) Read(p []byte) (n int, err error) {
	n, err = conn.Conn.Read(p)
	if n > 0 {
		conn.touch()
	}
	return n, err
}

func (conn *connWithIPLimitActivity) Write(p []byte) (n int, err error) {
	n, err = conn.Conn.Write(p)
	if n > 0 {
		conn.touch()
	}
	return n, err
}

func (conn *connWithIPLimitActivity) Close() error {
	conn.onClose()
	return conn.Conn.Close()
}

// CloseRead / CloseWrite pass TCP half-close through to the wrapped
// connection when it supports them, so wrapping for IP-limit activity
// bookkeeping does not break half-close handling. When the underlying
// connection does not support half-close, report os.ErrInvalid instead
// of returning nil (a fake success would tell callers the write side
// was shut down when nothing happened).
func (conn *connWithIPLimitActivity) CloseRead() error {
	if closeReader, isCloseReader := conn.Conn.(interface{ CloseRead() error }); isCloseReader {
		return closeReader.CloseRead()
	}
	return os.ErrInvalid
}

func (conn *connWithIPLimitActivity) CloseWrite() error {
	if closeWriter, isCloseWriter := conn.Conn.(interface{ CloseWrite() error }); isCloseWriter {
		return closeWriter.CloseWrite()
	}
	return os.ErrInvalid
}

// ipLimitCopyBufferPool reuses the 32 KiB copy buffer for ReadFrom /
// WriteTo. Deliberately no SyscallConn pass-through: kernel splice on
// the raw socket would bypass Read/Write, so touch() would never fire
// and a busy connection would lose its IP slot after the grace period.
var ipLimitCopyBufferPool = sync.Pool{
	New: func() any {
		buffer := make([]byte, 32*1024)
		return &buffer
	},
}

// ReadFrom copies from r into the connection through Write, so every
// non-zero chunk touches the IP slot's lastActivity (same guarantee as
// connWithIPLimitActivity.Write). It is used when this connection is
// the destination of an io.Copy.
func (conn *connWithIPLimitActivity) ReadFrom(r io.Reader) (int64, error) {
	bufferPtr := ipLimitCopyBufferPool.Get().(*[]byte)
	defer ipLimitCopyBufferPool.Put(bufferPtr)
	buffer := *bufferPtr
	var total int64
	for {
		nr, er := r.Read(buffer)
		if nr > 0 {
			nw, ew := conn.Write(buffer[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if ew != nil {
				return total, ew
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}

// WriteTo copies from the connection into w through Read, so every
// non-zero chunk touches the IP slot's lastActivity (same guarantee as
// connWithIPLimitActivity.Read). It is used when this connection is
// the source of an io.Copy.
func (conn *connWithIPLimitActivity) WriteTo(w io.Writer) (int64, error) {
	bufferPtr := ipLimitCopyBufferPool.Get().(*[]byte)
	defer ipLimitCopyBufferPool.Put(bufferPtr)
	buffer := *bufferPtr
	var total int64
	for {
		nr, er := conn.Read(buffer)
		if nr > 0 {
			nw, ew := w.Write(buffer[:nr])
			if nw > 0 {
				total += int64(nw)
			}
			if ew != nil {
				return total, ew
			}
			if nr != nw {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}

type packetConnWithIPLimitActivity struct {
	net.PacketConn
	touch   func()
	onClose func()
}

func (conn *packetConnWithIPLimitActivity) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addr, err = conn.PacketConn.ReadFrom(p)
	if n > 0 {
		conn.touch()
	}
	return n, addr, err
}

func (conn *packetConnWithIPLimitActivity) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	n, err = conn.PacketConn.WriteTo(p, addr)
	if n > 0 {
		conn.touch()
	}
	return n, err
}

func (conn *packetConnWithIPLimitActivity) Close() error {
	conn.onClose()
	return conn.PacketConn.Close()
}
