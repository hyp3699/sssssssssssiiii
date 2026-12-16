package vless

import (
	"net"
	"reflect"
	"unsafe"

	"github.com/sagernet/sing-box/protocol/vless/encryption"
	_ "github.com/sagernet/sing-vmess/vless"
	N "github.com/sagernet/sing/common/network"
)

// XTLS Vision over VLESS encryption, the way Xray-core does it
// (proxy/vless/inbound+outbound: `target = commonConn`, AccessTLSBuffers,
// proxy.UnwrapRawConn stops at commonConn.Conn):
//
//   - Vision drains the encryption layer's own input/rawInput buffers
//     (CommonConn mirrors crypto/tls.Conn's fields for exactly this) when
//     it switches to direct mode, and
//   - the direct copy then reads/writes CommonConn.Conn, i.e. it bypasses
//     only the VLESS encryption layer: the outer TLS/REALITY connection (or
//     the XorConn of xorpub/random mode, or the raw TCP connection) stays.
//
// sing-vmess picks Vision's TLS connection from its unexported tlsRegistry;
// registering *encryption.CommonConn there (first, so no outer TLS conn can
// be picked instead) is all that is needed. Without encryption nothing
// changes: a CommonConn is never present then.

//go:linkname visionTLSRegistry github.com/sagernet/sing-vmess/vless.tlsRegistry
var visionTLSRegistry []func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer uintptr)

func init() {
	visionTLSRegistry = append([]func(conn net.Conn) (bool, net.Conn, reflect.Type, uintptr){visionEncryptionConn}, visionTLSRegistry...)
}

func visionEncryptionConn(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer uintptr) {
	commonConn, loaded := N.CastReader[*encryption.CommonConn](conn)
	if !loaded || commonConn.Conn == nil {
		return false, nil, nil, 0
	}
	return true, commonConn.Conn, reflect.TypeOf(commonConn).Elem(), uintptr(unsafe.Pointer(commonConn))
}
