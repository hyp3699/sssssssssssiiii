package vless

import (
	"net"
	"testing"

	"github.com/sagernet/sing-box/protocol/vless/encryption"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/logger"
)

func TestVisionOverEncryptionConn(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var user [16]byte
	if _, err := vless.NewVisionConn(a, a, user, logger.NOP()); err == nil {
		t.Fatal("vision accepted a plain connection")
	}
	commonConn := encryption.NewCommonConn(a, false)
	if _, err := vless.NewVisionConn(commonConn, commonConn, user, logger.NOP()); err != nil {
		t.Fatal("vision rejected an encryption connection: ", err)
	}
	loaded, netConn, _, _ := visionEncryptionConn(commonConn)
	if !loaded || netConn != a {
		t.Fatal("vision direct copy must bypass only the encryption layer")
	}
}
