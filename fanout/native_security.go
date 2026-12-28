package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// realityPublicKey 由服务端私钥推出公钥。已有的 REALITY 入站配置里只有私钥，
// 分享链接却要公钥。
func realityPublicKey(priv string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(priv, "="))
	if err != nil {
		return "", err
	}
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// certInfo 读取证书：是否自签、SHA-256 指纹（十六进制）、CN。
//
// 自签证书验不过 CA，分享链接要带 insecure / 指纹，客户端才连得上。
func certInfo(certFile string) (selfSigned bool, sha string, cn string, err error) {
	blob, err := os.ReadFile(certFile)
	if err != nil {
		return false, "", "", fmt.Errorf("读取证书失败: %w", err)
	}
	block, _ := pem.Decode(blob)
	if block == nil {
		return false, "", "", fmt.Errorf("%s 不是 PEM 证书", certFile)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false, "", "", fmt.Errorf("解析证书失败: %w", err)
	}
	sum := sha256.Sum256(cert.Raw)
	// 不用 CheckSignatureFrom：它要求签发者是 CA，而自签的叶子证书通常不是
	selfSigned = bytes.Equal(cert.RawIssuer, cert.RawSubject) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
	cn = cert.Subject.CommonName
	if cn == "" && len(cert.DNSNames) > 0 {
		cn = cert.DNSNames[0]
	}
	return selfSigned, hex.EncodeToString(sum[:]), cn, nil
}

// certFingerprint 是一张证书的两种 SHA-256 指纹（自签证书出链接 / 原生配置用）：
//   - SHA256：整证 DER 的小写无冒号 hex（Clash/Mihomo 的 fingerprint）；
//   - SHA256Colon：大写带冒号，与 openssl x509 -fingerprint -sha256 一致（展示用）；
//   - PinSHA256：SHA256Colon 把冒号转成 %3A（分享链接的 pinSHA256 参数）；
//   - SPKISHA256：SubjectPublicKeyInfo 的 Base64 SHA-256（sing-box 1.13+ 出站
//     原生配置的 certificate_public_key_sha256）。
type certFingerprint struct {
	SHA256      string `json:"sha256,omitempty"`
	SHA256Colon string `json:"sha256_colon,omitempty"`
	PinSHA256   string `json:"pin_sha256,omitempty"`
	SPKISHA256  string `json:"spki_sha256,omitempty"`
}

// fingerprintColon 把小写 hex 指纹转成 openssl 那种大写冒号形式。
func fingerprintColon(hexLower string) string {
	s := strings.ToUpper(strings.ReplaceAll(hexLower, ":", ""))
	if len(s) < 2 {
		return s
	}
	var b strings.Builder
	for i := 0; i+1 < len(s); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}

// fingerprintsFromCert 从已解析的证书算双向指纹。
func fingerprintsFromCert(cert *x509.Certificate) certFingerprint {
	if cert == nil {
		return certFingerprint{}
	}
	sum := sha256.Sum256(cert.Raw)
	hexLower := hex.EncodeToString(sum[:])
	colon := fingerprintColon(hexLower)
	fp := certFingerprint{
		SHA256:      hexLower,
		SHA256Colon: colon,
		PinSHA256:   strings.ReplaceAll(colon, ":", "%3A"),
	}
	if der, err := x509.MarshalPKIXPublicKey(cert.PublicKey); err == nil {
		spki := sha256.Sum256(der)
		fp.SPKISHA256 = base64.StdEncoding.EncodeToString(spki[:])
	}
	return fp
}

// certFingerprints 读证书文件算双向指纹；读不出来返回空结构。
func certFingerprints(certFile string) certFingerprint {
	blob, err := os.ReadFile(certFile)
	if err != nil {
		return certFingerprint{}
	}
	block, _ := pem.Decode(blob)
	if block == nil {
		return certFingerprint{}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return certFingerprint{}
	}
	return fingerprintsFromCert(cert)
}

// certSelfSignedPin 读证书文件：证书是自签时返回 self=true 与整证 SHA-256 指纹
// （链接 pinSHA256 参数，冒号转 %3A）。读不出来按非自签处理。
func certSelfSignedPin(certPath string) (self bool, pin string) {
	if certPath == "" {
		return false, ""
	}
	isSelf, _, _, err := certInfo(certPath)
	if err != nil || !isSelf {
		return false, ""
	}
	return true, certFingerprints(certPath).PinSHA256
}

// nodeSelfSignedPin 节点走标准 TLS（非 Reality）且绑的是自签证书时返回自签与指纹。
func nodeSelfSignedPin(n *node) (bool, string) {
	if n == nil || !n.TLS || n.Reality {
		return false, ""
	}
	return certSelfSignedPin(n.CertPath)
}

// docSelfSignedPin 从刚生成的入站配置取 tls.certificate_path 判自签证书与指纹。
func docSelfSignedPin(doc map[string]any) (bool, string) {
	ib := firstInbound(doc)
	if ib == nil {
		return false, ""
	}
	tls := obj(ib["tls"])
	if tls == nil || tls["enabled"] != true {
		return false, ""
	}
	return certSelfSignedPin(str(tls["certificate_path"]))
}

// quicProtocols 跑在 QUIC 上（UDP），分享链接要带 alpn=h3 等参数。
var quicProtocols = map[string]bool{"tuic": true, "hysteria2": true}
