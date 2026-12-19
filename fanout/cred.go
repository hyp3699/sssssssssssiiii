package main

import (
	"crypto/rand"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// credAlphabet 避开容易看错的字符，也避开在 socks5:// URL 里需要转义的符号。
const credAlphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// 用户名口令的长度限制。RFC1929 的长度字段是单字节，上限 255。
const (
	credUserLen = 6
	credPassLen = 14
	credMaxLen  = 255
)

// newSocksCred 生成一套随机凭据。
func newSocksCred() (SocksCred, error) {
	user, err := randomCredString(credUserLen)
	if err != nil {
		return SocksCred{}, err
	}
	pass, err := randomCredString(credPassLen)
	if err != nil {
		return SocksCred{}, err
	}
	return SocksCred{User: "fo" + user, Pass: pass}, nil
}

func randomCredString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// 拒绝采样去取模偏差：256 % 56 = 32，直接取模会让前 32 个字符
	// 概率偏高（L1-5；偏差虽小，但生成一次的成本就是多抽几个字节）。
	limit := 256 - 256%len(credAlphabet)
	out := make([]byte, n)
	for i := range out {
		for {
			var one [1]byte
			if _, err := rand.Read(one[:]); err != nil {
				return "", err
			}
			if int(one[0]) < limit {
				out[i] = credAlphabet[int(one[0])%len(credAlphabet)]
				break
			}
		}
	}
	return string(out), nil
}

// validateCred 校验用户填的凭据。
//
// 不允许空格与冒号：SOCKS5 协议本身不在乎，但 socks5://user:pass@host:port
// 这种写法会被它们拆坏，而客户端基本都用这个格式。
// 也不允许 # ? %：它们在 socks5:// URL 里有特殊含义（fragment / query /
// 百分号编码），不拦的话链接粘贴到客户端会认证失败或连错（L1-5）。
// 自动生成的凭据不受影响（credAlphabet 里本来就没有这三个字符）。
func validateCred(c SocksCred) error {
	if c.User == "" || c.Pass == "" {
		return fmt.Errorf("用户名和口令都不能为空")
	}
	if len(c.User) > credMaxLen || len(c.Pass) > credMaxLen {
		return fmt.Errorf("用户名和口令都不能超过 %d 个字节", credMaxLen)
	}
	for _, field := range []string{c.User, c.Pass} {
		if strings.ContainsAny(field, ": /@\t\r\n") {
			return fmt.Errorf("用户名和口令不能包含空格、冒号、斜杠或 @")
		}
		if strings.ContainsAny(field, "#?%") {
			return fmt.Errorf("用户名和口令不能包含 #、? 或百分号（会拆坏 socks5:// 链接）")
		}
	}
	return nil
}

// socksURL 拼出客户端能直接粘贴的 socks5:// 地址。
// 用户名/口令做 URL 转义，避免特殊字符拆坏链接（L1-5 纵深防御：
// validateCred 已拦 # ? %，这里再转义一次，防住将来放宽校验的回退）。
func socksURL(host string, port int, cred SocksCred) string {
	if cred.User == "" {
		return fmt.Sprintf("socks5://%s:%d", host, port)
	}
	u := &url.URL{
		Scheme: "socks5",
		User:   url.UserPassword(cred.User, cred.Pass),
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
	}
	return u.String()
}
