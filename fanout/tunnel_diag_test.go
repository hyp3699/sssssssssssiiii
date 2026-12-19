package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// v1.5.29：隧道自查——vless-xhttp 显示运行中、有域名，但客户端走不通。
// 逐项验证，断在哪一步就写清楚。

func diagXhttpSample(port int) string {
	return fmt.Sprintf(`{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-xhttp-2",
      "listen": "127.0.0.1",
      "listen_port": %d,
      "users": [{"name": "vless-xhttp-user1", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}],
      "transport": {"type": "xhttp", "path": "/qt-xhttp"}
    }
  ]
}`, port)
}

// setupDiagEnv 搭一套“本地侧全通”的环境：入站文件、监听中的端口、
// --url 一致的单元文件、带域名的日志、返回指定状态码的探测服务。
// 返回布局、端口、监听器（调用方负责在诊断前别关掉它）。
func setupDiagEnv(t *testing.T, probeStatus int) (panelLayout, int, net.Listener) {
	t.Helper()
	lp, _ := setupPanel(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("占端口失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	writeTestNode(t, lp, "vless-xhttp-2.json", diagXhttpSample(port))
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-xhttp-2.service"),
		[]byte("[Service]\nExecStart=/usr/bin/cloudflared tunnel --url http://localhost:"+strconv.Itoa(port)+"\n"), 0644)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vless-xhttp-2.log"),
		[]byte("INF |  https://diag-test.trycloudflare.com  |\n"), 0644)
	// 链接文件：用面板自己的生成器写一份，保证与入站一致
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "vless-xhttp-2.dedicated"), nil, 0644)
	n, _, err := loadNode("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("读入站失败: %v", err)
	}
	if err := quickRefreshLink(n, "diag-test.trycloudflare.com"); err != nil {
		t.Fatalf("生成链接失败: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(probeStatus)
	}))
	t.Cleanup(srv.Close)
	oldProbe := quickProbeBaseURL
	quickProbeBaseURL = func(domain string) string { return srv.URL + "/" }
	t.Cleanup(func() { quickProbeBaseURL = oldProbe })
	// DNS 桩掉（沙箱的 DNS 对任意域名都返回地址，测不了真解析，
	// 生产上 cdnPreferredHost 是写死的真实域名）。
	oldLookup := quickDiagLookupHost
	quickDiagLookupHost = func(host string) ([]string, error) { return []string{"127.0.0.1"}, nil }
	t.Cleanup(func() { quickDiagLookupHost = oldLookup })
	return lp, port, ln
}

func diagStepByName(t *testing.T, steps []quickDiagStep, name string) quickDiagStep {
	t.Helper()
	for _, s := range steps {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("自查里没有 %q 这一步: %+v", name, steps)
	return quickDiagStep{}
}

func TestQuickDiagAllOK(t *testing.T) {
	_, _, ln := setupDiagEnv(t, 404)
	defer ln.Close()
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	if len(steps) != 8 {
		t.Fatalf("应该有 8 步: %+v", steps)
	}
	for _, s := range steps {
		if !s.OK {
			t.Errorf("这一步应该通过: %+v", s)
		}
	}
	if s := diagStepByName(t, steps, "公网域名探测"); !strings.Contains(s.Detail, "404") {
		t.Errorf("探测要报实际状态码: %q", s.Detail)
	}
}

func TestQuickDiagMissingFile(t *testing.T) {
	_, _ = setupPanel(t)
	_, err := quickDiag("vless-xhttp-9.json")
	if err == nil {
		t.Fatal("不存在的文件应该报错")
	}
	if !isNodeGoneErr(err) {
		t.Fatalf("应该报入站不存在的人话错误: %v", err)
	}
}

func TestQuickDiagPortNotListening(t *testing.T) {
	_, _, ln := setupDiagEnv(t, 404)
	ln.Close() // 诊断前就关掉：sing-box 没在监听这个端口
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	s := diagStepByName(t, steps, "监听端口在监听")
	if s.OK || !strings.Contains(s.Detail, "没在监听") {
		t.Errorf("端口没在监听时这一步应该失败并写清原因: %+v", s)
	}
}

func TestQuickDiagURLPortMismatch(t *testing.T) {
	lp, port, ln := setupDiagEnv(t, 404)
	defer ln.Close()
	// 单元回源到别的端口（模拟切换后单元没重建）
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-xhttp-2.service"),
		[]byte("[Service]\nExecStart=/usr/bin/cloudflared tunnel --url http://localhost:"+strconv.Itoa(port+1)+"\n"), 0644)
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	s := diagStepByName(t, steps, "单元回源端口一致")
	if s.OK || !strings.Contains(s.Detail, "对不上") {
		t.Errorf("--url 端口对不上时这一步应该失败: %+v", s)
	}
}

func TestQuickDiagNoUnitNoDomain(t *testing.T) {
	lp, _, ln := setupDiagEnv(t, 404)
	defer ln.Close()
	_ = os.Remove(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-xhttp-2.service"))
	_ = os.Remove(filepath.Join(lp.QuickDir, "cf-quick-vless-xhttp-2.log"))
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	if len(steps) != 6 {
		t.Fatalf("没域名时不该有探测这一步，应该 6 步: %+v", steps)
	}
	s := diagStepByName(t, steps, "单元回源端口一致")
	if s.OK || !strings.Contains(s.Detail, "单元文件不存在") {
		t.Errorf("没单元文件时这一步应该失败: %+v", s)
	}
	s = diagStepByName(t, steps, "域名已拿到")
	if s.OK || !strings.Contains(s.Detail, "还没有分配域名") {
		t.Errorf("没域名时这一步应该失败: %+v", s)
	}
}

func TestQuickDiagProbe502(t *testing.T) {
	_, _, ln := setupDiagEnv(t, 502)
	defer ln.Close()
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	s := diagStepByName(t, steps, "公网域名探测")
	if s.OK || !strings.Contains(s.Detail, "502") {
		t.Errorf("边缘 502 时探测应该失败并报状态码: %+v", s)
	}
}

func TestQuickDiagUnresolvableAddHost(t *testing.T) {
	_, _, ln := setupDiagEnv(t, 404)
	defer ln.Close()
	oldLookup := quickDiagLookupHost
	quickDiagLookupHost = func(host string) ([]string, error) {
		return nil, fmt.Errorf("no such host")
	}
	t.Cleanup(func() { quickDiagLookupHost = oldLookup })
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	s := diagStepByName(t, steps, "链接连接地址可解析")
	if s.OK || !strings.Contains(s.Detail, "解析失败") {
		t.Errorf("连接地址解析不了时这一步应该失败: %+v", s)
	}
}

// handleQuickDiag：全通时 ok=true；文件没了时带 gone 标记。
func TestHandleQuickDiag(t *testing.T) {
	_, _, ln := setupDiagEnv(t, 404)
	defer ln.Close()
	req := httptest.NewRequest("GET", "/api/quick/diag?file=vless-xhttp-2.json", nil)
	rec := httptest.NewRecorder()
	handleQuickDiag(rec, req)
	var d struct {
		Steps []quickDiagStep `json:"steps"`
		OK    bool            `json:"ok"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatalf("响应解析失败: %v (%s)", err, rec.Body.String())
	}
	if d.Error != "" || !d.OK || len(d.Steps) != 8 {
		t.Fatalf("全通时应该 ok=true、8 步: %+v", d)
	}
	req = httptest.NewRequest("GET", "/api/quick/diag?file=vless-xhttp-9.json", nil)
	rec = httptest.NewRecorder()
	handleQuickDiag(rec, req)
	var d2 struct {
		Error string `json:"error"`
		Gone  bool   `json:"gone"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d2); err != nil {
		t.Fatalf("响应解析失败: %v", err)
	}
	if !d2.Gone || !strings.Contains(d2.Error, "不存在") {
		t.Fatalf("文件没了时应该带 gone + 人话: %+v", d2)
	}
}

// v1.5.29：用户发来的那条不通的 vless-xhttp 链接原文。
// 入站里存的是切换时带过来的旧 uuid（f4e3ab8e，20:02 截图），
// 链接里的 uuid 是后来重建 vmess-ws-1 的新 uuid（e3d19494，图 2），
// 另外链接里多了 mode=auto（quickRefreshLink 从来不加它）。
const userVlessXhttpLink = "vless://e3d19494-41db-478e-b9ae-209fc1bfa89b@cf.877774.xyz:443?encryption=none&type=xhttp&security=tls&sni=crm-congress-somewhat-henderson.trycloudflare.com&host=crm-congress-somewhat-henderson.trycloudflare.com&path=/6c7b612f6cce-ws&mode=auto#🇯🇵临时隧道"

func userXhttpSample(port int, uuid string) string {
	return fmt.Sprintf(`{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-xhttp-2",
      "listen": "127.0.0.1",
      "listen_port": %d,
      "users": [{"name": "vless-xhttp-user1", "uuid": "%s"}],
      "transport": {"type": "xhttp", "path": "/6c7b612f6cce-ws"}
    }
  ]
}`, port, uuid)
}

// setupUserLinkEnv 按用户那条链接搭环境：入站 uuid 由调用方指定，
// 链接文件里就是用户那条原文，域名也是原文里的。
func setupUserLinkEnv(t *testing.T, inboundUUID string) (panelLayout, net.Listener) {
	t.Helper()
	lp, _ := setupPanel(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("占端口失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	writeTestNode(t, lp, "vless-xhttp-2.json", userXhttpSample(port, inboundUUID))
	_ = os.WriteFile(filepath.Join(lp.QuickUnitDir, "cf-quick-vless-xhttp-2.service"),
		[]byte("[Service]\nExecStart=/usr/bin/cloudflared tunnel --url http://localhost:"+strconv.Itoa(port)+"\n"), 0644)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "cf-quick-vless-xhttp-2.log"),
		[]byte("INF |  https://crm-congress-somewhat-henderson.trycloudflare.com  |\n"), 0644)
	_ = os.WriteFile(filepath.Join(lp.QuickDir, "vless-xhttp-2.dedicated"), nil, 0644)
	_ = os.WriteFile(filepath.Join(lp.URLDir, "vless-xhttp-2.txt"), []byte(userVlessXhttpLink+"\n"), 0644)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	oldProbe := quickProbeBaseURL
	quickProbeBaseURL = func(domain string) string { return srv.URL + "/" }
	t.Cleanup(func() { quickProbeBaseURL = oldProbe })
	// DNS 桩掉：链接里的连接地址就是 cf.877774.xyz（不动它，
	// 否则期望链接与用户原文的 add 对不上）；只桩解析结果。
	oldLookup := quickDiagLookupHost
	quickDiagLookupHost = func(host string) ([]string, error) { return []string{"127.0.0.1"}, nil }
	t.Cleanup(func() { quickDiagLookupHost = oldLookup })
	return lp, ln
}

func TestQuickDiagUserLinkUUIDMismatch(t *testing.T) {
	_, ln := setupUserLinkEnv(t, "f4e3ab8e-1891-4982-884e-c957b394bc44")
	defer ln.Close()
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	s := diagStepByName(t, steps, "链接与入站一致")
	if s.OK {
		t.Fatalf("链接 uuid 与入站对不上时这一步应该失败: %+v", s)
	}
	if !strings.Contains(s.Detail, "uuid 对不上") {
		t.Errorf("应该明确指出 uuid 对不上: %q", s.Detail)
	}
	if !strings.Contains(s.Detail, "e3d19494-41db-478e-b9ae-209fc1bfa89b") || !strings.Contains(s.Detail, "f4e3ab8e-1891-4982-884e-c957b394bc44") {
		t.Errorf("应该写清链接里和入站里分别是哪个 uuid: %q", s.Detail)
	}
	if !strings.Contains(s.Detail, "多了 mode=auto") {
		t.Errorf("应该指出链接里多了 mode=auto: %q", s.Detail)
	}
	// path、sni、host、连接地址都是对的，不该误报
	for _, bad := range []string{"path 对不上", "sni 对不上", "host 对不上", "连接地址对不上"} {
		if strings.Contains(s.Detail, bad) {
			t.Errorf("不该误报 %q: %q", bad, s.Detail)
		}
	}
}

func TestQuickDiagUserLinkUUIDMatch(t *testing.T) {
	// 入站 uuid 与链接一致时，只剩 mode=auto 一个问题
	_, ln := setupUserLinkEnv(t, "e3d19494-41db-478e-b9ae-209fc1bfa89b")
	defer ln.Close()
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	s := diagStepByName(t, steps, "链接与入站一致")
	if s.OK {
		t.Fatalf("链接里多了 mode=auto 时这一步应该失败: %+v", s)
	}
	if !strings.Contains(s.Detail, "多了 mode=auto") {
		t.Errorf("应该指出多了 mode=auto: %q", s.Detail)
	}
	if strings.Contains(s.Detail, "uuid 对不上") {
		t.Errorf("uuid 一致时不该报 uuid 对不上: %q", s.Detail)
	}
}

func TestQuickDiagNoTunnelLink(t *testing.T) {
	_, _, ln := setupDiagEnv(t, 404)
	defer ln.Close()
	// 链接文件清空：没有隧道链接可比对
	_ = os.WriteFile(filepath.Join(panelPaths().URLDir, "vless-xhttp-2.txt"), []byte(""), 0644)
	steps, err := quickDiag("vless-xhttp-2.json")
	if err != nil {
		t.Fatalf("自查不该报错: %v", err)
	}
	s := diagStepByName(t, steps, "链接与入站一致")
	if s.OK || !strings.Contains(s.Detail, "没有隧道链接") {
		t.Errorf("没有隧道链接时这一步应该失败并写清: %+v", s)
	}
}
