package main

// v1.7.22：SSH 终端上的文件管理（SFTP）与多台并发 SSH 会话。
// 用本机假 SSH 服务器（v1721_test.go 那个）当远程机器，文件落到临时目录。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type sshFileEnv struct {
	root   string // 假机器上的根目录（临时目录）
	auth   *Auth
	hub    *sshHub
	srv    *httptest.Server
	sess   string
	hostID string
	token  string
}

// newSSHFileEnv 起一台假的 SSH 机器（带 SFTP 子系统）+ 面板，连上去并换好票据。
func newSSHFileEnv(t *testing.T) *sshFileEnv {
	t.Helper()
	oldDelay := passkeyFailDelay
	passkeyFailDelay = 0
	t.Cleanup(func() { passkeyFailDelay = oldDelay })
	oldOK := sshAddrOK
	sshAddrOK = func(ip net.IP) bool { return true } // 测试服务器在 127.0.0.1
	t.Cleanup(func() { sshAddrOK = oldOK })
	oldDial := sshDialTimeout
	sshDialTimeout = 5 * time.Second
	t.Cleanup(func() { sshDialTimeout = oldDial })

	dir := t.TempDir()
	root := filepath.Join(dir, "remote")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hi there\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "inner.txt"), []byte("inner"), 0600); err != nil {
		t.Fatal(err)
	}

	a, _, err := NewAuth(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetPassword("secret123"); err != nil {
		t.Fatal(err)
	}
	hub, err := newSSHHub(dir, a)
	if err != nil {
		t.Fatal(err)
	}
	sshSrv := newFakeSSHServer(t, "root", "pw")
	rec, err := hub.store.save(sshHostInput{Name: "测试机", Host: "127.0.0.1", Port: sshSrv.port(t),
		User: "root", Auth: "password", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerSSHRoutes(mux, hub)
	sess, err := a.issue()
	if err != nil {
		t.Fatal(err)
	}
	a.grantUnlock(sess)
	srv := httptest.NewServer(a.Wrap(unlockGate(a, mux)))
	t.Cleanup(srv.Close)
	e := &sshFileEnv{root: root, auth: a, hub: hub, srv: srv, sess: sess, hostID: rec.ID}
	e.token = e.connect(t)
	return e
}

// connect 换一张票据（服务端此时已经连上那台机器）。
func (e *sshFileEnv) connect(t *testing.T) string {
	t.Helper()
	code, out := e.post(t, "/api/ssh/ticket", `{"id":"`+e.hostID+`"}`, nil)
	if code != 200 || out["ticket"] == nil {
		t.Fatalf("换票据失败: %d %v", code, out)
	}
	return out["ticket"].(string)
}

// do 直接发请求（写操作默认带 Origin，跟浏览器一致）。
func (e *sshFileEnv) do(t *testing.T, method, path string, body io.Reader, hdr map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
	if method != http.MethodGet {
		req.Header.Set("Origin", e.srv.URL)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// post 发 JSON 写操作。
func (e *sshFileEnv) post(t *testing.T, path, body string, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	h := map[string]string{"Content-Type": "application/json"}
	for k, v := range hdr {
		h[k] = v
	}
	code, raw := e.do(t, http.MethodPost, path, strings.NewReader(body), h)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return code, out
}

// files 调一次文件接口（GET 读操作，JSON 回包）。
func (e *sshFileEnv) files(t *testing.T, op, tok string, q url.Values) (int, map[string]any) {
	t.Helper()
	if q == nil {
		q = url.Values{}
	}
	q.Set("ssh", tok)
	code, raw := e.do(t, http.MethodGet, "/api/ssh/files/"+op+"?"+q.Encode(), nil, nil)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return code, out
}

func (e *sshFileEnv) mustFiles(t *testing.T, op, tok string, q url.Values) map[string]any {
	t.Helper()
	code, out := e.files(t, op, tok, q)
	if code != 200 {
		t.Fatalf("%s 应 200，实际 %d %v", op, code, out)
	}
	if msg, bad := out["error"].(string); bad {
		t.Fatalf("%s 出错：%s", op, msg)
	}
	return out
}

func (e *sshFileEnv) wantErr(t *testing.T, op, tok string, q url.Values, want string) {
	t.Helper()
	_, out := e.files(t, op, tok, q)
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, want) {
		t.Fatalf("%s 应报「%s」，实际 %v", op, want, out)
	}
}

func TestSSHFilesOverSFTP(t *testing.T) {
	e := newSSHFileEnv(t)
	list := e.mustFiles(t, "list", e.token, url.Values{"path": {e.root}})
	entries, _ := list["entries"].([]any)
	if len(entries) != 2 {
		t.Fatalf("应列出 2 项，实际 %v", list["entries"])
	}
	first, _ := entries[0].(map[string]any)
	if first["name"] != "sub" || first["dir"] != true {
		t.Fatalf("目录应排在前面：%v", entries)
	}
	if list["path"] != e.root || list["parent"] != filepath.Dir(e.root) {
		t.Fatalf("路径 / 上级不对：%v", list)
	}
	// 权限位跟本机一样带出来
	second, _ := entries[1].(map[string]any)
	if second["name"] != "hello.txt" || second["mode"] != "-rw-r--r--" {
		t.Fatalf("文件信息不对：%v", second)
	}

	// 读文本
	rd := e.mustFiles(t, "read", e.token, url.Values{"path": {filepath.Join(e.root, "hello.txt")}})
	if rd["content"] != "hi there\n" {
		t.Fatalf("读出来的内容不对：%v", rd["content"])
	}

	// 写（改内容）：保留原权限
	p := filepath.Join(e.root, "hello.txt")
	if code, out := e.post(t, "/api/ssh/files/write?ssh="+url.QueryEscape(e.token), `{"path":"`+p+`","content":"changed\n"}`, nil); code != 200 || out["error"] != nil {
		t.Fatalf("写文件失败: %d %v", code, out)
	}
	blob, _ := os.ReadFile(p)
	if string(blob) != "changed\n" {
		t.Fatalf("写进去的内容不对：%q", blob)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0644 {
		t.Fatalf("写文件不该改权限：%v", fi.Mode().Perm())
	}

	// 新建文件 / 文件夹
	np := filepath.Join(e.root, "new.txt")
	if code, out := e.post(t, "/api/ssh/files/touch?ssh="+url.QueryEscape(e.token), `{"path":"`+np+`"}`, nil); code != 200 || out["error"] != nil {
		t.Fatalf("新建文件失败: %d %v", code, out)
	}
	if code, out := e.post(t, "/api/ssh/files/mkdir?ssh="+url.QueryEscape(e.token), `{"path":"`+filepath.Join(e.root, "d1")+`"}`, nil); code != 200 || out["error"] != nil {
		t.Fatalf("新建文件夹失败: %d %v", code, out)
	}
	// 重复新建要报已存在
	if _, out := e.post(t, "/api/ssh/files/mkdir?ssh="+url.QueryEscape(e.token), `{"path":"`+filepath.Join(e.root, "d1")+`"}`, nil); !strings.Contains(fmt.Sprint(out["error"]), "已存在") {
		t.Fatalf("重复新建应报已存在: %v", out)
	}

	// 改名
	to := filepath.Join(e.root, "renamed.txt")
	if code, out := e.post(t, "/api/ssh/files/rename?ssh="+url.QueryEscape(e.token), `{"path":"`+np+`","to":"`+to+`"}`, nil); code != 200 || out["error"] != nil {
		t.Fatalf("改名失败: %d %v", code, out)
	}
	if _, err := os.Stat(to); err != nil {
		t.Fatalf("改名后文件不在：%v", err)
	}
	// 改名到已存在的目标要拒
	if _, out := e.post(t, "/api/ssh/files/rename?ssh="+url.QueryEscape(e.token), `{"path":"`+to+`","to":"`+p+`"}`, nil); !strings.Contains(fmt.Sprint(out["error"]), "目标已存在") {
		t.Fatalf("改名撞名应拒绝: %v", out)
	}

	// 上传：文件名里的 ../ 会被剥掉，只落在当前目录
	up := filepath.Join(e.root, "sub")
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", "../../evil.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("#!/bin/sh\necho hi\n"))
	_ = mw.Close()
	code, raw := e.do(t, http.MethodPost, "/api/ssh/files/upload?ssh="+url.QueryEscape(e.token)+"&dir="+url.QueryEscape(up), &buf,
		map[string]string{"Content-Type": mw.FormDataContentType()})
	if code != 200 {
		t.Fatalf("上传应 200：%d %s", code, raw)
	}
	var upOut map[string]any
	_ = json.Unmarshal(raw, &upOut)
	if upOut["error"] != nil {
		t.Fatalf("上传失败：%v", upOut)
	}
	if _, err := os.Stat(filepath.Join(up, "evil.sh")); err != nil {
		t.Fatalf("上传后文件不在目标目录：%v", err)
	}
	if _, err := os.Stat(filepath.Join(e.root, "evil.sh")); err == nil {
		t.Fatal("路径穿越：文件落到了上级目录")
	}

	// 下载
	req2, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/ssh/files/download?ssh="+url.QueryEscape(e.token)+"&path="+url.QueryEscape(p), nil)
	req2.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
	resp, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "changed\n" {
		t.Fatalf("下载内容不对：%d %q", resp.StatusCode, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "hello.txt") {
		t.Fatalf("下载头不对：%q", cd)
	}

	// 删（含整个目录）
	if code, out := e.post(t, "/api/ssh/files/delete?ssh="+url.QueryEscape(e.token), `{"path":"`+filepath.Join(e.root, "d1")+`"}`, nil); code != 200 || out["error"] != nil {
		t.Fatalf("删目录失败: %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(e.root, "d1")); err == nil {
		t.Fatal("删了还在")
	}
}

// 路径与边界：只收绝对路径、系统目录不许删 / 改名、别人的令牌用不了
func TestSSHFilesPathGuard(t *testing.T) {
	e := newSSHFileEnv(t)

	e.wantErr(t, "list", e.token, url.Values{"path": {"relative/dir"}}, "路径必须是绝对路径")
	e.wantErr(t, "read", e.token, url.Values{"path": {e.root + "/nope.txt"}}, "不存在")

	// 写操作没有 Origin：拒（CSRF），而且不会真删
	if code, out := e.post(t, "/api/ssh/files/delete?ssh="+url.QueryEscape(e.token),
		`{"path":"`+e.root+`/hello.txt"}`, map[string]string{"Origin": ""}); code != http.StatusForbidden {
		t.Fatalf("没有 Origin 的写操作应 403: %d %v", code, out)
	}
	if _, err := os.Stat(filepath.Join(e.root, "hello.txt")); err != nil {
		t.Fatalf("被拒的删除不该真删：%v", err)
	}

	// 系统目录：删 / 改名都拒（在碰远程之前就挡住）
	for _, op := range []string{"delete", "rename"} {
		code, out := e.post(t, "/api/ssh/files/"+op+"?ssh="+url.QueryEscape(e.token), `{"path":"/etc","to":"/etc2"}`, nil)
		if code != 200 || !strings.Contains(fmt.Sprint(out["error"]), "系统目录") {
			t.Fatalf("%s /etc 应拒绝: %d %v", op, code, out)
		}
	}

	// 别人的令牌：用不了
	if _, out := e.files(t, "list", "not-my-token", url.Values{"path": {e.root}}); !strings.Contains(fmt.Sprint(out["error"]), "已断开") {
		t.Fatalf("别人的令牌应拒绝：%v", out)
	}
	// 另一个登录会话拿着同一个令牌也用不了（令牌与登录会话绑定）
	other, _ := e.auth.issue()
	e.auth.grantUnlock(other)
	old := e.sess
	e.sess = other
	e.wantErr(t, "list", e.token, url.Values{"path": {e.root}}, "已断开")
	e.sess = old
}

// 多台并发：互不挤掉，各自独立关闭；单台 / 总数有上限
func TestSSHMultiSessions(t *testing.T) {
	e := newSSHFileEnv(t)
	// 第二台机器
	srv2 := newFakeSSHServer(t, "root", "pw")
	rec2, err := e.hub.store.save(sshHostInput{Name: "第二台", Host: "127.0.0.1", Port: srv2.port(t),
		User: "root", Auth: "password", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}

	tok1 := e.token
	code, out := e.post(t, "/api/ssh/ticket", `{"id":"`+rec2.ID+`"}`, nil)
	if code != 200 || out["ticket"] == nil {
		t.Fatalf("第二台连接失败: %d %v", code, out)
	}
	tok2 := out["ticket"].(string)
	if tok1 == tok2 {
		t.Fatal("两个会话的令牌不该相同")
	}
	s1 := e.hub.lookupAny(tok1, e.sess)
	s2 := e.hub.lookupAny(tok2, e.sess)
	if s1 == nil || s2 == nil {
		t.Fatal("两台应同时在着")
	}
	if s1 == s2 || s1.hostID == s2.hostID {
		t.Fatal("两台机器的会话要分开")
	}

	// 关掉第一台：第二台照旧
	s1.end("close")
	if e.hub.lookupAny(tok1, e.sess) != nil {
		t.Fatal("关掉的会话不该还在")
	}
	if e.hub.lookupAny(tok2, e.sess) == nil {
		t.Fatal("关掉一台不该影响另一台")
	}
	if _, out := e.files(t, "list", tok2, url.Values{"path": {e.root}}); out["error"] != nil {
		t.Fatalf("第二台的文件管理应照常：%v", out)
	}
	// 关掉的那台令牌不再能用
	e.wantErr(t, "list", tok1, url.Values{"path": {e.root}}, "已断开")

	// 单台上限 sshMaxPerHost 条
	for i := 0; i < sshMaxPerHost-1; i++ {
		if code, out := e.post(t, "/api/ssh/ticket", `{"id":"`+rec2.ID+`"}`, nil); code != 200 || out["ticket"] == nil {
			t.Fatalf("第 %d 条应能连: %d %v", i+2, code, out)
		}
	}
	if code, out := e.post(t, "/api/ssh/ticket", `{"id":"`+rec2.ID+`"}`, nil); code != 403 || !strings.Contains(fmt.Sprint(out["error"]), "最多") {
		t.Fatalf("单台第 %d 条应拒: %d %v", sshMaxPerHost+1, code, out)
	}
}
