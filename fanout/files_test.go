package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fmDo 发一个文件管理请求（带会话 cookie 与本站 Origin）。
func (e *termTestEnv) fmDo(t *testing.T, method, op string, q url.Values, body io.Reader, ctype string, origin bool) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+"/api/term/files/"+op+"?"+q.Encode(), body)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if e.sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
	}
	if origin {
		req.Header.Set("Origin", e.srv.URL)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, b
}

func (e *termTestEnv) fmPost(t *testing.T, server, op string, body any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, raw := e.fmDo(t, http.MethodPost, op, url.Values{"server": {server}}, bytes.NewReader(b), "application/json", true)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: HTTP %d %s", op, resp.StatusCode, raw)
	}
	return out
}

func (e *termTestEnv) fmGet(t *testing.T, server, op, path string) map[string]any {
	t.Helper()
	_, raw := e.fmDo(t, http.MethodGet, op, url.Values{"server": {server}, "path": {path}}, nil, "", false)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func (e *termTestEnv) fmUpload(t *testing.T, server, dir, name string, data []byte, overwrite bool) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", name)
	_, _ = fw.Write(data)
	_ = mw.Close()
	q := url.Values{"server": {server}, "dir": {dir}}
	if overwrite {
		q.Set("overwrite", "1")
	}
	_, raw := e.fmDo(t, http.MethodPost, "upload", q, &buf, mw.FormDataContentType(), true)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func fmCheck(t *testing.T, e *termTestEnv, server string) {
	t.Helper()
	root := t.TempDir()
	if out := e.fmPost(t, server, "mkdir", map[string]string{"path": root + "/sub"}); out["error"] != nil {
		t.Fatalf("mkdir: %v", out)
	}
	if out := e.fmPost(t, server, "touch", map[string]string{"path": root + "/a.txt"}); out["error"] != nil {
		t.Fatalf("touch: %v", out)
	}
	if out := e.fmPost(t, server, "touch", map[string]string{"path": root + "/a.txt"}); out["error"] != "已存在" {
		t.Fatalf("重复新建应报已存在: %v", out)
	}
	if out := e.fmPost(t, server, "write", map[string]string{"path": root + "/a.txt", "content": "你好\n"}); out["error"] != nil {
		t.Fatalf("write: %v", out)
	}
	if b, _ := os.ReadFile(root + "/a.txt"); string(b) != "你好\n" {
		t.Fatalf("内容不对: %q", b)
	}
	if out := e.fmGet(t, server, "read", root+"/a.txt"); out["content"] != "你好\n" {
		t.Fatalf("read: %v", out)
	}
	_ = os.WriteFile(root+"/bin", []byte{0, 1, 2}, 0600)
	if out := e.fmGet(t, server, "read", root+"/bin"); !strings.Contains(out["error"].(string), "不是文本") {
		t.Fatalf("二进制不能编辑: %v", out)
	}
	// 上传（流式），已存在不覆盖，带 overwrite 覆盖
	data := bytes.Repeat([]byte("x"), 3<<20)
	if out := e.fmUpload(t, server, root+"/sub", "big.bin", data, false); out["ok"] != true {
		t.Fatalf("upload: %v", out)
	}
	if out := e.fmUpload(t, server, root+"/sub", "big.bin", []byte("y"), false); out["error"] == nil {
		t.Fatalf("同名不覆盖应报错: %v", out)
	}
	if out := e.fmUpload(t, server, root+"/sub", "../evil", []byte("y"), true); out["ok"] != true {
		t.Fatalf("文件名应只取 base: %v", out)
	}
	if _, err := os.Stat(root + "/sub/evil"); err != nil {
		t.Fatal("../evil 应落在目录里")
	}
	if fi, err := os.Stat(root + "/sub/big.bin"); err != nil || fi.Size() != int64(len(data)) {
		t.Fatalf("上传大小不对: %v", err)
	}
	// 下载
	resp, raw := e.fmDo(t, http.MethodGet, "download", url.Values{"server": {server}, "path": {root + "/sub/big.bin"}}, nil, "", false)
	if resp.StatusCode != 200 || len(raw) != len(data) || !strings.Contains(resp.Header.Get("Content-Disposition"), "big.bin") {
		t.Fatalf("download: %d %d %q", resp.StatusCode, len(raw), resp.Header.Get("Content-Disposition"))
	}
	// 列表：目录在前
	out := e.fmGet(t, server, "list", root)
	ents, _ := out["entries"].([]any)
	if len(ents) != 3 || ents[0].(map[string]any)["name"] != "sub" || ents[0].(map[string]any)["dir"] != true {
		t.Fatalf("list: %v", out)
	}
	if out := e.fmPost(t, server, "rename", map[string]string{"path": root + "/a.txt", "to": root + "/b.txt"}); out["error"] != nil {
		t.Fatalf("rename: %v", out)
	}
	if out := e.fmPost(t, server, "delete", map[string]string{"path": root + "/sub"}); out["error"] != nil {
		t.Fatalf("delete: %v", out)
	}
	if _, err := os.Stat(root + "/sub"); !os.IsNotExist(err) {
		t.Fatal("应已删除")
	}
	if out := e.fmPost(t, server, "delete", map[string]string{"path": "/"}); out["error"] == nil {
		t.Fatal("不能删根目录")
	}
	if out := e.fmPost(t, server, "delete", map[string]string{"path": "etc/../"}); out["error"] == nil {
		t.Fatal("相对路径应拒绝")
	}
}

func TestFilesLocal(t *testing.T) {
	e := newTermTestEnv(t, nil)
	fmCheck(t, e, "local")
	// 写操作没 Origin：拒绝
	resp, _ := e.fmDo(t, http.MethodPost, "mkdir", url.Values{}, strings.NewReader(`{"path":"/tmp/x"}`), "application/json", false)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("没 Origin 应 403: %d", resp.StatusCode)
	}
	// 没登录：401
	sess := e.sess
	e.sess = ""
	resp, _ = e.fmDo(t, http.MethodGet, "list", url.Values{"path": {"/"}}, nil, "", false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("没登录应 401: %d", resp.StatusCode)
	}
	e.sess = sess
	// 本机终端开关关了：文件管理也不行
	_ = setTermLocal(e.dir, false)
	resp, _ = e.fmDo(t, http.MethodGet, "list", url.Values{"path": {"/"}}, nil, "", false)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("开关关着应 403: %d", resp.StatusCode)
	}
	if !panelOnlyPath("/api/term/files/list") {
		t.Fatal("文件管理只在主面板")
	}
}

func TestFilesRemoteOverMTLS(t *testing.T) {
	adir, _, port := startTestAgent(t, echoAPI())
	if agentMain([]string{"terminal", "on", "--dir", adir}) != 0 {
		t.Fatal("开终端失败")
	}
	store := mustStore(t)
	entR, err := store.pairWith(context.Background(), testConn(t, adir, port), "东京")
	if err != nil {
		t.Fatal(err)
	}
	ent := entR.Entry
	on := true
	store.mu.Lock()
	store.status[ent.ID] = serverStatus{Online: true, Info: &agentInfo{Terminal: &on}}
	store.mu.Unlock()
	e := newTermTestEnv(t, store)
	fmCheck(t, e, ent.ID)
	// 子机上关掉终端：文件管理被子机拒绝
	st, _ := loadAgentState(adir)
	off := false
	st.Terminal = &off
	if err := saveAgentState(adir, st); err != nil {
		t.Fatal(err)
	}
	out := e.fmGet(t, ent.ID, "list", filepath.Clean("/"))
	if s, _ := out["error"].(string); !strings.Contains(s, "终端已关闭") {
		t.Fatalf("子机关了应拒绝: %v", out)
	}
}
