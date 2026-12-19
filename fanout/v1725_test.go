package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v1.7.25：终端常用命令存在工作目录 termcmds.json，整份替换，校验一行 / 长度 / 跨站。
func TestTermCmdsAPI(t *testing.T) {
	e := newTermTestEnv(t, nil)
	get := func() termCmdStore {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/api/term/cmds", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: e.sess})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var st termCmdStore
		if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if st := get(); len(st.Cmds) != 0 || len(st.Hide) != 0 || st.Cmds == nil || st.Hide == nil {
		t.Fatalf("初始应为空列表: %+v", st)
	}
	code, out := e.post(t, "/api/term/cmds", map[string]any{
		"hide": []string{"cpu", "cpu"},
		"cmds": []map[string]string{{"name": " 看日志 ", "cmd": " tail -f /var/log/syslog "}, {"name": "", "cmd": "uptime"}},
	}, nil)
	if code != 200 || out["error"] != nil {
		t.Fatalf("保存失败: %d %v", code, out)
	}
	st := get()
	if len(st.Hide) != 1 || st.Hide[0] != "cpu" || len(st.Cmds) != 2 || st.Cmds[0].Name != "看日志" ||
		st.Cmds[0].Cmd != "tail -f /var/log/syslog" || st.Cmds[1].Name != "uptime" {
		t.Fatalf("读回不对: %+v", st)
	}
	if fi, err := os.Stat(filepath.Join(e.dir, termCmdsFile)); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("文件应 0600: %v %v", fi, err)
	}
	// 多行命令拒绝、原样保留
	_, out = e.post(t, "/api/term/cmds", map[string]any{"hide": []string{}, "cmds": []map[string]string{{"name": "x", "cmd": "ls\nrm -rf /"}}}, nil)
	if out["error"] == nil {
		t.Fatal("多行命令应拒绝")
	}
	_, out = e.post(t, "/api/term/cmds", map[string]any{"hide": []string{}, "cmds": []map[string]string{{"name": strings.Repeat("长", 30), "cmd": "ls"}}}, nil)
	if out["error"] == nil {
		t.Fatal("名称过长应拒绝")
	}
	if st := get(); len(st.Cmds) != 2 {
		t.Fatalf("拒绝后不应改动: %+v", st)
	}
	// 跨站
	code, _ = e.post(t, "/api/term/cmds", map[string]any{"hide": []string{}, "cmds": []map[string]string{}}, map[string]string{"Origin": "https://evil.example"})
	if code != http.StatusForbidden {
		t.Fatalf("跨站应 403: %d", code)
	}
	// 本机脚本令牌不能改
	code, _ = e.post(t, "/api/term/cmds", map[string]any{"hide": []string{}, "cmds": []map[string]string{}}, map[string]string{"X-Fanout-Local": e.auth.localToken})
	if code != http.StatusForbidden {
		t.Fatalf("本机令牌应 403: %d", code)
	}
	if st := get(); len(st.Cmds) != 2 {
		t.Fatalf("被拒请求不应改动: %+v", st)
	}
}
