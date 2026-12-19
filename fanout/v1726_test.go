package main

import (
	"strings"
	"testing"
)

// v1.7.26：「更新脚本」的下载地址存在 termcmds.json 的 sb_url，只收一行 https、不含 shell 字符。
func TestTermCmdsSbURL(t *testing.T) {
	good := []string{
		"",
		"https://raw.githubusercontent.com/hyp3699/sssssssssssiiii/refs/heads/main/scripts/sing-box-08.sh",
		"https://example.com:8443/a/b-c_d.sh",
		"https://raw.githubusercontent.com/a/b/main/x.sh?token=AB_c-1",
		"  https://example.com/x.sh  ",
	}
	for _, u := range good {
		st, err := cleanTermCmds(termCmdStore{SbURL: u})
		if err != nil || st.SbURL != strings.TrimSpace(u) {
			t.Fatalf("应接受 %q: %v %q", u, err, st.SbURL)
		}
	}
	bad := []string{
		"http://example.com/x.sh",
		"ftp://example.com/x.sh",
		"https://example.com/x.sh;rm -rf /",
		"https://example.com/x.sh && id",
		"https://example.com/$(id)",
		"https://example.com/`id`",
		"https://example.com/a'b",
		"https://example.com/a\"b",
		"https://example.com/a b",
		"https://example.com/a\nb",
		"https://example.com/a|b",
		"https://example.com/a>b",
		"https://example.com/a\\b",
		"https://" + strings.Repeat("a", 600) + ".com/",
		"https:///x",
	}
	for _, u := range bad {
		if _, err := cleanTermCmds(termCmdStore{SbURL: u}); err == nil {
			t.Fatalf("应拒绝 %q", u)
		}
	}
}

func TestTermCmdsSbURLAPI(t *testing.T) {
	e := newTermTestEnv(t, nil)
	u := "https://example.com/fork/jiao/sing-box-08.sh"
	code, out := e.post(t, "/api/term/cmds", map[string]any{"hide": []string{}, "cmds": []map[string]string{{"name": "a", "cmd": "uptime"}}, "sb_url": u}, nil)
	if code != 200 || out["error"] != nil || out["sb_url"] != u {
		t.Fatalf("保存地址失败: %d %v", code, out)
	}
	if st := loadTermCmds(e.dir); st.SbURL != u || len(st.Cmds) != 1 {
		t.Fatalf("读回不对: %+v", st)
	}
	_, out = e.post(t, "/api/term/cmds", map[string]any{"hide": []string{}, "cmds": []map[string]string{}, "sb_url": "https://x.com/a;b"}, nil)
	if out["error"] == nil {
		t.Fatal("坏地址应拒绝")
	}
	if st := loadTermCmds(e.dir); st.SbURL != u || len(st.Cmds) != 1 {
		t.Fatalf("拒绝后不应改动: %+v", st)
	}
	// 文件被手改成坏地址：读的时候整份作废，回到默认
	if err := saveTermCmds(e.dir, termCmdStore{Hide: []string{}, Cmds: []termCmd{}, SbURL: "https://x.com/$(id)"}); err != nil {
		t.Fatal(err)
	}
	if st := loadTermCmds(e.dir); st.SbURL != "" {
		t.Fatalf("坏地址不应读出: %+v", st)
	}
}
