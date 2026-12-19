package main

// 网页终端快捷键栏的「常用命令」（v1.7.25）：自己加的命令和隐藏的内置命令存在面板工作目录，
// 换设备也一样。内置命令在前端（web/term.js TERM_CMDS），这里只存 {hide, cmds, sb_url}。
// v1.7.26：sb_url 是「更新脚本」用的脚本下载地址，空 = 默认（sssssssssssiiii/scripts/sing-box-08.sh）。

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	termCmdsFile    = "termcmds.json"
	termCmdsMax     = 60
	termCmdNameMax  = 24   // 字符
	termCmdTextMax  = 2000 // 字节
	termCmdHideMax  = 60
	termCmdHideIDLn = 32
	termSbURLMax    = 500
)

// 只收一行 https 地址，不含空白、引号、$ ; & | < > ( ) ` \ 等 shell 字符（命令里会再单引号包一层）。
// 与脚本 sb_url_valid、前端 TERM_SB_URL_RE 同一条规则。
var termSbURLRe = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%/+=,@:-]*)?(\?[A-Za-z0-9._~%/+=,@:-]*)?$`)

type termCmd struct {
	Name string `json:"name"`
	Cmd  string `json:"cmd"`
}

type termCmdStore struct {
	Hide  []string  `json:"hide"`
	Cmds  []termCmd `json:"cmds"`
	SbURL string    `json:"sb_url"`
}

var termCmdsMu sync.Mutex

func termCmdsPath(workDir string) string { return filepath.Join(workDir, termCmdsFile) }

func loadTermCmds(workDir string) termCmdStore {
	var st termCmdStore
	if err := readJSONFile(termCmdsPath(workDir), &st); err != nil {
		st = termCmdStore{}
	}
	if clean, err := cleanTermCmds(st); err == nil {
		st = clean
	} else {
		st = termCmdStore{}
	}
	if st.Hide == nil {
		st.Hide = []string{}
	}
	if st.Cmds == nil {
		st.Cmds = []termCmd{}
	}
	return st
}

// cleanTermCmds 校验并规整：名字 / 命令去首尾空白，命令里不许换行（一条命令点一下就执行）。
func cleanTermCmds(in termCmdStore) (termCmdStore, error) {
	out := termCmdStore{Hide: []string{}, Cmds: []termCmd{}}
	if len(in.Cmds) > termCmdsMax {
		return out, errors.New("命令太多")
	}
	if len(in.Hide) > termCmdHideMax {
		return out, errors.New("隐藏项太多")
	}
	seen := map[string]bool{}
	for _, id := range in.Hide {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if len(id) > termCmdHideIDLn || strings.ContainsAny(id, " \t\r\n\"'<>&") {
			return out, errors.New("隐藏项不对")
		}
		seen[id] = true
		out.Hide = append(out.Hide, id)
	}
	for _, c := range in.Cmds {
		n := strings.TrimSpace(c.Name)
		x := strings.TrimSpace(c.Cmd)
		if x == "" {
			return out, errors.New("命令不能为空")
		}
		if n == "" {
			n = x
			if utf8.RuneCountInString(n) > termCmdNameMax {
				n = string([]rune(n)[:termCmdNameMax])
			}
		}
		if utf8.RuneCountInString(n) > termCmdNameMax {
			return out, errors.New("名称太长")
		}
		if len(x) > termCmdTextMax {
			return out, errors.New("命令太长")
		}
		if strings.ContainsAny(n+x, "\r\n\x00") {
			return out, errors.New("命令只能一行")
		}
		if !utf8.ValidString(n) || !utf8.ValidString(x) {
			return out, errors.New("包含无效字符")
		}
		out.Cmds = append(out.Cmds, termCmd{Name: n, Cmd: x})
	}
	u := strings.TrimSpace(in.SbURL)
	if u != "" && (len(u) > termSbURLMax || !termSbURLRe.MatchString(u)) {
		return out, errors.New("脚本地址只能是一行 https:// 地址，不能含空格、引号或 ; & | $ 等字符")
	}
	out.SbURL = u
	return out, nil
}

func saveTermCmds(workDir string, st termCmdStore) error {
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return err
	}
	return writeJSONFileAtomic(termCmdsPath(workDir), st)
}

// GET /api/term/cmds → {hide, cmds, sb_url}；POST /api/term/cmds {hide, cmds, sb_url} 整份替换。
func (h *termHub) handleCmds(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if r.Method == http.MethodGet {
		termCmdsMu.Lock()
		st := loadTermCmds(h.workDir)
		termCmdsMu.Unlock()
		c.ok(st)
		return
	}
	if !c.needMethod(http.MethodPost) {
		return
	}
	if _, ok := termSession(r); !ok {
		c.fail(http.StatusForbidden, "只能在网页上操作")
		return
	}
	var in termCmdStore
	if !c.decode(&in) {
		return
	}
	st, err := cleanTermCmds(in)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	termCmdsMu.Lock()
	err = saveTermCmds(h.workDir, st)
	termCmdsMu.Unlock()
	recordOp("终端常用命令", "", err)
	if err != nil {
		c.fail(http.StatusOK, "保存失败")
		return
	}
	c.ok(st)
}
