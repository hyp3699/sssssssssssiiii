package main

// 文件管理（v1.7.17）：网页终端标题栏的「文件」按钮。
//
//	浏览器 → 主面板 /api/term/files/<op>?server=<id>（只认登录会话，同终端）
//	本机：主面板直接做；子机：经 mTLS 转给 /api/agent/files/<op>（流式，上传下载不落主面板磁盘）
//
// 以 root 身份读写，等同终端，所以跟终端用同一个开关：本机看 <workdir>/terminal，
// 子机看 agent.json 的 terminal（fanout agent terminal on|off），关着一律拒绝。
// 路径必须是绝对路径；删除 / 改名拒绝根目录和系统顶层目录，免得手滑。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	fileUploadMax  = 100 << 20 // 单次上传总量
	fileEditMax    = 2 << 20   // 在线编辑的文件大小上限
	fileListMax    = 5000      // 一个目录最多列出多少项
	fileOpTimeout  = time.Hour // 上传下载的读写期限
	fileJSONMaxReq = fileEditMax + 64<<10
)

// fileProtected 删除 / 改名时拒绝的路径：根目录与系统顶层目录。
var fileProtected = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true, "/home": true, "/lib": true,
	"/lib32": true, "/lib64": true, "/libx32": true, "/media": true, "/mnt": true, "/opt": true, "/proc": true,
	"/root": true, "/run": true, "/sbin": true, "/srv": true, "/sys": true, "/tmp": true, "/usr": true, "/var": true,
}

// fileCleanPath 只收绝对路径，规范化后返回。不去首尾空格：文件名可以带空格（v1.7.18）。
func fileCleanPath(p string) (string, error) {
	if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return "", errors.New("路径必须是绝对路径")
	}
	return filepath.Clean(p), nil
}

// fileBaseName 新建 / 上传 / 改名用的文件名：不能带斜杠，不能是 . 或 ..
func fileBaseName(n string) (string, error) {
	if strings.TrimSpace(n) == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\x00") || len(n) > 255 {
		return "", errors.New("文件名无效")
	}
	return n, nil
}

type fileEntry struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Link  bool   `json:"link,omitempty"`
	Size  int64  `json:"size"`
	Mode  string `json:"mode"`
	MTime int64  `json:"mtime"`
}

func fileList(dir string) (map[string]any, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fileErr(err)
	}
	if !fi.IsDir() {
		return nil, errors.New("不是目录")
	}
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, fileErr(err)
	}
	out := make([]fileEntry, 0, len(des))
	more := false
	for _, de := range des {
		if len(out) >= fileListMax {
			more = true
			break
		}
		e := fileEntry{Name: de.Name()}
		info, err := de.Info()
		if err == nil {
			e.Size, e.Mode, e.MTime = info.Size(), info.Mode().Perm().String(), info.ModTime().Unix()
			e.Dir = info.IsDir()
		}
		if de.Type()&os.ModeSymlink != 0 {
			e.Link = true
			if st, err := os.Stat(filepath.Join(dir, de.Name())); err == nil {
				e.Dir = st.IsDir()
				if !e.Dir {
					e.Size = st.Size()
				}
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	parent := filepath.Dir(dir)
	if dir == "/" {
		parent = ""
	}
	return map[string]any{"path": dir, "parent": parent, "entries": out, "more": more}, nil
}

// fileErr 把常见系统错误换成短中文。
func fileErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrNotExist):
		return errors.New("不存在")
	case errors.Is(err, os.ErrExist):
		return errors.New("已存在")
	case errors.Is(err, os.ErrPermission):
		return errors.New("没有权限")
	case errors.Is(err, syscall.ENOTEMPTY):
		return errors.New("目录不为空")
	case errors.Is(err, syscall.EROFS):
		return errors.New("只读文件系统")
	case errors.Is(err, syscall.ENOSPC):
		return errors.New("磁盘已满")
	case errors.Is(err, syscall.EXDEV):
		return errors.New("不能跨文件系统移动")
	case errors.Is(err, syscall.EISDIR):
		return errors.New("是目录")
	case errors.Is(err, syscall.ENOTDIR):
		return errors.New("不是目录")
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return le.Err
	}
	return err
}

// fileIsText 判断能不能当文本编辑：不含 NUL 且是合法 UTF-8。
func fileIsText(b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	return utf8.Valid(b)
}

func fileRead(p string) (map[string]any, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return nil, fileErr(err)
	}
	if fi.IsDir() {
		return nil, errors.New("是目录")
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("不是普通文件")
	}
	if fi.Size() > fileEditMax {
		return nil, errors.New("文件超过 2MB，请下载")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, fileErr(err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, fileEditMax+1))
	if err != nil {
		return nil, fileErr(err)
	}
	if len(b) > fileEditMax {
		return nil, errors.New("文件超过 2MB，请下载")
	}
	if !fileIsText(b) {
		return nil, errors.New("不是文本文件，请下载")
	}
	return map[string]any{"path": p, "content": string(b), "size": len(b), "mtime": fi.ModTime().Unix()}, nil
}

// fileWriteReplace 原子地写一个文件：先写同目录临时文件再改名。
// 已有文件保留权限与属主；路径是符号链接时写到它指向的文件，链接本身不动。
func fileWriteReplace(p string, r io.Reader, limit int64, overwrite bool) (int64, error) {
	target := p
	mode := os.FileMode(0644)
	uid, gid := -1, -1
	if fi, err := os.Lstat(p); err == nil {
		if !overwrite {
			return 0, errors.New("已存在")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if t, err := filepath.EvalSymlinks(p); err == nil {
				target = t
			}
		}
		st, err := os.Stat(target)
		if err == nil {
			if st.IsDir() {
				return 0, errors.New("是目录")
			}
			mode = st.Mode().Perm()
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				uid, gid = int(sys.Uid), int(sys.Gid)
			}
		}
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".fanout-up-*")
	if err != nil {
		return 0, fileErr(err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	n, err := io.Copy(tmp, io.LimitReader(r, limit+1))
	if err != nil {
		return n, fileErr(err)
	}
	if n > limit {
		return n, fmt.Errorf("超过 %dMB", limit>>20)
	}
	if err := tmp.Chmod(mode); err != nil {
		return n, fileErr(err)
	}
	if uid >= 0 {
		_ = tmp.Chown(uid, gid)
	}
	if err := tmp.Sync(); err != nil {
		return n, fileErr(err)
	}
	if err := tmp.Close(); err != nil {
		return n, fileErr(err)
	}
	if !overwrite {
		// 不覆盖：用硬链接占位，已存在就失败（避免和别人同时上传时互相覆盖）
		if err := os.Link(tmpName, target); err != nil {
			return n, fileErr(err)
		}
		_ = os.Remove(tmpName)
		ok = true
		return n, nil
	}
	if err := os.Rename(tmpName, target); err != nil {
		return n, fileErr(err)
	}
	ok = true
	return n, nil
}

func fileMkdir(p string) error {
	return fileErr(os.Mkdir(p, 0755))
}

func fileTouch(p string) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return fileErr(err)
	}
	return f.Close()
}

func fileDelete(p string) error {
	if fileProtected[p] {
		return errors.New("不能删除系统目录")
	}
	if _, err := os.Lstat(p); err != nil {
		return fileErr(err)
	}
	return fileErr(os.RemoveAll(p))
}

func fileRename(from, to string) error {
	if fileProtected[from] || fileProtected[to] {
		return errors.New("不能改动系统目录")
	}
	if from == to {
		return nil
	}
	if _, err := os.Lstat(to); err == nil {
		return errors.New("目标已存在")
	}
	if strings.HasPrefix(to, from+"/") {
		return errors.New("不能移到自身里面")
	}
	return fileErr(os.Rename(from, to))
}

func fileDownload(w http.ResponseWriter, r *http.Request, p string) {
	f, err := os.Open(p)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": fileErr(err).Error()})
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
		writeJSON(w, http.StatusOK, map[string]string{"error": "只能下载普通文件"})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(fileOpTimeout))
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(filepath.Base(p)))
	h.Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	buf := make([]byte, 64<<10)
	_, _ = io.CopyBuffer(w, f, buf)
}

// fileUpload 流式读 multipart：每个文件部分直接写进目标目录。
func fileUpload(r *http.Request, dir string, overwrite bool) ([]string, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fileErr(err)
	}
	if !fi.IsDir() {
		return nil, errors.New("不是目录")
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, errors.New("上传格式不对")
	}
	var saved []string
	left := int64(fileUploadMax)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return saved, errors.New("超过 100MB")
			}
			return saved, errors.New("上传中断")
		}
		if part.FormName() != "file" || part.FileName() == "" {
			_ = part.Close()
			continue
		}
		name, err := fileBaseName(filepath.Base(strings.ReplaceAll(part.FileName(), "\\", "/")))
		if err != nil {
			_ = part.Close()
			return saved, err
		}
		n, err := fileWriteReplace(filepath.Join(dir, name), part, left, overwrite)
		_ = part.Close()
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) || strings.Contains(err.Error(), "MB") {
				return saved, errors.New("超过 100MB")
			}
			return saved, fmt.Errorf("%s：%v", name, err)
		}
		left -= n
		saved = append(saved, name)
	}
	if len(saved) == 0 {
		return nil, errors.New("没有文件")
	}
	return saved, nil
}

// fileReq 写操作的请求体。
type fileReq struct {
	Path    string `json:"path"`
	To      string `json:"to"`
	Content string `json:"content"`
}

// serveFileOp 真正做文件操作（本机面板和子机共用）。detail 回给调用方记日志。
func serveFileOp(w http.ResponseWriter, r *http.Request, op string) (detail string, err error) {
	q := r.URL.Query()
	fail := func(e error) (string, error) {
		writeJSON(w, http.StatusOK, map[string]string{"error": e.Error()})
		return detail, e
	}
	switch op {
	case "list", "read", "download":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
			return "", errors.New("method")
		}
		p, err := fileCleanPath(q.Get("path"))
		if err != nil {
			return fail(err)
		}
		detail = p
		switch op {
		case "list":
			res, err := fileList(p)
			if err != nil {
				return fail(err)
			}
			writeJSON(w, http.StatusOK, res)
		case "read":
			res, err := fileRead(p)
			if err != nil {
				return fail(err)
			}
			writeJSON(w, http.StatusOK, res)
		default:
			fileDownload(w, r, p)
		}
		return detail, nil
	case "upload":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
			return "", errors.New("method")
		}
		dir, err := fileCleanPath(q.Get("dir"))
		if err != nil {
			return fail(err)
		}
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(fileOpTimeout))
		r.Body = http.MaxBytesReader(w, r.Body, fileUploadMax+1<<20)
		names, err := fileUpload(r, dir, q.Get("overwrite") == "1")
		detail = dir + " " + strings.Join(names, ",")
		if err != nil {
			return fail(err)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "saved": names})
		return detail, nil
	case "write", "mkdir", "touch", "delete", "rename":
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "未知操作"})
		return "", errors.New("op")
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return "", errors.New("method")
	}
	var b fileReq
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, fileJSONMaxReq))
	if err := dec.Decode(&b); err != nil {
		return fail(errors.New("请求格式不对"))
	}
	p, err := fileCleanPath(b.Path)
	if err != nil {
		return fail(err)
	}
	detail = p
	switch op {
	case "write":
		if len(b.Content) > fileEditMax {
			return fail(errors.New("内容超过 2MB"))
		}
		_, err = fileWriteReplace(p, strings.NewReader(b.Content), fileEditMax, true)
	case "mkdir":
		err = fileMkdir(p)
	case "touch":
		err = fileTouch(p)
	case "delete":
		err = fileDelete(p)
	case "rename":
		var to string
		to, err = fileCleanPath(b.To)
		if err == nil {
			detail = p + " → " + to
			err = fileRename(p, to)
		}
	}
	if err != nil {
		return fail(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	return detail, nil
}

var fileOpNames = map[string]string{
	"write": "保存文件", "mkdir": "新建文件夹", "touch": "新建文件", "delete": "删除文件",
	"rename": "重命名", "upload": "上传文件", "download": "下载文件",
}

// ---- 主面板 ----

func (h *termHub) handleFiles(w http.ResponseWriter, r *http.Request) {
	if _, ok := termSession(r); !ok {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "只能在网页上操作"})
		return
	}
	// 写操作：浏览器必带 Origin，且必须是本站（会话 cookie 之外再挡一层 CSRF）
	if r.Method != http.MethodGet {
		if o := r.Header.Get("Origin"); o == "" || !h.auth.originIsHost(r, o) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "跨站请求被拒绝"})
			return
		}
	}
	op := strings.TrimPrefix(r.URL.Path, "/api/term/files/")
	if op == "" || strings.Contains(op, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "未知操作"})
		return
	}
	server := normServer(r.URL.Query().Get("server"))
	name, e, err := h.target(server)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": strings.Replace(err.Error(), "终端", "终端（文件管理）", 1)})
		return
	}
	ip := h.auth.clientIP(r)
	if e == nil {
		detail, err := serveFileOp(w, r, op)
		if label, ok := fileOpNames[op]; ok && detail != "" {
			recordOp(label, name+" "+detail+" "+ip, err)
		}
		return
	}
	q := r.URL.Query()
	q.Del("server")
	r.URL.RawQuery = q.Encode()
	if label, ok := fileOpNames[op]; ok {
		recordOp(label, name+" "+fileLogDetail(q)+" "+ip, nil)
	}
	h.store.forwardFiles(w, r, *e, "/api/agent/files/"+op)
}

func fileLogDetail(q url.Values) string {
	if v := q.Get("path"); v != "" {
		return v
	}
	return q.Get("dir")
}

// forwardFiles 跟 forwardToAgent 一样经 mTLS 转发，但上传下载放宽体积与时限、全程流式。
func (s *serverStore) forwardFiles(w http.ResponseWriter, r *http.Request, e serverEntry, p string) {
	c, err := s.client(e)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body = http.MaxBytesReader(w, r.Body, fileUploadMax+2<<20)
	}
	ctx, cancel := context.WithTimeout(r.Context(), fileOpTimeout)
	defer cancel()
	u := url.URL{Scheme: "https", Host: e.addr(), Path: p, RawQuery: r.URL.RawQuery}
	req, err := http.NewRequestWithContext(ctx, r.Method, u.String(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求无效"})
		return
	}
	if r.ContentLength > 0 {
		req.ContentLength = r.ContentLength
	}
	copyHeaders(req.Header, r.Header, forwardReqHeaders)
	resp, err := c.Do(req)
	if err != nil {
		msg := describeAgentErr(err)
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			msg = "超过 100MB"
		}
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": e.Name + "：" + msg})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": e.Name + "：子机拒绝访问"})
		return
	}
	if resp.StatusCode == http.StatusForbidden {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := e.Name + "：终端已关闭"
		if bytes.Contains(b, []byte("不支持")) {
			msg = e.Name + " 版本过旧，不支持文件管理"
		}
		writeJSON(w, http.StatusForbidden, map[string]string{"error": msg})
		return
	}
	copyHeaders(w.Header(), resp.Header, []string{"Content-Type", "Content-Disposition", "Content-Length"})
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(fileOpTimeout))
	buf := make([]byte, 64<<10)
	_, _ = io.CopyBuffer(w, resp.Body, buf)
}

// ---- 子机 ----

func (a *agentServer) handleFiles(w http.ResponseWriter, r *http.Request, p string) {
	st, err := a.state()
	if err != nil || !st.terminalOn() {
		agentLogDenied("终端已关闭，拒绝文件管理")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "终端已关闭"})
		return
	}
	op := strings.TrimPrefix(p, "/api/agent/files/")
	detail, err := serveFileOp(w, r, op)
	if label, ok := fileOpNames[op]; ok && detail != "" {
		if err != nil {
			log.Printf("agent: %s %s 失败：%v", label, detail, err)
		} else {
			log.Printf("agent: %s %s", label, detail)
		}
	}
}
