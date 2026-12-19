package main

// SSH 机器上的文件管理（v1.7.22）：全屏终端顶栏的「文件」在 SSH 标签里也生效。
//
//	浏览器 → 主面板 /api/ssh/files/<op>?ssh=<会话令牌>
//
//   - 复用那条已经连着的 SSH 会话上的 SFTP 子系统（sftp.NewClient 用的是会话里那个
//     *ssh.Client），不再拨一次号、不再认证一次，TOFU 指纹也还是连接时校验的那一次结果。
//   - 全程走 SFTP 协议、不落到远程 shell 上：路径里的 $ ` ; 换行都不会被解释，
//     没有拼接命令这回事。仍然只收绝对路径，删除 / 改名拒绝根目录与系统顶层目录
//     （与面板本机文件管理共用 fileCleanPath / fileBaseName / fileProtected）。
//   - 令牌与登录会话绑定：只能操作自己那个浏览器会话开着的 SSH 会话（sshHub.lookup）。
//   - 12 小时验证锁由 unlockGate 挡在 /api/ssh 前缀上，写操作再核一次 Origin。

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
)

// sshFileErr 把 SFTP 的状态码换成短中文（跟本机 fileErr 同一套口气）。
func sshFileErr(err error) error {
	if err == nil {
		return nil
	}
	var se *sftp.StatusError
	if errors.As(err, &se) {
		switch se.FxCode() {
		case sftp.ErrSSHFxNoSuchFile:
			return errors.New("不存在")
		case sftp.ErrSSHFxPermissionDenied:
			return errors.New("没有权限")
		case sftp.ErrSSHFxOpUnsupported:
			return errors.New("这台机器的 SFTP 不支持这个操作")
		case sftp.ErrSSHFxEOF, sftp.ErrSSHFxConnectionLost, sftp.ErrSSHFxNoConnection:
			return errors.New("连接中断")
		case sftp.ErrSSHFxFailure:
			return errors.New("操作失败（可能没有权限）")
		}
		return errors.New("SFTP 出错：" + se.FxCode().Error())
	}
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, io.EOF):
		return errors.New("不存在")
	case errors.Is(err, os.ErrExist):
		return errors.New("已存在")
	case errors.Is(err, os.ErrPermission):
		return errors.New("没有权限")
	}
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != err {
		return sshFileErr(pe.Err)
	}
	return err
}

// sshFileExists 目标在不在（用于「不覆盖」与改名冲突）。
func sshFileExists(cl *sftp.Client, p string) bool {
	_, err := cl.Lstat(p)
	return err == nil
}

// sshFileList 列目录，字段与本机文件管理一致，前端同一套渲染。
func sshFileList(cl *sftp.Client, dir string) (map[string]any, error) {
	fi, err := cl.Stat(dir)
	if err != nil {
		return nil, sshFileErr(err)
	}
	if !fi.IsDir() {
		return nil, errors.New("不是目录")
	}
	des, err := cl.ReadDir(dir)
	if err != nil {
		return nil, sshFileErr(err)
	}
	out := make([]fileEntry, 0, len(des))
	more := false
	links := 0
	for _, de := range des {
		if len(out) >= fileListMax {
			more = true
			break
		}
		name := de.Name()
		if name == "." || name == ".." {
			continue
		}
		e := fileEntry{Name: name}
		mode := de.Mode()
		e.Size = de.Size()
		e.MTime = de.ModTime().Unix()
		e.Mode = mode.Perm().String()
		e.Dir = mode.IsDir()
		if mode&os.ModeSymlink != 0 {
			e.Link = true
			// 链接指向目录还是文件：逐个 Stat 太贵，最多核 50 个
			if links < 50 {
				links++
				if st, err := cl.Stat(path.Join(dir, name)); err == nil {
					e.Dir = st.IsDir()
					if !e.Dir {
						e.Size = st.Size()
					}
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
	parent := path.Dir(dir)
	if dir == "/" {
		parent = ""
	}
	return map[string]any{"path": dir, "parent": parent, "entries": out, "more": more}, nil
}

// sshFileRead 读文本预览（2MB 上限，跟本机一致）。
func sshFileRead(cl *sftp.Client, p string) (map[string]any, error) {
	fi, err := cl.Stat(p)
	if err != nil {
		return nil, sshFileErr(err)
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
	f, err := cl.Open(p)
	if err != nil {
		return nil, sshFileErr(err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, fileEditMax+1))
	if err != nil {
		return nil, sshFileErr(err)
	}
	if len(b) > fileEditMax {
		return nil, errors.New("文件超过 2MB，请下载")
	}
	if !fileIsText(b) {
		return nil, errors.New("不是文本文件，请下载")
	}
	return map[string]any{"path": p, "content": string(b), "size": len(b), "mtime": fi.ModTime().Unix()}, nil
}

// sshFileDownload 流式下载（不落主面板磁盘）。
func sshFileDownload(w http.ResponseWriter, r *http.Request, cl *sftp.Client, p string) {
	if !strings.HasPrefix(p, "/") {
		return
	}
	fi, err := cl.Stat(p)
	if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
		writeJSON(w, http.StatusOK, map[string]string{"error": "只能下载普通文件"})
		return
	}
	f, err := cl.Open(p)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": sshFileErr(err).Error()})
		return
	}
	defer f.Close()
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(fileOpTimeout))
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(path.Base(p)))
	h.Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	buf := make([]byte, 64<<10)
	_, _ = io.CopyBuffer(w, f, buf)
}

// sshFilePut 把 r 写进一个文件；已有文件保留原权限（与本机 fileWriteReplace 同等效果）。
func sshFilePut(cl *sftp.Client, p, name string, r io.Reader, limit int64, overwrite bool) (int64, error) {
	var mode os.FileMode
	exists := false
	if fi, err := cl.Stat(p); err == nil {
		if fi.IsDir() {
			return 0, errors.New("是目录")
		}
		exists = true
		mode = fi.Mode().Perm()
	}
	if exists && !overwrite {
		return 0, errors.New("已存在")
	}
	f, err := cl.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return 0, sshFileErr(err)
	}
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	if cerr := f.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = fmt.Errorf("超过 %dMB", limit>>20)
	}
	if err != nil {
		return n, sshFileErr(err)
	}
	if exists {
		_ = cl.Chmod(p, mode)
	}
	return n, nil
}

// sshFileUpload 流式读 multipart：每个文件部分直接写进远程目录。
func sshFileUpload(r *http.Request, cl *sftp.Client, dir string, overwrite bool) ([]string, error) {
	fi, err := cl.Stat(dir)
	if err != nil {
		return nil, sshFileErr(err)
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
			return saved, errors.New("上传中断")
		}
		if part.FormName() != "file" || part.FileName() == "" {
			_ = part.Close()
			continue
		}
		name, err := fileBaseName(path.Base(strings.ReplaceAll(part.FileName(), "\\", "/")))
		if err != nil {
			_ = part.Close()
			return saved, err
		}
		n, err := sshFilePut(cl, path.Join(dir, name), name, part, left, overwrite)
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

func sshFileMkdir(cl *sftp.Client, p string) error {
	// 多数服务器对「目录已存在」只回一个笼统的 failure，先自己核一下好说人话
	if sshFileExists(cl, p) {
		return errors.New("已存在")
	}
	return sshFileErr(cl.Mkdir(p))
}

func sshFileTouch(cl *sftp.Client, p string) error {
	if sshFileExists(cl, p) {
		return errors.New("已存在")
	}
	f, err := cl.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return sshFileErr(err)
	}
	return sshFileErr(f.Close())
}

func sshFileDelete(cl *sftp.Client, p string) error {
	if fileProtected[p] {
		return errors.New("不能删除系统目录")
	}
	if !sshFileExists(cl, p) {
		return errors.New("不存在")
	}
	return sshFileErr(cl.RemoveAll(p))
}

func sshFileRename(cl *sftp.Client, from, to string) error {
	if fileProtected[from] || fileProtected[to] {
		return errors.New("不能改动系统目录")
	}
	if from == to {
		return nil
	}
	if sshFileExists(cl, to) {
		return errors.New("目标已存在")
	}
	if strings.HasPrefix(to, from+"/") {
		return errors.New("不能移到自身里面")
	}
	if err := cl.Rename(from, to); err != nil {
		// 有的服务器只认 POSIX 扩展的改名
		if e2 := cl.PosixRename(from, to); e2 != nil {
			return sshFileErr(err)
		}
	}
	return nil
}

// serveSSHFileOp 与 serveFileOp 同一套操作与参数，只是落到 SFTP 上。
func serveSSHFileOp(w http.ResponseWriter, r *http.Request, op string, cl *sftp.Client) (detail string, err error) {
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
			res, err := sshFileList(cl, p)
			if err != nil {
				return fail(err)
			}
			writeJSON(w, http.StatusOK, res)
		case "read":
			res, err := sshFileRead(cl, p)
			if err != nil {
				return fail(err)
			}
			writeJSON(w, http.StatusOK, res)
		default:
			sshFileDownload(w, r, cl, p)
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
		names, err := sshFileUpload(r, cl, dir, q.Get("overwrite") == "1")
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
		_, err = sshFilePut(cl, p, path.Base(p), strings.NewReader(b.Content), fileEditMax, true)
	case "mkdir":
		err = sshFileMkdir(cl, p)
	case "touch":
		err = sshFileTouch(cl, p)
	case "delete":
		err = sshFileDelete(cl, p)
	case "rename":
		var to string
		to, err = fileCleanPath(b.To)
		if err == nil {
			detail = p + " → " + to
			err = sshFileRename(cl, p, to)
		}
	}
	if err != nil {
		return fail(err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	return detail, nil
}

// sftpClient 在这条 SSH 会话的连接上开一个 SFTP 子系统（每个请求一条通道，用完就关）。
func (s *sshSess) sftpClient() (*sftp.Client, error) {
	s.mu.Lock()
	cli, ended := s.client, s.ended
	s.mu.Unlock()
	if ended || cli == nil {
		return nil, errors.New("SSH 会话已结束")
	}
	cl, err := sftp.NewClient(cli)
	if err != nil {
		log.Printf("SSH 文件管理：开 SFTP 子系统失败：%v", err)
		return nil, errors.New("这台机器没开 SFTP（sshd 要有 Subsystem sftp），文件管理用不了")
	}
	return cl, nil
}

// handleFiles 主面板 /api/ssh/files/<op>?ssh=<会话令牌>
func (h *sshHub) handleFiles(w http.ResponseWriter, r *http.Request) {
	sess, ok := browserSession(r)
	if !ok {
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
	op := strings.TrimPrefix(r.URL.Path, "/api/ssh/files/")
	if op == "" || strings.Contains(op, "/") {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "未知操作"})
		return
	}
	s := h.lookupAny(r.URL.Query().Get("ssh"), sess)
	if s == nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": "这条 SSH 会话已断开，切回那台终端再试"})
		return
	}
	cl, err := s.sftpClient()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
		return
	}
	defer func() { _ = cl.Close() }()
	detail, err := serveSSHFileOp(w, r, op, cl)
	if label, ok := fileOpNames[op]; ok && detail != "" {
		recordOp(label+"（SSH）", s.name+" "+detail+" "+s.ip, err)
	}
}
