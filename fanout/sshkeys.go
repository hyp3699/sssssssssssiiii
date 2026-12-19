package main

// SSH 密钥登录（v1.7.18）：防火墙管理 → 密钥登录。
//
//	浏览器 → 主面板 /api/servers/sshkeys（只在主面板）
//	  新增：主面板生成 ED25519，私钥存主面板 <workdir>/sshkeys/<VPS>.json（0600），
//	        公钥追加进目标机 /root/.ssh/authorized_keys（原有密钥保留、去重）
//	  删除：从 authorized_keys 删掉那一行，再删面板里存的私钥
//	  密码登录：开 / 关（关之前目标机必须至少有一个密钥）
//	目标机（本机直接做，子机经 mTLS 调 /api/fwmgr/keys）只收公钥，私钥不出主面板。

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var sshAuthKeysPath = "/root/.ssh/authorized_keys"

type sshKeyLine struct {
	Type    string `json:"type"`
	FP      string `json:"fp"`
	Comment string `json:"comment"`
}

func sshKeyTypeOK(t string) bool {
	return strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "ecdsa-sha2-") || strings.HasPrefix(t, "sk-")
}

func sshFP(blob []byte) string {
	h := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// parseAuthKeyLine 认 authorized_keys 一行（前面可带选项）：返回类型、公钥 blob、注释。
func parseAuthKeyLine(line string) (typ string, blob []byte, comment string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil, "", false
	}
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if !sshKeyTypeOK(f[i]) {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(f[i+1])
		if err != nil || len(b) < 4 {
			continue
		}
		n := binary.BigEndian.Uint32(b[:4])
		if int(n) != len(f[i]) || len(b) < 4+int(n) || string(b[4:4+n]) != f[i] {
			continue
		}
		return f[i], b, strings.Join(f[i+2:], " "), true
	}
	return "", nil, "", false
}

func sshReadAuthKeys() (string, []sshKeyLine, error) {
	b, err := os.ReadFile(sshAuthKeysPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", []sshKeyLine{}, nil
		}
		return "", nil, err
	}
	keys := []sshKeyLine{}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if t, blob, c, ok := parseAuthKeyLine(l); ok {
			fp := sshFP(blob)
			if seen[fp] {
				continue
			}
			seen[fp] = true
			keys = append(keys, sshKeyLine{Type: t, FP: fp, Comment: c})
		}
	}
	return string(b), keys, nil
}

func sshWriteAuthKeys(content string) error {
	dir := filepath.Dir(sshAuthKeysPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0700)
	return writeFileAtomic(sshAuthKeysPath, []byte(content), 0600)
}

// sshAuthKeyAdd 追加一行公钥；已有同指纹的不重复写。
func sshAuthKeyAdd(pub string) (string, error) {
	pub = strings.TrimSpace(pub)
	if strings.ContainsAny(pub, "\r\n") {
		return "", errors.New("公钥格式不对")
	}
	t, blob, c, ok := parseAuthKeyLine(pub)
	if !ok {
		return "", errors.New("公钥格式不对")
	}
	fp := sshFP(blob)
	cur, keys, err := sshReadAuthKeys()
	if err != nil {
		return "", err
	}
	for _, k := range keys {
		if k.FP == fp {
			return fp, nil
		}
	}
	line := t + " " + base64.StdEncoding.EncodeToString(blob)
	if c != "" {
		line += " " + c
	}
	if cur != "" && !strings.HasSuffix(cur, "\n") {
		cur += "\n"
	}
	return fp, sshWriteAuthKeys(cur + line + "\n")
}

// sshAuthKeyDel 删掉指纹匹配的行；密码登录关着时不许删到一个不剩。
func sshAuthKeyDel(fp string, pwOff bool) (bool, error) {
	cur, _, err := sshReadAuthKeys()
	if err != nil {
		return false, err
	}
	var keep []string
	found, left := false, 0
	lines := strings.Split(cur, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for _, l := range lines {
		if _, blob, _, ok := parseAuthKeyLine(l); ok {
			if sshFP(blob) == fp {
				found = true
				continue
			}
			left++
		}
		keep = append(keep, l)
	}
	if !found {
		return false, nil
	}
	if left == 0 && pwOff {
		return false, errors.New("密码登录已关闭，不能删除最后一个密钥")
	}
	out := strings.Join(keep, "\n")
	if out != "" {
		out += "\n"
	}
	return true, sshWriteAuthKeys(out)
}

// sshPasswordState 读 sshd -T：passwordauthentication yes/no（读不到为空），permitrootlogin。
var sshPasswordState = func() (pw, root string) {
	out, _ := adminExec("sshd", "-T")
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) != 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "passwordauthentication":
			pw = f[1]
		case "permitrootlogin":
			root = f[1]
		}
	}
	return
}

// ---- 目标机接口 /api/fwmgr/keys ----

type sshKeysView struct {
	Keys     []sshKeyLine `json:"keys"`
	Password string       `json:"password"`
	Root     string       `json:"root"`
}

type sshKeysReq struct {
	Op  string `json:"op"`
	Pub string `json:"pub"`
	FP  string `json:"fp"`
	On  bool   `json:"on"`
}

func sshKeysLocalView() (sshKeysView, error) {
	_, keys, err := sshReadAuthKeys()
	if err != nil {
		return sshKeysView{}, err
	}
	pw, root := sshPasswordState()
	return sshKeysView{Keys: keys, Password: pw, Root: root}, nil
}

// sshKeysLocalDo 在本机执行一个密钥操作（调用方已拿 fwMgrMu）。
func sshKeysLocalDo(b sshKeysReq) (map[string]any, error) {
	switch b.Op {
	case "add":
		fp, err := sshAuthKeyAdd(b.Pub)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "fp": fp}, nil
	case "del":
		pw, _ := sshPasswordState()
		found, err := sshAuthKeyDel(b.FP, pw == "no")
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "found": found}, nil
	case "password":
		if !b.On {
			_, keys, err := sshReadAuthKeys()
			if err != nil {
				return nil, err
			}
			if len(keys) == 0 {
				return nil, errors.New("没有密钥，先新增")
			}
			out, err := fwRun("fw_pw_off", nil, false)
			if err != nil {
				return nil, errors.New(firstNonEmpty(fwLastLine(out), err.Error()))
			}
			return map[string]any{"ok": true}, nil
		}
		out, err := fwRun("fw_pw_on", nil, false)
		if err != nil {
			return nil, errors.New(firstNonEmpty(fwLastLine(out), err.Error()))
		}
		return map[string]any{"ok": true}, nil
	}
	return nil, errors.New("未知操作")
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func handleFwKeys(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		v, err := sshKeysLocalView()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, v)
	case http.MethodPost:
		c := newAPICtx(w, r)
		var b sshKeysReq
		if !c.decode(&b) {
			return
		}
		fwMgrMu.Lock()
		res, err := sshKeysLocalDo(b)
		fwMgrMu.Unlock()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]string{"error": safeErrText(err.Error())})
			return
		}
		writeJSON(w, http.StatusOK, res)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET / POST"})
	}
}

// ---- 生成密钥 ----

func sshString(b *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	b.Write(n[:])
	b.Write(s)
}

// genSSHKey 生成 ED25519：返回 authorized_keys 一行与 OpenSSH 格式私钥。
func genSSHKey(comment string) (pubLine, privPEM, fp string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	var pb bytes.Buffer
	sshString(&pb, []byte("ssh-ed25519"))
	sshString(&pb, pub)
	blob := pb.Bytes()

	var check [4]byte
	if _, err := rand.Read(check[:]); err != nil {
		return "", "", "", err
	}
	var sec bytes.Buffer
	sec.Write(check[:])
	sec.Write(check[:])
	sshString(&sec, []byte("ssh-ed25519"))
	sshString(&sec, pub)
	sshString(&sec, priv) // 64 字节：种子 + 公钥
	sshString(&sec, []byte(comment))
	for i := byte(1); sec.Len()%8 != 0; i++ {
		sec.WriteByte(i)
	}
	var out bytes.Buffer
	out.WriteString("openssh-key-v1\x00")
	sshString(&out, []byte("none"))
	sshString(&out, []byte("none"))
	sshString(&out, nil)
	var one [4]byte
	binary.BigEndian.PutUint32(one[:], 1)
	out.Write(one[:])
	sshString(&out, blob)
	sshString(&out, sec.Bytes())
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: out.Bytes()}))
	pubLine = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		pubLine += " " + comment
	}
	return pubLine, privPEM, sshFP(blob), nil
}

// ---- 主面板：保存的密钥 ----

type savedSSHKey struct {
	FP      string `json:"fp"`
	Name    string `json:"name"`
	Pub     string `json:"pub"`
	Priv    string `json:"priv"`
	Created int64  `json:"created"`
}

var (
	sshKeyStoreMu sync.Mutex
	sshServerIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

func sshKeyStorePath(workDir, server string) string {
	return filepath.Join(workDir, "sshkeys", server+".json")
}

func loadSavedSSHKeys(workDir, server string) ([]savedSSHKey, error) {
	b, err := os.ReadFile(sshKeyStorePath(workDir, server))
	if err != nil {
		if os.IsNotExist(err) {
			return []savedSSHKey{}, nil
		}
		return nil, err
	}
	var ks []savedSSHKey
	if err := json.Unmarshal(b, &ks); err != nil {
		return nil, errors.New("sshkeys 文件损坏")
	}
	return ks, nil
}

func saveSavedSSHKeys(workDir, server string, ks []savedSSHKey) error {
	p := sshKeyStorePath(workDir, server)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(p), 0700)
	if len(ks) == 0 {
		err := os.Remove(p)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	b, _ := json.MarshalIndent(ks, "", "  ")
	return writeFileAtomic(p, b, 0600)
}

type sshKeyItem struct {
	FP        string `json:"fp"`
	Type      string `json:"type"`
	Comment   string `json:"comment"`
	Installed bool   `json:"installed"`
	Saved     bool   `json:"saved"`
	Created   int64  `json:"created,omitempty"`
}

// mergeSSHKeys authorized_keys 里的按文件顺序，再补面板存了但目标机上已没有的。
func mergeSSHKeys(auth []sshKeyLine, saved []savedSSHKey) []sshKeyItem {
	byFP := map[string]savedSSHKey{}
	for _, s := range saved {
		byFP[s.FP] = s
	}
	out := []sshKeyItem{}
	seen := map[string]bool{}
	for _, k := range auth {
		it := sshKeyItem{FP: k.FP, Type: k.Type, Comment: k.Comment, Installed: true}
		if s, ok := byFP[k.FP]; ok {
			it.Saved, it.Created = true, s.Created
			if it.Comment == "" {
				it.Comment = s.Name
			}
		}
		seen[k.FP] = true
		out = append(out, it)
	}
	for _, s := range saved {
		if !seen[s.FP] {
			out = append(out, sshKeyItem{FP: s.FP, Type: "ssh-ed25519", Comment: s.Name, Saved: true, Created: s.Created})
		}
	}
	return out
}

// sshKeysTarget 把一个目标机操作发到本机或子机。
func (s *serverStore) sshKeysTarget(ctx context.Context, server, method string, in, out any) error {
	if server == "local" {
		if method == http.MethodGet {
			v, err := sshKeysLocalView()
			if err != nil {
				return err
			}
			*(out.(*sshKeysView)) = v
			return nil
		}
		fwMgrMu.Lock()
		res, err := sshKeysLocalDo(in.(sshKeysReq))
		fwMgrMu.Unlock()
		if err != nil {
			return err
		}
		if out != nil {
			b, _ := json.Marshal(res)
			_ = json.Unmarshal(b, out)
		}
		return nil
	}
	e, ok := s.get(server)
	if !ok {
		return errors.New("VPS 不存在")
	}
	return s.agentJSON(ctx, e, method, "/api/fwmgr/keys", in, out)
}

type sshKeysAPIReq struct {
	Server string `json:"server"`
	Op     string `json:"op"`
	FP     string `json:"fp"`
	On     bool   `json:"on"`
}

func (s *serverStore) serverLabel(id string) string {
	if id == "local" {
		return localServerName
	}
	if e, ok := s.get(id); ok {
		return e.Name
	}
	return id
}

func (s *serverStore) handleSSHKeys(c *apiCtx) {
	var b sshKeysAPIReq
	if !c.decode(&b) {
		return
	}
	server := strings.TrimSpace(b.Server)
	if server == "" {
		server = "local"
	}
	if !sshServerIDRe.MatchString(server) || (server != "local" && !s.has(server)) {
		c.fail(http.StatusOK, "VPS 不存在")
		return
	}
	ctx, cancel := context.WithTimeout(c.r.Context(), 3*time.Minute)
	defer cancel()
	name := s.serverLabel(server)
	list := func() {
		var v sshKeysView
		if err := s.sshKeysTarget(ctx, server, http.MethodGet, nil, &v); err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		sshKeyStoreMu.Lock()
		saved, err := loadSavedSSHKeys(s.dir, server)
		sshKeyStoreMu.Unlock()
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"keys": mergeSSHKeys(v.Keys, saved), "password": v.Password, "root": v.Root})
	}
	switch b.Op {
	case "", "list":
		list()
	case "add":
		comment := "fanout-" + time.Now().Format("20060102-150405")
		pub, priv, fp, err := genSSHKey(comment)
		if err != nil {
			c.fail(http.StatusOK, "生成失败：%s", err.Error())
			return
		}
		// 先存私钥，再装公钥：装失败就把存的删掉，不会出现「公钥在、私钥丢」
		sshKeyStoreMu.Lock()
		saved, err := loadSavedSSHKeys(s.dir, server)
		if err == nil {
			saved = append(saved, savedSSHKey{FP: fp, Name: comment, Pub: pub, Priv: priv, Created: time.Now().Unix()})
			err = saveSavedSSHKeys(s.dir, server, saved)
		}
		sshKeyStoreMu.Unlock()
		if err != nil {
			recordOp("新增 SSH 密钥", name, err)
			c.fail(http.StatusOK, "保存私钥失败：%s", err.Error())
			return
		}
		if err := s.sshKeysTarget(ctx, server, http.MethodPost, sshKeysReq{Op: "add", Pub: pub}, nil); err != nil {
			sshKeyStoreMu.Lock()
			if ks, lerr := loadSavedSSHKeys(s.dir, server); lerr == nil {
				_ = saveSavedSSHKeys(s.dir, server, dropSavedKey(ks, fp))
			}
			sshKeyStoreMu.Unlock()
			recordOp("新增 SSH 密钥", name, err)
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		recordOp("新增 SSH 密钥", name+" "+fp, nil)
		list()
	case "del":
		if !strings.HasPrefix(b.FP, "SHA256:") || len(b.FP) > 100 {
			c.fail(http.StatusOK, "指纹无效")
			return
		}
		if err := s.sshKeysTarget(ctx, server, http.MethodPost, sshKeysReq{Op: "del", FP: b.FP}, nil); err != nil {
			recordOp("删除 SSH 密钥", name, err)
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		sshKeyStoreMu.Lock()
		ks, err := loadSavedSSHKeys(s.dir, server)
		if err == nil {
			err = saveSavedSSHKeys(s.dir, server, dropSavedKey(ks, b.FP))
		}
		sshKeyStoreMu.Unlock()
		recordOp("删除 SSH 密钥", name+" "+b.FP, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		list()
	case "priv":
		sshKeyStoreMu.Lock()
		ks, err := loadSavedSSHKeys(s.dir, server)
		sshKeyStoreMu.Unlock()
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		for _, k := range ks {
			if k.FP == b.FP {
				c.ok(map[string]any{"priv": k.Priv, "name": k.Name})
				return
			}
		}
		c.fail(http.StatusOK, "面板没有保存这个私钥")
	case "password":
		err := s.sshKeysTarget(ctx, server, http.MethodPost, sshKeysReq{Op: "password", On: b.On}, nil)
		label := "关闭密码登录"
		if b.On {
			label = "开启密码登录"
		}
		recordOp(label, name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		list()
	default:
		c.fail(http.StatusOK, "未知操作")
	}
}

func dropSavedKey(ks []savedSSHKey, fp string) []savedSSHKey {
	out := ks[:0:0]
	for _, k := range ks {
		if k.FP != fp {
			out = append(out, k)
		}
	}
	return out
}
