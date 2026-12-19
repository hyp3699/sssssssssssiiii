package main

// 子机侧反向连接：加入串（主面板生成的一行命令里带）、命令行 join、主面板经直连推地址切到反向。

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var osHostname = os.Hostname

const joinPrefix = "fanout-join:"

// joinInfo 加入串内容：一次性令牌、主面板客户端证书指纹、主面板地址（按顺序）。
type joinInfo struct {
	Token string   `json:"t"`
	FP    string   `json:"f"`
	URLs  []string `json:"u"`
}

func encodeJoin(j joinInfo) string {
	b, _ := json.Marshal(j)
	return joinPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func decodeJoin(s string) (joinInfo, error) {
	var j joinInfo
	s = strings.TrimSpace(s)
	bad := errors.New("加入串格式错误")
	if !strings.HasPrefix(s, joinPrefix) || len(s) > 4096 {
		return j, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, joinPrefix))
	if err != nil || json.Unmarshal(b, &j) != nil {
		return j, bad
	}
	if len(j.Token) < 32 || len(j.Token) > 128 {
		return j, bad
	}
	j.FP = strings.ToLower(j.FP)
	if fb, err := hex.DecodeString(j.FP); err != nil || len(fb) != 32 {
		return j, bad
	}
	urls, err := cleanMasterURLs(j.URLs)
	if err != nil {
		return j, err
	}
	j.URLs = urls
	return j, nil
}

// parseMasterURL 主面板地址：http(s)://host[:port]，只取到端口。
func parseMasterURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return nil, fmt.Errorf("地址无效：%s", raw)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || !validPort(n) {
			return nil, fmt.Errorf("地址无效：%s", raw)
		}
	}
	if !validServerHost(u.Hostname()) {
		return nil, fmt.Errorf("地址无效：%s", raw)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

func cleanMasterURLs(in []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if strings.TrimSpace(s) == "" {
			continue
		}
		u, err := parseMasterURL(s)
		if err != nil {
			return nil, err
		}
		k := u.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("至少一个主面板地址")
	}
	if len(out) > 8 {
		return nil, errors.New("地址太多")
	}
	return out, nil
}

// agentJoin 写入加入信息：主面板指纹即配对身份（直连同一身份），令牌留到第一次连上。
func agentJoin(workDir string, j joinInfo) (agentState, error) {
	st, err := agentInit(workDir, 0, false)
	if err != nil {
		return st, err
	}
	same := st.paired() && eqFP(st.MasterFP, j.FP)
	if !same {
		st.PairedAt = time.Now().Unix()
	}
	st.MasterFP = j.FP
	st.Token = "" // 直连配对令牌作废：已经认定这台主面板
	st.JoinToken = j.Token
	st.MasterURLs = j.URLs
	if !same { // 面板生成的反向命令：新加入的终端默认开；已配对同一主面板（直连切反向）保留原开关
		on := true
		st.Terminal = &on
	}
	return st, saveAgentState(workDir, st)
}

// updateState 在锁里读 → 改 → 写 agent.json。
func (a *agentServer) updateState(fn func(st *agentState) error) (agentState, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := loadAgentState(a.workDir)
	if err != nil {
		return st, err
	}
	if err := fn(&st); err != nil {
		return st, err
	}
	if err := saveAgentState(a.workDir, st); err != nil {
		return st, err
	}
	a.stMod = time.Time{}
	return st, nil
}

func revStatusPath(workDir string) string { return filepath.Join(agentDir(workDir), "rev.status") }

func (a *agentServer) setRevStatus(s revStatus) {
	b, _ := json.Marshal(s)
	_ = writeFileAtomic(revStatusPath(a.workDir), b, 0600)
}

func readRevStatus(workDir string) revStatus {
	var s revStatus
	b, err := os.ReadFile(revStatusPath(workDir))
	if err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// handleRevSet 已配对主面板经直连推地址（切到反向）或清空（关反向）。只在 mTLS 内。
func (a *agentServer) handleRevSet(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		st, _ := a.state()
		writeJSON(w, http.StatusOK, map[string]any{"urls": st.MasterURLs, "status": readRevStatus(a.workDir), "port": st.Port})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	var b struct {
		URLs []string `json:"urls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&b); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": "请求格式不对"})
		return
	}
	var urls []string
	if len(b.URLs) > 0 {
		var err error
		if urls, err = cleanMasterURLs(b.URLs); err != nil {
			writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
			return
		}
	}
	if _, err := a.updateState(func(st *agentState) error { st.MasterURLs = urls; return nil }); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": "保存失败"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleDirect 主面板要把这台切到直连（v1.7.23）：放行直连端口（反向加入时没放行），报端口。
// 子机的直连端口一直在听；停反向由主面板随后推空地址（/api/agent/rev）完成，确认直连通了才停。
func (a *agentServer) handleDirect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 POST"})
		return
	}
	st, err := a.state()
	if err != nil || st.Port <= 0 {
		writeJSON(w, http.StatusOK, map[string]string{"error": "读取子机配置失败"})
		return
	}
	out := map[string]any{"port": st.Port}
	if err := agentOpenPort(st.Port); err != nil {
		out["open_error"] = err.Error()
	} else {
		out["opened"] = true
	}
	writeJSON(w, http.StatusOK, out)
}

// agentJoinCmd fanout agent join <加入串>：写入后重启子机服务，等反向连上。
func agentJoinCmd(workDir string, pos []string) int {
	if len(pos) < 1 {
		fmt.Fprintln(os.Stderr, "用法: fanout agent join <加入串>")
		return 2
	}
	j, err := decodeJoin(extractJoin(strings.Join(pos, " ")))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	old, _ := loadAgentState(workDir)
	if _, err := agentJoin(workDir, j); err != nil {
		fmt.Fprintf(os.Stderr, "保存失败: %v\n", err)
		return 1
	}
	if old.paired() && !eqFP(old.MasterFP, j.FP) {
		fmt.Println("已改为配对新的主面板")
	}
	_ = os.Remove(revStatusPath(workDir))
	if restartAgentIfActive() {
		return 0
	}
	return waitRevConnected(workDir, 20*time.Second)
}

// extractJoin 从整条命令里取出加入串（脚本菜单可以粘整条命令）。
func extractJoin(s string) string {
	i := strings.Index(s, joinPrefix)
	if i < 0 {
		return strings.TrimSpace(s)
	}
	s = s[i:]
	end := len(joinPrefix)
	for end < len(s) {
		c := s[end]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			break
		}
		end++
	}
	return s[:end]
}

// waitRevConnected 等子机服务报告反向已连上。
var waitRevConnected = func(workDir string, max time.Duration) int {
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if s := readRevStatus(workDir); s.URL != "" {
			fmt.Println("已连接 " + s.URL)
			return 0
		}
		time.Sleep(time.Second)
	}
	if s := readRevStatus(workDir); s.Error != "" {
		fmt.Println("未连上：" + s.Error)
	} else {
		fmt.Println("未连上，稍后自动重试")
	}
	return 0
}

// agentRevStatusLine 命令行 status 的反向一行（不含「终端」字样，脚本按行 grep）。
func agentRevStatusLine(workDir string, st agentState) string {
	if len(st.MasterURLs) == 0 {
		return ""
	}
	s := readRevStatus(workDir)
	if s.URL != "" {
		return "反向 已连接 " + s.URL + "\n"
	}
	return "反向 未连接\n"
}
