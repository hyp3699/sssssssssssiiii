package main

// Reality 偷自己与现有 nginx 站点共用 443：nginx stream 按 SNI 分流。
//
// 443 被 nginx 占时不硬抢：stream 在 443 上 ssl_preread 只看 SNI、不解密，
// 偷自己域名原样转给只听回环的 Reality 入站，其他 SNI 转给挪到回环端口的
// 原有 https 站点（面板/订阅站等），无 SNI 转给伪装站。节点链接仍是域名:443。
// 所有 nginx 文件改动走多文件事务：先快照，nginx -t + reload 任一步失败
// 全部恢复，避免把面板/订阅站改挂。

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	selfStealModeDirect = "direct"
	selfStealModeSNI    = "sni"

	selfStealStreamMarker = "fanout-selfsteal-sni"
	selfStealRealityPort  = 18443
	selfStealHTTPSPort    = 18444
)

// selfStealNginxBackup 记录 SNI 分流改过的一个 nginx 文件，关闭时按它恢复。
// 备份原文放在 selfsteal/sni-backup/ 下（0600，面板反代配置里有密钥头）。
type selfStealNginxBackup struct {
	Path            string   `json:"path"`
	Backup          string   `json:"backup"`
	OriginalSHA256  string   `json:"original_sha256"`
	RewrittenSHA256 string   `json:"rewritten_sha256"`
	Mode            int      `json:"mode"`
	OriginalListens []string `json:"original_listens,omitempty"`
}

// ---- 路径 ----

func nginxMainConfFile() string {
	lp := panelPaths()
	if lp.NginxMainConf != "" {
		return lp.NginxMainConf
	}
	return filepath.Join(filepath.Dir(lp.NginxConfDir), "nginx.conf")
}

func nginxSitesEnabledDir() string {
	lp := panelPaths()
	if lp.NginxSitesEnabledDir != "" {
		return lp.NginxSitesEnabledDir
	}
	return filepath.Join(filepath.Dir(lp.NginxConfDir), "sites-enabled")
}

func nginxStreamConfFile() string {
	lp := panelPaths()
	if lp.NginxStreamConf != "" {
		return lp.NginxStreamConf
	}
	return filepath.Join(filepath.Dir(lp.NginxConfDir), "fanout-selfsteal-stream.conf")
}

// canonicalNginxPath 解析符号链接：sites-enabled 里的链接要改目标文件，
// 直接原子写链接路径会把链接替换成普通文件。
func canonicalNginxPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

func sha256Hex(blob []byte) string {
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

// ---- nginx 配置解析（只够安全地找 listen / stream 块）----

type nginxToken struct {
	Text       string
	Start, End int
}

type nginxDirective struct {
	Name       string
	Args       []string
	Start, End int // 含结尾分号
	Context    []string
}

type nginxBlock struct {
	Name       string
	Context    []string
	Start      int // 块名 token 起点
	OpenBrace  int
	CloseBrace int
}

type nginxParsedConf struct {
	Directives []nginxDirective
	Blocks     []nginxBlock
}

func tokenizeNginxConf(text string) ([]nginxToken, error) {
	var toks []nginxToken
	i := 0
	for i < len(text) {
		c := text[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '#' {
			for i < len(text) && text[i] != '\n' {
				i++
			}
			continue
		}
		if c == ';' || c == '{' || c == '}' {
			toks = append(toks, nginxToken{Text: string(c), Start: i, End: i + 1})
			i++
			continue
		}
		start := i
		var sb strings.Builder
		for i < len(text) {
			c = text[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '{' || c == '}' {
				break
			}
			if c == '#' && sb.Len() == 0 {
				break
			}
			if c == '\'' || c == '"' {
				quote := c
				sb.WriteByte(c)
				i++
				closed := false
				for i < len(text) {
					sb.WriteByte(text[i])
					if text[i] == '\\' && i+1 < len(text) {
						i++
						sb.WriteByte(text[i])
						i++
						continue
					}
					if text[i] == quote {
						i++
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, fmt.Errorf("引号没闭合")
				}
				continue
			}
			sb.WriteByte(c)
			i++
		}
		if sb.Len() == 0 {
			i++
			continue
		}
		toks = append(toks, nginxToken{Text: sb.String(), Start: start, End: i})
	}
	return toks, nil
}

func parseNginxConf(text string) (nginxParsedConf, error) {
	toks, err := tokenizeNginxConf(text)
	if err != nil {
		return nginxParsedConf{}, err
	}
	var out nginxParsedConf
	var stack []string
	var blockIdx []int
	var pending []nginxToken
	for _, tok := range toks {
		switch tok.Text {
		case ";":
			if len(pending) > 0 {
				args := make([]string, 0, len(pending)-1)
				for _, p := range pending[1:] {
					args = append(args, p.Text)
				}
				out.Directives = append(out.Directives, nginxDirective{
					Name: pending[0].Text, Args: args,
					Start: pending[0].Start, End: tok.End,
					Context: append([]string{}, stack...),
				})
			}
			pending = nil
		case "{":
			name := ""
			start := tok.Start
			if len(pending) > 0 {
				name = pending[0].Text
				start = pending[0].Start
			}
			out.Blocks = append(out.Blocks, nginxBlock{
				Name: name, Context: append([]string{}, stack...),
				Start: start, OpenBrace: tok.Start, CloseBrace: -1,
			})
			blockIdx = append(blockIdx, len(out.Blocks)-1)
			stack = append(stack, name)
			pending = nil
		case "}":
			if len(stack) == 0 {
				return nginxParsedConf{}, fmt.Errorf("多了一个 }")
			}
			out.Blocks[blockIdx[len(blockIdx)-1]].CloseBrace = tok.Start
			blockIdx = blockIdx[:len(blockIdx)-1]
			stack = stack[:len(stack)-1]
			pending = nil
		default:
			pending = append(pending, tok)
		}
	}
	if len(stack) != 0 {
		return nginxParsedConf{}, fmt.Errorf("块没闭合: %s", strings.Join(stack, "/"))
	}
	return out, nil
}

func nginxContextIsHTTPServer(ctx []string) bool {
	if len(ctx) == 0 || ctx[len(ctx)-1] != "server" {
		return false
	}
	for _, c := range ctx[:len(ctx)-1] {
		if c == "stream" || c == "location" || c == "upstream" {
			return false
		}
	}
	return true
}

type nginxListenDirective struct {
	Directive nginxDirective
	Address   string
	Port      int
	Params    []string
}

func (l nginxListenDirective) hasParam(p string) bool {
	for _, x := range l.Params {
		if x == p {
			return true
		}
	}
	return false
}

func parseNginxListenAddress(addr string) (host string, port int, ok bool) {
	if strings.HasPrefix(addr, "unix:") {
		return "", 0, false
	}
	if strings.HasPrefix(addr, "[") {
		end := strings.Index(addr, "]")
		if end < 0 || end+1 >= len(addr) || addr[end+1] != ':' {
			return "", 0, false
		}
		p, err := strconv.Atoi(addr[end+2:])
		if err != nil {
			return "", 0, false
		}
		return addr[:end+1], p, true
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		p, err := strconv.Atoi(addr[i+1:])
		if err != nil {
			return "", 0, false
		}
		return addr[:i], p, true
	}
	p, err := strconv.Atoi(addr)
	if err != nil {
		return "", 0, false
	}
	return "", p, true
}

func nginxHTTPListens(parsed nginxParsedConf) []nginxListenDirective {
	var out []nginxListenDirective
	for _, d := range parsed.Directives {
		if d.Name != "listen" || len(d.Args) == 0 || !nginxContextIsHTTPServer(d.Context) {
			continue
		}
		_, port, ok := parseNginxListenAddress(d.Args[0])
		if !ok {
			continue
		}
		out = append(out, nginxListenDirective{
			Directive: d, Address: d.Args[0], Port: port, Params: d.Args[1:],
		})
	}
	return out
}

// nginxConfigCandidateFiles 列出可能写 443 站点的配置文件（去重、解析链接）。
func nginxConfigCandidateFiles() []string {
	lp := panelPaths()
	seen := map[string]bool{}
	var out []string
	add := func(path string) {
		if path == "" {
			return
		}
		fi, err := os.Stat(path)
		if err != nil || fi.IsDir() {
			return
		}
		canon := canonicalNginxPath(path)
		if canon == canonicalNginxPath(nginxStreamConfFile()) {
			return
		}
		if seen[canon] {
			return
		}
		seen[canon] = true
		out = append(out, canon)
	}
	add(nginxMainConfFile())
	if entries, err := os.ReadDir(lp.NginxConfDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
				add(filepath.Join(lp.NginxConfDir, e.Name()))
			}
		}
	}
	if entries, err := os.ReadDir(nginxSitesEnabledDir()); err == nil {
		for _, e := range entries {
			name := e.Name()
			if strings.HasSuffix(name, ".bak") || strings.Contains(name, ".dpkg-") {
				continue
			}
			add(filepath.Join(nginxSitesEnabledDir(), name))
		}
	}
	add(panelNginxConf)
	sort.Strings(out)
	return out
}

type nginxSiteRewrite struct {
	Path            string
	Original        []byte
	Rewritten       []byte
	Mode            os.FileMode
	OriginalListens []string
}

// scanNginx443Sites 找所有 http 443 ssl 站点并生成挪到回环 httpsPort 的版本。
// 443 非 TLS / proxy_protocol 站点 SNI 分流会弄坏，直接报错不硬改。
// QUIC（UDP）listen 不动，它与 TCP stream 443 可以共存。
func scanNginx443Sites(httpsPort int) ([]nginxSiteRewrite, error) {
	var out []nginxSiteRewrite
	for _, path := range nginxConfigCandidateFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("读 nginx 配置 %s 失败: %w", path, err)
		}
		rewritten, originals, err := rewrite443SitesInText(string(blob), httpsPort, path)
		if err != nil {
			return nil, err
		}
		if rewritten == string(blob) {
			continue
		}
		mode := os.FileMode(0644)
		if fi, err := os.Stat(path); err == nil {
			mode = fi.Mode().Perm()
		}
		out = append(out, nginxSiteRewrite{
			Path: path, Original: blob, Rewritten: []byte(rewritten),
			Mode: mode, OriginalListens: originals,
		})
	}
	return out, nil
}

// nginxBlockHasDirective 看某个 server 块自己（不含 location 等子块）里
// 有没有某条指令，注入前用来避免重复写。
func nginxBlockHasDirective(parsed nginxParsedConf, b nginxBlock, name string) bool {
	for _, d := range parsed.Directives {
		if d.Name != name || d.Start < b.OpenBrace || d.End > b.CloseBrace {
			continue
		}
		if len(d.Context) > 0 && d.Context[len(d.Context)-1] == "server" {
			return true
		}
	}
	return false
}

// selfStealSiteProxyDirectives 是挪到回环的 https 站点要补的规则：
// listen 带 proxy_protocol 后 nginx 从 PROXY 头取真实客户端 IP（否则
// 站点看到的来源恒为 127.0.0.1，日志/限流/封 IP 全失效）；
// port_in_redirect off 防止 301 与目录重定向把后端端口（:18444）写进
// Location。原块已有 real_ip_header（比如 CF-Connecting-IP）时不覆盖它，
// 只补可信来源。每行带分流标记注释，撤分流时按标记删掉。
func selfStealSiteProxyDirectives(hasRealIPHeader, hasPortInRedirect bool) string {
	mark := " # " + selfStealStreamMarker
	var b strings.Builder
	fmt.Fprintf(&b, "    set_real_ip_from 127.0.0.1;%s\n", mark)
	fmt.Fprintf(&b, "    set_real_ip_from ::1;%s\n", mark)
	if !hasRealIPHeader {
		fmt.Fprintf(&b, "    real_ip_header proxy_protocol;%s\n", mark)
	}
	if !hasPortInRedirect {
		fmt.Fprintf(&b, "    port_in_redirect off;%s\n", mark)
	}
	return b.String()
}

// nginxTextRepl 是文本里的一处替换（start==end 是插入）。
type nginxTextRepl struct {
	start, end int
	text       string
}

// rewrite443SitesInText 把文本里 http 的 443 ssl listen 挪到回环 httpsPort、
// 追加 proxy_protocol，并给所在 server 块补真实 IP 与 port_in_redirect 规则。
// 443 由 nginx stream 收，站点在回环上只能靠 PROXY 头拿真实客户端 IP。
// 返回改写后的文本与每条原 listen 的原文（撤分流时逆回去用，顺序与
// 出现的 443 listen 一致）。没有 443 ssl listen 时原样返回。
func rewrite443SitesInText(text string, httpsPort int, label string) (string, []string, error) {
	// 要挪的块先剥掉 server 级真实 IP 注入（与 real_ip_header
	// proxy_protocol 重复），没有 443 listen 时原样不动。
	if stripped := stripRealIPFrom443Blocks(text, httpsPort); stripped != text {
		if parsed, err := parseNginxConf(stripped); err == nil && len(nginxHTTPListens(parsed)) > 0 {
			text = stripped
		}
	}
	parsed, err := parseNginxConf(text)
	if err != nil {
		return "", nil, fmt.Errorf("解析 nginx 配置 %s 失败（%v），不敢自动改，请先修好配置或节点改非 443 端口", label, err)
	}
	var repls []nginxTextRepl
	var originals []string
	var blocks []nginxBlock
	seenBlock := map[int]bool{}
	for _, l := range nginxHTTPListens(parsed) {
		host, _, _ := parseNginxListenAddress(l.Address)
		loopback := host == "127.0.0.1" || host == "[::1]"
		alreadyMoved := l.Port == httpsPort && loopback && l.hasParam("ssl")
		if l.Port != 443 && !alreadyMoved {
			continue
		}
		if l.hasParam("quic") {
			continue
		}
		if l.hasParam("proxy_protocol") {
			// 已挪好且带了 PROXY 头：什么都不用改。
			if alreadyMoved {
				continue
			}
			return "", nil, fmt.Errorf("nginx 站点 %s 的 443 用了 proxy_protocol，SNI 分流暂时接不了；请先改掉，或建节点时填非 443 端口", label)
		}
		if !l.hasParam("ssl") {
			return "", nil, fmt.Errorf("nginx 站点 %s 有 443 非 TLS listen，SNI 分流会弄坏它；请先改掉这个站点，或建节点时填非 443 端口", label)
		}
		newAddr := l.Address
		if !alreadyMoved {
			newAddr = fmt.Sprintf("127.0.0.1:%d", httpsPort)
			if strings.HasPrefix(host, "[") {
				newAddr = fmt.Sprintf("[::1]:%d", httpsPort)
			}
		}
		params := append([]string{}, l.Params...)
		params = append(params, "proxy_protocol")
		repls = append(repls, nginxTextRepl{l.Directive.Start, l.Directive.End,
			"listen " + newAddr + " " + strings.Join(params, " ") + ";"})
		originals = append(originals, text[l.Directive.Start:l.Directive.End])
		for i, b := range parsed.Blocks {
			if b.Name != "server" || seenBlock[i] {
				continue
			}
			if l.Directive.Start > b.OpenBrace && l.Directive.Start < b.CloseBrace {
				seenBlock[i] = true
				blocks = append(blocks, b)
			}
		}
	}
	if len(repls) == 0 {
		return text, nil, nil
	}
	for _, b := range blocks {
		ins := selfStealSiteProxyDirectives(
			nginxBlockHasDirective(parsed, b, "real_ip_header"),
			nginxBlockHasDirective(parsed, b, "port_in_redirect"))
		repls = append(repls, nginxTextRepl{b.OpenBrace + 1, b.OpenBrace + 1, "\n" + ins})
	}
	// 从后往前改，靠前的位置才不会被挪动。
	sort.Slice(repls, func(i, j int) bool {
		if repls[i].start != repls[j].start {
			return repls[i].start > repls[j].start
		}
		return repls[i].end > repls[j].end
	})
	out := text
	for _, r := range repls {
		out = out[:r.start] + r.text + out[r.end:]
	}
	return out, originals, nil
}

// nginx443SitePaths 只列有 443 ssl 站点的文件（占用分类用）。
func nginx443SitePaths() ([]string, error) {
	rewrites, err := scanNginx443Sites(selfStealHTTPSPort)
	if err != nil {
		// 非 TLS / proxy_protocol 也算 nginx 占着，分类先报 nginx，
		// 真要装分流时 prepare 会把具体原因报出来。
		if strings.Contains(err.Error(), "SNI 分流") {
			return []string{"(unsupported)"}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(rewrites))
	for _, r := range rewrites {
		out = append(out, r.Path)
	}
	return out, nil
}

// nginxConfigListenPorts 收集配置里已写的监听端口（挑后端端口时避让）。
func nginxConfigListenPorts() map[int]bool {
	out := map[int]bool{}
	for _, path := range nginxConfigCandidateFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		parsed, err := parseNginxConf(string(blob))
		if err != nil {
			continue
		}
		for _, d := range parsed.Directives {
			if d.Name != "listen" || len(d.Args) == 0 {
				continue
			}
			if _, port, ok := parseNginxListenAddress(d.Args[0]); ok {
				out[port] = true
			}
		}
	}
	return out
}

// ---- 443 占用分类 ----

const (
	selfSteal443Free    = "free"
	selfSteal443Nginx   = "nginx"
	selfSteal443OwnNode = "own-node"
	selfSteal443Other   = "other"
)

type selfSteal443Info struct {
	Class   string
	Process string
	Sites   []string
}

// selfSteal443ProbeOverride 单测用：直接给分类结果。
var selfSteal443ProbeOverride func() (selfSteal443Info, error)

// ss443Processes 从 ss 输出里找听 443/tcp 的进程名集合。
func ss443Processes() map[string]bool {
	out := map[string]bool{}
	if !haveCmd("ss") {
		return out
	}
	blob, err := adminExec("ss", "-lntup")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(blob, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "tcp" {
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 || local[i+1:] != "443" {
			continue
		}
		if m := ssProcRe.FindStringSubmatch(line); m != nil {
			out[m[1]] = true
		} else {
			out[""] = true
		}
	}
	return out
}

// scanSelfStealNodes 读配置目录里的偷自己入站（不补运行态）。
func scanSelfStealNodes() []*node {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return nil
	}
	var out []*node
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || !knownNodeFile(e.Name()) {
			continue
		}
		doc, err := readNodeDoc(e.Name())
		if err != nil {
			continue
		}
		if n := describeNode(e.Name(), doc); n != nil && n.SelfSteal {
			out = append(out, n)
		}
	}
	return out
}

// selfStealRoutedNode 找 SNI 分流当前指向的偷自己入站（只听回环 RealityPort）。
func selfStealRoutedNode(st selfStealState) *node {
	if st.RealityPort <= 0 {
		return nil
	}
	for _, n := range scanSelfStealNodes() {
		if n.Port == st.RealityPort && (n.Listen == "127.0.0.1" || n.Listen == "::1") {
			return n
		}
	}
	return nil
}

func classifySelfSteal443(st selfStealState) (selfSteal443Info, error) {
	if selfSteal443ProbeOverride != nil {
		return selfSteal443ProbeOverride()
	}
	sites, err := nginx443SitePaths()
	if err != nil {
		return selfSteal443Info{}, err
	}
	procs := ss443Processes()
	procName := ""
	for p := range procs {
		if p != "" {
			procName = p
			break
		}
	}
	ownDirect := false
	for _, n := range scanSelfStealNodes() {
		if n.Port == 443 && n.Listen != "127.0.0.1" && n.Listen != "::1" {
			ownDirect = true
		}
	}
	if ownDirect && !procs["nginx"] {
		return selfSteal443Info{Class: selfSteal443OwnNode, Process: "sing-box", Sites: sites}, nil
	}
	if len(sites) > 0 {
		if len(procs) == 0 || procs["nginx"] {
			return selfSteal443Info{Class: selfSteal443Nginx, Process: "nginx", Sites: sites}, nil
		}
		return selfSteal443Info{Class: selfSteal443Other, Process: procName, Sites: sites}, nil
	}
	if len(procs) == 0 && !portInUse(443, "tcp") {
		return selfSteal443Info{Class: selfSteal443Free}, nil
	}
	if procs["nginx"] {
		return selfSteal443Info{Class: selfSteal443Nginx, Process: "nginx"}, nil
	}
	if procName == "" {
		procName = "未知程序"
	}
	return selfSteal443Info{Class: selfSteal443Other, Process: procName}, nil
}

// ---- stream 模块检测 ----

type nginxStreamSupport struct {
	Available   bool
	LoadModules []string // 还需要 load_module 的 .so 路径
	Reason      string
}

func nginxConfigureArgs(out string) []string {
	i := strings.Index(out, "configure arguments:")
	if i < 0 {
		return nil
	}
	rest := strings.TrimSpace(out[i+len("configure arguments:"):])
	var args []string
	var cur strings.Builder
	var quote byte
	for j := 0; j < len(rest); j++ {
		c := rest[j]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

// nginxLoadedStreamModules 看主配置及它 include 的 modules 目录里
// 已经 load_module 了哪些 stream 模块（我们自己的标记行不算）。
func nginxLoadedStreamModules(mainContent string) map[string]bool {
	loaded := map[string]bool{}
	scan := func(text string) {
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, selfStealStreamMarker) {
				continue
			}
			t := strings.TrimSpace(line)
			if !strings.HasPrefix(t, "load_module") {
				continue
			}
			if strings.Contains(t, "ngx_stream_module.so") {
				loaded["stream"] = true
			}
			if strings.Contains(t, "ngx_stream_ssl_preread_module.so") {
				loaded["preread"] = true
			}
		}
	}
	scan(mainContent)
	// modules-enabled / modules 目录的 include 在主配置里很常见，一并看。
	lp := panelPaths()
	base := filepath.Dir(lp.NginxConfDir)
	seen := map[string]bool{}
	scanFile := func(p string) {
		if seen[p] {
			return
		}
		seen[p] = true
		if blob, err := os.ReadFile(p); err == nil {
			scan(string(blob))
		}
	}
	for _, dir := range []string{
		filepath.Join(base, "modules-enabled"),
		filepath.Join(base, "modules"),
	} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".so") {
				continue
			}
			scanFile(filepath.Join(dir, e.Name()))
		}
	}
	// 主配置 include 的模块配置（RHEL 的 /usr/share/nginx/modules/*.conf 等）。
	for _, f := range nginxIncludedModuleConfs(mainContent) {
		scanFile(f)
	}
	return loaded
}

// nginxStdModuleDirs 是常见发行版放动态模块的目录（单测里清空，免得读到本机）。
var nginxStdModuleDirs = []string{"/usr/lib/nginx/modules", "/usr/lib64/nginx/modules", "/etc/nginx/modules"}

func detectNginxStreamSupport(mainContent string) nginxStreamSupport {
	out, _ := adminExec("nginx", "-V")
	args := nginxConfigureArgs(out)
	flags := map[string]bool{}
	modulesPath, prefix := "", "/etc/nginx"
	for _, a := range args {
		flags[a] = true
		if strings.HasPrefix(a, "--modules-path=") {
			modulesPath = strings.TrimPrefix(a, "--modules-path=")
		}
		if strings.HasPrefix(a, "--prefix=") {
			prefix = strings.TrimPrefix(a, "--prefix=")
		}
	}
	loaded := nginxLoadedStreamModules(mainContent)
	// 主配置里已有 stream 块 / ssl_preread 用法，说明对应模块已可用。
	hasStreamBlock := false
	if parsed, err := parseNginxConf(mainContent); err == nil {
		for _, b := range parsed.Blocks {
			if b.Name == "stream" && len(b.Context) == 0 {
				hasStreamBlock = true
			}
		}
		for _, d := range parsed.Directives {
			if d.Name == "ssl_preread" {
				loaded["preread"] = true
			}
		}
	}
	if hasStreamBlock {
		loaded["stream"] = true
	}

	dirs := []string{}
	if modulesPath != "" {
		if filepath.IsAbs(modulesPath) {
			dirs = append(dirs, modulesPath)
		} else {
			dirs = append(dirs, filepath.Join(prefix, modulesPath))
		}
	}
	dirs = append(dirs, nginxStdModuleDirs...)
	dirs = append(dirs, filepath.Join(prefix, "modules"))
	findSO := func(name string) string {
		for _, d := range dirs {
			p := filepath.Join(d, name)
			if pathExists(p) {
				return p
			}
		}
		return ""
	}

	var loads []string
	streamOK := flags["--with-stream"] || loaded["stream"]
	if !streamOK {
		if so := findSO("ngx_stream_module.so"); so != "" {
			loads = append(loads, so)
			streamOK = true
		}
	}
	prereadOK := flags["--with-stream_ssl_preread_module"] || loaded["preread"]
	if !prereadOK {
		if so := findSO("ngx_stream_ssl_preread_module.so"); so != "" {
			loads = append(loads, so)
			prereadOK = true
		}
	}
	if !streamOK || !prereadOK {
		missing := []string{}
		if !streamOK {
			missing = append(missing, "stream")
		}
		if !prereadOK {
			missing = append(missing, "stream_ssl_preread")
		}
		return nginxStreamSupport{
			Available: false,
			Reason:    "nginx 没有 " + strings.Join(missing, " / ") + " 模块",
		}
	}
	return nginxStreamSupport{Available: true, LoadModules: loads}
}

// ---- stream 配置渲染 ----

// buildNginxStreamConf 渲染 443 SNI 分流配置。
// 默认分流（withSelfSteal=false）map 只有 default → 原有 https 站点回环端口，
// 所有 443 TLS 流量都带 PROXY protocol 进 nginx 回环后端；
// withSelfSteal=true 时再加入无 SNI 与伪装站域名规则：routeReality=true
// 时域名转 Reality 入站，否则转伪装站站点本身。Reality 那条有
// 两种形态：realityProxy=true（新内核，入站下发
// proxy_protocol:true 自己收 PROXY 头还原真实 IP）时 map 直指
// RealityPort、不写剥头中转 pair；false（旧内核）经
// StripRealityPort 剥头中转，来源 IP 被剥成 127.0.0.1。伪装站
// 分支两种形态都保留剥头（nginx 伪装站 listen 没声明收头）。
func buildNginxStreamConf(st selfStealState, withSelfSteal, routeReality, realityProxy, wrap bool, loadModules []string) string {
	domainRe := regexp.QuoteMeta(st.Domain)
	noSNI := st.NginxPort
	if st.StripNginxPort > 0 {
		noSNI = st.StripNginxPort
	}
	reality := st.RealityPort
	if !realityProxy && st.StripRealityPort > 0 {
		reality = st.StripRealityPort
	}
	var b strings.Builder
	b.WriteString("# fanout nginx 443 SNI 分流（" + selfStealStreamMarker + "）：\n")
	b.WriteString("# 443 上只看 SNI 不解密：默认转给回环上的原有 https 站点（127.0.0.1:" + strconv.Itoa(st.HTTPSPort) + "）。\n")
	if withSelfSteal {
		if routeReality {
			b.WriteString("# 偷自己域名转 Reality 入站，无 SNI（按 IP 扫 443）转伪装站。\n")
		} else {
			b.WriteString("# 偷自己域名与无 SNI 转伪装站（当前没有 443 偷自己入站）。\n")
		}
	} else {
		b.WriteString("# 当前没有开启伪装站/偷自己节点，所有 TLS 流量默认进原有 https 站点。\n")
	}
	b.WriteString("# 443 上游一律带 PROXY protocol 头，原有 https 站点靠它拿真实客户端 IP；\n")
	if realityProxy && routeReality {
		b.WriteString("# Reality 入站自己收这个头还原真实 IP（proxy_protocol:true），伪装站经本机中转端口剥掉再转。\n")
	} else {
		b.WriteString("# Reality 与伪装站收不了这个头，各自经本机中转端口剥掉再转。\n")
	}
	if wrap {
		for _, so := range loadModules {
			fmt.Fprintf(&b, "load_module %s; # %s\n", so, selfStealStreamMarker)
		}
		b.WriteString("stream {\n")
	}
	indent := ""
	if wrap {
		indent = "    "
	}
	if withSelfSteal {
		// 443 stream 层判定（v1.9.9）：判定文件定义 $fanout_stream_allow_443，
		// 只管无 SNI / 偷自己域名两条不经 http 层的分支。
		fmt.Fprintf(&b, "%sinclude %s;\n", indent, nginxStreamLimitConfPath())
	}
	fmt.Fprintf(&b, "%smap $ssl_preread_server_name $fanout_selfsteal_backend {\n", indent)
	if withSelfSteal {
		// 无 SNI（按 IP 直连的扫描）转伪装站。map 里空串要写 ""：
		// 正则 ~^$ 匹配不到空值，会落到 default 把原有 https 站点露出去。
		fmt.Fprintf(&b, "%s    \"\" 127.0.0.1:%d;\n", indent, noSNI)
		domainTarget := noSNI
		if routeReality && st.RealityPort > 0 {
			domainTarget = reality
		}
		fmt.Fprintf(&b, "%s    ~*^%s\\.?$ 127.0.0.1:%d;\n", indent, domainRe, domainTarget)
	}
	fmt.Fprintf(&b, "%s    default 127.0.0.1:%d;\n", indent, st.HTTPSPort)
	fmt.Fprintf(&b, "%s}\n", indent)
	upstreamVar := "$fanout_selfsteal_backend"
	if withSelfSteal {
		// 不经 http 层的分支按判定结果放行，不允许的转到全 down 的
		// upstream：nginx 不发起连接，直接关掉客户端连接。
		fmt.Fprintf(&b, "%smap $ssl_preread_server_name $%s {\n", indent, streamJudgedVar)
		fmt.Fprintf(&b, "%s    \"\" 1;\n", indent)
		fmt.Fprintf(&b, "%s    ~*^%s\\.?$ 1;\n", indent, domainRe)
		fmt.Fprintf(&b, "%s    default 0;\n", indent)
		fmt.Fprintf(&b, "%s}\n", indent)
		fmt.Fprintf(&b, "%smap \"$%s:$%s\" $%s {\n", indent, streamJudgedVar, streamAllowVar, streamUpstreamVar)
		fmt.Fprintf(&b, "%s    \"1:0\" %s;\n", indent, streamDenyUpstream)
		fmt.Fprintf(&b, "%s    default $fanout_selfsteal_backend;\n", indent)
		fmt.Fprintf(&b, "%s}\n", indent)
		fmt.Fprintf(&b, "%supstream %s {\n", indent, streamDenyUpstream)
		fmt.Fprintf(&b, "%s    server 127.0.0.1:1 down;\n", indent)
		fmt.Fprintf(&b, "%s}\n", indent)
		upstreamVar = "$" + streamUpstreamVar
	}
	fmt.Fprintf(&b, "%sserver {\n", indent)
	fmt.Fprintf(&b, "%s    listen 443;\n", indent)
	fmt.Fprintf(&b, "%s    listen [::]:443;\n", indent)
	fmt.Fprintf(&b, "%s    proxy_pass %s;\n", indent, upstreamVar)
	fmt.Fprintf(&b, "%s    proxy_protocol on;\n", indent)
	fmt.Fprintf(&b, "%s    ssl_preread on;\n", indent)
	fmt.Fprintf(&b, "%s    proxy_connect_timeout 5s;\n", indent)
	fmt.Fprintf(&b, "%s    proxy_timeout 24h;\n", indent)
	fmt.Fprintf(&b, "%s}\n", indent)
	if withSelfSteal {
		// 中转层只剥 PROXY 头：转发给入口的连接不带 PROXY，因此这里必须
		// listen … proxy_protocol（只接带头的连接），proxy_pass 不带头。
		var pairs [][2]int
		if routeReality && !realityProxy && st.RealityPort > 0 && st.StripRealityPort > 0 {
			pairs = append(pairs, [2]int{st.StripRealityPort, st.RealityPort})
		}
		if st.NginxPort > 0 && st.StripNginxPort > 0 {
			pairs = append(pairs, [2]int{st.StripNginxPort, st.NginxPort})
		}
		for _, t := range pairs {
			fmt.Fprintf(&b, "%sserver {\n", indent)
			fmt.Fprintf(&b, "%s    listen 127.0.0.1:%d proxy_protocol;\n", indent, t[0])
			fmt.Fprintf(&b, "%s    proxy_pass 127.0.0.1:%d;\n", indent, t[1])
			fmt.Fprintf(&b, "%s    proxy_connect_timeout 5s;\n", indent)
			fmt.Fprintf(&b, "%s    proxy_timeout 24h;\n", indent)
			fmt.Fprintf(&b, "%s}\n", indent)
		}
	}
	if wrap {
		b.WriteString("}\n")
	}
	return b.String()
}

// selfStealInboundProxyProtocol 读路由入站的 proxy_protocol 字段
// 现状（true = 入站自己收 PROXY 头的直连形态）。
func selfStealInboundProxyProtocol(file string) bool {
	doc, err := readNodeDoc(file)
	if err != nil {
		return false
	}
	ib := firstInbound(doc)
	return ib != nil && ib["proxy_protocol"] == true
}

// defaultSelfStealRealityProxy 普通渲染路径（开伪装站、默认分流
// 等）该用哪种 Reality 形态：已有路由入站时以入站字段现状为
// 准——形态切换只能由 syncSelfStealProxyForm 把 nginx 与入站
// 一起切，普通路径抢先改一边会把节点弄挂到下一轮对账；还没有
// 路由入站（建节点前预留）时按内核探针定，建节点时入站字段
// 按同一探针下发（createNode），两边对得上。
func defaultSelfStealRealityProxy(st selfStealState, routeReality bool) bool {
	if !routeReality {
		return false
	}
	if n := selfStealRoutedNode(st); n != nil {
		return selfStealInboundProxyProtocol(n.File)
	}
	return proxyProtocolReady()
}

// buildSelfStealStreamConf 按状态渲染：开了伪装站就带伪装站规则，
// 否则只有默认分流。
func buildSelfStealStreamConf(st selfStealState, wrap bool, loadModules []string) string {
	with := st.Enabled && st.Domain != "" && st.NginxPort > 0
	route := with && st.RealityPort > 0
	return buildNginxStreamConf(st, with, route, defaultSelfStealRealityProxy(st, route), wrap, loadModules)
}

// stripSelfStealStreamMarkers 删掉主配置里我们加的 include / load_module 行。
func stripSelfStealStreamMarkers(content string) string {
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if strings.Contains(line, selfStealStreamMarker) {
			continue
		}
		// 没标记但 include 的正是我们的 stream 文件，也算我们的。
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "include") && strings.Contains(t, filepath.Base(nginxStreamConfFile())) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// prepareMainConfForStream 把 stream include 写进主配置。
// 已有 stream 块就把 include 塞进块里（文件不带 stream 外壳，
// load_module 另写主上下文标记行）；没有就在 http 前 include 带外壳的文件。
func prepareMainConfForStream(content string, loadModules []string) (string, bool, error) {
	clean := stripSelfStealStreamMarkers(content)
	parsed, err := parseNginxConf(clean)
	if err != nil {
		return "", false, fmt.Errorf("解析 nginx 主配置失败（%v），不敢自动改", err)
	}
	includeLine := "include " + nginxStreamConfFile() + "; # " + selfStealStreamMarker + "\n"
	for _, b := range parsed.Blocks {
		if b.Name == "stream" && len(b.Context) == 0 {
			var head strings.Builder
			for _, so := range loadModules {
				fmt.Fprintf(&head, "load_module %s; # %s\n", so, selfStealStreamMarker)
			}
			next := head.String() + clean[:b.OpenBrace+1] + "\n    " + includeLine + clean[b.OpenBrace+1:]
			return next, false, nil
		}
	}
	for _, b := range parsed.Blocks {
		if b.Name == "http" && len(b.Context) == 0 {
			return clean[:b.Start] + includeLine + clean[b.Start:], true, nil
		}
	}
	if !strings.HasSuffix(clean, "\n") {
		clean += "\n"
	}
	return clean + includeLine, true, nil
}

// selfStealStreamPresent 判断分流配置是否已在盘上生效（状态丢失时也能认）。
func selfStealStreamPresent() bool {
	if !pathExists(nginxStreamConfFile()) {
		return false
	}
	blob, err := os.ReadFile(nginxMainConfFile())
	if err != nil {
		return false
	}
	return strings.Contains(string(blob), filepath.Base(nginxStreamConfFile()))
}

// parseSelfStealStreamPorts 从 stream 文件里读回后端端口（状态丢失时恢复用）。
// 两种形态都认：剥头形态 Reality 经中转 pair、直连形态（新内核
// proxy_protocol）map 域名规则直指 RealityPort 且只有伪装站
// 一个 pair。
func parseSelfStealStreamPorts(st *selfStealState) {
	blob, err := os.ReadFile(nginxStreamConfFile())
	if err != nil {
		return
	}
	text := string(blob)
	// 剥头中转层：listen 127.0.0.1:A proxy_protocol; 后跟 proxy_pass 127.0.0.1:B;，
	// A 是本机中转端口，B 是真实后端（伪装站或 Reality 入站）。
	type stripPair struct{ listen, target int }
	var pairs []stripPair
	listenRe := regexp.MustCompile(`listen\s+127\.0\.0\.1:(\d+)\s+proxy_protocol;`)
	targetRe := regexp.MustCompile(`proxy_pass\s+127\.0\.0\.1:(\d+);`)
	for _, chunk := range strings.Split(text, "server {") {
		lm := listenRe.FindStringSubmatch(chunk)
		if lm == nil {
			continue
		}
		pm := targetRe.FindStringSubmatch(chunk)
		if pm == nil {
			continue
		}
		listenPort, _ := strconv.Atoi(lm[1])
		target, _ := strconv.Atoi(pm[1])
		pairs = append(pairs, stripPair{listenPort, target})
	}
	resolve := func(port int) int {
		for _, p := range pairs {
			if p.listen == port {
				return p.target
			}
		}
		return port
	}
	if m := regexp.MustCompile(`(?:~\^\$|"")\s+127\.0\.0\.1:(\d+);`).FindStringSubmatch(text); m != nil && st.NginxPort == 0 {
		v, _ := strconv.Atoi(m[1])
		st.NginxPort = resolve(v)
	}
	if m := regexp.MustCompile(`default\s+127\.0\.0\.1:(\d+);`).FindStringSubmatch(text); m != nil && st.HTTPSPort == 0 {
		v, _ := strconv.Atoi(m[1])
		st.HTTPSPort = resolve(v)
	}
	// 伪装站那头的中转认出来后，剩下那个就是 Reality 的。
	for _, p := range pairs {
		if st.NginxPort > 0 && p.target == st.NginxPort {
			st.StripNginxPort = p.listen
			continue
		}
		if st.StripRealityPort == 0 {
			st.StripRealityPort = p.listen
			if st.RealityPort == 0 {
				st.RealityPort = p.target
			}
		}
	}
	// 直连形态（新内核）没有 Reality 中转 pair，Reality 端口在
	// map 域名规则里直指；域名转伪装站时解析出来是 NginxPort，
	// 不算。老配置（没有中转层）同理靠这条认。
	if st.RealityPort == 0 {
		if m := regexp.MustCompile(`~[^ \t]*\$\s+127\.0\.0\.1:(\d+);`).FindStringSubmatch(text); m != nil {
			v, _ := strconv.Atoi(m[1])
			if target := resolve(v); target != st.NginxPort && target != st.HTTPSPort {
				st.RealityPort = target
			}
		}
	}
	// 还没认出来时 Reality 端口是 map 里剩下的那个回环端口
	// （剥头中转的 listen 端口不算，别把伪装站中转误认成它）。
	for _, m := range regexp.MustCompile(`127\.0\.0\.1:(\d+);`).FindAllStringSubmatch(text, -1) {
		p, _ := strconv.Atoi(m[1])
		if p != st.NginxPort && p != st.HTTPSPort &&
			p != st.StripNginxPort && p != st.StripRealityPort &&
			st.RealityPort == 0 {
			st.RealityPort = p
		}
	}
}

// ---- 多文件 nginx 事务 ----

type nginxFileChange struct {
	Path   string
	Data   []byte
	Remove bool
	Mode   os.FileMode
}

type nginxSnapshot struct {
	Path string
	Data []byte
	Had  bool
	Mode os.FileMode
}

type nginxTransaction struct {
	snapshots []nginxSnapshot
}

func applyNginxChanges(changes []nginxFileChange) (*nginxTransaction, error) {
	tx, err := stageNginxChanges(changes)
	if err != nil {
		return nil, err
	}
	if err := nginxApply(); err != nil {
		if rbErr := tx.rollback(); rbErr != nil {
			return nil, fmt.Errorf("%v（回滚也失败: %v，请手动检查 nginx 配置）", err, rbErr)
		}
		return nil, err
	}
	return tx, nil
}

// stageNginxChanges 只落盘并 nginx -t 校验，不 reload：返回的事务可回滚。
// 失败时已自动回滚（恢复文件并让 nginx 读回旧配置）。调用方之后自己
// nginxReloadTested/nginxApply 让配置生效，失败再 tx.rollback()。
func stageNginxChanges(changes []nginxFileChange) (*nginxTransaction, error) {
	// 同路径多条改动只留最后一条。
	byPath := map[string]nginxFileChange{}
	var order []string
	for _, c := range changes {
		c.Path = canonicalNginxPath(c.Path)
		if _, ok := byPath[c.Path]; !ok {
			order = append(order, c.Path)
		}
		byPath[c.Path] = c
	}
	tx := &nginxTransaction{}
	for _, path := range order {
		snap := nginxSnapshot{Path: path, Mode: 0644}
		if blob, err := os.ReadFile(path); err == nil {
			snap.Data, snap.Had = blob, true
			if fi, err := os.Stat(path); err == nil {
				snap.Mode = fi.Mode().Perm()
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("读 %s 失败: %w", path, err)
		}
		tx.snapshots = append(tx.snapshots, snap)
	}
	apply := func() error {
		for _, path := range order {
			c := byPath[path]
			if c.Remove {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					return fmt.Errorf("删 %s 失败: %w", path, err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				return err
			}
			mode := c.Mode
			if mode == 0 {
				mode = 0644
			}
			if err := writeFileAtomic(path, c.Data, mode); err != nil {
				return fmt.Errorf("写 %s 失败: %w", path, err)
			}
		}
		return nginxTest()
	}
	if err := apply(); err != nil {
		if rbErr := tx.rollback(); rbErr != nil {
			return nil, fmt.Errorf("%v（回滚也失败: %v，请手动检查 nginx 配置）", err, rbErr)
		}
		return nil, err
	}
	return tx, nil
}

func (tx *nginxTransaction) rollback() error {
	if tx == nil {
		return nil
	}
	var firstErr error
	for _, snap := range tx.snapshots {
		if snap.Had {
			if err := os.MkdirAll(filepath.Dir(snap.Path), 0755); err != nil && firstErr == nil {
				firstErr = err
			}
			if err := writeFileAtomic(snap.Path, snap.Data, snap.Mode); err != nil && firstErr == nil {
				firstErr = err
			}
		} else if err := os.Remove(snap.Path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	// 让 nginx 读回旧配置，别停在坏状态。
	_ = nginxApply()
	return firstErr
}

// ---- SNI 分流安装 / 恢复计划 ----

type selfStealSNIPlan struct {
	Changes []nginxFileChange
	Backups []selfStealNginxBackup
}

func selfStealBackupDir() string {
	return filepath.Join(selfStealDir(), "sni-backup")
}

func writeSelfStealBackup(path string, original []byte) (string, error) {
	dir := selfStealBackupDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	name := sha256Hex([]byte(path)) + ".bak"
	dst := filepath.Join(dir, name)
	if err := writeFileAtomic(dst, original, 0600); err != nil {
		return "", err
	}
	return dst, nil
}

// pickSelfStealBackendPort 挑回环后端端口：已有端口能沿用就沿用，
// 否则优先 preferred，被占/被配置引用就换空闲的。
func pickSelfStealBackendPort(preferred, existing int, reserved map[int]bool, reuseOccupied bool) (int, error) {
	if existing > 0 && !reserved[existing] && (reuseOccupied || !portInUse(existing, "tcp")) {
		return existing, nil
	}
	if preferred > 0 && !reserved[preferred] && !portInUse(preferred, "tcp") {
		return preferred, nil
	}
	for i := 0; i < 50; i++ {
		p, err := pickFreePort("tcp")
		if err != nil {
			return 0, err
		}
		if !reserved[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("找不到空闲的本机端口")
}

// detectMovedHTTPSPort 从现有站点配置里认回已经挪到回环后端的分流端口
// （127.0.0.1:<port> ssl … proxy_protocol，且所有站点同一个端口）。
// 状态文件丢了但站点已被老版本分流挪过时用它续上，避免再挑新端口把站点晾着。
func detectMovedHTTPSPort() int {
	port := 0
	for _, path := range nginxConfigCandidateFiles() {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		parsed, err := parseNginxConf(string(blob))
		if err != nil {
			continue
		}
		for _, l := range nginxHTTPListens(parsed) {
			if l.hasParam("quic") || !l.hasParam("ssl") || !l.hasParam("proxy_protocol") {
				continue
			}
			host, _, _ := parseNginxListenAddress(l.Address)
			if host != "127.0.0.1" && host != "[::1]" {
				continue
			}
			if l.Port <= 0 || l.Port == 443 {
				continue
			}
			if port == 0 {
				port = l.Port
			} else if port != l.Port {
				return 0
			}
		}
	}
	return port
}

// prepareNginxSNI 生成 SNI 分流安装/更新/切换的改动计划（不落盘，备份
// 文件除外）。withSelfSteal 为真时 map 带伪装站无 SNI 与域名规则并预留
// Reality/剥头中转端口；routeReality 为真时伪装站域名转 Reality 入站，
// 否则转伪装站站点本身。Reality 形态（直连收 PROXY 头 / 剥头
// 中转）普通路径按 defaultSelfStealRealityProxy 定，不抢跑；
// 形态切换对账走 prepareNginxSNIForm 显式指定。st 的
// RealityPort/HTTPSPort/剥头端口会被填好；调用方把计划改动与
// 伪装站配置一起走 applyNginxChanges，成功后再把 Backups 存进状态。
func prepareNginxSNI(st *selfStealState, withSelfSteal, routeReality bool) (*selfStealSNIPlan, error) {
	return prepareNginxSNIForm(st, withSelfSteal, routeReality, nil)
}

// prepareNginxSNIForm 同 prepareNginxSNI，realityProxy 非空时
// 强制 Reality 形态（syncSelfStealProxyForm 切换用）。
func prepareNginxSNIForm(st *selfStealState, withSelfSteal, routeReality bool, realityProxy *bool) (*selfStealSNIPlan, error) {
	proxyForm := false
	if realityProxy != nil {
		proxyForm = *realityProxy && routeReality
	} else {
		proxyForm = defaultSelfStealRealityProxy(*st, routeReality)
	}
	mainPath := canonicalNginxPath(nginxMainConfFile())
	mainBlob, err := os.ReadFile(mainPath)
	if err != nil {
		return nil, fmt.Errorf("读不到 nginx 主配置 %s（%v），没法装 SNI 分流；可建节点时填非 443 端口", mainPath, err)
	}
	support := detectNginxStreamSupport(string(mainBlob))
	if !support.Available {
		// v1.7.42：缺 stream 模块就自动装上再继续。
		if err := installNginxStreamModuleFn(); err != nil {
			return nil, fmt.Errorf("nginx 缺 stream 模块，自动安装失败：%v", err)
		}
		if mainBlob, err = os.ReadFile(mainPath); err != nil {
			return nil, fmt.Errorf("读不到 nginx 主配置 %s", mainPath)
		}
		support = detectNginxStreamSupport(string(mainBlob))
		if !support.Available {
			return nil, fmt.Errorf("nginx 缺 stream 模块，自动安装失败：%s", support.Reason)
		}
	}

	// 挑后端端口：避开伪装站/服务/入站/已有 nginx listen。
	reserved := map[int]bool{80: true, 443: true, st.NginxPort: true}
	if st.SpeedPort > 0 {
		reserved[st.SpeedPort] = true
	}
	if st.FB.Port > 0 {
		reserved[st.FB.Port] = true
	}
	if st.CR.Port > 0 {
		reserved[st.CR.Port] = true
	}
	for p := range nginxConfigListenPorts() {
		reserved[p] = true
	}
	if withSelfSteal && routeReality {
		routed := selfStealRoutedNode(*st)
		realityExisting := st.RealityPort
		if routed != nil {
			realityExisting = routed.Port
		}
		delete(reserved, realityExisting)
		rp, err := pickSelfStealBackendPort(selfStealRealityPort, realityExisting, reserved, routed != nil)
		if err != nil {
			return nil, err
		}
		st.RealityPort = rp
		reserved[rp] = true
	}
	if st.HTTPSPort == 0 {
		if moved := detectMovedHTTPSPort(); moved > 0 {
			st.HTTPSPort = moved
		}
	}
	// 已有端口若正是配置里挪好的回环 listen，占用是自己的。
	httpsReuse := st.HTTPSPort > 0 && reserved[st.HTTPSPort]
	delete(reserved, st.HTTPSPort)
	hp, err := pickSelfStealBackendPort(selfStealHTTPSPort, st.HTTPSPort, reserved, httpsReuse)
	if err != nil {
		return nil, err
	}
	st.HTTPSPort = hp
	reserved[hp] = true
	if withSelfSteal {
		// 剥 PROXY 头的中转端口：更新时优先沿用（此时 nginx 正听着它们，
		// 端口“被占”是我们自己）。Reality 那头只在剥头形态挑；
		// 直连形态保留状态里的旧值，降级切回时能沿用就沿用。
		// 但直连期间没人听这个端口、可能已被别的程序占走：只有
		// 现 stream 文件里真有它的 listen 才算“占用是自己的”，
		// 被别人占了就换空闲端口，别让 nginx reload 绑不上。
		stripReuse := st.StreamInstalled
		sn, err := pickSelfStealBackendPort(0, st.StripNginxPort, reserved, stripReuse)
		if err != nil {
			return nil, err
		}
		reserved[sn] = true
		st.StripNginxPort = sn
		if routeReality && !proxyForm && st.RealityPort > 0 {
			reuse := false
			if st.StripRealityPort > 0 {
				if blob, err := os.ReadFile(nginxStreamConfFile()); err == nil {
					reuse = strings.Contains(string(blob),
						"listen 127.0.0.1:"+strconv.Itoa(st.StripRealityPort)+" proxy_protocol;")
				}
			}
			sr, err := pickSelfStealBackendPort(0, st.StripRealityPort, reserved, reuse)
			if err != nil {
				return nil, err
			}
			reserved[sr] = true
			st.StripRealityPort = sr
		}
	}

	rewrites, err := scanNginx443Sites(st.HTTPSPort)
	if err != nil {
		return nil, err
	}

	plan := &selfStealSNIPlan{}
	backupsByPath := map[string]*selfStealNginxBackup{}
	for i := range st.SNIBackups {
		b := st.SNIBackups[i]
		backupsByPath[b.Path] = &b
	}
	recordBackup := func(path string, original, rewritten []byte, mode os.FileMode, listens []string) error {
		if string(original) == string(rewritten) {
			return nil
		}
		if existing, ok := backupsByPath[path]; ok {
			// 最早的原文备份保留，只更新改后哈希与新挪的 listen。
			existing.RewrittenSHA256 = sha256Hex(rewritten)
			for _, l := range listens {
				found := false
				for _, x := range existing.OriginalListens {
					if x == l {
						found = true
					}
				}
				if !found {
					existing.OriginalListens = append(existing.OriginalListens, l)
				}
			}
			return nil
		}
		backupPath, err := writeSelfStealBackup(path, original)
		if err != nil {
			return fmt.Errorf("备份 %s 失败: %w", path, err)
		}
		backupsByPath[path] = &selfStealNginxBackup{
			Path: path, Backup: backupPath,
			OriginalSHA256: sha256Hex(original), RewrittenSHA256: sha256Hex(rewritten),
			Mode: int(mode), OriginalListens: listens,
		}
		return nil
	}

	mainContent := mainBlob
	for _, rw := range rewrites {
		if rw.Path == mainPath {
			mainContent = rw.Rewritten
			continue
		}
		plan.Changes = append(plan.Changes, nginxFileChange{
			Path: rw.Path, Data: rw.Rewritten, Mode: rw.Mode,
		})
		if err := recordBackup(rw.Path, rw.Original, rw.Rewritten, rw.Mode, rw.OriginalListens); err != nil {
			return nil, err
		}
	}
	nextMain, wrap, err := prepareMainConfForStream(string(mainContent), support.LoadModules)
	if err != nil {
		return nil, err
	}
	mainMode := os.FileMode(0644)
	if fi, err := os.Stat(mainPath); err == nil {
		mainMode = fi.Mode().Perm()
	}
	var mainListens []string
	for _, rw := range rewrites {
		if rw.Path == mainPath {
			mainListens = rw.OriginalListens
		}
	}
	if string(mainBlob) != nextMain {
		plan.Changes = append(plan.Changes, nginxFileChange{
			Path: mainPath, Data: []byte(nextMain), Mode: mainMode,
		})
		if err := recordBackup(mainPath, mainBlob, []byte(nextMain), mainMode, mainListens); err != nil {
			return nil, err
		}
	}
	streamPath := nginxStreamConfFile()
	streamConf := buildNginxStreamConf(*st, withSelfSteal, routeReality, proxyForm, wrap, support.LoadModules)
	if withSelfSteal {
		// 分流配置 include 了 stream 判定文件：同一事务带上，include 不落空。
		if limit, changed := streamLimitForSNIPlan(); changed {
			plan.Changes = append(plan.Changes, nginxFileChange{
				Path: nginxStreamLimitConfPath(), Data: []byte(limit), Mode: 0644,
			})
		}
	}
	oldStream, readErr := os.ReadFile(streamPath)
	if readErr != nil || string(oldStream) != streamConf {
		plan.Changes = append(plan.Changes, nginxFileChange{
			Path: streamPath,
			Data: []byte(streamConf),
			Mode: 0644,
		})
	}
	for _, b := range backupsByPath {
		plan.Backups = append(plan.Backups, *b)
	}
	sort.Slice(plan.Backups, func(i, j int) bool { return plan.Backups[i].Path < plan.Backups[j].Path })
	return plan, nil
}

// prepareSelfStealSNI 是开启/更新偷自己伪装站时的分流计划：map 带伪装站
// 规则，伪装站域名转 Reality 入站（建节点前预留好 RealityPort）。
func prepareSelfStealSNI(st *selfStealState) (*selfStealSNIPlan, error) {
	return prepareNginxSNI(st, true, true)
}

// adoptSelfStealStreamState 状态丢了/老版本状态但分流或伪装站配置还在
// 盘上时认回来，避免默认分流把伪装站规则冲掉。
func adoptSelfStealStreamState(st *selfStealState) {
	if !st.Enabled {
		if domain, port := parseSelfStealSiteConf(); domain != "" {
			st.Enabled = true
			st.Domain = domain
			if port > 0 {
				st.NginxPort = port
			}
		}
	}
	if !st.StreamInstalled && selfStealStreamPresent() {
		st.StreamInstalled = true
		if st.Enabled && st.Domain != "" {
			st.Mode = selfStealModeSNI
		}
		parseSelfStealStreamPorts(st)
	}
	if st.StreamInstalled && st.HTTPSPort == 0 {
		parseSelfStealStreamPorts(st)
	}
}

// parseSelfStealSiteConf 从盘上的 fanout-selfsteal.conf 读回域名与回环端口
// （状态文件丢了时恢复启用状态用）。文件不存在或解析不到返回空。
func parseSelfStealSiteConf() (string, int) {
	lp := panelPaths()
	blob, err := os.ReadFile(filepath.Join(lp.NginxConfDir, selfStealNginxConf))
	if err != nil {
		return "", 0
	}
	text := string(blob)
	domain := ""
	if m := regexp.MustCompile(`(?m)^\s*server_name\s+([^;\s]+)[^;]*;`).FindStringSubmatch(text); m != nil {
		domain = strings.TrimSpace(m[1])
	}
	if domain == "_" {
		domain = ""
	}
	port := 0
	if m := regexp.MustCompile(`listen\s+127\.0\.0\.1:(\d+)\s+ssl`).FindStringSubmatch(text); m != nil {
		port, _ = strconv.Atoi(m[1])
	}
	return domain, port
}

// selfSteal443BusyForDefault 443 是否被别的程序或直连偷自己节点占着；
// 默认 SNI 分流不能硬抢 443。
func selfSteal443BusyForDefault() error {
	for _, n := range scanSelfStealNodes() {
		if n.Port == 443 && n.Listen != "127.0.0.1" && n.Listen != "::1" {
			return fmt.Errorf("443 正被直连偷自己节点 %s 占用，暂不开启默认 SNI 分流", n.File)
		}
	}
	procs := ss443Processes()
	for p := range procs {
		if p != "" && p != "nginx" {
			return fmt.Errorf("443 已被 %s 占用，暂不开启默认 SNI 分流", p)
		}
	}
	if len(procs) == 0 && portInUse(443, "tcp") {
		return fmt.Errorf("443 已被其他程序占用，暂不开启默认 SNI 分流")
	}
	return nil
}

// ensureDefaultNginxSNI 只要本机装了 nginx 就默认开启 443 SNI 分流：
// 原有监听 443 的 https 站点统一挪到回环 127.0.0.1:<HTTPSPort>（带
// proxy_protocol），stream 在 443 按 SNI 分流，默认转给原有站点。
// 没有开启伪装站/没有偷自己 443 节点时 map 只有 default 一条；以后开
// 伪装站或建 Reality 节点时再把伪装站规则加进同一个 map，各站点无需再动。
// 失败返回原因（自动触发的调用方按场景忽略并保留现状），不动任何文件。
func ensureDefaultNginxSNI() error {
	if !nginxInstalled() {
		return nil
	}
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	return ensureDefaultNginxSNILocked()
}

func ensureDefaultNginxSNILocked() error {
	orig := loadSelfStealState()
	st := orig
	adoptSelfStealStreamState(&st)
	if !st.StreamInstalled {
		if err := selfSteal443BusyForDefault(); err != nil {
			return err
		}
	}
	withSelfSteal := st.Enabled && st.Domain != "" && st.NginxPort > 0
	routeReality := withSelfSteal && selfStealRoutedNode(st) != nil
	plan, err := prepareNginxSNI(&st, withSelfSteal, routeReality)
	if err != nil {
		return err
	}
	if len(plan.Changes) > 0 {
		tx, err := applyNginxChanges(plan.Changes)
		if err != nil {
			return err
		}
		st.StreamInstalled = true
		if withSelfSteal {
			st.Mode = selfStealModeSNI
		} else if !st.Enabled {
			st.Mode = ""
		}
		st.SNIBackups = plan.Backups
		if err := saveSelfStealState(st); err != nil {
			_ = tx.rollback()
			return err
		}
		return nil
	}
	st.StreamInstalled = true
	if withSelfSteal {
		st.Mode = selfStealModeSNI
	} else if !st.Enabled {
		st.Mode = ""
	}
	st.SNIBackups = plan.Backups
	if !reflect.DeepEqual(orig, st) {
		if err := saveSelfStealState(st); err != nil {
			return err
		}
	}
	return nil
}

// selfStealStreamRealityForm 看现 stream 文件里 Reality 那条是
// 直连形态（map 直指 RealityPort）还是剥头形态（经中转 pair）。
// ok=false 是认不出来（文件没了、域名规则没了、端口对不上），
// 调用方走完整 prepare 修复。
func selfStealStreamRealityForm(st selfStealState) (direct, ok bool) {
	blob, err := os.ReadFile(nginxStreamConfFile())
	if err != nil || st.RealityPort <= 0 {
		return false, false
	}
	text := string(blob)
	// 剥头 pair：listen … proxy_protocol 的 server 里 proxy_pass
	// 指 RealityPort。
	listenRe := regexp.MustCompile(`listen\s+127\.0\.0\.1:\d+\s+proxy_protocol;`)
	for _, chunk := range strings.Split(text, "server {") {
		if listenRe.MatchString(chunk) &&
			strings.Contains(chunk, "proxy_pass 127.0.0.1:"+strconv.Itoa(st.RealityPort)+";") {
			return false, true
		}
	}
	// 直连：map 域名规则直指 RealityPort。
	if m := regexp.MustCompile(`~[^ \t]*\$\s+127\.0\.0\.1:(\d+);`).FindStringSubmatch(text); m != nil {
		if v, _ := strconv.Atoi(m[1]); v == st.RealityPort {
			return true, true
		}
	}
	return false, false
}

// syncSelfStealProxyForm 对账 SNI 分流偷自己的 Reality 形态与
// 内核能力：新内核（探到 fanout_proxy_protocol_v1）切直连——
// stream 域名规则直指 Reality 入站、入站下发
// proxy_protocol:true 自己收 PROXY 头还原真实 IP（IP 限制
// 解禁）；旧内核切回剥头——stream 经中转 pair、入站摘字段，
// 防降级后入站收不了头/字段 FATAL 把节点弄挂。启动与每分钟
// 跑（仿 syncTrustedSource），形态已对就什么都不动。
//
// 切换顺序入站先行：先改字段（saveNodeDoc 整目录 check 不过
// 就不动 nginx）并 reload，再走 nginx 多文件事务切 stream；
// nginx 事务失败（内部已回滚）就把入站字段改回去。两步之间
// 有个短暂窗口新连接会被拒（严格模式没头/有头对不上），
// 秒级，换来任一步失败都停在旧形态而不是半新半旧。
// selfStealFormSaveState 形态对账最后一步存状态（测试可替换成失败，验证回滚顺序）。
var selfStealFormSaveState = saveSelfStealState

func syncSelfStealProxyForm() {
	if !nginxInstalled() {
		return
	}
	// 锁序 confMu → selfStealMu，与 deleteNode 一致防死锁。
	confMu.Lock()
	defer confMu.Unlock()
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	st := loadSelfStealState()
	adoptSelfStealStreamState(&st)
	if !st.StreamInstalled || !st.Enabled || st.Domain == "" || st.NginxPort <= 0 {
		return
	}
	routed := selfStealRoutedNode(st)
	if routed == nil {
		return
	}
	desired := proxyProtocolReady()
	inbound := selfStealInboundProxyProtocol(routed.File)
	if direct, ok := selfStealStreamRealityForm(st); ok &&
		inbound == desired && direct == desired {
		return
	}
	plan, err := prepareNginxSNIForm(&st, true, true, &desired)
	if err != nil {
		log.Printf("SNI 分流形态对账：生成 nginx 计划失败（保持现状，下一轮重试）: %v", err)
		return
	}
	// setField 只改入站文件里的 proxy_protocol（写盘 + sing-box check），
	// 不重载；changed 表示文件确实变了（需要重载 sing-box）。
	setField := func(want bool) (changed bool, err error) {
		doc, err := readNodeDoc(routed.File)
		if err != nil {
			return false, err
		}
		ib := firstInbound(doc)
		if ib == nil {
			return false, fmt.Errorf("%s 里没有入站", routed.File)
		}
		if want {
			if ib["proxy_protocol"] == true {
				return false, nil
			}
			ib["proxy_protocol"] = true
		} else {
			if _, ok := ib["proxy_protocol"]; !ok {
				return false, nil
			}
			delete(ib, "proxy_protocol")
		}
		if err := saveNodeDoc(routed.File, doc); err != nil {
			return false, err
		}
		return true, nil
	}
	// restoreField 把入站字段改回原值并立即重载（回滚用；失败只记日志，
	// 下一轮对账继续修）。
	restoreField := func(reload bool) {
		if _, rerr := setField(inbound); rerr != nil {
			log.Printf("SNI 分流形态对账：入站字段改回也失败，下一轮对账继续修: %v", rerr)
			return
		}
		if reload {
			if rerr := singboxReloadNowFn(); rerr != nil {
				log.Printf("SNI 分流形态对账：回滚后重载 sing-box 失败，下一轮对账继续修: %v", rerr)
			}
		}
	}
	// v1.8.9 缩短切换窗口：nginx 新配置先落盘并 nginx -t、入站字段先落盘并
	// sing-box check，两边都准备好之后再把两次重载背靠背执行（中间不做别的
	// 事）——以前是先改入站并排队重载 sing-box（最长等 5 秒兜底）、再切
	// nginx，两边形态不一致的几秒里 Reality 握手全部失败。
	//   - 打开 proxy_protocol（直连形态）：先立即重载 sing-box 让入站认 PROXY
	//     头，紧接着 reload nginx 开始发头；
	//   - 关掉（剥头形态）：先 reload nginx 停止发头，紧接着重载 sing-box。
	// 这里直接调 singboxReloadNowFn 同步重载，不走延迟 ack 队列（后台对账没有
	// 前端刷新可等，排队只会把窗口拉长到 5 秒）。
	var tx *nginxTransaction
	if len(plan.Changes) > 0 {
		tx, err = stageNginxChanges(plan.Changes)
		if err != nil {
			log.Printf("SNI 分流形态对账：nginx stream 新配置校验失败（已回滚，入站未动，下一轮重试）: %v", err)
			return
		}
	}
	rollbackNginx := func() {
		if tx != nil {
			if rerr := tx.rollback(); rerr != nil {
				log.Printf("SNI 分流形态对账：nginx 回滚失败，请手动检查 nginx 配置: %v", rerr)
			}
		}
	}
	fieldChanged, err := setField(desired)
	if err != nil {
		log.Printf("SNI 分流形态对账：改 %s 的 proxy_protocol 失败（nginx 回滚，下一轮重试）: %v", routed.File, err)
		rollbackNginx()
		return
	}
	reloadSB := func() error {
		if !fieldChanged {
			return nil
		}
		return singboxReloadNowFn()
	}
	reloadNginx := func() error {
		if tx == nil {
			return nil
		}
		return nginxReloadTested()
	}
	first, second := reloadSB, reloadNginx
	firstName, secondName := "sing-box", "nginx"
	if !desired {
		first, second = reloadNginx, reloadSB
		firstName, secondName = "nginx", "sing-box"
	}
	if err := first(); err != nil {
		log.Printf("SNI 分流形态对账：重载 %s 失败（回滚 nginx 与入站字段，下一轮重试）: %v", firstName, err)
		restoreField(fieldChanged)
		rollbackNginx()
		return
	}
	if err := second(); err != nil {
		log.Printf("SNI 分流形态对账：重载 %s 失败（回滚 nginx 与入站字段，下一轮重试）: %v", secondName, err)
		restoreField(fieldChanged)
		rollbackNginx()
		return
	}
	st.StreamInstalled = true
	st.Mode = selfStealModeSNI
	st.SNIBackups = plan.Backups
	if err := selfStealFormSaveState(st); err != nil {
		log.Printf("SNI 分流形态对账：存状态失败（回滚 nginx 与入站字段）: %v", err)
		// 两边都已切到新形态，回滚也要背靠背、按反方向：刚打开
		// proxy_protocol 的先让 nginx 停发头、再让入站不收头；刚关掉的
		// 先让入站重新收头、再让 nginx 发头——否则中间几秒 Reality 全挂。
		if desired {
			rollbackNginx()
			restoreField(fieldChanged)
		} else {
			restoreField(fieldChanged)
			rollbackNginx()
		}
		return
	}
	if desired {
		log.Printf("SNI 分流偷自己已切直连形态：Reality 入站收 PROXY 头还原真实 IP，IP 限制可设")
	} else {
		log.Printf("SNI 分流偷自己已切回剥头形态：当前内核不支持 PROXY protocol 还原，IP 限制暂禁用")
	}
}
