package main

// 跨 VPS 订阅用户（主面板）：一个用户可以挂在本机和各子机的任意入站上，
// 订阅仍由主面板原有的订阅机制（nginx 随机路径 → 订阅服务）提供，内容是各台链接的合集。
//
//	<workdir>/xusers.json   用户、所选入站、每台 VPS 的链接缓存与流量计数（0600）
//	URLDir/<用户>/          与单机订阅用户同样的文件，多一个 <用户>-xvps（已用 / 限额，订阅服务读它）
//
// 每台 VPS 上的增删走 xuser_agent.go 的接口（本机直接调函数）。子机离线时：
//   - 操作记为待同步，后台每分钟重试，直到成功；
//   - 订阅里保留这台上次成功取到的链接（标记为缓存）。
// 流量：各台计数相加；超过限额时主面板在每台上停用（从入站摘掉，记住所选入站），
// 重置时清零并在每台上恢复。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const xusersFile = "xusers.json"

var xuserCheckInterval = time.Minute

// xuserFastInterval 有限额用户时快速轮询用量：到量后最多滞后约一个快速间隔
// （加各台流量统计落盘约 5 秒），判定即立即并行下发摘除/恢复，不等整分钟检查。
var xuserFastInterval = 5 * time.Second

type xNode struct {
	Server string `json:"server"`
	File   string `json:"file"`
}

// xServerState 一个用户在一台 VPS 上的状态。
type xServerState struct {
	Links   []string `json:"links,omitempty"`
	LinksAt int64    `json:"links_at,omitempty"`
	// JSON 这台上只能走 JSON 订阅的出站（ShadowTLS），与 Links 同步更新、同样离线时保留缓存
	JSON  []map[string]any `json:"json,omitempty"`
	Stale bool             `json:"stale,omitempty"`
	// 流量计数：Used 最近一次读到的累计值；Base 重置时的读数；Acc 计数器自己归零前攒下的
	Used int64 `json:"used"`
	Base int64 `json:"base"`
	Acc  int64 `json:"acc"`
	Seen bool  `json:"seen,omitempty"`
	// Pending 待同步：apply（按当前所选入站重做）/ remove（整台摘掉）
	Pending string   `json:"pending,omitempty"`
	Error   string   `json:"error,omitempty"`
	Missing []string `json:"missing,omitempty"` // 所选入站在那台上已不存在
}

func (st *xServerState) eff() int64 {
	d := st.Used - st.Base
	if d < 0 {
		d = 0
	}
	return st.Acc + d
}

// observe 记一次读数；读数变小说明那台的计数器归零过，之前的增量攒进 Acc。
func (st *xServerState) observe(cur int64) {
	if cur < 0 {
		cur = 0
	}
	if !st.Seen {
		st.Seen, st.Used, st.Base = true, cur, cur
		return
	}
	if cur < st.Used {
		st.Acc += maxI64(st.Used-st.Base, 0)
		st.Base = 0
	}
	st.Used = cur
}

func maxI64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

type xUser struct {
	Name        string                   `json:"name"`
	UUID        string                   `json:"uuid"`
	Path        string                   `json:"path"`
	Nodes       []xNode                  `json:"nodes"`
	LimitBytes  int64                    `json:"limit_bytes"`
	Disabled    bool                     `json:"disabled"`
	Retired     int64                    `json:"retired,omitempty"` // 已移出的 VPS 上用掉的
	Servers     map[string]*xServerState `json:"servers"`
	Created     int64                    `json:"created"`
	AutoJoinOff bool                     `json:"auto_join_off,omitempty"` // 关掉新节点自动加入（缺失默认开）
	Period      string                   `json:"period,omitempty"`
	PeriodEnd   int64                    `json:"period_end,omitempty"`
}

func (u *xUser) used() int64 {
	t := u.Retired
	for _, st := range u.Servers {
		t += st.eff()
	}
	return t
}

// filesOn 用户在某台 VPS 上应该挂的入站（停用时为空）。
func (u *xUser) filesOn(server string) []string {
	out := []string{}
	if u.Disabled {
		return out
	}
	for _, n := range u.Nodes {
		if n.Server == server {
			out = append(out, n.File)
		}
	}
	sort.Strings(out)
	return out
}

func (u *xUser) serverIDs() []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range u.Nodes {
		if !seen[n.Server] {
			seen[n.Server] = true
			out = append(out, n.Server)
		}
	}
	sort.Slice(out, func(i, j int) bool { // 本机在前
		if out[i] == "local" || out[j] == "local" {
			return out[i] == "local"
		}
		return out[i] < out[j]
	})
	return out
}

func (u *xUser) state(server string) *xServerState {
	if u.Servers == nil {
		u.Servers = map[string]*xServerState{}
	}
	st := u.Servers[server]
	if st == nil {
		st = &xServerState{}
		u.Servers[server] = st
	}
	return st
}

type xuserData struct {
	Users []*xUser `json:"users"`
	// KnownNodes 每台 VPS 已知入站文件基线，新节点自动加入靠它发现新增；
	// 某台首次出现只建基线不回溯。
	KnownNodes map[string][]string `json:"known_nodes,omitempty"`
	// Tombs 已删除、但还有 VPS 没摘掉的用户：用户名 → VPS id
	Tombs map[string][]string `json:"tombs,omitempty"`
}

// xBackend 对一台 VPS 做操作：本机直接调函数，子机走 mTLS。
type xBackend interface {
	apply(server string, req xApplyReq) (xApplyResp, error)
	status(server string, req xStatusReq) (xStatusResp, error)
	nodes(server string) ([]xNodeBrief, error)
}

type realXBackend struct{ store *serverStore }

func (b realXBackend) entry(server string) (serverEntry, error) {
	if b.store == nil {
		return serverEntry{}, errors.New("VPS 不存在")
	}
	e, ok := b.store.get(server)
	if !ok {
		return serverEntry{}, errors.New("VPS 不存在")
	}
	return e, nil
}

func (b realXBackend) apply(server string, req xApplyReq) (xApplyResp, error) {
	if server == "local" {
		return xuserApplyLocal(req)
	}
	e, err := b.entry(server)
	if err != nil {
		return xApplyResp{}, err
	}
	var out xApplyResp
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	err = b.store.agentJSON(ctx, e, http.MethodPost, "/api/xuser/apply", req, &out)
	return out, err
}

func (b realXBackend) status(server string, req xStatusReq) (xStatusResp, error) {
	if server == "local" {
		return xuserStatusLocal(req), nil
	}
	e, err := b.entry(server)
	if err != nil {
		return xStatusResp{}, err
	}
	var out xStatusResp
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = b.store.agentJSON(ctx, e, http.MethodPost, "/api/xuser/status", req, &out)
	return out, err
}

func (b realXBackend) nodes(server string) ([]xNodeBrief, error) {
	if server == "local" {
		return xuserNodesLocal()
	}
	e, err := b.entry(server)
	if err != nil {
		return nil, err
	}
	var out struct {
		Nodes []xNodeBrief `json:"nodes"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = b.store.agentJSON(ctx, e, http.MethodGet, "/api/xuser/nodes", nil, &out)
	return out.Nodes, err
}

// xuserMgr 主面板上的跨 VPS 用户。
//   - opMu 只管「建用户」的查重与入列（很快，不含网络调用）；
//   - 每个用户一把锁（userLock）：改 / 删 / 限额 / 重置 / 后台同步同一个用户时串行，
//     不同用户互不等待；后台拉各台用量的网络请求不持任何操作锁；
//   - mu 只保护内存数据，列表接口不会被慢 VPS 卡住。
type xuserMgr struct {
	dir   string
	store *serverStore
	be    xBackend
	now   func() time.Time
	// siteOK 订阅主站是否就绪；测试里可换
	siteOK func() bool

	opMu  sync.Mutex
	mu    sync.RWMutex
	data  xuserData
	locks map[string]*sync.Mutex
}

// userLock 某个用户的操作锁。
func (m *xuserMgr) userLock(name string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locks == nil {
		m.locks = map[string]*sync.Mutex{}
	}
	l := m.locks[name]
	if l == nil {
		l = &sync.Mutex{}
		m.locks[name] = l
	}
	return l
}

// alive 拿到锁之后确认用户还在（可能刚被删了）。
func (m *xuserMgr) alive(u *xUser) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.find(u.Name) == u
}

// forgetServer 删除 VPS 后立刻把它从各用户的所选入站里摘掉（用量记进 Retired），
// 不用等下一轮后台检查；那台子机上的用户由子机自己解除配对后不再可达，无需再摘。
func (m *xuserMgr) forgetServer(id string) {
	if id == "" || id == "local" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data.KnownNodes, id)
	changed := false
	for _, u := range m.data.Users {
		uc := false
		var keep []xNode
		for _, n := range u.Nodes {
			if n.Server != id {
				keep = append(keep, n)
			}
		}
		if len(keep) != len(u.Nodes) {
			u.Nodes = keep
			uc = true
		}
		if st, ok := u.Servers[id]; ok {
			u.Retired += st.eff()
			delete(u.Servers, id)
			uc = true
		}
		if uc {
			changed = true
			m.writeSubFiles(u)
		}
	}
	for name, ids := range m.data.Tombs {
		var left []string
		for _, x := range ids {
			if x != id {
				left = append(left, x)
			}
		}
		if len(left) != len(ids) {
			changed = true
			if len(left) == 0 {
				delete(m.data.Tombs, name)
			} else {
				m.data.Tombs[name] = left
			}
		}
	}
	if changed {
		_ = m.saveLocked()
	}
}

var xusers *xuserMgr

func newXUserMgr(dir string, store *serverStore) (*xuserMgr, error) {
	m := &xuserMgr{dir: dir, store: store, be: realXBackend{store: store}, now: time.Now, siteOK: subSiteReady}
	b, err := os.ReadFile(filepath.Join(dir, xusersFile))
	if err == nil {
		if err := json.Unmarshal(b, &m.data); err != nil {
			return nil, fmt.Errorf("xusers.json 损坏: %w", err)
		}
		_ = os.Chmod(filepath.Join(dir, xusersFile), 0600)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return m, nil
}

func (m *xuserMgr) saveLocked() error {
	b, _ := json.MarshalIndent(m.data, "", "  ")
	return writeFileAtomic(filepath.Join(m.dir, xusersFile), b, 0600)
}

func (m *xuserMgr) find(name string) *xUser {
	for _, u := range m.data.Users {
		if u.Name == name {
			return u
		}
	}
	return nil
}

func (m *xuserMgr) serverName(id string) string {
	if id == "local" {
		return "本机"
	}
	if m.store != nil {
		if e, ok := m.store.get(id); ok {
			return e.Name
		}
	}
	return id
}

func (m *xuserMgr) serverKnown(id string) bool {
	if id == "local" {
		return true
	}
	if m.store == nil {
		return false
	}
	_, ok := m.store.get(id)
	return ok
}

// ---- 主面板上的订阅文件 ----

// mergedLinks 各台链接合在一起：本机在前，其余按名称。
func (m *xuserMgr) mergedLinks(u *xUser) []string {
	ids := make([]string, 0, len(u.Servers))
	for id := range u.Servers {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if ids[i] == "local" || ids[j] == "local" {
			return ids[i] == "local"
		}
		return m.serverName(ids[i]) < m.serverName(ids[j])
	})
	out := []string{}
	for _, id := range ids {
		if st := u.Servers[id]; st.Pending != "remove" {
			out = append(out, st.Links...)
		}
	}
	return out
}

// mergedJSON 各台的 JSON 订阅出站合在一起；tag 撞了（各台都有 shadowtls-1）就加上 VPS 名，
// detour 跟着改。
func (m *xuserMgr) mergedJSON(u *xUser) []map[string]any {
	ids := make([]string, 0, len(u.Servers))
	for id := range u.Servers {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		if ids[i] == "local" || ids[j] == "local" {
			return ids[i] == "local"
		}
		return m.serverName(ids[i]) < m.serverName(ids[j])
	})
	out := []map[string]any{}
	used := map[string]bool{}
	for _, id := range ids {
		st := u.Servers[id]
		if st.Pending == "remove" || len(st.JSON) == 0 {
			continue
		}
		rename := map[string]string{}
		for _, ob := range st.JSON {
			tag := str(ob["tag"])
			nt := tag
			if used[nt] {
				nt = tag + "-" + m.serverName(id)
				for i := 2; used[nt]; i++ {
					nt = fmt.Sprintf("%s-%s-%d", tag, m.serverName(id), i)
				}
			}
			rename[tag] = nt
			used[nt] = true
		}
		for _, ob := range st.JSON {
			c := map[string]any{}
			for k, v := range ob {
				c[k] = v
			}
			if t, ok := rename[str(ob["tag"])]; ok {
				c["tag"] = t
			}
			if d := str(ob["detour"]); d != "" {
				if t, ok := rename[d]; ok {
					c["detour"] = t
				}
			}
			out = append(out, c)
		}
	}
	return out
}

// xuserJSONWait 订阅请求时实时去各台取 JSON 出站最多等这么久，超时 / 离线用缓存。
var xuserJSONWait = 5 * time.Second

// subJSON 跨 VPS 用户的 sing-box JSON 订阅：各台实时取一次（取到就刷新缓存），取不到用上次的。
func (m *xuserMgr) subJSON(name string) ([]map[string]any, bool) {
	m.mu.RLock()
	u := m.find(name)
	var ids []string
	if u != nil {
		for id, st := range u.Servers {
			if st.Pending == "" && !u.Disabled {
				ids = append(ids, id)
			}
		}
	}
	m.mu.RUnlock()
	if u == nil {
		return nil, false
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		if !m.serverKnown(id) {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			resp, err := m.be.status(id, xStatusReq{Users: []xStatusUser{{Name: u.Name, UUID: u.UUID}}})
			if err != nil {
				return
			}
			s, ok := resp.Users[u.Name]
			if !ok {
				return
			}
			m.mu.Lock()
			if st := u.Servers[id]; st != nil && st.Pending == "" && !u.Disabled {
				st.JSON = s.JSON
			}
			m.mu.Unlock()
		}(id)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(xuserJSONWait):
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if u.Disabled {
		return []map[string]any{}, true
	}
	return m.mergedJSON(u), true
}

func xTrafficLine(used, limit int64) string {
	var remark string
	if limit > 0 {
		remark = fmt.Sprintf("📊 剩余流量: %s | 已用: %s", formatBytes(float64(maxI64(limit-used, 0))), formatBytes(float64(used)))
	} else {
		remark = fmt.Sprintf("📊 剩余流量: 无限制 | 已用: %s", formatBytes(float64(used)))
	}
	return "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:10000?encryption=none&security=none&type=tcp#" + urlEscape(remark)
}

// writeSubFiles 写合并后的链接、-sub、-xvps（目录不在就不写）。
func (m *xuserMgr) writeSubFiles(u *xUser) {
	dir := filepath.Join(panelPaths().URLDir, u.Name)
	if !dirExists(dir) {
		return
	}
	links := m.mergedLinks(u)
	used := u.used()
	_ = writeFileAtomic(filepath.Join(dir, u.Name), []byte(strings.Join(links, "\n")+"\n"), 0644)
	content := xTrafficLine(used, u.LimitBytes) + "\n" + strings.Join(links, "\n")
	_ = writeFileAtomic(filepath.Join(dir, u.Name+"-sub"), []byte(base64.StdEncoding.EncodeToString([]byte(content))), 0644)
	meta, _ := json.Marshal(map[string]any{"used": used, "limit": u.LimitBytes, "disabled": u.Disabled})
	_ = writeFileAtomic(xuserMarker(u.Name), meta, 0644)
}

// createSubDir 建订阅目录与 nginx 片段（与单机用户同一套），失败时清掉。
func (m *xuserMgr) createSubDir(u *xUser) error {
	lp := panelPaths()
	dir := filepath.Join(lp.URLDir, u.Name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	fail := func(err error) error {
		_ = os.RemoveAll(dir)
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, u.Name+"-uuid"), []byte(u.Name+"\n"+u.UUID+"\n"), 0644); err != nil {
		return fail(err)
	}
	if err := writeFileAtomic(filepath.Join(dir, u.Name+"-path"), []byte(u.Path), 0644); err != nil {
		return fail(err)
	}
	if err := writeFileAtomic(xuserMarker(u.Name), []byte("{}"), 0644); err != nil {
		return fail(err)
	}
	if err := writeNginxUserConf(u.Name, u.Path); err != nil {
		return fail(err)
	}
	m.writeSubFiles(u)
	_ = ensureSubIncludes()
	if err := nginxApply(); err != nil {
		_ = os.Remove(filepath.Join(lp.NginxUserDir, u.Name+".conf"))
		_ = nginxApply()
		return fail(fmt.Errorf("nginx 生效失败: %w", err))
	}
	return nil
}

func removeSubDir(name string) {
	lp := panelPaths()
	if dir := filepath.Join(lp.URLDir, name); pathExists(dir) {
		_, _ = moveToTrash(filepath.Join(lp.URLDir, ".fanout-trash"), dir)
	}
	if conf := filepath.Join(lp.NginxUserDir, name+".conf"); pathExists(conf) {
		_, _ = moveToTrash(lp.NginxTrashDir, conf)
	}
	if nginxInstalled() && nginxTest() == nil {
		_ = nginxApply()
	}
}

// ---- 同步 ----

// syncServer 把一台 VPS 推到期望状态，结果记进 st。调用方持该用户的锁，不持 mu。
func (m *xuserMgr) syncServer(u *xUser, server string, st *xServerState, del bool) error {
	req := xApplyReq{Name: u.Name, UUID: u.UUID, Files: u.filesOn(server), Delete: del}
	if st.Pending == "remove" {
		req.Files = []string{}
	}
	resp, err := m.be.apply(server, req)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if !del && st.Pending == "" {
			st.Pending = "apply"
		}
		st.Error = err.Error()
		return err
	}
	st.Error = ""
	st.Missing = resp.Missing
	if st.Pending != "remove" {
		st.Pending = ""
		if !u.Disabled && !del {
			st.Links, st.JSON, st.LinksAt, st.Stale = resp.Links, resp.JSON, nowUnix(m), false
		}
	}
	return nil
}

type xResult struct {
	Server string `json:"server"`
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

// syncAll 并发同步给定的几台，返回每台结果。
func (m *xuserMgr) syncAll(u *xUser, servers []string, del bool) []xResult {
	res := make([]xResult, len(servers))
	var wg sync.WaitGroup
	for i, id := range servers {
		m.mu.Lock()
		st := u.state(id)
		m.mu.Unlock()
		wg.Add(1)
		go func(i int, id string, st *xServerState) {
			defer wg.Done()
			err := m.syncServer(u, id, st, del)
			res[i] = xResult{Server: id, Name: m.serverName(id), OK: err == nil}
			if err != nil {
				res[i].Error = err.Error()
			}
		}(i, id, st)
	}
	wg.Wait()
	return res
}

// dropRemoved 已成功摘掉的 VPS 从用户状态里拿掉，用量记进 Retired。
func (m *xuserMgr) dropRemovedLocked(u *xUser) {
	for id, st := range u.Servers {
		if st.Pending == "remove" && st.Error == "" {
			u.Retired += st.eff()
			delete(u.Servers, id)
		}
	}
}

// ---- 操作 ----

type xSaveReq struct {
	Name      string  `json:"name"`
	AutoJoin  *bool   `json:"auto_join,omitempty"`
	UUID      string  `json:"uuid"`
	Nodes     []xNode `json:"nodes"`
	Edit      bool    `json:"edit"`
	SubCert   string  `json:"sub_cert"`
	SubPrefix string  `json:"sub_prefix"`
	SubPort   int     `json:"sub_port"`
}

func (m *xuserMgr) cleanNodes(in []xNode, dropUnknown bool) ([]xNode, error) {
	seen := map[string]bool{}
	var out []xNode
	for _, n := range in {
		n.Server = normServer(n.Server)
		if !m.serverKnown(n.Server) {
			if dropUnknown {
				continue
			}
			return nil, fmt.Errorf("VPS %s 不存在", n.Server)
		}
		if !validNodeFile(n.File) {
			return nil, fmt.Errorf("非法的入站文件 %q", n.File)
		}
		k := n.Server + "/" + n.File
		if !seen[k] {
			seen[k] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("至少选一个入站")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].File < out[j].File
	})
	return out, nil
}

// save 新建或修改用户。有 VPS 同步失败时用户照样保存，失败的记为待同步、后台重试。
func (m *xuserMgr) save(req xSaveReq) (*xUserView, []xResult, error) {
	name := strings.TrimSpace(req.Name)
	if req.Edit {
		// 编辑时已被删掉的 VPS 上的入站直接丢掉（表单可能是删 VPS 之前打开的）
		nodes, err := m.cleanNodes(req.Nodes, true)
		if err != nil {
			return nil, nil, err
		}
		l := m.userLock(name)
		l.Lock()
		defer l.Unlock()
		m.mu.RLock()
		u := m.find(name)
		m.mu.RUnlock()
		if u == nil {
			return nil, nil, fmt.Errorf("没有用户 %s", name)
		}
		if req.AutoJoin != nil {
			m.mu.Lock()
			u.AutoJoinOff = !*req.AutoJoin
			m.mu.Unlock()
		}
		return m.editLocked(u, nodes)
	}
	nodes, err := m.cleanNodes(req.Nodes, false)
	if err != nil {
		return nil, nil, err
	}
	m.opMu.Lock()
	opHeld := true
	defer func() {
		if opHeld {
			m.opMu.Unlock()
		}
	}()
	if name == "" {
		name = nextSubscriberName()
	}
	if !validUserName(name) {
		return nil, nil, errors.New("用户名只能用字母、数字、. _ -（最长 48）")
	}
	m.mu.RLock()
	dup := m.find(name) != nil
	_, tomb := m.data.Tombs[name]
	m.mu.RUnlock()
	if dup || pathExists(filepath.Join(panelPaths().URLDir, name)) {
		return nil, nil, fmt.Errorf("用户 %s 已存在", name)
	}
	if tomb {
		return nil, nil, fmt.Errorf("用户 %s 还在删除中，稍后再建", name)
	}
	uuid := strings.TrimSpace(req.UUID)
	if uuid == "" {
		uuid = newUUID()
	}
	if !validXUUID(uuid) {
		return nil, nil, errors.New("UUID 格式无效")
	}
	if !m.siteOK() {
		if err := writeSubSite(req.SubCert, req.SubPrefix, req.SubPort); err != nil {
			return nil, nil, err
		}
	}
	if err := ensureSubService(); err != nil {
		return nil, nil, err
	}
	u := &xUser{Name: name, UUID: uuid, Path: generateSubPath(), Nodes: nodes, Created: m.now().Unix(),
		Servers: map[string]*xServerState{}}
	if req.AutoJoin != nil {
		u.AutoJoinOff = !*req.AutoJoin
	}
	if err := m.createSubDir(u); err != nil {
		return nil, nil, err
	}
	l := m.userLock(name)
	l.Lock()
	defer l.Unlock()
	m.mu.Lock()
	for _, id := range u.serverIDs() {
		u.state(id)
	}
	m.data.Users = append(m.data.Users, u)
	err = m.saveLocked()
	if err != nil {
		m.data.Users = m.data.Users[:len(m.data.Users)-1]
	}
	m.mu.Unlock()
	if err != nil {
		removeSubDir(name)
		return nil, nil, fmt.Errorf("保存失败: %w", err)
	}
	// 用户已入列，网络同步只持这个用户的锁，别的建用户请求不用等
	m.opMu.Unlock()
	opHeld = false
	res := m.syncAll(u, u.serverIDs(), false)
	m.finish(u)
	v := m.view(u)
	return &v, res, nil
}

func (m *xuserMgr) editLocked(u *xUser, nodes []xNode) (*xUserView, []xResult, error) {
	m.mu.Lock()
	old := u.serverIDs()
	u.Nodes = nodes
	now := map[string]bool{}
	for _, id := range u.serverIDs() {
		now[id] = true
		st := u.state(id)
		if st.Pending == "remove" {
			st.Pending = ""
		}
	}
	targets := u.serverIDs()
	for _, id := range old {
		if !now[id] {
			st := u.state(id)
			st.Pending, st.Links, st.JSON = "remove", nil, nil
			targets = append(targets, id)
		}
	}
	_ = m.saveLocked()
	m.mu.Unlock()
	res := m.syncAll(u, targets, false)
	m.mu.Lock()
	m.dropRemovedLocked(u)
	m.mu.Unlock()
	m.finish(u)
	v := m.view(u)
	return &v, res, nil
}

// finish 重写订阅文件并落盘。
func (m *xuserMgr) finish(u *xUser) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writeSubFiles(u)
	_ = m.saveLocked()
}

// remove 在每台 VPS 上删掉用户；离线的记进 Tombs，后台重试。
func (m *xuserMgr) remove(name string) ([]xResult, error) {
	l := m.userLock(name)
	l.Lock()
	defer l.Unlock()
	m.mu.RLock()
	u := m.find(name)
	m.mu.RUnlock()
	if u == nil {
		return nil, fmt.Errorf("没有用户 %s", name)
	}
	ids := make([]string, 0, len(u.Servers))
	m.mu.RLock()
	for id := range u.Servers {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	sort.Strings(ids)
	res := m.syncAll(u, ids, true)
	m.mu.Lock()
	var left []string
	for _, r := range res {
		if !r.OK {
			left = append(left, r.Server)
		}
	}
	if len(left) > 0 {
		if m.data.Tombs == nil {
			m.data.Tombs = map[string][]string{}
		}
		m.data.Tombs[name] = left
	}
	for i, x := range m.data.Users {
		if x == u {
			m.data.Users = append(m.data.Users[:i], m.data.Users[i+1:]...)
			break
		}
	}
	err := m.saveLocked()
	m.mu.Unlock()
	removeSubDir(name)
	return res, err
}

// parseLimit "2" = 2GB，"500MB"，"0" 或空 = 不限。
func parseLimit(in string) (int64, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(in), " ", ""))
	if s == "" || s == "0" {
		return 0, nil
	}
	mm := trafficInputRe.FindStringSubmatch(s)
	if mm == nil {
		return 0, errors.New("格式不对，例如 2（=2GB）、100MB")
	}
	num, _ := strconv.ParseFloat(mm[1], 64)
	if num <= 0 {
		return 0, nil
	}
	if mm[3] == "MB" {
		return int64(num * 1024 * 1024), nil
	}
	return int64(num * 1024 * 1024 * 1024), nil
}

// setLimit 设总流量限额（各台合计）；改完立刻按新限额判一次。
func (m *xuserMgr) setLimit(name, input string, period ...string) ([]xResult, error) {
	limit, err := parseLimit(input)
	if err != nil {
		return nil, err
	}
	l := m.userLock(name)
	l.Lock()
	defer l.Unlock()
	m.mu.Lock()
	u := m.find(name)
	if u == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("没有用户 %s", name)
	}
	u.LimitBytes = limit
	if len(period) > 0 {
		p := period[0]
		switch p {
		case "day", "month", "none", "":
		default:
			p = ""
		}
		if p != "" && p != u.Period {
			// 周期变更：新周期从现在起算，用量清零并恢复（与单机口径一致）
			u.Period = p
			u.PeriodEnd = xPeriodEnd(p, nowTime(m))
			u.Retired = 0
			for _, st := range u.Servers {
				st.Acc, st.Base = 0, st.Used
			}
			if u.Disabled {
				u.Disabled = false
				for _, id := range u.serverIDs() {
					if st := u.state(id); st.Pending == "" {
						st.Pending = "apply"
					}
				}
			}
		} else if p != "" && u.PeriodEnd == 0 {
			u.PeriodEnd = xPeriodEnd(p, nowTime(m))
		}
	}
	m.mu.Unlock()
	res := m.enforce(u)
	m.finish(u)
	return res, nil
}

// reset 用量清零并在每台上恢复。
func (m *xuserMgr) reset(name string) ([]xResult, error) {
	l := m.userLock(name)
	l.Lock()
	defer l.Unlock()
	m.mu.Lock()
	u := m.find(name)
	if u == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("没有用户 %s", name)
	}
	u.Retired = 0
	for _, st := range u.Servers {
		st.Acc, st.Base = 0, st.Used
	}
	was := u.Disabled
	u.Disabled = false
	m.mu.Unlock()
	var res []xResult
	if was {
		m.mu.Lock()
		for _, id := range u.serverIDs() {
			if st := u.state(id); st.Pending == "" {
				st.Pending = "apply"
			}
		}
		m.mu.Unlock()
		res = m.syncAll(u, u.serverIDs(), false)
		recordOp("跨 VPS 用户恢复", name, nil)
	}
	m.finish(u)
	return res, nil
}

// enforce 按限额停用 / 恢复；状态变了就在每台上同步。调用方持该用户的锁。
func (m *xuserMgr) enforce(u *xUser) []xResult {
	m.mu.Lock()
	over := u.LimitBytes > 0 && u.used() >= u.LimitBytes
	change := over != u.Disabled
	if change {
		u.Disabled = over
		for _, id := range u.serverIDs() {
			if st := u.state(id); st.Pending == "" {
				st.Pending = "apply"
			}
		}
	}
	m.mu.Unlock()
	if !change {
		return nil
	}
	if over {
		recordOp("跨 VPS 用户到量停用", fmt.Sprintf("%s %s/%s", u.Name, formatBytes(float64(u.used())), formatBytes(float64(u.LimitBytes))), nil)
		log.Printf("跨 VPS 用户 %s 到量，各 VPS 停用", u.Name)
	} else {
		recordOp("跨 VPS 用户恢复", u.Name, nil)
	}
	return m.syncAll(u, u.serverIDs(), false)
}

// check 后台一轮：新节点自动加入、重试待同步与待删除、拉各台用量与链接、按限额停用。
func (m *xuserMgr) check() {
	m.autoJoinNewNodes()

	// 1. 待删除
	m.mu.RLock()
	tombs := map[string][]string{}
	for k, v := range m.data.Tombs {
		tombs[k] = append([]string(nil), v...)
	}
	m.mu.RUnlock()
	for name, ids := range tombs {
		l := m.userLock(name)
		l.Lock()
		var left []string
		for _, id := range ids {
			if !m.serverKnown(id) {
				continue
			}
			if _, err := m.be.apply(id, xApplyReq{Name: name, Delete: true}); err != nil {
				left = append(left, id)
			}
		}
		m.mu.Lock()
		if len(left) == 0 {
			delete(m.data.Tombs, name)
		} else {
			m.data.Tombs[name] = left
		}
		m.mu.Unlock()
		l.Unlock()
	}

	m.mu.RLock()
	users := append([]*xUser(nil), m.data.Users...)
	m.mu.RUnlock()

	// 2. 待同步（VPS 已被删除的：用户状态里去掉）
	for _, u := range users {
		l := m.userLock(u.Name)
		l.Lock()
		if !m.alive(u) {
			l.Unlock()
			continue
		}
		m.mu.Lock()
		var pend []string
		for id, st := range u.Servers {
			if !m.serverKnown(id) {
				u.Retired += st.eff()
				delete(u.Servers, id)
				continue
			}
			if st.Pending != "" {
				pend = append(pend, id)
			}
		}
		if len(pend) == 0 {
			m.mu.Unlock()
			l.Unlock()
			continue
		}
		var keep []xNode
		for _, n := range u.Nodes {
			if m.serverKnown(n.Server) {
				keep = append(keep, n)
			}
		}
		u.Nodes = keep
		m.mu.Unlock()
		sort.Strings(pend)
		m.syncAll(u, pend, false)
		m.mu.Lock()
		m.dropRemovedLocked(u)
		m.mu.Unlock()
		l.Unlock()
	}

	// 3. 各台用量与链接：每台一次请求
	byServer := map[string][]*xUser{}
	m.mu.RLock()
	for _, u := range users {
		for id := range u.Servers {
			byServer[id] = append(byServer[id], u)
		}
	}
	m.mu.RUnlock()
	type sres struct {
		id   string
		resp xStatusResp
		err  error
	}
	ch := make(chan sres, len(byServer))
	for id, list := range byServer {
		req := xStatusReq{}
		for _, u := range list {
			req.Users = append(req.Users, xStatusUser{Name: u.Name, UUID: u.UUID})
		}
		go func(id string, req xStatusReq) {
			r, err := m.be.status(id, req)
			ch <- sres{id, r, err}
		}(id, req)
	}
	for range byServer {
		r := <-ch
		m.mu.Lock()
		for _, u := range byServer[r.id] {
			st := u.Servers[r.id]
			if st == nil {
				continue
			}
			if r.err != nil {
				st.Stale = true
				continue
			}
			s, ok := r.resp.Users[u.Name]
			if !ok {
				st.Stale = true
				continue
			}
			st.observe(s.Total)
			st.Stale = false
			if st.Pending == "" && !u.Disabled {
				st.Links, st.JSON, st.LinksAt = s.Links, s.JSON, m.now().Unix()
				// 那台上的实际入站跟所选不一致（被手动改过）：下一轮重做
				var want []string
				for _, f := range u.filesOn(r.id) {
					if !strIn(st.Missing, f) {
						want = append(want, f)
					}
				}
				if strings.Join(s.Files, ",") != strings.Join(want, ",") {
					st.Pending = "apply"
				}
			}
		}
		m.mu.Unlock()
	}

	// 4. 周期清零 + 限额
	for _, u := range users {
		l := m.userLock(u.Name)
		l.Lock()
		if m.alive(u) {
			m.periodReset(u)
		}
		l.Unlock()
	}
	for _, u := range users {
		l := m.userLock(u.Name)
		l.Lock()
		if m.alive(u) {
			m.enforce(u)
		}
		l.Unlock()
	}
	m.mu.Lock()
	for _, u := range users {
		m.writeSubFiles(u)
	}
	_ = m.saveLocked()
	m.mu.Unlock()
}

// fastCheck 快速一轮：只拉有限额用户的各台用量，周期清零与到量判定后
// 立即下发（enforce 内 syncAll 并行调各台 apply）。无有限额用户直接返回。
func (m *xuserMgr) fastCheck() {
	m.mu.RLock()
	var users []*xUser
	byServer := map[string][]*xUser{}
	for _, u := range m.data.Users {
		if u.LimitBytes <= 0 {
			continue
		}
		users = append(users, u)
		for id := range u.Servers {
			byServer[id] = append(byServer[id], u)
		}
	}
	m.mu.RUnlock()
	if len(users) == 0 {
		return
	}
	type sres struct {
		id   string
		resp xStatusResp
		err  error
	}
	ch := make(chan sres, len(byServer))
	for id, list := range byServer {
		req := xStatusReq{UsageOnly: true}
		for _, u := range list {
			req.Users = append(req.Users, xStatusUser{Name: u.Name, UUID: u.UUID})
		}
		go func(id string, req xStatusReq) {
			r, err := m.be.status(id, req)
			ch <- sres{id, r, err}
		}(id, req)
	}
	for range byServer {
		r := <-ch
		if r.err != nil {
			continue // 离线机保留旧读数，整分钟检查标 Stale 并重试待同步
		}
		m.mu.Lock()
		for _, u := range byServer[r.id] {
			if st := u.Servers[r.id]; st != nil {
				if s, ok := r.resp.Users[u.Name]; ok {
					st.observe(s.Total)
					st.Stale = false
				}
			}
		}
		m.mu.Unlock()
	}
	for _, u := range users {
		l := m.userLock(u.Name)
		l.Lock()
		if m.alive(u) {
			m.periodReset(u)
			m.enforce(u)
		}
		l.Unlock()
	}
	// 停用/恢复状态与用量读数落盘，面板重启不回退到旧状态
	m.mu.Lock()
	for _, u := range users {
		m.writeSubFiles(u)
	}
	_ = m.saveLocked()
	m.mu.Unlock()
}

func (m *xuserMgr) loop() {
	full := int(xuserCheckInterval / xuserFastInterval)
	if full < 1 {
		full = 1
	}
	for tick := 1; ; tick++ {
		time.Sleep(xuserFastInterval)
		if tick%full == 0 {
			m.check()
		} else {
			m.fastCheck()
		}
	}
}

// ---- 视图 ----

type xServerView struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Online  bool     `json:"online"`
	Files   []string `json:"files"`
	Links   int      `json:"links"`
	Used    int64    `json:"used"`
	Stale   bool     `json:"stale,omitempty"`
	Pending bool     `json:"pending,omitempty"`
	Error   string   `json:"error,omitempty"`
}

type xUserView struct {
	Name       string        `json:"name"`
	UUID       string        `json:"uuid"`
	SubURL     string        `json:"sub_url"`
	Nodes      []xNode       `json:"nodes"`
	Servers    []xServerView `json:"servers"`
	Used       int64         `json:"used"`
	LimitBytes int64         `json:"limit_bytes"`
	Disabled   bool          `json:"disabled"`
	AutoJoin   bool          `json:"auto_join"`
	Period     string        `json:"period,omitempty"`
	Links      []string      `json:"links"`
	// SubJSONURL 有 ShadowTLS 出站时的 sing-box JSON 订阅（各台合并）
	SubJSONURL string `json:"sub_json_url,omitempty"`
}

func (m *xuserMgr) view(u *xUser) xUserView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.viewLocked(u)
}

func (m *xuserMgr) viewLocked(u *xUser) xUserView {
	v := xUserView{Name: u.Name, UUID: u.UUID, SubURL: userSubURL(u.Name), Nodes: append([]xNode{}, u.Nodes...),
		Used: u.used(), LimitBytes: u.LimitBytes, Disabled: u.Disabled, AutoJoin: !u.AutoJoinOff, Period: u.Period, Links: m.mergedLinks(u), Servers: []xServerView{}}
	for _, st := range u.Servers {
		if len(st.JSON) > 0 && st.Pending != "remove" {
			v.SubJSONURL = userSubJSONURL(u.Name)
			break
		}
	}
	ids := u.serverIDs()
	for id := range u.Servers {
		if !strIn(ids, id) {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		st := u.Servers[id]
		sv := xServerView{ID: id, Name: m.serverName(id), Files: u.filesOn(id), Online: id == "local"}
		if m.store != nil && id != "local" {
			sv.Online = m.store.statusOf(id).Online
		}
		if st != nil {
			sv.Links, sv.Used, sv.Stale, sv.Pending, sv.Error = len(st.Links), st.eff(), st.Stale, st.Pending != "", st.Error
		}
		v.Servers = append(v.Servers, sv)
	}
	return v
}

func (m *xuserMgr) views() []xUserView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]xUserView, 0, len(m.data.Users))
	for _, u := range m.data.Users {
		out = append(out, m.viewLocked(u))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// serverNodes 表单用：本机与每台在线 VPS 的可选入站。
func (m *xuserMgr) serverNodes() []map[string]any {
	var list []serverView
	if m.store != nil {
		list = m.store.views()
	} else {
		list = []serverView{{ID: "local", Name: "本机", serverStatus: serverStatus{Online: true}}}
	}
	out := make([]map[string]any, len(list))
	var wg sync.WaitGroup
	for i, s := range list {
		out[i] = map[string]any{"id": s.ID, "name": s.Name, "online": s.Online, "nodes": []xNodeBrief{}}
		if !s.Online {
			continue
		}
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			nodes, err := m.be.nodes(id)
			if err != nil {
				out[i]["error"] = err.Error()
				return
			}
			out[i]["nodes"] = nodes
		}(i, s.ID)
	}
	wg.Wait()
	return out
}

// ---- HTTP（只在主面板） ----

func registerXUserRoutes(mux *http.ServeMux, m *xuserMgr) {
	mux.HandleFunc("/api/xusers", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
			return
		}
		out := map[string]any{"users": m.views(), "sub_ready": m.siteOK()}
		if r.URL.Query().Get("nodes") == "1" {
			out["servers"] = m.serverNodes()
		}
		writeJSON(w, http.StatusOK, out)
	})
	post := func(fn func(c *apiCtx)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c := newAPICtx(w, r)
			if !c.needMethod(http.MethodPost) {
				return
			}
			fn(c)
		}
	}
	mux.HandleFunc("/api/xusers/save", post(func(c *apiCtx) {
		var req xSaveReq
		if !c.decode(&req) {
			return
		}
		v, res, err := m.save(req)
		op := "添加跨 VPS 用户"
		if req.Edit {
			op = "修改跨 VPS 用户"
		}
		recordOp(op, req.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
			return
		}
		c.ok(map[string]any{"user": v, "results": res})
	}))
	mux.HandleFunc("/api/xusers/delete", post(func(c *apiCtx) {
		var b struct {
			Name string `json:"name"`
		}
		if !c.decode(&b) {
			return
		}
		res, err := m.remove(b.Name)
		recordOp("删除跨 VPS 用户", b.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"results": res})
	}))
	mux.HandleFunc("/api/xusers/limit", post(func(c *apiCtx) {
		var b struct {
			Name   string `json:"name"`
			Limit  string `json:"limit"`
			Period string `json:"period"`
		}
		if !c.decode(&b) {
			return
		}
		res, err := m.setLimit(b.Name, b.Limit, b.Period)
		recordOp("跨 VPS 用户限额", b.Name+" "+b.Limit, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"results": res})
	}))
	mux.HandleFunc("/api/xusers/reset", post(func(c *apiCtx) {
		var b struct {
			Name string `json:"name"`
		}
		if !c.decode(&b) {
			return
		}
		res, err := m.reset(b.Name)
		recordOp("跨 VPS 用户流量重置", b.Name, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"results": res})
	}))
	mux.HandleFunc("/api/xusers/autojoin", post(func(c *apiCtx) {
		var b struct {
			Name string `json:"name"`
			On   bool   `json:"on"`
		}
		if !c.decode(&b) {
			return
		}
		m.mu.Lock()
		u := m.find(b.Name)
		if u != nil {
			u.AutoJoinOff = !b.On
			_ = m.saveLocked()
		}
		m.mu.Unlock()
		if u == nil {
			c.fail(http.StatusOK, "没有用户 %s", b.Name)
			return
		}
		recordOp("新节点自动加入", b.Name, nil)
		c.ok(map[string]any{"auto_join": b.On})
	}))
	mux.HandleFunc("/api/xusers/check", post(func(c *apiCtx) {
		var b struct{}
		if !c.decode(&b) {
			return
		}
		m.check()
		c.ok(map[string]any{"users": m.views()})
	}))
}
