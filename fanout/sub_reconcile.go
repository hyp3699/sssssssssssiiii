package main

// 订阅对账（v1.10.25）：三个缺口一起补。
//
//  1. 面板外改动：手动编辑 sing-box 配置 / 脚本改节点后，链接文件与订阅
//     不跟。这里每 5 秒比对入站配置（含节点 meta）哈希，变了就按当前配置
//     重生成直连链接（CDN / 隧道行保留，只跟路径与主用户凭据），再刷新订阅。
//  2. 新建节点自动进已有用户：对账发现基线之外的新入站文件，把开了
//     「新节点自动加入」（默认开、可关）的本机订阅用户加进去；跨 VPS
//     用户在 xusers.go 的 check 里同理。
//  3. 匹配对不上被刷掉：本机用户刷新改按节点身份（用户实际挂在哪些
//     入站文件上）重建链接，见 links.go 的 identityUserLines；换协议 /
//     改路径 / 改备注 / 换主机都更新而不是消失。
//
// 基线存 FanoutDir/sub-node-baseline.json（0600）：已知入站文件 + 配置哈希。
// 首次运行只建基线，不回溯自动加入、不重生成链接，避免升级当下大面积 churn。
// 面板自身写入也会让哈希变化，重生成是幂等的（直连行按同一生成逻辑重算，
// CDN / 隧道行原样保留），不会和面板打架；节点删除只刷新订阅清掉残留行，
// 不误删链接文件之外的任何东西。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// userNodeStore 是本机订阅用户的节点身份与自动加入开关，存
// url/<用户>/<用户>-nodes。Files 是用户挂着的入站文件（迁移/展示用，
// 刷新时以入站 users 名单为真相并回写）；AutoJoinOff 为真表示关掉
// 「新节点自动加入」，字段缺失（存量用户）默认开。
type userNodeStore struct {
	Files       []string `json:"files,omitempty"`
	AutoJoinOff bool     `json:"auto_join_off,omitempty"`
}

func userNodeStorePath(name string) string {
	return filepath.Join(panelPaths().URLDir, name, name+"-nodes")
}

// loadUserNodeStore 读用户的节点身份存储；文件不存在返回零值 + false。
func loadUserNodeStore(name string) (userNodeStore, bool) {
	var st userNodeStore
	blob, err := os.ReadFile(userNodeStorePath(name))
	if err != nil {
		return st, false
	}
	if json.Unmarshal(blob, &st) != nil {
		return userNodeStore{}, false
	}
	return st, true
}

func saveUserNodeStore(name string, st userNodeStore) error {
	if !validUserName(name) {
		return fmt.Errorf("用户名无效")
	}
	sort.Strings(st.Files)
	blob, _ := json.MarshalIndent(st, "", "  ")
	return writeFileAtomic(userNodeStorePath(name), append(blob, '\n'), 0600)
}

// userAutoJoin 本机用户是否开着「新节点自动加入」（默认开）。
func userAutoJoin(name string) bool {
	st, _ := loadUserNodeStore(name)
	return !st.AutoJoinOff
}

// setUserAutoJoin 改开关，保留已存的节点文件清单。
func setUserAutoJoin(name string, on bool) error {
	st, _ := loadUserNodeStore(name)
	st.AutoJoinOff = !on
	if len(st.Files) == 0 {
		st.Files = xuserFilesWith(name)
	}
	return saveUserNodeStore(name, st)
}

// identityUserLines 按节点身份重建一个本机用户的链接：用户实际挂在哪些
// 入站文件上（入站 users 名单为真相），就取那些入站当前的链接文件换上
// 用户凭据。换协议类型 / 改 WS 路径 / 改备注 / 换直连主机都不再靠旧行
// 匹配，行不会因为对不上被刷掉。返回链接、身份文件清单、是否可用
// （用户不在任何入站时不可用，调用方回落旧匹配，保住到期/到量停用
// 期间的存量行）。
func identityUserLines(name, uuid string) ([]string, []string, bool) {
	files := xuserFilesWith(name)
	if len(files) == 0 {
		return nil, nil, false
	}
	lp := panelPaths()
	var lines []string
	for _, f := range files {
		kind, number, ok := splitNodeFile(f)
		if !ok {
			continue
		}
		doc, err := readNodeDoc(f)
		if err != nil {
			continue
		}
		cred := userLineFor(doc, name, uuid)
		if cred == "" {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(lp.URLDir, fmt.Sprintf("%s-%d.txt", kind, number)))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(blob), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			lines = append(lines, applyUserCred(line, cred, uuid))
		}
	}
	// 链接 txt 全缺失/为空时不可用：回落旧匹配保住存量行，不清空订阅。
	if len(lines) == 0 {
		return nil, nil, false
	}
	return lines, files, true
}

// ---- 节点基线与对账 ----

type subNodeBaseline struct {
	Files  []string          `json:"files"`
	Hashes map[string]string `json:"hashes"`
	// PendingJoin 自动加入没完成的入站（用户到期/停用跳过、加入失败）：
	// 每轮重试，恢复后补加，不因基线推进永久错过。
	PendingJoin []string `json:"pending_join,omitempty"`
}

func subNodeBaselinePath() string {
	return filepath.Join(panelPaths().FanoutDir, "sub-node-baseline.json")
}

// nodeConfigHash 入站配置 + 节点 meta 的内容哈希，面板外改动靠它发现。
func nodeConfigHash(file string) string {
	h := sha256.New()
	if blob, err := os.ReadFile(filepath.Join(panelPaths().ConfDir, file)); err == nil {
		h.Write(blob)
	}
	h.Write([]byte{0})
	if blob, err := os.ReadFile(nodeMetaPath(file)); err == nil {
		h.Write(blob)
	}
	return hex.EncodeToString(h.Sum(nil))
}

var subReconcileMu sync.Mutex

// reconcileSubNodes 一轮订阅对账：新节点自动加入、配置变更重生成链接、
// 节点删除清订阅残留。启动与每 5 秒各跑一次（user_expiry.go 的循环）。
func reconcileSubNodes() {
	subReconcileMu.Lock()
	defer subReconcileMu.Unlock()
	// 与增删用户同一把锁：对账自动加入/刷新不能和删用户交错复活凭据。
	subMu.Lock()
	defer subMu.Unlock()
	nodes, err := listNodes()
	if err != nil {
		return
	}
	cur := map[string]*node{}
	var curFiles []string
	for _, n := range nodes {
		cur[n.File] = n
		curFiles = append(curFiles, n.File)
	}
	sort.Strings(curFiles)
	hashes := map[string]string{}
	for _, f := range curFiles {
		hashes[f] = nodeConfigHash(f)
	}

	var base subNodeBaseline
	blob, err := os.ReadFile(subNodeBaselinePath())
	if err != nil || json.Unmarshal(blob, &base) != nil {
		// 首次运行（或基线损坏）：只建基线，不回溯。
		_ = saveSubNodeBaseline(subNodeBaseline{Files: curFiles, Hashes: hashes})
		return
	}
	known := map[string]bool{}
	for _, f := range base.Files {
		known[f] = true
	}
	var added, changed, removed []string
	for _, f := range curFiles {
		if !known[f] {
			added = append(added, f)
		} else if base.Hashes[f] != hashes[f] {
			changed = append(changed, f)
		}
	}
	for _, f := range base.Files {
		if cur[f] == nil {
			// 文件还在但解析不了（面板外非原子编辑中间态）：不判删除，
			// 基线保留原条目，写完可读后按变更处理，不误刷订阅/误自动加入。
			if pathExists(filepath.Join(panelPaths().ConfDir, f)) {
				curFiles = append(curFiles, f)
				hashes[f] = base.Hashes[f]
				continue
			}
			removed = append(removed, f)
		}
	}
	sort.Strings(curFiles)
	// 待重试的自动加入（上轮到期/停用跳过或失败）本轮继续。
	joinFiles := append([]string{}, added...)
	for _, f := range base.PendingJoin {
		if cur[f] != nil && !strIn(joinFiles, f) {
			joinFiles = append(joinFiles, f)
		}
	}
	if len(joinFiles) == 0 && len(changed) == 0 && len(removed) == 0 {
		return
	}

	dirty := false
	// 配置变更（含面板外改动）：重生成该节点直连链接，保留 CDN / 隧道行。
	// 重生成失败保留旧哈希，下一轮重试，不推进基线吞掉失败。
	for _, f := range changed {
		changedLink, ok := regenNodeLinks(cur[f])
		if !ok {
			hashes[f] = base.Hashes[f]
			continue
		}
		if changedLink {
			dirty = true
		}
	}
	// 新节点：自动加入开了开关的本机订阅用户。加不了人的入站
	// （Snell / SS 单用户 / 临时隧道专用）不加入。
	var addable []string
	for _, f := range joinFiles {
		if nodeAddableUser(cur[f]) {
			addable = append(addable, f)
		}
	}
	pendingJoin := []string{}
	if len(addable) > 0 {
		joined, incomplete := autoJoinNewNodes(addable)
		if joined {
			dirty = true
		}
		if incomplete {
			pendingJoin = addable
		}
		for _, f := range added {
			log.Printf("订阅对账: 发现新节点 %s，已按自动加入设置处理", f)
		}
	}
	if len(removed) > 0 {
		dirty = true
		for _, f := range removed {
			log.Printf("订阅对账: 节点 %s 已不存在，订阅残留行已清理", f)
		}
	}
	if dirty {
		if err := rebuildSubFile(); err != nil {
			log.Printf("订阅对账: 重建主订阅失败，下一轮重试: %v", err)
			pendingJoin = addable
			for _, f := range changed {
				hashes[f] = base.Hashes[f]
			}
		} else if err := refreshUserSubs(); err != nil {
			log.Printf("订阅对账: 刷新用户订阅失败，下一轮重试: %v", err)
			pendingJoin = addable
			for _, f := range changed {
				hashes[f] = base.Hashes[f]
			}
			curFiles = append(curFiles, removed...)
			for _, f := range removed {
				hashes[f] = base.Hashes[f]
			}
			sort.Strings(curFiles)
		}
	}
	_ = saveSubNodeBaseline(subNodeBaseline{Files: curFiles, Hashes: hashes, PendingJoin: pendingJoin})
}

func saveSubNodeBaseline(b subNodeBaseline) error {
	blob, _ := json.MarshalIndent(b, "", "  ")
	return writeFileAtomic(subNodeBaselinePath(), append(blob, '\n'), 0600)
}

// regenNodeLinks 按当前配置重生成一个节点的直连链接。CDN / 隧道行保留
// （只跟 WS 路径与主用户凭据）；临时隧道专用入站、回环监听、没有主用户
// 的节点不重生成，避免造出连不上的直连行。返回链接文件是否变了。
func regenNodeLinks(n *node) (bool, bool) {
	if n == nil || n.Quick || len(n.Users) == 0 {
		return false, true
	}
	if n.Listen == "127.0.0.1" || n.Listen == "::1" {
		if n.PublicPort == 0 {
			return false, true
		}
	}
	main := n.Users[0]
	direct := buildNodeLinks(n, main, nil)
	if len(direct) == 0 {
		return false, true
	}
	// HY2 混淆参数不在 buildNodeLinks 里，存量直连行带 obfs 参数时补回。
	if n.Kind == "hysteria2" {
		if doc, err := readNodeDoc(n.File); err == nil {
			if ib := firstInbound(doc); ib != nil {
				if o := obj(ib["obfs"]); o != nil {
					pkt := hy2PktSizes{n.ObfsServerMin, n.ObfsServerMax, n.ObfsClientMin, n.ObfsClientMax}
					pkt, _ = pkt.normalize()
					body := addQueryParams(strings.Join(direct, "\n"), hy2ObfsLinkParams(str(o["type"]), str(o["password"]), pkt)...)
					direct = splitLinkLines(body)
				}
			}
		}
	}
	old := readNodeLinks(n)
	// HY2 端口跳跃 mport 只在链接文件里，重生成直连行时带回，不能吞掉。
	if n.Kind == "hysteria2" {
		for _, line := range old {
			if m := hy2MportRe.FindString(line); m != "" {
				direct = splitLinkLines(addQueryParams(strings.Join(direct, "\n"), m))
				break
			}
		}
	}
	var preserved []string
	for _, line := range old {
		if isPreservedLinkLine(line) {
			preserved = append(preserved, line)
		}
	}
	if n.Path != "" && len(preserved) > 0 {
		fixed := fixWSPathInLinks(strings.Join(preserved, "\n"), n.Path)
		var fl []string
		for _, l := range strings.Split(fixed, "\n") {
			if s := strings.TrimSpace(l); s != "" {
				fl = append(fl, s)
			}
		}
		if len(fl) == len(preserved) {
			preserved = fl
		}
	}
	// 保留行换上当前主用户凭据（面板外换了主用户 UUID/密码时跟上）。
	if doc, err := readNodeDoc(n.File); err == nil {
		if cred := userLineFor(doc, main.Name, main.UUID); cred != "" {
			for i, line := range preserved {
				preserved[i] = applyUserCred(line, cred, main.UUID)
			}
		}
	}
	next := append(append([]string{}, direct...), preserved...)
	if strings.Join(next, "\n") == strings.Join(old, "\n") {
		return false, true
	}
	if err := writeNodeLinks(n, next); err != nil {
		return false, false
	}
	log.Printf("订阅对账: 节点 %s 配置变更，链接已按当前配置重生成", n.File)
	return true, true
}

// autoJoinNewNodes 把开了自动加入的本机订阅用户加到新节点上。
// 单个用户失败不阻断其他人。返回是否有入站被改动、是否没加完
// （到期/停用跳过或加入失败，调用方留待下一轮重试补加）。
func autoJoinNewNodes(files []string) (bool, bool) {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.URLDir)
	if err != nil {
		return false, true
	}
	changed := false
	incomplete := false
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if !validUserName(name) || isXUserDir(name) {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(lp.URLDir, name, name+"-uuid"))
		if err != nil {
			continue
		}
		parts := strings.Split(strings.TrimSpace(string(blob)), "\n")
		if len(parts) < 2 || strings.TrimSpace(parts[1]) == "" {
			continue
		}
		uuid := strings.TrimSpace(parts[1])
		if !userAutoJoin(name) {
			continue
		}
		if userExpiredNow(name) || len(disabledTags(name)) > 0 {
			incomplete = true // 到期 / 停用期间不加入，留待恢复后补加
			continue
		}
		for _, f := range files {
			ok, err := addExistingUserToNode(name, uuid, f)
			if err != nil {
				log.Printf("订阅对账: 用户 %s 自动加入 %s 失败: %v", name, f, err)
				incomplete = true
				continue
			}
			if ok {
				changed = true
			}
		}
	}
	if changed {
		_ = applySingboxReload()
	}
	return changed, incomplete
}

// addExistingUserToNode 把已有订阅用户加到一个入站（含 ShadowTLS 内层、
// WireGuard peer）。已在里面返回 false。调用方负责 reload 与刷新订阅。
func addExistingUserToNode(name, uuid, file string) (bool, error) {
	doc, err := readNodeDoc(file)
	if err != nil {
		return false, err
	}
	if docHasUser(doc, name) {
		return false, nil
	}
	kind, number, _ := splitNodeFile(file)
	if kind == "snell" {
		return false, fmt.Errorf("Snell 不支持加用户")
	}
	if kind == "shadowtls" {
		inner := &node{File: file, Kind: kind, Number: number, Protocol: "shadowtls"}
		if _, err := ensureInnerSS(inner); err != nil {
			return false, err
		}
		if d2, err := readNodeDoc(file); err == nil {
			doc = d2
		}
		innerFile := innerSSFile(inner)
		if idoc, err := readNodeDoc(innerFile); err == nil && !docHasUser(idoc, name) {
			if err := addUserToInbound(firstInbound(idoc), name, uuid); err != nil {
				return false, err
			}
			if err := saveNodeDoc(innerFile, idoc); err != nil {
				return false, err
			}
		}
	}
	if isWGDoc(doc) {
		n := describeNode(file, doc)
		_, reused, err := addWGPeer(n, doc, name)
		if err != nil {
			return false, err
		}
		syncWGDocPeers(doc, n.Tag)
		if err := saveNodeDoc(file, doc); err != nil {
			if !reused {
				_, _ = removeWGPeer(n.Tag, name)
			}
			return false, err
		}
		return true, nil
	}
	ib := firstInbound(doc)
	if ib == nil {
		return false, fmt.Errorf("没有入站")
	}
	clone := cloneMap(ib)
	if clone == nil {
		return false, fmt.Errorf("配置复制失败")
	}
	if err := addUserToInbound(clone, name, uuid); err != nil {
		return false, err
	}
	if err := addUserToInbound(ib, name, uuid); err != nil {
		return false, err
	}
	if err := saveNodeDoc(file, doc); err != nil {
		return false, err
	}
	_ = addV2RayUser(name)
	return true, nil
}

// autoJoinNewNodes 跨 VPS 用户的新节点自动加入：每轮 check 向每台在线
// VPS 取入站清单，与 KnownNodes 基线比对，新增入站加进开了自动加入
// （默认开）的用户并标待同步，同一轮后面的同步步骤会推下去。某台首次
// 出现只建基线不回溯；离线机跳过，恢复后下一轮补。
func (m *xuserMgr) autoJoinNewNodes() {
	var ids []string
	if m.store != nil {
		for _, v := range m.store.views() {
			if v.Online {
				ids = append(ids, v.ID)
			}
		}
	} else {
		ids = []string{"local"}
	}
	for _, id := range ids {
		briefs, err := m.be.nodes(id)
		if err != nil {
			continue
		}
		var files []string
		for _, b := range briefs {
			files = append(files, b.File)
		}
		sort.Strings(files)
		m.mu.Lock()
		if m.data.KnownNodes == nil {
			m.data.KnownNodes = map[string][]string{}
		}
		known, seen := m.data.KnownNodes[id]
		m.data.KnownNodes[id] = files
		if !seen {
			_ = m.saveLocked()
			m.mu.Unlock()
			continue
		}
		knownSet := map[string]bool{}
		for _, f := range known {
			knownSet[f] = true
		}
		var added []string
		for _, f := range files {
			if !knownSet[f] {
				added = append(added, f)
			}
		}
		if len(added) == 0 {
			_ = m.saveLocked()
			m.mu.Unlock()
			continue
		}
		for _, u := range m.data.Users {
			if u.AutoJoinOff {
				continue
			}
			have := map[string]bool{}
			for _, n := range u.Nodes {
				if n.Server == id {
					have[n.File] = true
				}
			}
			// 这台正待整台摘除（编辑移除了它）：不自动加入，免得摘完
			// 留下永远不同步的孤儿选择。
			if st0 := u.Servers[id]; st0 != nil && st0.Pending == "remove" {
				continue
			}
			joined := false
			for _, f := range added {
				if !have[f] {
					u.Nodes = append(u.Nodes, xNode{Server: id, File: f})
					joined = true
				} else if st0 := u.Servers[id]; st0 != nil && strIn(st0.Missing, f) {
					// 节点删后同名重建：选择还在但标了 Missing，清掉并
					// 重新 apply，不然永远不重新挂凭据。
					var keep []string
					for _, mf := range st0.Missing {
						if mf != f {
							keep = append(keep, mf)
						}
					}
					st0.Missing = keep
					joined = true
				}
			}
			if joined {
				st := u.state(id)
				if st.Pending == "" {
					st.Pending = "apply"
				}
				log.Printf("订阅对账: 跨 VPS 用户 %s 自动加入 %s 的新节点 %v", u.Name, id, added)
			}
		}
		_ = m.saveLocked()
		m.mu.Unlock()
	}
}

func nowTime(m *xuserMgr) time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}
func nowUnix(m *xuserMgr) int64 { return nowTime(m).Unix() }
