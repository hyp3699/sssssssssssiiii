package main

// 跨 VPS 用户：每台 VPS（本机或子机）上的那一半。
// 主面板经 mTLS 调这几个接口，本机直接调同名函数：
//
//	GET  /api/xuser/nodes   可挂用户的入站
//	POST /api/xuser/apply   让用户恰好出现在给定的入站里（多的摘、少的加；delete 全摘），返回链接
//	POST /api/xuser/status  用户当前所在入站、链接和流量计数
//
// 加人复用「添加用户」的 addUserToInbound（ShadowTLS 内层 SS 一起加），
// 链接复用入站自己的链接文件换上用户凭据，与单机订阅用户同一套约定。

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type xNodeBrief struct {
	File string `json:"file"`
	Tag  string `json:"tag"`
	Kind string `json:"kind"`
	Port int    `json:"port"`
}

type xApplyReq struct {
	Name   string   `json:"name"`
	UUID   string   `json:"uuid"`
	Files  []string `json:"files"`
	Delete bool     `json:"delete,omitempty"`
}

type xApplyResp struct {
	Links []string `json:"links"`
	// JSON 只能走 sing-box JSON 订阅的出站（ShadowTLS：SS detour → ShadowTLS），v1.7.1 起
	JSON    []map[string]any `json:"json,omitempty"`
	Files   []string         `json:"files"`
	Missing []string         `json:"missing,omitempty"`
}

type xStatusUser struct {
	Name string `json:"name"`
	UUID string `json:"uuid"`
}

type xStatusReq struct {
	Users []xStatusUser `json:"users"`
}

type xUserStat struct {
	Total int64            `json:"total"`
	Files []string         `json:"files"`
	Links []string         `json:"links"`
	JSON  []map[string]any `json:"json,omitempty"`
}

type xStatusResp struct {
	Users map[string]xUserStat `json:"users"`
}

// xuserMarker 主面板上跨 VPS 用户目录里的标记文件（也给订阅服务读已用）。
func xuserMarker(name string) string {
	return filepath.Join(panelPaths().URLDir, name, name+"-xvps")
}

func isXUserDir(name string) bool { return validUserName(name) && pathExists(xuserMarker(name)) }

func validXUUID(u string) bool {
	if len(u) < 8 || len(u) > 64 {
		return false
	}
	for _, c := range u {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// nodeAddableUser 入站能不能挂订阅用户：Snell / SS 单用户方法加不了人，
// / 临时隧道专用入站是主用户自己的，都不自动加入、不列进跨 VPS 清单。
func nodeAddableUser(n *node) bool {
	if n == nil || n.Quick || n.Kind == "snell" || n.Protocol == "snell" {
		return false
	}
	if n.Protocol == "shadowsocks" && ssSingleUserMethod(n.Method) {
		return false
	}
	return true
}

// xuserNodesLocal 本机可挂用户的入站（加不了人的不列）。
func xuserNodesLocal() ([]xNodeBrief, error) {
	nodes, err := listNodes()
	if err != nil {
		return nil, err
	}
	out := []xNodeBrief{}
	for _, n := range nodes {
		if !nodeAddableUser(n) {
			continue
		}
		// SNI 分流入站只听回环后端，对外端口是 PublicPort（443）。
		port := n.Port
		if n.PublicPort > 0 {
			port = n.PublicPort
		}
		out = append(out, xNodeBrief{File: n.File, Tag: n.Tag, Kind: n.Kind, Port: port})
	}
	return out, nil
}

func docHasUser(doc map[string]any, name string) bool {
	if isWGDoc(doc) {
		_, ok := wgPeerOf(str(endpointOf(doc)["tag"]), name)
		return ok
	}
	for _, ib := range inboundsOf(doc) {
		for _, u := range inboundUserMaps(ib) {
			if userDisplayName(u) == name {
				return true
			}
		}
	}
	return false
}

// xuserFilesWith 本机哪些入站文件里有这个用户（不含 ShadowTLS 内层）。
func xuserFilesWith(name string) []string {
	nodes, _ := listNodes()
	var out []string
	for _, n := range nodes {
		doc, err := readNodeDoc(n.File)
		if err == nil && docHasUser(doc, name) {
			out = append(out, n.File)
		}
	}
	sort.Strings(out)
	return out
}

// managedNodeFiles 面板认得的入站文件（listNodes 的）加上 ShadowTLS 内层 SS；
// 配置目录里面板不认识的第三方 / 历史文件不碰。
func managedNodeFiles() ([]string, error) {
	nodes, err := listNodes()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range nodes {
		out = append(out, n.File)
		if n.Protocol == "shadowtls" {
			if inner := innerSSFile(n); nodeExists(inner) {
				out = append(out, inner)
			}
		}
	}
	return out, nil
}

// removeUserExcept 把用户从面板管理的入站里除 keep 以外的全部摘掉。
func removeUserExcept(name string, keep map[string]bool) (bool, error) {
	files, err := managedNodeFiles()
	if err != nil {
		return false, err
	}
	changed := false
	for _, fname := range files {
		if keep[fname] {
			continue
		}
		doc, err := readNodeDoc(fname)
		if err != nil {
			continue
		}
		// WireGuard：摘 peer 并同步配置（释放隧道地址）。
		if isWGDoc(doc) {
			tag := str(endpointOf(doc)["tag"])
			if _, ok := wgPeerOf(tag, name); !ok {
				continue
			}
			if _, err := removeWGPeer(tag, name); err != nil {
				return changed, err
			}
			syncWGDocPeers(doc, tag)
			if err := saveNodeDoc(fname, doc); err != nil {
				return changed, fmt.Errorf("%s: %w", fname, err)
			}
			changed = true
			continue
		}
		dirty := false
		for _, ib := range inboundsOf(doc) {
			users, _ := ib["users"].([]any)
			if users == nil {
				continue
			}
			var kept []any
			hit := false
			for _, u := range users {
				if o := obj(u); o != nil && userDisplayName(o) == name {
					hit = true
					continue
				}
				kept = append(kept, u)
			}
			if hit {
				if kept == nil {
					kept = []any{}
				}
				ib["users"] = kept
				dirty = true
			}
		}
		if dirty {
			if err := saveNodeDoc(fname, doc); err != nil {
				return changed, fmt.Errorf("%s: %w", fname, err)
			}
			changed = true
		}
	}
	return changed, nil
}

// xuserJSONOutbounds 用户在给定入站里的 JSON 订阅出站（ShadowTLS 与 WireGuard）。
func xuserJSONOutbounds(name string, files []string) []map[string]any {
	want := map[string]bool{}
	for _, f := range files {
		want[f] = true
	}
	out := []map[string]any{}
	nodes, _ := listNodes()
	for _, n := range nodes {
		if !want[n.File] {
			continue
		}
		switch n.Protocol {
		case "shadowtls":
			out = append(out, shadowtlsOutboundsForUser(n, name)...)
		case "wireguard":
			if ep := wgEndpointOutbound(n, name); ep != nil {
				out = append(out, ep)
			}
		}
	}
	return out
}

// jsonOnlyLink 单条链接用不了、只能走 JSON 订阅的（shadowtls:// 没有内层 SS，连上也走不通）。
func jsonOnlyLink(line string) bool { return strings.HasPrefix(line, "shadowtls://") }

// xuserLinks 用户在给定入站上的链接：入站自己的链接换上用户凭据。
func xuserLinks(name, uuid string, files []string) []string {
	lp := panelPaths()
	links := []string{}
	for _, f := range files {
		kind, number, ok := splitNodeFile(f)
		if !ok || kind == "shadowtls" { // ShadowTLS 走 JSON 订阅，见 xuserJSONOutbounds
			continue
		}
		doc, err := readNodeDoc(f)
		if err != nil {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(lp.URLDir, fmt.Sprintf("%s-%d.txt", kind, number)))
		if err != nil {
			continue
		}
		cred := userLineFor(doc, name, uuid)
		if cred == "" {
			continue
		}
		for _, line := range strings.Split(string(blob), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || !linkUsable(line) || jsonOnlyLink(line) {
				continue
			}
			links = append(links, applyUserCred(line, cred, uuid))
		}
	}
	return links
}

// xuserApplyLocal 让用户恰好挂在 req.Files 上（本机已不存在的入站跳过、记在 missing）。
// 先在副本上试加一遍，任一入站加不了人就整体拒绝，一个都不写。
func xuserApplyLocal(req xApplyReq) (xApplyResp, error) {
	name, uuid := strings.TrimSpace(req.Name), strings.TrimSpace(req.UUID)
	if !validUserName(name) {
		return xApplyResp{}, errors.New("用户名无效")
	}
	if !req.Delete && !validXUUID(uuid) {
		return xApplyResp{}, errors.New("UUID 无效")
	}
	lp := panelPaths()
	if pathExists(filepath.Join(lp.URLDir, name)) && !isXUserDir(name) {
		return xApplyResp{}, fmt.Errorf("用户名 %s 与本机订阅用户重名", name)
	}
	subMu.Lock()
	defer subMu.Unlock()

	resp := xApplyResp{Links: []string{}, Files: []string{}}
	want := map[string]bool{}
	keep := map[string]bool{}
	if !req.Delete {
		for _, f := range req.Files {
			if !validNodeFile(f) {
				return resp, fmt.Errorf("非法的入站文件 %q", f)
			}
			if !nodeExists(f) {
				resp.Missing = append(resp.Missing, f)
				continue
			}
			want[f] = true
			keep[f] = true
		}
	}
	type target struct {
		file string
		doc  map[string]any
	}
	var targets []target
	files := make([]string, 0, len(want))
	for f := range want {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		doc, err := readNodeDoc(f)
		if err != nil {
			return resp, fmt.Errorf("%s 读取失败: %w", f, err)
		}
		kind, number, _ := splitNodeFile(f)
		quickDedicated := pathExists(filepath.Join(lp.QuickDir, fmt.Sprintf("%s-%d.dedicated", kind, number)))
		if kind == "snell" || quickDedicated || !nodeAddableUser(describeNode(f, doc)) {
			// 加不了人的入站（Snell / SS 单用户 / 临时隧道专用）跳过并报
			// Missing，不整台 apply 失败卡死其他节点同步。
			resp.Missing = append(resp.Missing, f)
			delete(want, f)
			delete(keep, f)
			continue
		}
		if kind == "shadowtls" {
			inner := &node{File: f, Kind: kind, Number: number, Protocol: "shadowtls"}
			if _, err := ensureInnerSS(inner); err != nil {
				return resp, fmt.Errorf("%s 内层 SS 自愈失败: %w", f, err)
			}
			if d2, err := readNodeDoc(f); err == nil {
				doc = d2
			}
			innerFile := innerSSFile(inner)
			keep[innerFile] = true
			if idoc, err := readNodeDoc(innerFile); err == nil && !docHasUser(idoc, name) {
				targets = append(targets, target{file: innerFile, doc: idoc})
			}
		}
		if !docHasUser(doc, name) {
			targets = append(targets, target{file: f, doc: doc})
		}
	}
	// 跳过的加不了人入站从 files 里也去掉，resp.Files 只报真挂上的。
	files = files[:0]
	for f := range want {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, t := range targets {
		if isWGDoc(t.doc) {
			// WireGuard 干跑只校验网段还有空位。
			subnet := wgSubnetOf(endpointOf(t.doc))
			if subnet == nil {
				return resp, fmt.Errorf("%s: 隧道网段读不出来（address 字段异常）", t.file)
			}
			if _, err := wgAllocAddress(subnet, wgUsedAddresses(str(endpointOf(t.doc)["tag"]), endpointOf(t.doc))); err != nil {
				return resp, fmt.Errorf("%s: %w", t.file, err)
			}
			continue
		}
		ib := firstInbound(t.doc)
		if ib == nil {
			return resp, fmt.Errorf("%s: 没有入站", t.file)
		}
		clone := cloneMap(ib)
		if clone == nil {
			return resp, fmt.Errorf("%s: 配置复制失败", t.file)
		}
		if err := addUserToInbound(clone, name, uuid); err != nil {
			return resp, fmt.Errorf("%s: %w", t.file, err)
		}
	}
	changed, err := removeUserExcept(name, keep)
	if err != nil {
		return resp, err
	}
	for _, t := range targets {
		if isWGDoc(t.doc) {
			n := describeNode(t.file, t.doc)
			_, reused, err := addWGPeer(n, t.doc, name)
			if err != nil {
				return resp, fmt.Errorf("%s: %w", t.file, err)
			}
			syncWGDocPeers(t.doc, n.Tag)
			if err := saveNodeDoc(t.file, t.doc); err != nil {
				if !reused {
					_, _ = removeWGPeer(n.Tag, name)
				}
				return resp, fmt.Errorf("%s: %w", t.file, err)
			}
			changed = true
			continue
		}
		if err := addUserToInbound(firstInbound(t.doc), name, uuid); err != nil {
			return resp, fmt.Errorf("%s: %w", t.file, err)
		}
		if err := saveNodeDoc(t.file, t.doc); err != nil {
			return resp, fmt.Errorf("%s: %w", t.file, err)
		}
		changed = true
	}
	if req.Delete {
		_ = removeV2RayUser(name)
		_ = deleteUserTrafficData(name)
	} else if len(files) > 0 {
		_ = addV2RayUser(name)
	}
	if changed {
		_ = applySingboxReload()
	}
	resp.Files = files
	if !req.Delete {
		resp.Links = xuserLinks(name, uuid, files)
		resp.JSON = xuserJSONOutbounds(name, files)
	}
	return resp, nil
}

// xuserTrafficLocal 本机流量统计里这个用户的累计用量（total，没有就上下行相加）。
func xuserTrafficLocal() map[string]int64 {
	var st struct {
		Users map[string]map[string]any `json:"users"`
	}
	_ = readJSONFile(panelPaths().TrafficState, &st)
	out := map[string]int64{}
	for name, s := range st.Users {
		t := toInt64(s["total"])
		if t == 0 {
			t = toInt64(s["uplink"]) + toInt64(s["downlink"])
		}
		out[name] = t
	}
	return out
}

func xuserStatusLocal(req xStatusReq) xStatusResp {
	traffic := xuserTrafficLocal()
	out := xStatusResp{Users: map[string]xUserStat{}}
	for _, u := range req.Users {
		if !validUserName(u.Name) {
			continue
		}
		files := xuserFilesWith(u.Name)
		st := xUserStat{Total: traffic[u.Name], Files: files, Links: []string{}}
		if files == nil {
			st.Files = []string{}
		}
		if validXUUID(u.UUID) {
			st.Links = xuserLinks(u.Name, u.UUID, files)
			st.JSON = xuserJSONOutbounds(u.Name, files)
		}
		out.Users[u.Name] = st
	}
	return out
}

// ---- HTTP（每台 VPS 都挂：本机面板与独立子机） ----

func handleXUserNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET"})
		return
	}
	nodes, err := xuserNodesLocal()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

func handleXUserApply(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req xApplyReq
	if !c.decode(&req) {
		return
	}
	resp, err := xuserApplyLocal(req)
	if err != nil {
		c.fail(http.StatusOK, "%s", safeErrText(err.Error()))
		return
	}
	c.ok(resp)
}

func handleXUserStatus(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var req xStatusReq
	if !c.decode(&req) {
		return
	}
	if len(req.Users) > 1000 {
		c.fail(http.StatusBadRequest, "用户太多")
		return
	}
	c.ok(xuserStatusLocal(req))
}
