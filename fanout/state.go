package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// persistedTunnel 是隧道在磁盘上的形态。
// 只存重建所需的信息，运行态（netns、进程、监听）重启后重新建立。
type persistedTunnel struct {
	Slot        int    `json:"slot"`
	Port        int    `json:"port"`
	HostName    string `json:"hostname"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	Config      string `json:"config"`
	// SOCKS5 凭据要存盘：用户已经把它分发给客户端了，重启后变掉等于全断
	SocksUser string `json:"socks_user,omitempty"`
	SocksPass string `json:"socks_pass,omitempty"`
	// PrevHost 非空表示上次换节点只做了一半：隧道已经指向新节点，
	// 但入站还绑在这个旧节点上。恢复时照着它把入站接回来。
	PrevHost string `json:"prev_host,omitempty"`
}

type persistedState struct {
	Tunnels []persistedTunnel `json:"tunnels"`
}

func statePath(dir string) string { return filepath.Join(dir, "state.json") }

// saveMu 串行化 saveState（M1①）：WatchHealth、Swap、Stop、
// bringUpPersist 都可能同时调 saveState；以前没锁、临时文件名
// 还固定是 state.json.tmp，两路并发写会互相覆盖、rename 后
// 出现半份文件。
var saveMu sync.Mutex

// saveState 把当前隧道写入磁盘，供重启后恢复。
func (m *Manager) saveState() error {
	saveMu.Lock()
	defer saveMu.Unlock()
	var st persistedState
	for _, t := range m.Tunnels() {
		// 只跳过用户主动停掉的。starting/failed 的隧道也要存：
		// 它们正在重连或等着重试，漏存会让重启后凭空少几个出口。
		if t.status() == "stopped" {
			continue
		}
		node := t.node()
		cred := t.credential()
		st.Tunnels = append(st.Tunnels, persistedTunnel{
			Slot:        t.Slot,
			Port:        t.port(),
			HostName:    node.HostName,
			CountryCode: node.CountryCode,
			Country:     node.Country,
			Config:      node.Config,
			SocksUser:   cred.User,
			SocksPass:   cred.Pass,
			PrevHost:    t.prevHostOf(),
		})
	}

	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	// 临时文件名带随机后缀（M1①）：固定名在并发写时会被另一路覆盖。
	tmp, err := os.CreateTemp(m.workDir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(blob); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0600); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, statePath(m.workDir)); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// restoreState 读回上次的隧道并逐条拉起。
// 节点配置一并存了盘，所以即使 VPN Gate 列表里该节点已消失也能重建。
func (m *Manager) restoreState() (int, error) {
	blob, err := os.ReadFile(statePath(m.workDir))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}

	var st persistedState
	if err := json.Unmarshal(blob, &st); err != nil {
		return 0, fmt.Errorf("解析状态文件失败: %w", err)
	}

	// 从当前节点列表补回地区、延迟等元数据；节点已下线时退回存盘的最小信息。
	// 走加锁快照：恢复现在跟网页接口、后台拉列表并发跑，直接读 m.nodes 是数据竞争。
	known := map[string]Node{}
	for _, n := range m.nodesSnapshot() {
		known[n.HostName] = n
	}

	for _, p := range st.Tunnels {
		node, ok := known[p.HostName]
		if !ok {
			// 节点已从 VPN Gate 列表消失，用存盘的信息重建
			node = Node{
				HostName:    p.HostName,
				CountryCode: p.CountryCode,
				Country:     p.Country,
			}
		}
		node.Config = p.Config
		// 从旧版本升上来的状态文件没有凭据字段，补一套新的
		cred := SocksCred{User: p.SocksUser, Pass: p.SocksPass}
		if cred.User == "" || cred.Pass == "" {
			gen, err := newSocksCred()
			if err != nil {
				return 0, fmt.Errorf("生成 SOCKS5 凭据失败: %w", err)
			}
			cred = gen
		}
		t := &Tunnel{
			Slot:   p.Slot,
			Port:   p.Port,
			Node:   node,
			Status: "starting",
			Cred:   cred,
		}
		t.setPrevHost(p.PrevHost)
		m.mu.Lock()
		m.tunnels[p.Slot] = t
		m.mu.Unlock()
		go m.restoreTunnel(t)
	}
	return len(st.Tunnels), nil
}

// restoreTunnel 拉起一条恢复出来的隧道，顺手把上次没做完的换节点收尾。
func (m *Manager) restoreTunnel(t *Tunnel) {
	prev := t.prevHostOf()
	m.bringUpPersist(t, true, true)
	if prev == "" || t.status() != "up" {
		return
	}
	// 上次换节点改完隧道就中断了，分流规则还指着旧节点。不接回来的话这些规则
	// 会一直被跳过，流量悄悄走原路由——用户看不出哪里不对。
	if err := m.rebind(prev, t); err != nil {
		log.Printf("恢复时把分流规则接回出口 %d 失败: %v", t.Slot, err)
		return
	}
	log.Printf("出口 %d 上次换节点没收尾，已把原来指向 %s 的分流规则接到 %s",
		t.Slot, prev, t.nodeHost())
	t.setPrevHost("")
	if err := m.saveState(); err != nil {
		log.Printf("保存状态失败: %v", err)
	}
}
