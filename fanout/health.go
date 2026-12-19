package main

import (
	"log"
	"time"
)

const (
	healthInterval = 10 * time.Second
	healthFailures = 2 // 连续失败几次才判定掉线，避免网络抖动误杀
	healthTimeout  = 6 * time.Second
)

// WatchHealth 周期检查每条隧道是否还能出网，掉线的自动换节点重连。
// VPN Gate 是志愿者节点，运行中掉线很常见。
func (m *Manager) WatchHealth() {
	fails := map[int]int{}

	for range time.Tick(healthInterval) {
		for _, t := range m.Tunnels() {
			if t.status() != "up" {
				continue
			}
			if m.tunnelHealthy(t) {
				fails[t.Slot] = 0
				continue
			}

			fails[t.Slot]++
			if fails[t.Slot] < healthFailures {
				log.Printf("隧道 %d (%s) 探测失败 %d 次", t.Slot, t.nodeHost(), fails[t.Slot])
				continue
			}

			log.Printf("隧道 %d (%s) 已掉线，正在换节点重连", t.Slot, t.nodeHost())
			fails[t.Slot] = 0
			m.reconnect(t, t.nodeHost())
		}
	}
}

// tunnelHealthy 判断隧道是否还真的走在 VPN 上。
//
// 只看"能不能出网"是不够的：netns 通过 veth 走母机 NAT，
// openvpn 死掉后照样能出网，只是出口变回了母机 IP。
// 所以要比对出口 IP 是否仍是建立隧道时拿到的那个。
// 探测走多个源（L1-3）：单源一挂，全部 up 隧道会被集体判掉线重连。
func (m *Manager) tunnelHealthy(t *Tunnel) bool {
	got, err := probeExitIPViaNetns(t.nsName(), int(healthTimeout.Seconds()))
	if err != nil {
		return false
	}
	// 出口 IP 变了说明 VPN 已经断开，流量退回了母机
	return got == t.exitIP()
}

// reconnect 就地把一条隧道换到别的节点上，保持槽位与端口不变，
// 这样已经分发出去的客户端配置仍然可用。
//
// oldHost 必须是本次重连前那条隧道真正用着的节点名。调用方若已经
// 改过 t.Node（比如手动换节点），就要把改之前的名字传进来，
// 否则 rebind 找不到指向旧节点的分流规则，规则会指向一个不存在的出口。
//
// M1③(a)：先抢"正在重连"标志——Swap 可能正在换同一条隧道，
// 两路同时 bringUpPersist 会互相拆台。抢不到直接返回，
// 健康检查下一轮（10 秒后）会再试。
func (m *Manager) reconnect(t *Tunnel, oldHost string) {
	if !t.tryBeginReconnect() {
		return
	}
	m.reconnectClaimed(t, oldHost)
}

// reconnectClaimed 是 reconnect 的后半段：调用方已经抢到了重连标志
// （Swap 先抢再换节点），这里不再抢，收尾的 goroutine 负责放标志。
func (m *Manager) reconnectClaimed(t *Tunnel, oldHost string) {
	t.setStatus("starting")
	t.setErr("正在换节点重连")
	t.setExitIP("")

	// 动手之前先把"原来绑的是谁"落盘。
	//
	// 换节点是两步：连上新节点、再把分流规则改指过来。两步之间崩溃或重启的话，
	// 存盘的隧道已经是新节点、规则却还指着旧节点，规则就失效了。
	// 这条线索留在盘上，重启恢复时能照着把它接回来。
	t.setPrevHost(oldHost)
	if err := m.saveState(); err != nil {
		log.Printf("保存状态失败: %v", err)
	}

	if ovpn := t.ovpnCmd(); ovpn != nil && ovpn.Process != nil {
		_ = ovpn.Process.Kill()
		t.setOvpn(nil)
	}
	t.teardownNetns()

	go func() {
		// 重连收尾就放标志（M1③a）：不管成功失败都要放，
		// 否则这条隧道以后再也换不了节点。
		defer t.endReconnect()
		// 通知延后到 rebind/resync 之后：那两步会把规则改指到新节点，
		// 提前重建配置会因为规则还指着旧节点名而把它们跳过
		m.bringUpPersist(t, false, true)
		if t.status() != "up" {
			return
		}
		// 出站 tag 跟着节点名走，换了节点就要把原来指向它的规则改过去，
		// 否则规则会指向一个已经不存在的出站。
		if t.nodeHost() != oldHost {
			if err := m.rebind(oldHost, t); err != nil {
				log.Printf("重连后同步分流规则失败: %v", err)
				return
			}
		} else if err := m.resync(t); err != nil {
			// 节点名没变也要重写一次出站：隧道刚才不在 up 状态时
			// 指向它的规则被跳过了，现在要写回来。
			log.Printf("重连后重写 sing-box 出站失败: %v", err)
			return
		}
		// 规则已经跟过来了，标记可以清了
		t.setPrevHost("")
		if err := m.saveState(); err != nil {
			log.Printf("保存状态失败: %v", err)
		}
	}()
}
