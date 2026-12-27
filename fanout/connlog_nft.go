package main

// 端口连接日志的 nftables 部分（v1.8.9 三）：
//
//   - 新连接日志：独立 base chain fanout_connlog_input（hook input priority 10，
//     排在端口地区限制 fanout_prov_input（-10）与防火墙 input/script_input（0）
//     之后：前面任何一条链 drop 掉的包到不了这里，accept 只结束那一条链、
//     包会继续走后面的 base chain，所以这里看到的就是“真正放进来的”新连接）。
//     每个开了日志的端口两条（tcp / udp），只记 ct state new、限速 20/秒：
//
//     iifname != "lo" ct state new tcp dport <port> limit rate 20/second burst 40 packets
//     log prefix "fanout-pc-<port> " level info comment "fanout_pc_<port>"
//
//     这条链只有 log、policy accept，不改变任何放行/拦截结果。
//   - 地区丢弃日志 + 计数器：写在 port_province_nft.go 的 drop 规则旁边
//     （开了日志的端口每条 drop 前一条限速 log「fanout-pd-<port> 」，drop 带 counter）。
//
// 全部走 applyNftScript（nft -c -f 校验后 nft -f 原子提交）+ saveNftRules。
// 开关变化、面板启动、分钟对账、防火墙动作之后都对一遍账：没有端口开日志
// 时整条链删掉。

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const connLogNftChain = "fanout_connlog_input"

func connLogNftComment(port int) string { return "fanout_pc_" + strconv.Itoa(port) }

var connLogNftMu sync.Mutex

// buildConnLogNftScript 生成新连接日志链的完整事务：ports 为空时删链
// （链不在就什么都不做），否则建链（不在时）→ flush → 每端口 tcp/udp 两条。
func buildConnLogNftScript(ports []int, chainExists bool) string {
	var b strings.Builder
	if len(ports) == 0 {
		if chainExists {
			fmt.Fprintf(&b, "flush chain inet filter %s\n", connLogNftChain)
			fmt.Fprintf(&b, "delete chain inet filter %s\n", connLogNftChain)
		}
		return b.String()
	}
	if !chainExists {
		fmt.Fprintf(&b, "add chain inet filter %s { type filter hook input priority 10; policy accept; }\n", connLogNftChain)
	}
	fmt.Fprintf(&b, "flush chain inet filter %s\n", connLogNftChain)
	for _, p := range ports {
		for _, proto := range []string{"tcp", "udp"} {
			fmt.Fprintf(&b, "add rule inet filter %s iifname != \"lo\" ct state new %s dport %d %s log prefix \"%s\" level info comment \"%s\"\n",
				connLogNftChain, proto, p, portProvLogLimit, portConnNewLogPrefix(p), connLogNftComment(p))
		}
	}
	return b.String()
}

// connLogNftMatches 核对 nft list chain 输出与想要的端口集合是否一致：
// 每个端口恰好 tcp/udp 两条带 log 的规则，没有别的端口、没有多余规则。
func connLogNftMatches(listing string, ports []int) bool {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	got := map[int]int{}
	for _, line := range strings.Split(listing, "\n") {
		i := strings.Index(line, `comment "fanout_pc_`)
		if i < 0 {
			continue
		}
		rest := line[i+len(`comment "fanout_pc_`):]
		j := strings.IndexByte(rest, '"')
		if j < 0 {
			return false
		}
		p, err := strconv.Atoi(rest[:j])
		if err != nil || !want[p] || !strings.Contains(line, `log prefix "fanout-pc-`) {
			return false
		}
		got[p]++
	}
	for _, p := range ports {
		if got[p] != 2 {
			return false
		}
	}
	return true
}

// connLogEnabledPortList 开了日志的端口（升序）。
func connLogEnabledPortList() []int {
	var out []int
	for p := range connLogEnabledPorts() {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// connLogNftState 最近一次对账结果（给接口/界面看）。
var connLogNftState struct {
	sync.Mutex
	ok  bool   // 新连接日志规则已在内核
	err string // 失败原因（没有 nft / 提交失败）
}

func connLogNftStatus() (bool, string) {
	connLogNftState.Lock()
	defer connLogNftState.Unlock()
	return connLogNftState.ok, connLogNftState.err
}

func setConnLogNftStatus(ok bool, err string) {
	connLogNftState.Lock()
	connLogNftState.ok, connLogNftState.err = ok, err
	connLogNftState.Unlock()
}

// connLogNftChainExists 内核里是否还留着端口连接日志链（fanout_connlog_input）。
// 分钟对账用：开关全关后如果上次 reconcile 提交失败（临时 nft 错误）留下
// 孤儿链，靠它发现并重试清理。
func connLogNftChainExists() bool {
	if !haveCmd("nft") {
		return false
	}
	_, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", connLogNftChain)
	return err == nil
}

// reconcileConnLogNft 按开关对账新连接日志链：一致不动；不一致整链重建
// 并持久化。没有 nft 时返回错误（界面明说只能靠 5 秒轮询）。
func reconcileConnLogNft() error {
	ports := connLogEnabledPortList()
	if !haveCmd("nft") {
		if len(ports) == 0 {
			setConnLogNftStatus(false, "")
			return nil
		}
		setConnLogNftStatus(false, "本机没有 nft 命令：新连接与地区丢弃记不了，只能靠 5 秒轮询记 TCP/UDP 连接")
		return fmt.Errorf("没有 nft 命令")
	}
	connLogNftMu.Lock()
	defer connLogNftMu.Unlock()
	listing, lerr := adminExec("nft", "-a", "list", "chain", "inet", "filter", connLogNftChain)
	exists := lerr == nil
	if len(ports) == 0 {
		setConnLogNftStatus(false, "")
		if !exists {
			return nil
		}
	} else if exists && connLogNftMatches(listing, ports) {
		setConnLogNftStatus(true, "")
		return nil
	}
	if len(ports) > 0 {
		if err := ensureNftBase(); err != nil {
			setConnLogNftStatus(false, "建 nft 表失败："+err.Error())
			return err
		}
	}
	if err := applyNftScript(buildConnLogNftScript(ports, exists)); err != nil {
		setConnLogNftStatus(false, "新连接日志规则提交失败："+err.Error())
		return err
	}
	if err := saveNftRules(); err != nil {
		// 内核里已生效，只是没持久化：重启后启动对账会再补上。
		setConnLogNftStatus(len(ports) > 0, "")
		return fmt.Errorf("新连接日志规则已生效，但保存 nft 规则失败：%v", err)
	}
	setConnLogNftStatus(len(ports) > 0, "")
	return nil
}

// nftPortProvDropCounters 读独立链里各端口 drop 规则的 counter 包数之和。
func nftPortProvDropCounters(ports []int) map[int]uint64 {
	if !haveCmd("nft") || len(ports) == 0 {
		return nil
	}
	out, err := adminExec("nft", "-a", "list", "chain", "inet", "filter", portProvChain)
	if err != nil {
		return nil
	}
	return parsePortProvDropCounters(out, ports)
}

// parsePortProvDropCounters 从 nft list 输出取每端口 drop 规则 counter 的 packets 之和
// （只算有 counter 的规则；端口没有带 counter 的规则就不出现在结果里）。
func parsePortProvDropCounters(listing string, ports []int) map[int]uint64 {
	res := map[int]uint64{}
	for _, p := range ports {
		for _, line := range portProvLinesOf(listing, p) {
			i := strings.Index(line, "counter packets ")
			if i < 0 {
				continue
			}
			f := strings.Fields(line[i+len("counter packets "):])
			if len(f) == 0 {
				continue
			}
			n, err := strconv.ParseUint(f[0], 10, 64)
			if err != nil {
				continue
			}
			res[p] += n
		}
	}
	return res
}
