package main

// 用户到期时间 + IP 限制（与限速/流量限制同在「限速/流量」弹窗里设置）。
//
// 到期：user_manager/user_limits.json 按用户名存 expire_at（YYYY-MM-DD，
// 当天有效、次日 0 点停用）。停用 = 把该用户从各入站 users 里摘掉并把
// 原凭据备份在同一文件的 saved 里；续期（改到未来日期或清空）按备份
// 原样放回。只 reload，不重启 sing-box。订阅侧：sub_service.py 与
// JSON 订阅都查这份文件，已过期只下发流量备注行、不下发节点。
// 与流量到量停用的协调：两边各存各的备份、只恢复自己摘掉的；
// 对账每分钟跑一次幂等收敛——流量服务在过期期间把人恢复了，
// 下一轮对账会再摘掉；到期恢复时流量备份还在，人继续停用，
// 等流量解除后由流量服务恢复。手动删用户时整条记录一起删，
// 到期恢复不会把已删用户复活（was_subscriber 再兜一层）。
//
// IP 限制：sing-box 的 clash_api /connections 不带用户名（v1.14.9 实测
// metadata 只有 sourceIP/type 等），但 matched rule 会原样带出
// "auth_user=<用户名> => route(limit-users)"。所以 IP 受限用户和限速
// 用户一样走 bandwidth-limiter 出站（内部 route 复制分流规则，
// 分流照常），且 limiter 的 route 规则改成每用户一条，规则字段
// 就能认出连接属于谁。新内核（探到 inbound_ip_limits 标记）
// 下发 users[].ip_limit / inbound_ip_limits，超限新连接在拨号前
// 直接拒绝、已有连接不踢、名额释放宽限 90 秒；旧内核不下发
// 这些字段（unknown field 会 FATAL），靠面板每 3 秒拉一次
// /connections 按用户数不同来源 IP、DELETE 超限连接兜底
// （超限 IP 重连后约 3 秒内会被再踢，实际用不了）。轮询在
// 新内核下也保留作兜底。需要带 bandwidth-limiter 的内核
// （与限速同一要求），
// clash_api 由面板自动在 config.json 里开（127.0.0.1:9095 + 随机
// secret）；已有 clash_api 配置时沿用现有的。经 CDN / 隧道 /
// SNI 分流的节点靠真实 IP 还原（trusted_source_header / PROXY
// protocol，新内核才有）认连接，旧内核下认不出、限制不生效。
//
// 节点 IP 限制（整个节点总 IP 上限，2026-12-24 huang 拍板由
// 「每用户在该节点上限」改过来，存量数值不变、直接按新语义生效）：
// 同一份 user_limits.json 的 nodes 段按入站文件名存上限，该节点
// 全部用户、无用户身份的流量合计不同来源 IP 不超过上限。连接属于
// 哪个节点从 clash_api 的 metadata.type 认（"vless/vless-1" 后半段
// 是入站 tag，v1.14.7 本地实测）；limiter 的 route 另有一条
// inbound 规则把受限节点全部流量送进 limiter（见 limiter.go），
// 内核 inbound_ip_limits 按 tag 判定节点总量，不需要 auth_user，
// 所以 Snell / SS 单用户方法这类共享密钥入站也能设。受限节点上
// 的全部用户仍进 limiter 占位名单（内核 users 策略按 auth_user
// 找策略，名单外会被断开），无 auth_user 流量靠空名占位。
// 与用户级限制叠加：两边都判定，任一超限就踢（实际取更严的）。
// WireGuard（来源地址是隧道内 /32、认不出真实客户端 IP）不
// 生效，设置入口禁用并报错，不存假限制。cf 隧道 / CDN / 固定
// 隧道靠 trusted_source_header+peers 还原真实 IP、SNI 分流偷
// 自己靠 PROXY protocol 还原：新内核（探到对应标记）解禁可设，
// 旧内核禁用并说明需更新内核（见 nodeIPLimitBlockReason）。

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// userLimitEntry 是一个用户的到期 / IP 限制记录。
type userLimitEntry struct {
	ExpireAt         string             `json:"expire_at,omitempty"` // YYYY-MM-DD，空 = 不限期
	IPLimit          int                `json:"ip_limit,omitempty"`  // 同时在线 IP 上限，0 = 不限
	DisabledByExpire bool               `json:"disabled_by_expire,omitempty"`
	WasSubscriber    bool               `json:"was_subscriber,omitempty"` // 停用时是订阅用户（删了就别复活）
	Saved            []savedInboundUser `json:"saved,omitempty"`          // 到期摘掉的凭据备份
}

// savedInboundUser 是从某个入站文件摘掉的一条用户凭据。
// 单用户协议（Snell 顶层 psk / Shadowsocks 单用户方法顶层 password）
// 没有 users[]，另存顶层凭据；naive / shadowtls 等最后一个用户摘掉后
// users[] 为空会过不了 check 或变成无认证开放代理，此时临时补一个随机
// 占位用户，原样记在 Placeholder，恢复时按它删掉。
type savedInboundUser struct {
	File         string         `json:"file"`
	InboundIndex int            `json:"inbound_index"`
	User         map[string]any `json:"user,omitempty"`
	// SingleKind 非空表示这是单用户入站：snell / shadowsocks。
	SingleKind  string `json:"single_kind,omitempty"`
	Psk         string `json:"psk,omitempty"`
	Method      string `json:"method,omitempty"`
	Password    string `json:"password,omitempty"`
	HadPassword bool   `json:"had_password,omitempty"`
	HadMethod   bool   `json:"had_method,omitempty"`
	// Placeholder 是到期时临时插入的随机占位用户（原凭据无法连入）。
	Placeholder map[string]any `json:"placeholder,omitempty"`
	// TopPassword 是 ShadowTLS v2 顶层登录口令被轮换前的原值。
	TopPassword string `json:"top_password,omitempty"`
	TopChanged  bool   `json:"top_changed,omitempty"`
}

type userLimitStore struct {
	Users map[string]*userLimitEntry `json:"users"`
	// Nodes 是节点 IP 限制：入站文件名 → 整个节点同时在线 IP 总上限（0/缺失 = 不限）。
	Nodes map[string]int `json:"nodes,omitempty"`
	// NodeProvinces 是节点连接限制（中国省份白名单）：入站文件名 → 规范省份简称列表；
	// 空/缺失 = 不限（见 node_province.go）。
	NodeProvinces map[string][]string `json:"node_provinces,omitempty"`
	// PortProvinces 是端口级连接地区限制（防火墙 nftables 层，按端口对任意服务
	// 生效，与节点级 node_provinces 互相独立）：端口号字符串 → 规范省份简称列表；
	// 空/缺失 = 不限（见 port_province_nft.go）。
	PortProvinces map[string][]string `json:"port_provinces,omitempty"`
	// PanelProvinces 是面板访问地区限制：只允许这些省份的 IP 打开面板
	// （含登录页，见 panel_region.go）；空/缺失 = 不限。sb.sh 的
	// 「清除 IP 和地区限制」清这个字段。
	PanelProvinces []string `json:"panel_provinces,omitempty"`
	// PortProvinceModes 是端口地区限制的判定方式：端口号字符串 →
	// "nginx"（nginx 层按还原真实 IP 判定）/ 缺失 = nftables 防火墙判定。
	PortProvinceModes map[string]string `json:"port_province_modes,omitempty"`
	// PortLimitOr 是端口「允许连接的 IP」与「连接地区限制」的组合方式：
	// 端口号字符串 → true 表示或逻辑（满足其中一个就放行，界面开关
	// 「两个都满足」关闭）；缺失/false = 与逻辑（两个都满足才放行，
	// 开关默认开启，老数据升级语义不变）。见 port_limit_combine.go。
	PortLimitOr map[string]bool `json:"port_limit_or,omitempty"`
	// PortCustomIPs 是 nginx 网页端口的「特定 IP」限制：端口号字符串 →
	// IP/CIDR 列表。这类端口套 CDN 时防火墙看到的是边缘 IP，特定 IP
	// 必须在 nginx 层按还原的真实 IP 判定（见 nginx_realip.go），
	// 防火墙只放「特定 IP ∪ 三家 CDN 段」（v1.9.9 起 CF，v1.10.0 三家）；非 nginx 端口的特定 IP 仍在防火墙判定、
	// 不进这个字段。空/缺失 = 无。sb.sh 清除限制时清这个字段。
	PortCustomIPs map[string][]string `json:"port_custom_ips,omitempty"`
	// ProvinceOfflineOnly 是连接限制的「纯离线模式」：开启后离线库未命中
	// 不再调用在线接口（不向 ipwho.is 等外发客户端 IP），直接放行。
	// 缺失/false = 关闭，保持旧行为。
	ProvinceOfflineOnly bool `json:"province_offline_only,omitempty"`
	// ProvinceOfficialSourcesOnly 是离线分省库的「仅官方 GitHub 源」：开启后
	// 只从 raw.githubusercontent.com / github.com 下载，禁用第三方 gh-proxy 镜像。
	// 缺失/false = 关闭，保持旧行为。
	ProvinceOfficialSourcesOnly bool `json:"province_official_sources_only,omitempty"`
}

// userLimitsPath 是到期/IP 限制存储（与限速/流量同在 user_manager 下）。
func userLimitsPath() string {
	return filepath.Join(panelPaths().UserManagerDir, "user_limits.json")
}

var userLimitMu sync.Mutex

// limitSaveMu 串行化限制类保存的完整事务（读旧值 → 写状态 → 下发 →
// 失败回滚）：userLimitMu 只护文件读写，并发保存时后完成者的回滚会把
// 先完成者的新状态盖回旧值。setUserLimit / setNodeIPLimit /
// setNodeProvinces 全程持有它。
var limitSaveMu sync.Mutex

func loadUserLimits() *userLimitStore {
	st := &userLimitStore{Users: map[string]*userLimitEntry{}, Nodes: map[string]int{}, NodeProvinces: map[string][]string{}, PortProvinces: map[string][]string{}}
	blob, err := os.ReadFile(userLimitsPath())
	if err != nil {
		return st
	}
	if json.Unmarshal(blob, st) != nil || st.Users == nil {
		st.Users = map[string]*userLimitEntry{}
	}
	if st.Nodes == nil {
		st.Nodes = map[string]int{}
	}
	if st.NodeProvinces == nil {
		st.NodeProvinces = map[string][]string{}
	}
	if st.PortProvinces == nil {
		st.PortProvinces = map[string][]string{}
	}
	return st
}

func saveUserLimits(st *userLimitStore) error {
	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(userLimitsPath(), append(blob, '\n'), 0600)
}

// userLimitOf 取一个用户的记录（没有返回零值）。
func userLimitOf(name string) userLimitEntry {
	if e := loadUserLimits().Users[name]; e != nil {
		return *e
	}
	return userLimitEntry{}
}

// parseExpireDate 解析 YYYY-MM-DD（本地时区当天 0 点）。
func parseExpireDate(s string) (time.Time, error) {
	return time.ParseInLocation("2006-01-02", strings.TrimSpace(s), time.Local)
}

// entryExpired 到期日当天有效，次日 0 点起算过期。
func entryExpired(e *userLimitEntry, now time.Time) bool {
	if e == nil || strings.TrimSpace(e.ExpireAt) == "" {
		return false
	}
	d, err := parseExpireDate(e.ExpireAt)
	if err != nil {
		return false // 存坏了不误停用户，界面上改掉即可
	}
	return !now.Before(d.AddDate(0, 0, 1))
}

// expireDaysLeft 剩余天数（含到期日当天）；不限期返回 -1，已过期返回 0。
func expireDaysLeft(e *userLimitEntry, now time.Time) int {
	if e == nil || strings.TrimSpace(e.ExpireAt) == "" {
		return -1
	}
	d, err := parseExpireDate(e.ExpireAt)
	if err != nil {
		return -1
	}
	end := d.AddDate(0, 0, 1)
	if !now.Before(end) {
		return 0
	}
	// 向上取整且最低 1：到期日最后 1 小时还没过期，不能显示剩 0 天。
	days := int((end.Sub(now) + 24*time.Hour - 1) / (24 * time.Hour))
	if days < 1 {
		days = 1
	}
	return days
}

// userExpiredNow 订阅下发前查：这个用户现在是否已过期。
func userExpiredNow(name string) bool {
	return entryExpired(loadUserLimits().Users[name], time.Now())
}

// ipLimitedUsers 返回 IP 受限用户集合（limiter 生成与轮询共用）。
func ipLimitedUsers() map[string]int {
	out := map[string]int{}
	for name, e := range loadUserLimits().Users {
		if e != nil && e.IPLimit > 0 {
			out[name] = e.IPLimit
		}
	}
	return out
}

// nodeIPLimits 返回节点 IP 限制（入站文件名 → 节点总 IP 上限）。
func nodeIPLimits() map[string]int {
	out := map[string]int{}
	for file, limit := range loadUserLimits().Nodes {
		if limit > 0 {
			out[file] = limit
		}
	}
	return out
}

// nodeIPLimitOf 取一个节点的总 IP 上限（0 = 不限）。
func nodeIPLimitOf(file string) int {
	return loadUserLimits().Nodes[file]
}

// refreshNodeEdgeEvidence 写路径（保存设备连接数量/省份限制前）用：
// 节点没被识别为 CDN/隧道、而传输带不了还原字段或内核不支持时，如果
// 还没有边缘来源证据就主动短超时读一次 clash_api /connections 刷新
// （trusted_diag.go）。否则新节点第一次设限制时证据表永远为空
// （pollIPLimits 在没限制/没日志时不拉连接表），拦不住首次给手动 CDN
// 节点设限制；没有 clash_api 配置时快速跳过。展示路径不调，只读缓存。
func refreshNodeEdgeEvidence(n *node) {
	if n == nil || n.Tag == "" || n.Kind == wgKind {
		return
	}
	if !nodeBehindProxy(n) && (!nodeTrustedSourceCapable(n) || !trustedSourceReady()) &&
		!proxyEdgeSeenRecently(n.Tag, time.Now()) {
		refreshProxyEdgeEvidence(time.Now())
	}
}

// nodeIPLimitBlockReason 节点为什么不能设节点总 IP 上限（空 = 可以设）。
// 节点总量口径不需要 auth_user：Snell / Shadowsocks 单用户方法等
// 共享密钥入站是普通 inbounds[] 入站，来源 IP 是真实客户端地址，
// route 的 inbound 规则能把流量送进 limiter、clash_api 的
// metadata.type 能认出节点 tag，所以解禁。只有来源 IP 认不出真实
// 客户端的节点设了也不生效，入口禁用并说明，不存假限制。
func nodeIPLimitBlockReason(n *node) string {
	return nodeLimitBlockReasonFor(n, "设备连接数量")
}

// nodeProvinceLimitBlockReason 节点为什么不能设连接限制（省份白名单）：
// 与设备连接数量同一套来源 IP 可认性判定，但文案明说省份，不拿设备
// 连接数量的说法糊弄（用户在连接限制弹窗里看到的应是省份口径）。
func nodeProvinceLimitBlockReason(n *node) string {
	return nodeLimitBlockReasonFor(n, "连接限制（省份白名单）")
}

func nodeLimitBlockReasonFor(n *node, label string) string {
	if n.Kind == wgKind {
		// WG 是 endpoint，流量进 route 后来源地址是隧道内地址
		// （每 peer 一个 /32，见 wireguard.go buildWGDoc），不是
		// 客户端真实 IP：数不同来源地址数的是活跃 peer 数，
		// 同一 peer 换真实 IP 仍算一个、多个 peer 各算一个，
		// 与「节点总 IP 上限」不是一回事，不能拿来冒充。
		return "WireGuard 进来的来源地址是隧道内地址（每用户一个），认不出真实客户端 IP，节点" + label + "不支持"
	}
	if n.Protocol == "shadowtls" || n.Kind == "shadowtls" {
		// ShadowTLS 入站 detour 到内层 SS 入站，真实流量由内层 SS 的
		// 入站 tag 承载（见 nodes_shadowtls.go）：limiter 的 inbound /
		// inbound_ip_limits / inbound_allowed_provinces 都按入站 tag 匹配，
		// 按 ShadowTLS 节点自己的 tag 判定不会命中，设了也不生效。
		// 用户级设备连接数量上限按 auth_user 判，不受影响。
		shadowLabel := label
		if !strings.Contains(label, "省份") {
			shadowLabel = "设备连接数量上限与省份白名单"
		}
		return "ShadowTLS 通过 detour 改写入站 tag，节点级" + shadowLabel + "无法按该节点 tag 生效（用户级设备连接数量上限仍可用）"
	}
	// 边缘来源证据只读缓存：列表/详情（loadNode→fillNodeRuntime）每次
	// 都会算这里，不能在展示路径上拉 /connections（v1.9.9 修 eb8dce8
	// 回归）。写路径（保存限制前）先调 refreshNodeEdgeEvidence 再判。
	var reasons []string
	if nodeBehindProxy(n) {
		// CDN / 固定隧道 / cf 临时隧道（含非专用入站经 API 启的
		// Quick，链接备注「临时隧道-」）：新内核下发
		// trusted_source_header+peers 还原真实 IP 后解禁；旧
		// 内核只有无对端校验的旧布尔，直连流量能伪造头绕过，
		// 保持禁用。传输带不了还原字段的（手改链接挂到 tcp
		// 类入站上）新内核也解不了。
		kinds := strings.Join(nodeProxyKinds(n), " / ")
		switch {
		case !nodeTrustedSourceCapable(n):
			reasons = append(reasons, "该节点已开 "+kinds+"，但这类传输带不了真实 IP 还原字段，认不出真实 IP，"+label+"不支持")
		case !trustedSourceReady():
			reasons = append(reasons, "该节点已开 "+kinds+"，当前内核不支持真实 IP 还原（trusted_source_header），认不出真实 IP，"+label+"暂不支持；在系统页更新 sing-box 内核后可设（同版本号也要重装最新包）")
		}
	}
	if !nodeBehindProxy(n) && proxyEdgeSeenRecently(n.Tag, time.Now()) &&
		(!nodeTrustedSourceCapable(n) || !trustedSourceReady()) {
		// 没识别成 CDN 节点，但最近一小时来源 IP 明明是 Cloudflare
		// 边缘（trusted_diag.go 的证据）：流量经 CDN 进来，而传输带
		// 不了还原字段 / 内核不支持新字段，限制只会按边缘 IP 判、
		// 把所有人拒掉，不让设。
		if !nodeTrustedSourceCapable(n) {
			reasons = append(reasons, "该节点最近的来源 IP 是 Cloudflare 边缘地址（流量经 CDN 进来），但这类传输带不了真实 IP 还原字段，认不出真实 IP，"+label+"不支持")
		} else {
			reasons = append(reasons, "该节点最近的来源 IP 是 Cloudflare 边缘地址（流量经 CDN 进来），当前内核不支持真实 IP 还原（trusted_source_header），认不出真实 IP，"+label+"暂不支持；在系统页更新 sing-box 内核后可设（同版本号也要重装最新包）")
		}
	}
	if n.SelfStealMode == selfStealModeSNI && !proxyProtocolReady() {
		// SNI 分流偷自己：新内核入站收 PROXY 头还原真实 IP 后
		// 解禁（stream 改直指 Reality 入站，见
		// syncSelfStealProxyForm）；旧内核只能剥头中转、来源
		// 恒为 127.0.0.1，保持禁用。
		reasons = append(reasons, "SNI 分流的偷自己节点当前内核不支持 PROXY protocol 还原真实 IP，来源 IP 被剥成 127.0.0.1，"+label+"暂不支持；在系统页更新 sing-box 内核后可设（同版本号也要重装最新包）")
	}
	return strings.Join(reasons, "；")
}

// setNodeIPLimit 设置节点总 IP 上限（0 = 关闭）。与用户级限制
// 同一档：检测+踢超限，需 -xhttp-limiter 内核，不支持直接报错。
func setNodeIPLimit(file string, limit int) error {
	limitSaveMu.Lock()
	defer limitSaveMu.Unlock()
	if limit < 0 || limit > 100 {
		return fmt.Errorf("设备连接数量填 0–100（0 = 不限）")
	}
	n, _, err := loadNode(file)
	if err != nil {
		return err
	}
	if limit > 0 {
		refreshNodeEdgeEvidence(n)
		if reason := nodeIPLimitBlockReason(n); reason != "" {
			return fmt.Errorf("%s", reason)
		}
		if !speedReady() {
			return fmt.Errorf("当前 sing-box 内核不支持设备连接数量，请先换成带 bandwidth-limiter 的 -xhttp-limiter 版本")
		}
		// CDN/隧道/SNI 节点先把真实 IP 还原形态对账到位再存
		// 限制，免得限制先生效、来源 IP 还是边缘/回环地址，
		// 等下一轮分钟对账才认得准。对账失败只记日志，分钟
		// 对账会重试。
		syncTrustedSource()
		syncSelfStealProxyForm()
	}
	userLimitMu.Lock()
	st := loadUserLimits()
	old := st.Nodes[file]
	if limit == 0 {
		delete(st.Nodes, file)
	} else {
		st.Nodes[file] = limit
	}
	if err := saveUserLimits(st); err != nil {
		userLimitMu.Unlock()
		return err
	}
	userLimitMu.Unlock()
	// 同值重存不跳过：照常重建 limiter 并 reload 补下发自愈。
	rollback := func(err error) error {
		userLimitMu.Lock()
		st2 := loadUserLimits()
		if old == 0 {
			delete(st2.Nodes, file)
		} else {
			st2.Nodes[file] = old
		}
		_ = saveUserLimits(st2)
		userLimitMu.Unlock()
		_ = syncLimiterAndReload()
		return err
	}
	// 受限节点的流量要经 inbound 规则进 limiter（占位名单一并
	// 生成）；已装的 speed_limit_sync.py 同步到新版，否则
	// ExecReload 时会抹掉。
	if layoutOverride == nil {
		_ = installSpeedHook()
	}
	if limit > 0 {
		if err := ensureClashAPI(); err != nil {
			return rollback(fmt.Errorf("开启连接统计（clash_api）失败：%w", err))
		}
	}
	if err := syncLimiterAndReload(); err != nil {
		return rollback(err)
	}
	return nil
}

// purgeNodeIPLimit 删节点时清掉其 IP 限制与连接限制（省份白名单）记录，不留孤儿。
func purgeNodeIPLimit(file string) {
	userLimitMu.Lock()
	defer userLimitMu.Unlock()
	st := loadUserLimits()
	_, hasNode := st.Nodes[file]
	hasProv := purgeNodeProvincesLocked(st, file)
	if !hasNode && !hasProv {
		return
	}
	delete(st.Nodes, file)
	_ = saveUserLimits(st)
}

// ---- 到期停用 / 恢复 ----

// confFilesWithUser 扫配置目录，返回含该用户的入站文件（与删用户同一口径：
// 跳过面板托管文件与 cloudflared）。单用户协议（Snell / Shadowsocks 单用户方法）
// 没有 users[]，按合成用户名也算命中。
func confFilesWithUser(name string) []string {
	lp := panelPaths()
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		fname := e.Name()
		if e.IsDir() || !strings.HasSuffix(fname, ".json") || isManagedFile(fname) || fname == "cloudflared.json" {
			continue
		}
		doc, err := readNodeDoc(fname)
		if err != nil {
			continue
		}
		hit := false
		for _, ib := range inboundsOf(doc) {
			if kind, synth, ok := singleUserSyntheticName(fname, ib); ok && kind != "" && synth == name {
				hit = true
				break
			}
			for _, u := range inboundUserMaps(ib) {
				if userDisplayName(u) == name {
					hit = true
					break
				}
			}
			if hit {
				break
			}
		}
		if hit {
			out = append(out, fname)
		}
	}
	sort.Strings(out)
	return out
}

// singleUserSyntheticName 返回单用户入站（Snell / Shadowsocks 单用户方法）的
// 合成用户名（与 describeNode 同口径）。不是单用户入站返回 ok=false。
func singleUserSyntheticName(fname string, ib map[string]any) (kind, name string, ok bool) {
	if ib == nil {
		return "", "", false
	}
	_, number, ok := splitNodeFile(fname)
	if !ok {
		return "", "", false
	}
	switch str(ib["type"]) {
	case "snell":
		return "snell", fmt.Sprintf("%s%d", nodeKindInfos["snell"].UserBase, number), true
	case "shadowsocks":
		if ssSingleUserMethod(str(ib["method"])) {
			return "shadowsocks", fmt.Sprintf("%s%d", nodeKindInfos["shadowsocks"].UserBase, number), true
		}
	}
	return "", "", false
}

// singleUserLimitBlockReason 判断用户名是不是某个 Snell / Shadowsocks 单用户
// 方法节点的合成主用户（没有 users[]，也没有 auth_user，无法按用户统计流量/限速）。
// 空表示不是。
func singleUserLimitBlockReason(name string) string {
	if name == "" {
		return ""
	}
	for _, a := range scanAdopted(panelPaths().ConfDir) {
		kind, synth, ok := singleUserSyntheticName(a.File, a.Raw)
		if !ok || synth != name {
			continue
		}
		if kind == "snell" {
			return "Snell 只有一个共享密钥（没有用户数组），无法按用户统计流量、限速或限制设备连接数量"
		}
		return "该 Shadowsocks 方法是单用户（没有用户数组），无法按用户统计流量、限速或限制设备连接数量"
	}
	return ""
}

// randomPlaceholderName 生成随机且不可猜测的临时占位用户名（tttttt- 前缀
// 会被 isPlaceholderUser 识别并从界面/用户列表隐藏）。
func randomPlaceholderName() string {
	return placeholderUser + "-" + randomHex(6)
}

// newExpiryPlaceholder 按被摘除用户的字段形状生成随机占位用户：
// 用户名/名字随机、uuid 随机、password 随机（Shadowsocks 按方法生成合法密钥），
// 其余字段原样保留。确保原凭据无法连入且 sing-box check 通过。
func newExpiryPlaceholder(ib map[string]any, old map[string]any) map[string]any {
	proto := str(ib["type"])
	ph := map[string]any{}
	for k, v := range old {
		switch k {
		case "name", "username":
			ph[k] = randomPlaceholderName()
		case "uuid":
			ph[k] = newUUID()
		case "password":
			if proto == "shadowsocks" {
				ph[k] = ssPasswordForMethod(str(ib["method"]))
			} else {
				ph[k] = randomAPIKey(24)
			}
		default:
			ph[k] = v
		}
	}
	switch proto {
	case "naive", "http", "mixed", "socks":
		delete(ph, "name")
		if str(ph["username"]) == "" {
			ph["username"] = randomPlaceholderName()
		}
		if str(ph["password"]) == "" {
			ph["password"] = randomAPIKey(24)
		}
	case "shadowsocks":
		if str(ph["name"]) == "" {
			ph["name"] = randomPlaceholderName()
		}
		if str(ph["password"]) == "" {
			ph["password"] = ssPasswordForMethod(str(ib["method"]))
		}
	case "shadowtls":
		if str(ph["name"]) == "" {
			ph["name"] = randomPlaceholderName()
		}
		if str(ph["password"]) == "" {
			ph["password"] = randomAPIKey(24)
		}
	default:
		if str(ph["name"]) == "" {
			ph["name"] = randomPlaceholderName()
		}
		if str(ph["uuid"]) == "" && str(ph["password"]) == "" {
			ph["password"] = randomAPIKey(24)
		}
	}
	return ph
}

// randomSnellPSK 生成合法 Snell psk（32 字节随机，base64url，长度 43 在 12-255 内）。
func randomSnellPSK() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func appendUniqueTag(tags []string, tag string) []string {
	if tag == "" {
		return tags
	}
	for _, t := range tags {
		if t == tag {
			return tags
		}
	}
	return append(tags, tag)
}

func appendUniqueTags(dst []string, src ...string) []string {
	for _, t := range src {
		dst = appendUniqueTag(dst, t)
	}
	return dst
}

func samePlaceholderUser(a, b map[string]any) bool {
	if a == nil || b == nil {
		return false
	}
	if an, bn := str(a["name"]), str(b["name"]); an != "" && bn != "" {
		return an == bn
	}
	au, bu := str(a["username"]), str(b["username"])
	return au != "" && au == bu
}

// disableExpiredUser 把用户从各入站摘掉，凭据并入 entry.Saved。
// 单用户协议（Snell 顶层 psk / Shadowsocks 单用户方法顶层 password）备份并
// 替换为随机不可猜测密钥；naive / shadowtls 等最后一个用户摘掉后 users 将
// 为空时补随机占位用户（原凭据无法连入且 check 通过）。
// persist 在收集完备份、改配置之前调用，确保备份先落盘。
// 返回是否改了配置，以及本次改动涉及的入站 tag（供 Clash API 立刻断开连接）。
func disableExpiredUser(name string, e *userLimitEntry, persist func() error) (bool, []string, error) {
	lp := panelPaths()
	e.DisabledByExpire = true
	entries, err := os.ReadDir(lp.ConfDir)
	if err != nil {
		wgChanged, werr := setWGUserDisabled(name, true)
		var tags []string
		if wgChanged {
			tags = appendUniqueTags(tags, wgUserTags(name)...)
		}
		return wgChanged, tags, werr
	}
	type pending struct {
		file string
		doc  map[string]any
	}
	findSaved := func(fname string, idx int, kind string) *savedInboundUser {
		for i := range e.Saved {
			s := &e.Saved[i]
			if s.File != fname || s.InboundIndex != idx {
				continue
			}
			if kind == "user" && s.SingleKind == "" && s.User != nil && userDisplayName(s.User) == name {
				return s
			}
			if kind != "user" && s.SingleKind == kind {
				return s
			}
		}
		return nil
	}
	var pend []pending
	var kickTags []string
	for _, ent := range entries {
		fname := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(fname, ".json") || isManagedFile(fname) || fname == "cloudflared.json" {
			continue
		}
		doc, err := readNodeDoc(fname)
		if err != nil {
			continue
		}
		ibs := inboundsOf(doc)
		changed := false
		for idx, ib := range ibs {
			proto := str(ib["type"])
			// Snell：顶层共享 psk，没有 users[]
			if proto == "snell" {
				kind, synth, ok := singleUserSyntheticName(fname, ib)
				if ok && kind == "snell" && synth == name {
					old := str(ib["psk"])
					if old == "" {
						continue
					}
					ex := findSaved(fname, idx, "snell")
					if ex == nil {
						if !e.WasSubscriber {
							e.WasSubscriber = pathExists(filepath.Join(lp.URLDir, name, name+"-uuid"))
						}
						e.Saved = append(e.Saved, savedInboundUser{File: fname, InboundIndex: idx, SingleKind: "snell", Psk: old})
						ib["psk"] = randomSnellPSK()
						changed = true
						kickTags = appendUniqueTag(kickTags, str(ib["tag"]))
					} else if old == ex.Psk {
						// 上次保存失败/未生效：补写临时密钥
						newPsk := randomSnellPSK()
						for newPsk == ex.Psk {
							newPsk = randomSnellPSK()
						}
						ib["psk"] = newPsk
						changed = true
						kickTags = appendUniqueTag(kickTags, str(ib["tag"]))
					}
					continue
				}
			}
			// Shadowsocks 单用户方法：只有顶层 method + password
			if proto == "shadowsocks" && ssSingleUserMethod(str(ib["method"])) {
				kind, synth, ok := singleUserSyntheticName(fname, ib)
				if ok && kind == "shadowsocks" && synth == name {
					ex := findSaved(fname, idx, "shadowsocks")
					if ex == nil {
						if !e.WasSubscriber {
							e.WasSubscriber = pathExists(filepath.Join(lp.URLDir, name, name+"-uuid"))
						}
						origPw, hadPw := ib["password"]
						e.Saved = append(e.Saved, savedInboundUser{
							File: fname, InboundIndex: idx, SingleKind: "shadowsocks",
							Method: str(ib["method"]), HadMethod: true,
							Password: str(origPw), HadPassword: hadPw,
						})
						ex = &e.Saved[len(e.Saved)-1]
					}
					curMethod := str(ib["method"])
					curPw := str(ib["password"])
					if curMethod == ex.Method && (!ex.HadPassword || curPw == ex.Password) {
						if ex.Method == "none" {
							// none 没有口令认证，换成另一种单用户方法 2022-blake3-chacha20-poly1305
							// + 合法随机密钥等效停用（仍保持单用户形态，合成用户名不丢）
							ib["method"] = "2022-blake3-chacha20-poly1305"
							ib["password"] = ssPasswordForMethod("2022-blake3-chacha20-poly1305")
						} else {
							ib["password"] = ssPasswordForMethod(ex.Method)
						}
						changed = true
						kickTags = appendUniqueTag(kickTags, str(ib["tag"]))
					}
					continue
				}
			}
			// 普通 users[] 路径（含 naive / shadowtls 及 shadowtls 内层 SS）
			users, _ := ib["users"].([]any)
			if len(users) == 0 {
				continue
			}
			var kept []any
			var removed []map[string]any
			for _, u := range users {
				o := obj(u)
				if o != nil && !isPlaceholderUser(o) && userDisplayName(o) == name {
					removed = append(removed, o)
					continue
				}
				kept = append(kept, u)
			}
			if len(removed) == 0 {
				continue
			}
			if !e.WasSubscriber {
				e.WasSubscriber = pathExists(filepath.Join(lp.URLDir, name, name+"-uuid"))
			}
			ex := findSaved(fname, idx, "user")
			if ex == nil {
				e.Saved = append(e.Saved, savedInboundUser{File: fname, InboundIndex: idx, User: removed[0]})
				ex = &e.Saved[len(e.Saved)-1]
			}
			oldUser := removed[0]
			// ShadowTLS v2 认证用顶层 password（v3 用 users[]）：原顶层口令
			// 等于被摘用户口令、或 users 将为空时，临时轮换顶层口令。
			if proto == "shadowtls" {
				oldTop := str(ib["password"])
				oldPw := str(oldUser["password"])
				if ex.TopChanged {
					if oldTop == ex.TopPassword {
						newTop := randomAPIKey(24)
						for newTop == ex.TopPassword {
							newTop = randomAPIKey(24)
						}
						ib["password"] = newTop
						changed = true
					}
				} else if oldTop != "" && (oldTop == oldPw || len(kept) == 0) {
					ex.TopPassword = oldTop
					ex.TopChanged = true
					newTop := randomAPIKey(24)
					for newTop == oldTop {
						newTop = randomAPIKey(24)
					}
					ib["password"] = newTop
					changed = true
				}
			}
			// Shadowsocks 多用户（如 ShadowTLS 内层 aes-256-gcm）：users[] 为空时
			// sing-box 会回落到顶层 password 单用户认证，这里补占位用户的同时把
			// 顶层 password 也临时轮换掉（2022 多用户顶层是服务端密钥，不动）。
			if proto == "shadowsocks" && ss2022KeyLen(str(ib["method"])) == 0 {
				oldTop := str(ib["password"])
				oldPw := str(oldUser["password"])
				if ex.TopChanged {
					if oldTop == ex.TopPassword {
						newTop := randomAPIKey(24)
						for newTop == ex.TopPassword {
							newTop = randomAPIKey(24)
						}
						ib["password"] = newTop
						changed = true
					}
				} else if oldTop != "" && (oldTop == oldPw || len(kept) == 0) {
					ex.TopPassword = oldTop
					ex.TopChanged = true
					newTop := randomAPIKey(24)
					for newTop == oldTop {
						newTop = randomAPIKey(24)
					}
					ib["password"] = newTop
					changed = true
				}
			}
			if len(kept) == 0 {
				// 最后一个真实用户被摘掉：补随机占位用户，避免 users: [] 过不了
				// check（naive / shadowtls v3）或变成无认证开放代理（http/mixed/
				// socks）或回落到旧顶层 password（shadowsocks）。
				ph := newExpiryPlaceholder(ib, oldUser)
				ex.Placeholder = ph
				kept = []any{ph}
			}
			ib["users"] = kept
			changed = true
			kickTags = appendUniqueTag(kickTags, str(ib["tag"]))
		}
		if changed {
			pend = append(pend, pending{file: fname, doc: doc})
		}
	}
	if len(pend) > 0 && persist != nil {
		if err := persist(); err != nil {
			return false, nil, err
		}
	}
	for _, p := range pend {
		if err := saveNodeDoc(p.file, p.doc); err != nil {
			return true, kickTags, fmt.Errorf("%s 摘除到期用户 %s 失败: %w", p.file, name, err)
		}
	}
	wgChanged, werr := setWGUserDisabled(name, true)
	if wgChanged {
		kickTags = appendUniqueTags(kickTags, wgUserTags(name)...)
	}
	if werr != nil {
		return len(pend) > 0 || wgChanged, kickTags, werr
	}
	return len(pend) > 0 || wgChanged, kickTags, nil
}

// restoreExpiredUser 按备份把凭据放回各入站。返回是否改了配置。
func restoreExpiredUser(name string, e *userLimitEntry) (bool, error) {
	if e.WasSubscriber && !pathExists(filepath.Join(panelPaths().URLDir, name, name+"-uuid")) {
		// 订阅用户已被手动删除：不复活，备份作废（记录由对账整条清掉）。
		e.Saved = nil
		e.DisabledByExpire = false
		return false, nil
	}
	changed := false
	var remain []savedInboundUser
	byFile := map[string][]savedInboundUser{}
	var order []string
	for _, s := range e.Saved {
		if _, ok := byFile[s.File]; !ok {
			order = append(order, s.File)
		}
		byFile[s.File] = append(byFile[s.File], s)
	}
	sort.Strings(order)
	for _, fname := range order {
		doc, err := readNodeDoc(fname)
		if err != nil {
			continue // 入站文件已删：这份备份作废，不留着反复重试
		}
		ibs := inboundsOf(doc)
		fileChanged := false
		for _, s := range byFile[fname] {
			if s.InboundIndex < 0 || s.InboundIndex >= len(ibs) {
				continue
			}
			ib := ibs[s.InboundIndex]
			switch s.SingleKind {
			case "snell":
				if s.Psk != "" && str(ib["psk"]) != s.Psk {
					ib["psk"] = s.Psk
					fileChanged = true
				}
			case "shadowsocks":
				if s.HadMethod && str(ib["method"]) != s.Method {
					ib["method"] = s.Method
					fileChanged = true
				}
				if s.HadPassword {
					if _, ok := ib["password"]; !ok || str(ib["password"]) != s.Password {
						ib["password"] = s.Password
						fileChanged = true
					}
				} else if _, ok := ib["password"]; ok {
					delete(ib, "password")
					fileChanged = true
				}
			default:
				users, _ := ib["users"].([]any)
				if s.Placeholder != nil {
					var kept []any
					phRemoved := false
					for _, u := range users {
						if o := obj(u); o != nil && samePlaceholderUser(o, s.Placeholder) {
							phRemoved = true
							continue
						}
						kept = append(kept, u)
					}
					if phRemoved {
						if kept == nil {
							kept = []any{}
						}
						users = kept
						fileChanged = true
					}
				}
				present := false
				for _, u := range users {
					if o := obj(u); o != nil && !isPlaceholderUser(o) && userDisplayName(o) == name {
						present = true
						break
					}
				}
				if !present && s.User != nil {
					users = append(users, s.User)
					ib["users"] = users
					fileChanged = true
				}
				if s.TopChanged && s.TopPassword != "" {
					if _, ok := ib["password"]; !ok || str(ib["password"]) != s.TopPassword {
						ib["password"] = s.TopPassword
						fileChanged = true
					}
				}
			}
		}
		if !fileChanged {
			continue
		}
		if err := saveNodeDoc(fname, doc); err != nil {
			remain = append(remain, byFile[fname]...)
			return changed, fmt.Errorf("%s 恢复用户 %s 失败: %w", fname, name, err)
		}
		changed = true
	}
	e.Saved = remain
	wgChanged, err := setWGUserDisabled(name, false)
	if err != nil {
		return changed || wgChanged, err
	}
	changed = changed || wgChanged
	if len(remain) == 0 {
		e.DisabledByExpire = false
	}
	return changed, nil
}

// reconcileUserLimits 到期对账：过期摘除、续期恢复，幂等。
// 面板启动与每分钟各跑一次；改设置时也立即跑一次。
func reconcileUserLimits(now time.Time) error {
	userLimitMu.Lock()
	defer userLimitMu.Unlock()
	st := loadUserLimits()
	if len(st.Users) == 0 {
		return nil
	}
	changedConf := false
	dirty := false
	var firstErr error
	kicks := map[string][]string{}
	var kickOrder []string
	for name, e := range st.Users {
		if e == nil {
			continue
		}
		if entryExpired(e, now) {
			wasDisabled := e.DisabledByExpire
			changed, tags, err := disableExpiredUser(name, e, func() error { return saveUserLimits(st) })
			if changed {
				changedConf = true
			}
			if len(tags) > 0 && changed {
				if _, ok := kicks[name]; !ok {
					kickOrder = append(kickOrder, name)
				}
				kicks[name] = appendUniqueTags(kicks[name], tags...)
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
			if !wasDisabled || changed {
				dirty = true
			}
		} else if e.DisabledByExpire || len(e.Saved) > 0 {
			changed, err := restoreExpiredUser(name, e)
			if changed {
				changedConf = true
			}
			if err != nil && firstErr == nil {
				firstErr = err
			}
			dirty = true
			// 订阅用户已删且无其它限制：整条记录清掉，同名新用户不受旧记录影响。
			if e.WasSubscriber && !pathExists(filepath.Join(panelPaths().URLDir, name, name+"-uuid")) &&
				e.IPLimit == 0 && len(e.Saved) == 0 {
				delete(st.Users, name)
			}
			// 取消到期（清空日期）且不限 IP、没有残留：整条记录清掉，不留空壳。
			if strings.TrimSpace(e.ExpireAt) == "" && e.IPLimit == 0 && !e.DisabledByExpire && len(e.Saved) == 0 {
				delete(st.Users, name)
			}
		}
	}
	if dirty {
		if err := saveUserLimits(st); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if changedConf {
		_ = refreshUserSubs()
		// 对账锁内同步重载：后面的 kickExpiredConnections 必须等新配置（已
		// 摘除到期用户）真正生效后才能踢，否则旧 sing-box 仍留着该用户配置，
		// 重载前还能重连；没有前端 ack 可等的后台对账也不能只排进延时队列。
		if err := applySingboxReloadSync(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// 到期即断：reload 后（连接可能仍留着）调 Clash API 断开该用户 / 对应入站
	// 的现有活跃连接。放在 reload 之后、对账锁内完成，下一次对账不会重复踢。
	for _, name := range kickOrder {
		kicked := kickExpiredConnections(name, kicks[name])
		// 连接日志：受影响、开了日志的节点「拒绝/丢弃」页记 [到期]。
		reason := "到期停用"
		if e := st.Users[name]; e != nil && e.ExpireAt != "" {
			reason = "到期停用（到期日 " + e.ExpireAt + "）"
		}
		connLogUserEvent("[到期]", name, kicks[name], kicked, reason, now)
	}
	return firstErr
}

// kickExpiredConnections 通过 Clash API 断开到期用户 / 对应入站（含单用户协议
// 的整入站）的现有活跃连接。clash_api 没开时会补开（ensureClashAPI）。
// 返回 入站 tag → 被断开连接的来源 IP（连接日志 [到期] 行用）。
func kickExpiredConnections(name string, tags []string) map[string][]string {
	if name == "" && len(tags) == 0 {
		return nil
	}
	addr, secret, ok := clashAPIConf()
	if !ok {
		if err := ensureClashAPI(); err != nil {
			log.Printf("到期断开连接：开启 clash_api 失败: %v", err)
			return nil
		}
		addr, secret, ok = clashAPIConf()
		if !ok {
			return nil
		}
	}
	base := "http://" + addr
	req, err := http.NewRequest(http.MethodGet, base+"/connections", nil)
	if err != nil {
		return nil
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := clashHTTPClient.Do(req)
	if err != nil {
		return nil
	}
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	tagSet := map[string]bool{}
	for _, t := range tags {
		if t != "" {
			tagSet[t] = true
		}
	}
	var ids []string
	src := map[string]clashConn{}
	for _, c := range parseClashConns(blob) {
		if c.User != "" && name != "" {
			// 规则已能认出是哪个用户：只踢到期用户，不连带同入站的其它用户
			if c.User == name {
				ids = append(ids, c.ID)
				src[c.ID] = c
			}
			continue
		}
		if name != "" && c.User == name {
			ids = append(ids, c.ID)
			src[c.ID] = c
			continue
		}
		if c.Node != "" && tagSet[c.Node] {
			ids = append(ids, c.ID)
			src[c.ID] = c
		}
	}
	kicked := map[string][]string{}
	closed := 0
	for _, id := range ids {
		dr, err := http.NewRequest(http.MethodDelete, base+"/connections/"+url.PathEscape(id), nil)
		if err != nil {
			continue
		}
		if secret != "" {
			dr.Header.Set("Authorization", "Bearer "+secret)
		}
		if r2, err := clashHTTPClient.Do(dr); err == nil {
			r2.Body.Close()
			closed++
			if c := src[id]; c.Node != "" && c.SourceIP != "" {
				kicked[c.Node] = append(kicked[c.Node], c.SourceIP)
			}
		}
	}
	if closed > 0 {
		log.Printf("用户到期：断开 %s 的 %d 条活跃连接", name, closed)
	}
	return kicked
}

// purgeUserLimit 删用户时清掉其到期/IP 记录（重建保留数据时不调）。
func purgeUserLimit(name string) {
	userLimitMu.Lock()
	defer userLimitMu.Unlock()
	st := loadUserLimits()
	if _, ok := st.Users[name]; !ok {
		return
	}
	delete(st.Users, name)
	_ = saveUserLimits(st)
}

// userWGOnly 判断用户是否只挂在 WireGuard 节点上（与 listUsers 的
// wg_only 同口径：有 WG peer 且不在任何普通入站里）。到期停用摘掉的
// 普通入站凭据在备份里，那种不算 wg-only（续期恢复后 IP 限制能生效）。
func userWGOnly(name string) bool {
	if len(wgUserTags(name)) == 0 {
		return false
	}
	if e := loadUserLimits().Users[name]; e != nil && len(e.Saved) > 0 {
		return false
	}
	for _, a := range scanAdopted(singbox.ConfDir) {
		for _, u := range a.Users {
			if u == name {
				return false
			}
		}
	}
	return true
}

// ---- 设置（到期 + IP 上限一次保存）----

func setUserLimit(name, expireAt string, ipLimit int) error {
	limitSaveMu.Lock()
	defer limitSaveMu.Unlock()
	name = strings.TrimSpace(name)
	if !validUserName(name) {
		return fmt.Errorf("用户名无效")
	}
	expireAt = strings.TrimSpace(expireAt)
	if expireAt != "" {
		if _, err := parseExpireDate(expireAt); err != nil {
			return fmt.Errorf("到期日期格式不对，例如 2027-01-31")
		}
	}
	if ipLimit < 0 || ipLimit > 100 {
		return fmt.Errorf("设备连接数量填 0–100（0 = 不限）")
	}
	if ipLimit > 0 && userWGOnly(name) {
		// WG 没有 auth_user，IP 限制对只挂 WG 的用户永远不生效：
		// 直接报错，不存一个假限制（界面同步禁用输入框）。
		return fmt.Errorf("该用户只挂在 WireGuard 节点上，WireGuard 没有用户名身份，设备连接数量不支持")
	}
	if ipLimit > 0 {
		if reason := singleUserLimitBlockReason(name); reason != "" {
			return fmt.Errorf("%s，设备连接数量不支持", reason)
		}
	}
	if ipLimit > 0 && !speedReady() {
		return fmt.Errorf("当前 sing-box 内核不支持设备连接数量，请先换成带 bandwidth-limiter 的 -xhttp-limiter 版本")
	}
	if ipLimit > 0 {
		// 同节点级：CDN/隧道/SNI 节点先对账真实 IP 还原形态。
		syncTrustedSource()
		syncSelfStealProxyForm()
	}

	userLimitMu.Lock()
	st := loadUserLimits()
	old := st.Users[name]
	var oldCopy *userLimitEntry
	if old != nil {
		c := *old
		oldCopy = &c
	}
	e := old
	if e == nil {
		e = &userLimitEntry{}
		st.Users[name] = e
	}
	ipChanged := e.IPLimit != ipLimit
	e.ExpireAt = expireAt
	e.IPLimit = ipLimit
	if expireAt == "" && ipLimit == 0 && !e.DisabledByExpire && len(e.Saved) == 0 {
		delete(st.Users, name)
	}
	if err := saveUserLimits(st); err != nil {
		userLimitMu.Unlock()
		return err
	}
	userLimitMu.Unlock()

	rollback := func(err error) error {
		userLimitMu.Lock()
		st2 := loadUserLimits()
		if oldCopy == nil {
			delete(st2.Users, name)
		} else {
			st2.Users[name] = oldCopy
		}
		_ = saveUserLimits(st2)
		userLimitMu.Unlock()
		_ = syncLimiterAndReload()
		return err
	}

	if ipChanged {
		// 已装的 speed_limit_sync.py 要同步到新版（合并 IP 用户），
		// 否则 sing-box ExecReload 时它会把 IP 用户从 limiter 里抹掉。
		if layoutOverride == nil {
			_ = installSpeedHook()
		}
		if ipLimit > 0 {
			if err := ensureClashAPI(); err != nil {
				return rollback(fmt.Errorf("开启连接统计（clash_api）失败：%w", err))
			}
		}
		if err := syncLimiterAndReload(); err != nil {
			return rollback(err)
		}
	}
	// 到期/续期立即生效，不等下一分钟对账。
	if err := reconcileUserLimits(time.Now()); err != nil {
		return err
	}
	return nil
}

// singboxReloadCall 是 syncLimiterAndReload* 里真正让内核重载的入口；
// 单测可替换它来断言是否触发了 reload。调用方依赖返回值回滚（重载失败
// 把限制/配置改回去），必须是同步重载；排队版的重载只返回「已排队」。
var singboxReloadCall = applySingboxReloadSync

// syncLimiterAndReload 重建 00-limiter.json（check 不过回滚），内容有变化才 reload。
func syncLimiterAndReload() error { return syncLimiterAndReloadForce(false) }

// syncLimiterAndReloadForce 与 syncLimiterAndReload 同款，force=true 时即使
// 00-limiter.json 内容没变也 reload：离线分省库 cn_province_db.bin 本身更新了、
// 文件路径字符串不变，内核要重新读取新库，不能因为 changed==false 就跳过重载。
func syncLimiterAndReloadForce(force bool) error {
	restore, changed, err := syncLimiterFile(panelPaths().ConfDir)
	if err != nil {
		restore()
		return err
	}
	if err := singboxCheck(); err != nil {
		restore()
		return err
	}
	if changed || force {
		return singboxReloadCall()
	}
	return nil
}

// ---- clash_api（连接统计）----

const clashAPIPort = 9095

// clashAPIConf 读 config.json 里现有的 clash_api 设置。
func clashAPIConf() (addr, secret string, ok bool) {
	blob, err := os.ReadFile(panelPaths().MainConfig)
	if err != nil {
		return "", "", false
	}
	var doc map[string]any
	if json.Unmarshal(blob, &doc) != nil {
		return "", "", false
	}
	exp := obj(doc["experimental"])
	if exp == nil {
		return "", "", false
	}
	api := obj(exp["clash_api"])
	if api == nil {
		return "", "", false
	}
	addr = strings.TrimSpace(str(api["external_controller"]))
	if addr == "" {
		return "", "", false
	}
	return addr, str(api["secret"]), true
}

// ensureClashAPI 没有 clash_api 时在 config.json 里开一个本机的
// （check 不过回滚），已有则沿用。只 reload。
func ensureClashAPI() error {
	if _, _, ok := clashAPIConf(); ok {
		return nil
	}
	lp := panelPaths()
	doc := map[string]any{}
	if blob, err := os.ReadFile(lp.MainConfig); err == nil {
		if json.Unmarshal(blob, &doc) != nil {
			return fmt.Errorf("config.json 解析失败")
		}
	}
	exp := obj(doc["experimental"])
	if exp == nil {
		exp = map[string]any{}
		doc["experimental"] = exp
	}
	secret, err := randomToken(24)
	if err != nil {
		return err
	}
	exp["clash_api"] = map[string]any{
		"external_controller": fmt.Sprintf("127.0.0.1:%d", clashAPIPort),
		"secret":              secret,
	}
	blob, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := writeSingboxConf(lp.MainConfig, append(blob, '\n'), 0600); err != nil {
		return err
	}
	// 必须同步重载完成再返回：调用方（如 setNodeIPLimit / 到期即断）马上
	// 就要连新的 127.0.0.1:9095，排队重载的话此时 clash_api 还没监听。
	return applySingboxReloadSync()
}

// clashConn 是一条活跃连接（只取 IP 限制要用的字段）。
type clashConn struct {
	ID       string
	User     string
	Node     string // 入站 tag（metadata.type 后半段），认不出为空
	SourceIP string
	Start    time.Time
	// Upload/Download 是这条连接累计上下行字节（clash_api 原样给）。
	// 名额粘性靠它判「有没有流量」：字节不变的空闲半开连接不刷新
	// 名额，90 秒后释放（见 ipSlotTracker）。
	Upload   int64
	Download int64
	// 以下只给连接日志用（connlog.go），限制判定不看。
	Network  string   // tcp / udp
	SrcPort  string   // 来源端口
	Dest     string   // 目标 host:port（有域名用域名，否则目标 IP）
	Chains   []string // 出站链（clash_api chains，末尾是最先匹配的出站）
	RuleText string   // 命中的路由规则原文
}

// looseStr 接受 JSON 字符串或数字（clash_api 各版本端口字段类型不一），
// 其它类型（null / 对象）当空串，绝不让整张连接表解析失败——限制判定
// 依赖这张表，日志用的辅助字段不能拖垮它。
type looseStr string

func (s *looseStr) UnmarshalJSON(b []byte) error {
	var v any
	if json.Unmarshal(b, &v) != nil {
		*s = ""
		return nil
	}
	switch x := v.(type) {
	case string:
		*s = looseStr(x)
	case float64:
		*s = looseStr(strconv.FormatFloat(x, 'f', -1, 64))
	default:
		*s = ""
	}
	return nil
}

// parseClashConns 解析 /connections 返回；用户名从 matched rule 里认
// （"auth_user=<名> => route(limit-users)"，见文件头注释），节点从
// metadata.type 认（"vless/vless-1"，斜杠后是入站 tag）。
func parseClashConns(blob []byte) []clashConn {
	var doc struct {
		Connections []struct {
			ID       string   `json:"id"`
			Rule     string   `json:"rule"`
			Start    string   `json:"start"`
			Upload   int64    `json:"upload"`
			Download int64    `json:"download"`
			Chains   []string `json:"chains"`
			Metadata struct {
				SourceIP        string   `json:"sourceIP"`
				SourcePort      looseStr `json:"sourcePort"`
				Type            string   `json:"type"`
				Network         string   `json:"network"`
				DestinationIP   string   `json:"destinationIP"`
				DestinationPort looseStr `json:"destinationPort"`
				Host            string   `json:"host"`
			} `json:"metadata"`
		} `json:"connections"`
	}
	if json.Unmarshal(blob, &doc) != nil {
		return nil
	}
	var out []clashConn
	for _, c := range doc.Connections {
		user := ""
		if i := strings.Index(c.Rule, "auth_user="); i >= 0 {
			rest := c.Rule[i+len("auth_user="):]
			if j := strings.Index(rest, " =>"); j > 0 {
				user = rest[:j]
			}
		}
		node := c.Metadata.Type
		if i := strings.Index(c.Metadata.Type, "/"); i >= 0 {
			node = c.Metadata.Type[i+1:]
		}
		start, _ := time.Parse(time.RFC3339Nano, c.Start)
		dest := c.Metadata.Host
		if dest == "" {
			dest = c.Metadata.DestinationIP
		}
		if dest != "" && c.Metadata.DestinationPort != "" {
			dest = net.JoinHostPort(dest, string(c.Metadata.DestinationPort))
		}
		out = append(out, clashConn{ID: c.ID, User: user, Node: node, SourceIP: c.Metadata.SourceIP, Start: start, Upload: c.Upload, Download: c.Download,
			Network: c.Metadata.Network, SrcPort: string(c.Metadata.SourcePort), Dest: dest, Chains: c.Chains, RuleText: c.Rule})
	}
	return out
}

// sortedConnIPs 一组连接的来源 IP，按各 IP 最早连接时间排序。
func sortedConnIPs(list []clashConn) []string {
	firstSeen := map[string]time.Time{}
	for _, c := range list {
		if t, ok := firstSeen[c.SourceIP]; !ok || c.Start.Before(t) {
			firstSeen[c.SourceIP] = c.Start
		}
	}
	ips := make([]string, 0, len(firstSeen))
	for ip := range firstSeen {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		if !firstSeen[ips[i]].Equal(firstSeen[ips[j]]) {
			return firstSeen[ips[i]].Before(firstSeen[ips[j]])
		}
		return ips[i] < ips[j]
	})
	return ips
}

// excessConnIDs 一组连接里超出 IP 上限的连接：前 limit 个 IP 放行，
// 其余 IP 的连接全踢。allowed 非空时以它为准（粘性名额，见
// ipSlotTracker），否则按最早连接时间排。
func excessConnIDs(list []clashConn, limit int, allowed map[string]bool) []string {
	if limit <= 0 {
		return nil
	}
	if allowed == nil {
		ips := sortedConnIPs(list)
		if len(ips) <= limit {
			return nil
		}
		allowed = map[string]bool{}
		for _, ip := range ips[:limit] {
			allowed[ip] = true
		}
	}
	var out []string
	for _, c := range list {
		if !allowed[c.SourceIP] {
			out = append(out, c.ID)
		}
	}
	return out
}

// ipSlotGrace 名额保留时长：占名额的 IP 短暂没有活跃连接（看视频
// 连接不断换新、轮询间隙断开）时不立刻释放，否则后来者的长连接
// 会因为「当前连接更老」反客为主占走名额，先到者反而被踢。与内核
// limiter 的宽限同为 90 秒，两边大致同时释放。
const ipSlotGrace = 90 * time.Second

type ipSlotEntry struct {
	ip string
	// lastSeen 是这个 IP 最后一次「有活动」的轮询时刻：总字节变化
	// 或出现新连接才刷新。只是挂在连接表里（空闲半开连接，手机切
	// 节点/切网后没关干净）不算活动，否则面板名额永不释放，内核
	// 按活动过期放行新 IP 后，面板轮询又会把新 IP 踢掉（2026-12-24
	// 实测：旧 IP 断开 3 分钟后新 IP 仍连不上）。
	lastSeen time.Time
	// lastBytes 是上次刷新时该 IP 在本分组的总字节（upload+download
	// 合计）；与本轮总字节不同即有流量（连接关闭导致总数变小也算
	// 活动，之后字节稳定下来仍会按时过期）。
	lastBytes int64
	// lastStart 是该 IP 上一次见到过的最新连接 Start 时间。判「有
	// 新连接」要和它比，不能拿 lastSeen 比：lastSeen 是上次刷新的
	// 轮询时刻，已过期进入 expiredPresent 的条目不再刷新，旧空闲
	// 连接的 Start 仍可能晚于这个停在过去的 lastSeen（时钟偏差 /
	// 轮询间隔），拿 lastSeen 比会在下一轮把同一条旧连接误判成新
	// 连接，重新续命 90 秒。
	lastStart time.Time
}

// ipPresence 是一轮轮询里一个 IP 在某分组的出现情况：总字节与最
// 新连接的开始时间，名额粘性靠它判活动。
type ipPresence struct {
	ip          string
	bytes       int64
	latestStart time.Time
}

// connIPPresence 把一组连接按来源 IP 聚合成 ipPresence，按各 IP 最
// 早连接时间排序（与 sortedConnIPs 同序，先到者在前）。
func connIPPresence(list []clashConn) []ipPresence {
	byIP := map[string]*ipPresence{}
	firstSeen := map[string]time.Time{}
	for _, c := range list {
		p := byIP[c.SourceIP]
		if p == nil {
			p = &ipPresence{ip: c.SourceIP}
			byIP[c.SourceIP] = p
			firstSeen[c.SourceIP] = c.Start
		}
		p.bytes += c.Upload + c.Download
		if c.Start.After(p.latestStart) {
			p.latestStart = c.Start
		}
		if c.Start.Before(firstSeen[c.SourceIP]) {
			firstSeen[c.SourceIP] = c.Start
		}
	}
	out := make([]ipPresence, 0, len(byIP))
	for _, p := range byIP {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if !firstSeen[out[i].ip].Equal(firstSeen[out[j].ip]) {
			return firstSeen[out[i].ip].Before(firstSeen[out[j].ip])
		}
		return out[i].ip < out[j].ip
	})
	return out
}

// ipSlotTracker 跨轮询记住每个分组（用户 / 节点）IP 占名额的
// 先后：先到的 IP 占名额，最后活动（流量 / 新连接）超过
// ipSlotGrace 才释放——空闲半开连接挂在表里不续命；后来 IP 不管
// 单条连接挂多久都算超限。节点分组的名额按整个节点记，不分用户。
type ipSlotTracker struct {
	mu     sync.Mutex
	groups map[string][]ipSlotEntry
}

var globalIPSlots = &ipSlotTracker{groups: map[string][]ipSlotEntry{}}

// allowed 登记本轮出现的 IP（present 按最早连接时间排序），返回
// 占到名额的 IP 集合。limit<=0 返回 nil（不限）。
//
// 名额按条目先后给未过期的 IP；已过期但仍挂着空闲连接的 IP 移到
// 队尾、保留旧 lastSeen，不挡新 IP（新 IP 占名额后它的空闲连接算
// 超限被踢，与内核「旧 IP 要等新 IP 过期」同口径），但没有竞争时
// 仍补位放行——存量空闲连接不因单纯空闲被踢。
func (t *ipSlotTracker) allowed(key string, present []ipPresence, limit int, now time.Time) map[string]bool {
	if limit <= 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	presentByIP := map[string]ipPresence{}
	for _, p := range present {
		presentByIP[p.ip] = p
	}
	var entries []ipSlotEntry
	var expiredPresent []ipSlotEntry
	kept := map[string]bool{}
	for _, e := range t.groups[key] {
		p, isPresent := presentByIP[e.ip]
		if isPresent {
			newConn := p.latestStart.After(e.lastStart)
			if p.bytes != e.lastBytes || newConn {
				e.lastSeen = now
				e.lastBytes = p.bytes
				if newConn {
					e.lastStart = p.latestStart
				}
			}
		}
		switch {
		case now.Sub(e.lastSeen) <= ipSlotGrace:
			entries = append(entries, e)
			kept[e.ip] = true
		case isPresent:
			// 空闲半开：名额已释放。移到队尾且不刷新，之后真有
			// 流量也排在现任名额持有者后面，不会反抢把新 IP 踢掉。
			expiredPresent = append(expiredPresent, e)
			kept[e.ip] = true
		}
		// 不出现且已过期：条目删除，名额彻底释放。
	}
	for _, p := range present {
		if !kept[p.ip] {
			entries = append(entries, ipSlotEntry{ip: p.ip, lastSeen: now, lastBytes: p.bytes, lastStart: p.latestStart})
			kept[p.ip] = true
		}
	}
	entries = append(entries, expiredPresent...)
	if len(entries) == 0 {
		delete(t.groups, key)
	} else {
		t.groups[key] = entries
	}
	allowed := map[string]bool{}
	for _, e := range entries {
		if len(allowed) >= limit {
			break
		}
		if now.Sub(e.lastSeen) <= ipSlotGrace {
			allowed[e.ip] = true
		}
	}
	// 名额有空余时，已过期但仍挂着连接的 IP 补位放行（不踢存量）。
	for _, e := range entries {
		if len(allowed) >= limit {
			break
		}
		if _, isPresent := presentByIP[e.ip]; isPresent {
			allowed[e.ip] = true
		}
	}
	return allowed
}

// forget 把某分组里一个 IP 的名额条目删掉（省份判定已踢的 IP 不占
// 设备名额：它先前占的名额要立刻让给合法 IP，而不是等 90 秒宽限过期）。
func (t *ipSlotTracker) forget(key, ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	entries := t.groups[key]
	kept := entries[:0]
	for _, e := range entries {
		if e.ip != ip {
			kept = append(kept, e)
		}
	}
	if len(kept) == 0 {
		delete(t.groups, key)
	} else {
		t.groups[key] = kept
	}
}

// ipLimitKicks 判定要踢的连接：用户级限制按用户分组（全节点合计），
// 节点级限制按节点 tag 分组、整个节点合计不同来源 IP（nodeLimits
// 以入站 tag 为键，不分用户，无 auth_user 的连接也计入），两边都
// 判定、任一超限就踢。返回要踢的连接 ID 与每用户当前在线 IP
// （界面显示用）。
func ipLimitKicks(conns []clashConn, limits map[string]int, nodeLimits map[string]int) (kick []string, online map[string][]string) {
	return ipLimitKicksTracked(conns, limits, nodeLimits, nil, time.Now())
}

// nodeTotalSourceUsable 节点总量判定认不认这个来源 IP：回环 /
// 未指定地址说明真实来源已被剥掉（CDN、SNI 分流、本机反代），
// 全部客户端共用一个桶，计入会把所有人一起锁死；与内核连接时
// 判定同一口径（iplimit.go acquire 跳过 loopback/unspecified）。
func nodeTotalSourceUsable(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && !parsed.IsLoopback() && !parsed.IsUnspecified()
}

// ipLimitKicksTracked 同 ipLimitKicks，tracker 非空时名额按先到先得
// 粘性判定（见 ipSlotTracker），轮询路径用它。
func ipLimitKicksTracked(conns []clashConn, limits map[string]int, nodeLimits map[string]int, tracker *ipSlotTracker, now time.Time) (kick []string, online map[string][]string) {
	online = map[string][]string{}
	byUser := map[string][]clashConn{}
	byNode := map[string][]clashConn{}
	for _, c := range conns {
		if c.SourceIP == "" {
			continue
		}
		if c.User != "" {
			byUser[c.User] = append(byUser[c.User], c)
		}
		if c.Node != "" && nodeLimits[c.Node] > 0 && nodeTotalSourceUsable(c.SourceIP) {
			byNode[c.Node] = append(byNode[c.Node], c)
		}
	}
	kickSet := map[string]bool{}
	for user, list := range byUser {
		ips := sortedConnIPs(list)
		online[user] = ips
		var allowed map[string]bool
		if tracker != nil {
			allowed = tracker.allowed("u\x00"+user, connIPPresence(list), limits[user], now)
		}
		for _, id := range excessConnIDs(list, limits[user], allowed) {
			kickSet[id] = true
		}
	}
	for tag, list := range byNode {
		var allowed map[string]bool
		if tracker != nil {
			allowed = tracker.allowed("n\x00"+tag, connIPPresence(list), nodeLimits[tag], now)
		}
		for _, id := range excessConnIDs(list, nodeLimits[tag], allowed) {
			kickSet[id] = true
		}
	}
	for id := range kickSet {
		kick = append(kick, id)
	}
	sort.Strings(kick)
	return kick, online
}

// nodeLimitsByTag 把节点总 IP 上限（按文件名存）换算成按入站 tag 的
// 映射（轮询连接判定用，与 limiter 的 nodeIPLimitsByTag 同口径）；
// 节点文件已删的跳过。WireGuard endpoint 不算：入口已禁用，手改
// 存量也不该按隧道内地址误踢（limiter 那边只认 inbounds[]，WG
// 本来就进不了 inbound 规则，两边保持一致）。
func nodeLimitsByTag() map[string]int {
	byFile := nodeIPLimits()
	if len(byFile) == 0 {
		return nil
	}
	out := map[string]int{}
	for _, a := range scanAdopted(panelPaths().ConfDir) {
		if a.Type == wgKind {
			continue
		}
		if limit := byFile[a.File]; limit > 0 {
			out[a.Tag] = limit
		}
	}
	return out
}

// onlineIPsCache 最近一次轮询看到的每用户在线 IP（界面显示）。
var onlineIPsCache struct {
	sync.Mutex
	ips map[string][]string
	at  time.Time
}

func onlineIPsOf(name string) []string {
	onlineIPsCache.Lock()
	defer onlineIPsCache.Unlock()
	if time.Since(onlineIPsCache.at) > 30*time.Second {
		return nil
	}
	return onlineIPsCache.ips[name]
}

var clashHTTPClient = &http.Client{Timeout: 5 * time.Second}

// ipPollInterval 是 IP 限制轮询周期。3 秒一轮：超限 IP 重连后
// 约 3 秒内被再踢。粘性名额的释放窗口（ipSlotTracker，90 秒）
// 与轮询周期无关，不随这里改。
const ipPollInterval = 3 * time.Second

// ipLimitsConfigured 是否存在任一 IP 限制配置（用户级或节点级
// 任一 >0）。只读一次本地 user_limits.json，不碰 clash_api；
// 轮询每轮先查它，运行时新设的限制下一轮（≤3 秒）即被感知。
func ipLimitsConfigured() bool {
	st := loadUserLimits()
	for _, e := range st.Users {
		if e != nil && e.IPLimit > 0 {
			return true
		}
	}
	for _, limit := range st.Nodes {
		if limit > 0 {
			return true
		}
	}
	for _, provs := range st.NodeProvinces {
		if len(cleanProvinceNames(provs)) > 0 {
			return true
		}
	}
	return false
}

// pollIPLimits 拉一次连接表，踢超限 IP 的连接。用户级与节点级
// 都没有限制时不拉 clash_api（只读本地配置），返回 false；
// 有限制配置返回 true。
func pollIPLimits() bool {
	limitsOn := ipLimitsConfigured()
	// 连接日志（connlog.go）复用这一轮拉到的连接表：只有开了日志的节点
	// 才有 tag，没开任何节点日志时为空，不多做一点事。
	logTags := connLogEnabledNodeTags()
	// 内核拒绝（sing-box 握手阶段按省份/名额拒掉）只能从 sing-box 日志里看：
	// 有节点开日志才跟随，没有就停（connlog_kernel.go）。
	connLogNodeKernelSync(logTags)
	if !limitsOn && len(logTags) == 0 {
		connLogNodeReset()
		return false
	}
	var limits, nodeLimits map[string]int
	var provAllowed map[string][]string
	if limitsOn {
		limits = ipLimitedUsers()
		nodeLimits = nodeLimitsByTag()
		provAllowed = nodeProvincesByTag()
	}
	judge := len(limits) > 0 || len(nodeLimits) > 0 || len(provAllowed) > 0
	if !judge && len(logTags) == 0 {
		// 限制挂在已删的节点上等情形：配置还在，但没有可判定的
		// 分组，不拉连接表。
		return true
	}
	addr, secret, ok := clashAPIConf()
	if !ok {
		return true
	}
	base := "http://" + addr
	req, err := http.NewRequest(http.MethodGet, base+"/connections", nil)
	if err != nil {
		return true
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := clashHTTPClient.Do(req)
	if err != nil {
		return true
	}
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return true
	}
	now := time.Now()
	conns := parseClashConns(blob)
	// 边缘来源证据：设连接限制 / 设备连接数量时判「流量明显经 CDN」。
	noteProxyEdgeConns(conns, now)
	var kick []string
	var reasons map[string]string
	if judge {
		var online map[string][]string
		kick, online, reasons = pollLimitKicksDetail(conns, limits, nodeLimits, provAllowed, globalIPSlots, now)
		onlineIPsCache.Lock()
		onlineIPsCache.ips = online
		onlineIPsCache.at = now
		onlineIPsCache.Unlock()
	}
	// 记日志不阻塞踢人：写盘交给后台写入协程，失败只打日志。
	// 这里不传 reasons：[踢出] 行只在下面 DELETE 成功后再写（connLogNodeKicked），
	// 失败时不假记已踢。
	connLogNodeObserve(conns, logTags, nil, now)
	var kickedOK []string
	for _, id := range kick {
		req, err := http.NewRequest(http.MethodDelete, base+"/connections/"+id, nil)
		if err != nil {
			continue
		}
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		if resp, err := clashHTTPClient.Do(req); err == nil {
			ok := resp.StatusCode >= 200 && resp.StatusCode < 300
			resp.Body.Close()
			if ok {
				kickedOK = append(kickedOK, id)
			}
		}
	}
	if len(kickedOK) > 0 {
		connLogNodeKicked(logTags, reasons, kickedOK, time.Now())
	}
	if len(kick) > 0 {
		log.Printf("IP 限制：断开 %d 条超限连接", len(kick))
	}
	return true
}

// pollLimitKicks 一轮轮询的全部踢出判定：省份判定在设备名额登记之前
// （与内核连接时门控同口径：内核先判省份、拒了根本不占名额）。非允许
// 省份的连接先踢掉且不进名额登记，它先前占的名额条目一并清掉，合法 IP
// 不被它挤掉；省份未命中待在线复核的连接本轮放行、照常占名额，与内核
// 未命中放行一致。
func pollLimitKicks(conns []clashConn, limits map[string]int, nodeLimits map[string]int, provAllowed map[string][]string, tracker *ipSlotTracker, now time.Time) (kick []string, online map[string][]string) {
	kick, online, _ = pollLimitKicksDetail(conns, limits, nodeLimits, provAllowed, tracker, now)
	return kick, online
}

// pollLimitKicksDetail 同 pollLimitKicks，另外给出每条被踢连接的原因
// （连接日志用）：省份限制优先，其余是设备连接数量（IP 名额）超限。
func pollLimitKicksDetail(conns []clashConn, limits map[string]int, nodeLimits map[string]int, provAllowed map[string][]string, tracker *ipSlotTracker, now time.Time) (kick []string, online map[string][]string, reasons map[string]string) {
	provKick := map[string]bool{}
	if len(provAllowed) > 0 {
		for _, id := range provinceLimitKicks(conns, provAllowed) {
			provKick[id] = true
		}
	}
	rest := conns
	if len(provKick) > 0 {
		rest = make([]clashConn, 0, len(conns))
		for _, c := range conns {
			if !provKick[c.ID] {
				rest = append(rest, c)
			}
		}
		if tracker != nil {
			// 同一 IP 在别的节点/用户下还有合法连接时不忘名额，
			// 免得它在合法分组里被重新排到队尾。
			restUserIP := map[string]bool{}
			restNodeIP := map[string]bool{}
			for _, c := range rest {
				if c.User != "" {
					restUserIP[c.User+"\x00"+c.SourceIP] = true
				}
				if c.Node != "" {
					restNodeIP[c.Node+"\x00"+c.SourceIP] = true
				}
			}
			for _, c := range conns {
				if !provKick[c.ID] || c.SourceIP == "" {
					continue
				}
				if c.User != "" && !restUserIP[c.User+"\x00"+c.SourceIP] {
					tracker.forget("u\x00"+c.User, c.SourceIP)
				}
				if c.Node != "" && !restNodeIP[c.Node+"\x00"+c.SourceIP] {
					tracker.forget("n\x00"+c.Node, c.SourceIP)
				}
			}
		}
	}
	kick, online = ipLimitKicksTracked(rest, limits, nodeLimits, tracker, now)
	if len(provKick) > 0 {
		set := map[string]bool{}
		for _, id := range kick {
			set[id] = true
		}
		for id := range provKick {
			set[id] = true
		}
		kick = kick[:0]
		for id := range set {
			kick = append(kick, id)
		}
		sort.Strings(kick)
	}
	if len(kick) > 0 {
		reasons = make(map[string]string, len(kick))
		for _, id := range kick {
			if provKick[id] {
				reasons[id] = connLogReasonProvince
			} else {
				reasons[id] = connLogReasonIPLimit
			}
		}
	}
	return kick, online, reasons
}

// ---- 后台循环与 HTTP ----

var userLimitLoopOnce sync.Once

// startUserLimitLoop 启动到期对账（每分钟）与 IP 轮询（每 3 秒；
// 无任何 IP 限制时每轮只读本地配置、不拉 clash_api）。
// 面板与 agent 独立模式各调一次，Once 防重复。
func startUserLimitLoop() {
	userLimitLoopOnce.Do(func() {
		go func() {
			// 订阅服务已装时把新版 sub_service.py 推上去（到期门控在里面），
			// 没装订阅服务的机器不因为这个功能多装一个服务。
			if layoutOverride == nil && pathExists(subServicePath) {
				_ = ensureSubService()
			}
			// 连接日志：旧版单文件里的拒绝/丢弃行一次性搬进 .deny.log。
			// 必须在任何会写日志的步骤之前（下面的到期对账会给节点记
			// [到期]、写出 .deny.log），否则 .deny.log 先被建出来，迁移
			// 就认为“迁过了”而跳过，旧拒绝行永远留在「连接」页。
			connLogSplitLegacy()
			// 启动先对账一次：面板停机期间过期的用户立刻停用，
			// 续期了但没恢复的也补上。
			if err := reconcileUserLimits(time.Now()); err != nil {
				log.Printf("用户到期对账失败: %v", err)
			}
			// 临时隧道域名对账：VPS 重启/watchdog 拉起换的域名只进日志，
			// 启动先对一次把链接与订阅补上，之后每 5 秒跟。
			quickReconcileDomains()
			// 订阅对账：面板外改动跟链接、新节点自动加入、删除清残留。
			reconcileSubNodes()
			// 真实 IP 还原对账：存量 CDN/隧道节点内核升级后换
			// 新字段、降级后退回旧布尔/摘干净（旧内核遇新字段
			// FATAL）；SNI 偷自己随 PROXY 探针在直连/剥头形态
			// 间切换，降级恢复剥头防节点全挂。顺序不能反：
			// 降级时先摘 trusted_source_*，偷自己入站的整目录
			// check 才不会被别的节点的新字段拖挂。
			syncTrustedSource()
			syncSelfStealProxyForm()
			// 端口连接地区限制对账：重启/flush 后按状态重建 drop 规则，
			// 清孤儿（旧版 script_input 残留一并迁移到独立链）。
			if err := reconcilePortProvinceNft(); err != nil {
				log.Printf("端口连接地区限制启动对账失败: %v", err)
			}
			// 连接日志：流量到量停用目录建基线（之后每分钟比对，新停用的记 [超流量]）。
			connLogQuotaCheck(time.Now())
			// 端口连接日志的新连接 log 链：按开关重建/删除。
			if err := reconcileConnLogNft(); err != nil {
				log.Printf("端口连接日志 nft 规则启动对账失败: %v", err)
			}
			minute := time.NewTicker(time.Minute)
			fast := time.NewTicker(5 * time.Second) // 子机/面板外节点改动秒级进订阅
			poll := time.NewTicker(ipPollInterval)
			portLog := time.NewTicker(connLogPortInterval)
			defer minute.Stop()
			defer fast.Stop()
			defer poll.Stop()
			defer portLog.Stop()
			for {
				select {
				case now := <-minute.C:
					if err := reconcileUserLimits(now); err != nil {
						log.Printf("用户到期对账失败: %v", err)
					}
					syncTrustedSource()
					syncSelfStealProxyForm()
					maybeAutoRefreshProvinceDB()
					maybeReconcilePortProvinceNft()
					connLogQuotaCheck(now)
					connLogMinuteReconcile(now)
				case <-fast.C:
					quickReconcileDomains()
					reconcileSubNodes()
				case <-poll.C:
					pollIPLimits()
				case now := <-portLog.C:
					// 端口连接日志：没开任何端口日志时只读一次开关文件。
					pollPortConnLogs(now)
				}
			}
		}()
	})
}

func apiUserLimit(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	var in struct {
		Name     string `json:"name"`
		ExpireAt string `json:"expire_at"`
		IPLimit  int    `json:"ip_limit"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if err := setUserLimit(in.Name, in.ExpireAt, in.IPLimit); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiNodeIPLimit 设置节点总 IP 上限（节点管理弹窗）。
func apiNodeIPLimit(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	var in struct {
		File    string `json:"file"`
		IPLimit int    `json:"ip_limit"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if err := setNodeIPLimit(in.File, in.IPLimit); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
