package main

// 节点「连接限制」：中国省份白名单（离线分省库为主 + 在线复核兜底）。
//
// 用户明确拍板只按中国省份限制，不动 nftables（端口放行仍走 /api/firewall）：
//   - 离线库：从 lionsoul2014/ip2region 的 IPv4 xdb 与 IPv6 xdb（v3，region
//     格式 国家|省份|城市|ISP|iso-alpha2）里抽出 ISO=CN 的分省段（含港澳台）
//     与已知非 CN/HK/MO/TW 的境外段（下标 254 = provinceForeignIdx，
//     Reserved 的 iso=0 不算），合并相邻同下标段后落成本面板自己的紧凑
//     二进制库（cn_province_db.bin，魔数 FCPDB3：IPv4 段 9 字节 +
//     IPv6 段 33 字节，二分查找微秒级，零额外下载）。
//     源地址（官方源优先、多镜像按顺序回退，IPv4 与 IPv6 各自独立回退，
//     实测均 HTTP 200
//     且字节数与官方一致；清单见 provinceDBSources / provinceDBSourcesV6）：
//       IPv4：raw.githubusercontent.com → github.com/raw（官方优先，真实性
//             最强）→ jsDelivr 四边缘（cdn/fastly/gcore/testingcf）
//             → gh-proxy 系列/ghproxy.imciel.com/ghfile.geekertao.top
//             → jsDelivr 第三方镜像 → ghproxy.net（官方不可达才走镜像）
//       IPv6：raw.githubusercontent.com → github.com/raw → gh-proxy 系列 → ghproxy.imciel.com
//             → ghfile.geekertao.top → ghproxy.net
//       （IPv6 xdb 约 37MB，超过 jsDelivr 单文件 20MB 上限，实测 jsDelivr 均 403）
//     纯 Go 自己解析 xdb（不往 go.mod 加依赖）；下载源强制 https://（拒绝
//     明文 HTTP），下载后严格校验（魔数、CRC32、段数、省份覆盖数、段数骤降、
//     built 防回滚：新库比当前库旧超过 1 天视为回滚拒绝替换）才原子替换，
//     坏数据 / 拉取失败保留旧文件；只有 IPv6 拉取失败或回滚时保留旧 IPv6
//     段表（绝不覆盖成空表），日志与状态里明确给出 warning。状态里记录最近
//     一次成功更新所用的来源域名（source_v4 / source_v6）。
//   - 离线 FOREIGN 段（下标 254）直接判定为境外并踢出，不再触发异步在线查询。
//   - 在线兜底：离线未命中（无省份归属的中国段、本地还没库、无 IPv6 表的旧库）时
//     异步查免 Key 接口，默认只走 HTTPS 的 ipwho.is（UTF-8 JSON；超时 4s、
//     响应体限 64KB）；ip-api.com 免费版只有明文 HTTP，会把客户端公网 IP
//     明文发给第三方，默认关闭，仅在显式设置环境变量
//     FANOUT_PROVINCE_ALLOW_HTTP_IPAPI=1 时才作为 ipwho.is 失败后的兜底。
//     并发上限 8、in-flight 去重；成功缓存 24h、失败退避 5 分钟，
//     最多 4096 条。当前轮先放行，下一轮命中缓存再判定（不阻塞 3 秒轮询）。
//   - 判定：离线境外或明确非 CN/HK/MO/TW → 踢；明确是 CN/HK/MO/TW 且规范化
//     省份不在允许列表 → 踢；两边都查不到 → 放行（fail-open，绝不把自己锁死）。
//   - 回环 / 私网 / 链路本地 / 未指定 / 组播 跳过不判定（来源 IP 已被剥掉或不是
//     公网客户端，与节点 IP 限制同口径）。
//   - 配置复用 user_limits.json 的 node_provinces 段（入站文件名 → 省份简称列表，
//     空/缺失 = 不限），向后兼容；启用后 limiter 的 inbound 规则会把该节点流量
//     送进 limiter（占位名单 + 空名占位），但不会写假的 inbound_ip_limits。
//   - 两个全局开关同样存在 user_limits.json（缺省 false 保持原行为）：
//     province_offline_only（纯离线模式：离线未命中不查在线接口、直接放行）；
//     province_official_sources_only（仅官方 GitHub 源：禁用第三方 gh-proxy 镜像）。

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// cnProvinces 是 34 个省级行政区规范简称，顺序固定（保存时按这个顺序排序，
// 界面按钮也按这个顺序展示）。
var cnProvinces = []string{
	"北京", "天津", "河北", "山西", "内蒙古",
	"辽宁", "吉林", "黑龙江",
	"上海", "江苏", "浙江", "安徽", "福建", "江西", "山东",
	"河南", "湖北", "湖南",
	"广东", "广西", "海南",
	"重庆", "四川", "贵州", "云南", "西藏",
	"陕西", "甘肃", "青海", "宁夏", "新疆",
	"香港", "澳门", "台湾",
}

var cnProvinceIndex = func() map[string]uint8 {
	m := make(map[string]uint8, len(cnProvinces))
	for i, p := range cnProvinces {
		m[p] = uint8(i)
	}
	return m
}()

// 省份后缀，按长到短剥（先剥「维吾尔自治区」再剥「自治区」，免得留下「新疆维吾尔」）。
var provinceSuffixes = []string{
	"维吾尔自治区", "壮族自治区", "回族自治区", "特别行政区", "自治区", "省", "市",
}

// cnProvinceAlias 兼容繁体与常见英文名（小写键）。ip2region / 在线接口
// 在港澳台或英文环境会给出各种写法。
var cnProvinceAlias = map[string]string{
	// 繁体
	"廣東": "广东", "廣西": "广西", "內蒙古": "内蒙古", "遼寧": "辽宁", "黑龍江": "黑龙江",
	"江蘇": "江苏", "山東": "山东", "陝西": "陕西", "甘肅": "甘肃", "寧夏": "宁夏",
	"雲南": "云南", "貴州": "贵州", "重慶": "重庆", "澳門": "澳门", "台灣": "台湾", "臺灣": "台湾",
	"香港": "香港", "北京": "北京", "天津": "天津", "上海": "上海", "重慶市": "重庆",
	// 英文
	"beijing": "北京", "tianjin": "天津", "hebei": "河北", "shanxi": "山西",
	"shaanxi": "陕西", "inner mongolia": "内蒙古", "innermongolia": "内蒙古",
	"neimenggu": "内蒙古", "nei mongol": "内蒙古", "liaoning": "辽宁", "jilin": "吉林",
	"heilongjiang": "黑龙江", "shanghai": "上海", "jiangsu": "江苏", "zhejiang": "浙江",
	"anhui": "安徽", "fujian": "福建", "jiangxi": "江西", "shandong": "山东",
	"henan": "河南", "hubei": "湖北", "hunan": "湖南", "guangdong": "广东",
	"guangxi": "广西", "hainan": "海南", "chongqing": "重庆", "sichuan": "四川",
	"guizhou": "贵州", "yunnan": "云南", "tibet": "西藏", "xizang": "西藏",
	"gansu": "甘肃", "qinghai": "青海", "ningxia": "宁夏", "xinjiang": "新疆",
	"hong kong": "香港", "hongkong": "香港", "macao": "澳门", "macau": "澳门",
	"taiwan": "台湾",
}

// normalizeCNProvince 把各种写法规范成 34 个简称之一；认不出返回空串。
func normalizeCNProvince(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if v, ok := cnProvinceAlias[strings.ToLower(s)]; ok {
		return v
	}
	s = strings.ReplaceAll(s, " ", "")
	if v, ok := cnProvinceAlias[s]; ok {
		return v
	}
	for _, suf := range provinceSuffixes {
		if strings.HasSuffix(s, suf) {
			s = strings.TrimSuffix(s, suf)
			break
		}
	}
	if v, ok := cnProvinceAlias[s]; ok {
		return v
	}
	if _, ok := cnProvinceIndex[s]; ok {
		return s
	}
	return ""
}

func sortProvinceNames(list []string) {
	sort.SliceStable(list, func(i, j int) bool {
		return cnProvinceIndex[list[i]] < cnProvinceIndex[list[j]]
	})
}

// normalizeProvinceList 保存时用：严格校验（不认识的报错）、去重、按固定顺序排序。
// 空数组表示关闭（返回 nil，不报错）。
func normalizeProvinceList(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p := normalizeCNProvince(s)
		if p == "" {
			return nil, fmt.Errorf("不认识的省份：%s", s)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sortProvinceNames(out)
	return out, nil
}

// cleanProvinceNames 读存储时用：忽略存坏的项、去重、排序（不报错，不让一条坏
// 记录把整个限制弄失效）。
func cleanProvinceNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range in {
		p := normalizeCNProvince(raw)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sortProvinceNames(out)
	return out
}

func equalProvinceList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---- user_limits.json 里的 node_provinces ----

// nodeAllowedProvinces 返回 入站文件名 → 允许省份列表（只含非空项）。
func nodeAllowedProvinces() map[string][]string {
	st := loadUserLimits()
	if len(st.NodeProvinces) == 0 {
		return nil
	}
	out := map[string][]string{}
	for file, list := range st.NodeProvinces {
		if p := cleanProvinceNames(list); len(p) > 0 {
			out[file] = p
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// nodeAllowedProvincesOf 取一个节点允许的省份列表（空 = 不限）。
func nodeAllowedProvincesOf(file string) []string {
	return cleanProvinceNames(loadUserLimits().NodeProvinces[file])
}

// provinceSettings 是连接限制的两个全局开关（存 user_limits.json，默认都关，
// 旧配置缺字段时保持原行为）。
type provinceSettings struct {
	// OfflineOnly 纯离线模式：离线库未命中不调用在线查询接口，直接放行。
	OfflineOnly bool `json:"offline_only"`
	// OfficialSourcesOnly 仅官方 GitHub 源：离线库只从 raw.githubusercontent.com /
	// github.com 下载，禁用第三方 gh-proxy 等镜像。
	OfficialSourcesOnly bool `json:"official_sources_only"`
}

func loadProvinceSettings() provinceSettings {
	st := loadUserLimits()
	return provinceSettings{OfflineOnly: st.ProvinceOfflineOnly, OfficialSourcesOnly: st.ProvinceOfficialSourcesOnly}
}

func provinceOfflineOnlyEnabled() bool { return loadUserLimits().ProvinceOfflineOnly }

func provinceOfficialSourcesOnlyEnabled() bool { return loadUserLimits().ProvinceOfficialSourcesOnly }

// nodeProvincesByTag 把省份白名单（按入站文件名存）换算成按入站 tag 的映射
// （轮询连接判定用，与 limiter 的 nodeProvincesByTagFor 同口径）；节点文件
// 已删的跳过，WireGuard endpoint 不算（入口已禁用，与 nodeLimitsByTag 同款）。
func nodeProvincesByTag() map[string][]string {
	byFile := nodeAllowedProvinces()
	if len(byFile) == 0 {
		return nil
	}
	out := map[string][]string{}
	for _, a := range scanAdopted(panelPaths().ConfDir) {
		if a.Type == wgKind {
			continue
		}
		if p := byFile[a.File]; len(p) > 0 {
			out[a.Tag] = p
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// nodeProvincesByTagFor 按给定配置目录把 node_provinces 换算成按 tag 的映射
// （limiter 生成用；规则按 tag 认节点）。
func nodeProvincesByTagFor(confDir string) map[string][]string {
	byFile := nodeAllowedProvinces()
	if len(byFile) == 0 {
		return nil
	}
	out := map[string][]string{}
	for file, provs := range byFile {
		var doc map[string]any
		if readJSONFile(filepath.Join(confDir, file), &doc) != nil || doc == nil {
			continue
		}
		for _, ib := range inboundsOf(doc) {
			if tag := str(ib["tag"]); tag != "" {
				out[tag] = provs
			}
		}
	}
	return out
}

// setNodeProvinces 设置节点的省份白名单（空数组 = 关闭）。启用时与 setNodeIPLimit
// 同款校验（来源 IP 认不出真实客户端的节点禁用、需带 bandwidth-limiter 的新内核），
// 写入后重建 limiter 并 reload；任何一步失败都回滚 user_limits.json。
func setNodeProvinces(file string, provinces []string) error {
	// 全程串行化：并发保存时后完成者的回滚不能盖掉先完成者的状态。
	limitSaveMu.Lock()
	defer limitSaveMu.Unlock()
	file = strings.TrimSpace(file)
	norm, err := normalizeProvinceList(provinces)
	if err != nil {
		return err
	}
	n, _, err := loadNode(file)
	if err != nil {
		return err
	}
	if len(norm) > 0 {
		refreshNodeEdgeEvidence(n)
		if reason := nodeProvinceLimitBlockReason(n); reason != "" {
			return fmt.Errorf("%s", reason)
		}
		if !speedReady() {
			return fmt.Errorf("当前 sing-box 内核不支持连接限制，请先换成带 bandwidth-limiter 的 -xhttp-limiter 版本")
		}
		// CDN / 隧道 / SNI 节点先把真实 IP 还原形态对账到位再存限制，
		// 免得限制先生效、来源 IP 还是边缘/回环地址，等下一轮分钟对账才认得准。
		syncTrustedSource()
		syncSelfStealProxyForm()
	}
	userLimitMu.Lock()
	st := loadUserLimits()
	if st.NodeProvinces == nil {
		st.NodeProvinces = map[string][]string{}
	}
	old := cleanProvinceNames(st.NodeProvinces[file])
	if len(norm) == 0 {
		delete(st.NodeProvinces, file)
	} else {
		st.NodeProvinces[file] = norm
	}
	if err := saveUserLimits(st); err != nil {
		userLimitMu.Unlock()
		return err
	}
	userLimitMu.Unlock()
	// 同值重存不跳过：照常重建 limiter 并 reload 补下发（内核降级/升级、
	// 离线库刚下载、00-limiter.json 被外部改过时，同值保存即可自愈）。
	rollback := func(err error) error {
		userLimitMu.Lock()
		st2 := loadUserLimits()
		if st2.NodeProvinces == nil {
			st2.NodeProvinces = map[string][]string{}
		}
		if len(old) == 0 {
			delete(st2.NodeProvinces, file)
		} else {
			st2.NodeProvinces[file] = old
		}
		_ = saveUserLimits(st2)
		userLimitMu.Unlock()
		_ = syncLimiterAndReload()
		return err
	}
	// 已装的 speed_limit_sync.py 同步到新版，否则 ExecReload 时会抹掉
	// 省份节点的 inbound 规则与占位名单。
	if layoutOverride == nil {
		_ = installSpeedHook()
	}
	if len(norm) > 0 {
		if err := ensureClashAPI(); err != nil {
			return rollback(fmt.Errorf("开启连接统计（clash_api）失败：%w", err))
		}
	}
	if err := syncLimiterAndReload(); err != nil {
		return rollback(err)
	}
	// 首次启用且本地没有离线库：后台异步拉取，不阻塞保存。
	if len(norm) > 0 && provinceDBFetchOnEnable && !provinceDBCurrent().loaded {
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("离线分省库后台下载异常: %v", r)
					setProvinceLastErr(fmt.Sprintf("离线分省库后台下载异常：%v", r))
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
			defer cancel()
			if _, err := refreshProvinceDB(ctx); err != nil {
				log.Printf("离线分省库后台下载失败: %v", err)
			}
		}()
	}
	return nil
}

// provinceDBFetchOnEnable 首次启用省份限制时是否后台拉离线库。单测关掉：
// 那个后台协程会和后面测试里的 refreshProvinceDB 撞「正在更新中」（偶发失败）。
var provinceDBFetchOnEnable = true

// nodeProvinceLimitWarn 存量连接限制（省份白名单）的诚实警告（空 = 无）：
// 先设了省份限制、后来开了 CDN/隧道/SNI，或内核降级/离线库缺失时，
// 限制记录还在但实际不生效或只剩轮询兜底，必须明说，不能让界面显示
// 「仅允许 X」却没人管。n.AllowedProvinces 须已赋值。
func nodeProvinceLimitWarn(n *node) string {
	if n == nil || len(n.AllowedProvinces) == 0 {
		return ""
	}
	if reason := nodeProvinceLimitBlockReason(n); reason != "" {
		return "警告：该节点已设连接限制（仅允许 " + strings.Join(n.AllowedProvinces, "、") +
			"），但" + reason + "，省份限制当前可能不生效或认不准来源；可打开「连接限制」清空关闭，条件恢复后自动生效"
	}
	if !provinceLimitReady() {
		return "警告：该节点已设连接限制（仅允许 " + strings.Join(n.AllowedProvinces, "、") +
			"），但当前内核不支持连接时省份门控（可能刚降级），只靠面板约 3 秒轮询断开、离线未命中走在线复核或默认放行；在系统页更新 sing-box 内核后恢复连接时直接拒绝"
	}
	if !provinceDBCurrent().loaded {
		return "警告：该节点已设连接限制（仅允许 " + strings.Join(n.AllowedProvinces, "、") +
			"），但离线分省库未下载，连接时门控未下发，只靠面板轮询 + 在线复核；请在「连接限制」弹窗里点「更新离线库」"
	}
	// 新内核、传输带得了还原字段，但盘上入站文档没有 CF-Connecting-IP
	// 还原字段：对账保存失败（check 不过等），套了 CDN 的话来源仍是
	// 边缘 IP、会被省份门控全拒。面板每分钟重试，这里明说。
	if trustedSourceReady() && nodeTrustedSourceCapable(n) && n.File != "" {
		if doc, err := readNodeDoc(n.File); err == nil && !docHasTrustedSource(doc) {
			return "警告：该节点已设连接限制（仅允许 " + strings.Join(n.AllowedProvinces, "、") +
				"），但入站配置里还没有真实 IP 还原字段（CF-Connecting-IP，同步可能失败，面板每分钟重试，详见面板日志），经 Cloudflare 进来的连接会按边缘 IP 判省份而被拒"
		}
	}
	return ""
}

// ---- 离线分省库：文件格式与加载 ----

const (
	provinceDBFileName = "cn_province_db.bin"
	// FCPDB3 在 FCPDB2（IPv4 段表 0..33 中国省级 + 254 境外）的基础上新增
	// IPv6 段表（每条 33 字节：start [16]byte | end [16]byte | idx u8，
	// 网络字节序）。大端头：
	//   magic(7) + updated u64 + built4 u64 + built6 u64 +
	//   count4 u32 + count6 u32 + crc32 u32 = 43 字节
	// CRC32（IEEE）覆盖两段表全部条目字节（先 IPv4 表后 IPv6 表）。
	// 解码兼容旧 FCPDB2 / FCPDB1（无 IPv6 段表，IPv6 走在线兜底），下次刷新
	// 自动升到 FCPDB3。内核 bandwidth-limiter 的 province.go 按逐字节相同的格式读取。
	provinceDBMagic       = "FCPDB3\n"
	provinceDBMagicV2     = "FCPDB2\n"
	provinceDBMagicLegacy = "FCPDB1\n"
	provinceDBHeadLen     = 7 + 8 + 8 + 8 + 4 + 4 + 4 // = 43
	provinceDBHeadLenV2   = 7 + 8 + 8 + 4 + 4         // = 31
	provinceEntrySize     = 9                         // start u32 + end u32 + idx u8
	provinceEntrySizeV6   = 33                        // start [16]byte + end [16]byte + idx u8
	provinceDBMaxCount    = 2000000
	provinceDBMaxCountV6  = 2000000
	// provinceForeignIdx 是「已知非 CN/HK/MO/TW 的境外段」下标：
	// 0..33 是 cnProvinces 的 34 个省级行政区。
	provinceForeignIdx = 254
)

// provinceRange 是一条 IPv4 区间（含两端）及所属下标（cnProvinces 的
// 0..33，或 provinceForeignIdx = 254 表示境外）。
type provinceRange struct {
	start uint32
	end   uint32
	prov  uint8
}

// provinceRangeV6 是一条 IPv6 区间（含两端，网络字节序）及所属下标。
type provinceRangeV6 struct {
	start [16]byte
	end   [16]byte
	prov  uint8
}

// provinceDBContent 是离线库编码/解码后的完整内容（IPv4 + IPv6 两张段表）。
type provinceDBContent struct {
	updated time.Time
	built4  time.Time
	built6  time.Time
	ranges4 []provinceRange
	ranges6 []provinceRangeV6
}

func compareIP16(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }

// incIP16 返回 ip+1；全 0xff 时回绕为 0（只用于相邻段合并判重，回绕时
// 后面不可能再有更大的 start，不会误并）。
func incIP16(ip [16]byte) [16]byte {
	for i := 15; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			break
		}
	}
	return ip
}

// isMaxIP16 判断是否为全 0xff 的 IPv6 地址（incIP16 会回绕成 0，
// 相邻段合并时先挡住这种情况）。
func isMaxIP16(ip [16]byte) bool {
	for _, b := range ip {
		if b != 0xff {
			return false
		}
	}
	return true
}

func unixOrZero(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.Unix())
}

func timeOrZero(u uint64) time.Time {
	if u == 0 {
		return time.Time{}
	}
	return time.Unix(int64(u), 0)
}

func provinceDBPath() string {
	return filepath.Join(panelPaths().UserManagerDir, provinceDBFileName)
}

// encodeProvinceDB 把 IPv4 + IPv6 区间表编码成 FCPDB3 二进制库（头与段都用大端；
// IPv6 地址按网络字节序原样存放）。
func encodeProvinceDB(c provinceDBContent) []byte {
	entries := make([]byte, 0, len(c.ranges4)*provinceEntrySize+len(c.ranges6)*provinceEntrySizeV6)
	for _, r := range c.ranges4 {
		var b [9]byte
		binary.BigEndian.PutUint32(b[0:], r.start)
		binary.BigEndian.PutUint32(b[4:], r.end)
		b[8] = r.prov
		entries = append(entries, b[:]...)
	}
	for _, r := range c.ranges6 {
		var b [33]byte
		copy(b[0:16], r.start[:])
		copy(b[16:32], r.end[:])
		b[32] = r.prov
		entries = append(entries, b[:]...)
	}
	crc := crc32.ChecksumIEEE(entries)
	out := make([]byte, 0, provinceDBHeadLen+len(entries))
	out = append(out, provinceDBMagic...)
	var b8 [8]byte
	binary.BigEndian.PutUint64(b8[:], unixOrZero(c.updated))
	out = append(out, b8[:]...)
	binary.BigEndian.PutUint64(b8[:], unixOrZero(c.built4))
	out = append(out, b8[:]...)
	binary.BigEndian.PutUint64(b8[:], unixOrZero(c.built6))
	out = append(out, b8[:]...)
	var b4 [4]byte
	binary.BigEndian.PutUint32(b4[:], uint32(len(c.ranges4)))
	out = append(out, b4[:]...)
	binary.BigEndian.PutUint32(b4[:], uint32(len(c.ranges6)))
	out = append(out, b4[:]...)
	binary.BigEndian.PutUint32(b4[:], crc)
	out = append(out, b4[:]...)
	out = append(out, entries...)
	return out
}

// decodeProvinceDB 严格校验并解码离线库（FCPDB3 / FCPDB2 / FCPDB1）；任何一项
// 不对都报错（坏文件不加载）。旧 FCPDB2 / FCPDB1 没有 IPv6 段表，ranges6 为空。
func decodeProvinceDB(blob []byte) (c provinceDBContent, err error) {
	defer func() {
		if r := recover(); r != nil {
			c, err = provinceDBContent{}, fmt.Errorf("解码离线分省库异常：%v", r)
		}
	}()
	if len(blob) < len(provinceDBMagic) {
		return c, fmt.Errorf("不是离线分省库文件")
	}
	magic := string(blob[:len(provinceDBMagic)])
	var headLen, count4, count6 int
	var crc uint32
	legacy := false
	switch magic {
	case provinceDBMagic:
		headLen = provinceDBHeadLen
		if len(blob) < headLen {
			return c, fmt.Errorf("不是离线分省库文件")
		}
		p := len(provinceDBMagic)
		c.updated = timeOrZero(binary.BigEndian.Uint64(blob[p : p+8]))
		p += 8
		c.built4 = timeOrZero(binary.BigEndian.Uint64(blob[p : p+8]))
		p += 8
		c.built6 = timeOrZero(binary.BigEndian.Uint64(blob[p : p+8]))
		p += 8
		count4 = int(binary.BigEndian.Uint32(blob[p : p+4]))
		p += 4
		count6 = int(binary.BigEndian.Uint32(blob[p : p+4]))
		p += 4
		crc = binary.BigEndian.Uint32(blob[p : p+4])
	case provinceDBMagicV2, provinceDBMagicLegacy:
		headLen = provinceDBHeadLenV2
		if len(blob) < headLen {
			return c, fmt.Errorf("不是离线分省库文件")
		}
		legacy = magic == provinceDBMagicLegacy
		p := len(provinceDBMagic)
		c.updated = timeOrZero(binary.BigEndian.Uint64(blob[p : p+8]))
		p += 8
		c.built4 = timeOrZero(binary.BigEndian.Uint64(blob[p : p+8]))
		p += 8
		count4 = int(binary.BigEndian.Uint32(blob[p : p+4]))
		p += 4
		crc = binary.BigEndian.Uint32(blob[p : p+4])
	default:
		return c, fmt.Errorf("不是离线分省库文件")
	}
	if count4 <= 0 || count4 > provinceDBMaxCount {
		return c, fmt.Errorf("离线分省库段数异常（%d）", count4)
	}
	if count6 < 0 || count6 > provinceDBMaxCountV6 {
		return c, fmt.Errorf("离线分省库 IPv6 段数异常（%d）", count6)
	}
	if len(blob) != headLen+count4*provinceEntrySize+count6*provinceEntrySizeV6 {
		return c, fmt.Errorf("离线分省库长度不符")
	}
	entries := blob[headLen:]
	if crc32.ChecksumIEEE(entries) != crc {
		return c, fmt.Errorf("离线分省库校验和不对")
	}
	c.ranges4 = make([]provinceRange, count4)
	var prevEnd uint32
	for i := 0; i < count4; i++ {
		off := i * provinceEntrySize
		s := binary.BigEndian.Uint32(entries[off:])
		e := binary.BigEndian.Uint32(entries[off+4:])
		prov := entries[off+8]
		if s > e {
			return c, fmt.Errorf("离线分省库第 %d 段区间无效", i)
		}
		if i > 0 && s <= prevEnd {
			return c, fmt.Errorf("离线分省库第 %d 段与上一段重叠", i)
		}
		if prov == provinceForeignIdx {
			if legacy {
				return c, fmt.Errorf("离线分省库第 %d 段省份下标无效", i)
			}
		} else if int(prov) >= len(cnProvinces) {
			return c, fmt.Errorf("离线分省库第 %d 段省份下标无效", i)
		}
		c.ranges4[i] = provinceRange{start: s, end: e, prov: prov}
		prevEnd = e
	}
	if count6 > 0 {
		base := count4 * provinceEntrySize
		c.ranges6 = make([]provinceRangeV6, count6)
		var prevEnd6 [16]byte
		for i := 0; i < count6; i++ {
			off := base + i*provinceEntrySizeV6
			var s, e [16]byte
			copy(s[:], entries[off:off+16])
			copy(e[:], entries[off+16:off+32])
			prov := entries[off+32]
			if compareIP16(s, e) > 0 {
				return c, fmt.Errorf("离线分省库 IPv6 第 %d 段区间无效", i)
			}
			if i > 0 && compareIP16(s, prevEnd6) <= 0 {
				return c, fmt.Errorf("离线分省库 IPv6 第 %d 段与上一段重叠", i)
			}
			if prov != provinceForeignIdx && int(prov) >= len(cnProvinces) {
				return c, fmt.Errorf("离线分省库 IPv6 第 %d 段省份下标无效", i)
			}
			c.ranges6[i] = provinceRangeV6{start: s, end: e, prov: prov}
			prevEnd6 = e
		}
	}
	return c, nil
}

// provinceDBState 是当前已加载的离线库（只读快照）。
type provinceDBState struct {
	key            string // 路径 + 大小 + mtime；文件变了自动重读
	loaded         bool
	updated        time.Time
	built          time.Time // IPv4 xdb 构建时间
	built6         time.Time // IPv6 xdb 构建时间（旧 FCPDB2 为空）
	ranges         []provinceRange
	rangesV6       []provinceRangeV6
	foreignCount   int
	foreignCountV6 int
	loadErr        string
}

var provinceDBCache struct {
	mu    sync.RWMutex
	state *provinceDBState
}

// provinceDBReloadGate 限制重新 stat 文件的频率：内存命中后不再每连接
// 都走一次 stat，查表保持微秒级（文件被刷新时 refreshProvinceDB 会显式
// 作废缓存；外部手改文件最多 30 秒内被重读）。
var provinceDBReloadGate rateGate

// invalidateProvinceDBCache 作废内存缓存并允许下一次立即重读。
func invalidateProvinceDBCache() {
	provinceDBCache.mu.Lock()
	provinceDBCache.state = nil
	provinceDBCache.mu.Unlock()
	provinceDBReloadGate.mu.Lock()
	provinceDBReloadGate.last = time.Time{}
	provinceDBReloadGate.mu.Unlock()
}

// provinceDBCurrent 读磁盘上的离线库（按 mtime 缓存；损坏/缺失返回未加载状态）。
func provinceDBCurrent() *provinceDBState {
	provinceDBCache.mu.RLock()
	st := provinceDBCache.state
	provinceDBCache.mu.RUnlock()
	if st != nil && !provinceDBReloadGate.allow(30*time.Second) {
		return st
	}
	path := provinceDBPath()
	key := path + "|missing"
	var blob []byte
	var loadErr error
	if fi, err := os.Stat(path); err == nil {
		key = fmt.Sprintf("%s|%d|%d", path, fi.Size(), fi.ModTime().UnixNano())
		blob, loadErr = os.ReadFile(path)
	} else {
		loadErr = os.ErrNotExist
	}
	// 手动修正规则变化也要让缓存失效（修正文件 mtime/size 进 key）。
	if fi, err := os.Stat(provinceOverridesPath()); err == nil {
		key += fmt.Sprintf("|ov%d|%d", fi.Size(), fi.ModTime().UnixNano())
	}
	provinceDBCache.mu.RLock()
	if cur := provinceDBCache.state; cur != nil && cur.key == key {
		provinceDBCache.mu.RUnlock()
		return cur
	}
	provinceDBCache.mu.RUnlock()

	ns := &provinceDBState{key: key}
	switch {
	case loadErr == os.ErrNotExist:
		ns.loadErr = "离线分省库未下载"
	case loadErr != nil:
		ns.loadErr = "读取离线分省库失败：" + loadErr.Error()
	default:
		content, derr := decodeProvinceDB(blob)
		if derr != nil {
			ns.loadErr = derr.Error()
		} else {
			ns.loaded = true
			ns.updated = content.updated
			ns.built = content.built4
			ns.built6 = content.built6
			// 叠加手动修正：面板判定 / nginx geo / nft 集合 / stream
			// 共用这张段表，修正一处处处一致；原始库文件不动。
			ns.ranges, ns.rangesV6 = applyProvinceOverrides(content.ranges4, content.ranges6, loadProvinceOverrides())
			for _, r := range content.ranges4 {
				if r.prov == provinceForeignIdx {
					ns.foreignCount++
				}
			}
			for _, r := range content.ranges6 {
				if r.prov == provinceForeignIdx {
					ns.foreignCountV6++
				}
			}
		}
	}
	provinceDBCache.mu.Lock()
	if cur := provinceDBCache.state; cur == nil || cur.key != key {
		provinceDBCache.state = ns
	}
	st = provinceDBCache.state
	provinceDBCache.mu.Unlock()
	return st
}

// lookupProvinceOffline 离线匹配：命中返回 ("CN", 省份简称, true) 或
// ("FOREIGN", "", true)；未命中/无库返回 ok=false。
// IPv4-mapped IPv6 先 Unmap() 走 IPv4 表；纯 IPv6 查 IPv6 表（旧 FCPDB2 /
// FCPDB1 没有 IPv6 表，返回未命中走在线兜底）。
func lookupProvinceOffline(ip netip.Addr) (country, province string, ok bool) {
	if !ip.IsValid() {
		return "", "", false
	}
	ip = ip.Unmap()
	if !ip.Is4() && !ip.Is6() {
		return "", "", false
	}
	db := provinceDBCurrent()
	if db == nil || !db.loaded {
		return "", "", false
	}
	if ip.Is4() {
		if len(db.ranges) == 0 {
			return "", "", false
		}
		v := binary.BigEndian.Uint32(ip.AsSlice())
		ranges := db.ranges
		// 区间按 end 升序且不重叠：找到第一个 end >= v 的段再核对 start。
		i := sort.Search(len(ranges), func(i int) bool { return ranges[i].end >= v })
		if i < len(ranges) && ranges[i].start <= v {
			if ranges[i].prov == provinceForeignIdx {
				return "FOREIGN", "", true
			}
			if int(ranges[i].prov) < len(cnProvinces) {
				return "CN", cnProvinces[ranges[i].prov], true
			}
		}
		return "", "", false
	}
	if len(db.rangesV6) == 0 {
		return "", "", false
	}
	v := ip.As16()
	ranges := db.rangesV6
	i := sort.Search(len(ranges), func(i int) bool { return compareIP16(ranges[i].end, v) >= 0 })
	if i < len(ranges) && compareIP16(ranges[i].start, v) <= 0 {
		if ranges[i].prov == provinceForeignIdx {
			return "FOREIGN", "", true
		}
		if int(ranges[i].prov) < len(cnProvinces) {
			return "CN", cnProvinces[ranges[i].prov], true
		}
	}
	return "", "", false
}

// ---- xdb 解析（lionsoul2014/ip2region IPv4 xdb） ----

// parseIP2RegionXDB 解析 xdb：头 256 字节（version u16 / indexPolicy u16 /
// created u32 / startIndexPtr u32 / endIndexPtr u32，均小端），偏移 256 起
// 是 512KiB 向量索引，段索引从 startIndexPtr 到 endIndexPtr，每段 14 字节：
// startIP u32、endIP u32、dataLen u16、dataPtr u32（均小端）。region 字符串
// v3 格式为 国家|省份|城市|ISP|iso-alpha2-code。code 为 CN/HK/MO/TW 且能
// 规范出省份的段记 0..33，其他 ISO alpha-2 国家记 provinceForeignIdx（254），
// 保留段（iso=0）跳过；相邻同下标合并，返回按 start 升序且不重叠的区间表。
func parseIP2RegionXDB(blob []byte) (ranges []provinceRange, built time.Time, err error) {
	// 解析任何畸形/截断输入都只返回 error，绝不 panic（恢复兜底，正常路径
	// 的边界校验在下面逐项写明）。
	defer func() {
		if r := recover(); r != nil {
			ranges, built, err = nil, time.Time{}, fmt.Errorf("解析 IPv4 xdb 异常：%v", r)
		}
	}()
	if len(blob) < 256+512*1024 {
		return nil, time.Time{}, fmt.Errorf("xdb 文件过小（%d 字节）", len(blob))
	}
	ver := binary.LittleEndian.Uint16(blob[0:2])
	created := binary.LittleEndian.Uint32(blob[4:8])
	if ver < 2 || ver > 3 {
		return nil, time.Time{}, fmt.Errorf("不支持的 xdb 版本 %d", ver)
	}
	ipVer := binary.LittleEndian.Uint16(blob[16:18])
	if ipVer == 6 {
		return nil, time.Time{}, fmt.Errorf("这是 IPv6 xdb，不是 IPv4 xdb")
	}
	if ipVer != 0 && ipVer != 4 {
		return nil, time.Time{}, fmt.Errorf("不支持的 xdb ip_version %d", ipVer)
	}
	startPtrU := uint64(binary.LittleEndian.Uint32(blob[8:12]))
	endPtrU := uint64(binary.LittleEndian.Uint32(blob[12:16]))
	blobLen := uint64(len(blob))
	// endPtr 是最后一段索引的起点，每段 14 字节：必须保证 endPtr+14 <= len(blob)
	// （原来只判 endPtr >= len(blob)，endPtr == len(blob)-1 时循环读段会越界）。
	// 全部先用 uint64 判界，32 位平台上 uint32→int 也不会先溢出成负数。
	if startPtrU < 256 || endPtrU < startPtrU || endPtrU > blobLen-14 || (endPtrU-startPtrU)%14 != 0 {
		return nil, time.Time{}, fmt.Errorf("xdb 段索引越界或损坏")
	}
	count64 := (endPtrU-startPtrU)/14 + 1
	if count64 <= 0 || count64 > provinceDBMaxCount {
		return nil, time.Time{}, fmt.Errorf("xdb 段数异常（%d）", count64)
	}
	startPtr := int(startPtrU)
	count := int(count64)
	built = time.Unix(int64(created), 0)
	out := make([]provinceRange, 0, count/4)
	var prevEnd uint32
	havePrev := false
	for i := 0; i < count; i++ {
		off := startPtr + i*14
		sip := binary.LittleEndian.Uint32(blob[off : off+4])
		eip := binary.LittleEndian.Uint32(blob[off+4 : off+8])
		dlen := int(binary.LittleEndian.Uint16(blob[off+8 : off+10]))
		dptrU := uint64(binary.LittleEndian.Uint32(blob[off+10 : off+14]))
		// 先保证 dlen 合法、dptrU 在文件内，再相减/转 int，避免溢出与越界切片。
		if sip > eip || dlen <= 0 || dlen > len(blob) || dptrU > uint64(len(blob)) || int(dptrU) > len(blob)-dlen {
			return nil, time.Time{}, fmt.Errorf("xdb 第 %d 段索引损坏", i)
		}
		dptr := int(dptrU)
		// 正常 xdb 段按 startIP 升序、互不重叠；坏数据重叠时裁掉重叠部分。
		if havePrev && sip <= prevEnd {
			if eip <= prevEnd {
				continue
			}
			sip = prevEnd + 1
		}
		prevEnd = eip
		havePrev = true
		idx, ok := segmentIdxFromIP2Region(blob[dptr:dptr+dlen], ver)
		if !ok {
			continue
		}
		if n := len(out); n > 0 && out[n-1].prov == idx && (out[n-1].end == ^uint32(0) || sip <= out[n-1].end+1) {
			if eip > out[n-1].end {
				out[n-1].end = eip
			}
			continue
		}
		out = append(out, provinceRange{start: sip, end: eip, prov: idx})
	}
	if len(out) == 0 {
		return nil, time.Time{}, fmt.Errorf("xdb 里没有可用的分省数据")
	}
	if !sort.SliceIsSorted(out, func(i, j int) bool { return out[i].start < out[j].start }) {
		return nil, time.Time{}, fmt.Errorf("xdb 分省区间顺序异常")
	}
	return out, built, nil
}

// parseIP2RegionXDB6 解析 lionsoul2014/ip2region 的 IPv6 xdb（v3）：头 20 字节比
// IPv4 xdb 多出 IPVersion u16=6 与 RuntimePtrBytes u16=4（小端），仍然 256 字节头
// + 512KiB 向量索引；段索引每段 38 字节：startIP [16]byte、endIP [16]byte（
// 16 字节网络字节序原样存放）、dataLen u16、dataPtr u32（后两项小端）。
// region 字符串格式同 IPv4（国家|省份|城市|ISP|iso-alpha2），下标规则与合并
// 方式也相同（Reserved iso=0 跳过，相邻同下标合并）。
func parseIP2RegionXDB6(blob []byte) (ranges []provinceRangeV6, built time.Time, err error) {
	// 同 IPv4 解析：任何畸形/截断输入只返回 error，绝不 panic。
	defer func() {
		if r := recover(); r != nil {
			ranges, built, err = nil, time.Time{}, fmt.Errorf("解析 IPv6 xdb 异常：%v", r)
		}
	}()
	if len(blob) < 256+512*1024 {
		return nil, time.Time{}, fmt.Errorf("IPv6 xdb 文件过小（%d 字节）", len(blob))
	}
	ver := binary.LittleEndian.Uint16(blob[0:2])
	created := binary.LittleEndian.Uint32(blob[4:8])
	ipVer := binary.LittleEndian.Uint16(blob[16:18])
	if ver < 2 || ver > 3 {
		return nil, time.Time{}, fmt.Errorf("不支持的 xdb 版本 %d", ver)
	}
	if ipVer != 6 {
		return nil, time.Time{}, fmt.Errorf("不是 IPv6 xdb（ip_version=%d）", ipVer)
	}
	const segSize = 38 // 16 + 16 + 2 + 4
	startPtrU := uint64(binary.LittleEndian.Uint32(blob[8:12]))
	endPtrU := uint64(binary.LittleEndian.Uint32(blob[12:16]))
	blobLen := uint64(len(blob))
	// endPtr 是最后一段索引的起点，每段 38 字节：endPtr+38 不能越过文件尾。
	if startPtrU < 256 || endPtrU < startPtrU || endPtrU > blobLen-segSize || (endPtrU-startPtrU)%segSize != 0 {
		return nil, time.Time{}, fmt.Errorf("IPv6 xdb 段索引越界或损坏")
	}
	count64 := (endPtrU-startPtrU)/segSize + 1
	if count64 <= 0 || count64 > provinceDBMaxCountV6 {
		return nil, time.Time{}, fmt.Errorf("IPv6 xdb 段数异常（%d）", count64)
	}
	startPtr := int(startPtrU)
	count := int(count64)
	built = time.Unix(int64(created), 0)
	out := make([]provinceRangeV6, 0, count/16)
	var prevEnd [16]byte
	havePrev := false
	for i := 0; i < count; i++ {
		off := startPtr + i*segSize
		var sip, eip [16]byte
		copy(sip[:], blob[off:off+16])
		copy(eip[:], blob[off+16:off+32])
		dlen := int(binary.LittleEndian.Uint16(blob[off+32 : off+34]))
		dptrU := uint64(binary.LittleEndian.Uint32(blob[off+34 : off+38]))
		if compareIP16(sip, eip) > 0 || dlen <= 0 || dlen > len(blob) || dptrU > uint64(len(blob)) || int(dptrU) > len(blob)-dlen {
			return nil, time.Time{}, fmt.Errorf("IPv6 xdb 第 %d 段索引损坏", i)
		}
		dptr := int(dptrU)
		// 正常 xdb 段按 startIP 升序、互不重叠；坏数据重叠时裁掉重叠部分。
		if havePrev && compareIP16(sip, prevEnd) <= 0 {
			if compareIP16(eip, prevEnd) <= 0 {
				continue
			}
			sip = incIP16(prevEnd)
		}
		prevEnd = eip
		havePrev = true
		idx, ok := segmentIdxFromIP2Region(blob[dptr:dptr+dlen], ver)
		if !ok {
			continue
		}
		if n := len(out); n > 0 && out[n-1].prov == idx && (isMaxIP16(out[n-1].end) || compareIP16(sip, incIP16(out[n-1].end)) <= 0) {
			if compareIP16(eip, out[n-1].end) > 0 {
				out[n-1].end = eip
			}
			continue
		}
		out = append(out, provinceRangeV6{start: sip, end: eip, prov: idx})
	}
	if len(out) == 0 {
		return nil, time.Time{}, fmt.Errorf("IPv6 xdb 里没有可用的分省数据")
	}
	if !sort.SliceIsSorted(out, func(i, j int) bool { return compareIP16(out[i].start, out[j].start) < 0 }) {
		return nil, time.Time{}, fmt.Errorf("IPv6 xdb 分省区间顺序异常")
	}
	return out, built, nil
}

// segmentIdxFromIP2Region 从一条 region 字符串判定离线库段下标：
//   - v3（国家|省份|城市|ISP|iso）：中国（含港澳台）能规范出省份 → 0..33；
//     其他 ISO alpha-2 国家 → provinceForeignIdx（254）；iso 为 "0"/空等
//     保留或认不出的格式跳过（不猜，留给在线兜底）。
//   - v2（老库，中国|区域|省份|城市|ISP，无 ISO 码）：只认中国分省。
func segmentIdxFromIP2Region(region []byte, ver uint16) (uint8, bool) {
	parts := strings.Split(string(region), "|")
	if len(parts) < 5 {
		return 0, false
	}
	if ver < 3 {
		if parts[0] != "中国" {
			return 0, false
		}
		if p := normalizeCNProvince(parts[2]); p != "" {
			return cnProvinceIndex[p], true
		}
		// 老库里港澳台可能标在中国、省份字段为空，按区域/城市兜底一次。
		if p := normalizeCNProvince(parts[3]); p != "" {
			return cnProvinceIndex[p], true
		}
		return 0, false
	}
	code := strings.ToUpper(strings.TrimSpace(parts[4]))
	if code == "" && strings.HasPrefix(parts[0], "中国") {
		code = "CN"
	}
	switch code {
	case "HK":
		return cnProvinceIndex["香港"], true
	case "MO":
		return cnProvinceIndex["澳门"], true
	case "TW":
		return cnProvinceIndex["台湾"], true
	case "CN":
		if p := normalizeCNProvince(parts[1]); p != "" {
			return cnProvinceIndex[p], true
		}
		return 0, false
	}
	if isISOAlpha2(code) {
		return provinceForeignIdx, true
	}
	return 0, false
}

// isISOAlpha2 判断是不是两位大写 ISO 国家码（"0"、空串、乱码都返回 false）。
func isISOAlpha2(code string) bool {
	if len(code) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if code[i] < 'A' || code[i] > 'Z' {
			return false
		}
	}
	return true
}

// ---- 离线库下载 / 刷新 ----

// 真实拉取源（按顺序尝试，成功一个即停；实测均为 HTTP 200 且字节数与官方
// 一致：v4 = 11,124,956 字节 sha256 6521281f…，v6 = 37,283,723 字节 sha256
// ff19d609…）。同一行是同一平台的多个边缘域名，用于应对单域名不可达/DNS 污染。
var provinceDBSources = []string{
	// GitHub 官方直出优先（raw 与 github.com/raw 跳转两条线路）：
	// 真实性最强，官方不可达时才回退第三方镜像。
	"https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	"https://github.com/lionsoul2014/ip2region/raw/master/data/ip2region_v4.xdb",
	// jsDelivr 四组边缘域名（v4 在 20MB 上限内，实测均 200）
	"https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
	"https://fastly.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
	"https://gcore.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
	"https://testingcf.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
	// 公开 GitHub 代理镜像
	"https://gh-proxy.org/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	"https://gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	"https://edgeone.gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	"https://hk.gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	"https://v6.gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	"https://ghproxy.imciel.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	"https://ghfile.geekertao.top/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
	// jsDelivr 第三方镜像（较慢，兜底）
	"https://jsd.onmicrosoft.cn/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
	"https://cdn.jsdmirror.com/gh/lionsoul2014/ip2region@master/data/ip2region_v4.xdb",
	"https://ghproxy.net/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb",
}

// IPv6 xdb 约 37MB，超过 jsDelivr 单文件 20MB 上限（实测 cdn/fastly/gcore/
// testingcf.jsdelivr.net、cdn.jsdmirror.com、jsd.onmicrosoft.cn 均 403，故不列入）。
// 以下均为实测 HTTP 200 且完整下载的源，官方 raw/github 直出在前，代理镜像在后。
var provinceDBSourcesV6 = []string{
	"https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://github.com/lionsoul2014/ip2region/raw/master/data/ip2region_v6.xdb",
	"https://gh-proxy.org/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://hk.gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://edgeone.gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://v6.gh-proxy.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://ghproxy.imciel.com/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://ghfile.geekertao.top/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
	"https://ghproxy.net/https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb",
}

// provinceDBHTTPClient 用于下载 xdb：连接/首包超时收紧（死域名/被墙域名 ~10-30s
// 内失败，不会把整个刷新预算耗在一个镜像上），但读体本身允许慢速大文件（读超时由
// 单次请求 ctx 控制 180s）。
var provinceDBHTTPClient = &http.Client{
	CheckRedirect: provinceDBCheckRedirect,
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

// provinceOfficialRedirectHosts 是官方 GitHub 下载允许跳转到的域名
// （github.com/raw 跳 raw.githubusercontent.com，大文件可能跳
// objects/codeload 等官方资产域名）。
var provinceOfficialRedirectHosts = map[string]bool{
	"raw.githubusercontent.com":            true,
	"github.com":                           true,
	"codeload.github.com":                  true,
	"objects.githubusercontent.com":        true,
	"media.githubusercontent.com":          true,
	"release-assets.githubusercontent.com": true,
}

// provinceDBCheckRedirect 限制离线库下载的跳转：只允许 https、不降级；
// 原始源是官方 GitHub 时跳转只能去官方域名（「仅官方源」开关因此真
// 生效，官方源被劫持跳转到第三方会被拒）；原始源是第三方镜像时跳转
// 只能留在同一域名或去官方域名，不能被镜像甩到任意第三方。
func provinceDBCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("下载跳转次数过多")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("拒绝跳转到非 HTTPS 地址：%s", req.URL.Host)
	}
	orig := via[0].URL
	host := strings.ToLower(req.URL.Hostname())
	if provinceOfficialSource(orig.String()) {
		if !provinceOfficialRedirectHosts[host] {
			return fmt.Errorf("拒绝官方源跳转到非官方域名：%s", host)
		}
		return nil
	}
	if host == strings.ToLower(orig.Hostname()) || provinceOfficialRedirectHosts[host] {
		return nil
	}
	return fmt.Errorf("拒绝下载源跳转到第三方域名：%s", host)
}

// provinceOnlineCheckRedirect 限制在线查询的跳转：只能留在原域名、
// 不降级（ipwho.is 的 https 跳转不许去别的域名；显式启用的明文
// ip-api.com 也只能留在 ip-api.com）。
func provinceOnlineCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return fmt.Errorf("在线查询跳转次数过多")
	}
	orig := via[0].URL
	if req.URL.Scheme != orig.Scheme || !strings.EqualFold(req.URL.Hostname(), orig.Hostname()) {
		return fmt.Errorf("拒绝在线查询跳转到 %s://%s", req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// provinceOnlineHTTPClient 在线查询专用客户端（带跳转限制，不用
// http.DefaultClient 的无限制跳转）。
var provinceOnlineHTTPClient = &http.Client{CheckRedirect: provinceOnlineCheckRedirect}

var (
	// provinceFetch 可被单测替换成固定样本。
	provinceFetch = defaultProvinceFetch
	// 校验阈值：单测里会调小。全量 ip2region_v4.xdb 合并后实测约
	// 3.5 万段（其中境外约 9,500 段），阈值留 2 倍左右余量。
	provinceDBMinRanges        = 20000
	provinceDBMinForeignRanges = 5000
	// IPv6 xdb 合并后实测约 1.37 万段（境外约 5,700 段，覆盖 34 省）。
	provinceDBMinRangesV6        = 8000
	provinceDBMinForeignRangesV6 = 3000
	provinceDBMinProvinces       = 30
	// 新数据段数低于旧数据这个百分比时拒绝替换（防上游临时出错把库弄残）。
	provinceDBMaxShrinkPct = 70
	// 新库构建时间比当前库旧超过这个时长视为回滚，拒绝替换。
	provinceDBRollbackTolerance = 24 * time.Hour
	// 离线库多少天没更新算过期（后台自动刷新）。
	provinceDBStaleAfter = 7 * 24 * time.Hour

	provinceRefreshBusy atomic.Bool
	provinceRefreshMu   sync.Mutex
	provinceLastErr     struct {
		mu  sync.Mutex
		msg string
	}
	// provinceLastWarn 是部分更新警告（如 IPv6 源失败、沿用旧 IPv6 表）。
	provinceLastWarn struct {
		mu  sync.Mutex
		msg string
	}
	// provinceLastSource 记录最近一次成功更新所用的来源域名（排查哪个源出问题用）。
	provinceSourceMu     sync.Mutex
	provinceLastSourceV4 string
	provinceLastSourceV6 string
)

func setProvinceLastErr(msg string) {
	provinceLastErr.mu.Lock()
	provinceLastErr.msg = msg
	provinceLastErr.mu.Unlock()
}

func getProvinceLastErr() string {
	provinceLastErr.mu.Lock()
	defer provinceLastErr.mu.Unlock()
	return provinceLastErr.msg
}

func setProvinceLastWarn(msg string) {
	provinceLastWarn.mu.Lock()
	provinceLastWarn.msg = msg
	provinceLastWarn.mu.Unlock()
}

func getProvinceLastWarn() string {
	provinceLastWarn.mu.Lock()
	defer provinceLastWarn.mu.Unlock()
	return provinceLastWarn.msg
}

func setProvinceLastSource(v4 string, v6 *string) {
	provinceSourceMu.Lock()
	if v4 != "" {
		provinceLastSourceV4 = v4
	}
	if v6 != nil {
		provinceLastSourceV6 = *v6
	}
	provinceSourceMu.Unlock()
}

func getProvinceLastSource() (string, string) {
	provinceSourceMu.Lock()
	defer provinceSourceMu.Unlock()
	return provinceLastSourceV4, provinceLastSourceV6
}

// resetProvinceLastSource 清空来源记录（单测隔离用）。
func resetProvinceLastSource() {
	provinceSourceMu.Lock()
	provinceLastSourceV4, provinceLastSourceV6 = "", ""
	provinceSourceMu.Unlock()
}

// provinceDBStatus 是 /api/nodes 里的 province_db 状态摘要。
type provinceDBStatus struct {
	Loaded         bool   `json:"loaded"`
	UpdatedAt      string `json:"updated_at,omitempty"`
	Count          int    `json:"count"`
	ForeignCount   int    `json:"foreign_count,omitempty"`
	CountV6        int    `json:"count_v6,omitempty"`
	ForeignCountV6 int    `json:"foreign_count_v6,omitempty"`
	BuiltAt        string `json:"built_at,omitempty"`
	BuiltAtV6      string `json:"built_at_v6,omitempty"`
	Stale          bool   `json:"stale,omitempty"`
	Refreshing     bool   `json:"refreshing,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	Warning        string `json:"warning,omitempty"`
	LoadErr        string `json:"load_err,omitempty"`
	SourceV4       string `json:"source_v4,omitempty"`
	SourceV6       string `json:"source_v6,omitempty"`
}

func provinceDBStatusNow() provinceDBStatus {
	src4, src6 := getProvinceLastSource()
	st := provinceDBStatus{Refreshing: provinceRefreshBusy.Load(), LastError: getProvinceLastErr(), Warning: getProvinceLastWarn(),
		SourceV4: src4, SourceV6: src6}
	db := provinceDBCurrent()
	if db == nil {
		return st
	}
	if db.loaded {
		st.Loaded = true
		st.Count = len(db.ranges)
		st.ForeignCount = db.foreignCount
		st.CountV6 = len(db.rangesV6)
		st.ForeignCountV6 = db.foreignCountV6
		st.UpdatedAt = db.updated.In(time.Local).Format(time.RFC3339)
		if !db.built.IsZero() {
			st.BuiltAt = db.built.In(time.Local).Format(time.RFC3339)
		}
		if !db.built6.IsZero() {
			st.BuiltAtV6 = db.built6.In(time.Local).Format(time.RFC3339)
		}
		st.Stale = time.Since(db.updated) > provinceDBStaleAfter
	} else {
		st.LoadErr = db.loadErr
	}
	return st
}

func provinceSourceHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// provinceDBSourceHTTPS 下载源只允许 https://（拒绝明文 HTTP，避免篡改与
// 明文传输；清单里全部源均为 https）。
func provinceDBSourceHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

func defaultProvinceFetch(ctx context.Context, raw string) ([]byte, error) {
	if !provinceDBSourceHTTPS(raw) {
		return nil, fmt.Errorf("拒绝非 HTTPS 下载源")
	}
	// IPv6 xdb 约 37MB，慢机/慢线路下给足时间，并放宽最大体积。
	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "fanout-province-db/2")
	resp, err := provinceDBHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	const maxSize = 96 << 20
	blob, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(blob) > maxSize {
		return nil, fmt.Errorf("离线库文件过大")
	}
	return blob, nil
}

func validateProvinceDBRanges(ranges []provinceRange, old *provinceDBState) error {
	if len(ranges) < provinceDBMinRanges {
		return fmt.Errorf("离线分省库数据段数过少（%d）", len(ranges))
	}
	seen := map[uint8]bool{}
	foreign := 0
	for _, r := range ranges {
		if r.prov == provinceForeignIdx {
			foreign++
			continue
		}
		seen[r.prov] = true
	}
	if len(seen) < provinceDBMinProvinces {
		return fmt.Errorf("离线分省库覆盖省份过少（%d 个）", len(seen))
	}
	if foreign < provinceDBMinForeignRanges {
		return fmt.Errorf("离线分省库境外段过少（%d 段）", foreign)
	}
	if old != nil && old.loaded && len(old.ranges) > 0 && len(ranges)*100 < len(old.ranges)*provinceDBMaxShrinkPct {
		return fmt.Errorf("离线分省库段数明显变少（%d → %d），保留旧数据", len(old.ranges), len(ranges))
	}
	return nil
}

func validateProvinceDBRangesV6(ranges []provinceRangeV6, old *provinceDBState) error {
	if len(ranges) < provinceDBMinRangesV6 {
		return fmt.Errorf("离线分省库 IPv6 数据段数过少（%d）", len(ranges))
	}
	seen := map[uint8]bool{}
	foreign := 0
	for _, r := range ranges {
		if r.prov == provinceForeignIdx {
			foreign++
			continue
		}
		seen[r.prov] = true
	}
	if len(seen) < provinceDBMinProvinces {
		return fmt.Errorf("离线分省库 IPv6 覆盖省份过少（%d 个）", len(seen))
	}
	if foreign < provinceDBMinForeignRangesV6 {
		return fmt.Errorf("离线分省库 IPv6 境外段过少（%d 段）", foreign)
	}
	if old != nil && old.loaded && len(old.rangesV6) > 0 && len(ranges)*100 < len(old.rangesV6)*provinceDBMaxShrinkPct {
		return fmt.Errorf("离线分省库 IPv6 段数明显变少（%d → %d），保留旧数据", len(old.rangesV6), len(ranges))
	}
	return nil
}

// fetchProvinceRangesV4 依次尝试 IPv4 源，返回第一个解析+校验通过的段表
// 及来源域名。只接受 https:// 源；新库 built 比当前库旧超过 1 天视为回滚，
// 拒绝替换并继续试下一个源。开启「仅官方 GitHub 源」时跳过所有第三方镜像。
func fetchProvinceRangesV4(ctx context.Context) (ranges []provinceRange, built time.Time, source string, err error) {
	var lastErr error
	old := provinceDBCurrent()
	officialOnly := provinceOfficialSourcesOnlyEnabled()
	for _, src := range provinceDBSources {
		if officialOnly && !provinceOfficialSource(src) {
			continue
		}
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		if !provinceDBSourceHTTPS(src) {
			lastErr = fmt.Errorf("拒绝非 HTTPS 下载源：%s", provinceSourceHost(src))
			continue
		}
		blob, ferr := provinceFetch(ctx, src)
		if ferr != nil {
			lastErr = fmt.Errorf("%s 拉取失败：%v", provinceSourceHost(src), ferr)
			continue
		}
		r, b, perr := parseIP2RegionXDB(blob)
		if perr != nil {
			lastErr = fmt.Errorf("%s 数据无效：%v", provinceSourceHost(src), perr)
			continue
		}
		if rerr := checkProvinceDBRollback(old, b, false); rerr != nil {
			lastErr = fmt.Errorf("%s：%v", provinceSourceHost(src), rerr)
			continue
		}
		if verr := validateProvinceDBRanges(r, old); verr != nil {
			lastErr = verr
			continue
		}
		return r, b, provinceSourceHost(src), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("离线分省库 IPv4 更新失败")
	}
	return nil, time.Time{}, "", lastErr
}

// fetchProvinceRangesV6 依次尝试 IPv6 源，返回第一个解析+校验通过的段表
// 及来源域名；同样只接受 https:// 源并防 built 回滚。开启「仅官方 GitHub 源」
// 时跳过所有第三方镜像。
func fetchProvinceRangesV6(ctx context.Context) (ranges []provinceRangeV6, built time.Time, source string, err error) {
	var lastErr error
	old := provinceDBCurrent()
	officialOnly := provinceOfficialSourcesOnlyEnabled()
	for _, src := range provinceDBSourcesV6 {
		if officialOnly && !provinceOfficialSource(src) {
			continue
		}
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		if !provinceDBSourceHTTPS(src) {
			lastErr = fmt.Errorf("拒绝非 HTTPS 下载源：%s", provinceSourceHost(src))
			continue
		}
		blob, ferr := provinceFetch(ctx, src)
		if ferr != nil {
			lastErr = fmt.Errorf("%s 拉取失败：%v", provinceSourceHost(src), ferr)
			continue
		}
		r, b, perr := parseIP2RegionXDB6(blob)
		if perr != nil {
			lastErr = fmt.Errorf("%s 数据无效：%v", provinceSourceHost(src), perr)
			continue
		}
		if rerr := checkProvinceDBRollback(old, b, true); rerr != nil {
			lastErr = fmt.Errorf("%s：%v", provinceSourceHost(src), rerr)
			continue
		}
		if verr := validateProvinceDBRangesV6(r, old); verr != nil {
			lastErr = verr
			continue
		}
		return r, b, provinceSourceHost(src), nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("离线分省库 IPv6 更新失败")
	}
	return nil, time.Time{}, "", lastErr
}

// provinceOfficialSource 判断下载源是不是官方 GitHub 源：只认
// raw.githubusercontent.com 与 github.com/.../raw/...，其余（jsDelivr、
// 各类 gh-proxy / jsd.onmicrosoft.cn / ghproxy.net）都算第三方镜像。
func provinceOfficialSource(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() != "" {
		return false
	}
	switch strings.ToLower(u.Host) {
	case "raw.githubusercontent.com":
		return true
	case "github.com":
		return strings.Contains(u.Path, "/raw/")
	default:
		return false
	}
}

// checkProvinceDBRollback 防回滚与防未来 built：新下载的 xdb 构建时间
// 比当前库早超过 provinceDBRollbackTolerance（1 天）→ 判定为旧数据/
// 回滚；built 在未来超过 1 天 → 数据不可信。两种都拒绝替换（IPv4 整体
// 失败保旧库，IPv6 保留旧表并 warning），继续试下一个源。
func checkProvinceDBRollback(old *provinceDBState, built time.Time, v6 bool) error {
	label := "IPv4"
	if v6 {
		label = "IPv6"
	}
	// built 在未来（超过 1 天时钟偏差容忍）的数据不可信：镜像伪造一个
	// 未来 built 就能让防回滚永远判它最新、真官方库反而被判回滚拒收。
	if !built.IsZero() && built.After(time.Now().Add(provinceDBRollbackTolerance)) {
		return fmt.Errorf("离线分省库 %s 构建时间在未来（%s），数据不可信，拒绝替换",
			label, built.UTC().Format(time.RFC3339))
	}
	if old == nil || !old.loaded {
		return nil
	}
	oldBuilt := old.built
	if v6 {
		oldBuilt = old.built6
	}
	if oldBuilt.IsZero() || built.IsZero() {
		return nil
	}
	if oldBuilt.Sub(built) > provinceDBRollbackTolerance {
		return fmt.Errorf("离线分省库 %s 数据比当前库更旧（构建于 %s，当前库 %s，判定为回滚），保留旧数据",
			label, built.UTC().Format(time.RFC3339), oldBuilt.UTC().Format(time.RFC3339))
	}
	return nil
}

// errProvinceRefreshBusy：已有一次离线库更新在跑（后台定时或别的请求）。
// 接口据此在错误响应里带 busy:true，前端保存连接限制时可稍等重试或
// 直接沿用已加载的本地库，不把“正在更新中”当成更新失败拦住保存。
var errProvinceRefreshBusy = errors.New("离线分省库正在更新中，请稍候")

// refreshProvinceDB 拉取最新 IPv4 + IPv6 xdb、解析校验后原子替换离线库。
//   - IPv4 拉取/校验失败：整体刷新失败（与旧版同口径），旧库文件原样保留。
//   - IPv4 成功、IPv6 拉取/校验失败：成功写入，但日志与状态 warning 明确
//     报错；若旧库已有 IPv6 段表则原样沿用（绝不覆盖成空表），旧库没有时
//     IPv6 段表为空（IPv6 暂走在线复核）。
func refreshProvinceDB(ctx context.Context) (provinceDBStatus, error) {
	if !provinceRefreshBusy.CompareAndSwap(false, true) {
		return provinceDBStatusNow(), errProvinceRefreshBusy
	}
	defer provinceRefreshBusy.Store(false)
	provinceRefreshMu.Lock()
	defer provinceRefreshMu.Unlock()

	old := provinceDBCurrent()
	r4, b4, src4, err4 := fetchProvinceRangesV4(ctx)
	if err4 != nil {
		setProvinceLastErr(err4.Error())
		setProvinceLastWarn("")
		return provinceDBStatusNow(), err4
	}
	content := provinceDBContent{updated: time.Now(), built4: b4, ranges4: r4}
	warnMsg := ""
	r6, b6, src6, err6 := fetchProvinceRangesV6(ctx)
	var v6SourceUpdate *string
	if err6 != nil {
		if old != nil && old.loaded && len(old.rangesV6) > 0 {
			content.ranges6 = old.rangesV6
			content.built6 = old.built6
			warnMsg = "IPv6 更新失败，沿用旧 IPv6 段表：" + err6.Error()
		} else {
			warnMsg = "IPv6 更新失败（IPv6 暂走在线复核）：" + err6.Error()
			empty := ""
			v6SourceUpdate = &empty
		}
	} else {
		content.ranges6 = r6
		content.built6 = b6
		v6SourceUpdate = &src6
	}
	if warnMsg != "" {
		log.Printf("离线分省库部分更新：%s", warnMsg)
	}
	data := encodeProvinceDB(content)
	if err := writeFileAtomic(provinceDBPath(), data, 0600); err != nil {
		err := fmt.Errorf("写入离线分省库失败：%v", err)
		setProvinceLastErr(err.Error())
		setProvinceLastWarn(warnMsg)
		return provinceDBStatusNow(), err
	}
	setProvinceLastSource(src4, v6SourceUpdate)
	// 写成功立即作废内存缓存（同一 mtime 粒度下也能读到新库）。
	invalidateProvinceDBCache()
	// 手动修正叠加到新库：重建内核读的修正版库（无修正时删掉旧文件）。
	if rerr := regenCorrectedProvinceDB(); rerr != nil {
		log.Printf("更新离线库后重建修正版库失败: %v", rerr)
	}
	setProvinceLastErr("")
	// 内核门控（连接时秒拒境外/非允许省份）读的就是这份离线库：
	// 已有节点开着省份限制且内核支持时，立即重建 00-limiter.json
	// 并 reload，让新库（尤其是 FCPDB3 的 IPv6 段表）马上生效。
	// 这里必须强制 reload：库里只有 cn_province_db.bin 内容变了，
	// 00-limiter.json 里的文件路径字符串不变（changed==false），
	// 不能因此跳过重载，否则内核继续用旧库。
	if provinceLimitReady() && len(nodeAllowedProvinces()) > 0 {
		if rerr := syncLimiterAndReloadForce(true); rerr != nil {
			log.Printf("离线分省库更新后重载限速配置失败: %v", rerr)
			if warnMsg != "" {
				warnMsg += "；"
			}
			warnMsg += "离线库已更新，但重载内核失败：" + rerr.Error()
		}
	}
	// 端口级连接地区限制（nftables 集合/规则，见 port_province_nft.go）
	// 同样读这份离线库：有启用的端口限制就按新库自动重建并原子重载。
	if len(nginxProvincePorts()) > 0 {
		if perr := syncNginxProvince(); perr != nil {
			log.Printf("离线分省库更新后重建 nginx 端口地区判定失败: %v", perr)
		}
	}
	if len(portAllowedProvinces()) > 0 {
		if perr := syncAllPortProvinceNft(); perr != nil {
			log.Printf("离线分省库更新后重建端口连接地区限制失败: %v", perr)
			if warnMsg != "" {
				warnMsg += "；"
			}
			warnMsg += "离线库已更新，但重建端口连接地区限制失败：" + perr.Error()
		}
	}
	setProvinceLastWarn(warnMsg)
	return provinceDBStatusNow(), nil
}

// ensureProvinceDBForSave 保存地区限制前的离线库口径（节点/端口/面板
// 三个入口统一）：服务器已有完整可用离线库（文件存在且可解析、有
// IPv6 段表、没过期）就直接保存，不再每次保存都先更新；从没更新过
// （无文件）、文件损坏、缺 IPv6 表或已过期时先更新离线库：
//   - 更新成功：保存；
//   - 更新失败但磁盘上仍有可解析的旧库（缺 IPv6 / 过期）：照常保存，
//     返回警告明说（IPv6 来源可能全拒/新号段认不准，请稍后更新）；
//   - 更新失败且没有可用库：返回错误，调用方不保存。
//
// 判定前作废内存缓存强制重读磁盘，避免文件已被删/损坏但缓存还显示
// 已加载时误判有库。别的更新正在跑（busy）时等它结束再看库，那次
// 更新失败则自己再更新一次，不把「正在更新中」当失败拦住保存。
func ensureProvinceDBForSave(ctx context.Context) (string, error) {
	invalidateProvinceDBCache()
	if provinceDBUsableForSave() {
		return "", nil
	}
	var lastErr error
	for {
		_, err := refreshProvinceDB(ctx)
		if err == nil {
			lastErr = nil
			break
		}
		if !errors.Is(err, errProvinceRefreshBusy) {
			lastErr = err
			break
		}
		select {
		case <-ctx.Done():
			lastErr = ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
		if lastErr != nil {
			break
		}
		invalidateProvinceDBCache()
		if provinceDBUsableForSave() {
			return "", nil
		}
	}
	invalidateProvinceDBCache()
	db := provinceDBCurrent()
	if db == nil || !db.loaded {
		if lastErr != nil {
			return "", lastErr
		}
		return "", errors.New("离线分省库不可用")
	}
	if lastErr != nil {
		return provinceDBIncompleteWarn(lastErr), nil
	}
	// 更新「成功」但 IPv6 那半失败（沿用旧表/无表）：库可用，照常保存，
	// 缺 IPv6 表时明说。
	if st := provinceDBStatusNow(); st.CountV6 == 0 {
		return "离线分省库没有 IPv6 段表（IPv6 更新失败）：IPv6 来源可能全部被拒，请稍后点「更新离线库」", nil
	}
	return "", nil
}

// provinceDBUsableForSave 离线库完整可用：已加载、有 IPv6 段表、没过期。
func provinceDBUsableForSave() bool {
	st := provinceDBStatusNow()
	return st.Loaded && st.CountV6 > 0 && !st.Stale
}

// provinceDBIncompleteWarn 更新失败但沿用旧库保存时的警告。
func provinceDBIncompleteWarn(err error) string {
	st := provinceDBStatusNow()
	var why []string
	if st.CountV6 == 0 {
		why = append(why, "没有 IPv6 段表（IPv6 来源可能全部被拒）")
	}
	if st.Stale {
		why = append(why, "已超过 7 天未更新（新号段可能认不准）")
	}
	msg := "离线分省库更新失败（" + err.Error() + "），已按现有离线库保存"
	if len(why) > 0 {
		msg += "：现有库" + strings.Join(why, "、")
	}
	return msg + "，请稍后点「更新离线库」"
}

// provinceDBInUse 有没有哪处限制在用离线分省库：节点连接限制、端口
// 地区限制（nft 判定与 nginx http/stream 层判定共用 port_provinces）、
// 面板访问地区（v1.9.9 补：以前只看前两个，只开面板地区时库永不自动更新）。
func provinceDBInUse() bool {
	return len(nodeAllowedProvinces()) > 0 || len(portAllowedProvinces()) > 0 ||
		len(cleanProvinceNames(loadUserLimits().PanelProvinces)) > 0
}

// provinceAutoRefreshGate 限频：自动刷新失败后最多每小时重试一次。
var provinceAutoRefreshGate rateGate

// maybeAutoRefreshProvinceDB 后台低频检查：有节点/端口开了省份限制，且
// 离线库没加载、超过 7 天没更新、或上次只是部分成功（IPv6 更新失败沿用
// 旧表/无 IPv6 表，warning 非空）时异步刷新（不阻塞轮询）。部分成功
// 不等满 7 天：updated 已刷新成现在，按 stale 判要等一周 IPv6 才重试，
// 期间端口限制 IPv6 全拒/节点 IPv6 只靠在线复核；改为 6 小时后重试。
func maybeAutoRefreshProvinceDB() {
	if !provinceDBInUse() {
		return
	}
	st := provinceDBStatusNow()
	partial := st.Loaded && (st.Warning != "" || st.CountV6 == 0)
	if st.Loaded && !st.Stale && !partial {
		return
	}
	if st.Refreshing {
		return
	}
	retryEvery := time.Hour
	if partial && !st.Stale {
		retryEvery = 6 * time.Hour
	}
	if !provinceAutoRefreshGate.allow(retryEvery) {
		return
	}
	go func() {
		ok := false
		defer func() {
			if r := recover(); r != nil {
				log.Printf("离线分省库自动更新异常: %v", r)
				setProvinceLastErr(fmt.Sprintf("离线分省库自动更新异常：%v", r))
				setProvinceLastWarn("")
			}
			if !ok {
				// 失败/异常后从结束时刻起至少再退避 1 小时，避免反复拉同一个坏源。
				provinceAutoRefreshGate.mu.Lock()
				provinceAutoRefreshGate.last = time.Now()
				provinceAutoRefreshGate.mu.Unlock()
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
		defer cancel()
		if _, err := refreshProvinceDB(ctx); err != nil {
			log.Printf("离线分省库自动更新失败: %v", err)
			return
		}
		ok = true
	}()
}

// purged 删除节点时清 node_provinces（与 purgeNodeIPLimit 一起调用）。
func purgeNodeProvincesLocked(st *userLimitStore, file string) bool {
	if _, ok := st.NodeProvinces[file]; !ok {
		return false
	}
	delete(st.NodeProvinces, file)
	return true
}

// ---- 在线兜底（异步 + 缓存） ----

type onlineProvinceResult struct {
	ok       bool   // 查询成功（false = 失败/无结果，按 fail-open 放行）
	country  string // CN / HK / MO / TW / US ...
	province string // 规范省份简称（CN 省份未知时为空）
}

type onlineProvCacheEntry struct {
	res     onlineProvinceResult
	expires time.Time
}

type provinceGeoProvider struct {
	name  string
	url   func(ip string) string
	parse func([]byte) onlineProvinceResult
	// requiresOptIn 表示该源是明文 HTTP，默认不启用，需显式开关。
	requiresOptIn bool
}

var (
	// provinceNow 可被单测替换，验证 TTL 与退避。
	provinceNow = time.Now
	// provinceOnlineFetch 可被单测替换成固定响应（按 URL 区分）。
	provinceOnlineFetch = defaultProvinceOnlineFetch
)

const (
	provinceOnlineFailTTL = 5 * time.Minute
	provinceOnlineMaxJobs = 512
	provinceOnlineTimeout = 4 * time.Second
	provinceOnlineMaxBody = 64 << 10
	provinceOnlineWorkers = 8
)

// 成功缓存 TTL 与条数上限做成变量：单测里会调小/调短。
var (
	provinceOnlineCacheTTL = 24 * time.Hour
	provinceOnlineCacheMax = 4096
)

// 在线源：优先 UTF-8 JSON、免 Key。pconline 返回 GBK（不引入 x/text，跳过）。
// ip-api.com 免费版只有 http://（HTTPS 需付费），会把客户端公网 IP 明文发给
// 第三方：默认关闭，仅在 FANOUT_PROVINCE_ALLOW_HTTP_IPAPI=1 时作兜底。
var provinceOnlineAllowHTTPIPAPI = os.Getenv("FANOUT_PROVINCE_ALLOW_HTTP_IPAPI") == "1"

var provinceOnlineProviders = []provinceGeoProvider{
	{
		// ip.sb 数据来自 MaxMind，对电信 IPv6 段判定较准（ipwho.is
		// 会把这类段判到运营商总部省份）；免 Key、HTTPS。
		name: "ip.sb",
		url:  func(ip string) string { return "https://api.ip.sb/geoip/" + url.PathEscape(ip) },
		parse: func(blob []byte) onlineProvinceResult {
			var d struct {
				CountryCode string `json:"country_code"`
				Region      string `json:"region"`
			}
			if json.Unmarshal(blob, &d) != nil || d.CountryCode == "" {
				return onlineProvinceResult{}
			}
			return geoToProvinceResult(d.CountryCode, d.Region)
		},
	},
	{
		name: "ipwho.is",
		url:  func(ip string) string { return "https://ipwho.is/" + url.PathEscape(ip) + "?lang=zh-CN" },
		parse: func(blob []byte) onlineProvinceResult {
			var d struct {
				Success     bool   `json:"success"`
				CountryCode string `json:"country_code"`
				Region      string `json:"region"`
			}
			if json.Unmarshal(blob, &d) != nil || !d.Success {
				return onlineProvinceResult{}
			}
			return geoToProvinceResult(d.CountryCode, d.Region)
		},
	},
	{
		name: "ip-api.com",
		url: func(ip string) string {
			return "http://ip-api.com/json/" + url.PathEscape(ip) + "?lang=zh-CN&fields=status,countryCode,regionName"
		},
		parse: func(blob []byte) onlineProvinceResult {
			var d struct {
				Status      string `json:"status"`
				CountryCode string `json:"countryCode"`
				RegionName  string `json:"regionName"`
			}
			if json.Unmarshal(blob, &d) != nil || d.Status != "success" {
				return onlineProvinceResult{}
			}
			return geoToProvinceResult(d.CountryCode, d.RegionName)
		},
		requiresOptIn: true,
	},
}

var provinceOnline struct {
	mu       sync.Mutex
	entries  map[string]*onlineProvCacheEntry
	inflight map[string]bool
}

var (
	provinceOnlineSem     = make(chan struct{}, provinceOnlineWorkers)
	provinceOnlinePending atomic.Int32
)

func defaultProvinceOnlineFetch(ctx context.Context, raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(provinceOnlineAllowHTTPIPAPI && u.Scheme == "http" && u.Host == "ip-api.com") {
		return nil, fmt.Errorf("拒绝非 HTTPS 在线查询源")
	}
	ctx, cancel := context.WithTimeout(ctx, provinceOnlineTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	resp, err := provinceOnlineHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	blob, err := io.ReadAll(io.LimitReader(resp.Body, provinceOnlineMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(blob) > provinceOnlineMaxBody {
		return nil, fmt.Errorf("响应过大")
	}
	return blob, nil
}

func geoToProvinceResult(countryCode, region string) onlineProvinceResult {
	cc := strings.ToUpper(strings.TrimSpace(countryCode))
	switch cc {
	case "HK":
		return onlineProvinceResult{ok: true, country: "HK", province: "香港"}
	case "MO":
		return onlineProvinceResult{ok: true, country: "MO", province: "澳门"}
	case "TW":
		return onlineProvinceResult{ok: true, country: "TW", province: "台湾"}
	case "CN":
		return onlineProvinceResult{ok: true, country: "CN", province: normalizeCNProvince(region)}
	case "":
		return onlineProvinceResult{}
	default:
		return onlineProvinceResult{ok: true, country: cc}
	}
}

func fetchOnlineProvince(ctx context.Context, ip string) onlineProvinceResult {
	for _, p := range provinceOnlineProviders {
		if ctx.Err() != nil {
			break
		}
		if p.requiresOptIn && !provinceOnlineAllowHTTPIPAPI {
			continue
		}
		blob, err := provinceOnlineFetch(ctx, p.url(ip))
		if err != nil {
			continue
		}
		if res := p.parse(blob); res.ok {
			return res
		}
	}
	return onlineProvinceResult{}
}

func onlineCacheGet(ip string, now time.Time) (onlineProvinceResult, bool) {
	provinceOnline.mu.Lock()
	defer provinceOnline.mu.Unlock()
	e := provinceOnline.entries[ip]
	if e == nil || !now.Before(e.expires) {
		return onlineProvinceResult{}, false
	}
	return e.res, true
}

func onlineCachePut(ip string, res onlineProvinceResult, now time.Time) {
	provinceOnline.mu.Lock()
	defer provinceOnline.mu.Unlock()
	if provinceOnline.entries == nil {
		provinceOnline.entries = map[string]*onlineProvCacheEntry{}
	}
	ttl := provinceOnlineCacheTTL
	if !res.ok {
		ttl = provinceOnlineFailTTL
	}
	if _, exists := provinceOnline.entries[ip]; !exists && len(provinceOnline.entries) >= provinceOnlineCacheMax {
		for k, v := range provinceOnline.entries {
			if !now.Before(v.expires) {
				delete(provinceOnline.entries, k)
			}
		}
		for len(provinceOnline.entries) >= provinceOnlineCacheMax {
			var oldK string
			var oldE time.Time
			for k, v := range provinceOnline.entries {
				if oldK == "" || v.expires.Before(oldE) {
					oldK, oldE = k, v.expires
				}
			}
			delete(provinceOnline.entries, oldK)
		}
	}
	provinceOnline.entries[ip] = &onlineProvCacheEntry{res: res, expires: now.Add(ttl)}
}

// queueOnlineProvinceLookup 异步在线查询（in-flight 去重、并发上限 8、
// 待处理任务上限防刷）。当前轮不等待，结果写缓存供下一轮判定。
func queueOnlineProvinceLookup(ip string) {
	provinceOnline.mu.Lock()
	if provinceOnline.inflight == nil {
		provinceOnline.inflight = map[string]bool{}
	}
	if provinceOnline.inflight[ip] || provinceOnlinePending.Load() >= provinceOnlineMaxJobs {
		provinceOnline.mu.Unlock()
		return
	}
	provinceOnline.inflight[ip] = true
	provinceOnline.mu.Unlock()
	provinceOnlinePending.Add(1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("在线省份查询异常: %v", r)
			}
		}()
		defer provinceOnlinePending.Add(-1)
		defer func() {
			provinceOnline.mu.Lock()
			delete(provinceOnline.inflight, ip)
			provinceOnline.mu.Unlock()
		}()
		provinceOnlineSem <- struct{}{}
		defer func() { <-provinceOnlineSem }()
		ctx, cancel := context.WithTimeout(context.Background(), 2*provinceOnlineTimeout+time.Second)
		defer cancel()
		res := fetchOnlineProvince(ctx, ip)
		onlineCachePut(ip, res, provinceNow())
	}()
}

// ---- 判定 ----

// skipProvinceCheck 这些来源不判定（直接放行）：无效、回环、私网、链路本地、
// 未指定、组播（来源 IP 已被剥掉或不是公网客户端，与节点 IP 限制同口径）。
func skipProvinceCheck(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsUnspecified() || a.IsMulticast() || a.IsInterfaceLocalMulticast()
}

func provinceAllowed(prov string, allowed []string) bool {
	for _, p := range allowed {
		if p == prov {
			return true
		}
	}
	return false
}

// provinceVerdict 判断一个来源 IP 是否该踢。
//   - 离线命中境外段（FOREIGN）→ 直接踢，不触发在线查询；
//   - 离线命中中国分省：省份在允许列表 → 放行，否则踢；
//   - 离线未命中：纯离线模式下直接放行（不查缓存、不发任何外部请求）；
//     否则查在线缓存。成功且非 CN/HK/MO/TW → 踢；成功且 CN/HK/MO/TW →
//     省份未知放行，否则按允许列表判定；失败 → 放行（fail-open）；没缓存 →
//     入队异步查询，当前轮放行。
func provinceVerdict(ipStr string, allowed []string) (kick bool, reason string) {
	return provinceVerdictMode(ipStr, allowed, provinceOfflineOnlyEnabled())
}

// provinceVerdictMode 带显式纯离线标记的判定（轮询里每条连接复用同一个开关值，
// 不反复读 user_limits.json）。
func provinceVerdictMode(ipStr string, allowed []string, offlineOnly bool) (kick bool, reason string) {
	if len(allowed) == 0 {
		return false, ""
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || skipProvinceCheck(a) {
		return false, ""
	}
	a = a.Unmap()
	if country, prov, ok := lookupProvinceOffline(a); ok {
		if country == "FOREIGN" {
			return true, "FOREIGN"
		}
		if provinceAllowed(prov, allowed) {
			return false, ""
		}
		return true, country + "/" + prov
	}
	if offlineOnly {
		return false, ""
	}
	key := a.String()
	now := provinceNow()
	if res, hit := onlineCacheGet(key, now); hit {
		if !res.ok {
			return false, ""
		}
		switch res.country {
		case "CN", "HK", "MO", "TW":
			if res.province == "" || provinceAllowed(res.province, allowed) {
				return false, ""
			}
			return true, res.country + "/" + res.province
		default:
			return true, res.country
		}
	}
	queueOnlineProvinceLookup(key)
	return false, ""
}

// provinceLimitKicks 从一轮连接表里算出要踢的连接 ID（按节点 tag 对应允许省份）。
func provinceLimitKicks(conns []clashConn, allowedByTag map[string][]string) []string {
	if len(allowedByTag) == 0 {
		return nil
	}
	offlineOnly := provinceOfflineOnlyEnabled()
	kickSet := map[string]bool{}
	for _, c := range conns {
		allowed := allowedByTag[c.Node]
		if len(allowed) == 0 || c.ID == "" || c.SourceIP == "" {
			continue
		}
		if kick, _ := provinceVerdictMode(c.SourceIP, allowed, offlineOnly); kick {
			kickSet[c.ID] = true
		}
	}
	if len(kickSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(kickSet))
	for id := range kickSet {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ---- HTTP ----

// apiNodeProvinces 设置节点的省份白名单（POST {file, provinces}）。
func apiNodeProvinces(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	var in struct {
		File      string   `json:"file"`
		Provinces []string `json:"provinces"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式错误", "province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings()})
		return
	}
	// 已有完整可用离线库直接保存；从没更新过/库损坏/缺 IPv6/过期才
	// 先更新，更新失败且无可用库不保存（与端口/面板地区限制同口径；
	// 清空关闭不依赖离线库）。
	saveWarn := ""
	if len(in.Provinces) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 330*time.Second)
		dbWarn, rerr := ensureProvinceDBForSave(ctx)
		cancel()
		if dbWarn != "" {
			saveWarn = dbWarn
		}
		if rerr != nil {
			recordOp("连接限制", in.File, rerr)
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "更新离线库失败，未保存：" + rerr.Error(), "province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings()})
			return
		}
	}
	err := setNodeProvinces(in.File, in.Provinces)
	detail := in.File
	if err == nil {
		if norm := nodeAllowedProvincesOf(in.File); len(norm) > 0 {
			detail += " → " + strings.Join(norm, ",")
		} else {
			detail += " → 关闭"
		}
	}
	recordOp("连接限制", detail, err)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings()})
		return
	}
	resp := map[string]any{"ok": true, "province_db": provinceDBStatusNow(), "province_settings": loadProvinceSettings()}
	if saveWarn != "" {
		resp["warnings"] = []string{saveWarn}
	}
	if n, _, nerr := loadNode(in.File); nerr == nil {
		resp["node"] = n
	}
	writeJSON(w, http.StatusOK, resp)
}

// apiNodeProvincesRefresh 手动更新离线分省库。
func apiNodeProvincesRefresh(w http.ResponseWriter, r *http.Request) {
	if !requirePost(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 330*time.Second)
	defer cancel()
	st, err := refreshProvinceDB(ctx)
	detail := fmt.Sprintf("IPv4 %d 段 / IPv6 %d 段", st.Count, st.CountV6)
	if err != nil {
		detail = "失败：" + err.Error()
	}
	recordOp("更新离线省库", detail, err)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "busy": errors.Is(err, errProvinceRefreshBusy),
			"province_db": st, "province_settings": loadProvinceSettings()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "province_db": st, "province_settings": loadProvinceSettings()})
}

// apiNodeProvinceSettings 读取/保存连接限制的两个全局开关
// （纯离线模式 province_offline_only / 仅官方 GitHub 源
// province_official_sources_only，存 user_limits.json，默认都关）。
// GET 返回当前值；POST 只改请求里给出的字段，缺省字段保持原值。
func apiNodeProvinceSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": loadProvinceSettings()})
	case http.MethodPost:
		var in struct {
			OfflineOnly         *bool `json:"offline_only"`
			OfficialSourcesOnly *bool `json:"official_sources_only"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求格式错误", "settings": loadProvinceSettings()})
			return
		}
		userLimitMu.Lock()
		st := loadUserLimits()
		if in.OfflineOnly != nil {
			st.ProvinceOfflineOnly = *in.OfflineOnly
		}
		if in.OfficialSourcesOnly != nil {
			st.ProvinceOfficialSourcesOnly = *in.OfficialSourcesOnly
		}
		err := saveUserLimits(st)
		userLimitMu.Unlock()
		cur := loadProvinceSettings()
		if err != nil {
			recordOp("连接限制设置", "保存失败", err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存设置失败：" + err.Error(), "settings": cur})
			return
		}
		onOff := func(b bool) string {
			if b {
				return "开"
			}
			return "关"
		}
		recordOp("连接限制设置", "纯离线模式 "+onOff(cur.OfflineOnly)+" / 仅官方 GitHub 源 "+onOff(cur.OfficialSourcesOnly), nil)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": cur})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET / POST"})
	}
}
