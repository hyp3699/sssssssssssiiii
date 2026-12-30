package main

// 地区判定手动修正：离线库对个别运营商号段判错省份时（如电信 IPv6
// 段被判外省、实际在四川），管理员可把当前 IP 所在段修正为正确省份。
// 修正只改归属判定、不放宽地区语义：
//   - 修正规则存 province_overrides.json（0600），面板更新不丢；
//   - 面板内存判定（lookupProvinceOffline / provinceRangesToCIDRs，
//     即面板地区、nginx geo、nft 集合、stream 判定共用段表）在加载
//     离线库时叠加修正；
//   - 内核 bandwidth-limiter 直接读库文件，另生成修正版库
//     cn_province_db_corrected.bin 供内核读（原始库不动，删除修正后
//     重新生成即恢复离线库判定）；
//   - 更新离线库后自动重新叠加修正并重建各判定层。
// 段粒度：IPv6 按 /64、IPv4 按 /24，只修正当前 IP 所在小段。

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	provinceOverridesFileName   = "province_overrides.json"
	provinceCorrectedDBFileName = "cn_province_db_corrected.bin"
)

type provinceOverride struct {
	Prefix   string `json:"prefix"`   // CIDR（IPv6 /64 或 IPv4 /24）
	Province string `json:"province"` // 修正为的省份简称
}

var provinceOverrideMu sync.Mutex

func provinceOverridesPath() string {
	return filepath.Join(panelPaths().UserManagerDir, provinceOverridesFileName)
}

func provinceCorrectedDBPath() string {
	return filepath.Join(panelPaths().UserManagerDir, provinceCorrectedDBFileName)
}

// loadProvinceOverrides 读修正规则；文件缺失/损坏返回空（损坏不锁死判定，
// 按离线库原判定走，设置页列表为空可重新添加）。
func loadProvinceOverrides() []provinceOverride {
	blob, err := os.ReadFile(provinceOverridesPath())
	if err != nil {
		return nil
	}
	var list []provinceOverride
	if err := json.Unmarshal(blob, &list); err != nil {
		return nil
	}
	out := list[:0]
	for _, o := range list {
		if _, err := netip.ParsePrefix(o.Prefix); err != nil {
			continue
		}
		if _, ok := cnProvinceIndex[o.Province]; !ok {
			continue
		}
		out = append(out, o)
	}
	return out
}

func saveProvinceOverrides(list []provinceOverride) error {
	if list == nil {
		list = []provinceOverride{}
	}
	blob, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(provinceOverridesPath(), append(blob, '\n'), 0600)
}

// provinceOverridePrefix 当前 IP 的修正段：IPv6 /64、IPv4 /24。
func provinceOverridePrefix(ip netip.Addr) (netip.Prefix, error) {
	ip = ip.Unmap()
	if !ip.IsValid() || skipProvinceCheck(ip) {
		return netip.Prefix{}, fmt.Errorf("当前 IP 不是公网地址，不能修正")
	}
	bits := 24
	if ip.Is6() {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked(), nil
}

// applyProvinceOverrides 把修正叠加到段表：与修正段重叠的区间切分后
// 改省份下标，其余不变。返回新表（不改入参底层数组）。
func applyProvinceOverrides(r4 []provinceRange, r6 []provinceRangeV6, overrides []provinceOverride) ([]provinceRange, []provinceRangeV6) {
	if len(overrides) == 0 {
		return r4, r6
	}
	for _, o := range overrides {
		pfx, err := netip.ParsePrefix(o.Prefix)
		if err != nil {
			continue
		}
		idx, ok := cnProvinceIndex[o.Province]
		if !ok {
			continue
		}
		if pfx.Addr().Is4() {
			lo := ip4ToU32(pfx.Addr())
			hi := lo | (^uint32(0) >> pfx.Bits())
			r4 = overrideRanges4(r4, lo, hi, idx)
		} else {
			lo := pfx.Addr().As16()
			hi := lo
			for i := 0; i < 16; i++ {
				bit := i * 8
				switch {
				case bit+8 <= pfx.Bits():
				case bit >= pfx.Bits():
					hi[i] = 0xff
				default:
					hi[i] |= byte(0xff >> (pfx.Bits() - bit))
				}
			}
			r6 = overrideRanges6(r6, lo, hi, idx)
		}
	}
	return r4, r6
}

func ip4ToU32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func overrideRanges4(ranges []provinceRange, lo, hi uint32, idx uint8) []provinceRange {
	out := make([]provinceRange, 0, len(ranges)+2)
	inserted := false
	for _, r := range ranges {
		if r.end < lo || r.start > hi {
			if !inserted && r.start > hi {
				out = append(out, provinceRange{start: lo, end: hi, prov: idx})
				inserted = true
			}
			out = append(out, r)
			continue
		}
		if r.start < lo {
			out = append(out, provinceRange{start: r.start, end: lo - 1, prov: r.prov})
		}
		if !inserted {
			out = append(out, provinceRange{start: lo, end: hi, prov: idx})
			inserted = true
		}
		if r.end > hi {
			out = append(out, provinceRange{start: hi + 1, end: r.end, prov: r.prov})
		}
	}
	if !inserted {
		out = append(out, provinceRange{start: lo, end: hi, prov: idx})
	}
	return out
}

func overrideRanges6(ranges []provinceRangeV6, lo, hi [16]byte, idx uint8) []provinceRangeV6 {
	out := make([]provinceRangeV6, 0, len(ranges)+2)
	inserted := false
	for _, r := range ranges {
		if compareIP16(r.end, lo) < 0 || compareIP16(r.start, hi) > 0 {
			if !inserted && compareIP16(r.start, hi) > 0 {
				out = append(out, provinceRangeV6{start: lo, end: hi, prov: idx})
				inserted = true
			}
			out = append(out, r)
			continue
		}
		if compareIP16(r.start, lo) < 0 {
			out = append(out, provinceRangeV6{start: r.start, end: decIP16(lo), prov: r.prov})
		}
		if !inserted {
			out = append(out, provinceRangeV6{start: lo, end: hi, prov: idx})
			inserted = true
		}
		if compareIP16(r.end, hi) > 0 {
			out = append(out, provinceRangeV6{start: incIP16(hi), end: r.end, prov: r.prov})
		}
	}
	if !inserted {
		out = append(out, provinceRangeV6{start: lo, end: hi, prov: idx})
	}
	return out
}

func decIP16(ip [16]byte) [16]byte {
	for i := 15; i >= 0; i-- {
		ip[i]--
		if ip[i] != 0xff {
			break
		}
	}
	return ip
}

// regenCorrectedProvinceDB 按原始库 + 修正规则重建修正版库文件（内核读）。
// 无修正时删除修正版文件，内核回退读原始库。原始库缺失/损坏时只删
// 修正版并返回错误说明（面板判定 fail-open 口径不变）。
func regenCorrectedProvinceDB() error {
	overrides := loadProvinceOverrides()
	if len(overrides) == 0 {
		_ = os.Remove(provinceCorrectedDBPath())
		return nil
	}
	blob, err := os.ReadFile(provinceDBPath())
	if err != nil {
		_ = os.Remove(provinceCorrectedDBPath())
		return fmt.Errorf("离线分省库未下载，修正暂未生效，请先更新离线库")
	}
	content, err := decodeProvinceDB(blob)
	if err != nil {
		_ = os.Remove(provinceCorrectedDBPath())
		return fmt.Errorf("离线分省库损坏，修正暂未生效：%v", err)
	}
	content.ranges4, content.ranges6 = applyProvinceOverrides(content.ranges4, content.ranges6, overrides)
	return writeFileAtomic(provinceCorrectedDBPath(), encodeProvinceDB(content), 0600)
}

// provinceDBEffectivePath 内核读的库路径：有修正且修正版文件在就用修正版。
func provinceDBEffectivePath() string {
	if len(loadProvinceOverrides()) > 0 && pathExists(provinceCorrectedDBPath()) {
		return provinceCorrectedDBPath()
	}
	return provinceDBPath()
}

// syncProvinceOverridesApplied 修正变更后让各判定层立即生效：作废面板
// 内存缓存、重建修正版库、重建 nginx geo / nft 集合、重载内核 limiter。
// 任一层失败汇总返回警告，不回滚已保存的修正规则。
func syncProvinceOverridesApplied() []string {
	var warns []string
	if err := regenCorrectedProvinceDB(); err != nil {
		warns = append(warns, err.Error())
	}
	invalidateProvinceDBCache()
	if len(nginxProvincePorts()) > 0 {
		if err := syncNginxProvince(); err != nil {
			warns = append(warns, "重建 nginx 地区判定失败："+err.Error())
		}
	}
	if len(portAllowedProvinces()) > 0 {
		if err := syncAllPortProvinceNft(); err != nil {
			warns = append(warns, "重建端口地区限制失败："+err.Error())
		}
	}
	if provinceLimitReady() && len(nodeAllowedProvinces()) > 0 {
		if err := syncLimiterAndReloadForce(true); err != nil {
			warns = append(warns, "重载内核省份门控失败："+err.Error())
		}
	}
	return warns
}

// apiProvinceOverrides 地区判定手动修正：GET 看当前 IP 判定与修正列表；
// POST {action:"add", ip} 服务器拿该 IP 在线查归属地（ip.sb 优先），
// 把查到的省份保存为该 IP 所在段的修正覆盖；ip 留空用当前真实 IP，
// 可手动填直连 IP（开 VPN 进面板时修正直连段）。查不到/境外/省份
// 未知如实报错不保存。POST {action:"delete", prefix} 删除一条修正。
// 只由已登录管理员调用（挂在鉴权中间件内）；在线查询只在点击修正时
// 发生，IP 会发给查询服务。
func apiProvinceOverrides(a *Auth) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := panelRealIP(a, r)
		state := func() map[string]any {
			curProv, curCountry, prefix := "", "", ""
			if addr, err := netip.ParseAddr(ip); err == nil && !skipProvinceCheck(addr) {
				if c, prov, ok := lookupProvinceOffline(addr.Unmap()); ok {
					curCountry, curProv = c, prov
				}
				if pfx, err := provinceOverridePrefix(addr); err == nil {
					prefix = pfx.String()
				}
			}
			overrides := loadProvinceOverrides()
			if overrides == nil {
				overrides = []provinceOverride{}
			}
			return map[string]any{
				"current_ip":       ip,
				"current_province": curProv,
				"current_country":  curCountry,
				"current_prefix":   prefix,
				"overrides":        overrides,
			}
		}
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, state())
			return
		}
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
			return
		}
		var body struct {
			Action string `json:"action"`
			IP     string `json:"ip"`
			Prefix string `json:"prefix"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式不对"})
			return
		}
		provinceOverrideMu.Lock()
		list := loadProvinceOverrides()
		var opText string
		switch body.Action {
		case "add":
			target := strings.TrimSpace(body.IP)
			if target == "" {
				target = ip
			}
			addr, err := netip.ParseAddr(target)
			if err != nil {
				provinceOverrideMu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "IP 格式不对"})
				return
			}
			pfx, err := provinceOverridePrefix(addr)
			if err != nil {
				provinceOverrideMu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			// 服务器在线查归属地（只在点击修正时查）；查不到不保存。
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			res := fetchOnlineProvince(ctx, addr.Unmap().String())
			cancel()
			if !res.ok {
				provinceOverrideMu.Unlock()
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "在线查询失败，未保存修正（查询服务不可用或无结果）"})
				return
			}
			prov := res.province
			if _, ok := cnProvinceIndex[prov]; !ok {
				provinceOverrideMu.Unlock()
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "在线查询结果不是中国省份，未保存修正"})
				return
			}
			found := false
			for i := range list {
				if list[i].Prefix == pfx.String() {
					list[i].Province = prov
					found = true
				}
			}
			if !found {
				list = append(list, provinceOverride{Prefix: pfx.String(), Province: prov})
			}
			opText = "修正 " + pfx.String() + " → " + prov
		case "delete":
			pfx, err := netip.ParsePrefix(strings.TrimSpace(body.Prefix))
			if err != nil {
				provinceOverrideMu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "修正段格式不对"})
				return
			}
			kept := list[:0]
			for _, o := range list {
				if o.Prefix != pfx.Masked().String() {
					kept = append(kept, o)
				}
			}
			if len(kept) == len(list) {
				provinceOverrideMu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "这条修正不存在"})
				return
			}
			list = kept
			opText = "删除修正 " + pfx.Masked().String()
		default:
			provinceOverrideMu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action 不对"})
			return
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Prefix < list[j].Prefix })
		err := saveProvinceOverrides(list)
		provinceOverrideMu.Unlock()
		if err != nil {
			recordOp("地区判定修正", opText, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "保存修正失败：" + err.Error()})
			return
		}
		warns := syncProvinceOverridesApplied()
		recordOp("地区判定修正", opText, nil)
		out := state()
		out["ok"] = true
		if len(warns) > 0 {
			out["warnings"] = warns
		}
		writeJSON(w, http.StatusOK, out)
	}
}
