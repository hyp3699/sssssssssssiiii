package main

// 隧道近 24 小时流量（v1.7.70）：用 Cloudflare GraphQL Analytics API 的
// httpRequestsAdaptiveGroups（Free 计划可用，保留至少 31 天）按
// clientRequestHTTPHost 汇总 edgeResponseBytes。
//
// 查询按域名所属 Zone 分组批量发；Token 没有 Analytics:Read 权限或查询失败时
// 只在对应隧道上标 traffic_error，绝不影响隧道列表本身正常返回。

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const cfTraffic24hQuery = `query ($zoneTag: string, $filter: filter) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      httpRequestsAdaptiveGroups(limit: 1000, filter: $filter) {
        sum { edgeResponseBytes }
        dimensions { clientRequestHTTPHost }
      }
    }
  }
}`

// errCFAnalyticsPerm 表示凭证缺少 Analytics 权限（前端显示「需 Analytics 权限」）。
var errCFAnalyticsPerm = errors.New("需 Analytics 权限")

// cfGraphQL 发一次 GraphQL 查询（POST /graphql），返回 data 对象。
// 鉴权头与 cfCall 相同（Token 走 Bearer，Global Key 走 X-Auth-Email/Key）。
func cfGraphQL(cr *cfCreds, query string, vars map[string]any) (map[string]any, error) {
	if cr == nil {
		return nil, fmt.Errorf("先配置凭证")
	}
	payload, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, cfBaseURL+"/graphql", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if cr.Kind == "token" {
		req.Header.Set("Authorization", "Bearer "+cr.Token)
	} else {
		req.Header.Set("X-Auth-Email", cr.Email)
		req.Header.Set("X-Auth-Key", cr.Key)
	}
	resp, err := cfHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 Cloudflare 失败: %w", err)
	}
	defer resp.Body.Close()
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var out map[string]any
	_ = json.Unmarshal(blob, &out)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%w（HTTP %d）", errCFAnalyticsPerm, resp.StatusCode)
	}
	if out == nil {
		return nil, fmt.Errorf("Cloudflare GraphQL 返回无法解析的内容（HTTP %d）", resp.StatusCode)
	}
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		var msgs []string
		perm := false
		for _, e := range errs {
			o := obj(e)
			if o == nil {
				continue
			}
			switch num(o["code"]) {
			case 10000, 10001, 10002, 10003:
				perm = true
			}
			msg := str(o["message"])
			if msg != "" {
				msgs = append(msgs, msg)
			}
			low := strings.ToLower(msg)
			for _, kw := range []string{"auth", "permission", "not allowed", "does not have access", "do not have access", "no access", "not entitled", "entitlement", "forbidden", "unauthorized", "invalid token"} {
				if strings.Contains(low, kw) {
					perm = true
					break
				}
			}
		}
		if len(msgs) == 0 {
			msgs = []string{"未知错误"}
		}
		msg := strings.Join(msgs, "; ")
		if perm {
			return nil, fmt.Errorf("%w：%s", errCFAnalyticsPerm, msg)
		}
		return nil, fmt.Errorf("Cloudflare GraphQL: %s", msg)
	}
	data := obj(out["data"])
	if data == nil {
		return nil, fmt.Errorf("Cloudflare GraphQL 没有返回数据")
	}
	return data, nil
}

func cfNumInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int:
		return int64(n)
	case int64:
		return n
	case json.Number:
		i, _ := n.Int64()
		return i
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	}
	return 0
}

// cfZoneTraffic24h 查一个 Zone 下若干域名近 24 小时的边缘响应字节数。
// 返回 hostname（小写）→ 字节数；没有流量的域名不会出现在结果里。
func cfZoneTraffic24h(cr *cfCreds, zoneID string, hosts []string, since, until time.Time) (map[string]int64, error) {
	if len(hosts) == 0 {
		return map[string]int64{}, nil
	}
	vars := map[string]any{
		"zoneTag": zoneID,
		"filter": map[string]any{
			"datetime_geq":             since.UTC().Format(time.RFC3339),
			"datetime_lt":              until.UTC().Format(time.RFC3339),
			"clientRequestHTTPHost_in": hosts,
		},
	}
	data, err := cfGraphQL(cr, cfTraffic24hQuery, vars)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	viewer := obj(data["viewer"])
	if viewer == nil {
		return out, nil
	}
	zs, _ := viewer["zones"].([]any)
	for _, ze := range zs {
		zo := obj(ze)
		if zo == nil {
			continue
		}
		groups, _ := zo["httpRequestsAdaptiveGroups"].([]any)
		for _, ge := range groups {
			g := obj(ge)
			if g == nil {
				continue
			}
			dims := obj(g["dimensions"])
			sum := obj(g["sum"])
			if dims == nil || sum == nil {
				continue
			}
			host := strings.ToLower(strings.TrimSpace(str(dims["clientRequestHTTPHost"])))
			if host == "" {
				continue
			}
			out[host] += cfNumInt64(sum["edgeResponseBytes"])
		}
	}
	return out, nil
}

// cfAttachTunnelTraffic 给隧道列表视图补上 traffic_24h_bytes / traffic_error。
// hostsList[i] 对应 out[i] 的 hostnames。没绑定域名或域名不在当前凭证的 Zone 下时
// 不写这两个字段；任何失败都只标 traffic_error，不影响列表本身。
func cfAttachTunnelTraffic(cr *cfCreds, out []map[string]any, hostsList [][]string) {
	if len(out) == 0 {
		return
	}
	var all []string
	seenHost := map[string]bool{}
	for _, hs := range hostsList {
		for _, h := range hs {
			h = strings.ToLower(strings.TrimSpace(h))
			if h != "" && !seenHost[h] {
				seenHost[h] = true
				all = append(all, h)
			}
		}
	}
	if len(all) == 0 {
		return
	}
	zones, ok := cfZonesCacheGet(cr)
	if !ok {
		z, err := cfZones(cr)
		if err != nil {
			markAllTrafficError(out, hostsList, "查询失败")
			return
		}
		zones = z
		cfZonesCacheStore(cr, zones)
	}
	// 域名 → 所属 Zone（最长后缀匹配，与 cfFindZone 一致）。
	hostZone := map[string]cfZone{}
	for _, h := range all {
		best := cfZone{}
		for _, z := range zones {
			if z.ID == "" || z.Name == "" {
				continue
			}
			zn := strings.ToLower(z.Name)
			if h == zn || strings.HasSuffix(h, "."+zn) {
				if len(zn) > len(best.Name) {
					best = z
				}
			}
		}
		if best.ID != "" {
			hostZone[h] = best
		}
	}
	// 按 Zone 分组批量查。
	zoneHosts := map[string][]string{}
	var zoneOrder []string
	for _, h := range all {
		z, ok := hostZone[h]
		if !ok {
			continue
		}
		if _, exists := zoneHosts[z.ID]; !exists {
			zoneOrder = append(zoneOrder, z.ID)
		}
		zoneHosts[z.ID] = append(zoneHosts[z.ID], h)
	}
	if len(zoneOrder) == 0 {
		return
	}
	now := time.Now()
	since := now.Add(-24 * time.Hour)
	results := make(map[string]map[string]int64, len(zoneOrder))
	errs := make(map[string]error, len(zoneOrder))
	cfParallel(len(zoneOrder), 4, func(i int) {
		zid := zoneOrder[i]
		m, err := cfZoneTraffic24h(cr, zid, zoneHosts[zid], since, now)
		if err != nil {
			errs[zid] = err
			return
		}
		results[zid] = m
	})
	for i, hs := range hostsList {
		v := out[i]
		if v == nil || len(hs) == 0 {
			continue
		}
		var total int64
		matched := false
		var qerr error
		for _, h := range hs {
			lh := strings.ToLower(strings.TrimSpace(h))
			z, ok := hostZone[lh]
			if !ok {
				continue
			}
			matched = true
			if errs[z.ID] != nil {
				qerr = errs[z.ID]
				break
			}
			total += results[z.ID][lh]
		}
		if !matched {
			continue
		}
		if qerr != nil {
			if errors.Is(qerr, errCFAnalyticsPerm) {
				v["traffic_error"] = "需 Analytics 权限"
			} else {
				v["traffic_error"] = "查询失败"
			}
			continue
		}
		v["traffic_24h_bytes"] = total
	}
}

func markAllTrafficError(out []map[string]any, hostsList [][]string, msg string) {
	for i, v := range out {
		if v == nil || i >= len(hostsList) || len(hostsList[i]) == 0 {
			continue
		}
		v["traffic_error"] = msg
	}
}
