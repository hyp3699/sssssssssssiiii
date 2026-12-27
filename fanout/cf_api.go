package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Cloudflare API。凭证存在命名凭证列表（/etc/sing-box/cf-creds.json，0600）里，
// 调 API 时默认用按名字排序的第一条；某次操作指定了凭证（CredID 或一次性
// 字段）时用指定的。旧的全局凭证文件（token / cf-global.json）已废弃，
// 第一次读凭证列表时迁移成命名凭证并删掉。
//
// 网页永远不把完整凭证回传给前端，只给提示（前 4 位 + 长度）。

var (
	cfBaseURL = "https://api.cloudflare.com/client/v4"
	cfHTTP    = &http.Client{Timeout: 40 * time.Second}
)

// cfCreds 是一套 Cloudflare 凭证。
type cfCreds struct {
	Kind  string `json:"kind"` // token / global
	Token string `json:"-"`
	Email string `json:"email,omitempty"`
	Key   string `json:"-"`
}

// ---- 一次性凭证：开 CDN / 开隧道 / 申请证书时可以直接填 Token 或 Global Key，
// 只在这一次操作里用，不落盘，用完清掉（acme.sh 自己存的 SAVED_CF_* 也一并删）。
//
// v1.5.37：去掉了全局临时凭证（cfTemp）。凭证在 withCFOnce 开头定下来，
// 作为参数一路传给 cfCall，并发请求各用各的账号；长时间的 acme.sh
// 也不再卡住其他 CF 管理请求。

// acmeScrubMu 让「一次性凭证用完删 acme.sh 保存」与 acme.sh 申请/续期互斥，
// 免得删到别的申请刚存进去的凭证。
var acmeScrubMu sync.Mutex

// cfOnce 是请求里带的一次性凭证字段，嵌进各接口的请求体。
// CredID 是已存命名凭证的 id：指定它时用该凭证（持久凭证，不 scrub acme.sh 的保存）。
type cfOnce struct {
	CFToken string `json:"cf_token"`
	CFEmail string `json:"cf_email"`
	CFKey   string `json:"cf_key"`
	CredID  string `json:"cred_id,omitempty"`
}

// creds 把请求里的字段变成凭证；都没填返回 nil（用已保存的）。
func (o cfOnce) creds() (*cfCreds, error) {
	tok := strings.TrimSpace(o.CFToken)
	email := strings.TrimSpace(o.CFEmail)
	key := strings.TrimSpace(o.CFKey)
	switch {
	case tok != "":
		if len(tok) < 20 {
			return nil, fmt.Errorf("Token 太短，看着不像 Cloudflare API Token")
		}
		return &cfCreds{Kind: "token", Token: tok}, nil
	case email != "" || key != "":
		if !strings.Contains(email, "@") || len(key) < 20 {
			return nil, fmt.Errorf("邮箱或 Global API Key 格式不对")
		}
		return &cfCreds{Kind: "global", Email: email, Key: key}, nil
	}
	return nil, nil
}

// withCFOnce 定下这次操作用的凭证并交给 fn：CredID 指定的命名凭证 >
// 一次性字段 > 按名字排序的第一条命名凭证（可能为 nil，cfCall 会报「先配置凭证」）。
// 一次性凭证用完后删掉 acme.sh 的保存，错误里出现的凭证值换成 ***。
func withCFOnce(o cfOnce, fn func(cr *cfCreds) error) error {
	if id := strings.TrimSpace(o.CredID); id != "" {
		c := namedCredByID(id)
		if c == nil {
			return fmt.Errorf("凭证不存在（可能已被删除）")
		}
		return fn(c.toCF())
	}
	c, err := o.creds()
	if err != nil {
		return err
	}
	if c == nil {
		return fn(firstNamedCred())
	}
	defer func() {
		acmeScrubMu.Lock()
		scrubAcmeSavedCF()
		acmeScrubMu.Unlock()
	}()
	return scrubCredErr(fn(c), c)
}

// scrubCredErr 把错误文字里出现的一次性凭证值换成 ***。
func scrubCredErr(err error, c *cfCreds) error {
	if err == nil || c == nil {
		return err
	}
	msg := err.Error()
	clean := scrubCredText(msg, c)
	if clean == msg {
		return err
	}
	return errors.New(clean)
}

func scrubCredText(s string, c *cfCreds) string {
	if c == nil {
		return s
	}
	if c.Token != "" {
		s = strings.ReplaceAll(s, c.Token, "***")
	}
	if c.Key != "" {
		s = strings.ReplaceAll(s, c.Key, "***")
	}
	return s
}

// scrubAcmeSavedCF 删掉 acme.sh 在 account.conf 里自动保存的 Cloudflare 凭证。
// 用一次性凭证申请的证书因此不能自动续期，到期前再申请一次即可。
func scrubAcmeSavedCF() {
	lp := panelPaths()
	if lp.AcmeSh == "" {
		return
	}
	conf := filepath.Join(filepath.Dir(lp.AcmeSh), "account.conf")
	blob, err := os.ReadFile(conf)
	if err != nil {
		return
	}
	var keep []string
	changed := false
	for _, line := range strings.Split(string(blob), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "SAVED_CF_") {
			changed = true
			continue
		}
		keep = append(keep, line)
	}
	if changed {
		_ = writeFileAtomic(conf, []byte(strings.Join(keep, "\n")), 0600)
	}
}

// masked 给界面看的凭证提示。
func (c *cfCreds) masked() string {
	if c == nil {
		return ""
	}
	if c.Kind == "token" {
		return "Token " + maskSecret(c.Token)
	}
	return c.Email + " / Global Key " + maskSecret(c.Key)
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

// cfCall 发一次 API 请求，返回解析后的 JSON。Cloudflare 的错误信息原样带出来。
// 凭证由调用方传入（withCFOnce 定下的）；nil 时报「先配置凭证」。
func cfCall(cr *cfCreds, method, path string, payload any) (map[string]any, error) {
	if cr == nil {
		return nil, fmt.Errorf("先配置凭证")
	}
	creds := cr
	var body io.Reader
	if payload != nil {
		blob, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(blob)
	}
	req, err := http.NewRequest(method, cfBaseURL+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if creds.Kind == "token" {
		req.Header.Set("Authorization", "Bearer "+creds.Token)
	} else {
		req.Header.Set("X-Auth-Email", creds.Email)
		req.Header.Set("X-Auth-Key", creds.Key)
	}
	resp, err := cfHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 Cloudflare 失败: %w", err)
	}
	defer resp.Body.Close()
	blob, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var out map[string]any
	_ = json.Unmarshal(blob, &out)
	if resp.StatusCode == http.StatusNotFound {
		// 404 有时是「还没有这条规则」的正常状态（回源规则），有时是真的不存在。
		// 两件事都记下来：调用方用 errors.Is 判断，报错时又能带上 Cloudflare 的原话。
		return out, fmt.Errorf("%w: %s", errNotFound, cfErrors(out))
	}
	if out == nil {
		return nil, fmt.Errorf("Cloudflare 返回了无法解析的内容（HTTP %d）", resp.StatusCode)
	}
	if ok, _ := out["success"].(bool); !ok {
		return out, fmt.Errorf("Cloudflare: %s", cfErrors(out))
	}
	return out, nil
}

// errNotFound 用来区分 404（例如还没有回源规则）和真正的失败。
var errNotFound = fmt.Errorf("not found")

func cfErrors(m map[string]any) string {
	errs, _ := m["errors"].([]any)
	var msgs []string
	for _, e := range errs {
		if o := obj(e); o != nil {
			if msg := str(o["message"]); msg != "" {
				msgs = append(msgs, msg)
			}
		}
	}
	if len(msgs) == 0 {
		return "未知错误"
	}
	return strings.Join(msgs, "; ")
}

func cfResult(m map[string]any) any { return m["result"] }

func cfResultList(m map[string]any) []any {
	list, _ := m["result"].([]any)
	return list
}

// cfVerify 验证凭证是否可用。账户令牌不支持 /user/tokens/verify，所以退一步查 zones。
func cfVerify(cr *cfCreds) error {
	if cr == nil {
		return fmt.Errorf("先配置凭证")
	}
	if _, err := cfCall(cr, "GET", "/zones?per_page=1", nil); err != nil {
		return fmt.Errorf("凭证无效: %w", err)
	}
	return nil
}

// cfZone 是 Cloudflare 上的一个域名。
type cfZone struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Account  string `json:"account"`
	PlanID   string `json:"plan_id"`
	PlanName string `json:"plan_name"`
}

func cfZones(cr *cfCreds) ([]cfZone, error) {
	m, err := cfCall(cr, "GET", "/zones?per_page=50", nil)
	if err != nil {
		return nil, err
	}
	var out []cfZone
	for _, e := range cfResultList(m) {
		o := obj(e)
		if o == nil {
			continue
		}
		acct := ""
		if a := obj(o["account"]); a != nil {
			acct = str(a["id"])
		}
		planID, planName := "", ""
		if p := obj(o["plan"]); p != nil {
			planID, planName = str(p["id"]), str(p["name"])
		}
		out = append(out, cfZone{ID: str(o["id"]), Name: str(o["name"]), Status: str(o["status"]), Account: acct, PlanID: planID, PlanName: planName})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// cfFindZone 找出域名所属的 Zone：取最长的匹配后缀，与脚本 cf_find_zone 一致。
func cfFindZone(cr *cfCreds, domain string) (cfZone, error) {
	zones, err := cfZones(cr)
	if err != nil {
		return cfZone{}, err
	}
	best := cfZone{}
	for _, z := range zones {
		if domain == z.Name || strings.HasSuffix(domain, "."+z.Name) {
			if len(z.Name) > len(best.Name) {
				best = z
			}
		}
	}
	if best.ID == "" {
		return cfZone{}, fmt.Errorf("%s 不在当前 Cloudflare 账户下", domain)
	}
	return best, nil
}

// cfUpsertDNS 新建或覆盖 A/AAAA 记录（开代理）。
func cfUpsertDNS(cr *cfCreds, zoneID, domain, ip string, proxied bool) error {
	typ := "A"
	if strings.Contains(ip, ":") {
		typ = "AAAA"
	}
	clean := strings.Trim(ip, "[]")
	existing, err := cfCall(cr, "GET", "/zones/"+zoneID+"/dns_records?type="+typ+"&name="+domain, nil)
	var recordID string
	if err == nil {
		if list := cfResultList(existing); len(list) > 0 {
			recordID = str(obj(list[0])["id"])
		}
	}
	payload := map[string]any{"type": typ, "name": domain, "content": clean, "proxied": proxied, "ttl": 1}
	if recordID != "" {
		_, err = cfCall(cr, "PUT", "/zones/"+zoneID+"/dns_records/"+recordID, payload)
		if err == nil {
			cfInvalidateDNSCache(cr)
		}
		return err
	}
	_, err = cfCall(cr, "POST", "/zones/"+zoneID+"/dns_records", payload)
	if err == nil {
		cfInvalidateDNSCache(cr)
	}
	return err
}

// cfDNSRecord 是一条 DNS 记录。TTL/Priority/Data 只在多类型记录上用
// （v1.5.34：DNS 管理页新增/修改解析，MX 要 Priority，SRV/CAA 要 Data）。
type cfDNSRecord struct {
	ID       string
	Type     string
	Name     string
	Content  string
	Proxied  bool
	TTL      int
	Priority int
	Data     map[string]any
}

// cfListDNS 列出一个 Zone 的全部 DNS 记录（管理弹窗里删记录用）。
func cfListDNS(cr *cfCreds, zoneID string) ([]cfDNSRecord, error) {
	m, err := cfCall(cr, "GET", "/zones/"+zoneID+"/dns_records?per_page=500", nil)
	if err != nil {
		return nil, err
	}
	var out []cfDNSRecord
	for _, e := range cfResultList(m) {
		o := obj(e)
		if o == nil {
			continue
		}
		out = append(out, cfDNSRecord{ID: str(o["id"]), Type: str(o["type"]),
			Name: str(o["name"]), Content: str(o["content"]), Proxied: boolVal(o["proxied"]),
			TTL: num(o["ttl"]), Priority: num(o["priority"]), Data: obj(o["data"])})
	}
	return out, nil
}

// cfDNSRecordInput 是新增/修改一条 DNS 解析的入参（多类型）。
type cfDNSRecordInput struct {
	Type     string         `json:"type"`
	Name     string         `json:"name"`
	Content  string         `json:"content"`
	TTL      int            `json:"ttl"`
	Proxied  bool           `json:"proxied"`
	Priority int            `json:"priority"`
	Data     map[string]any `json:"data"`
}

// cfDNSTypes 是 DNS 管理页支持的解析类型（跟 Cloudflare 官网一样）。
var cfDNSTypes = []string{"A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA"}

// cfDNSTTLs 是可选的 TTL（秒），1 表示自动。
var cfDNSTTLs = []int{1, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 86400}

func validDNSTTL(ttl int) bool {
	for _, t := range cfDNSTTLs {
		if t == ttl {
			return true
		}
	}
	return false
}

// buildDNSRecordPayload 按类型校验入参并拼成 Cloudflare 的写记录请求体。
// 只有 A/AAAA/CNAME 能开小黄云，其他类型强制 proxied=false。
// SRV/CAA 的字段在 data 里（官网也是这么填的）。
func buildDNSRecordPayload(in cfDNSRecordInput) (map[string]any, error) {
	typ := strings.ToUpper(strings.TrimSpace(in.Type))
	supported := false
	for _, t := range cfDNSTypes {
		if t == typ {
			supported = true
			break
		}
	}
	if !supported {
		return nil, fmt.Errorf("不支持的解析类型：%s", in.Type)
	}
	name := strings.Trim(strings.TrimSpace(in.Name), ".")
	if name == "" {
		return nil, fmt.Errorf("记录名不能为空")
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = 1
	}
	if !validDNSTTL(ttl) {
		return nil, fmt.Errorf("TTL 无效：%d", ttl)
	}
	content := strings.TrimSpace(in.Content)
	proxied := in.Proxied
	payload := map[string]any{"type": typ, "name": name, "ttl": ttl}
	switch typ {
	case "A", "AAAA":
		ip := net.ParseIP(strings.Trim(content, "[]"))
		if ip == nil {
			return nil, fmt.Errorf("IP 无效：%s", content)
		}
		if typ == "A" && strings.Contains(content, ":") {
			return nil, fmt.Errorf("A 记录不能填 IPv6 地址")
		}
		if typ == "AAAA" && !strings.Contains(content, ":") {
			return nil, fmt.Errorf("AAAA 记录要填 IPv6 地址")
		}
		payload["content"] = strings.Trim(content, "[]")
		payload["proxied"] = proxied
	case "CNAME", "NS":
		target := strings.Trim(content, ".")
		if !validDomain(target) && !(typ == "CNAME" && validDNSName(target)) {
			return nil, fmt.Errorf("目标域名无效：%s", content)
		}
		payload["content"] = target
		payload["proxied"] = proxied && typ == "CNAME"
	case "TXT":
		if content == "" {
			return nil, fmt.Errorf("TXT 内容不能为空")
		}
		payload["content"] = content
		payload["proxied"] = false
	case "MX":
		target := strings.Trim(content, ".")
		if !validDomain(target) {
			return nil, fmt.Errorf("邮件服务器域名无效：%s", content)
		}
		if in.Priority < 0 || in.Priority > 65535 {
			return nil, fmt.Errorf("MX 优先级要在 0–65535 之间")
		}
		payload["content"] = target
		payload["priority"] = in.Priority
		payload["proxied"] = false
	case "SRV":
		data := in.Data
		service := str(data["service"])
		proto := str(data["proto"])
		domain := strings.Trim(str(data["name"]), ".")
		if domain == "" {
			// 前端没单独传域名部分时，从记录名 _sip._tcp.example.com 里拆。
			domain = name
			if strings.HasPrefix(domain, "_") {
				if parts := strings.Split(domain, "."); len(parts) > 2 {
					domain = strings.Join(parts[2:], ".")
				}
			}
		}
		target := strings.Trim(str(data["target"]), ".")
		if !strings.HasPrefix(service, "_") || !strings.HasPrefix(proto, "_") {
			return nil, fmt.Errorf("SRV 服务与协议要以 _ 开头（如 _sip、_tcp）")
		}
		if !validDomain(domain) {
			return nil, fmt.Errorf("SRV 域名无效：%s", domain)
		}
		if !validDomain(target) {
			return nil, fmt.Errorf("SRV 目标域名无效：%s", target)
		}
		port := num(data["port"])
		priority := num(data["priority"])
		weight := num(data["weight"])
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("SRV 端口要在 1–65535 之间")
		}
		if priority < 0 || priority > 65535 || weight < 0 || weight > 65535 {
			return nil, fmt.Errorf("SRV 优先级/权重要在 0–65535 之间")
		}
		payload["name"] = service + "." + proto + "." + domain
		payload["data"] = map[string]any{
			"service": service, "proto": proto, "name": domain,
			"priority": priority, "weight": weight, "port": port, "target": target,
		}
		payload["proxied"] = false
	case "CAA":
		data := in.Data
		flags := num(data["flags"])
		tag := strings.TrimSpace(str(data["tag"]))
		value := strings.TrimSpace(str(data["value"]))
		if flags < 0 || flags > 255 {
			return nil, fmt.Errorf("CAA 标志要在 0–255 之间")
		}
		switch tag {
		case "issue", "issuewild", "iodef":
		default:
			return nil, fmt.Errorf("CAA 标签只能是 issue / issuewild / iodef")
		}
		if value == "" {
			return nil, fmt.Errorf("CAA 值不能为空")
		}
		payload["data"] = map[string]any{"flags": flags, "tag": tag, "value": value}
		payload["proxied"] = false
	}
	return payload, nil
}

// cfCreateDNSRecord 新增一条 DNS 解析（多类型），返回建好的记录。
func cfCreateDNSRecord(cr *cfCreds, zoneID string, in cfDNSRecordInput) (map[string]any, error) {
	payload, err := buildDNSRecordPayload(in)
	if err != nil {
		return nil, err
	}
	m, err := cfCall(cr, "POST", "/zones/"+zoneID+"/dns_records", payload)
	if err != nil {
		return nil, err
	}
	cfInvalidateDNSCache(cr)
	return obj(m["result"]), nil
}

// cfUpdateDNSRecord 按记录 ID 更新一条 DNS 解析（内容/TTL/小黄云开关等）。
func cfUpdateDNSRecord(cr *cfCreds, zoneID, recordID string, in cfDNSRecordInput) error {
	payload, err := buildDNSRecordPayload(in)
	if err != nil {
		return err
	}
	_, err = cfCall(cr, "PUT", "/zones/"+zoneID+"/dns_records/"+recordID, payload)
	if err == nil {
		cfInvalidateDNSCache(cr)
	}
	return err
}

// cfDeleteDNSRecord 按记录 ID 删一条 DNS 记录。
func cfDeleteDNSRecord(cr *cfCreds, zoneID, recordID string) error {
	_, err := cfCall(cr, "DELETE", "/zones/"+zoneID+"/dns_records/"+recordID, nil)
	if err == nil {
		cfInvalidateDNSCache(cr)
	}
	return err
}

// cfGetSSL 读一个 Zone 当前的 SSL 模式（回源规则新建时显示用）。
func cfGetSSL(cr *cfCreds, zoneID string) (string, error) {
	m, err := cfCall(cr, "GET", "/zones/"+zoneID+"/settings/ssl", nil)
	if err != nil {
		return "", err
	}
	return str(obj(m["result"])["value"]), nil
}

func cfDNSRecords(cr *cfCreds, zoneID, name string) ([]cfDNSRecord, error) {
	m, err := cfCall(cr, "GET", "/zones/"+zoneID+"/dns_records?name="+name, nil)
	if err != nil {
		return nil, err
	}
	var out []cfDNSRecord
	for _, e := range cfResultList(m) {
		o := obj(e)
		if o == nil {
			continue
		}
		out = append(out, cfDNSRecord{ID: str(o["id"]), Type: str(o["type"]),
			Name: str(o["name"]), Content: str(o["content"]), Proxied: boolVal(o["proxied"])})
	}
	return out, nil
}

// cfDeleteDNS 只删 A / AAAA / CNAME，不碰同名 MX / TXT。
func cfDeleteDNS(cr *cfCreds, zoneID, domain string) error {
	recs, err := cfDNSRecords(cr, zoneID, domain)
	if err != nil {
		return err
	}
	var firstErr error
	deleted := false
	for _, r := range recs {
		switch r.Type {
		case "A", "AAAA", "CNAME":
			if _, err := cfCall(cr, "DELETE", "/zones/"+zoneID+"/dns_records/"+r.ID, nil); err != nil && firstErr == nil {
				firstErr = err
			} else {
				deleted = true
			}
		}
	}
	if deleted {
		cfInvalidateDNSCache(cr)
	}
	return firstErr
}

// cfDeleteOwnDNS 只删面板自己建的 DNS 记录，其他的原样保留（P2）：
// 回源规则建站时写的 A/AAAA（指向本机公网 IP），以及 Tunnel 的 CNAME
// （指向 *.cfargotunnel.com）。手写、别的工具建的记录一律不动，
// 免得删一条规则/路由时顺带清掉用户自己的解析。
// 返回被跳过的记录（"类型 内容"），调用方据此提示用户。
func cfDeleteOwnDNS(cr *cfCreds, zoneID, domain string) ([]string, error) {
	recs, err := cfDNSRecords(cr, zoneID, domain)
	if err != nil {
		return nil, err
	}
	hostIP := hostPublicIP()
	var skipped []string
	var firstErr error
	deleted := false
	for _, r := range recs {
		own := false
		switch r.Type {
		case "A", "AAAA":
			own = hostIP != "" && r.Content == hostIP
		case "CNAME":
			own = strings.HasSuffix(strings.ToLower(strings.TrimSuffix(r.Content, ".")), ".cfargotunnel.com")
		}
		if !own {
			skipped = append(skipped, r.Type+" "+r.Content)
			continue
		}
		if _, err := cfCall(cr, "DELETE", "/zones/"+zoneID+"/dns_records/"+r.ID, nil); err != nil && firstErr == nil {
			firstErr = err
		} else {
			deleted = true
		}
	}
	if deleted {
		cfInvalidateDNSCache(cr)
	}
	return skipped, firstErr
}

// cfSetSSL 设置 Zone 的 SSL 模式。
func cfSetSSL(cr *cfCreds, zoneID, mode string) error {
	_, err := cfCall(cr, "PATCH", "/zones/"+zoneID+"/settings/ssl", map[string]any{"value": mode})
	if err == nil {
		cfInvalidateOriginCache() // 回源汇总里带 SSL 模式，改完清缓存
	}
	return err
}

// cfSSLModes 是界面上可选的值。
var cfSSLModes = []string{"flexible", "full", "strict"}

// cfGetOriginRules 读回源规则；404 表示还没建过，当作空列表（与脚本一致）。
func cfGetOriginRules(cr *cfCreds, zoneID string) ([]any, error) {
	m, err := cfCall(cr, "GET", "/zones/"+zoneID+"/rulesets/phases/http_request_origin/entrypoint", nil)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	result := obj(m["result"])
	if result == nil {
		return nil, nil
	}
	rules, _ := result["rules"].([]any)
	return rules, nil
}

// cfOriginRulesMax 是 Cloudflare 每个 Zone 回源规则的默认上限（免费版 10 条）。
// 付费套餐更高，见 cfOriginPlanLimits；拿不到套餐信息时按这个最严的值算。
const cfOriginRulesMax = 10

// cfOriginPlanLimits 是 Cloudflare 各套餐的回源规则上限（官方配额：
// Free 10 / Pro 25 / Business 50 / Enterprise 300）。
// v1.5.37 之前全套餐硬编码 10，付费 zone 也会被截到 10 条（P3）。
var cfOriginPlanLimits = map[string]int{
	"free":       10,
	"pro":        25,
	"business":   50,
	"enterprise": 300,
}

// cfOriginLimitForPlan 按套餐 id 或名字取回源规则上限；认不出来按免费版算。
func cfOriginLimitForPlan(planID, planName string) int {
	if n, ok := cfOriginPlanLimits[strings.ToLower(strings.TrimSpace(planID))]; ok {
		return n
	}
	name := strings.ToLower(planName)
	switch {
	case strings.Contains(name, "enterprise"):
		return 300
	case strings.Contains(name, "business"):
		return 50
	case strings.Contains(name, "pro"):
		return 25
	case strings.Contains(name, "free"):
		return 10
	}
	return cfOriginRulesMax
}

// cfZonePlanLimit 取某个 Zone 的回源规则上限：
// 从 zone 列表里找该 zone 的套餐；列表拉不到就按免费版 10 条（最严）算，
// 宁可误拒一次添加，也不静默删掉别的规则。
func cfZonePlanLimit(cr *cfCreds, zoneID string) int {
	zones, err := cfZones(cr)
	if err != nil {
		return cfOriginRulesMax
	}
	for _, z := range zones {
		if z.ID == zoneID {
			return cfOriginLimitForPlan(z.PlanID, z.PlanName)
		}
	}
	return cfOriginRulesMax
}

// errOriginRulesFull 回源规则满了：不替别的节点删规则，让用户自己先删。
func errOriginRulesFull(limit int) error {
	return fmt.Errorf("回源规则已达上限（%d 条），请先删除再添加", limit)
}

// cfPutOriginRules 整份写回源规则。超过上限直接报错，绝不替用户删别的规则
// （v1.5.37：原来会静默删掉最老的 Auto_Script 规则，那是别的 CDN 节点的）。
// 上限按该 zone 的套餐取（P3），不是全套餐 10 条。
func cfPutOriginRules(cr *cfCreds, zoneID string, rules []any) error {
	if limit := cfZonePlanLimit(cr, zoneID); len(rules) > limit {
		return errOriginRulesFull(limit)
	}
	_, err := cfCall(cr, "PUT", "/zones/"+zoneID+"/rulesets/phases/http_request_origin/entrypoint",
		map[string]any{"rules": rules})
	if err == nil {
		cfInvalidateOriginCache()
	}
	return err
}

// isOwnOriginRule 是否是 cfSetOriginPort 给 domain 建的那条（会被新规则替换）。
func isOwnOriginRule(rule any, domain string) bool {
	o := obj(rule)
	desc := str(o["description"])
	expr := strings.ToLower(str(o["expression"]))
	return strings.HasPrefix(desc, "Auto_Script:") && strings.Contains(expr, `http.host eq "`+strings.ToLower(domain)+`"`)
}

// originRulesAfterSet 算出给 domain 设回源端口后的整份规则（替换同域名旧规则）。
func originRulesAfterSet(rules []any, domain string, port int) []any {
	var kept []any
	for _, r := range rules {
		if isOwnOriginRule(r, domain) {
			continue // 这条是同一个域名旧的回源规则，替换掉
		}
		kept = append(kept, r)
	}
	return append(kept, map[string]any{
		"description": "Auto_Script:VLESS_WSTLS_CDN_" + domain,
		"enabled":     true,
		"expression":  `(http.host eq "` + domain + `")`,
		"action":      "route",
		"action_parameters": map[string]any{
			"origin": map[string]any{"port": port},
		},
	})
}

// cfCheckOriginRoom 在改 DNS/SSL 之前先看回源规则还有没有位置：
// 满了就报错，什么都不动。同域名已有的规则会被替换，不占新位置。
// 上限按该 zone 的套餐取（P3）。
func cfCheckOriginRoom(cr *cfCreds, zoneID, domain string) error {
	rules, err := cfGetOriginRules(cr, zoneID)
	if err != nil {
		return err
	}
	if limit := cfZonePlanLimit(cr, zoneID); len(originRulesAfterSet(rules, domain, 1)) > limit {
		return errOriginRulesFull(limit)
	}
	return nil
}

// cfSetOriginPort 给某个域名加一条回源端口规则（CDN 回源用）。
func cfSetOriginPort(cr *cfCreds, zoneID, domain string, port int) error {
	rules, err := cfGetOriginRules(cr, zoneID)
	if err != nil {
		return err
	}
	return cfPutOriginRules(cr, zoneID, originRulesAfterSet(rules, domain, port))
}

// cfRemoveOriginPort 删掉某个域名自己的回源规则。
func cfRemoveOriginPort(cr *cfCreds, zoneID, domain string) error {
	rules, err := cfGetOriginRules(cr, zoneID)
	if err != nil {
		return err
	}
	var kept []any
	for _, r := range rules {
		o := obj(r)
		desc := str(o["description"])
		if strings.HasPrefix(desc, "Auto_Script:") && strings.HasSuffix(desc, "_"+domain) {
			continue
		}
		kept = append(kept, r)
	}
	return cfPutOriginRules(cr, zoneID, kept)
}

// cfDeleteCDN 删掉一个 CDN 域名的回源规则与 DNS（脚本 cf_remove_cdn_rules）。
func cfDeleteCDN(cr *cfCreds, domain string) error {
	if !validDomain(domain) {
		return nil
	}
	if cr == nil {
		return nil
	}
	zone, err := cfFindZone(cr, domain)
	if err != nil {
		return err
	}
	if err := cfRemoveOriginPort(cr, zone.ID, domain); err != nil {
		return err
	}
	return cfDeleteDNS(cr, zone.ID, domain)
}

// ---- Tunnel ----

// cfTunnel 是一条 Cloudflare Tunnel。
type cfTunnel struct {
	ID              string
	Name            string
	Status          string
	Connections     []string  // 已连上来的出口 IP（已去重，保持首次出现顺序）
	ConnCount       int       // 原始连接数（去重前，Cloudflare 并发 4 条连接就是 4）
	ConnsInactiveAt time.Time // 最近一次断开连接的时间（零值 = 从未连接过）
	CreatedAt       time.Time
}

func cfAccountID(cr *cfCreds) (string, error) {
	zones, err := cfZones(cr)
	if err != nil {
		return "", err
	}
	for _, z := range zones {
		if z.Account != "" {
			return z.Account, nil
		}
	}
	// 账号下还没有 Zone 时（只有 Tunnel），直接问 /accounts 拿第一个。
	m, err := cfCall(cr, "GET", "/accounts?per_page=1", nil)
	if err != nil {
		return "", fmt.Errorf("没有可用的 Cloudflare 账户")
	}
	for _, e := range cfResultList(m) {
		if id := str(obj(e)["id"]); id != "" {
			return id, nil
		}
	}
	return "", fmt.Errorf("没有可用的 Cloudflare 账户")
}

func cfListTunnels(cr *cfCreds, account string) ([]cfTunnel, error) {
	m, err := cfCall(cr, "GET", "/accounts/"+account+"/cfd_tunnel?per_page=100", nil)
	if err != nil {
		return nil, err
	}
	var out []cfTunnel
	for _, e := range cfResultList(m) {
		o := obj(e)
		if o == nil {
			continue
		}
		t := cfTunnel{
			ID: str(o["id"]), Name: str(o["name"]), Status: str(o["status"]),
			ConnsInactiveAt: parseCFTime(str(o["conns_inactive_at"])),
			CreatedAt:       parseCFTime(str(o["created_at"])),
		}
		if conns, ok := o["connections"].([]any); ok {
			seen := map[string]bool{}
			for _, c := range conns {
				if co := obj(c); co != nil {
					if ip := str(co["origin_ip"]); ip != "" {
						// v1.7.70：Cloudflare 对同一条隧道会返回多条并发连接（通常 4 条），
						// origin_ip 相同；去重后给界面展示，原始条数留在 ConnCount。
						t.ConnCount++
						if !seen[ip] {
							seen[ip] = true
							t.Connections = append(t.Connections, ip)
						}
					}
				}
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// parseCFTime 解析 Cloudflare 返回的 RFC3339 时间戳；空值或零值
// （0001-01-01T00:00:00Z，表示从未发生）返回零值。
func parseCFTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() <= 1 {
		return time.Time{}
	}
	return t
}

func cfCreateTunnel(cr *cfCreds, account, name string) (cfTunnel, error) {
	m, err := cfCall(cr, "POST", "/accounts/"+account+"/cfd_tunnel",
		map[string]any{"name": name, "config_src": "cloudflare"})
	if err != nil {
		return cfTunnel{}, err
	}
	o := obj(m["result"])
	if o == nil {
		return cfTunnel{}, fmt.Errorf("创建 Tunnel 失败：返回里没有结果")
	}
	cfInvalidateTunnelsCache()
	return cfTunnel{ID: str(o["id"]), Name: str(o["name"]), Status: str(o["status"])}, nil
}

// cfDeleteTunnel 删除一个命名 Tunnel（v1.5.34：隧道管理页删隧道）。
func cfDeleteTunnel(cr *cfCreds, account, id string) error {
	_, err := cfCall(cr, "DELETE", "/accounts/"+account+"/cfd_tunnel/"+id, nil)
	if err == nil {
		cfInvalidateTunnelsCache()
	}
	return err
}

// cfTunnelToken 取 Tunnel 的连接 Token（写进 cloudflared 入站）。
func cfTunnelToken(cr *cfCreds, account, id string) (string, error) {
	m, err := cfCall(cr, "GET", "/accounts/"+account+"/cfd_tunnel/"+id+"/token", nil)
	if err != nil {
		return "", err
	}
	tok := str(m["result"])
	if tok == "" {
		return "", fmt.Errorf("Tunnel Token 为空")
	}
	return tok, nil
}

// cfTunnelIngress 取现有 ingress 规则。
func cfTunnelIngress(cr *cfCreds, account, id string) ([]any, error) {
	m, err := cfCall(cr, "GET", "/accounts/"+account+"/cfd_tunnel/"+id+"/configurations", nil)
	if err != nil {
		return nil, err
	}
	cfg := obj(m["result"])
	if cfg == nil {
		return nil, nil
	}
	inner := obj(cfg["config"])
	if inner == nil {
		return nil, nil
	}
	ingress, _ := inner["ingress"].([]any)
	recordLocalTunnelIngress(id, ingress)
	return ingress, nil
}

// cfPutTunnelIngress 覆盖 ingress 规则。
func cfPutTunnelIngress(cr *cfCreds, account, id string, ingress []any) error {
	_, err := cfCall(cr, "PUT", "/accounts/"+account+"/cfd_tunnel/"+id+"/configurations",
		map[string]any{"config": map[string]any{"ingress": ingress}})
	if err == nil {
		cfInvalidateTunnelsCache() // 隧道列表带 ingress 域名，路由变了清缓存
		recordLocalTunnelIngress(id, ingress)
	}
	return err
}

// cfUpsertCNAME 让域名 CNAME 到 Tunnel。
func cfUpsertCNAME(cr *cfCreds, zoneID, hostname, content string) error {
	recs, err := cfDNSRecords(cr, zoneID, hostname)
	if err != nil {
		return err
	}
	payload := map[string]any{"type": "CNAME", "name": hostname, "content": content, "proxied": true, "ttl": 1}
	for _, r := range recs {
		if r.Type == "CNAME" {
			_, err := cfCall(cr, "PUT", "/zones/"+zoneID+"/dns_records/"+r.ID, payload)
			if err == nil {
				cfInvalidateDNSCache(cr)
			}
			return err
		}
		return fmt.Errorf("%s 已有 %s 记录，无法改成 Tunnel CNAME", hostname, r.Type)
	}
	_, err = cfCall(cr, "POST", "/zones/"+zoneID+"/dns_records", payload)
	if err == nil {
		cfInvalidateDNSCache(cr)
	}
	return err
}

// tunnelRoutePortBlocked 判断隧道路由的目标端口是否禁指（S3）：
// 面板端口（公网经隧道打进来就等于把管理界面暴露出去）和订阅服务
// 18080（经隧道打进来等于绕过令牌拿订阅）都不能做隧道出口。
func tunnelRoutePortBlocked(port int) bool {
	return port == getWebSettings().Port || port == 18080
}

func tunnelRoutePortBlockedWhy(port int) string {
	if port == 18080 {
		return "端口 18080 是订阅服务，不能走隧道"
	}
	return fmt.Sprintf("端口 %d 是管理界面端口，不能走隧道", port)
}

// cfAddTunnelRoute 给指定的 Tunnel 加一条路由（域名+路径 → 本地端口），
// 并把域名 CNAME 到该 Tunnel。脚本 cf_add_tunnel_route 的面板版：
// 脚本是先找本机 Tunnel 再加路由，这里隧道由调用方选好传进来。
func cfAddTunnelRoute(cr *cfCreds, account, tunnelID, hostname, path string, port int, https bool) error {
	if !validDomain(hostname) {
		return fmt.Errorf("隧道域名无效：%s", hostname)
	}
	if !validPort(port) {
		return fmt.Errorf("端口无效：%d", port)
	}
	if tunnelRoutePortBlocked(port) {
		return fmt.Errorf("%s", tunnelRoutePortBlockedWhy(port))
	}
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	ingress, err := cfTunnelIngress(cr, account, tunnelID)
	if err != nil {
		return err
	}
	// 去重：既有规则缺 path 时等价于 "/"，先归一化再比（没问题-1 的小缺口）。
	for _, e := range ingress {
		o := obj(e)
		if o == nil {
			continue
		}
		if str(o["hostname"]) == hostname && normRoutePath(str(o["path"])) == path {
			return fmt.Errorf("路由已存在：%s%s", hostname, path)
		}
	}
	var merged []any
	for _, e := range ingress {
		o := obj(e)
		if o != nil && str(o["service"]) == "http_status:404" {
			continue
		}
		merged = append(merged, e)
	}
	scheme := "http"
	rule := map[string]any{
		"hostname": hostname,
		"path":     path,
		"service":  fmt.Sprintf("%s://127.0.0.1:%d", scheme, port),
	}
	if https {
		rule["service"] = fmt.Sprintf("https://127.0.0.1:%d", port)
		rule["originRequest"] = map[string]any{"noTLSVerify": true, "http2Origin": true}
	}
	merged = insertIngressRule(merged, rule)
	merged = append(merged, map[string]any{"service": "http_status:404"})
	if len(merged) > 500 {
		return fmt.Errorf("Tunnel 路由太多（%d），先清理一些", len(merged))
	}
	if err := cfPutTunnelIngress(cr, account, tunnelID, merged); err != nil {
		return fmt.Errorf("下发 Tunnel 路由失败: %w", err)
	}
	zone, err := cfFindZone(cr, hostname)
	if err != nil {
		return err
	}
	if err := cfUpsertCNAME(cr, zone.ID, hostname, tunnelID+".cfargotunnel.com"); err != nil {
		return fmt.Errorf("设置 Tunnel CNAME 失败: %w", err)
	}
	return nil
}

// ingressPathCovers 判断已有规则的 path 是否会先吃掉新 path 的请求。
// cloudflared 的 path 是不锚定的正则：空或 "/" 匹配全部路径，
// "/ws" 也能匹配 "/ws2"，所以已有 path 是新 path 的前缀就算更泛。
func ingressPathCovers(existing, newPath string) bool {
	if existing == "" || existing == "/" {
		return true
	}
	return strings.HasPrefix(newPath, existing)
}

// insertIngressRule 把新路由插到第一条会先匹配到它的规则前面
// （同 hostname 或不带 hostname、path 更泛的），否则追加到末尾。
// rules 里不含兜底 404。
func insertIngressRule(rules []any, rule map[string]any) []any {
	host := str(rule["hostname"])
	path := str(rule["path"])
	for i, e := range rules {
		o := obj(e)
		if o == nil {
			continue
		}
		h := str(o["hostname"])
		if h != "" && !strings.EqualFold(h, host) {
			continue
		}
		if ingressPathCovers(str(o["path"]), path) {
			out := append([]any{}, rules[:i]...)
			out = append(out, rule)
			return append(out, rules[i:]...)
		}
	}
	return append(rules, rule)
}

// tunnelRoute 是一条「域名+路径 → 本地端口」的隧道路由。
type tunnelRoute struct {
	Hostname string
	Path     string
	Port     int
	HTTPS    bool // 入站自己带 TLS 时用 https 回源
}

// cloudflaredInbound 写 /etc/sing-box/conf/cloudflared.json（sing-box 的 cloudflared 入站）。
func writeCloudflaredInbound(token string) error {
	lp := panelPaths()
	doc := map[string]any{
		"inbounds": []any{map[string]any{
			"type": "cloudflared", "tag": "cloudflared-in", "token": token,
			"ha_connections": 4, "protocol": "quic", "post_quantum": true,
			"edge_ip_version": 0, "datagram_version": "v3",
		}},
	}
	blob, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(lp.ConfDir, "cloudflared.json")
	return writeSingboxConf(path, append(blob, '\n'), 0600)
}

// localTunnelID 读本机 cloudflared 入站（cloudflared.json）的 token，
// 解出它连的 Tunnel id；没有或解不出返回空。
// token 是 base64 的 JSON：{"a":账户,"t":Tunnel id,"s":密钥}。
func localTunnelID() string {
	blob, err := os.ReadFile(filepath.Join(panelPaths().ConfDir, "cloudflared.json"))
	if err != nil {
		return ""
	}
	var doc struct {
		Inbounds []struct {
			Type  string `json:"type"`
			Token string `json:"token"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(blob, &doc) != nil {
		return ""
	}
	for _, in := range doc.Inbounds {
		if in.Type == "cloudflared" && in.Token != "" {
			return tunnelIDFromToken(in.Token)
		}
	}
	return ""
}

func tunnelIDFromToken(tok string) string {
	tok = strings.TrimSpace(tok)
	var raw []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err = enc.DecodeString(tok); err == nil {
			break
		}
	}
	if err != nil {
		return ""
	}
	var t struct {
		T string `json:"t"`
	}
	if json.Unmarshal(raw, &t) != nil {
		return ""
	}
	return strings.ToLower(t.T)
}

// cfCleanupTunnelConnections 断开 Tunnel 的全部连接（有活动连接时 CF 拒绝删除）。
func cfCleanupTunnelConnections(cr *cfCreds, account, id string) error {
	_, err := cfCall(cr, "DELETE", "/accounts/"+account+"/cfd_tunnel/"+id+"/connections", nil)
	return err
}

// cfSetupTunnel 配好固定隧道：找到本机的 Tunnel（没有就建）→ 写 cloudflared 入站
// → 合并 ingress 路由 → CNAME。返回选的 Tunnel 与写进去的路由。
func cfSetupTunnel(cr *cfCreds, routes []tunnelRoute, zoneName, prefix string) (cfTunnel, string, error) {
	if len(routes) == 0 {
		return cfTunnel{}, "", fmt.Errorf("没有要添加的隧道路由")
	}
	for _, r := range routes {
		if !validPort(r.Port) {
			return cfTunnel{}, "", fmt.Errorf("端口无效：%d", r.Port)
		}
		if tunnelRoutePortBlocked(r.Port) {
			return cfTunnel{}, "", fmt.Errorf("%s", tunnelRoutePortBlockedWhy(r.Port))
		}
	}
	account, err := cfAccountID(cr)
	if err != nil {
		return cfTunnel{}, "", err
	}
	// 先把域名算清楚：Zone 不对就别往配置目录里写 cloudflared 入站
	zone, err := cfFindZone(cr, zoneName)
	if err != nil {
		return cfTunnel{}, "", err
	}
	hostname := strings.Trim(strings.TrimSpace(prefix), ".")
	switch {
	case hostname == "":
		hostname = zone.Name
	case hostname == zone.Name, strings.HasSuffix(hostname, "."+zone.Name):
	default:
		hostname = hostname + "." + zone.Name
	}
	if !validDomain(hostname) {
		return cfTunnel{}, "", fmt.Errorf("隧道域名无效：%s", hostname)
	}

	tunnels, err := cfListTunnels(cr, account)
	if err != nil {
		return cfTunnel{}, "", err
	}
	ip := hostPublicIP()
	var picked *cfTunnel
	for i := range tunnels {
		for _, c := range tunnels[i].Connections {
			if ip != "" && c == ip {
				picked = &tunnels[i]
				break
			}
		}
		if picked != nil {
			break
		}
	}
	if picked == nil {
		name := "fanout-tunnel"
		if host, _ := os.Hostname(); host != "" {
			name = "sb-" + host
		}
		t, err := cfCreateTunnel(cr, account, name)
		if err != nil {
			return cfTunnel{}, "", err
		}
		picked = &t
	}
	token, err := cfTunnelToken(cr, account, picked.ID)
	if err != nil {
		return cfTunnel{}, "", err
	}
	if err := writeCloudflaredInbound(token); err != nil {
		return cfTunnel{}, "", fmt.Errorf("写 cloudflared 入站失败: %w", err)
	}

	ingress, err := cfTunnelIngress(cr, account, picked.ID)
	if err != nil {
		return cfTunnel{}, "", err
	}
	for _, r := range routes {
		p := r.Path
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		for _, e := range ingress {
			o := obj(e)
			if o == nil {
				continue
			}
			// 去重：既有规则缺 path 时等价于 "/"，先归一化再比（没问题-1 的小缺口）。
			if str(o["hostname"]) == hostname && normRoutePath(str(o["path"])) == p {
				return cfTunnel{}, "", fmt.Errorf("路由已存在：%s%s", hostname, p)
			}
		}
	}

	var merged []any
	for _, e := range ingress {
		o := obj(e)
		if o != nil && str(o["service"]) == "http_status:404" {
			continue
		}
		merged = append(merged, e)
	}
	for _, r := range routes {
		p := r.Path
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		scheme := "http"
		if r.HTTPS {
			scheme = "https"
		}
		rule := map[string]any{
			"hostname": hostname,
			"path":     p,
			"service":  fmt.Sprintf("%s://127.0.0.1:%d", scheme, r.Port),
		}
		if r.HTTPS {
			rule["originRequest"] = map[string]any{"noTLSVerify": true, "http2Origin": true}
		}
		merged = insertIngressRule(merged, rule)
	}
	merged = append(merged, map[string]any{"service": "http_status:404"})

	if len(merged) > 500 {
		return cfTunnel{}, "", fmt.Errorf("Tunnel 路由太多（%d），先清理一些", len(merged))
	}
	if err := cfPutTunnelIngress(cr, account, picked.ID, merged); err != nil {
		return cfTunnel{}, "", fmt.Errorf("下发 Tunnel 路由失败: %w", err)
	}
	if err := cfUpsertCNAME(cr, zone.ID, hostname, picked.ID+".cfargotunnel.com"); err != nil {
		return cfTunnel{}, "", fmt.Errorf("设置 Tunnel CNAME 失败: %w", err)
	}
	return *picked, hostname, nil
}

// cfOriginCA 申请 Cloudflare Origin CA 证书（15 年），返回证书与私钥 PEM。
func cfOriginCA(cr *cfCreds, domain string) (string, string, error) {
	if !validDomain(domain) {
		return "", "", fmt.Errorf("域名格式无效")
	}
	m, err := cfCall(cr, "POST", "/certificates", map[string]any{
		"hostnames":          []string{domain},
		"requested_validity": 5475,
		"request_type":       "origin-ecc",
		"csr":                "",
	})
	if err != nil {
		return "", "", err
	}
	o := obj(m["result"])
	if o == nil {
		return "", "", fmt.Errorf("Cloudflare 没有返回证书")
	}
	cert := str(o["certificate"])
	key := str(o["private_key"])
	if cert == "" || key == "" {
		return "", "", fmt.Errorf("Cloudflare 返回的证书为空")
	}
	return cert, key, nil
}
