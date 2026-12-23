package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// 证书内置自动续期与续期日志（v1.7.90）。
//
// 以前自动续期完全靠系统 crontab 里的 acme.sh --cron：面板自己什么都不做，
// 自签 / Origin CA / 80 端口 IP 证书也照顾不到，续期失败也没有记录可查。
// 现在面板内置一个后台巡检循环（仿 user_expiry.go 的 startUserLimitLoop）：
//   - 启动后稍等片刻先跑一次，之后每小时检查一次；
//   - 只续 acme 证书与快到期（<30 天）且配了域名默认 CF 凭证的 Origin CA 证书
//     （15 年有效期，30 天内才续）；自签证书会换密钥对、改指纹，不自动续；
//     无法判断签发方式的跳过；
//   - 普通域名证书剩余 <30 天、IP 证书（6 天 shortlived）剩余 <72 小时才续；
//   - 失败后退避（普通 6 小时 / IP 2 小时），避免撞 Let's Encrypt 限速；
//   - 缺域名默认 CF 凭证时不报错刷屏，只记一条状态提示（24 小时最多一次）。
//
// 每次续期（手动 + 自动）都会记进 /etc/sing-box/cert-autorenew.json（0600）：
// 时间、来源、结果、凭证名字（只记名字，绝不记凭证值）、摘要与实际输出
// （脱敏后截断 8KB），每个域名最多保留最近 20 条（新的在前）。

const (
	certRenewSourceManual = "manual"
	certRenewSourceAuto   = "auto"

	certRenewResultOK    = "ok"
	certRenewResultError = "error"

	certRenewLogMaxEntries = 20
	certRenewLogMaxOutput  = 8 * 1024
	certRenewLogMaxSummary = 240

	certAutoThresholdDomainDays = 30
	certAutoThresholdIPHours    = 72
)

// 以下变量给单测替换用。
var (
	certAutoRenewInitialDelay     = 2 * time.Minute
	certAutoRenewInterval         = time.Hour
	certAutoRenewFailBackoff      = 6 * time.Hour
	certAutoRenewIPFailBackoff    = 2 * time.Hour
	certAutoRenewSkipNoteCooldown = 24 * time.Hour
	certAutoRenewClock            = time.Now
	certAutoRenewFn               = func(domain string) error {
		_, _, _, err := renewCertWithSource(domain, "", nil, certRenewSourceAuto)
		return err
	}
)

// certRenewLogEntry 是一条续期记录（手动 / 自动都记）。
type certRenewLogEntry struct {
	At       string `json:"at"`                  // RFC3339（带本地时区偏移）
	Source   string `json:"source"`              // manual / auto
	Result   string `json:"result"`              // ok / error
	CredName string `json:"cred_name,omitempty"` // 凭证名字（只有名字）
	Summary  string `json:"summary,omitempty"`   // 一句话结果 / 错误摘要
	Output   string `json:"output,omitempty"`    // 脱敏后的输出日志（最多 8KB）
}

// certAutoRenewStatus 是某个域名的自动续期状态（最近一次自动结果与退避）。
type certAutoRenewStatus struct {
	LastAutoAt   string `json:"last_auto_at,omitempty"`
	LastAutoOK   *bool  `json:"last_auto_ok,omitempty"`
	LastAutoErr  string `json:"last_auto_err,omitempty"`
	NextRetryAt  string `json:"next_retry_at,omitempty"`
	LastSkipNote string `json:"last_skip_note,omitempty"`
	LastSkipAt   string `json:"last_skip_at,omitempty"`
}

// certAutoRenewStore 是落盘的整套状态。
type certAutoRenewStore struct {
	// DisabledGlobally 为 true 表示关掉内置自动续期（默认 false = 开启）。
	DisabledGlobally bool `json:"disabled_globally,omitempty"`
	// Disabled 是按域名的单独关闭（auto_renew_disabled）。
	Disabled map[string]bool `json:"disabled,omitempty"`
	// Logs 按域名存续期记录，新的在前，最多 certRenewLogMaxEntries 条。
	Logs map[string][]certRenewLogEntry `json:"logs,omitempty"`
	// Status 按域名存最近一次自动续期结果 / 退避 / 跳过提示。
	Status map[string]*certAutoRenewStatus `json:"status,omitempty"`
}

func (s *certAutoRenewStore) statusFor(domain string) *certAutoRenewStatus {
	if s.Status == nil {
		s.Status = map[string]*certAutoRenewStatus{}
	}
	st := s.Status[domain]
	if st == nil {
		st = &certAutoRenewStatus{}
		s.Status[domain] = st
	}
	return st
}

var certAutoRenewMu sync.Mutex

// certAutoRenewFilePath 是自动续期状态与日志的落盘文件。
// 生产在 /etc/sing-box/cert-autorenew.json（与 cf-creds.json 同目录）；
// 单测用 layoutOverride 临时目录隔离。
func certAutoRenewFilePath() string {
	lp := panelPaths()
	if lp.CertAutoRenewFile != "" {
		return lp.CertAutoRenewFile
	}
	if lp.FanoutDir != "" {
		return filepath.Join(lp.FanoutDir, "cert-autorenew.json")
	}
	if layoutOverride != nil {
		return filepath.Join(os.TempDir(), fmt.Sprintf("fanout-cert-autorenew-%d.json", os.Getpid()))
	}
	return filepath.Join(fanoutWorkDir(), "cert-autorenew.json")
}

func loadCertAutoRenewStoreLocked() *certAutoRenewStore {
	s := &certAutoRenewStore{}
	blob, err := os.ReadFile(certAutoRenewFilePath())
	if err != nil {
		return withCertAutoRenewDefaults(s)
	}
	if err := json.Unmarshal(blob, s); err != nil {
		return withCertAutoRenewDefaults(&certAutoRenewStore{})
	}
	return withCertAutoRenewDefaults(s)
}

func withCertAutoRenewDefaults(s *certAutoRenewStore) *certAutoRenewStore {
	if s.Disabled == nil {
		s.Disabled = map[string]bool{}
	}
	if s.Logs == nil {
		s.Logs = map[string][]certRenewLogEntry{}
	}
	if s.Status == nil {
		s.Status = map[string]*certAutoRenewStatus{}
	}
	return s
}

func saveCertAutoRenewStoreLocked(s *certAutoRenewStore) error {
	blob, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(certAutoRenewFilePath(), append(blob, '\n'), 0600)
}

// updateCertAutoRenewStore 加锁读-改-写；fn 返回 false 表示无需落盘。
func updateCertAutoRenewStore(fn func(s *certAutoRenewStore) bool) {
	certAutoRenewMu.Lock()
	defer certAutoRenewMu.Unlock()
	s := loadCertAutoRenewStoreLocked()
	if !fn(s) {
		return
	}
	if err := saveCertAutoRenewStoreLocked(s); err != nil {
		log.Printf("保存证书自动续期状态失败: %v", err)
	}
}

// certAutoRenewSnapshotState 是一次读取的快照（供 listCerts / 接口 / 巡检使用）。
type certAutoRenewSnapshotState struct {
	Enabled  bool
	Disabled map[string]bool
	Status   map[string]certAutoRenewStatus
	Logs     map[string][]certRenewLogEntry
}

func certAutoRenewSnapshot() certAutoRenewSnapshotState {
	certAutoRenewMu.Lock()
	defer certAutoRenewMu.Unlock()
	s := loadCertAutoRenewStoreLocked()
	out := certAutoRenewSnapshotState{
		Enabled:  !s.DisabledGlobally,
		Disabled: map[string]bool{},
		Status:   map[string]certAutoRenewStatus{},
		Logs:     map[string][]certRenewLogEntry{},
	}
	for d, v := range s.Disabled {
		if v {
			out.Disabled[d] = true
		}
	}
	for d, st := range s.Status {
		if st != nil {
			out.Status[d] = *st
		}
	}
	for d, l := range s.Logs {
		out.Logs[d] = append([]certRenewLogEntry(nil), l...)
	}
	return out
}

// ---- 脱敏与截断 ----

// reCertSecretAssign 兜底抹掉内联的 CF_Token=xxx / SAVED_CF_Key='xxx' 之类赋值。
var reCertSecretAssign = regexp.MustCompile(`(?i)((?:SAVED_)?CF_(?:Token|Key))(\s*[=:]\s*)['"]?[^\s'"]+['"]?`)

// scrubCertRenewText 把字符串里所有已知凭证值抹成 ***，并兜底处理 CF_* 赋值形式。
// extra 是本次续期临时带来的一次性凭证（主面板操作子机时用），同样不能落盘。
func scrubCertRenewText(s string, extra ...*cfCreds) string {
	if s == "" {
		return s
	}
	s = scrubNamedCredSecrets(s)
	for _, c := range extra {
		if c == nil {
			continue
		}
		if c.Token != "" {
			s = strings.ReplaceAll(s, c.Token, "***")
		}
		if c.Key != "" {
			s = strings.ReplaceAll(s, c.Key, "***")
		}
	}
	return reCertSecretAssign.ReplaceAllString(s, "${1}${2}***")
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// capCertRenewOutput 把输出限制在 max 字节内，保留最末尾（最新）的部分。
func capCertRenewOutput(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 {
		max = certRenewLogMaxOutput
	}
	if len(s) <= max {
		return s
	}
	const note = "…（前面已截断）\n"
	cut := max - len(note)
	if cut < 0 {
		cut = 0
	}
	return note + s[len(s)-cut:]
}

// ---- 记录续期结果 ----

// certAutoRenewBackoffFor 续期失败后的退避：IP 证书（6 天 shortlived）2 小时，普通域名 6 小时。
func certAutoRenewBackoffFor(domain string) time.Duration {
	if net.ParseIP(domain) != nil {
		return certAutoRenewIPFailBackoff
	}
	return certAutoRenewFailBackoff
}

func certAutoBoolPtr(v bool) *bool { return &v }

// recordCertRenewAttempt 记一次续期尝试（手动 / 自动）。err == nil 表示成功。
// 凭证值先脱敏再截断，保证落盘文件里一个字符的凭证值都没有。
func recordCertRenewAttempt(domain, source, credName, summary string, err error, logText string, extra ...*cfCreds) {
	now := certAutoRenewClock()
	entry := certRenewLogEntry{
		At:       now.Format(time.RFC3339),
		Source:   source,
		Result:   certRenewResultOK,
		CredName: strings.TrimSpace(credName),
		Output:   capCertRenewOutput(scrubCertRenewText(logText, extra...), certRenewLogMaxOutput),
	}
	errText := ""
	if err != nil {
		entry.Result = certRenewResultError
		errText = truncateRunes(strings.TrimSpace(scrubCertRenewText(err.Error(), extra...)), certRenewLogMaxSummary)
		entry.Summary = errText
	} else {
		if strings.TrimSpace(summary) == "" {
			summary = "续期成功"
		}
		entry.Summary = truncateRunes(strings.TrimSpace(scrubCertRenewText(summary, extra...)), certRenewLogMaxSummary)
	}
	updateCertAutoRenewStore(func(s *certAutoRenewStore) bool {
		logs := append([]certRenewLogEntry{entry}, s.Logs[domain]...)
		if len(logs) > certRenewLogMaxEntries {
			logs = logs[:certRenewLogMaxEntries]
		}
		s.Logs[domain] = logs
		switch source {
		case certRenewSourceAuto:
			st := s.statusFor(domain)
			st.LastAutoAt = entry.At
			st.LastAutoOK = certAutoBoolPtr(err == nil)
			st.LastSkipNote, st.LastSkipAt = "", ""
			if err != nil {
				st.LastAutoErr = errText
				st.NextRetryAt = now.Add(certAutoRenewBackoffFor(domain)).Format(time.RFC3339)
			} else {
				st.LastAutoErr = ""
				st.NextRetryAt = ""
			}
		default:
			// 手动续期成功也相当于把之前的失败退避清掉了。
			if err == nil {
				if st := s.Status[domain]; st != nil {
					st.NextRetryAt = ""
				}
			}
		}
		return true
	})
}

// ---- 自动续期资格判断 ----

const (
	certAutoSkipDisabled = "disabled"
	certAutoSkipSelf     = "self"
	certAutoSkipUnknown  = "unknown"
	certAutoSkipNotDue   = "not_due"
	certAutoSkipNoCred   = "no_cred"
	certAutoSkipBackoff  = "backoff"
)

// certRemaining 算证书还剩多久到期（NotAfter 是 listCerts 格式化的本地时间）。
func certRemaining(item certItem, now time.Time) time.Duration {
	if item.NotAfter != "" {
		if t, err := time.ParseInLocation("2006-01-02 15:04", item.NotAfter, time.Local); err == nil {
			return t.Sub(now)
		}
	}
	return time.Duration(item.Days) * 24 * time.Hour
}

// certAutoRenewThreshold：IP 证书（6 天 shortlived）用 72 小时，其余（域名证书 / Origin CA）用 30 天。
func certAutoRenewThreshold(domain string) time.Duration {
	if net.ParseIP(domain) != nil {
		return time.Duration(certAutoThresholdIPHours) * time.Hour
	}
	return time.Duration(certAutoThresholdDomainDays) * 24 * time.Hour
}

// certAutoRenewEligible 判断一张证书这一轮要不要自动续期。
// 返回 (是否续期, 跳过原因码, 剩余时间)。
func certAutoRenewEligible(item certItem, now time.Time, hasDefaultCred bool, nextRetry time.Time, disabled bool) (bool, string, time.Duration) {
	remaining := certRemaining(item, now)
	if disabled {
		return false, certAutoSkipDisabled, remaining
	}
	kind, _ := certIssueKind(item)
	if kind == "self" {
		return false, certAutoSkipSelf, remaining
	}
	if kind == "unknown" {
		return false, certAutoSkipUnknown, remaining
	}
	plan := certRenewPlanFor(item)
	if remaining >= certAutoRenewThreshold(item.Domain) {
		return false, certAutoSkipNotDue, remaining
	}
	// Cloudflare DNS-01 / Origin CA 需要该域名的默认命名凭证；没有就跳过，
	// 不每轮刷错误（只记状态提示，24 小时一次）。
	if plan.NeedsCred && !hasDefaultCred {
		return false, certAutoSkipNoCred, remaining
	}
	if !nextRetry.IsZero() && now.Before(nextRetry) {
		return false, certAutoSkipBackoff, remaining
	}
	return true, "", remaining
}

// certAutoRenewEngine 给证书卡片 / 弹窗用的“自动续期引擎”说明：
// builtin（内置定时）/ builtin+crontab / crontab / off / na（自签不适用）。
func certAutoRenewEngine(kind string, cronInstalled, globalEnabled, domainDisabled bool) string {
	switch kind {
	case "acme", "origin_ca":
		builtin := globalEnabled && !domainDisabled
		switch {
		case builtin && cronInstalled:
			return "builtin+crontab"
		case builtin:
			return "builtin"
		case cronInstalled:
			return "crontab"
		default:
			return "off"
		}
	case "self":
		return "na"
	default:
		return "off"
	}
}

// certHasDefaultCred 该域名有没有可用的默认命名凭证。
func certHasDefaultCred(domain string) bool {
	id := defaultCredID(domain)
	if id == "" {
		return false
	}
	return namedCredByID(id) != nil
}

// ---- 后台巡检循环 ----

var certAutoRenewLoopOnce sync.Once

// startCertAutoRenewLoop 启动内置自动续期巡检（面板与 agent 独立模式各调一次，Once 防重复）。
// 启动后等 certAutoRenewInitialDelay（默认 2 分钟，别拖慢启动）先跑一次，之后每小时一次。
func startCertAutoRenewLoop() {
	certAutoRenewLoopOnce.Do(func() {
		go func() {
			if certAutoRenewInitialDelay > 0 {
				time.Sleep(certAutoRenewInitialDelay)
			}
			log.Printf("证书内置自动续期已启动（每 %s 检查一次）", certAutoRenewInterval)
			runCertAutoRenewPass(time.Now())
			ticker := time.NewTicker(certAutoRenewInterval)
			defer ticker.Stop()
			for now := range ticker.C {
				runCertAutoRenewPass(now)
			}
		}()
	})
}

// noteCertAutoRenewSkip 记“缺默认 CF 凭证，跳过自动续期”的状态提示；
// 同一域名同一条提示 24 小时内只记一次、只打一条日志，绝不每小时刷屏。
func noteCertAutoRenewSkip(domain string, now time.Time, note string) {
	changed := false
	updateCertAutoRenewStore(func(s *certAutoRenewStore) bool {
		st := s.statusFor(domain)
		if st.LastSkipNote == note && st.LastSkipAt != "" {
			if t, err := time.Parse(time.RFC3339, st.LastSkipAt); err == nil && now.Sub(t) < certAutoRenewSkipNoteCooldown {
				return false
			}
		}
		st.LastSkipNote = note
		st.LastSkipAt = now.Format(time.RFC3339)
		changed = true
		return true
	})
	if changed {
		log.Printf("证书自动续期：%s %s", domain, note)
	}
}

// runCertAutoRenewPass 巡检一轮，返回本轮实际尝试续期的证书数。
func runCertAutoRenewPass(now time.Time) int {
	snap := certAutoRenewSnapshot()
	if !snap.Enabled {
		return 0
	}
	certs := listCerts()
	credStore := loadCredStore()
	hasDefaultCred := func(domain string) bool {
		id := credStore.Defaults[domain]
		if id == "" {
			return false
		}
		for _, c := range credStore.Creds {
			if c.ID == id {
				return true
			}
		}
		return false
	}
	attempted := 0
	for _, item := range certs {
		disabled := snap.Disabled[item.Domain]
		st := snap.Status[item.Domain]
		var nextRetry time.Time
		if st.NextRetryAt != "" {
			if t, err := time.Parse(time.RFC3339, st.NextRetryAt); err == nil {
				nextRetry = t
			}
		}
		ok, reason, remaining := certAutoRenewEligible(item, now, hasDefaultCred(item.Domain), nextRetry, disabled)
		if !ok {
			if reason == certAutoSkipNoCred {
				noteCertAutoRenewSkip(item.Domain, now, "缺默认 CF 凭证，跳过自动续期")
			}
			continue
		}
		// 同一域名正有手动续期在跑：这轮跳过，不记失败也不退避。
		if certRenewBusy(item.Domain) {
			continue
		}
		attempted++
		log.Printf("证书自动续期：%s 剩余 %s，开始自动续期", item.Domain, remaining.Round(time.Hour))
		if err := certAutoRenewFn(item.Domain); err != nil {
			log.Printf("证书自动续期：%s 失败: %v", item.Domain, err)
		} else {
			log.Printf("证书自动续期：%s 成功", item.Domain)
		}
	}
	return attempted
}

// ---- 全局 / 单证书开关 ----

func setCertAutoRenewGlobal(enabled bool) error {
	certAutoRenewMu.Lock()
	defer certAutoRenewMu.Unlock()
	s := loadCertAutoRenewStoreLocked()
	s.DisabledGlobally = !enabled
	return saveCertAutoRenewStoreLocked(s)
}

func setCertAutoRenewDomain(domain string, enabled bool) error {
	certAutoRenewMu.Lock()
	defer certAutoRenewMu.Unlock()
	s := loadCertAutoRenewStoreLocked()
	if s.Disabled == nil {
		s.Disabled = map[string]bool{}
	}
	if enabled {
		delete(s.Disabled, domain)
	} else {
		s.Disabled[domain] = true
	}
	return saveCertAutoRenewStoreLocked(s)
}

func certDomainValid(domain string) bool {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return false
	}
	if net.ParseIP(domain) != nil {
		return true
	}
	return validDomain(strings.TrimPrefix(domain, "*."))
}

// ---- HTTP 接口 ----

// handleCertRenewLog：GET /api/certs/renew-log?domain=...
// 返回 {domain, entries: [...]}（新的在前）与自动续期状态字段。
func handleCertRenewLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "只支持 GET"})
		return
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if !certDomainValid(domain) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "域名为空或格式不对"})
		return
	}
	snap := certAutoRenewSnapshot()
	entries := snap.Logs[domain]
	if entries == nil {
		entries = []certRenewLogEntry{}
	}
	st := snap.Status[domain]
	out := map[string]any{
		"domain":          domain,
		"entries":         entries,
		"global_enabled":  snap.Enabled,
		"disabled":        snap.Disabled[domain],
		"enabled":         snap.Enabled && !snap.Disabled[domain],
		"last_auto_at":    st.LastAutoAt,
		"last_auto_err":   st.LastAutoErr,
		"next_retry_at":   st.NextRetryAt,
		"last_skip_note":  st.LastSkipNote,
		"last_skip_at":    st.LastSkipAt,
		"domain_days":     certAutoThresholdDomainDays,
		"ip_hours":        certAutoThresholdIPHours,
		"max_entries":     certRenewLogMaxEntries,
		"max_output_size": certRenewLogMaxOutput,
	}
	if st.LastAutoOK != nil {
		out["last_auto_ok"] = *st.LastAutoOK
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCertAutoRenew：POST /api/certs/auto-renew {domain?, enabled}
// domain 为空是全局开关；带 domain 是单证书开关。
func handleCertAutoRenew(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Domain  string `json:"domain"`
		Enabled *bool  `json:"enabled"`
	}
	if !c.decode(&body) {
		return
	}
	if body.Enabled == nil {
		c.fail(http.StatusBadRequest, "缺少 enabled")
		return
	}
	enabled := *body.Enabled
	domain := strings.TrimSpace(body.Domain)
	state := "关闭"
	if enabled {
		state = "开启"
	}
	if domain != "" {
		if !certDomainValid(domain) {
			c.fail(http.StatusBadRequest, "域名格式不对")
			return
		}
		err := setCertAutoRenewDomain(domain, enabled)
		recordOp("证书自动续期", domain+"："+state, err)
		if err != nil {
			c.fail(http.StatusOK, "%s", err.Error())
			return
		}
		c.ok(map[string]any{"domain": domain, "enabled": enabled})
		return
	}
	err := setCertAutoRenewGlobal(enabled)
	recordOp("证书自动续期", "全局："+state, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(map[string]any{"enabled": enabled})
}

// certAutoRenewInfoForAPI 是 GET /api/certs 顶层附带的自动续期总览。
func certAutoRenewInfoForAPI() map[string]any {
	snap := certAutoRenewSnapshot()
	disabled := make([]string, 0, len(snap.Disabled))
	for d := range snap.Disabled {
		disabled = append(disabled, d)
	}
	sort.Strings(disabled)
	return map[string]any{
		"enabled":          snap.Enabled,
		"disabled_domains": disabled,
		"domain_days":      certAutoThresholdDomainDays,
		"ip_hours":         certAutoThresholdIPHours,
	}
}
