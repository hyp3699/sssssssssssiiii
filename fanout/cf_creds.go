package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
)

// 多凭证管理：凭证设置里可以添加多个 Cloudflare 凭证，每个自定义名字；
// 点某张证书的“续期”时弹出窗口选一个，选后记为该域名的默认凭证，以后该域名
// 续期默认就用它。没有“全局凭证”这个概念：旧的全局凭证文件（token /
// cf-global.json）第一次读到时一次性迁移成一条命名凭证（见
// migrateGlobalCredsLocked），随后删掉；续期/申请没有凭证时直接报错，
// 不再回落到任何兜底。
//
// 落盘文件 /etc/sing-box/cf-creds.json（0600，属主 root），结构：
//   {"creds": [{"id","name","kind","token"/"email"+"key"}], "defaults": {"域名": "凭证id"}}
// 前端只拿得到 id、名字、kind 与掩码，完整凭证值绝不回传。

var credStoreMu sync.Mutex

// namedCred 是一条已存的命名凭证。Token/Key 不打到 JSON 返回里（见 public()）。
type namedCred struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Kind  string `json:"kind"` // token / global（Global API Key 认证方式，不是“全局凭证”）
	Token string `json:"token,omitempty"`
	Email string `json:"email,omitempty"`
	Key   string `json:"key,omitempty"`
}

// namedCredPublic 是给前端看的凭证条目：只有 id、名字、kind 与掩码，没有凭证值。
type namedCredPublic struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	Hint string `json:"hint"`
}

type credStore struct {
	Creds    []namedCred       `json:"creds"`
	Defaults map[string]string `json:"defaults"` // 域名 -> 凭证 id
}

// public 只返回掩码，不含凭证值。
func (c *namedCred) public() namedCredPublic {
	return namedCredPublic{ID: c.ID, Name: c.Name, Kind: c.Kind, Hint: c.toCF().masked()}
}

// toCF 转成 cfCreds（建环境变量 / 调 Cloudflare API 用）。
func (c *namedCred) toCF() *cfCreds {
	if c == nil {
		return nil
	}
	return &cfCreds{Kind: c.Kind, Token: c.Token, Email: c.Email, Key: c.Key}
}

// loadCredStore 读出凭证列表；文件不存在或损坏返回空表（不报错，调用方按“没有”处理）。
// 读的过程中顺带做一次性全局凭证迁移（见 migrateGlobalCredsLocked）。
func loadCredStore() *credStore {
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	return loadCredStoreLocked()
}

func loadCredStoreLocked() *credStore {
	s := &credStore{Defaults: map[string]string{}}
	lp := panelPaths()
	if lp.CFCredsFile == "" {
		return s
	}
	var globalName string
	if blob, err := os.ReadFile(lp.CFCredsFile); err == nil {
		var raw struct {
			Creds      []namedCred       `json:"creds"`
			Defaults   map[string]string `json:"defaults"`
			GlobalName string            `json:"global_name,omitempty"` // 旧版字段，只在迁移时读
		}
		if json.Unmarshal(blob, &raw) == nil {
			s.Creds = raw.Creds
			globalName = raw.GlobalName
			if raw.Defaults != nil {
				s.Defaults = raw.Defaults
			}
		}
	}
	migrateGlobalCredsLocked(s, globalName)
	return s
}

// migrateGlobalCredsLocked 把旧的全局凭证文件一次性转成一条命名凭证。
// 全局凭证是 token 文件（/etc/sing-box/token）或 cf-global.json（两者互斥）。
// 迁移后删掉两个全局文件；已迁移过（文件不存在）时什么都不做，幂等。
// 同值凭证已在命名列表里时只删文件、不重复追加；名字撞了则加“（迁移）”后缀。
// 保存失败时不删文件，下次读到再试一次。
// 调用方须已持有 credStoreMu。
func migrateGlobalCredsLocked(s *credStore, globalName string) {
	lp := panelPaths()
	var found *namedCred
	if lp.CFTokenFile != "" {
		if blob, err := os.ReadFile(lp.CFTokenFile); err == nil {
			if tok := strings.TrimSpace(string(blob)); tok != "" {
				found = &namedCred{Kind: "token", Token: tok}
			}
		}
	}
	if found == nil && lp.CFGlobalFile != "" {
		if blob, err := os.ReadFile(lp.CFGlobalFile); err == nil {
			var stored struct {
				Email string `json:"email"`
				Key   string `json:"key"`
			}
			if json.Unmarshal(blob, &stored) == nil && stored.Email != "" && stored.Key != "" {
				found = &namedCred{Kind: "global", Email: stored.Email, Key: stored.Key}
			}
		}
	}
	if found == nil {
		return
	}
	name := strings.TrimSpace(globalName)
	if name == "" {
		name = "默认凭证"
	}
	// 同值已存在：只删文件，不重复追加。
	for _, e := range s.Creds {
		if e.Kind == found.Kind && e.Token == found.Token && e.Email == found.Email && e.Key == found.Key {
			_ = os.Remove(lp.CFTokenFile)
			_ = os.Remove(lp.CFGlobalFile)
			return
		}
	}
	// 名字撞了：加后缀直到唯一。
	base := name
	for i := 2; ; i++ {
		collide := false
		for _, e := range s.Creds {
			if e.Name == name {
				collide = true
				break
			}
		}
		if !collide {
			break
		}
		name = fmt.Sprintf("%s（迁移 %d）", base, i)
	}
	found.ID = newCredID()
	found.Name = name
	s.Creds = append(s.Creds, *found)
	if err := saveCredStoreLocked(s); err != nil {
		// 保存失败：把刚追加的撤回，不删全局文件，下次再试。
		s.Creds = s.Creds[:len(s.Creds)-1]
		return
	}
	_ = os.Remove(lp.CFTokenFile)
	_ = os.Remove(lp.CFGlobalFile)
}

func saveCredStore(s *credStore) error {
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	return saveCredStoreLocked(s)
}

func saveCredStoreLocked(s *credStore) error {
	lp := panelPaths()
	if lp.CFCredsFile == "" {
		return fmt.Errorf("凭证文件路径未配置")
	}
	if s.Defaults == nil {
		s.Defaults = map[string]string{}
	}
	blob, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(lp.CFCredsFile, append(blob, '\n'), 0600)
}

// newCredID 生成一个随机凭证 id（16 位 hex），不可改。
func newCredID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("c%d", os.Getpid())
	}
	return hex.EncodeToString(b[:])
}

// validateNamedCred 校验一条命名凭证：名字非空、kind 合法、凭证值格式与现有校验一致。
func validateNamedCred(c *namedCred) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return fmt.Errorf("凭证名字不能为空")
	}
	switch c.Kind {
	case "token":
		if len(strings.TrimSpace(c.Token)) < 20 {
			return fmt.Errorf("Token 太短，看着不像 Cloudflare API Token")
		}
	case "global":
		if !strings.Contains(strings.TrimSpace(c.Email), "@") || len(strings.TrimSpace(c.Key)) < 20 {
			return fmt.Errorf("邮箱或 Global API Key 格式不对")
		}
	default:
		return fmt.Errorf("未知的凭证类型")
	}
	return nil
}

// namedCredByID 按 id 取一条命名凭证；不存在返回 nil。
func namedCredByID(id string) *namedCred {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil
	}
	for _, c := range loadCredStore().Creds {
		if c.ID == id {
			cp := c
			return &cp
		}
	}
	return nil
}

// sortedNamedCreds 返回按名字排序的命名凭证副本。
func sortedNamedCreds() []namedCred {
	creds := append([]namedCred(nil), loadCredStore().Creds...)
	sort.Slice(creds, func(i, j int) bool { return creds[i].Name < creds[j].Name })
	return creds
}

// firstNamedCred 取按名字排序的第一条命名凭证（Cloudflare API 没指定凭证时的
// 默认选择）；没有返回 nil。
func firstNamedCred() *cfCreds {
	creds := sortedNamedCreds()
	if len(creds) == 0 {
		return nil
	}
	return creds[0].toCF()
}

// firstNamedCredPublic 取按名字排序的第一条命名凭证的公开信息；没有返回 nil。
func firstNamedCredPublic() *namedCredPublic {
	creds := sortedNamedCreds()
	if len(creds) == 0 {
		return nil
	}
	p := creds[0].public()
	return &p
}

// hasNamedCred 是否至少有一条命名凭证。
func hasNamedCred() bool {
	return len(loadCredStore().Creds) > 0
}

// addNamedCred 新增一条命名凭证（名字去重）。返回新凭证的公开信息。
func addNamedCred(c *namedCred) (*namedCredPublic, error) {
	if err := validateNamedCred(c); err != nil {
		return nil, err
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	for _, e := range s.Creds {
		if e.Name == c.Name {
			return nil, fmt.Errorf("已经有一个同名凭证：%s", c.Name)
		}
	}
	c.ID = newCredID()
	s.Creds = append(s.Creds, *c)
	if err := saveCredStoreLocked(s); err != nil {
		return nil, err
	}
	p := c.public()
	return &p, nil
}

// renameNamedCred 只改名字（不碰凭证值）。名字去重、非空。
func renameNamedCred(id, newName string) error {
	newName = strings.TrimSpace(newName)
	if newName == "" {
		return fmt.Errorf("凭证名字不能为空")
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	var target *namedCred
	for i := range s.Creds {
		if s.Creds[i].ID == id {
			target = &s.Creds[i]
		} else if s.Creds[i].Name == newName {
			return fmt.Errorf("已经有一个同名凭证：%s", newName)
		}
	}
	if target == nil {
		return fmt.Errorf("凭证不存在（可能已被删除）")
	}
	target.Name = newName
	return saveCredStoreLocked(s)
}

// deleteNamedCred 删除一条命名凭证；有域名默认指向它时，把这些默认清空
// （以后该域名续期时要重新选凭证）。
func deleteNamedCred(id string) error {
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	kept := s.Creds[:0]
	found := false
	for _, c := range s.Creds {
		if c.ID == id {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		return fmt.Errorf("凭证不存在（可能已被删除）")
	}
	s.Creds = kept
	for domain, did := range s.Defaults {
		if did == id {
			delete(s.Defaults, domain)
		}
	}
	return saveCredStoreLocked(s)
}

// defaultCredID 取某域名的默认凭证 id；没有返回 ""。
func defaultCredID(domain string) string {
	return loadCredStore().Defaults[strings.TrimSpace(domain)]
}

// setDefaultCred 把某域名的默认凭证记成 id（空表示清除，之后该域名续期要重新选凭证）。
func setDefaultCred(domain, id string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return fmt.Errorf("域名为空")
	}
	credStoreMu.Lock()
	defer credStoreMu.Unlock()
	s := loadCredStoreLocked()
	if id != "" {
		found := false
		for _, c := range s.Creds {
			if c.ID == id {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("凭证不存在（可能已被删除）")
		}
	}
	if s.Defaults == nil {
		s.Defaults = map[string]string{}
	}
	if id == "" {
		delete(s.Defaults, domain)
	} else {
		s.Defaults[domain] = id
	}
	return saveCredStoreLocked(s)
}

// resolveRenewCreds 决定续期/申请时用哪套凭证，优先级：
// 显式指定的 credID > 该域名的默认凭证；都没有返回错误（先选一个凭证）。
// 返回可用的 *cfCreds、用于日志的凭证名字、以及命名凭证的 id。
func resolveRenewCreds(domain, credID string) (*cfCreds, string, string, error) {
	domain = strings.TrimSpace(domain)
	credID = strings.TrimSpace(credID)
	if credID != "" {
		if c := namedCredByID(credID); c != nil {
			return c.toCF(), c.Name, c.ID, nil
		}
		return nil, "", "", fmt.Errorf("凭证不存在（可能已被删除）")
	}
	if did := defaultCredID(domain); did != "" {
		if c := namedCredByID(did); c != nil {
			return c.toCF(), c.Name, c.ID, nil
		}
		// 默认指向的凭证没了（理论上删凭证时会清空默认），往下报错
	}
	return nil, "", "", fmt.Errorf("先选一个凭证")
}

// scrubNamedCredSecrets 把所有已存命名凭证的凭证值从字符串里替换成 ***（防进日志/返回）。
func scrubNamedCredSecrets(s string) string {
	if s == "" {
		return s
	}
	for _, c := range loadCredStore().Creds {
		if c.Token != "" {
			s = strings.ReplaceAll(s, c.Token, "***")
		}
		if c.Key != "" {
			s = strings.ReplaceAll(s, c.Key, "***")
		}
	}
	return s
}
