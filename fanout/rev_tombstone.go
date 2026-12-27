package main

// 已删子机指纹墓碑：删除时 unpair 没送到的旧 agent 还会每 30 秒敲反向入口。
// 记下它的指纹（落盘，重启不丢），敲门直接静默丢弃、不计配对失败；
// 带有效加入令牌重新加入时墓碑清除，不挡合法重加入。

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	removedFile      = "removed.json"
	removedKeep      = 90 * 24 * time.Hour // 墓碑保留期：过期后旧 agent 敲门由身份限流兜底
	removedMax       = 64                  // 上限：超了丢最旧的，防无限增长
	removedFilePerms = 0600
)

type removedEntry struct {
	FP      string `json:"fp"`
	Name    string `json:"name,omitempty"`
	Removed int64  `json:"removed"`
}

// loadRemovedLocked 读墓碑并清过期项。调用方持 tombMu（构造时无竞争也可）。
// 文件损坏只记日志当空表：墓碑丢了还有身份限流兜底，不能因此起不来。
func (s *serverStore) loadRemovedLocked() {
	b, err := os.ReadFile(filepath.Join(s.dir, removedFile))
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("读已删子机墓碑失败: %v", err)
		}
		return
	}
	var list []removedEntry
	if err := json.Unmarshal(b, &list); err != nil {
		log.Printf("已删子机墓碑文件损坏，忽略: %v", err)
		return
	}
	s.tombs = pruneRemoved(list, time.Now())
}

func pruneRemoved(list []removedEntry, now time.Time) []removedEntry {
	cut := now.Add(-removedKeep).Unix()
	out := list[:0]
	seen := map[string]bool{}
	for _, t := range list {
		fp := strings.ToLower(strings.TrimSpace(t.FP))
		if fp == "" || t.Removed <= cut || seen[fp] {
			continue
		}
		seen[fp] = true
		t.FP = fp
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Removed < out[j].Removed })
	if len(out) > removedMax {
		out = out[len(out)-removedMax:]
	}
	return out
}

// saveRemovedLocked 落盘墓碑。调用方持 tombMu。
func (s *serverStore) saveRemovedLocked() {
	b, _ := json.MarshalIndent(s.tombs, "", "  ")
	if err := writeFileAtomic(filepath.Join(s.dir, removedFile), b, removedFilePerms); err != nil {
		log.Printf("保存已删子机墓碑失败: %v", err)
	}
}

// addTombstone 删除一台时记墓碑（unpair 送没送到都记：送到了 agent 不再敲，
// 墓碑无害；没送到就靠它静默丢弃敲门）。
func (s *serverStore) addTombstone(fp, name string) {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if fp == "" {
		return
	}
	s.tombMu.Lock()
	defer s.tombMu.Unlock()
	now := time.Now()
	next := make([]removedEntry, 0, len(s.tombs)+1)
	for _, t := range s.tombs {
		if t.FP != fp {
			next = append(next, t)
		}
	}
	next = append(next, removedEntry{FP: fp, Name: name, Removed: now.Unix()})
	s.tombs = pruneRemoved(next, now)
	s.saveRemovedLocked()
}

func (s *serverStore) isTombstoned(fp string) bool {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if fp == "" {
		return false
	}
	s.tombMu.Lock()
	defer s.tombMu.Unlock()
	cut := time.Now().Add(-removedKeep).Unix()
	for _, t := range s.tombs {
		if t.FP == fp && t.Removed > cut {
			return true
		}
	}
	return false
}

// clearTombstone 同指纹合法重新加入（反向令牌或直连配对成功）时清除墓碑。
func (s *serverStore) clearTombstone(fp string) {
	fp = strings.ToLower(strings.TrimSpace(fp))
	if fp == "" {
		return
	}
	s.tombMu.Lock()
	defer s.tombMu.Unlock()
	next := s.tombs[:0]
	changed := false
	for _, t := range s.tombs {
		if t.FP == fp {
			changed = true
			continue
		}
		next = append(next, t)
	}
	s.tombs = next
	if changed {
		s.saveRemovedLocked()
	}
}
