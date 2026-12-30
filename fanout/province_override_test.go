package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestProvinceOverrideOnlineFixAndDelete(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	// 样本库：2409:: 判北京、2.0.0.x 判北京。
	if _, prov, ok := lookupProvinceOffline(mustAddr(t, "2409::5")); !ok || prov != "北京" {
		t.Fatalf("修正前应判北京，实际 %q %v", prov, ok)
	}
	// 在线源 mock：ip.sb 判四川（英文 region），其余源失败。
	provinceOnlineFetch = func(ctx context.Context, raw string) ([]byte, error) {
		if strings.Contains(raw, "api.ip.sb") {
			return []byte(`{"country_code":"CN","region":"Sichuan","city":"Chengdu"}`), nil
		}
		return nil, errTestOnline
	}
	h := apiProvinceOverrides(nil)
	post := func(body string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/province-overrides", strings.NewReader(body))
		req.RemoteAddr = "203.0.113.9:1234"
		rec := httptest.NewRecorder()
		h(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	code, out := post(`{"action":"add","ip":"2409::5"}`)
	if code != http.StatusOK {
		t.Fatalf("修正应成功，实际 %d %+v", code, out)
	}
	// /64 内判四川，相邻 /64 不受影响。
	if _, prov, ok := lookupProvinceOffline(mustAddr(t, "2409::99")); !ok || prov != "四川" {
		t.Fatalf("修正后 /64 内应判四川，实际 %q %v", prov, ok)
	}
	if _, prov, ok := lookupProvinceOffline(mustAddr(t, "240e:1::5")); !ok || prov != "广东" {
		t.Fatalf("其他段不应被误伤，实际 %q %v", prov, ok)
	}
	// 修正规则持久化且 0600。
	fi, err := os.Stat(provinceOverridesPath())
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("修正规则文件应存在且 0600: %v %v", fi, err)
	}
	if list := loadProvinceOverrides(); len(list) != 1 || list[0].Prefix != "2409::/64" || list[0].Province != "四川" {
		t.Fatalf("修正规则不对: %+v", list)
	}
	// 内核读的修正版库同样判四川。
	blob, err := os.ReadFile(provinceCorrectedDBPath())
	if err != nil {
		t.Fatalf("修正版库应生成: %v", err)
	}
	content, err := decodeProvinceDB(blob)
	if err != nil {
		t.Fatalf("修正版库应可解码: %v", err)
	}
	found := false
	for _, r := range content.ranges6 {
		if r.prov == cnProvinceIndex["四川"] && compareIP16(r.start, ip6("2409::")) <= 0 && compareIP16(r.end, ip6("2409::5")) >= 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("修正版库里应有覆盖 2409::5 的四川段")
	}
	if provinceDBEffectivePath() != provinceCorrectedDBPath() {
		t.Fatal("有修正时内核应读修正版库")
	}
	// IPv4 /24 修正。
	if code, out := post(`{"action":"add","ip":"2.0.0.9"}`); code != http.StatusOK {
		t.Fatalf("IPv4 修正应成功，实际 %d %+v", code, out)
	}
	if _, prov, _ := lookupProvinceOffline(mustAddr(t, "2.0.0.200")); prov != "四川" {
		t.Fatalf("修正后 /24 内应判四川，实际 %q", prov)
	}
	// 删除修正恢复离线库判定。
	if code, out := post(`{"action":"delete","prefix":"2409::/64"}`); code != http.StatusOK {
		t.Fatalf("删除修正应成功，实际 %d %+v", code, out)
	}
	if _, prov, _ := lookupProvinceOffline(mustAddr(t, "2409::5")); prov != "北京" {
		t.Fatalf("删除后应恢复判北京，实际 %q", prov)
	}
	// 在线查不到不保存。
	provinceOnlineFetch = func(ctx context.Context, raw string) ([]byte, error) { return nil, errTestOnline }
	if code, _ := post(`{"action":"add","ip":"2409::5"}`); code == http.StatusOK {
		t.Fatal("在线查询失败不应保存修正")
	}
	if list := loadProvinceOverrides(); len(list) != 1 {
		t.Fatalf("失败后修正列表不应增加: %+v", list)
	}
}

var errTestOnline = &testOnlineErr{}

type testOnlineErr struct{}

func (*testOnlineErr) Error() string { return "online down" }
