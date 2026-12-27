package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// 保存地区限制的离线库口径：已有可用离线库直接保存、不触发更新；
// 从没更新过（无库）或库损坏才先更新，更新失败不保存。
func TestEnsureProvinceDBForSave(t *testing.T) {
	setupProvinceTest(t)
	ctx := context.Background()

	// 无库 + 更新成功：先更新，之后库可用。
	fetches := 0
	sample := sampleProvinceFetch(t)
	provinceFetch = func(c context.Context, src string) ([]byte, error) {
		fetches++
		return sample(c, src)
	}
	if _, err := ensureProvinceDBForSave(ctx); err != nil {
		t.Fatalf("无库时应先更新离线库: %v", err)
	}
	if fetches == 0 {
		t.Fatal("无库时应触发离线库更新")
	}
	if !provinceDBCurrent().loaded {
		t.Fatal("更新后离线库应可用")
	}

	// 有库：直接保存口径，不再触发更新（下载源坏了也不受影响）。
	fetches = 0
	provinceFetch = func(c context.Context, src string) ([]byte, error) {
		fetches++
		return nil, errors.New("下载源不可用")
	}
	if _, err := ensureProvinceDBForSave(ctx); err != nil {
		t.Fatalf("有库时应直接放行保存: %v", err)
	}
	if fetches != 0 {
		t.Fatalf("有库时不应触发更新，实际拉取 %d 次", fetches)
	}

	// 库损坏：按没有处理，先更新；更新成功后可用。
	if err := os.WriteFile(provinceDBPath(), []byte("garbage"), 0600); err != nil {
		t.Fatal(err)
	}
	fetches = 0
	provinceFetch = func(c context.Context, src string) ([]byte, error) {
		fetches++
		return sample(c, src)
	}
	if _, err := ensureProvinceDBForSave(ctx); err != nil {
		t.Fatalf("库损坏时应先更新: %v", err)
	}
	if fetches == 0 || !provinceDBCurrent().loaded {
		t.Fatal("库损坏更新后应可用")
	}

	// 无库 + 更新失败：报错，库仍不可用（调用方据此不保存）。
	if err := os.Remove(provinceDBPath()); err != nil {
		t.Fatal(err)
	}
	provinceFetch = func(c context.Context, src string) ([]byte, error) {
		return nil, errors.New("下载失败")
	}
	if _, err := ensureProvinceDBForSave(ctx); err == nil {
		t.Fatal("无库且更新失败应报错")
	}
	if provinceDBCurrent().loaded {
		t.Fatal("更新失败后库不应显示可用")
	}
}

// 面板访问地区保存同口径：有库时下载源坏了也照常保存；无库且更新
// 失败不保存、不落盘。
func TestPanelRegionSaveDBGate(t *testing.T) {
	a := setupPanelRegionTest(t)
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/panel-region", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:1000"
		for k, v := range viaNginx("1.0.0.5", "") {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		apiPanelRegion(a)(rec, req)
		return rec
	}
	// 有样本库 + 下载源坏：直接保存，不被更新失败拦住。
	provinceFetch = func(c context.Context, src string) ([]byte, error) {
		return nil, errors.New("下载源不可用")
	}
	if rec := post(`{"provinces":["广东","北京"]}`); rec.Code != 200 {
		t.Fatalf("有库时应直接保存，实际 %d %s", rec.Code, rec.Body.String())
	}
	if got := loadUserLimits().PanelProvinces; len(got) != 2 {
		t.Fatalf("落盘省份不对: %v", got)
	}
	// 删库 + 下载源坏：先更新失败，未保存、旧设置不变。
	if err := os.Remove(provinceDBPath()); err != nil {
		t.Fatal(err)
	}
	if rec := post(`{"provinces":["上海"]}`); rec.Code != http.StatusBadGateway {
		t.Fatalf("无库且更新失败应 502 未保存，实际 %d %s", rec.Code, rec.Body.String())
	}
	if got := loadUserLimits().PanelProvinces; len(got) != 2 {
		t.Fatalf("未保存时旧设置应不变: %v", got)
	}
	// 无库关闭限制不依赖离线库，照常保存。
	if rec := post(`{"provinces":[]}`); rec.Code != 200 {
		t.Fatalf("无库关闭限制应成功，实际 %d %s", rec.Code, rec.Body.String())
	}
}
