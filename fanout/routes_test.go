package main

import (
	"net/http"
	"testing"
)

// 整套路由注册一遍：任何两条路径重名，ServeMux 会 panic，服务就起不来。
func TestRoutesNoConflict(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("路由注册冲突: %v", r)
		}
	}()
	mux := http.NewServeMux()
	registerCoreRoutes(mux, NewManager(4, t.TempDir()))
	registerSettingsRoutes(mux, nil, nil)
	store, err := newServerStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	registerServerRoutes(mux, store)
	// 子机独立模式：核心路由 + 更新路由，不能和面板专属的重名
	registerUpdateRoutes(http.NewServeMux())
}
