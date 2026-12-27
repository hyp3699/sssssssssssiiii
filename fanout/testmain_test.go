package main

import (
	"os"
	"testing"
)

// TestMain 关掉单测里不该起的后台协程。
func TestMain(m *testing.M) {
	// 单测里不起任何后台跟随（不读本机 /dev/kmsg、不拉 journalctl）。
	connLogKernelFollowOff = true
	// 首次启用省份限制的后台拉库协程会和别的测试的 refreshProvinceDB 撞车，单测里不起。
	provinceDBFetchOnEnable = false
	// 分钟对账里的 AWS/Gcore 段后台拉取也不在单测里起。
	cdnAuxRangesRefreshOnReconcile = false
	// CDN 段落盘后的 nginx 自动刷新协程同理，单测里不起。
	cdnRangeRefreshAfterSave = false
	os.Exit(m.Run())
}
