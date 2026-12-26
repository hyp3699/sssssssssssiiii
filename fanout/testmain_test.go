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
	os.Exit(m.Run())
}
