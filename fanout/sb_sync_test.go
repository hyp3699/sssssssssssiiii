package main

import (
	"bytes"
	"os"
	"testing"
)

// TestSbShInSyncWithScripts 确保 fanout/sb.sh 与 scripts/sing-box-08.sh 逐字节一致，
// 防止改了一份忘了另一份导致行为漂移。
// 独立目录（没有上级 scripts/）测试时跳过，不影响单独跑 fanout。
func TestSbShInSyncWithScripts(t *testing.T) {
	other, err := os.ReadFile("../scripts/sing-box-08.sh")
	if err != nil {
		if os.IsNotExist(err) {
			t.Skip("没有 ../scripts/sing-box-08.sh，跳过同步检查")
		}
		t.Fatalf("读取 ../scripts/sing-box-08.sh 失败: %v", err)
	}
	mine, err := os.ReadFile("sb.sh")
	if err != nil {
		t.Fatalf("读取 sb.sh 失败: %v", err)
	}
	if !bytes.Equal(mine, other) {
		t.Fatalf("fanout/sb.sh 与 scripts/sing-box-08.sh 不一致（%d 字节 vs %d 字节），请同步两份脚本", len(mine), len(other))
	}
}
