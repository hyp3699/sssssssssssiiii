package main

import (
	"os"
	"testing"
)

// 后台队列里的旧行：关开关 / 清空 / 删节点之后不能把日志文件重新建出来。
func TestConnLogQueuedWritesDroppedAfterClearOffDelete(t *testing.T) {
	lp, _ := setupConnLogTest(t)
	writeTestNode(t, lp, "vless-ws-1.json", vlessWSSample)
	if err := setNodeConnLog("vless-ws-1.json", true); err != nil {
		t.Fatal(err)
	}
	path, _ := connLogNodePath("vless-ws-1.json")
	deny := connLogDenyPath(path)
	q := func(p string) connLogWrite {
		return connLogWrite{path: p, lines: []string{"queued"}, gen: connLogGen(p)}
	}

	// 正常情况照写
	if err := connLogWriteQueued(q(path)); err != nil {
		t.Fatal(err)
	}
	if lines, _, _ := connLogTail(path, 10, ""); len(lines) == 0 || lines[0] != "queued" {
		t.Fatalf("开着应写入: %v", lines)
	}

	// 清空前入队、清空后才轮到写：丢掉
	w := q(path)
	if err := clearConnLog(path); err != nil {
		t.Fatal(err)
	}
	_ = connLogWriteQueued(w)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("清空前入队的行不该把文件建回来")
	}
	// 清空后新入队的照写
	_ = connLogWriteQueued(q(path))
	if _, err := os.Stat(path); err != nil {
		t.Fatal("清空后新行应写入")
	}

	// 关开关：之前入队的丢掉，关后入队的（轮询读到旧开关）也丢
	wd := q(deny)
	if err := setNodeConnLog("vless-ws-1.json", false); err != nil {
		t.Fatal(err)
	}
	_ = connLogWriteQueued(wd)
	_ = connLogWriteQueued(q(deny))
	if _, err := os.Stat(deny); !os.IsNotExist(err) {
		t.Fatal("关开关后排队的拒绝行不该写")
	}

	// 删节点：开关重新打开后删节点，之前入队的不能建出孤儿文件
	if err := setNodeConnLog("vless-ws-1.json", true); err != nil {
		t.Fatal(err)
	}
	w1, w2 := q(path), q(deny)
	if err := deleteNode("vless-ws-1.json", false); err != nil {
		t.Fatal(err)
	}
	_ = connLogWriteQueued(w1)
	_ = connLogWriteQueued(w2)
	_ = connLogWriteQueued(q(path))
	for _, p := range []string{path, deny} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("删节点后 %s 不该被排队的行建回来", p)
		}
	}

	// 端口：关了就丢
	pp := connLogPortPath(18443)
	st := loadConnLogSettings()
	st.Ports["18443"] = true
	_ = saveConnLogSettings(st)
	_ = connLogWriteQueued(q(pp))
	if _, err := os.Stat(pp); err != nil {
		t.Fatal("端口开着应写")
	}
	st.Ports = map[string]bool{}
	_ = saveConnLogSettings(st)
	_ = clearConnLog(pp)
	_ = connLogWriteQueued(q(pp))
	if _, err := os.Stat(pp); !os.IsNotExist(err) {
		t.Fatal("端口关了排队的行不该写")
	}
}
