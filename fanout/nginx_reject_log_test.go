package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// nginx 403 拒绝日志（v1.10.0）：geo 文件里的 log_format / 条件日志 map、
// server 块注入 access_log ... if=、同级 access_log off; 冲突处理（摘掉 +
// 还原标记）、解析/去重/写入 .deny.log、截断与 SSH 菜单 13 清理兼容。

func enablePortConnLogForTest(t *testing.T, ports ...int) {
	t.Helper()
	connLogSetMu.Lock()
	defer connLogSetMu.Unlock()
	st := loadConnLogSettings()
	for _, p := range ports {
		st.Ports[strconv.Itoa(p)] = true
	}
	if err := saveConnLogSettings(st); err != nil {
		t.Fatal(err)
	}
}

func TestRenderNginxRejectLogFormatAndMap(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	db := provinceDBCurrent()

	// 没开端口连接日志：不写 log_format / 条件日志 map。
	geoOff, _, err := renderNginxProvinceGeo(map[int][]string{8443: {"广东"}}, db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"log_format", "fanout_reject_", "fanout_reject_log_"} {
		if strings.Contains(geoOff, banned) {
			t.Errorf("没开端口连接日志不应生成 %s:\n%s", banned, geoOff)
		}
	}
	if got := renderNginxRejectLogFmt(map[int][]string{8443: {"广东"}}, nil); got != "" {
		t.Errorf("没开端口连接日志不应生成拒绝日志格式文件内容:\n%s", got)
	}

	enablePortConnLogForTest(t, 8443)
	geo, _, err := renderNginxProvinceGeo(map[int][]string{8443: {"广东"}}, db, nil,
		map[int][]string{8443: {"9.9.9.9"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// v1.10.2：log_format 从 geo 文件拆到 00-fanout-reject-log.conf，geo 里
	// 不能再留 log_format（否则 fanout-panel.conf 先加载时 unknown log format）。
	if strings.Contains(geo, "log_format fanout_reject_") {
		t.Errorf("fanout-province-geo.conf 不应再包含 log_format fanout_reject_:\n%s", geo)
	}
	fmtText := renderNginxRejectLogFmt(map[int][]string{8443: {"广东"}}, map[int][]string{8443: {"9.9.9.9"}})
	wantFmt := "log_format fanout_reject_8443 escape=json '{\"ts\":\"$time_iso8601\",\"port\":8443,\"client\":\"$fanout_client_ip\",\"peer\":\"$remote_addr\",\"prov\":\"$fanout_prov_8443\",\"custom\":\"$fanout_custom_8443\",\"host\":\"$host\",\"uri\":\"$request_uri\"}';"
	if !strings.Contains(fmtText, wantFmt) {
		t.Errorf("00-fanout-reject-log.conf 缺每端口 log_format fanout_reject_8443:\n%s", fmtText)
	}
	// 文件名字典序必须排在站点文件前（include conf.d/*.conf 按字典序加载）。
	base := filepath.Base(nginxRejectLogFmtPath())
	if !(base < "fanout-panel.conf" && base < "singbox_sub.conf") {
		t.Errorf("拒绝日志格式文件名 %q 必须字典序小于 fanout-panel.conf 与 singbox_sub.conf", base)
	}
	if base != "00-fanout-reject-log.conf" {
		t.Errorf("拒绝日志格式文件名应为 00-fanout-reject-log.conf，实际 %q", base)
	}
	wantMap := "map $fanout_gate_8443 $fanout_reject_log_8443 {\n    \"0\" 1;\n    default 0;\n}"
	if !strings.Contains(geo, wantMap) {
		t.Errorf("缺条件日志 map（门变量=0 才写）:\n%s", geo)
	}
	// 条件日志 map 必须在 gate 变量定义之后（map 源变量要已定义）。
	if strings.Index(geo, wantMap) < strings.Index(geo, "map \"$fanout_exempt_uri:$fanout_prov_8443:$fanout_custom_8443\" $fanout_gate_8443") {
		t.Errorf("条件日志 map 应排在 gate 变量定义之后:\n%s", geo)
	}
	// 没设的那一项记常量 1。
	geoProv, _, err := renderNginxProvinceGeo(map[int][]string{8443: {"广东"}}, db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geoProv, "fanout_reject_log_8443") {
		t.Errorf("只设地区时 geo 应有条件日志 map:\n%s", geoProv)
	}
	fmtProv := renderNginxRejectLogFmt(map[int][]string{8443: {"广东"}}, nil)
	if !strings.Contains(fmtProv, "\"prov\":\"$fanout_prov_8443\",\"custom\":\"1\",\"host\":\"$host\"") {
		t.Errorf("只设地区时 custom 应记常量 1:\n%s", fmtProv)
	}
	geoCustom, _, err := renderNginxProvinceGeo(nil, db, nil, map[int][]string{8443: {"9.9.9.9"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geoCustom, "fanout_reject_log_8443") {
		t.Errorf("只设特定 IP 时 geo 应有条件日志 map:\n%s", geoCustom)
	}
	fmtCustom := renderNginxRejectLogFmt(nil, map[int][]string{8443: {"9.9.9.9"}})
	if !strings.Contains(fmtCustom, "\"prov\":\"1\",\"custom\":\"$fanout_custom_8443\",\"host\":\"$host\"") {
		t.Errorf("只设特定 IP 时 prov 应记常量 1:\n%s", fmtCustom)
	}
	// 没开日志的别的受限端口不生成它的格式。
	geoTwo, _, err := renderNginxProvinceGeo(map[int][]string{8443: {"广东"}, 9443: {"广东"}}, db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	fmtTwo := renderNginxRejectLogFmt(map[int][]string{8443: {"广东"}, 9443: {"广东"}}, nil)
	if strings.Contains(geoTwo, "fanout_reject_9443") || strings.Contains(fmtTwo, "fanout_reject_9443") {
		t.Errorf("没开端口连接日志的端口不应生成拒绝日志格式:\n%s\n%s", geoTwo, fmtTwo)
	}
	// 关闭端口连接日志后不再生成。
	connLogSetMu.Lock()
	st := loadConnLogSettings()
	delete(st.Ports, "8443")
	err = saveConnLogSettings(st)
	connLogSetMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	geoOff2, _, err := renderNginxProvinceGeo(map[int][]string{8443: {"广东"}}, db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(geoOff2, "log_format") {
		t.Errorf("关闭端口连接日志后不应再生成 log_format:\n%s", geoOff2)
	}
	if got := renderNginxRejectLogFmt(map[int][]string{8443: {"广东"}}, nil); got != "" {
		t.Errorf("关闭端口连接日志后不应再生成格式文件内容:\n%s", got)
	}
}

func TestInjectNginxRejectAccessLogAndOffConflict(t *testing.T) {
	_, _ = setupPanel(t)
	enablePortConnLogForTest(t, 8443)
	ports := map[int][]string{8443: {"广东"}}
	site := "server {\n    listen 8443 ssl;\n    server_name x;\n    access_log off;\n    location / {\n        proxy_pass http://127.0.0.1:8899;\n    }\n}\n"

	out := string(injectProvinceChecksBytes([]byte(site), ports, nil, nil))
	// 同级 access_log off; 会关掉这一层全部 access_log（nginx 语义）→ 必须摘掉。
	if strings.Contains(out, "    access_log off;") {
		t.Errorf("同级 access_log off; 应被摘掉（否则 403 拒绝日志不落盘）:\n%s", out)
	}
	for _, want := range []string{
		"# fanout-province-8443 begin",
		"    # fanout-accesslog-off restore",
		"    access_log " + nginxRejectLogPath() + " fanout_reject_8443 if=$fanout_reject_log_8443;",
		"    if ($fanout_gate_8443 = 0) { return 403; }",
		"# fanout-province-8443 end",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("注入缺 %q:\n%s", want, out)
		}
	}
	// 顺序：begin → 还原标记 → access_log → if → end。
	order := []string{"# fanout-province-8443 begin", "# fanout-accesslog-off restore",
		"access_log ", "if ($fanout_gate_8443 = 0) { return 403; }", "# fanout-province-8443 end"}
	pos := -1
	for _, s := range order {
		i := strings.Index(out, s)
		if i <= pos {
			t.Errorf("注入顺序不对（%q）:\n%s", s, out)
		}
		pos = i
	}
	// 幂等：再注入一遍结果不变，不会多出一个 access_log off。
	if out2 := string(injectProvinceChecksBytes([]byte(out), ports, nil, nil)); out2 != out {
		t.Errorf("重复注入应幂等:\n%s\n---\n%s", out, out2)
	}

	// 关闭端口连接日志但限制还在：access_log 行与还原标记摘掉，access_log off 还原。
	connLogSetMu.Lock()
	st := loadConnLogSettings()
	delete(st.Ports, "8443")
	err := saveConnLogSettings(st)
	connLogSetMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	outNoLog := string(injectProvinceChecksBytes([]byte(out), ports, nil, nil))
	if strings.Contains(outNoLog, "access_log "+nginxRejectLogPath()) || strings.Contains(outNoLog, "fanout-accesslog-off") {
		t.Errorf("关闭端口连接日志后不应留拒绝日志注入:\n%s", outNoLog)
	}
	if strings.Count(outNoLog, "access_log off;") != 1 {
		t.Errorf("应还原唯一一条 access_log off;:\n%s", outNoLog)
	}
	if !strings.Contains(outNoLog, "if ($fanout_gate_8443 = 0) { return 403; }") {
		t.Errorf("限制还在，判定行应保留:\n%s", outNoLog)
	}

	// 清掉限制（再开回端口日志）：注入剥干净，access_log off 还原且不重复。
	enablePortConnLogForTest(t, 8443)
	outClear := string(injectProvinceChecksBytes([]byte(out), nil, nil, nil))
	if strings.Contains(outClear, "fanout-province-") || strings.Contains(outClear, "fanout-accesslog-off") ||
		strings.Contains(outClear, nginxRejectLogPath()) {
		t.Errorf("清除限制后不应残留注入:\n%s", outClear)
	}
	if strings.Count(outClear, "access_log off;") != 1 {
		t.Errorf("清除后应还原唯一一条 access_log off;:\n%s", outClear)
	}
	if strings.Contains(outClear, "if ($fanout_gate_8443") {
		t.Errorf("清除后判定行应摘掉:\n%s", outClear)
	}

	// location 里的 access_log off;（不是 server 层）不能动、也不加还原标记。
	locSite := "server {\n    listen 8443 ssl;\n    server_name x;\n    location ~ /\\. {\n        deny all;\n        access_log off;\n    }\n}\n"
	outLoc := string(injectProvinceChecksBytes([]byte(locSite), ports, nil, nil))
	if strings.Contains(outLoc, "fanout-accesslog-off") {
		t.Errorf("location 级 access_log off 不该触发摘除:\n%s", outLoc)
	}
	if strings.Count(outLoc, "access_log off;") != 1 {
		t.Errorf("location 级 access_log off; 应原样保留:\n%s", outLoc)
	}
	if !strings.Contains(outLoc, "access_log "+nginxRejectLogPath()+" fanout_reject_8443 if=$fanout_reject_log_8443;") {
		t.Errorf("无 server 级 off 时也应注入拒绝日志:\n%s", outLoc)
	}

	// 多端口块（443 + 8443 都开日志、都被限制）：还原标记只一个，两条 access_log。
	enablePortConnLogForTest(t, 443, 8443)
	multi := "server {\n    listen 443 ssl;\n    listen 8443 ssl;\n    server_name x;\n    access_log off;\n}\n"
	outMulti := string(injectProvinceChecksBytes([]byte(multi),
		map[int][]string{443: {"广东"}, 8443: {"广东"}}, nil, nil))
	if strings.Count(outMulti, "# fanout-accesslog-off restore") != 1 {
		t.Errorf("多端口块还原标记只应出现一次:\n%s", outMulti)
	}
	if !strings.Contains(outMulti, "fanout_reject_443 if=$fanout_reject_log_443;") ||
		!strings.Contains(outMulti, "fanout_reject_8443 if=$fanout_reject_log_8443;") {
		t.Errorf("多端口块两条拒绝日志都应有:\n%s", outMulti)
	}
	if strings.Contains(outMulti, "    access_log off;") {
		t.Errorf("多端口块同级 access_log off; 应被摘掉:\n%s", outMulti)
	}
	if got := strings.Count(string(injectProvinceChecksBytes([]byte(outMulti), nil, nil, nil)), "access_log off;"); got != 1 {
		t.Errorf("多端口块清除后应还原一条 access_log off;，实际 %d", got)
	}
}

func TestParseNginxRejectLine(t *testing.T) {
	good := "ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5 peer=172.71.183.23 prov=0 custom=1 host=fanout.example.com uri=/api/nodes"
	ev, ok := parseNginxRejectLine(good)
	if !ok {
		t.Fatal("合法行应解析成功")
	}
	if ev.port != 8443 || ev.client != "1.0.0.5" || ev.peer != "172.71.183.23" ||
		ev.prov || !ev.custom || ev.host != "fanout.example.com" || ev.uri != "/api/nodes" {
		t.Errorf("字段解析不对: %+v", ev)
	}
	// IPv6 客户端、空 host。
	ev, ok = parseNginxRejectLine("ts=2026-12-27T21:41:35+08:00 port=443 client=240e:476::1 peer=2600:9000::1 prov=1 custom=0 host= uri=/x")
	if !ok || ev.client != "240e:476::1" || ev.peer != "2600:9000::1" || !ev.prov || ev.custom || ev.host != "" {
		t.Errorf("IPv6/空 host 解析不对: %+v ok=%v", ev, ok)
	}

	// 旧格式 client 带端口（XFF 带端口）剥端口后仍解析；client 不是 IP 时安全回退 peer，
	// 不丢整行（v1.10.3）。
	ev, ok = parseNginxRejectLine("ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5:5678 peer=172.71.183.23 prov=0 custom=1 host=h uri=/x")
	if !ok || ev.client != "1.0.0.5" || ev.peer != "172.71.183.23" {
		t.Errorf("client 带端口应剥端口解析: %+v ok=%v", ev, ok)
	}
	ev, ok = parseNginxRejectLine("ts=2026-12-27T21:41:34+08:00 port=8443 client=evil peer=1.1.1.1 prov=0 custom=1 host=h uri=/")
	if !ok || ev.client != "1.1.1.1" || ev.peer != "1.1.1.1" {
		t.Errorf("client 非 IP 应回退 peer 不丢整行: %+v ok=%v", ev, ok)
	}
	// v1.10.3 JSON 行（log_format escape=json）：含空格/引号的 uri 不拆字段。
	jsonLine := `{"ts":"2026-12-27T21:41:34+08:00","port":8443,"client":"1.0.0.5:5678","peer":"172.71.183.23","prov":"0","custom":"1","host":"fanout.example.com","uri":"/a b?q=\"x\""}`
	ev, ok = parseNginxRejectLine(jsonLine)
	if !ok || ev.port != 8443 || ev.client != "1.0.0.5" || ev.peer != "172.71.183.23" ||
		ev.prov || !ev.custom || ev.host != "fanout.example.com" || ev.uri != `/a b?q="x"` {
		t.Errorf("JSON 行解析不对: %+v ok=%v", ev, ok)
	}
	// JSON client 无效/非 IP 时回退 peer。
	ev, ok = parseNginxRejectLine(`{"ts":"2026-12-27T21:41:34+08:00","port":8443,"client":"invalid","peer":"172.71.183.23","prov":"0","custom":"1","host":"h","uri":"/"}`)
	if !ok || ev.client != "172.71.183.23" {
		t.Errorf("JSON client 无效应回退 peer: %+v ok=%v", ev, ok)
	}

	bad := []string{
		"",
		"garbage",
		good + " injected=1", // 旧格式多一个词（夹带空格）
		"ts=2026-12-27T21:41:34+08:00 port=99999 client=1.0.0.5 peer=1.1.1.1 prov=0 custom=1 host=h uri=/",
		"ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5 peer=1.1.1.1 prov=2 custom=1 host=h uri=/",
		"ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5 peer=1.1.1.1 prov=0 custom=1 host=h uri=", // 空 uri
		"ts=bad port=8443 client=1.0.0.5 peer=1.1.1.1 prov=0 custom=1 host=h uri=/",
		"ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5 peer=1.1.1.1 custom=1 prov=0 host=h uri=/",                                 // 顺序反了
		`{"ts":"2026-12-27T21:41:34+08:00","port":8443,"client":"1.0.0.5","peer":"1.1.1.1","prov":"2","custom":"1","host":"h","uri":"/"}`, // prov 非 0/1
		`{"ts":"2026-12-27T21:41:34+08:00","port":8443,"client":"1.0.0.5","peer":"1.1.1.1","prov":"0","custom":"1","host":"h","uri":""}`,  // 空 uri
		`{"ts":"bad","port":8443,"client":"1.0.0.5","peer":"1.1.1.1","prov":"0","custom":"1","host":"h","uri":"/"}`,                       // 坏 ts
		`{"ts":"2026-12-27T21:41:34+08:00","port":8443,"client":"1.0.0.5","peer":"evil","prov":"0","custom":"1","host":"h","uri":"/"}`,    // peer 非 IP
		jsonLine + " trailing", // JSON 尾随垃圾
		// 旧格式超长行被截断（超长 URI 排在后面出现拒绝字段）：字段不全不认。
		"ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5 peer=1.1.1.1 prov=0 custom=1 host=h uri=/" + strings.Repeat("a", connLogMaxLine) + " port=1 client=2.2.2.2 peer=3.3.3.3 prov=0 custom=0 host=x uri=/",
	}
	for _, l := range bad {
		if _, ok := parseNginxRejectLine(l); ok {
			t.Errorf("畸形行不应解析成功: %.80q", l)
		}
	}
}

func TestHandleNginxRejectLineWritesDenyLog(t *testing.T) {
	_ = setupProvinceTest(t)
	installSampleDB(t)
	oldSync := connLogSync
	connLogSync = true
	t.Cleanup(func() { connLogSync = oldSync })
	connLogNginxRejectSeen = connLogDedupeMap{}
	enablePortConnLogForTest(t, 8443)
	connLogPortsOn.Store(map[int]bool{8443: true})

	now := time.Date(2026, 12, 27, 21, 41, 34, 0, connLogLoc)
	line := "ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5 peer=172.71.183.23 prov=0 custom=1 host=fanout.example.com uri=/api/nodes"
	if !handleNginxRejectLine(line, now) {
		t.Fatal("应记下这一条")
	}
	denyPath := connLogDenyPath(connLogPortPath(8443))
	blob, err := os.ReadFile(denyPath)
	if err != nil {
		t.Fatalf("应写 deny 日志: %v", err)
	}
	text := string(blob)
	for _, want := range []string{
		"2026-12-27 21:41:34 [拒绝] 来源 1.0.0.5（广东） 对端 172.71.183.23 原因：地区限制（来源不在允许省份）（nginx 403）",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("拒绝日志缺 %q:\n%s", want, text)
		}
	}
	// 去重窗口内同一 IP+原因不重复记。
	if !handleNginxRejectLine(line, now.Add(5*time.Second)) {
		t.Error("去重命中也应返回 true")
	}
	blob, _ = os.ReadFile(denyPath)
	if n := strings.Count(string(blob), "[拒绝]"); n != 1 {
		t.Errorf("30 秒内同一 IP 不应重复记，实际 %d 行:\n%s", n, blob)
	}
	// 超过窗口后重新记。
	handleNginxRejectLine(line, now.Add(connLogPortDropDedupe+time.Second))
	blob, _ = os.ReadFile(denyPath)
	if n := strings.Count(string(blob), "[拒绝]"); n != 2 {
		t.Errorf("超过去重窗口应重新记，实际 %d 行:\n%s", n, blob)
	}
	// 另一类原因（特定 IP 限制 / 两项都不满足）+ 境外 IP。
	lineCustom := "ts=2026-12-27T21:42:00+08:00 port=8443 client=5.0.0.1 peer=172.71.183.23 prov=1 custom=0 host=fanout.example.com uri=/"
	handleNginxRejectLine(lineCustom, now.Add(30*time.Second))
	lineBoth := "ts=2026-12-27T21:42:01+08:00 port=8443 client=2.0.0.7 peer=172.71.183.23 prov=0 custom=0 host=fanout.example.com uri=/"
	handleNginxRejectLine(lineBoth, now.Add(31*time.Second))
	blob, _ = os.ReadFile(denyPath)
	text = string(blob)
	if !strings.Contains(text, "来源 5.0.0.1（境外） 对端 172.71.183.23 原因：特定 IP 限制（来源不在允许的特定 IP 里）（nginx 403）") {
		t.Errorf("特定 IP 原因不对:\n%s", text)
	}
	if !strings.Contains(text, "来源 2.0.0.7（北京） 对端 172.71.183.23 原因：地区限制与特定 IP 限制都不满足（nginx 403）") {
		t.Errorf("双项都不满足原因不对:\n%s", text)
	}
	// peer == client（直连被 403）不写对端。
	lineDirect := "ts=2026-12-27T21:42:02+08:00 port=8443 client=2.0.0.8 peer=2.0.0.8 prov=0 custom=1 host=h uri=/"
	handleNginxRejectLine(lineDirect, now.Add(32*time.Second))
	blob, _ = os.ReadFile(denyPath)
	if !strings.Contains(string(blob), "[拒绝] 来源 2.0.0.8（北京） 原因：地区限制（来源不在允许省份）（nginx 403）") {
		t.Errorf("直连不应写对端:\n%s", blob)
	}

	// 没开端口连接日志的端口：不记。
	lineOther := "ts=2026-12-27T21:42:03+08:00 port=9443 client=1.0.0.9 peer=172.71.183.23 prov=0 custom=1 host=h uri=/"
	if handleNginxRejectLine(lineOther, now.Add(33*time.Second)) {
		t.Error("没开日志的端口不应记")
	}
	if _, err := os.Stat(connLogDenyPath(connLogPortPath(9443))); err == nil {
		t.Error("没开日志的端口不应产出 deny 日志文件")
	}

	// 24 小时汇总认 [拒绝] 行与来源 IP/地区。
	sum, err := connLogSummarize([]string{connLogPortPath(8443), connLogDenyPath(connLogPortPath(8443))}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Counts["拒绝"] != 5 {
		t.Errorf("汇总拒绝数应为 5，实际 %d（%+v）", sum.Counts["拒绝"], sum.Counts)
	}
	foundIP := false
	for _, ip := range sum.TopIPs {
		if ip.IP == "1.0.0.5" && ip.Place == "广东" && ip.Count == 2 {
			foundIP = true
		}
	}
	if !foundIP {
		t.Errorf("汇总来源 IP 应含 1.0.0.5 ×2（广东）: %+v", sum.TopIPs)
	}
}

func TestNginxRejectLogTrimAndTail(t *testing.T) {
	_ = setupProvinceTest(t)
	installSampleDB(t)
	oldSync, oldMax, oldPath := connLogSync, connLogNginxRejectMaxBytes, nginxRejectLogFilePath
	t.Cleanup(func() {
		connLogSync, connLogNginxRejectMaxBytes, nginxRejectLogFilePath = oldSync, oldMax, oldPath
	})
	connLogSync = true
	connLogNginxRejectSeen = connLogDedupeMap{}
	dir := t.TempDir()
	nginxRejectLogFilePath = filepath.Join(dir, "fanout-reject.log")

	// 截断：超过上限才截、小了不动。
	if err := os.WriteFile(nginxRejectLogPath(), []byte(strings.Repeat("x", 100)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	connLogNginxRejectMaxBytes = 64
	if !connLogNginxRejectTrimIfBig(nginxRejectLogPath()) {
		t.Error("超上限应截断")
	}
	if fi, err := os.Stat(nginxRejectLogPath()); err != nil || fi.Size() != 0 {
		t.Errorf("截断后应为空文件: %v", fi)
	}
	if err := os.WriteFile(nginxRejectLogPath(), []byte("short\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if connLogNginxRejectTrimIfBig(nginxRejectLogPath()) {
		t.Error("没超上限不应截断")
	}
	connLogNginxRejectMaxBytes = oldMax

	// 端到端：跟随文件 → 新追加的 403 行进该端口 deny 日志；超长行/畸形行忽略。
	enablePortConnLogForTest(t, 8443)
	connLogPortsOn.Store(map[int]bool{8443: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runNginxRejectFollow(ctx) }()
	time.Sleep(300 * time.Millisecond) // 让 tail 先 Seek 到末尾
	f, err := os.OpenFile(nginxRejectLogPath(), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("ts=2026-12-27T21:41:34+08:00 port=8443 client=1.0.0.5 peer=172.71.183.23 prov=0 custom=1 host=h uri=/a\n")
	_, _ = f.WriteString("ts=2026-12-27T21:41:34+08:00 port=8443 client=bad peer=172.71.183.23 prov=0 custom=1 host=h uri=/b\n")
	_, _ = f.WriteString("ts=2026-12-27T21:41:35+08:00 port=8443 client=1.0.0.5 peer=" + strings.Repeat("9", 100) + " prov=0 custom=1 host=h uri=/" + strings.Repeat("u", connLogMaxLine+100) + "\n")
	f.Close()

	denyPath := connLogDenyPath(connLogPortPath(8443))
	deadline := time.Now().Add(5 * time.Second)
	for {
		blob, _ := os.ReadFile(denyPath)
		if strings.Contains(string(blob), "来源 1.0.0.5（广东）") {
			if strings.Contains(string(blob), "uri=") || strings.Contains(string(blob), "client=bad") {
				t.Errorf("畸形/超长行不应进拒绝日志:\n%s", blob)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("跟随 5 秒内没把拒绝行写进 deny 日志: %s", blob)
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("取消后跟随应退出")
	}
}

// v1.10.2：拒绝日志格式拆到 00-fanout-reject-log.conf（字典序在站点
// 文件前），geo 不再写 log_format；关闭日志/清除限制时删除格式文件；
// nginx -t 失败时格式文件随事务一起回滚。
func TestNginxRejectLogFmtSyncSplitAndCleanup(t *testing.T) {
	lp, _ := setupPortProvTest(t)
	installSampleDB(t)
	enablePortConnLogForTest(t, 443)
	site := filepath.Join(lp.NginxConfDir, "fanout-panel.conf")
	conf := "server {\n    listen 443 ssl;\n    server_name panel.example.com;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	st := loadUserLimits()
	st.PortProvinces = map[string][]string{"443": {"广东"}}
	st.PortProvinceModes = map[string]string{"443": "nginx"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}

	if err := syncNginxProvince(); err != nil {
		t.Fatal(err)
	}
	geo, err := os.ReadFile(nginxProvinceGeoConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(geo), "log_format fanout_reject_") {
		t.Errorf("fanout-province-geo.conf 不应再包含 log_format fanout_reject_:\n%s", geo)
	}
	if !strings.Contains(string(geo), "map $fanout_gate_443 $fanout_reject_log_443") {
		t.Errorf("geo 应保留条件日志 map:\n%s", geo)
	}
	base := filepath.Base(nginxRejectLogFmtPath())
	if base != "00-fanout-reject-log.conf" {
		t.Errorf("格式文件名应为 00-fanout-reject-log.conf，实际 %q", base)
	}
	if !(base < "fanout-panel.conf" && base < "singbox_sub.conf") {
		t.Errorf("格式文件名 %q 必须字典序小于 fanout-panel.conf 与 singbox_sub.conf", base)
	}
	fmtBlob, err := os.ReadFile(nginxRejectLogFmtPath())
	if err != nil {
		t.Fatalf("应写入 00-fanout-reject-log.conf: %v", err)
	}
	if !strings.Contains(string(fmtBlob), "log_format fanout_reject_443 ") {
		t.Errorf("00-fanout-reject-log.conf 缺 log_format fanout_reject_443:\n%s", fmtBlob)
	}
	siteBlob, _ := os.ReadFile(site)
	if !strings.Contains(string(siteBlob), "access_log "+nginxRejectLogPath()+" fanout_reject_443 if=$fanout_reject_log_443;") {
		t.Errorf("站点应注入重启条件拒绝日志 access_log:\n%s", siteBlob)
	}

	// 关闭端口连接日志（限制还在）→ 格式文件删除，不留空文件。
	connLogSetMu.Lock()
	cst := loadConnLogSettings()
	delete(cst.Ports, "443")
	err = saveConnLogSettings(cst)
	connLogSetMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := syncNginxProvince(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nginxRejectLogFmtPath()); !os.IsNotExist(err) {
		t.Errorf("没有端口需要写拒绝日志时应删除 00-fanout-reject-log.conf（stat err=%v）", err)
	}
	geo, _ = os.ReadFile(nginxProvinceGeoConfPath())
	if strings.Contains(string(geo), "fanout_reject_log_443") {
		t.Errorf("关闭日志后 geo 不应保留条件日志 map:\n%s", geo)
	}

	// 再开日志 + 清掉限制 → 格式文件也必须删除。
	enablePortConnLogForTest(t, 443)
	if err := syncNginxProvince(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nginxRejectLogFmtPath()); err != nil {
		t.Fatalf("重新开日志后应写格式文件: %v", err)
	}
	st = loadUserLimits()
	st.PortProvinces = nil
	st.PortProvinceModes = nil
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	if err := syncNginxProvince(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nginxRejectLogFmtPath()); !os.IsNotExist(err) {
		t.Errorf("清除限制后应删除 00-fanout-reject-log.conf（stat err=%v）", err)
	}
}

func TestNginxRejectLogFmtRollbackOnNginxTestFail(t *testing.T) {
	lp, fake := setupPortProvTest(t)
	installSampleDB(t)
	enablePortConnLogForTest(t, 443)
	site := filepath.Join(lp.NginxConfDir, "fanout-panel.conf")
	conf := "server {\n    listen 443 ssl;\n    server_name panel.example.com;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	st := loadUserLimits()
	st.PortProvinces = map[string][]string{"443": {"广东"}}
	st.PortProvinceModes = map[string]string{"443": "nginx"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}

	// 事先不存在：nginx -t 失败 → 新建的格式文件随回滚删除。
	fake.fail = []string{"nginx -t"}
	if err := syncNginxProvince(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if _, err := os.Stat(nginxRejectLogFmtPath()); !os.IsNotExist(err) {
		t.Errorf("nginx -t 失败应回滚删除 00-fanout-reject-log.conf（stat err=%v）", err)
	}
	if _, err := os.Stat(nginxProvinceGeoConfPath()); !os.IsNotExist(err) {
		t.Errorf("nginx -t 失败应回滚删除 geo 文件（stat err=%v）", err)
	}
	if blob, _ := os.ReadFile(site); string(blob) != conf {
		t.Errorf("nginx -t 失败站点应回滚:\n%s", blob)
	}

	// 事先有旧内容：nginx -t 失败 → 还原旧内容，不是删掉。
	oldFmt := "# old format file\nlog_format fanout_reject_443 'old';\n"
	if err := os.WriteFile(nginxRejectLogFmtPath(), []byte(oldFmt), 0644); err != nil {
		t.Fatal(err)
	}
	if err := syncNginxProvince(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if blob, err := os.ReadFile(nginxRejectLogFmtPath()); err != nil || string(blob) != oldFmt {
		t.Errorf("nginx -t 失败应还原旧 00-fanout-reject-log.conf（err=%v）:\n%s", err, blob)
	}
	fake.fail = nil
}

// SSH 菜单 13 剥注入时按标记还原 access_log off;（否则 fanout-panel.conf 会
// 丢掉 access_log off 开始往默认 access.log 记），且完整删掉 geo 文件（含
// log_format 与条件日志 map）。
func TestMainScriptClearsAccessLogOffRestore(t *testing.T) {
	script := readMainScript(t)
	for _, want := range []string{
		`if t == "# fanout-accesslog-off restore":`,
		`out.append("    access_log off;")`,
		`local ngx_reject_log="/etc/nginx/conf.d/00-fanout-reject-log.conf"`,
		`if real == os.path.realpath(reject_log):`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("sing-box-08.sh 清除限制应还原 access_log off; 并处理 00-fanout-reject-log.conf（缺 %q）", want)
		}
	}
}

// v1.10.3 补修：隧道端口的 403 拒绝日志 client 必须与 geo 判定同口径记
// $fanout_client_ip_tun（否则回环对端记成 127.0.0.1），普通端口仍记
// $fanout_client_ip；隧道端口集合收窄到当前受限端口内。
func TestRenderNginxRejectLogFmtTunnelClient(t *testing.T) {
	setupProvinceTest(t)
	installSampleDB(t)
	enablePortConnLogForTest(t, 8443, 443, 9443)
	ports := map[int][]string{8443: {"广东"}, 443: {"广东"}}
	custom := map[int][]string{9443: {"9.9.9.9"}}
	snap := map[int]bool{8443: true, 443: true, 9443: true}
	tunnel := nginxPortTunnelSet(ports, custom, map[int]bool{8443: true, 9999: true})
	if len(tunnel) != 1 || !tunnel[8443] {
		t.Fatalf("隧道端口集合应只保留受限端口内的端口: %v", tunnel)
	}
	got := renderNginxRejectLogFmtPorts(ports, custom, snap, tunnel)
	if !strings.Contains(got, `"port":8443,"client":"$fanout_client_ip_tun"`) {
		t.Errorf("隧道端口 8443 的 client 应记 $fanout_client_ip_tun:\n%s", got)
	}
	if !strings.Contains(got, `"port":443,"client":"$fanout_client_ip"`) {
		t.Errorf("普通端口 443 应仍记 $fanout_client_ip:\n%s", got)
	}
	if !strings.Contains(got, `"port":9443,"client":"$fanout_client_ip"`) {
		t.Errorf("普通特定 IP 端口 9443 应仍记 $fanout_client_ip:\n%s", got)
	}
	// 与 geo 判定同口径：传了隧道端口，geo 必须定义 $fanout_client_ip_tun，
	// 否则 00-fanout-reject-log.conf 的 log_format 会引用未定义变量。
	geo, _, err := renderNginxProvinceGeoTLog(ports, provinceDBCurrent(), nil, custom, nil, tunnel, snap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(geo, "map \"$fanout_peer_any_cdn|$fanout_client_ip_tun_chain_nonpub\" $fanout_client_ip_tun") {
		t.Errorf("隧道端口 geo 应定义 $fanout_client_ip_tun:\n%s", geo)
	}
	// 日志快照为空时不生成任何 log_format（即使有隧道端口）。
	if s := renderNginxRejectLogFmtPorts(ports, custom, map[int]bool{}, tunnel); s != "" {
		t.Errorf("空日志快照不应生成 log_format:\n%s", s)
	}
}
