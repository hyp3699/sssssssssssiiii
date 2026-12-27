package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderNginxRealIPConf(t *testing.T) {
	conf := renderNginxRealIPConf([]string{"104.16.0.0/13", "2400:cb00::/32", "垃圾", "104.16.0.0/13", " 172.64.0.0/13 "})
	if strings.Count(conf, "set_real_ip_from") != 3 {
		t.Fatalf("应只写合法去重段:\n%s", conf)
	}
	if !strings.Contains(conf, "real_ip_header CF-Connecting-IP;") {
		t.Fatalf("缺 real_ip_header:\n%s", conf)
	}
	if strings.Contains(conf, "127.0.0.1") {
		t.Fatalf("不应信任回环:\n%s", conf)
	}
}

func TestEnsureNginxRealIPWriteIdempotentAndRollback(t *testing.T) {
	lp, fake := setupPanel(t)
	if err := ensureNginxRealIP(); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(nginxRealIPConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "set_real_ip_from 104.16.0.0/13;") ||
		!strings.Contains(string(blob), "real_ip_header CF-Connecting-IP;") {
		t.Fatalf("real-ip 配置不对:\n%s", blob)
	}
	// 幂等：再跑不重写
	if err := ensureNginxRealIP(); err != nil {
		t.Fatal(err)
	}
	// nginx -t 失败回滚：删掉文件后让校验失败，不应留下坏文件
	if err := os.Remove(nginxRealIPConfPath()); err != nil {
		t.Fatal(err)
	}
	fake.fail = []string{"nginx -t"}
	if err := ensureNginxRealIP(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	if _, err := os.Stat(nginxRealIPConfPath()); !os.IsNotExist(err) {
		t.Fatal("校验失败应回滚删除新文件")
	}
	fake.fail = nil
	_ = lp
}

func TestEnsureNginxRealIPSkipsForeignHeader(t *testing.T) {
	lp, _ := setupPanel(t)
	site := filepath.Join(lp.NginxConfDir, "mine.conf")
	if err := os.WriteFile(site, []byte("server {\n    listen 8080;\n    real_ip_header X-Forwarded-For;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureNginxRealIP(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(nginxRealIPConfPath()); !os.IsNotExist(err) {
		t.Fatal("已有用户 real_ip_header 时不应再写")
	}
}

func TestNginxProvinceInjection(t *testing.T) {
	conf := "server {\n    listen 443 ssl;\n    server_name a.example.com;\n    location / { return 200; }\n}\n" +
		"server {\n    listen 8443 ssl;\n    location / { return 200; }\n}\n" +
		"server {\n    listen 127.0.0.1:9443 proxy_protocol;\n    location / { return 200; }\n}\n"
	ports := map[int][]string{443: {"广东"}}
	out := string(injectProvinceChecksBytes([]byte(conf), ports, nil, nil))
	if strings.Count(out, "if ($fanout_prov_443 = 0) { return 403; }") != 1 {
		t.Fatalf("应只注入 443 块一次:\n%s", out)
	}
	// 幂等
	out2 := string(injectProvinceChecksBytes([]byte(out), ports, nil, nil))
	if out2 != out {
		t.Fatalf("注入应幂等:\n%s\n---\n%s", out, out2)
	}
	// 清除
	clean := string(injectProvinceChecksBytes([]byte(out), nil, nil, nil))
	if strings.Contains(clean, "fanout-province") || clean != conf {
		t.Fatalf("清除后应还原:\n%s", clean)
	}
}

func TestSetPortProvincesNginxMode(t *testing.T) {
	lp, _ := setupPortProvTest(t)
	installSampleDB(t)
	site := filepath.Join(lp.NginxConfDir, "web.conf")
	conf := "server {\n    listen 443 ssl;\n    server_name web.example.com;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	warnings, err := setPortProvinces(443, []string{"广东"})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "nginx") {
		t.Fatalf("应说明走 nginx 判定: %v", warnings)
	}
	if portProvinceModeOf(443) != "nginx" {
		t.Fatalf("模式应为 nginx，实际 %q", portProvinceModeOf(443))
	}
	geo, err := os.ReadFile(nginxProvinceGeoConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(geo), "geo $fanout_client_ip $fanout_prov_443") ||
		!strings.Contains(string(geo), "1.0.0.0/23 1;") ||
		!strings.Contains(string(geo), "127.0.0.0/8 1;") {
		t.Fatalf("geo 配置不对:\n%s", geo)
	}
	siteBlob, _ := os.ReadFile(site)
	if !strings.Contains(string(siteBlob), "if ($fanout_prov_443 = 0) { return 403; }") {
		t.Fatalf("站点应注入判定行:\n%s", siteBlob)
	}
	if _, err := os.Stat(nginxRealIPConfPath()); err != nil {
		t.Fatalf("应同时写 real-ip 配置: %v", err)
	}
	// 关闭：注入与 geo 清掉，模式清掉
	if _, err := setPortProvinces(443, nil); err != nil {
		t.Fatal(err)
	}
	siteBlob, _ = os.ReadFile(site)
	if strings.Contains(string(siteBlob), "fanout-province") {
		t.Fatalf("关闭后注入应清除:\n%s", siteBlob)
	}
	geo, _ = os.ReadFile(nginxProvinceGeoConfPath())
	if strings.Contains(string(geo), "fanout_prov_443") {
		t.Fatalf("关闭后 geo 应清除:\n%s", geo)
	}
	if portProvinceModeOf(443) != "" || len(portAllowedProvincesOf(443)) != 0 {
		t.Fatal("关闭后状态应清空")
	}
}

func TestSyncNginxProvinceRollback(t *testing.T) {
	lp, fake := setupPortProvTest(t)
	installSampleDB(t)
	site := filepath.Join(lp.NginxConfDir, "web.conf")
	conf := "server {\n    listen 443 ssl;\n    location / { return 200; }\n}\n"
	if err := os.WriteFile(site, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	st := loadUserLimits()
	st.PortProvinces = map[string][]string{"443": {"广东"}}
	st.PortProvinceModes = map[string]string{"443": "nginx"}
	if err := saveUserLimits(st); err != nil {
		t.Fatal(err)
	}
	fake.fail = []string{"nginx -t"}
	if err := syncNginxProvince(); err == nil {
		t.Fatal("nginx -t 失败应报错")
	}
	siteBlob, _ := os.ReadFile(site)
	if string(siteBlob) != conf {
		t.Fatalf("校验失败站点应回滚:\n%s", siteBlob)
	}
	if _, err := os.Stat(nginxProvinceGeoConfPath()); !os.IsNotExist(err) {
		t.Fatal("校验失败 geo 文件应回滚删除")
	}
}
