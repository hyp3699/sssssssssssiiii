package main

import (
	"encoding/json"
	"testing"
)

// v1.7.12：HY2 masquerade 照 s-ui——默认关（不写字段）、开关打开四种
// 类型（Simple 裸字符串 / file / proxy / string 对象）、关掉删字段、
// 存量值按形态回显、旧字符串传法兼容。

func TestV1712MasqueradeCreateForms(t *testing.T) {
	setupPanel(t)

	cases := []struct {
		name string
		spec *masqueradeSpec
		want any // 入站配置里 masquerade 的期望形态；nil = 不写字段
	}{
		{"off", nil, nil},
		{"simple", &masqueradeSpec{URL: "https://example.org"}, "https://example.org"},
		{"simple-file-url", &masqueradeSpec{URL: "file:///var/www"}, "file:///var/www"},
		{"file", &masqueradeSpec{Type: "file", Directory: "/var/www"},
			map[string]any{"type": "file", "directory": "/var/www"}},
		{"proxy", &masqueradeSpec{Type: "proxy", URL: "http://127.0.0.1:8080"},
			map[string]any{"type": "proxy", "url": "http://127.0.0.1:8080"}},
		{"proxy-rewrite", &masqueradeSpec{Type: "proxy", URL: "https://example.org", RewriteHost: true},
			map[string]any{"type": "proxy", "url": "https://example.org", "rewrite_host": true}},
		{"string", &masqueradeSpec{Type: "string", StatusCode: 404, Content: "not found",
			Headers: map[string][]string{"Content-Type": {"text/plain"}}},
			map[string]any{"type": "string", "status_code": 404, "content": "not found",
				"headers": map[string][]string{"Content-Type": {"text/plain"}}}},
	}
	for _, c := range cases {
		doc, _, err := buildInboundDoc(nodeCreateSpec{
			Protocol: "hysteria2", Transport: "native", Security: "tls", Masquerade: c.spec,
		}, 1, 20030)
		if err != nil {
			t.Fatalf("%s 建 HY2 失败: %v", c.name, err)
		}
		ib := firstInbound(doc)
		got, ok := ib["masquerade"]
		if c.want == nil {
			if ok {
				t.Errorf("%s 默认不该写 masquerade: %v", c.name, got)
			}
		} else {
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(c.want)
			if string(gotJSON) != string(wantJSON) {
				t.Errorf("%s masquerade 落盘 = %s，想要 %s", c.name, gotJSON, wantJSON)
			}
		}
		// 回显：describeNode 读回的规格与传入一致（关 = nil）。
		n := describeNode("hysteria2-1.json", doc)
		if c.spec == nil {
			if n.Masquerade != nil {
				t.Errorf("%s 回显应为未开启: %+v", c.name, n.Masquerade)
			}
		} else if n.Masquerade == nil || n.Masquerade.Type != c.spec.Type ||
			n.Masquerade.URL != c.spec.URL || n.Masquerade.Directory != c.spec.Directory ||
			n.Masquerade.RewriteHost != c.spec.RewriteHost ||
			n.Masquerade.StatusCode != c.spec.StatusCode || n.Masquerade.Content != c.spec.Content {
			t.Errorf("%s 回显不对: %+v", c.name, n.Masquerade)
		}
		v1711Check(t, "hy2-masq-"+c.name, ib)
	}

	// 非法值拒绝（与 sing-box 核心接受范围一致）。
	bad := []*masqueradeSpec{
		{URL: ""},
		{URL: "ftp://example.org"},
		{Type: "file"},
		{Type: "proxy", URL: "file:///var/www"},
		{Type: "string", StatusCode: 99},
		{Type: "bogus", URL: "https://example.org"},
	}
	for i, spec := range bad {
		if _, _, err := buildInboundDoc(nodeCreateSpec{
			Protocol: "hysteria2", Transport: "native", Security: "tls", Masquerade: spec,
		}, 1, 20030); err == nil {
			t.Errorf("非法 masquerade #%d (%+v) 应报错", i, spec)
		}
	}
}

func TestV1712MasqueradeOptionsEdit(t *testing.T) {
	lp, _ := setupPanel(t)

	// 存量节点：旧版写死的 https://bing.com（字符串形态）保留并回显为
	// Simple 已开启；保存其他参数（不传 masquerade）不擅自清掉。
	doc, user, err := buildInboundDoc(nodeCreateSpec{
		Protocol: "hysteria2", Transport: "native", Security: "tls",
		Masquerade: &masqueradeSpec{URL: "https://bing.com"},
	}, 1, 20031)
	if err != nil {
		t.Fatal(err)
	}
	n := describeNode("hysteria2-1.json", doc)
	v1711WriteNode(t, lp, "hysteria2-1.json", doc, buildNodeLinks(n, user, nil))
	out, err := setNodeOptions("hysteria2-1.json", nodeOptions{BBRProfile: v1711StrPtr("aggressive")})
	if err != nil {
		t.Fatal(err)
	}
	if out.Masquerade == nil || out.Masquerade.URL != "https://bing.com" {
		t.Errorf("存量 masquerade 被擅自清掉: %+v", out.Masquerade)
	}

	// 切到 proxy 对象形式。
	out, err = setNodeOptions("hysteria2-1.json", nodeOptions{
		Masquerade: json.RawMessage(`{"type":"proxy","url":"https://example.org","rewrite_host":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Masquerade == nil || out.Masquerade.Type != "proxy" || !out.Masquerade.RewriteHost {
		t.Errorf("切 proxy 后回显不对: %+v", out.Masquerade)
	}
	raw, err := readNodeDoc("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if m := obj(firstInbound(raw)["masquerade"]); m == nil || str(m["type"]) != "proxy" {
		t.Errorf("proxy 对象没落盘: %v", firstInbound(raw)["masquerade"])
	}

	// 旧字符串传法兼容（Simple）。
	out, err = setNodeOptions("hysteria2-1.json", nodeOptions{
		Masquerade: json.RawMessage(`"http://127.0.0.1:8080"`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Masquerade == nil || out.Masquerade.Type != "" || out.Masquerade.URL != "http://127.0.0.1:8080" {
		t.Errorf("旧字符串传法回显不对: %+v", out.Masquerade)
	}

	// 关掉开关（null）= 删字段。
	out, err = setNodeOptions("hysteria2-1.json", nodeOptions{Masquerade: json.RawMessage("null")})
	if err != nil {
		t.Fatal(err)
	}
	if out.Masquerade != nil {
		t.Errorf("关闭后回显应为未开启: %+v", out.Masquerade)
	}
	raw, err = readNodeDoc("hysteria2-1.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := firstInbound(raw)["masquerade"]; ok {
		t.Error("关闭后 masquerade 字段应删除")
	}

	// 非法形态报错且不落盘。
	if _, err := setNodeOptions("hysteria2-1.json", nodeOptions{
		Masquerade: json.RawMessage(`{"type":"bogus"}`),
	}); err == nil {
		t.Error("非法 masquerade 类型应报错")
	}
}
