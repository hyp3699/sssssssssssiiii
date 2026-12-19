package main

import (
	_ "embed"
	"net/http"
)

// 网页终端用的 xterm.js（含 fit 插件）嵌在二进制里，不走 CDN；只在打开终端时才加载。
// 来源与许可见 web/vendor/LICENSE-xterm。

//go:embed web/vendor/xterm.js
var xtermJS []byte

//go:embed web/vendor/addon-fit.js
var xtermFitJS []byte

//go:embed web/vendor/xterm.css
var xtermCSS []byte

// 链接弹窗的二维码（v1.7.15）：qrcode-generator，许可见 web/vendor/LICENSE-qrcode。
//
//go:embed web/vendor/qrcode.js
var qrcodeJS []byte

func registerVendorRoutes(mux *http.ServeMux) {
	serve := func(body []byte, ctype string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Cache-Control", "private, max-age=86400")
			_, _ = w.Write(body)
		}
	}
	mux.HandleFunc("/vendor/xterm.js", serve(xtermJS, "text/javascript; charset=utf-8"))
	mux.HandleFunc("/vendor/addon-fit.js", serve(xtermFitJS, "text/javascript; charset=utf-8"))
	mux.HandleFunc("/vendor/xterm.css", serve(xtermCSS, "text/css; charset=utf-8"))
	mux.HandleFunc("/vendor/qrcode.js", serve(qrcodeJS, "text/javascript; charset=utf-8"))
}
