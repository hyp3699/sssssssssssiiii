package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

// WebSettings 是落盘的可改配置：管理界面的监听端口，外加几个功能开关。
// 界面改完即时生效。访问口令与访问路径各有专门的文件（password / basepath），
// 不放这里，但都能在设置面板里改。
// 注意：面板只监听 127.0.0.1（见 panelListenHost），外面一律经 nginx HTTPS
// 反代进来；以前的 listen_addr 字段已被删掉——它声称能改监听地址，
// 实际从未生效（L1-2），留着只会误导人；旧 settings.json 里的
// listen_addr 读盘时会被忽略。
type WebSettings struct {
	// Port 是管理界面监听端口。
	Port int `json:"port"`
	// ResidentialOnly 决定挑节点时是否只用志愿者家宽，跳过 vpngate 自营机房。
	// 用指针是为了区分"没配过"和"明确关掉"：老版本升上来的配置文件里没有这个
	// 字段，nil 按默认的开启处理。
	ResidentialOnly *bool `json:"residential_only,omitempty"`
}

// residentialOnly 返回"只用家宽"是否开启。没配过时默认开：
// fanout 存在的意义就是把家宽扇成出口，机房 IP 对用户没价值。
func (s WebSettings) residentialOnly() bool {
	if s.ResidentialOnly == nil {
		return true
	}
	return *s.ResidentialOnly
}

// residentialOnly 是给业务代码用的简写，省掉每处都去取一遍设置。
func residentialOnly() bool { return getWebSettings().residentialOnly() }

// setResidentialOnly 改"只用家宽"开关并落盘。
func setResidentialOnly(v bool) error {
	webSettingsMu.Lock()
	webSettingsCur.ResidentialOnly = &v
	webSettingsMu.Unlock()
	return saveWebSettings()
}

var (
	webSettingsMu   sync.RWMutex
	webSettingsCur  WebSettings
	webSettingsPath string
)

func webSettingsFilePath(dir string) string { return filepath.Join(dir, "settings.json") }

// loadWebSettings 读盘并返回当前配置。
//
// portExplicit 表示用户在命令行显式给了 -web。界面上改过端口之后会落盘，
// 之前这里一律以盘上为准，导致再带 -web 启动会被静默忽略——用户敲了参数却
// 连不上，也没有任何提示。显式指定时以命令行为准并写回，让参数说话算话。
func loadWebSettings(dir string, defaultPort int, portExplicit bool) (WebSettings, error) {
	webSettingsPath = webSettingsFilePath(dir)

	s := WebSettings{Port: defaultPort}
	blob, err := os.ReadFile(webSettingsPath)
	switch {
	case os.IsNotExist(err):
		webSettingsMu.Lock()
		webSettingsCur = s
		webSettingsMu.Unlock()
		return s, saveWebSettings()
	case err != nil:
		return s, err
	}
	if err := json.Unmarshal(blob, &s); err != nil {
		return s, err
	}
	if s.Port == 0 {
		s.Port = defaultPort
	}
	changed := false
	if portExplicit && s.Port != defaultPort {
		s.Port = defaultPort
		changed = true
	}
	webSettingsMu.Lock()
	webSettingsCur = s
	webSettingsMu.Unlock()
	if changed {
		return s, saveWebSettings()
	}
	return s, nil
}

func getWebSettings() WebSettings {
	webSettingsMu.RLock()
	defer webSettingsMu.RUnlock()
	return webSettingsCur
}

// panelWebPort 返回面板 Web 端口（nginx -json 订阅反代目标）。
// 内存里没加载过设置时（子机独立模式没走 initPanelCore，
// getWebSettings().Port 恒为 0，曾把 127.0.0.1:0 写进用户 nginx
// 片段，整份 nginx 配置 test failed、订阅 502）回退读盘上的
// settings.json；还是取不到就报错，调用方中止，绝不写坏配置。
func panelWebPort() (int, error) {
	if port := getWebSettings().Port; validatePort(port) == nil {
		return port, nil
	}
	paths := []string{}
	if webSettingsPath != "" {
		paths = append(paths, webSettingsPath)
	}
	paths = append(paths, webSettingsFilePath(panelPaths().FanoutDir))
	for _, path := range paths {
		blob, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var ws WebSettings
		if json.Unmarshal(blob, &ws) == nil && validatePort(ws.Port) == nil {
			return ws.Port, nil
		}
	}
	return 0, fmt.Errorf("面板 Web 端口取不到（设置未加载且 settings.json 无有效端口），已中止写入 nginx 配置")
}

func saveWebSettings() error {
	webSettingsMu.RLock()
	blob, err := json.MarshalIndent(webSettingsCur, "", "  ")
	webSettingsMu.RUnlock()
	if err != nil {
		return err
	}
	tmp := webSettingsPath + ".tmp"
	if err := os.WriteFile(tmp, blob, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, webSettingsPath)
}

// validatePort 校验端口范围。
func validatePort(p int) error {
	if p < 1 || p > 65535 {
		return fmt.Errorf("端口必须在 1-65535 之间")
	}
	return nil
}

// listenAddrString 拼出 net.Listen 用的地址串。
// 面板只监听本机，外面一律经 nginx HTTPS 反代进来。
func (s WebSettings) listenAddrString() string {
	return net.JoinHostPort(panelListenHost, strconv.Itoa(s.Port))
}

const panelListenHost = "127.0.0.1"

// httpsOnly 拒绝明文 HTTP：只放行 TLS 直连、可信反代带
// X-Forwarded-Proto: https 转来的请求，以及脚本在本机带
// X-Fanout-Local 调的接口（由 auth 再校验令牌）。
// S3：X-Forwarded-Proto 只采信带 X-Fanout-Proxy 密钥的可信反代，
// 以前任何 loopback 请求带上这个头就放行，代理用户能直接绕过。
func httpsOnly(auth *Auth, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil || auth.isHTTPS(r) ||
			(r.Header.Get("X-Fanout-Local") != "" && fromLoopback(r)) {
			h.ServeHTTP(w, r)
			return
		}
		http.Error(w, "仅支持 HTTPS 访问", http.StatusForbidden)
	})
}
