package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// version 由构建时通过 -ldflags 注入。
var version = "dev"

func main() {
	applyRuntimeLimits()
	// fanout agent …：子机命令，见 agent.go
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		os.Exit(agentMain(os.Args[2:]))
	}
	// fanout passkey list|clear：本机清通行密钥（忘了口令、丢了设备时用），见 passkey.go
	if len(os.Args) > 1 && os.Args[1] == "passkey" {
		os.Exit(passkeyMain(os.Args[2:]))
	}
	var (
		webPort  = flag.Int("web", 8899, "Web 管理端口")
		maxSlots = flag.Int("max", 20, "最多同时运行的隧道数")
		workDir  = flag.String("dir", "/var/lib/fanout", "工作目录")
	)
	sbBin := flag.String("singbox-bin", "/etc/sing-box/sing-box", "sing-box 可执行文件")
	sbConf := flag.String("singbox-conf", "/etc/sing-box/conf", "sing-box 配置目录（sing-box run -C 加载的那个），fanout 只写其中的 fanout-*.json")
	sbService := flag.String("singbox-service", "sing-box", "sing-box 的 systemd/OpenRC 服务名；存在时用它 reload，填 none 则由 fanout 自己托管进程")
	publicIP := flag.String("ip", "", "母机公网 IPv4，用于分享链接/SOCKS5 地址；留空则自动探测")
	showVersion := flag.Bool("version", false, "显示版本后退出")
	// 内部参数：临时隧道单元起来后，由 systemd 的 ExecStartPost 调自己刷新链接。
	// 以前这活是 . sb.sh 里的 qt_refresh_url 干的，仓库里不再带那份外来脚本。
	refreshQuick := flag.String("refresh-quick", "", "内部参数：临时隧道启动后按日志里的域名刷新链接，值为 cf-quick-… 单元名")
	flag.Parse()

	if *publicIP == "" {
		*publicIP = os.Getenv("FANOUT_PUBLIC_IP")
	}

	if *showVersion {
		fmt.Println("fanout", version)
		return
	}

	// 这条路径由 systemd 在隧道刚起时调用，必须赶在抢工作目录锁之前处理：
	// 面板服务正拿着那把锁，带锁就会自锁死。
	if *refreshQuick != "" {
		os.Exit(quickRefreshUnit(*refreshQuick))
	}

	if os.Geteuid() != 0 {
		log.Fatal("需要 root 权限（要创建 netns 和改 iptables）")
	}
	if err := os.MkdirAll(*workDir, 0700); err != nil {
		log.Fatalf("创建工作目录失败: %v", err)
	}

	// 先记下母机的网络命名空间，后面所有子进程都从这里起。
	// 必须赶在建任何隧道之前，那之后线程就可能被带进隧道里了
	if err := initMainNetns(); err != nil {
		log.Fatal(err)
	}

	// 同一个工作目录只许跑一个实例：两份会共用 state.json 互相覆盖，隧道记录直接丢
	unlock, err := lockWorkDir(*workDir)
	if err != nil {
		log.Fatal(err)
	}
	defer unlock()
	// 上一个面板崩溃时留下的连接日志 journalctl 子进程（已过继给 1 号）收掉，
	// 不然每崩一次就多一个常驻进程。
	connLogKillOrphans()

	// 定下这台机器上属于本实例的 netns 名与网段。默认目录沿用老名字，
	// 换了目录就自动隔离，免得两个实例互相拆隧道（见 instance.go）
	if err := initInstance(*workDir); err != nil {
		log.Fatalf("初始化实例标识失败: %v", err)
	}
	if instTag != "" {
		log.Printf("非默认工作目录，本实例用 netns fo%s* 与网段 10.%d.x", instTag, instBase)
	}

	setPublicIPOverride(*publicIP)
	go hostPublicIP()       // 预热探测，别让首个请求阻塞
	go refreshRemarkEmoji() // 链接备注的国旗按服务器国家码刷新（查不到保持 🌐）
	if err := prepareHost(); err != nil {
		log.Fatal(err)
	}

	configureSingBox(*sbBin, *sbConf, *sbService)
	configurePanel(*workDir)
	// 连接日志旧格式迁移要赶在 HTTP 服务和后台对账之前：否则启动窗口里
	// 用户开启节点日志写入拒绝行会先生成 .deny.log，迁移看到它就跳过，
	// 旧拒绝行永远留在「连接」页。
	connLogSplitLegacy()
	if p, err := openPanel(); err != nil {
		log.Printf("sing-box 后端暂不可用（可在 Web 界面查看原因）: %v", err)
	} else {
		log.Printf("sing-box 后端: %s", p.Describe())
	}

	mgr := NewManager(*maxSlots, *workDir)
	coreManager = mgr

	// 面板自己的东西先就位：口令、访问路径、Web 设置都是毫秒级的本地写盘。
	// 拉节点列表、恢复隧道一律排到后面异步跑：VPN Gate 列表最长 60 秒超时，
	// 任何一步卡住都不该让用户看不到口令和访问地址。
	portExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "web" {
			portExplicit = true
		}
	})
	auth, webCfg, pwCreated, bpCreated, err := initPanelCore(*workDir, *webPort, portExplicit)
	if err != nil {
		log.Fatal(err)
	}
	if pwCreated {
		log.Printf("已生成访问口令，见 %s", filepath.Join(*workDir, "password"))
	}
	if bpCreated {
		log.Printf("已生成访问路径，见 %s", filepath.Join(*workDir, "basepath"))
	}

	mux := http.NewServeMux()
	registerCoreRoutes(mux, mgr)

	// 多 VPS：子机清单与转发（转发在登录/CSRF 检查之后，见 servers.go）
	store, err := newServerStore(*workDir)
	if err != nil {
		log.Fatal(err)
	}
	servers = store
	registerServerRoutes(mux, store)

	// 网页终端（本机开关在工作目录，见 term.go）与跨 VPS 用户（见 xusers.go）。
	// 包级变量全部在起后台 goroutine（心跳、同步）之前赋好，避免数据竞争。
	// 新装（口令刚生成）时本机终端默认关，在 VPS 页本机卡片上开。
	seedTermDefault(*workDir, pwCreated)
	termEnabledHere = func() bool { return termLocalOn(*workDir) }
	registerTermRoutes(mux, newTermHub(*workDir, auth, store))
	// SSH 客户端（v1.7.21）：加密保存的机器清单 + 全屏终端里连，见 ssh.go
	sshH, err := newSSHHub(*workDir, auth)
	if err != nil {
		log.Fatal(err)
	}
	registerSSHRoutes(mux, sshH)
	registerVendorRoutes(mux)
	xm, err := newXUserMgr(*workDir, store)
	if err != nil {
		log.Fatal(err)
	}
	xusers = xm
	store.onRemove = xm.forgetServer
	registerXUserRoutes(mux, xm)
	go store.heartbeat()
	go xm.loop()

	// 反向连接入口 /_fo/rev 在最外层：门签名 + 里层 mTLS 自带认证，不走登录 / HTTPS 检查
	// unlockGate：VPS / 终端 / SSH / 防火墙 / 设置这些敏感接口要先过 12 小时安全验证（unlock.go）
	srv := newWebServer(revEndpoint(store, httpsOnly(auth, StripBasePath(panelRegionGate(auth, auth.Wrap(unlockGate(auth, serverProxy(store, mux))))))))
	registerSettingsRoutes(mux, auth, srv)

	log.Printf("管理界面只监听 %s，经 nginx HTTPS 反代访问（路径 %s/）", webCfg.listenAddrString(), currentBasePath())
	log.Printf("SOCKS5 端口在 %d-%d 之间随机分配", randPortMin, randPortMax)

	// 偷自己伪装站要在启动之初立刻拉起，不能排在 RefreshNodes /
	// restoreState 这些耗时网络操作后面（否则面板更新重启后测速监听
	// 要等网络超时才回来，伪装站一直 502）。独立 goroutine 立刻执行。
	go ensureSelfStealRuntime()
	startUsageSampler() // 24h CPU/内存平均 + CPU 保护采样（每 5 分钟读 /proc）

	// 节点列表、上次的隧道、健康检查全部在后台跑。
	// Manager 的 Nodes/Tunnels 都带锁，restoreState 里读节点列表也走锁，
	// 所以网页在恢复期间照常能开、能列出已恢复的出口。
	go func() {
		// 只要本机装了 nginx 就默认开启 443 SNI 分流（站点挪回环后端，stream
		// 在 443 按 SNI 分流）；失败只记日志，不挡后面的启动流程。
		if nginxInstalled() {
			if err := ensureDefaultNginxSNI(); err != nil {
				log.Printf("默认 SNI 443 分流未就绪: %v", err)
			}
		}
		// 订阅域名和面板/别的站点同域同端口时，补上订阅片段的 include（否则订阅 404）
		if nginxInstalled() && ensureSubIncludes() {
			if err := nginxApply(); err != nil {
				log.Printf("订阅 include 生效失败: %v", err)
			}
		}
		// S3 启动迁移：面板反代配置补 X-Fanout-Proxy 密钥头，
		// 全部已有用户的订阅片段补 X-Fanout-Sub-Token 令牌头。
		if err := ensurePanelProxyKey(); err != nil {
			log.Printf("反代密钥头写入失败: %v", err)
		}
		ensureSubTokenHeaders()
		// v1.7.0 网页终端：面板反代要放行 WebSocket 升级
		if err := ensurePanelWebSocket(); err != nil {
			log.Printf("面板反代 WebSocket 配置写入失败: %v", err)
		}
		// nginx 真实 IP 还原（CF 段）+ nginx 层端口地区判定对账
		if err := ensureNginxRealIP(); err != nil {
			log.Printf("nginx 真实 IP 还原配置写入失败: %v", err)
		}
		migrateNginxPortLimits()
		if err := syncNginxProvince(); err != nil {
			log.Printf("nginx 端口地区判定对账失败: %v", err)
		}
		log.Printf("正在拉取节点列表...")
		if n, err := mgr.RefreshNodes(); err != nil {
			log.Printf("拉取失败（可在 Web 界面重试）: %v", err)
		} else {
			log.Printf("已获取 %d 个节点", n)
		}

		if n, err := mgr.restoreState(); err != nil {
			log.Printf("恢复上次状态失败: %v", err)
		} else if n > 0 {
			log.Printf("正在恢复上次的 %d 条隧道", n)
		}

		// 临时隧道守护：面板重启后把定时器与想跑（.want）的隧道接回来。
		// 手动停掉的没有 .want 标记，不会被复活。
		quickSyncWatchdog()
		startUserLimitLoop()
		startCertAutoRenewLoop()

		mgr.WatchHealth()
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		// 退出第一时间释放测速站端口（127.0.0.1:<SpeedPort>），别等
		// mgr.Shutdown()（最长 10 秒）——面板更新重启时新进程要马上
		// 重新监听同一个端口。
		stopSpeedtestServer()
		// 先停掉连接日志的两个后台读取器（journalctl / kmsg 子进程），
		// 别留到下次启动才收尸。
		connLogStopFollowers()
		log.Println("正在清理所有隧道...")
		// 清理有上限：停服务时如果正好在 systemctl reload sing-box，systemd 会让那个
		// reload 排在 fanout 停止之后，两边互等到 TimeoutStopSec 被 SIGKILL（更新时卡 30 秒）。
		go func() {
			time.Sleep(10 * time.Second)
			log.Println("清理超时，直接退出")
			unlock()
			os.Exit(0)
		}()
		mgr.Shutdown()
		closePanel()
		unlock() // os.Exit 会绕过 defer，这里手动放锁
		os.Exit(0)
	}()

	if err := srv.serve(); err != nil {
		log.Fatal(err)
	}
}

// registerCoreRoutes 挂上出口/分流/用户/面板扩展的全部接口。
// 单独成函数是为了让测试能把整套路由注册一遍：路径重名在 ServeMux 里是启动即 panic。
func registerCoreRoutes(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("/", handleIndex)
	// VPN Gate 节点列表。/api/nodes 已归网页面板的入站管理（admin_api.go），
	// 两边同名会让 ServeMux 注册时直接 panic、服务起不来。
	mux.HandleFunc("/api/vpngate/nodes", apiNodes(mgr))
	mux.HandleFunc("/api/tunnels", apiTunnels(mgr))
	mux.HandleFunc("/api/start", apiStart(mgr))
	mux.HandleFunc("/api/stop", apiStop(mgr))
	mux.HandleFunc("/api/swap", apiSwap(mgr))
	mux.HandleFunc("/api/cred", apiCred(mgr))
	mux.HandleFunc("/api/refresh", apiRefresh(mgr))
	mux.HandleFunc("/api/regions", apiRegions(mgr))
	mux.HandleFunc("/api/provision", apiProvision(mgr))
	mux.HandleFunc("/api/jobs", apiJobs(mgr))
	mux.HandleFunc("/api/jobs/dismiss", apiJobDismiss(mgr))
	mux.HandleFunc("/api/exits", apiExits(mgr))
	mux.HandleFunc("/api/exits/export", apiExitExport(mgr))
	mux.HandleFunc("/api/backend", apiBackendStatus)
	// 入站只读：fanout 不建、不改、不删入站，只列出配置目录里已有的
	mux.HandleFunc("/api/inbounds", apiInbounds)
	mux.HandleFunc("/api/inbounds/detail", apiInboundDetail)
	// 分流规则
	mux.HandleFunc("/api/rules", apiRules(mgr))
	mux.HandleFunc("/api/rules/save", apiRuleSave(mgr))
	mux.HandleFunc("/api/rules/delete", apiRuleDelete(mgr))
	mux.HandleFunc("/api/rules/move", apiRuleMove(mgr))
	mux.HandleFunc("/api/rules/enable", apiRuleEnable(mgr))
	// 用户限速 / 流量限制（与 sing-box-08.sh 共用数据）
	mux.HandleFunc("/api/users", apiUsers)
	mux.HandleFunc("/api/users/speed", apiUserSpeed)
	mux.HandleFunc("/api/users/traffic", apiUserTraffic)
	mux.HandleFunc("/api/users/limit", apiUserLimit)

	// sing-box JSON 订阅：Throne / sing-box 客户端走订阅导入 ShadowTLS 节点
	// （两条出站：SS detour → ShadowTLS）；鉴权在 auth.Wrap 里放行本机调用。
	mux.HandleFunc("/sub-json/", handleSubJSON)

	// WARP + VPN Gate 出口订阅：路径带随机令牌，handler 里验令牌，
	// auth.Wrap 对这个前缀放行（否则 Throne 更新订阅会被登录页挡）。
	mux.HandleFunc("/sub-warp/", handleVPNGateSub)

	// 心跳：主面板看本机、子机都用它
	mux.HandleFunc("/api/agent/info", handleAgentInfo)

	// 跨 VPS 用户：每台 VPS 上的那一半（主面板经 mTLS 调，见 xuser_agent.go）
	mux.HandleFunc("/api/xuser/nodes", handleXUserNodes)
	mux.HandleFunc("/api/xuser/apply", handleXUserApply)
	mux.HandleFunc("/api/xuser/status", handleXUserStatus)

	// 网页面板扩展：入站读写、订阅用户、Nginx、证书、Cloudflare、系统
	// （全部走同一个鉴权中间件，见 registerAdminAPI）
	registerAdminAPI(mux)
}

// registerSettingsRoutes 挂上设置与更新接口（依赖 auth 和 srv，所以在 srv 建好后注册）。
func registerSettingsRoutes(mux *http.ServeMux, auth *Auth, srv *webServer) {
	// 设置面板：改密码 / 改路径 / 改端口。
	mux.HandleFunc("/api/settings", apiSettings(auth, srv))
	mux.HandleFunc("/api/settings/totp", apiTOTP(auth))
	mux.HandleFunc("/api/settings/sessions", apiSessions(auth))
	mux.HandleFunc("/api/settings/passkeys", apiPasskeys(auth))
	mux.HandleFunc("/api/settings/passkeys/", apiPasskeys(auth))
	mux.HandleFunc("/api/settings/panel-region", apiPanelRegion(auth))
	mux.HandleFunc("/api/settings/province-overrides", apiProvinceOverrides(auth))
	// 「VPS / 设置」的 12 小时安全验证（本身不受解锁限制，否则没法解锁）
	registerUnlockRoutes(mux, auth)
	registerUpdateRoutes(mux)
}

// registerUpdateRoutes 更新接口：面板和子机（独立模式）都挂。
func registerUpdateRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/update/check", apiUpdateCheck)
	mux.HandleFunc("/api/update/apply", apiUpdateApply)
	mux.HandleFunc("/api/update/singbox/check", apiSingboxUpdateCheck)
	mux.HandleFunc("/api/update/singbox/apply", apiSingboxUpdateApply)
	mux.HandleFunc("/api/update/singbox/status", apiSingboxUpdateStatus)
	mux.HandleFunc("/api/update/nginx/check", apiNginxUpdateCheck)
	mux.HandleFunc("/api/update/nginx/apply", apiNginxUpdateApply)
	mux.HandleFunc("/api/update/nginx/status", apiNginxUpdateStatus)
	mux.HandleFunc("/api/update/cloudflared/check", apiCloudflaredUpdateCheck)
	mux.HandleFunc("/api/update/cloudflared/apply", apiCloudflaredUpdateApply)
	mux.HandleFunc("/api/update/cloudflared/status", apiCloudflaredUpdateStatus)
}

// initPanelCore 只做「面板自己能打开」所必需的三件事：访问口令、访问路径、Web 设置。
// 全部是本地文件读写，正常在毫秒级完成；网络相关的初始化一概不放在这里。
// 返回口令 / 路径是否为本进程新生成。
func initPanelCore(workDir string, webPort int, portExplicit bool) (*Auth, WebSettings, bool, bool, error) {
	auth, pwCreated, err := NewAuth(workDir)
	if err != nil {
		return nil, WebSettings{}, false, false, fmt.Errorf("初始化访问口令失败: %w", err)
	}
	bpCreated, err := initBasePath(workDir)
	if err != nil {
		return nil, WebSettings{}, pwCreated, false, fmt.Errorf("初始化访问路径失败: %w", err)
	}
	cfg, err := loadWebSettings(workDir, webPort, portExplicit)
	if err != nil {
		return nil, WebSettings{}, pwCreated, bpCreated, fmt.Errorf("加载 Web 设置失败: %w", err)
	}
	return auth, cfg, pwCreated, bpCreated, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func apiNodes(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodes, fetched := m.Nodes()
		total := len(nodes)
		// 默认跟挑节点的口径一致：开了"只用家宽"就不列机房节点。
		// 带 all=1 能看到完整列表，用来确认过滤掉了多少。
		if residentialOnly() && r.URL.Query().Get("all") != "1" {
			kept := make([]Node, 0, len(nodes))
			for _, n := range nodes {
				if n.Residential {
					kept = append(kept, n)
				}
			}
			nodes = kept
		}
		shown := len(nodes)
		if len(nodes) > 200 {
			nodes = nodes[:200]
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"nodes":            nodes,
			"fetched":          fetched,
			"total":            total,
			"available":        shown,
			"residential_only": residentialOnly(),
		})
	}
}

func apiTunnels(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, m.Tunnels())
	}
}

func apiStart(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		if host == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 host 参数"})
			return
		}
		nodes, _ := m.Nodes()
		for _, n := range nodes {
			if n.HostName == host {
				t, err := m.Start(n)
				if err != nil {
					writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, http.StatusOK, t)
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "节点不存在，可能列表已过期"})
	}
}

func apiStop(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slot, err := strconv.Atoi(r.URL.Query().Get("slot"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slot 参数无效"})
			return
		}
		if err := m.Stop(slot); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": "已停止"})
	}
}

func apiRefresh(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n, err := m.RefreshNodes()
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"count": n})
	}
}

// apiSwap 就地把一个出口换到别的节点，端口不变。
func apiSwap(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slot, err := strconv.Atoi(r.URL.Query().Get("slot"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slot 参数无效"})
			return
		}
		if err := m.Swap(slot); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": "正在换节点"})
	}
}

// apiRegions 给新建向导用：各地区还剩多少空闲节点。
func apiRegions(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, m.Regions())
	}
}

// apiCred 改一个出口的 SOCKS5 用户名口令。两个参数都留空表示随机重置。
func apiCred(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		slot, err := strconv.Atoi(q.Get("slot"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slot 参数无效"})
			return
		}
		cred, err := m.SetCred(slot, SocksCred{
			User: strings.TrimSpace(q.Get("user")),
			Pass: strings.TrimSpace(q.Get("pass")),
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"user": cred.User,
			"pass": cred.Pass,
		})
	}
}

// apiSettings 管理界面自身的设置：改密码 / 改路径 / 改端口。
// GET 返回当前值（不含明文口令）；POST 按传入的字段逐项应用，任一项失败即整体回报。
func apiSettings(auth *Auth, srv *webServer) http.HandlerFunc {
	type settingsReq struct {
		Username        *string `json:"username"`         // 非空则改用户名
		Password        *string `json:"password"`         // 非空则改口令
		BasePath        *string `json:"base_path"`        // 提供即改访问路径（空串=去掉前缀）
		Port            *int    `json:"port"`             // 提供即改监听端口
		ResidentialOnly *bool   `json:"residential_only"` // 提供即改"只用家宽"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var in settingsReq
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
				return
			}

			// 改用户名 / 口令：改完踢掉其他浏览器的会话，只留当前这个
			credChanged := false
			if in.Username != nil && strings.TrimSpace(*in.Username) != "" && strings.TrimSpace(*in.Username) != auth.Username() {
				if err := auth.SetUsername(*in.Username); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				credChanged = true
			}
			if in.Password != nil && *in.Password != "" {
				if err := auth.SetPassword(*in.Password); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				credChanged = true
			}
			if credChanged {
				auth.RevokeOthers(sessionFrom(r))
				recordOp("修改面板账号", auth.Username(), nil)
			}
			// 改访问路径
			if in.BasePath != nil {
				if _, err := setBasePath(*in.BasePath); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
			}
			// 改"只用家宽"。放在改端口之前：applyWebSettings 会整份覆盖设置，
			// 顺序颠倒会把这个开关写回旧值。
			if in.ResidentialOnly != nil {
				if err := setResidentialOnly(*in.ResidentialOnly); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
			}
			// 改端口 / 监听地址：合成一份新的 WebSettings 一起应用，避免绑两次
			if in.Port != nil {
				next := getWebSettings()
				next.Port = *in.Port
				if err := srv.applyWebSettings(next); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				if err := repointPanelNginx(next.Port); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
				// JSON 订阅的反代目标也跟着新端口走（v1.5.24）。
				if err := repointSubJSONProxies(next.Port); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
					return
				}
			}
		}

		cfg := getWebSettings()
		writeJSON(w, http.StatusOK, map[string]any{
			"base_path":        currentBasePath(),
			"port":             cfg.Port,
			"has_password":     true,
			"username":         auth.Username(),
			"totp":             auth.TOTPEnabled(),
			"sessions":         auth.SessionCount(),
			"residential_only": cfg.residentialOnly(),
			"version":          version,
		})
	}
}

// apiTOTP 两步验证：begin 生成密钥 → confirm 用验证码确认生效；disable 需要当前验证码。
func apiTOTP(auth *Auth) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusOK, map[string]any{"enabled": auth.TOTPEnabled()})
			return
		}
		var in struct {
			Action string `json:"action"`
			Code   string `json:"code"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
			return
		}
		switch in.Action {
		case "begin":
			secret, uri, err := auth.TOTPBegin("fanout")
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "uri": uri})
		case "confirm":
			if err := auth.TOTPConfirm(in.Code); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			auth.RevokeOthers(sessionFrom(r))
			recordOp("开启两步验证", auth.Username(), nil)
			writeJSON(w, http.StatusOK, map[string]any{"enabled": true})
		case "disable":
			// 关 2FA 也走登录节流（L1-4）：这个接口只剩"猜 6 位验证码"一道关，
			// 不限流就是无限猜。已登录会话才能调，节流按来源 IP 计。
			ip := auth.clientIP(r)
			if auth.blocked(ip) {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "失败次数过多，请 2 分钟后再试"})
				return
			}
			if err := auth.TOTPDisable(in.Code); err != nil {
				auth.recordFail(ip)
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			auth.clearFails(ip)
			recordOp("关闭两步验证", auth.Username(), nil)
			writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "未知操作"})
		}
	}
}

// apiSessions POST 踢掉除当前浏览器以外的所有登录。
func apiSessions(auth *Auth) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			auth.RevokeOthers(sessionFrom(r))
			recordOp("踢下线其他会话", auth.Username(), nil)
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": auth.SessionCount()})
	}
}

// apiUpdateCheck 问 GitHub 最新 release，回报当前/最新版本与更新内容。
func apiUpdateCheck(w http.ResponseWriter, r *http.Request) {
	st, err := checkUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// apiUpdateApply 下载最新版替换二进制并重启服务。成功后进程会被拉起成新版本。
func apiUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
		return
	}
	st, err := checkUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	if !st.HasUpdate {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarting": false, "message": "已经是最新版"})
		return
	}
	if err := applyUpdate(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	// 先把响应发回去，restartSelf 已排在延迟后触发
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarting": true, "latest": st.Latest})
}

// apiSingboxUpdateCheck 问 GitHub 最新 -xhttp-limiter Release，
// 回报当前/最新 sing-box 版本。
func apiSingboxUpdateCheck(w http.ResponseWriter, r *http.Request) {
	st, err := checkSingboxUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// apiSingboxUpdateApply 后台启动 sing-box 更新作业，立即返回；
// 前端轮询 /api/update/singbox/status 看阶段与结果。
func apiSingboxUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
		return
	}
	st, err := checkSingboxUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	// 同版本号也放行重装：-xhttp-limiter 同版本重打时版本号
	// 不变，旧构建只能靠重装同版本最新包换掉。
	if !st.HasUpdate && !st.Reinstall {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": false, "message": "已经是最新版"})
		return
	}
	if _, err := startUpdateJob("sing-box", st.Latest, applySingboxUpdate); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true, "latest": st.Latest})
}

// apiSingboxUpdateStatus 返回 sing-box 更新作业的当前阶段与结果。
func apiSingboxUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if j := updateJobStatus("sing-box"); j != nil {
		writeJSON(w, http.StatusOK, j)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"done": false, "stage": "没有进行中的更新"})
}

// apiNginxUpdateCheck 问 apt 里 nginx 的最新候选版本（nginx.org mainline 源，
// 与 sing-box-08.sh 的 nginx 更新同款），回报当前/最新版本。
func apiNginxUpdateCheck(w http.ResponseWriter, r *http.Request) {
	st, err := checkNginxUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// apiNginxUpdateApply 后台启动 nginx 更新作业，立即返回；
// 前端轮询 /api/update/nginx/status 看阶段与结果。
func apiNginxUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
		return
	}
	st, err := checkNginxUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	if !st.HasUpdate {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": false, "message": "已经是最新版"})
		return
	}
	if _, err := startUpdateJob("nginx", st.Latest, applyNginxUpdate); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true, "latest": st.Latest})
}

// apiNginxUpdateStatus 返回 nginx 更新作业的当前阶段与结果。
func apiNginxUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if j := updateJobStatus("nginx"); j != nil {
		writeJSON(w, http.StatusOK, j)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"done": false, "stage": "没有进行中的更新"})
}

// apiCloudflaredUpdateCheck 问 GitHub 最新 cloudflared Release，
// 回报当前/最新 cloudflared 版本。
func apiCloudflaredUpdateCheck(w http.ResponseWriter, r *http.Request) {
	st, err := checkCloudflaredUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// apiCloudflaredUpdateApply 后台启动 cloudflared 更新作业，立即返回；
// 前端轮询 /api/update/cloudflared/status 看阶段与结果。
func apiCloudflaredUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
		return
	}
	st, err := checkCloudflaredUpdate()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "检查更新失败: " + err.Error()})
		return
	}
	if !st.HasUpdate {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": false, "message": "已经是最新版"})
		return
	}
	if _, err := startUpdateJob("cloudflared", st.Latest, applyCloudflaredUpdate); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": true, "latest": st.Latest})
}

// apiCloudflaredUpdateStatus 返回 cloudflared 更新作业的当前阶段与结果。
func apiCloudflaredUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if j := updateJobStatus("cloudflared"); j != nil {
		writeJSON(w, http.StatusOK, j)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"done": false, "stage": "没有进行中的更新"})
}

// apiExits 返回主界面需要的一切：出口、现有入站和分流规则。
func apiExits(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, m.ExitsOf())
	}
}

// apiProvision 接收"开 N 个某地区的出口"这个意图，返回作业 id 供轮询。
// 只开出口，不建入站。
func apiProvision(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		count, err := strconv.Atoi(q.Get("count"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "count 参数无效"})
			return
		}
		job, err := m.Provision(ProvisionRequest{
			Region: q.Get("region"), Count: count,
			EveryRegion: q.Get("every") == "1",
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"job": job.ID()})
	}
}

func apiJobs(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, m.jobs.Views())
	}
}

func apiJobDismiss(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m.jobs.Dismiss(r.URL.Query().Get("id"))
		writeJSON(w, http.StatusOK, map[string]string{"ok": "已关闭"})
	}
}

// apiBackendStatus 报告 sing-box 后端的状态。
func apiBackendStatus(w http.ResponseWriter, r *http.Request) {
	p, err := openPanel()
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"reason":    err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"kind":      p.Kind(),
		"describe":  p.Describe(),
		"conf_dir":  singbox.ConfDir,
	})
}

// apiInbounds 列出配置目录里现有的入站（只读）。
func apiInbounds(w http.ResponseWriter, r *http.Request) {
	list, err := cachedInbounds()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// apiInboundDetail 返回某个入站的详情，含客户端与可直接复制的分享链接。
func apiInboundDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id 参数无效"})
		return
	}
	x, err := openPanel()
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	host := r.URL.Query().Get("host")
	if host == "" {
		host = publicHost(r)
	}
	detail, err := x.InboundDetail(id, host)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

// publicHost 决定分享链接里的连接地址。母机公网 IPv4 才是客户端真正能连上
// 的地址，所以优先用它；探测不到（比如纯内网）再退回访问 fanout 时用的主机名。
func publicHost(r *http.Request) string {
	if ip := hostPublicIP(); ip != "" {
		return ip
	}
	host := r.Host
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	if host == "" || host == "127.0.0.1" || host == "localhost" {
		return "<服务器IP>"
	}
	return host
}

// ---- 分流规则 ----

func requirePost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "用 POST"})
		return false
	}
	return true
}

// apiRules 列出有序的分流规则，带出口状态与是否生效。
func apiRules(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := m.ExitsOf()
		if v.Panel != "" && v.Backend == "" {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": v.Panel})
			return
		}
		writeJSON(w, http.StatusOK, v.Rules)
	}
}

// apiRuleSave 新建（id 为 0 或不传）或修改一条分流规则。请求体是 JSON：
//
//	{"id":0,"name":"奈飞","enabled":true,"users":["anytls-user1"],"exit":"<节点主机名>",
//	 "domains":"netflix.com\nfull:www.example.com","rule_sets":[{"source":"geosite:netflix"}],
//	 "local_rule_sets":["geosite-openai"],"all":false,"resolve_ip":false}
//
// exit（fanout 出口的节点主机名）和 outbound（配置目录里已有的出站 / 端点 tag，如 direct）二选一；
// local_rule_sets 是配置目录里已有的 route.rule_set tag，直接引用。
func apiRuleSave(m *Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		var in RuleInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误: " + err.Error()})
			return
		}
		p, err := openPanel()
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		rule, err := p.SaveRule(in, m.Tunnels())
		invalidateInbounds()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, rule)
	}
}

// ruleAction 把删除 / 移动 / 启停的公共部分收拢：校验 POST、解析 id 再调后端。
func ruleAction(m *Manager, what string, do func(p Panel, id int, r *http.Request, tunnels []*Tunnel) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requirePost(w, r) {
			return
		}
		id, err := strconv.Atoi(r.URL.Query().Get("id"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "id 参数无效"})
			return
		}
		p, err := openPanel()
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		err = do(p, id, r, m.Tunnels())
		invalidateInbounds()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": what})
	}
}

func apiRuleDelete(m *Manager) http.HandlerFunc {
	return ruleAction(m, "已删除", func(p Panel, id int, _ *http.Request, t []*Tunnel) error {
		return p.DeleteRule(id, t)
	})
}

// apiRuleMove 上移（dir=up）或下移（dir=down）一位。规则按顺序匹配，先命中先生效。
func apiRuleMove(m *Manager) http.HandlerFunc {
	return ruleAction(m, "已移动", func(p Panel, id int, r *http.Request, t []*Tunnel) error {
		switch r.URL.Query().Get("dir") {
		case "up":
			return p.MoveRule(id, -1, t)
		case "down":
			return p.MoveRule(id, 1, t)
		}
		return fmt.Errorf("dir 只能是 up 或 down")
	})
}

func apiRuleEnable(m *Manager) http.HandlerFunc {
	return ruleAction(m, "已更新", func(p Panel, id int, r *http.Request, t []*Tunnel) error {
		return p.EnableRule(id, r.URL.Query().Get("on") == "1", t)
	})
}
