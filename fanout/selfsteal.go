package main

// Reality「偷自己」伪装站（v1.7.38）。
//
// 原理：自己域名 DNS 直指服务器，nginx 真网站只听 127.0.0.1:8443，
// Reality 入站站 443、handshake 目标指 127.0.0.1:8443、SNI 填自己域名。
// 探测者暗号不对就被整条转给本机 nginx，看到真域名/真证书/真网站，
// 查 DNS 也确实指向这个 IP，每一项都对得上（不再借微软/苹果的脸）。
//
// 伪装站三选一（用户定的构成）：测速站 / File Browser 网盘 /
// Cloudreve 云盘（主脚本 aa.sh 里装的那个网盘）。只下载安装选中的
// 一个，根路径直接就是该服务；之后可在面板切换，旧网盘文件保留不删。
// 三个服务都只绑 127.0.0.1，经 nginx 反代对外；网盘鉴权默认开，
// 管理员密码面板生成并显示；测速端点限流防刷。
//
// 状态存 /etc/sing-box/selfsteal.json（0600，含网盘管理员密码），
// 数据在 /etc/sing-box/selfsteal/ 下（两网盘分目录，切换不删）。

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	selfStealSpeedtest   = "speedtest"
	selfStealFileBrowser = "filebrowser"
	selfStealCloudreve   = "cloudreve"

	selfStealNginxConf  = "fanout-selfsteal.conf"
	selfStealFBUnit     = "fanout-selfsteal-filebrowser"
	selfStealCRUnit     = "fanout-selfsteal-cloudreve"
	selfStealDefaultTLS = 8443 // nginx 伪装站回环端口（冲突时避让，状态里记实际值）
)

// selfStealDrive 是单个网盘的安装状态（切换服务时保留，文件不删）。
type selfStealDrive struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Port      int    `json:"port"`
	Admin     string `json:"admin"`
	Password  string `json:"password"`
}

// selfStealState 是偷自己伪装站的持久状态。
type selfStealState struct {
	Enabled   bool           `json:"enabled"`
	Domain    string         `json:"domain"`
	Service   string         `json:"service"` // speedtest / filebrowser / cloudreve
	NginxPort int            `json:"nginx_port"`
	SpeedPort int            `json:"speed_port"`
	FB        selfStealDrive `json:"filebrowser"`
	CR        selfStealDrive `json:"cloudreve"`

	// 443 共用方式：direct = Reality 直接听 443；sni = nginx stream
	// 按 SNI 分流（443 被 nginx 占时）。SNI 模式下 Reality 入站只听
	// 回环 RealityPort、原有 https 站点挪到回环 HTTPSPort，链接仍 443。
	Mode        string `json:"mode,omitempty"`
	RealityPort int    `json:"reality_port,omitempty"`
	HTTPSPort   int    `json:"https_port,omitempty"`
	// 443 上游一律带 PROXY protocol 头（真实客户端 IP）；伪装站
	// 收不了这个头，经 StripNginxPort 本机中转剥掉再转。Reality
	// 旧内核同理经 StripRealityPort 剥头；新内核入站自己收头
	// （proxy_protocol:true）stream 直指 RealityPort，这个端口
	// 只留作降级切回剥头时沿用（被占就换新的）。
	StripNginxPort   int                    `json:"strip_nginx_port,omitempty"`
	StripRealityPort int                    `json:"strip_reality_port,omitempty"`
	StreamInstalled  bool                   `json:"stream_installed,omitempty"`
	SNIBackups       []selfStealNginxBackup `json:"sni_backups,omitempty"`
}

var selfStealMu sync.Mutex

func selfStealDir() string {
	lp := panelPaths()
	if lp.SelfStealDir != "" {
		return lp.SelfStealDir
	}
	return filepath.Join(filepath.Dir(lp.ConfDir), "selfsteal")
}

func selfStealStatePath() string {
	lp := panelPaths()
	if lp.SelfStealFile != "" {
		return lp.SelfStealFile
	}
	return filepath.Join(filepath.Dir(lp.ConfDir), "selfsteal.json")
}

func loadSelfStealState() selfStealState {
	var st selfStealState
	blob, err := os.ReadFile(selfStealStatePath())
	if err == nil {
		_ = json.Unmarshal(blob, &st)
	}
	if st.NginxPort == 0 {
		st.NginxPort = selfStealDefaultTLS
	}
	return st
}

func saveSelfStealState(st selfStealState) error {
	blob, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(selfStealStatePath()), 0700); err != nil {
		return err
	}
	return writeFileAtomic(selfStealStatePath(), append(blob, '\n'), 0600)
}

// selfStealHandshakePort 给 buildInboundDoc 用：偷自己入站的 handshake
// 目标端口。状态里记了实际 nginx 回环端口就用它，没记用默认 8443。
func selfStealHandshakePort() int {
	st := loadSelfStealState()
	if st.NginxPort > 0 {
		return st.NginxPort
	}
	return selfStealDefaultTLS
}

func validSelfStealService(s string) bool {
	switch s {
	case selfStealSpeedtest, selfStealFileBrowser, selfStealCloudreve:
		return true
	}
	return false
}

func selfStealServiceLabel(s string) string {
	switch s {
	case selfStealSpeedtest:
		return "测速站"
	case selfStealFileBrowser:
		return "File Browser 网盘"
	case selfStealCloudreve:
		return "Cloudreve 云盘"
	}
	return s
}

// selfStealServicePort 返回当前选中服务在本机回环上的端口。
func (st selfStealState) servicePort() int {
	switch st.Service {
	case selfStealFileBrowser:
		return st.FB.Port
	case selfStealCloudreve:
		return st.CR.Port
	default:
		return st.SpeedPort
	}
}

// pickSelfStealPort 优先用 preferred，被占就让内核挑一个空闲的。
// already 是状态里已记的端口（服务已在跑时它必然被占，不能误判冲突）。
func pickSelfStealPort(preferred, already int) (int, error) {
	if already > 0 {
		return already, nil
	}
	if preferred > 0 && !portInUse(preferred, "tcp") {
		return preferred, nil
	}
	return pickFreePort("tcp")
}

// selfStealVerifySite 伪装站自检（单测可替换）：服务回环端口应答 +
// nginx 伪装站回环 HTTPS 真能反代到服务（状态码 <500）。开启/更新/
// 启动自愈/状态显示都走它，绝不只看进程在不在就报「运行中」。
var selfStealVerifySite = verifySelfStealSite

func verifySelfStealSite(st selfStealState, budget time.Duration) error {
	port := st.servicePort()
	if port <= 0 {
		return fmt.Errorf("伪装站服务端口没记上（%s）", st.Service)
	}
	if st.NginxPort <= 0 {
		return fmt.Errorf("伪装站 nginx 回环端口没记上")
	}
	half := budget / 2
	if half < time.Second {
		half = time.Second
	}
	if err := waitLoopbackHTTP(port, half); err != nil {
		return fmt.Errorf("伪装站服务（127.0.0.1:%d）不应答: %w", port, err)
	}
	// 经 nginx 伪装站站点回环 HTTPS 请求：SNI/Host 用自己域名，
	// 证书是域名证书（可能 Origin CA/自签），只验链路通不验链。
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 回环自检，只验 nginx→服务链路
		ServerName:         st.Domain,
	}}
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	deadline := time.Now().Add(half)
	var lastErr error
	for {
		req, err := http.NewRequest(http.MethodGet,
			fmt.Sprintf("https://127.0.0.1:%d/", st.NginxPort), nil)
		if err != nil {
			return err
		}
		req.Host = st.Domain
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
			lastErr = fmt.Errorf("nginx 伪装站返回 %d（上游服务没接上）", resp.StatusCode)
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("伪装站经 nginx（127.0.0.1:%d）打不开: %w", st.NginxPort, lastErr)
		}
		time.Sleep(400 * time.Millisecond)
	}
}

// selfStealDesiredPort 更新/自愈时重走 enable 用的对外端口：装了分流
// 就是 443；直连用现有偷自己节点的端口，别把非 443 节点误当 443。
func selfStealDesiredPort(st selfStealState) int {
	if !st.StreamInstalled {
		if nodes := scanSelfStealNodes(); len(nodes) > 0 && nodes[0].Port > 0 {
			return nodes[0].Port
		}
	}
	return 443
}

// ---- 启用 / 切换 / 关闭 ----

// enableSelfSteal 开启（或切换）偷自己伪装站：装选中的服务、写 nginx
// 站点、拉起服务。domain 必须已有域名证书。切换服务时旧网盘停掉但
// 文件与账号保留，之后切回来还能用。单独开伪装站按 443 节点准备：
// 443 空闲走直连，443 被 nginx 占走 SNI 分流，被别的程序占报错。
func enableSelfSteal(domain, service string) (selfStealState, error) {
	return enableSelfStealForPort(domain, service, 443)
}

// enableSelfStealForPort 同 enableSelfSteal，desiredPort 是节点对外端口。
// 填非 443 端口时不碰 443、不装分流（已有分流保持不动）；443 时按占用
// 情况决定直连还是 SNI 分流。
func enableSelfStealForPort(domain, service string, desiredPort int) (selfStealState, error) {
	domain = strings.TrimSpace(domain)
	service = strings.TrimSpace(service)
	if !validSelfStealService(service) {
		return selfStealState{}, fmt.Errorf("伪装站服务只能选测速站 / File Browser / Cloudreve")
	}
	if !validDomain(domain) {
		return selfStealState{}, fmt.Errorf("偷自己要用自己域名的证书，请先在「Nginx与证书」申请域名证书再选")
	}
	certPath, keyPath := certPathsFor(domain)
	if !pathExists(certPath) || !pathExists(keyPath) {
		return selfStealState{}, fmt.Errorf("没有找到 %s 的证书（%s），请先在「Nginx与证书」申请", domain, certPath)
	}
	if !nginxInstalled() {
		return selfStealState{}, fmt.Errorf("本机没有安装 nginx，偷自己伪装站需要 nginx")
	}
	if err := selfStealDNSCheck(domain); err != nil {
		return selfStealState{}, err
	}
	if desiredPort == 0 {
		desiredPort = 443
	}
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	st := loadSelfStealState()
	// 状态丢了但分流配置还在盘上：认回来，免得重复装/漏恢复。
	adoptSelfStealStreamState(&st)
	// nginx 回环端口：关掉再开也优先沿用上次记下的端口，别让老节点/分流
	// 对不上；8443 被别的占了就避让。
	if !st.Enabled {
		preferred := selfStealDefaultTLS
		if st.NginxPort > 0 {
			preferred = st.NginxPort
		}
		p, err := pickSelfStealPort(preferred, 0)
		if err != nil {
			return st, err
		}
		// 分流已在盘上且还有偷自己节点时端口不能换（节点握手 / stream
		// 无 SNI 路由指着它）；默认分流刚开启、还没有任何偷自己节点时可自由选。
		if !st.StreamInstalled || len(scanSelfStealNodes()) == 0 {
			st.NginxPort = p
		}
	}
	if st.StreamInstalled && st.Domain != "" && domain != st.Domain &&
		selfStealRoutedNode(st) != nil {
		return st, fmt.Errorf("SNI 分流正指向 %s 的偷自己节点，换域名会把路由改掉；请先删掉那个节点再换域名", st.Domain)
	}
	// 其余偷自己节点（直连模式或非 443 节点）同理：节点 SNI 就是旧域名、
	// 握手指向这个伪装站，换域名后证书/域名对不上，节点直接断连。
	if st.Enabled && st.Domain != "" && domain != st.Domain && len(scanSelfStealNodes()) > 0 {
		return st, fmt.Errorf("偷自己节点还在用 %s（SNI 与伪装站证书都是它），换域名会让节点断连；请先删掉这些节点或把它们切回普通 Reality 再换", st.Domain)
	}
	st.Domain = domain
	st.Service = service

	// 先定 443 共用方式并做 SNI 预检（模块/站点/备份计划），
	// 不行就早报错，别下载完网盘才发现 443 用不了。
	mode := selfStealModeDirect
	var sniPlan *selfStealSNIPlan
	if st.StreamInstalled {
		mode = selfStealModeSNI
		plan, err := prepareSelfStealSNI(&st)
		if err != nil {
			return st, err
		}
		sniPlan = plan
	} else if desiredPort == 443 {
		if selfStealRoutedNode(st) != nil {
			// 已有只听回环的偷自己入站（分流曾被撤/状态丢了）：装回分流。
			mode = selfStealModeSNI
			plan, err := prepareSelfStealSNI(&st)
			if err != nil {
				return st, err
			}
			sniPlan = plan
		} else {
			info, err := classifySelfSteal443(st)
			if err != nil {
				return st, err
			}
			switch info.Class {
			case selfSteal443Free, selfSteal443OwnNode:
				mode = selfStealModeDirect
			case selfSteal443Nginx:
				if len(info.Sites) == 0 {
					return st, fmt.Errorf("443 被 nginx 占用，但在面板能管的 nginx 配置里找不到 443 站点，没法安全挪站分流；请检查 nginx 配置，或建节点时填非 443 端口")
				}
				mode = selfStealModeSNI
				plan, err := prepareSelfStealSNI(&st)
				if err != nil {
					return st, err
				}
				sniPlan = plan
			default:
				return st, fmt.Errorf("443 已被 %s 占用，不能开偷自己 443 节点；请停掉它/改它的端口，或建节点时填非 443 端口（伪装效果打折）", info.Process)
			}
		}
	}
	if desiredPort == 443 {
		// 443 照常放行（直连是 Reality 听，分流是 nginx stream 听）。
		if err := allowPort(443, "tcp"); err != nil {
			return st, fmt.Errorf("放行 443 失败: %w", err)
		}
	}

	// 先装/拉起选中的服务（下载二进制可能要一会儿），再写 nginx 站点；
	// 服务没起来就不动 nginx，旧伪装站保持原样。
	var err error
	switch service {
	case selfStealSpeedtest:
		if st.SpeedPort == 0 {
			if st.SpeedPort, err = pickSelfStealPort(18081, 0); err != nil {
				return st, err
			}
		}
		if err = startSpeedtestServer(st.SpeedPort); err != nil {
			return st, fmt.Errorf("测速站起不来: %w", err)
		}
	case selfStealFileBrowser:
		if err = ensureFileBrowser(&st); err != nil {
			return st, err
		}
	case selfStealCloudreve:
		if err = ensureCloudreve(&st); err != nil {
			return st, err
		}
	}
	// 服务端口定了以后若与分流后端撞上（新装网盘挑端口时还不知道），
	// 重新做一遍分流计划避开它。
	if sniPlan != nil && (st.servicePort() == st.RealityPort || st.servicePort() == st.HTTPSPort) {
		if st.servicePort() == st.RealityPort && selfStealRoutedNode(st) == nil {
			st.RealityPort = 0
		}
		if st.servicePort() == st.HTTPSPort {
			st.HTTPSPort = 0
		}
		plan, err := prepareSelfStealSNI(&st)
		if err != nil {
			return st, err
		}
		sniPlan = plan
	}

	conf := buildSelfStealNginxConf(st, certPath, keyPath)
	lp := panelPaths()
	if err := os.MkdirAll(lp.NginxConfDir, 0755); err != nil {
		return st, err
	}
	changes := []nginxFileChange{{
		Path: filepath.Join(lp.NginxConfDir, selfStealNginxConf),
		Data: []byte(conf), Mode: 0644,
	}}
	if sniPlan != nil {
		changes = append(changes, sniPlan.Changes...)
	}
	tx, err := applyNginxChanges(changes)
	if err != nil {
		return st, fmt.Errorf("伪装站 nginx 配置没生效（已回滚）: %w", err)
	}
	// 自检兜底：新配置下伪装站必须真能打开（服务应答 + nginx 反代
	// 通），不过就回滚 nginx 到改前，绝不把站点改到打不开还报成功。
	// 旧服务此时还没停，回滚后旧伪装站保持原样。
	if err := selfStealVerifySite(st, 16*time.Second); err != nil {
		_ = tx.rollback()
		return st, fmt.Errorf("伪装站自检没过（nginx 配置已回滚）: %w", err)
	}

	// 切走的旧服务停掉省资源（文件保留）；测速监听同理。
	if service != selfStealSpeedtest {
		stopSpeedtestServer()
	}
	if service != selfStealFileBrowser && st.FB.Installed {
		_ = selfStealUnitAction(selfStealFBUnit, "stop")
	}
	if service != selfStealCloudreve && st.CR.Installed {
		_ = selfStealUnitAction(selfStealCRUnit, "stop")
	}

	st.Enabled = true
	st.Mode = mode
	if sniPlan != nil {
		st.StreamInstalled = true
		st.SNIBackups = sniPlan.Backups
	}
	if err := saveSelfStealState(st); err != nil {
		_ = tx.rollback()
		return st, err
	}
	if err := ensureNginxRealIP(); err != nil {
		log.Printf("nginx 真实 IP 还原配置写入失败: %v", err)
	}
	return st, nil
}

// rollbackSelfStealCreate 建偷自己节点失败时把伪装站恢复到建节点前：
// 原来没开就关掉（删站点/停服务，网盘文件保留；默认 SNI 分流保留）；
// 原来开着但被这次建节点切了域名/服务就切回去。
func rollbackSelfStealCreate(prior selfStealState) {
	if !prior.Enabled {
		_, _ = disableSelfSteal()
		return
	}
	cur := loadSelfStealState()
	if !cur.Enabled || cur.Domain != prior.Domain || cur.Service != prior.Service {
		port := 0
		if prior.StreamInstalled {
			port = 443
		}
		_, _ = enableSelfStealForPort(prior.Domain, prior.Service, port)
	}
	if !prior.StreamInstalled {
		_ = removeSelfStealStreamIfNoNodes()
	}
}

// disableSelfSteal 关伪装站：删 fanout-selfsteal.conf、停三服务。
// 443 SNI 分流保留继续运行（站点不再改回 listen 443），只把 stream map
// 恢复成纯默认分流（default → 原有 https 站点回环端口）。网盘文件与状态
// 保留，重新开启直接恢复。注意：已建的偷自己 Reality 入站关站后伪装
// 失效——界面上要提醒。
func disableSelfSteal() (selfStealState, error) {
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	st := loadSelfStealState()
	adoptSelfStealStreamState(&st)
	lp := panelPaths()
	changes := []nginxFileChange{{
		Path:   filepath.Join(lp.NginxConfDir, selfStealNginxConf),
		Remove: true,
	}}
	var plan *selfStealSNIPlan
	if st.StreamInstalled {
		// 保留 SNI 分流：只撤掉 map 里的伪装站/Reality 规则，恢复纯默认分流。
		switchOff := st
		switchOff.Enabled = false
		p, err := prepareNginxSNI(&switchOff, false, false)
		if err != nil {
			return st, err
		}
		plan = p
		st.HTTPSPort = switchOff.HTTPSPort
		changes = append(changes, p.Changes...)
	}
	tx, err := applyNginxChanges(changes)
	if err != nil {
		return st, fmt.Errorf("关闭伪装站失败（nginx 配置已回滚）: %w", err)
	}
	stopSpeedtestServer()
	if st.FB.Installed {
		_ = selfStealUnitAction(selfStealFBUnit, "stop")
	}
	if st.CR.Installed {
		_ = selfStealUnitAction(selfStealCRUnit, "stop")
	}
	st.Enabled = false
	st.Mode = ""
	if plan != nil {
		st.StreamInstalled = true
		st.SNIBackups = plan.Backups
	}
	if err := saveSelfStealState(st); err != nil {
		_ = tx.rollback()
		return st, err
	}
	return st, nil
}

// selfStealWaitHTTP 更新网盘二进制后等服务应答，单测可替换。
var selfStealWaitHTTP = waitLoopbackHTTP

// updateDriveBinary 把网盘二进制更新到官方最新版：已是最新不下载；
// 更新前备份旧二进制，装完重启单元等应答，起不来就恢复旧版再拉起。
// 网盘文件、账号、管理员密码都不碰。返回（新版本，是否真更新了）。
func updateDriveBinary(repo, member, bin, unit string, port int, curVer string, matchParts ...string) (string, bool, error) {
	rel, err := fetchRepoLatestRelease(repo)
	if err != nil {
		return curVer, false, fmt.Errorf("查 %s 最新版失败: %w", repo, err)
	}
	latest := strings.TrimSpace(rel.TagName)
	if latest != "" && latest == curVer && pathExists(bin) {
		return curVer, false, nil
	}
	bak := bin + ".bak"
	hadOld := pathExists(bin)
	if hadOld {
		blob, err := os.ReadFile(bin)
		if err != nil {
			return curVer, false, err
		}
		if err := writeFileAtomic(bak, blob, 0755); err != nil {
			return curVer, false, fmt.Errorf("备份旧版失败: %w", err)
		}
	}
	ver, err := installDriveBinaryRel(rel, repo, member, bin, matchParts...)
	if err != nil {
		return curVer, false, err // 下载/校验失败时旧二进制原样未动
	}
	restore := func(cause error) (string, bool, error) {
		if hadOld {
			_ = os.Rename(bak, bin)
			_ = selfStealUnitAction(unit, "restart")
		}
		return curVer, false, cause
	}
	if err := selfStealUnitAction(unit, "restart"); err != nil {
		return restore(fmt.Errorf("新版重启失败，已恢复旧版: %w", err))
	}
	if err := selfStealWaitHTTP(port, 30*time.Second); err != nil {
		return restore(fmt.Errorf("新版起不来，已恢复旧版: %w", err))
	}
	_ = os.Remove(bak)
	return ver, true, nil
}

// updateSelfSteal 「更新伪装站」：把当前伪装站刷到面板当前版本的
// 最新形态——网盘二进制查最新版更新（失败保留旧版并在摘要里说明，
// 不挡其余更新）、测速站重启监听、nginx 伪装站站点与 SNI 分流
// 配置按当前逻辑重写校验（走 enable 的事务备份+回滚）。网盘文件、
// 账号、管理员密码保留。返回给界面看的更新摘要。
func updateSelfSteal() (string, error) {
	st := loadSelfStealState()
	if !st.Enabled {
		return "", fmt.Errorf("伪装站还没开启，先建偷自己节点开启")
	}
	var parts []string
	switch st.Service {
	case selfStealFileBrowser, selfStealCloudreve:
		arch, err := selfStealArch()
		if err != nil {
			return "", err
		}
		var repo, member, bin, unit, curVer string
		var port int
		var matchParts []string
		if st.Service == selfStealFileBrowser {
			repo, member, unit, curVer, port = "filebrowser/filebrowser", "filebrowser", selfStealFBUnit, st.FB.Version, st.FB.Port
			bin, _, _, _ = fbPaths()
			matchParts = []string{"linux", arch, "filebrowser"}
		} else {
			repo, member, unit, curVer, port = "cloudreve/cloudreve", "cloudreve", selfStealCRUnit, st.CR.Version, st.CR.Port
			bin, _, _, _ = crPaths()
			matchParts = []string{"cloudreve", "linux", arch}
		}
		ver, updated, err := updateDriveBinary(repo, member, bin, unit, port, curVer, matchParts...)
		label := selfStealServiceLabel(st.Service)
		switch {
		case err != nil:
			parts = append(parts, label+"更新失败已保留旧版（"+err.Error()+"）")
		case updated:
			parts = append(parts, label+"已更新到 "+ver)
			selfStealMu.Lock()
			cur := loadSelfStealState()
			if st.Service == selfStealFileBrowser {
				cur.FB.Version = ver
			} else {
				cur.CR.Version = ver
			}
			_ = saveSelfStealState(cur)
			selfStealMu.Unlock()
		default:
			parts = append(parts, label+"已是最新版 "+ver)
		}
	case selfStealSpeedtest:
		// 不要先停测速监听再走 enable：enable 任一步失败（DNS 校验/
		// 证书/443 分类/nginx 事务）监听就一直停着，站点 502 打不开
		// 还没人恢复。端点与页面是面板内嵌的，面板更新重启时已刷新；
		// enable 里 startSpeedtestServer 会把没在跑的监听拉起来。
		parts = append(parts, "测速站已刷新")
	}
	if _, err := enableSelfStealForPort(st.Domain, st.Service, selfStealDesiredPort(st)); err != nil {
		// 更新失败也要保证站点还能打开：测速监听若没在跑就拉回来。
		if st.Service == selfStealSpeedtest && st.SpeedPort > 0 && !speedtestRunning() {
			_ = startSpeedtestServer(st.SpeedPort)
		}
		return "", fmt.Errorf("更新伪装站失败（nginx 配置已回滚）: %w", err)
	}
	parts = append(parts, "nginx 伪装站配置已重写")
	if st.StreamInstalled {
		parts = append(parts, "SNI 分流配置已重写校验")
	}
	return strings.Join(parts, "；"), nil
}

// removeSelfStealStreamIfNoNodes 被 SNI 路由的 443 节点没了以后刷新分流：
// 分流继续保留（不再撤回、站点不改回 443）。伪装站本身保持开启时，把
// 伪装站域名与无 SNI 规则转给伪装站站点本身；没开伪装站就恢复纯默认分流。
func removeSelfStealStreamIfNoNodes() error {
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	st := loadSelfStealState()
	adoptSelfStealStreamState(&st)
	if !st.StreamInstalled {
		return nil
	}
	if selfStealRoutedNode(st) != nil {
		return nil
	}
	withSelfSteal := st.Enabled && st.Domain != "" && st.NginxPort > 0
	plan, err := prepareNginxSNI(&st, withSelfSteal, false)
	if err != nil {
		return err
	}
	if len(plan.Changes) == 0 {
		return nil
	}
	tx, err := applyNginxChanges(plan.Changes)
	if err != nil {
		return fmt.Errorf("刷新 SNI 分流失败（nginx 配置已回滚）: %w", err)
	}
	if withSelfSteal {
		st.Mode = selfStealModeSNI
	} else {
		st.Mode = ""
	}
	st.SNIBackups = plan.Backups
	if err := saveSelfStealState(st); err != nil {
		_ = tx.rollback()
		return err
	}
	return nil
}

// buildSelfStealNginxConf 渲染伪装站 nginx 配置：只听回环 8443，
// 根路径反代到选中服务；80 跳 HTTPS（普通网站的样子）。
func buildSelfStealNginxConf(st selfStealState, certPath, keyPath string) string {
	// 「http2 on;」要 nginx ≥ 1.25.1，Debian 12 / Ubuntu 22.04 自带的
	// 1.22 / 1.18 不认，nginx -t 直接失败；老版本用 listen … http2。
	listenH2, h2On := " http2", ""
	if selfStealNginxHTTP2On() {
		listenH2, h2On = "", "\n    http2 on;"
	}
	// 订阅域名就是这个伪装站域名时，把用户订阅片段的 include 直接写进
	// HTTPS server 块（放在 location / 之前）。这样以后点「更新伪装站」
	// 重写本文件、或重新开启伪装站，订阅 include 都不会被冲掉。
	subInc := ""
	if host, _ := nginxSubDomain(); host != "" && strings.EqualFold(host, st.Domain) {
		if dir := panelPaths().NginxUserDir; dir != "" {
			subInc = "    include " + dir + "/*.conf;\n"
		}
	}
	return fmt.Sprintf(`# fanout Reality 偷自己伪装站（%s）：只听本机回环，
# Reality 入站把探测连接整条转到这里。不要改成对外监听，
# 否则同一网站会在两个端口出现，反而露馅。
server {
    listen 80;
    server_name %s;
    location / {
        return 301 https://$host$request_uri;
    }
}
server {
    listen 127.0.0.1:%d ssl%s;%s
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 0;
%s    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        # XFF 只传 nginx 自己看到的地址：$proxy_add_x_forwarded_for 会把
        # 客户端自带的 XFF 原样带上，测速端点采信它就能绕过并发桶。
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        # Expect: 100-continue 转给上游会让上传挂死（实测 1MB 上传
        # 15 秒无响应），在 nginx 这一层吃掉。
        proxy_set_header Expect "";
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_request_buffering off;
        # 响应不缓冲：测速下载攒包会失真/溢临时文件，网盘大文件
        # 下载同理流式直通。gzip 关掉防测速数据被压缩测出假速度。
        proxy_buffering off;
        proxy_cache off;
        gzip off;
    }
}
`, selfStealServiceLabel(st.Service), st.Domain, st.NginxPort, listenH2, h2On, st.Domain,
		certPath, keyPath, subInc, st.servicePort())
}

// selfStealNginxHTTP2On 本机 nginx 是否认「http2 on;」（≥ 1.25.1）。
// 读不到版本按老版本处理（listen … http2 新版也认，只多一条弃用警告）。
var selfStealNginxHTTP2On = func() bool {
	v, err := nginxCurrentVersion()
	if err != nil || v == "" {
		return false
	}
	return !nginxVersionLess(v, "1.25.1")
}

// selfStealDNSCheck 偷自己域名必须灰云直指本机：链接地址就是域名，
// 解析到别处（开了 CF 代理 / 指向另一台 VPS）时客户端连的根本不是这台。
// 解析失败（网络问题）不拦，NXDOMAIN 与指向别处才报错。单测替换。
var selfStealDNSCheck = checkSelfStealDNS

func checkSelfStealDNS(domain string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return fmt.Errorf("%s 还没解析，先把它灰云解析到本机", domain)
		}
		return nil
	}
	own := map[string]bool{}
	for _, ip := range localIPs() {
		own[ip] = true
	}
	if ip := hostPublicIP(); ip != "" {
		own[ip] = true
	}
	if ip := hostGlobalIPv6(); ip != "" {
		own[ip] = true
	}
	if len(own) == 0 {
		return nil
	}
	var got []string
	for _, a := range addrs {
		ip := a.IP.String()
		if own[ip] {
			return nil
		}
		got = append(got, ip)
	}
	if len(got) == 0 {
		return nil
	}
	return fmt.Errorf("%s 解析到 %s，不是本机；偷自己要灰云直指本机", domain, strings.Join(got, ","))
}

// selfStealCleanupIfNoNodes 偷自己节点删除或切回普通 Reality 后调用。
// 一个偷自己节点都没了：整个伪装站关掉（删站点、停服务，分流保留为
// 纯默认 map）。还有非 443 的偷自己节点、但被 SNI 路由的那个已经没了：
// 刷新 map，把它转回伪装站站点（不留指着空后端的死路由）。
func selfStealCleanupIfNoNodes() error {
	if len(scanSelfStealNodes()) > 0 {
		return removeSelfStealStreamIfNoNodes()
	}
	st := loadSelfStealState()
	if !st.Enabled && !st.StreamInstalled && !selfStealStreamPresent() {
		return nil
	}
	_, err := disableSelfSteal()
	return err
}

// migrateSelfStealStreamConf v1.7.39/40 写的分流配置用 ~^$ 匹配无 SNI，
// nginx 匹配不到空值，按 IP 扫 443 会看到原有 https 站点。启动时就地改成 ""。
func migrateSelfStealStreamConf() {
	selfStealMu.Lock()
	defer selfStealMu.Unlock()
	// 读盘与计算 next 必须在锁内完成：否则 ensureDefaultNginxSNI 可能在本函数
	// 读盘后、写回前写入新版 stream 配置（default map / HTTPSPort 等），随后本函数
	// 用旧内容算出的 next 覆盖掉新写入的配置。
	path := nginxStreamConfFile()
	blob, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(blob, []byte("~^$ 127.0.0.1:")) {
		return
	}
	next := bytes.Replace(blob, []byte("~^$ 127.0.0.1:"), []byte(`"" 127.0.0.1:`), 1)
	if _, err := applyNginxChanges([]nginxFileChange{{Path: path, Data: next, Mode: 0644}}); err != nil {
		log.Printf("偷自己分流配置升级失败: %v", err)
	}
}

// ---- 第三方二进制：官方 Release 下载 + SHA256 校验 ----

// fetchRepoLatestRelease 拉某仓库最新正式 Release 元数据（照 cloudflared 的模式）。
func fetchRepoLatestRelease(repo string) (*releaseInfo, error) {
	url := githubAPI + "/repos/" + repo + "/releases/latest"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "fanout-updater")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub 返回 HTTP %d", resp.StatusCode)
	}
	var rel releaseInfo
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// selfStealArch 资产名里的架构段。File Browser 新版资产是
// linux-amd64-filebrowser.tar.gz、老版 linuxamd64-…，两种都认（按
// 资产列表匹配，不拼死名字）；Cloudreve 是
// cloudreve_<版本>_linux_amd64.tar.gz（主脚本 aa.sh 同款）。
func selfStealArch() (string, error) {
	switch machineArch() {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("不支持的架构：%s（伪装站网盘只提供 amd64/arm64 包）", machineArch())
	}
}

// pickReleaseAsset 在资产列表里找同时含全部关键片段的 tar.gz。
func pickReleaseAsset(rel *releaseInfo, parts ...string) (releaseAsset, bool) {
	for _, a := range rel.Assets {
		name := strings.ToLower(a.Name)
		if !strings.HasSuffix(name, ".tar.gz") {
			continue
		}
		ok := true
		for _, p := range parts {
			if !strings.Contains(name, strings.ToLower(p)) {
				ok = false
				break
			}
		}
		if ok {
			return a, true
		}
	}
	return releaseAsset{}, false
}

// downloadVerifiedTarball 下载资产并校验 SHA256：Release 的
// checksums 资产与 API digest 有几个对几个，一个都没有就拒绝安装
// （照 cloudflared 更新的校验模式，不装来路不明的二进制）。
func downloadVerifiedTarball(rel *releaseInfo, asset releaseAsset, dst string) error {
	if err := downloadFile(asset.URL, dst); err != nil {
		return fmt.Errorf("下载 %s 失败: %w", asset.Name, err)
	}
	got, err := sha256File(dst)
	if err != nil {
		return err
	}
	checked := 0
	if digest := assetDigestSHA256(rel, asset.Name); digest != "" {
		checked++
		if got != digest {
			return fmt.Errorf("%s SHA256 对不上（API digest），包可能损坏，拒绝安装", asset.Name)
		}
	}
	// checksums 资产：名字含 checksum 的文本文件（checksums.txt /
	// filebrowser_<版本>_checksums.txt 都算）。
	for _, a := range rel.Assets {
		if !strings.Contains(strings.ToLower(a.Name), "checksum") {
			continue
		}
		sumsPath := dst + ".checksums"
		if err := downloadFile(a.URL, sumsPath); err != nil {
			return fmt.Errorf("下载校验和失败: %w", err)
		}
		want, err := sha256FromList(sumsPath, asset.Name)
		_ = os.Remove(sumsPath)
		if err != nil {
			continue // 列表里没这一项就看下一个校验源
		}
		checked++
		if !strings.EqualFold(want, got) {
			return fmt.Errorf("%s SHA256 对不上（checksums 列表），包可能损坏，拒绝安装", asset.Name)
		}
		break
	}
	if checked == 0 {
		return fmt.Errorf("Release 里找不到 %s 的 SHA256 校验和（checksums 与 API digest 都没有），拒绝安装", asset.Name)
	}
	return nil
}

// installDriveBinary 下载官方 Release、校验、解出二进制到 dst。
// matchParts 是资产名必须包含的片段。返回版本号（tag）。
func installDriveBinary(repo, member, dst string, matchParts ...string) (string, error) {
	rel, err := fetchRepoLatestRelease(repo)
	if err != nil {
		return "", fmt.Errorf("查 %s 最新版失败: %w", repo, err)
	}
	return installDriveBinaryRel(rel, repo, member, dst, matchParts...)
}

func installDriveBinaryRel(rel *releaseInfo, repo, member, dst string, matchParts ...string) (string, error) {
	asset, ok := pickReleaseAsset(rel, matchParts...)
	if !ok {
		return "", fmt.Errorf("%s 最新版里找不到适配本机的包（%s）", repo, strings.Join(matchParts, " "))
	}
	tmp, err := os.MkdirTemp("", "selfsteal-dl-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	tarball := filepath.Join(tmp, asset.Name)
	if err := downloadVerifiedTarball(rel, asset, tarball); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return "", err
	}
	staged := dst + ".new"
	if err := extractBinary(tarball, member, staged); err != nil {
		return "", err
	}
	if err := os.Chmod(staged, 0755); err != nil {
		return "", err
	}
	if err := os.Rename(staged, dst); err != nil {
		return "", err
	}
	return strings.TrimSpace(rel.TagName), nil
}

// ---- systemd 单元 ----

func selfStealUnitPath(unit string) string {
	return filepath.Join(panelPaths().QuickUnitDir, unit+".service")
}

// writeSelfStealUnit 写单元并 daemon-reload。没有 systemd 直接报错，
// 不静默装一个跑不起来的服务。
func writeSelfStealUnit(unit, content string) error {
	if !hasCmd("systemctl") {
		return fmt.Errorf("本机没有 systemd，伪装站网盘服务需要 systemd 托管")
	}
	if err := os.MkdirAll(panelPaths().QuickUnitDir, 0755); err != nil {
		return err
	}
	if err := writeFileAtomic(selfStealUnitPath(unit), []byte(content), 0644); err != nil {
		return err
	}
	_, _ = adminExec("systemctl", "daemon-reload")
	// 开机自启：VPS 重启后网盘也能自己起来。enable 失败不致命（有些
	// 环境 systemd 目录不同/无权限），记日志继续，别把写完的单元废掉。
	if out, err := adminExec("systemctl", "enable", unit); err != nil {
		log.Printf("启用 %s 开机自启失败（忽略）: %s", unit, trimOut(out))
	}
	return nil
}

func selfStealUnitAction(unit, action string) error {
	if !hasCmd("systemctl") {
		return fmt.Errorf("本机没有 systemd")
	}
	out, err := adminExec("systemctl", action, unit)
	if err != nil {
		return fmt.Errorf("%s %s 失败：%s", action, unit, trimOut(out))
	}
	return nil
}

func selfStealUnitActive(unit string) bool {
	if !hasCmd("systemctl") {
		return false
	}
	out, err := adminExec("systemctl", "is-active", unit)
	return err == nil && strings.TrimSpace(out) == "active"
}

// waitLoopbackHTTP 等本机服务端口能应答 HTTP（任意状态码都算起来了）。
func waitLoopbackHTTP(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second}
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err == nil {
			_ = resp.Body.Close()
			return nil
		}
		lastErr = err
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("等 127.0.0.1:%d 应答超时: %v", port, lastErr)
}

// ---- File Browser 网盘 ----
//
// 照主脚本 aa.sh 的装法（官方包、/usr/local 式布局、systemd 单元、
// admin 管理员），区别：只绑 127.0.0.1（脚本直装是 0.0.0.0:8080，
// 配域名后才改回环）、管理员密码面板随机生成（脚本写死
// admin12345678）、二进制走官方 Release + SHA256 校验（脚本是
// curl | bash 官方安装脚本）。

func fbPaths() (bin, db, root, logPath string) {
	base := filepath.Join(selfStealDir(), "filebrowser")
	return filepath.Join(base, "filebrowser"),
		filepath.Join(base, "filebrowser.db"),
		filepath.Join(base, "files"),
		filepath.Join(base, "filebrowser.log")
}

func fbUnitContent(st selfStealState) string {
	bin, db, root, logPath := fbPaths()
	return fmt.Sprintf(`[Unit]
Description=File Browser (fanout Reality self-steal site)
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=%s --database %s --address 127.0.0.1 --port %d --root %s --baseurl ""
StandardOutput=append:%s
StandardError=append:%s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, bin, db, st.FB.Port, root, logPath, logPath)
}

// ensureFileBrowser 装好并拉起 File Browser（已装就只确保在跑）。
func ensureFileBrowser(st *selfStealState) error {
	bin, db, root, _ := fbPaths()
	if st.FB.Port == 0 {
		p, err := pickSelfStealPort(8080, 0)
		if err != nil {
			return err
		}
		st.FB.Port = p
	}
	if err := os.MkdirAll(root, 0755); err != nil {
		return err
	}
	if !pathExists(bin) {
		arch, err := selfStealArch()
		if err != nil {
			return err
		}
		ver, err := installDriveBinary("filebrowser/filebrowser", "filebrowser", bin, "linux", arch, "filebrowser")
		if err != nil {
			return err
		}
		st.FB.Version = ver
	}
	if !pathExists(db) {
		if st.FB.Password == "" {
			st.FB.Password = randomAPIKey(20)
		}
		st.FB.Admin = "admin"
		steps := [][]string{
			{"config", "init", "--database", db},
			{"config", "set", "--database", db, "--address", "127.0.0.1",
				"--port", strconv.Itoa(st.FB.Port), "--root", root, "--baseurl", ""},
			{"users", "add", "admin", st.FB.Password, "--perm.admin", "--database", db},
		}
		for _, args := range steps {
			out, err := adminExec(bin, args...)
			if err != nil {
				return fmt.Errorf("File Browser 初始化失败（%s）：%s", strings.Join(args[:2], " "), trimOut(out))
			}
		}
	}
	if err := writeSelfStealUnit(selfStealFBUnit, fbUnitContent(*st)); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealFBUnit, "enable"); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealFBUnit, "restart"); err != nil {
		return err
	}
	if err := waitLoopbackHTTP(st.FB.Port, 20*time.Second); err != nil {
		return fmt.Errorf("File Browser 没起来: %w（看面板日志）", err)
	}
	st.FB.Installed = true
	if st.FB.Admin == "" {
		st.FB.Admin = "admin"
	}
	return nil
}

// setFileBrowserPassword 改管理员密码：停服务改 db 再拉起
// （File Browser 运行时 db 被锁，CLI 改不动）。
func setFileBrowserPassword(st *selfStealState, password string) error {
	if len(password) < 8 {
		return fmt.Errorf("密码至少 8 位")
	}
	bin, db, _, _ := fbPaths()
	wasActive := selfStealUnitActive(selfStealFBUnit)
	if wasActive {
		if err := selfStealUnitAction(selfStealFBUnit, "stop"); err != nil {
			return err
		}
	}
	out, err := adminExec(bin, "users", "update", "admin", "--password", password, "--database", db)
	if err != nil {
		if wasActive {
			_ = selfStealUnitAction(selfStealFBUnit, "start")
		}
		return fmt.Errorf("改 File Browser 密码失败：%s", trimOut(out))
	}
	st.FB.Password = password
	if wasActive {
		if err := selfStealUnitAction(selfStealFBUnit, "start"); err != nil {
			return err
		}
		return waitLoopbackHTTP(st.FB.Port, 20*time.Second)
	}
	return nil
}

// ---- Cloudreve 云盘 ----
//
// 主脚本 aa.sh 装的网盘就是它：cloudreve/cloudreve 官方 Release
// tar.gz、/usr/local/cloudreve 工作目录、systemd 单元、默认 5212、
// data/conf.ini 里改 Listen。面板照着接，区别：只绑 127.0.0.1、
// SHA256 校验、管理员账号面板在对外暴露前先注册好（Cloudreve
// 第一个注册的账号就是管理员，注册开着时谁先注册谁是管理员，
// 所以必须先在本机注册完再写 nginx 站点，注册完关公开注册）。

func crPaths() (bin, workDir, confIni, logPath string) {
	workDir = filepath.Join(selfStealDir(), "cloudreve")
	return filepath.Join(workDir, "cloudreve"), workDir,
		filepath.Join(workDir, "data", "conf.ini"),
		filepath.Join(workDir, "cloudreve.log")
}

// crUnitContent closeRegister 为真时带 CR_SETTING_register_enabled=0
// 关公开注册（管理员注册完之后才加，之前加了自己也注册不了）。
func crUnitContent(st selfStealState, closeRegister bool) string {
	bin, workDir, _, logPath := crPaths()
	env := fmt.Sprintf("Environment=CR_SETTING_DEFAULT_siteURL=https://%s\n", st.Domain)
	if closeRegister {
		env += "Environment=CR_SETTING_register_enabled=0\n"
	}
	return fmt.Sprintf(`[Unit]
Description=Cloudreve (fanout Reality self-steal site)
After=network.target
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=%s
%sExecStart=%s
StandardOutput=append:%s
StandardError=append:%s
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, workDir, env, bin, logPath, logPath)
}

// patchCloudreveConf 把 conf.ini 的 Listen 改到回环端口、加 ProxyHeader
// （反代后日志里记真实 IP）。文件不存在就先写一份最小的，Cloudreve
// 首启会补齐其余项。
func patchCloudreveConf(confIni string, port int) error {
	blob, _ := os.ReadFile(confIni)
	lines := strings.Split(string(blob), "\n")
	listen := fmt.Sprintf("Listen = 127.0.0.1:%d", port)
	foundListen, foundProxy := false, false
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "Listen") && strings.Contains(t, "=") {
			lines[i] = listen
			foundListen = true
		}
		if strings.HasPrefix(t, "ProxyHeader") {
			foundProxy = true
		}
	}
	out := strings.Join(lines, "\n")
	if !foundListen || !foundProxy {
		extra := "\n[System]\n"
		if !foundListen {
			extra += listen + "\n"
		}
		if !foundProxy {
			extra += "ProxyHeader = X-Forwarded-For\n"
		}
		out = strings.TrimRight(out, "\n") + "\n" + extra
	}
	if err := os.MkdirAll(filepath.Dir(confIni), 0755); err != nil {
		return err
	}
	return writeFileAtomic(confIni, []byte(out), 0644)
}

// cloudreveAPI 调本机 Cloudreve API（HTTP 200 + JSON code，0 是成功）。
func cloudreveAPI(port int, method, path, token string, body any) (map[string]any, error) {
	var rdr io.Reader
	if body != nil {
		blob, _ := json.Marshal(body)
		rdr = bytes.NewReader(blob)
	}
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("Cloudreve API 返回看不懂（HTTP %d）", resp.StatusCode)
	}
	if code, _ := out["code"].(float64); code != 0 {
		msg, _ := out["msg"].(string)
		if msg == "" {
			msg, _ = out["message"].(string)
		}
		return out, fmt.Errorf("Cloudreve API 错误 code=%v %s", out["code"], msg)
	}
	return out, nil
}

func cloudreveLogin(port int, email, password string) (string, error) {
	out, err := cloudreveAPI(port, http.MethodPost, "/api/v4/session/token", "",
		map[string]any{"email": email, "password": password})
	if err != nil {
		return "", err
	}
	data, _ := out["data"].(map[string]any)
	token, _ := data["token"].(map[string]any)
	access, _ := token["access_token"].(string)
	if access == "" {
		return "", fmt.Errorf("Cloudreve 登录没拿到 token")
	}
	return access, nil
}

// ensureCloudreve 装好并拉起 Cloudreve，管理员账号确保已注册。
func ensureCloudreve(st *selfStealState) error {
	bin, workDir, confIni, _ := crPaths()
	if st.CR.Port == 0 {
		p, err := pickSelfStealPort(5212, 0)
		if err != nil {
			return err
		}
		st.CR.Port = p
	}
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return err
	}
	if !pathExists(bin) {
		arch, err := selfStealArch()
		if err != nil {
			return err
		}
		ver, err := installDriveBinary("cloudreve/cloudreve", "cloudreve", bin, "linux", arch)
		if err != nil {
			return err
		}
		st.CR.Version = ver
	}
	if err := patchCloudreveConf(confIni, st.CR.Port); err != nil {
		return err
	}
	needRegister := st.CR.Password == ""
	if needRegister {
		st.CR.Admin = "admin@cloudreve.org"
		st.CR.Password = randomAPIKey(20)
	}
	// 第一阶段：不关注册地拉起（已注册过则直接带关注册拉起）。
	if err := writeSelfStealUnit(selfStealCRUnit, crUnitContent(*st, !needRegister)); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealCRUnit, "enable"); err != nil {
		return err
	}
	if err := selfStealUnitAction(selfStealCRUnit, "restart"); err != nil {
		return err
	}
	if err := waitLoopbackHTTP(st.CR.Port, 30*time.Second); err != nil {
		return fmt.Errorf("Cloudreve 没起来: %w（看面板日志）", err)
	}
	if needRegister {
		// 第一个注册的账号就是管理员。必须在 nginx 站点写出去之前
		// 注册完，否则外人抢先注册就拿走管理员。
		if _, err := cloudreveAPI(st.CR.Port, http.MethodPost, "/api/v4/user", "",
			map[string]any{"email": st.CR.Admin, "password": st.CR.Password}); err != nil {
			st.CR.Password = ""
			return fmt.Errorf("注册 Cloudreve 管理员失败: %w", err)
		}
		if _, err := cloudreveLogin(st.CR.Port, st.CR.Admin, st.CR.Password); err != nil {
			return fmt.Errorf("Cloudreve 管理员已注册但登录验证失败: %w", err)
		}
		// 注册完关公开注册再重启生效。
		if err := writeSelfStealUnit(selfStealCRUnit, crUnitContent(*st, true)); err != nil {
			return err
		}
		if err := selfStealUnitAction(selfStealCRUnit, "restart"); err != nil {
			return err
		}
		if err := waitLoopbackHTTP(st.CR.Port, 30*time.Second); err != nil {
			return fmt.Errorf("Cloudreve 关注册重启后没起来: %w", err)
		}
	}
	st.CR.Installed = true
	if st.CR.Admin == "" {
		st.CR.Admin = "admin@cloudreve.org"
	}
	return nil
}

// setCloudrevePassword 用当前密码登录后走 API 改密码。
func setCloudrevePassword(st *selfStealState, password string) error {
	if len(password) < 8 {
		return fmt.Errorf("密码至少 8 位")
	}
	token, err := cloudreveLogin(st.CR.Port, st.CR.Admin, st.CR.Password)
	if err != nil {
		return fmt.Errorf("Cloudreve 当前密码登录失败（可能已在 Cloudreve 里改过）：%w", err)
	}
	if _, err := cloudreveAPI(st.CR.Port, http.MethodPatch, "/api/v4/user/setting", token,
		map[string]any{"current_password": st.CR.Password, "new_password": password}); err != nil {
		return fmt.Errorf("改 Cloudreve 密码失败: %w", err)
	}
	st.CR.Password = password
	return nil
}

// ---- 测速站（面板原生，LibreSpeed 式端点） ----
//
// 不下第三方二进制：fanout 进程自己在回环端口起一个小 HTTP 服务，
// nginx 反代。下载/上传端点天然大流量；限流防被刷流量。注意链路
// 经 Reality 转发，端点看到的来源恒为回环，所有访客共用一个并发
// 桶，单 IP 上限要给足（一次测速 4 路下载/3 路上传并发），否则
// 正常测速会被自己限流打成 429。单请求 ≤200MB 不变。

const (
	speedMaxBytes   = 200 << 20
	speedPerIPConc  = 16
	speedGlobalConc = 64
	speedChunk      = 64 << 10
)

var (
	speedMu     sync.Mutex
	speedSrv    *http.Server
	speedPortOn int
	speedConcMu sync.Mutex
	speedConc   = map[string]int{}
	speedTotal  int
)

// speedAcquire 占一个测速并发名额，超限返回 false。
func speedAcquire(ip string) bool {
	speedConcMu.Lock()
	defer speedConcMu.Unlock()
	if speedTotal >= speedGlobalConc || speedConc[ip] >= speedPerIPConc {
		return false
	}
	speedConc[ip]++
	speedTotal++
	return true
}

func speedRelease(ip string) {
	speedConcMu.Lock()
	defer speedConcMu.Unlock()
	if speedConc[ip] > 0 {
		speedConc[ip]--
	}
	if speedTotal > 0 {
		speedTotal--
	}
}

// speedClientIP 取访客 IP：只采信本机 nginx 传的 X-Real-IP /
// X-Forwarded-For（来源是回环才认），非本机来源伪造头不采信、按连接
// 地址算。X-Real-IP 是 nginx 自己用 $remote_addr 写的，优先用它；
// XFF 只在没有 X-Real-IP 时当兜底（nginx 也只写 $remote_addr，不再
// 拼客户端自带的值，伪造 XFF 绕不过并发桶）。注意偷自己链路经 Reality
// 转发时 nginx 看到的来源恒为 127.0.0.1，真实访客 IP 在 Reality 那一跳
// 就丢了（sing-box 1.6 起移除了入站 PROXY protocol，传不过来），所以
// 这里通常拿到回环；测速页拿不到真实 IP 时再走页面端查询兜底，绝不
// 显示 127.0.0.1。
func speedClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if v := strings.TrimSpace(r.Header.Get("X-Real-IP")); v != "" && net.ParseIP(v) != nil {
			return v
		}
		for _, h := range []string{"X-Forwarded-For"} {
			v := strings.TrimSpace(strings.Split(r.Header.Get(h), ",")[0])
			if v != "" && net.ParseIP(v) != nil {
				return v
			}
		}
	}
	return host
}

func speedtestMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, speedtestPage)
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, "pong")
	})
	mux.HandleFunc("/ip", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		blob, _ := json.Marshal(map[string]string{"ip": speedClientIP(r)})
		_, _ = w.Write(blob)
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		ip := speedClientIP(r)
		if !speedAcquire(ip) {
			http.Error(w, "too many concurrent speedtests", http.StatusTooManyRequests)
			return
		}
		defer speedRelease(ip)
		n := int64(50 << 20)
		if v, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64); err == nil && v > 0 {
			n = v
		}
		if n > speedMaxBytes {
			n = speedMaxBytes
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		chunk := make([]byte, speedChunk)
		for i := range chunk {
			chunk[i] = byte(i * 31)
		}
		flusher, _ := w.(http.Flusher)
		for sent := int64(0); sent < n; {
			m := int64(len(chunk))
			if rem := n - sent; rem < m {
				m = rem
			}
			if _, err := w.Write(chunk[:m]); err != nil {
				return
			}
			sent += m
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		ip := speedClientIP(r)
		if !speedAcquire(ip) {
			http.Error(w, "too many concurrent speedtests", http.StatusTooManyRequests)
			return
		}
		defer speedRelease(ip)
		got, _ := io.Copy(io.Discard, io.LimitReader(r.Body, speedMaxBytes))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "%d", got)
	})
	return mux
}

func startSpeedtestServer(port int) error {
	speedMu.Lock()
	defer speedMu.Unlock()
	if speedSrv != nil && speedPortOn == port {
		return nil
	}
	if speedSrv != nil {
		_ = speedSrv.Close()
		speedSrv = nil
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: speedtestMux(), ReadHeaderTimeout: 10 * time.Second}
	speedSrv = srv
	speedPortOn = port
	go func() {
		_ = srv.Serve(ln)
		// Serve 意外退出（监听被关/出错）不能留下僵尸 speedSrv != nil，
		// 否则 speedtestRunning() 和后续 start 都当它还在跑。
		speedMu.Lock()
		if speedSrv == srv {
			speedSrv = nil
			speedPortOn = 0
		}
		speedMu.Unlock()
	}()
	return nil
}

// 测速站监听重试参数：旧进程退出收尾、TIME_WAIT 或新老进程交接的
// 空档里端口可能短暂被占，稍等重试即可拉起来。
var (
	speedtestRetryAttempts = 10
	speedtestRetryInterval = 400 * time.Millisecond
)

// speedtestListenRetryable 判断监听失败是不是端口占用这类临时错误。
func speedtestListenRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "address already in use")
}

// startSpeedtestServerRetry 拉起测速监听；端口被临时占用时短暂重试。
func startSpeedtestServerRetry(port int) error {
	var err error
	for i := 0; i < speedtestRetryAttempts; i++ {
		if err = startSpeedtestServer(port); err == nil {
			return nil
		}
		if !speedtestListenRetryable(err) || i == speedtestRetryAttempts-1 {
			return err
		}
		time.Sleep(speedtestRetryInterval)
	}
	return err
}

func stopSpeedtestServer() {
	speedMu.Lock()
	defer speedMu.Unlock()
	if speedSrv != nil {
		_ = speedSrv.Close()
		speedSrv = nil
		speedPortOn = 0
	}
}

func speedtestRunning() bool {
	speedMu.Lock()
	defer speedMu.Unlock()
	return speedSrv != nil
}

// ensureSelfStealRuntime 面板启动时把伪装站接回来并自检自愈：测速
// 监听是面板进程自己起的先拉起（网盘是 systemd 单元）；然后回环探测
// 伪装站真能打开，打不开就重走一遍 enable（重写 nginx 站点/分流
// 配置、拉起服务、自检），修不好只记日志，不要求用户删节点重建。
func ensureSelfStealRuntime() {
	migrateSelfStealStreamConf()
	st := loadSelfStealState()
	if !st.Enabled {
		return
	}
	if st.Service == selfStealSpeedtest && st.SpeedPort > 0 {
		if err := startSpeedtestServerRetry(st.SpeedPort); err != nil {
			log.Printf("偷自己测速站监听失败: %v", err)
		}
	}
	// 网盘由 systemd 托管：面板更新/重启后单元可能没在跑（旧版本装过
	// 的单元也没开过开机自启），先主动 systemctl start 拉起，再做站点
	// 自检与兜底修复，保证不用手动去服务器上拉服务。
	if st.Service == selfStealFileBrowser || st.Service == selfStealCloudreve {
		unit := selfStealFBUnit
		if st.Service == selfStealCloudreve {
			unit = selfStealCRUnit
		}
		if !selfStealUnitActive(unit) {
			if err := selfStealUnitAction(unit, "start"); err != nil {
				log.Printf("偷自己伪装站主动拉起 %s 失败: %v", unit, err)
			}
		}
	}
	if err := selfStealVerifySite(st, 6*time.Second); err == nil {
		return
	} else {
		log.Printf("偷自己伪装站自检没过（%v），尝试自动修复", err)
	}
	// 修复前再确认状态没被用户刚关掉/切换，别把关掉的站又开回来。
	cur := loadSelfStealState()
	if !cur.Enabled || cur.Domain != st.Domain || cur.Service != st.Service {
		return
	}
	if _, err := enableSelfStealForPort(cur.Domain, cur.Service, selfStealDesiredPort(cur)); err != nil {
		log.Printf("偷自己伪装站自动修复失败: %v", err)
		return
	}
	log.Printf("偷自己伪装站已自动修复（%s / %s）", cur.Domain, selfStealServiceLabel(cur.Service))
}

const speedtestPage = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>网络测速</title>
<style>
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#0b0f14;color:#e6edf3;margin:0;padding:20px 14px 40px}
.card{max-width:620px;margin:26px auto;background:#121922;border:1px solid #223041;border-radius:16px;padding:30px 26px 26px;text-align:center;box-shadow:0 12px 40px rgba(0,0,0,.45)}
h1{font-size:22px;margin:0;letter-spacing:2px}
.sub{color:#8b98a5;font-size:13px;margin:6px 0 4px}
.gauge{position:relative;width:280px;max-width:80vw;margin:14px auto 0}
.gauge svg{width:100%;display:block}
.big{font-size:54px;font-weight:700;line-height:1.05;font-variant-numeric:tabular-nums}
.unit{color:#8b98a5;font-size:15px}
.phase{color:#58a6ff;font-size:14px;min-height:20px;margin-top:2px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:20px 0 6px}
.cell{background:#0b0f14;border:1px solid #223041;border-radius:10px;padding:12px 4px}
.cell .k{color:#8b98a5;font-size:12px}
.cell .v{font-size:20px;font-weight:600;margin-top:5px;font-variant-numeric:tabular-nums}
.cell .u{color:#8b98a5;font-size:11px}
.cell.on{border-color:#1f6feb}
.ip{color:#8b98a5;font-size:13px;margin:14px 0 2px;min-height:18px;word-break:break-all}
.ip b{color:#e6edf3;font-weight:600}
.err{color:#f85149;font-size:13px;min-height:18px;margin-top:6px}
button{background:#1f6feb;color:#fff;border:0;border-radius:999px;padding:14px 52px;font-size:17px;cursor:pointer;margin-top:14px}
button:disabled{opacity:.45;cursor:default}
@media(max-width:480px){.grid{grid-template-columns:1fr 1fr}.big{font-size:44px}}
</style></head><body>
<div class="card">
<h1>网络测速</h1>
<div class="sub">下载 · 上传 · 延迟 · 抖动</div>
<div class="gauge">
<svg viewBox="0 0 200 112">
<path d="M14 104 A88 88 0 0 1 186 104" fill="none" stroke="#223041" stroke-width="13" stroke-linecap="round"/>
<path id="arc" d="M14 104 A88 88 0 0 1 186 104" fill="none" stroke="#1f6feb" stroke-width="13" stroke-linecap="round" stroke-dasharray="277" stroke-dashoffset="277"/>
</svg>
<div class="big"><span id="main">—</span></div>
<div class="unit">Mbps</div>
<div class="phase" id="phase">点击开始测速</div>
</div>
<div class="grid">
<div class="cell" id="cPing"><div class="k">延迟</div><div class="v"><span id="ping">—</span> <span class="u">ms</span></div></div>
<div class="cell" id="cJitter"><div class="k">抖动</div><div class="v"><span id="jitter">—</span> <span class="u">ms</span></div></div>
<div class="cell" id="cDl"><div class="k">下载</div><div class="v"><span id="dl">—</span> <span class="u">Mbps</span></div></div>
<div class="cell" id="cUl"><div class="k">上传</div><div class="v"><span id="ul">—</span> <span class="u">Mbps</span></div></div>
</div>
<div class="ip" id="ip"></div>
<div class="err" id="err"></div>
<button id="go">开始测速</button>
</div>
<script>
var $=function(id){return document.getElementById(id)};
function fmt(v){return v>=100?v.toFixed(0):v.toFixed(1)}
function setMain(v){$('main').textContent=fmt(v);
  var f=Math.min(1,Math.log10(1+v)/3);
  $('arc').style.strokeDashoffset=String(277*(1-f));}
function setPhase(t){$('phase').textContent=t}
function setCell(id,on){$(id).className='cell'+(on?' on':'')}
function isPublicIP(ip){
  if(!ip||ip.indexOf(':')>=0)return !!ip&&ip!=='::1'&&ip.indexOf('fe80')!==0;
  var p=ip.split('.').map(Number);
  if(p.length!==4)return false;
  if(p[0]===127||p[0]===10||p[0]===0)return false;
  if(p[0]===192&&p[1]===168)return false;
  if(p[0]===172&&p[1]>=16&&p[1]<=31)return false;
  if(p[0]===169&&p[1]===254)return false;
  return true;}
function fetchJSON(url,ms){
  var ctl=('AbortController' in window)?new AbortController():null;
  var timer=ctl?setTimeout(function(){ctl.abort()},ms):0;
  return fetch(url,{cache:'no-store',signal:ctl?ctl.signal:undefined})
    .then(function(r){if(timer)clearTimeout(timer);if(!r.ok)throw new Error('HTTP '+r.status);return r.json()});}
function showIP(){
  // 先问本站端点（链路里能拿到真实 IP 时用它）；拿到回环/内网
  // 说明真实 IP 在转发链路里丢了，改由浏览器直接查询出口 IP，
  // 地区/运营商拿得到就带上，拿不到只显 IP，都失败就不显示。
  fetchJSON('ip',3000).then(function(d){
    if(d&&isPublicIP(d.ip)){$('ip').innerHTML='你的 IP <b>'+d.ip+'</b>';return null;}
    throw new Error('no ip');
  }).catch(function(){
    return fetchJSON('https://ipapi.co/json/',3500).then(function(d){
      if(!d||!isPublicIP(d.ip))throw new Error('no ip');
      var extra=[d.city,d.region,d.country_name,d.org].filter(Boolean).join(' · ');
      $('ip').innerHTML='你的 IP <b>'+d.ip+'</b>'+(extra?' · '+extra:'');
    }).catch(function(){
      return fetchJSON('https://api.ipify.org?format=json',3500).then(function(d){
        if(d&&isPublicIP(d.ip))$('ip').innerHTML='你的 IP <b>'+d.ip+'</b>';
      }).catch(function(){});
    });
  });}
function pingTest(){
  var samples=[];
  function one(i){
    if(i>=10)return Promise.resolve();
    var t=performance.now();
    return fetch('ping?'+Math.random(),{cache:'no-store'}).then(function(r){
      if(!r.ok)throw new Error('HTTP '+r.status);
      return r.text();
    }).then(function(){
      samples.push(performance.now()-t);
      return one(i+1);
    });}
  return one(0).then(function(){
    samples.sort(function(a,b){return a-b});
    var med=samples[Math.floor(samples.length/2)];
    var jit=0;
    for(var i=1;i<samples.length;i++)jit+=Math.abs(samples[i]-samples[i-1]);
    jit=samples.length>1?jit/(samples.length-1):0;
    return {ping:med,jitter:jit};});}
function dlTest(){
  var DUR=8000,GRACE=1000,STREAMS=4,CHUNK=25<<20;
  var start=performance.now(),counted=0,failed=null;
  var ctl=('AbortController' in window)?new AbortController():null;
  var timer=setInterval(function(){
    var el=performance.now()-start-GRACE;
    if(el>200)setMain(counted*8/(el/1000)/1e6);
  },200);
  function stream(){
    if(performance.now()-start>=DUR)return Promise.resolve();
    return fetch('download?bytes='+CHUNK+'&'+Math.random(),
      {cache:'no-store',signal:ctl?ctl.signal:undefined}).then(function(r){
      if(!r.ok)throw new Error('HTTP '+r.status);
      if(!r.body||!r.body.getReader){
        return r.arrayBuffer().then(function(buf){
          if(performance.now()-start>GRACE)counted+=buf.byteLength;
          return stream();});
      }
      var rd=r.body.getReader();
      function read(){
        return rd.read().then(function(res){
          if(res.done)return stream();
          if(performance.now()-start>GRACE)counted+=res.value.length;
          if(performance.now()-start>=DUR){try{rd.cancel()}catch(e){}return null;}
          return read();});}
      return read();
    }).catch(function(e){
      if(performance.now()-start<DUR&&!failed)failed=e;
    });}
  var jobs=[];
  for(var i=0;i<STREAMS;i++)jobs.push(stream());
  return Promise.all(jobs).then(function(){
    clearInterval(timer);
    if(failed&&counted===0)throw failed;
    var el=(performance.now()-start-GRACE)/1000;
    if(el<=0)el=DUR/1000;
    return counted*8/el/1e6;});}
function ulTest(){
  var DUR=8000,GRACE=1000,STREAMS=3,SIZE=4<<20;
  var data=new Uint8Array(SIZE);
  for(var i=0;i<SIZE;i+=4096)data[i]=i>>12;
  var start=performance.now(),counted=0,failed=null;
  var timer=setInterval(function(){
    var el=performance.now()-start-GRACE;
    if(el>200)setMain(counted*8/(el/1000)/1e6);
  },200);
  function stream(){
    return new Promise(function(resolve){
      function round(){
        if(performance.now()-start>=DUR)return resolve();
        var xhr=new XMLHttpRequest(),last=0;
        xhr.open('POST','upload?'+Math.random(),true);
        xhr.timeout=Math.max(1000,DUR-(performance.now()-start)+3000);
        xhr.upload.onprogress=function(e){
          if(performance.now()-start>GRACE)counted+=e.loaded-last;
          last=e.loaded;};
        xhr.onload=function(){
          if(xhr.status!==200&&!failed)failed=new Error('HTTP '+xhr.status);
          round();};
        xhr.onerror=function(){if(!failed)failed=new Error('网络错误');resolve();};
        xhr.ontimeout=function(){resolve();};
        xhr.send(data);
        setTimeout(function(){try{xhr.abort()}catch(e){}resolve();},
          Math.max(0,DUR-(performance.now()-start))+500);
      }
      round();
    });}
  var jobs=[];
  for(var i=0;i<STREAMS;i++)jobs.push(stream());
  return Promise.all(jobs).then(function(){
    clearInterval(timer);
    if(failed&&counted===0)throw failed;
    var el=(performance.now()-start-GRACE)/1000;
    if(el<=0)el=DUR/1000;
    return counted*8/el/1e6;});}
$('go').onclick=function(){
  var btn=$('go');btn.disabled=true;btn.textContent='测速中…';
  $('err').textContent='';
  ['ping','jitter','dl','ul'].forEach(function(id){$(id).textContent='—'});
  setMain(0);
  var errs=[];
  setPhase('测延迟…');setCell('cPing',true);setCell('cJitter',true);
  pingTest().then(function(p){
    $('ping').textContent=p.ping.toFixed(0);
    $('jitter').textContent=p.jitter.toFixed(0);
  }).catch(function(e){errs.push('延迟测速失败：'+e.message)}).then(function(){
    setCell('cPing',false);setCell('cJitter',false);
    setPhase('测下载…');setCell('cDl',true);
    return dlTest().then(function(d){
      $('dl').textContent=fmt(d);setMain(d);
    }).catch(function(e){errs.push('下载测速失败：'+e.message)});
  }).then(function(){
    setCell('cDl',false);
    setPhase('测上传…');setCell('cUl',true);setMain(0);
    return ulTest().then(function(u){
      $('ul').textContent=fmt(u);setMain(u);
    }).catch(function(e){errs.push('上传测速失败：'+e.message)});
  }).then(function(){
    setCell('cUl',false);
    setPhase(errs.length?'测速完成（有失败项）':'测速完成');
    if(errs.length)$('err').textContent=errs.join('；');
    btn.disabled=false;btn.textContent='再测一次';
  });};
showIP();
</script></body></html>
`

// ---- 状态与 API ----

type selfStealServiceStatus struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Version   string `json:"version,omitempty"`
	Admin     string `json:"admin,omitempty"`
	Password  string `json:"password,omitempty"`
}

func selfStealStatus() map[string]any {
	st := loadSelfStealState()
	services := []selfStealServiceStatus{
		{ID: selfStealSpeedtest, Label: selfStealServiceLabel(selfStealSpeedtest),
			Installed: true, Active: speedtestRunning()},
		{ID: selfStealFileBrowser, Label: selfStealServiceLabel(selfStealFileBrowser),
			Installed: st.FB.Installed, Active: selfStealUnitActive(selfStealFBUnit),
			Version: st.FB.Version, Admin: st.FB.Admin, Password: st.FB.Password},
		{ID: selfStealCloudreve, Label: selfStealServiceLabel(selfStealCloudreve),
			Installed: st.CR.Installed, Active: selfStealUnitActive(selfStealCRUnit),
			Version: st.CR.Version, Admin: st.CR.Admin, Password: st.CR.Password},
	}
	// 真实可达性：回环探测服务 + nginx 反代链路，打不开就如实报
	// 异常，不要只看进程在不在就显示「运行中」。
	reachable, healthErr := false, ""
	if st.Enabled {
		if err := selfStealVerifySite(st, 3*time.Second); err != nil {
			healthErr = err.Error()
		} else {
			reachable = true
		}
	}
	return map[string]any{
		"enabled": st.Enabled, "domain": st.Domain, "service": st.Service,
		"reachable": reachable, "health_error": healthErr,
		"nginx_port": st.NginxPort, "services": services,
		"cert_domains":     selfStealCertDomains(),
		"mode":             st.Mode,
		"stream_installed": st.StreamInstalled,
		"reality_port":     st.RealityPort,
		"https_port":       st.HTTPSPort,
		"public_port":      443,
	}
}

func selfStealCertDomains() []string {
	var out []string
	for _, c := range listCerts() {
		if !c.SelfSign && c.Days > 0 {
			out = append(out, c.Domain)
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func handleSelfSteal(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	c.ok(selfStealStatus())
}

func handleSelfStealEnable(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Domain  string `json:"domain"`
		Service string `json:"service"`
	}
	if !c.decode(&body) {
		return
	}
	_, err := enableSelfSteal(body.Domain, body.Service)
	recordOp("开启偷自己伪装站", body.Domain+" / "+selfStealServiceLabel(body.Service), err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

// handleSelfStealUpdate 「更新伪装站」按钮：刷到面板当前版本的
// 最新形态，摘要里说清更新了什么。
func handleSelfStealUpdate(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	summary, err := updateSelfSteal()
	recordOp("更新偷自己伪装站", summary, err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	out := selfStealStatus()
	out["message"] = summary
	c.ok(out)
}

func handleSelfStealDisable(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	_, err := disableSelfSteal()
	recordOp("关闭偷自己伪装站", "", err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

// handleSelfStealService 启停当前伪装站服务（start/stop/restart）。
func handleSelfStealService(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if !c.decode(&body) {
		return
	}
	st := loadSelfStealState()
	var err error
	switch st.Service {
	case selfStealSpeedtest:
		switch body.Action {
		case "start", "restart":
			stopSpeedtestServer()
			err = startSpeedtestServer(st.SpeedPort)
		case "stop":
			stopSpeedtestServer()
		default:
			err = fmt.Errorf("不支持的操作 %q", body.Action)
		}
	case selfStealFileBrowser, selfStealCloudreve:
		unit := selfStealFBUnit
		if st.Service == selfStealCloudreve {
			unit = selfStealCRUnit
		}
		switch body.Action {
		case "start", "stop", "restart":
			err = selfStealUnitAction(unit, body.Action)
		default:
			err = fmt.Errorf("不支持的操作 %q", body.Action)
		}
	default:
		err = fmt.Errorf("伪装站还没开启")
	}
	recordOp("伪装站服务"+body.Action, selfStealServiceLabel(st.Service), err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

func handleSelfStealPassword(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodPost) {
		return
	}
	var body struct {
		Service  string `json:"service"`
		Password string `json:"password"`
	}
	if !c.decode(&body) {
		return
	}
	selfStealMu.Lock()
	st := loadSelfStealState()
	var err error
	switch body.Service {
	case selfStealFileBrowser:
		err = setFileBrowserPassword(&st, body.Password)
	case selfStealCloudreve:
		err = setCloudrevePassword(&st, body.Password)
	default:
		err = fmt.Errorf("只有网盘能改管理员密码")
	}
	if err == nil {
		err = saveSelfStealState(st)
	}
	selfStealMu.Unlock()
	recordOp("改伪装站网盘密码", selfStealServiceLabel(body.Service), err)
	if err != nil {
		c.fail(http.StatusOK, "%s", err.Error())
		return
	}
	c.ok(selfStealStatus())
}

func handleSelfStealLog(w http.ResponseWriter, r *http.Request) {
	c := newAPICtx(w, r)
	if !c.needMethod(http.MethodGet) {
		return
	}
	st := loadSelfStealState()
	var logPath string
	switch st.Service {
	case selfStealFileBrowser:
		_, _, _, logPath = fbPaths()
	case selfStealCloudreve:
		_, _, _, logPath = crPaths()
	default:
		c.ok(map[string]any{"log": "测速站是面板原生服务，没有单独日志"})
		return
	}
	c.ok(map[string]any{"log": readLastLines(logPath, 200)})
}
