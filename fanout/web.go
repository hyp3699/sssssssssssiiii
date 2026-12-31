package main

import (
	"net/http"
	"strings"

	_ "embed"
)

// 页面拆成四份嵌进二进制：基础样式、扩展样式、原有脚本、新标签页脚本。
// 拆开是为了能直接用 node --check 检查脚本语法（见 web/ 目录），
// 也给「不要在 main.go / web.go 里堆几千行」留个样子。
//
//go:embed web/app.css
var appCSS string

//go:embed web/admin.css
var adminCSS string

//go:embed web/app.js
var appJS string

//go:embed web/admin.js
var adminJS string

//go:embed web/servers.js
var serversJS string

//go:embed web/term.js
var termJS string

//go:embed web/xusers.js
var xusersJS string

//go:embed web/files.js
var filesJS string

//go:embed web/fw.js
var fwJS string

// 通行密钥的前端（主页面和登录页共用）
//
//go:embed web/passkey.js
var passkeyJS string

// 「VPS / 设置」的 12 小时安全验证（v1.7.21）
//
//go:embed web/unlock.js
var unlockJS string

// SSH 客户端列表与表单（v1.7.21）
//
//go:embed web/ssh.js
var sshJS string

// indexHTML 是拼好的页面。{{CSS}} / {{JS}} 在启动时换掉。
var indexHTML = strings.NewReplacer(
	"{{CSS}}", appCSS,
	"{{CSS2}}", adminCSS,
	"{{JS}}", appJS,
	"{{JS2}}", adminJS,
	"{{JS3}}", serversJS,
	"{{JS4}}", termJS,
	"{{JS5}}", xusersJS,
	"{{JS6}}", passkeyJS,
	"{{JS7}}", filesJS,
	"{{JS8}}", fwJS,
	"{{JS9}}", unlockJS,
	"{{JS10}}", sshJS,
).Replace(indexTemplate)

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// 前端脚本（含网页终端 term.js）都内联在这一页里：页面不能被缓存，
	// 面板更新后手机刷新就拿到新脚本（securityHeaders 也会设，这里不依赖它，v1.7.14）
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(strings.ReplaceAll(indexHTML, "{{NONCE}}", cspNonce(r))))
}

const indexTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, interactive-widget=resizes-content">
<meta name="color-scheme" content="dark">
<title>fanout</title>
<style nonce="{{NONCE}}">{{CSS}}</style>
<style nonce="{{NONCE}}">{{CSS2}}</style>
</head>
<body>
<header>
  <h1>fanout</h1>
  <span class="srvsel" id="srvSelWrap" hidden><select id="srvSel"></select></span>
  <span class="count" id="panel"></span>
  <span class="spacer"></span>
  <button class="icon srvbtn" id="srvBtn" title="VPS">
    <svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.5h.01"/><path d="M7 16.5h.01"/></svg><span>VPS</span>
  </button>
  <button class="icon" id="cfBtn" title="Cloudflare">
    <svg viewBox="0 0 24 24"><path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/></svg>
  </button>
  <button class="icon" id="settingsBtn" title="设置">
    <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
  </button>
</header>

<nav class="tabs" id="tabs">
  <button data-tab="tunnels" class="on">出口隧道</button>
  <button data-tab="nodes">节点入站</button>
  <button data-tab="subs">用户管理</button>
  <button data-tab="rules">分流规则</button>
  <button data-tab="infra">Nginx与证书</button>
  <button data-tab="system">系统</button>
</nav>

<main>
  <section class="pane on" id="pane-tunnels">
  <div class="bar">
    <h2>出口</h2>
    <span class="count" id="ecount"></span>
    <span class="spacer"></span>
    <button id="stopall" title="停止所有出口">
      <svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>
      全部停止
    </button>
    <button class="primary" id="newexit">
      <svg viewBox="0 0 24 24"><path d="M12 5v14"/><path d="M5 12h14"/></svg>
      新建出口
    </button>
  </div>

  <div id="list"></div>
  </section>

  <section class="pane" id="pane-nodes">
    <div class="bar">
      <h2>节点入站</h2>
      <span class="count" id="ncount"></span>
      <span class="spacer"></span>
      <button id="nodeRefresh">刷新</button>
      <button class="primary" id="nodeNew">添加入站</button>
    </div>
    <div id="nodes"></div>

    <div class="bar" style="margin-top:22px">
      <h2>cf隧道</h2>
      <span class="count" id="qcount"></span>
      <span class="spacer"></span>
      <button class="primary" id="quickNew">新建 cf 隧道</button>
    </div>
    <div id="quicknodes"></div>

    <div class="bar" style="margin-top:22px">
      <h2>WARP 节点</h2>
      <span class="count" id="wcount"></span>
      <span class="spacer"></span>
      <button id="warpZTNew">ZeroTrust 注册</button>
      <button class="primary" id="warpNew">生成 WARP 节点</button>
    </div>
    <div id="warpnodes"></div>

    <div class="bar" style="margin-top:22px">
      <h2>Tsubasa 节点</h2>
      <span class="count" id="tcount"></span>
      <span class="spacer"></span>
      <span id="tsubasaAddWrap"><input id="tsubasaPort" type="number" inputmode="numeric" value="20000" min="1024" max="65528" title="端口（占连续 8 个 UDP 端口）">
      <button class="primary" id="tsubasaAdd">添加</button></span>
    </div>
    <div id="tsubasanode"></div>

  </section>

  <section class="pane" id="pane-subs">
    <div class="bar">
      <h2>订阅用户</h2>
      <span class="count" id="scount"></span>
      <span class="spacer"></span>
      <button class="primary" id="subNew">添加用户</button>
    </div>
    <div id="subs"></div>

    <span id="ucount" hidden></span>
    <div id="users" hidden></div>
  </section>

  <section class="pane" id="pane-rules">
  <div class="bar" style="margin-top:22px">
    <h2>分流规则</h2>
    <span class="count" id="rcount"></span>
    <span class="spacer"></span>
    <button class="primary" id="newrule">
      <svg viewBox="0 0 24 24"><path d="M12 5v14"/><path d="M5 12h14"/></svg>
      新建规则
    </button>
  </div>
  <div class="barhint">按顺序匹配，先命中先生效。</div>
  <div id="rules"></div>
  </section>

  <section class="pane" id="pane-infra">
    <div class="bar ngxbar">
      <h2>Nginx</h2>
      <span class="spacer"></span>
      <div class="ngxbtns">
      <button id="certMgrOpen">证书</button>
      <button id="ngxTest">测试配置</button>
      <button id="ngxReload">重载</button>
      <button id="ngxNew">反代站点</button>
      </div>
    </div>
    <div id="ngxstatus"></div>
    <div id="ngxsites"></div>

    <div class="bar" style="margin-top:22px">
      <h2>Cloudflare</h2>
    </div>
    <div id="cfbox"></div>
  </section>

  <section class="pane" id="pane-system">
    <div id="sysinfo"></div>
    <div id="services"></div>

    <div class="bar" style="margin-top:22px">
      <h2>已放行端口</h2>
      <span class="count" id="fwcount"></span>
      <span class="spacer"></span>
      <button id="fwSync">放行端口</button>
    </div>
    <div id="firewall"></div>


    <div class="bar" style="margin-top:22px">
      <h2>操作日志</h2>
      <span class="spacer"></span>
      <button id="opRefresh">刷新</button>
    </div>
    <div id="oplog"></div>
  </section>
</main>

<div class="modal" id="wizard">
  <div class="sheet">
    <div class="head">
      <h2>新建出口</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="wizard" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="f">
        <span>地区</span>
        <input type="search" id="rgfilter" placeholder="筛选地区">
        <div style="margin-top:6px"><button type="button" id="rgRefresh">刷新节点列表</button></div>
        <div class="regions" id="regions" style="margin-top:6px"></div>
      </label>
      <label class="f">
        <span id="countlabel">数量</span>
        <div class="stepper">
          <button id="minus" title="减少">
            <svg viewBox="0 0 24 24"><path d="M5 12h14"/></svg>
          </button>
          <input id="count" type="text" inputmode="numeric" value="3">
          <button id="plus" title="增加">
            <svg viewBox="0 0 24 24"><path d="M12 5v14"/><path d="M5 12h14"/></svg>
          </button>
        </div>
        <div class="hint" id="availhint"></div>
      </label>
    </div>
    <div class="foot">
      <span class="count" id="wzhint"></span>
      <span class="spacer"></span>
      <button data-close="wizard">取消</button>
      <button class="primary" id="go">开始</button>
    </div>
  </div>
</div>

<div class="modal" id="detail">
  <div class="sheet">
    <div class="head">
      <h2 id="dtitle">入站</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="detail" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="dbody"></div>
  </div>
</div>

<div class="modal" id="credbox">
  <div class="sheet">
    <div class="head">
      <h2>SOCKS5 访问凭据</h2>
      <span class="count" id="crtitle"></span>
      <span class="spacer"></span>
      <button class="icon" data-close="credbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="share" id="crurl"></div>
      <div class="credrow">
        <label class="ef"><span>用户名</span>
          <input id="cruser" type="text" spellcheck="false"></label>
        <label class="ef"><span>口令</span>
          <input id="crpass" type="text" spellcheck="false"></label>
        <button id="crrand" title="随机生成一套">
          <svg viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>
          随机
        </button>
      </div>
      <div class="hint">改完立即生效，已连上的会话不断；用旧凭据的客户端要改配置。</div>
    </div>
    <div class="foot">
      <button id="crcopy">
        <svg viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        复制地址
      </button>
      <span class="spacer"></span>
      <button data-close="credbox">取消</button>
      <button class="primary" id="crsave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="ovpnbox">
  <div class="sheet">
    <div class="head">
      <h2>导出到手机</h2>
      <span class="count" id="ovtitle"></span>
      <span class="spacer"></span>
      <button class="icon" data-close="ovpnbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <textarea id="ovtext" class="code" spellcheck="false" readonly></textarea>
    </div>
    <div class="foot">
      <button id="ovdl">下载 .ovpn</button>
      <button id="ovcopy">复制配置</button>
      <span class="spacer"></span>
      <button data-close="ovpnbox">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="rulebox">
  <div class="sheet">
    <div class="head">
      <h2 id="rtitle">新建分流规则</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="rulebox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="f"><span>名称（可选）</span>
        <input id="rname" type="text" placeholder="比如：奈飞走日本"></label>
      <div class="f"><span class="lbl">用户（按入站里的用户名匹配，可多选）</span>
        <div class="inchk" id="rins"></div></div>
      <div class="f" id="rwgwrap" hidden><span class="lbl">整节点匹配（入站，可多选）</span>
        <div class="inchk" id="rwg"></div>
        <div class="hintline">整节点分流（如 WireGuard 没有用户名身份，或按整个入站匹配）；与上面选的用户是「或」关系。</div></div>
      <label class="f"><span>目标</span>
        <select id="rexit"></select></label>
      <label class="chk" style="margin-bottom:14px"><input type="checkbox" id="rall"> 全部流量都走这个目标</label>
      <div id="rconds">
        <label class="f"><span>自定义域名</span>
          <textarea id="rdomains" class="dom" spellcheck="false" placeholder="netflix.com&#10;full:www.example.com&#10;keyword:nflx&#10;regex:^.+\.example\.org$&#10;203.0.113.0/24"></textarea>
</label>
        <div class="f"><span class="lbl">已有规则集（可多选）</span>
          <div class="inchk" id="rlocal"></div></div>
        <div class="f"><span class="lbl">自定义规则集</span>
          <div id="rsets"></div>
          <button id="rsadd">
            <svg viewBox="0 0 24 24"><path d="M12 5v14"/><path d="M5 12h14"/></svg>
            添加规则集
          </button>
</div>
        <label class="chk"><input type="checkbox" id="rresolve"> 先解析域名再匹配 IP 段</label>
      </div>
      <label class="chk" style="margin-top:14px"><input type="checkbox" id="renabled" checked> 启用</label>
    </div>
    <div class="foot">
      <span class="count" id="rhint"></span>
      <span class="spacer"></span>
      <button data-close="rulebox">取消</button>
      <button class="primary" id="rsave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="userbox">
  <div class="sheet">
    <div class="head">
      <h2 id="utitle">用户</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="userbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="usec" style="border-top:0;padding-top:0">
        <h3>限速</h3>
        <div class="hint" id="uspeedcur" style="margin-bottom:8px"></div>
        <div class="urow">
          <input id="uspeed" type="text" spellcheck="false" placeholder="单位 MB/s，例如 10 或 0.5；也可写 500KB、100Mbps">
          <select id="umode">
            <option value="bidirectional">上传+下载</option>
            <option value="upload">仅上传</option>
            <option value="download">仅下载</option>
          </select>
        </div>
        <div class="hint" id="uspeedcalc">1 MB/s = 8 Mbps：填 1，实际网速就是 8 Mbps</div>
        <div class="urow" style="margin-top:10px">
          <span class="spacer"></span>
          <button class="danger" id="uspeeddel">取消限速</button>
          <button class="primary" id="uspeedsave">保存限速</button>
        </div>
      </div>
      <div class="usec" style="margin-top:18px">
        <h3>流量限制</h3>
        <div class="hint" id="utrafcur" style="margin-bottom:8px"></div>
        <div class="urow">
          <input id="ulimit" type="text" spellcheck="false" placeholder="例如 2（=2GB）、500MB、1GB">
          <select id="uperiod">
            <option value="none">不重置</option>
            <option value="day">每天重置</option>
            <option value="month">每月重置</option>
          </select>
        </div>
        <div class="hint">达到限制后由流量统计服务自动停用该用户；保存后本周期流量清零。</div>
        <div class="urow" style="margin-top:10px">
          <span class="spacer"></span>
          <button class="danger" id="utrafdel">取消流量限制</button>
          <button class="primary" id="utrafsave">保存流量限制</button>
        </div>
      </div>
      <div class="usec" style="margin-top:18px">
        <h3>到期时间 / 设备连接数量</h3>
        <div class="hint" id="uexpcur" style="margin-bottom:8px"></div>
        <div class="urow">
          <input id="uexpire" type="date" title="到期日期，留空不限期">
          <input id="uiplimit" type="number" min="0" max="100" step="1" placeholder="设备连接数量上限，0 不限">
        </div>
        <div class="hint">到期日当天有效，次日自动停用（摘除入站凭据、订阅不下发节点），改日期续期自动恢复。设备连接数量超限的新连接会被拒绝（旧内核约 3 秒内断开）；需要带 bandwidth-limiter 的内核。</div>
        <div class="urow" style="margin-top:10px">
          <span class="spacer"></span>
          <button class="danger" id="uexpdel">清除到期/设备连接数量</button>
          <button class="primary" id="uexpsave">保存到期/设备连接数量</button>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="modal" id="settings">
  <div class="sheet">
    <div class="head">
      <h2>设置</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="settings" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="f"><span>登录用户名</span>
        <input id="setUser" type="text" spellcheck="false" autocomplete="username" autocapitalize="off"></label>
      <label class="f" style="margin-top:12px"><span>访问口令（至少 8 位）</span>
        <input id="setPw" type="password" spellcheck="false" autocomplete="new-password" placeholder="留空则不改"></label>
      <div class="hint">改用户名或口令后，其他浏览器的登录会被踢下线，当前这个保留。</div>

      <div class="usec" style="margin-top:16px">
        <h3>两步验证 <span id="totpState"></span></h3>
        <div id="totpSetup" hidden>
          <div class="hint">在手机验证器（Google Authenticator、Microsoft Authenticator 等）里添加这个密钥，或在手机上直接点链接：</div>
          <div class="linkbox mono" id="totpSecret" style="margin:6px 0"></div>
          <a id="totpLink" href="#" class="mono" style="font-size:11px">在验证器里打开</a>
        </div>
        <div class="urow" style="margin-top:8px">
          <input id="totpCode" type="text" inputmode="numeric" maxlength="6" placeholder="6 位验证码" autocomplete="one-time-code">
          <button id="totpBegin">开启两步验证</button>
          <button class="primary" id="totpConfirm" hidden>确认开启</button>
          <button class="danger" id="totpOff" hidden>关闭两步验证</button>
        </div>
      </div>

      <div class="usec" style="margin-top:16px">
        <h3>通行密钥 <span class="dim" id="pkState"></span></h3>
        <div id="pkList"></div>
        <div class="urow" id="pkAddRow" style="margin-top:8px">
          <input id="pkName" type="text" maxlength="32" placeholder="名称" spellcheck="false" autocomplete="off">
          <button id="pkAdd">添加</button>
        </div>
        <div class="urow" id="pkConfirmRow" style="margin-top:8px" hidden>
          <input id="pkPw" type="password" placeholder="口令" autocomplete="current-password">
          <input id="pkCode" type="text" inputmode="numeric" maxlength="6" placeholder="或验证码" autocomplete="one-time-code" hidden>
          <button class="primary" id="pkGo">确认</button>
        </div>
      </div>

      <div class="usec" style="margin-top:16px">
        <h3>登录会话 <span class="dim" id="sessCount"></span></h3>
        <div class="urow"><span class="spacer"></span><button id="sessKick">踢掉其他浏览器</button></div>
      </div>

      <label class="f" style="margin-top:16px"><span>访问路径</span>
        <input id="setPath" type="text" spellcheck="false" placeholder="留空则去掉路径前缀"></label>
      <div class="hint" id="setPathHint">界面挂在这个路径下，扫端口的探不到。只能用字母数字和 - _。</div>

      <label class="f" style="margin-top:16px"><span>节点后端</span></label>
      <div class="hint" id="setBackendHint" hidden></div>

      <div class="usec" style="margin-top:16px">
        <h3>面板访问地区 <span class="dim" id="panelRegionState"></span></h3>
        <div class="hint" id="panelRegionCur">读取中…</div>
        <div class="provgrid" id="panelRegionGrid" style="margin-top:8px"></div>
        <div class="urow" style="margin-top:8px">
          <span class="spacer"></span>
          <button id="panelRegionSave">保存地区限制</button>
        </div>
      </div>

      <label class="chk" style="margin-top:16px"><input type="checkbox" id="setResi"> 只用家宽节点</label>
      <div class="hint" id="setResiHint">vpngate 里混着一批它自己的机房机器，出口一眼看得出是数据中心。勾着就只挑志愿者家宽。</div>

      <div class="setrow">
        <label class="f" style="margin:0"><span>监听端口</span>
          <input id="setPort" type="text" inputmode="numeric" spellcheck="false"></label>
      </div>
      <div class="hint bad" id="setPortHint">改端口后 nginx 反代会跟着改。</div>

      <div class="updsec">
        <div class="updrow">
          <div class="updver">版本 <b id="updCur">-</b><span id="updLatest"></span></div>
          <span class="spacer"></span>
          <button id="updCheck">检查更新</button>
          <button class="primary" id="updApply" hidden>更新到 <span id="updApplyVer"></span></button>
        </div>
        <div class="updnotes" id="updNotes" hidden></div>
      </div>
    </div>
    <div class="foot">
      <button class="danger" id="logoutBtn">退出登录</button>
      <span class="spacer"></span>
      <button data-close="settings">取消</button>
      <button class="primary" id="setSave">保存</button>
    </div>
  </div>
</div>


<div class="modal nodecreate" id="nodecreate">
  <div class="sheet">
    <div class="head">
      <h2>添加入站</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="nodecreate" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body nbody">
      <div class="fgrp nccard" id="ncSrvWrap" hidden><h3>目标 VPS</h3><div class="srvpick" id="ncSrvList"></div></div>
      <div class="srvres" id="ncResult" hidden></div>

      <div class="fgrp nccard" id="ncProtoSec">
        <h3>基本设置</h3>
        <label class="field"><span>协议</span><select id="ncProto"></select></label>
        <div class="ncgrid">
          <div id="ncTransportSec"><label class="field"><span>传输</span><select id="ncTransport"></select></label></div>
          <div id="ncSecuritySec"><label class="field"><span id="ncSecurityTitle">安全</span><span id="ncSecurityLabel" hidden></span><select id="ncSecurity"></select></label></div>
        </div>
        <div class="nccheck" id="ncEncWrap" hidden><label class="chk"><input type="checkbox" id="ncEnc"> 开启 VLESS 加密</label></div>
        <label class="field"><span>端口（留空自动挑一个空闲端口）</span><input id="ncPort" type="text" inputmode="numeric" placeholder="自动"></label>
        <label class="field nclast"><span>自定义备注（留空用默认备注，如 🇭🇰hysteria2）</span><input id="ncRemark" type="text" spellcheck="false" maxlength="64" placeholder="留空用默认"></label>
      </div>

      <div class="fgrp nccard" id="ncSNIWrap">
        <h3>Reality 伪装</h3>
        <div id="ncSNIFields">
          <label class="field"><span>伪装域名</span><select id="ncSNI"></select></label>
          <label class="field nclast"><span>自定义域名（填了就用它）</span><input id="ncSNICustom" type="text" spellcheck="false" autocapitalize="off" placeholder="www.example.com"></label>
        </div>
        <div class="ncsub" id="ncSelfStealBox">
          <label class="chk"><input type="checkbox" id="ncSelfSteal"> 偷自己（用自己域名伪装）</label>
          <div id="ncSelfStealWrap" style="margin-top:10px" hidden>
            <label class="field"><span>自己域名</span><select id="ncSSDomain"></select></label>
            <label class="field nclast"><span>伪装站</span><select id="ncSSService">
              <option value="speedtest">测速站</option>
              <option value="filebrowser">File Browser 网盘</option>
              <option value="cloudreve">Cloudreve 云盘</option>
            </select></label>
          </div>
        </div>
      </div>

      <div class="fgrp nccard" id="ncHSWrap" hidden>
        <h3>ShadowTLS</h3>
        <label class="field nclast"><span>握手域名</span><input id="ncHandshake" type="text" spellcheck="false" autocapitalize="off" placeholder="www.bing.com"></label>
      </div>

      <div class="fgrp nccard" id="ncTLSWrap">
        <h3>证书</h3>
        <label class="field" id="ncDomainWrap"><span id="ncDomainLabel">证书域名</span><select id="ncDomain"></select></label>
        <label class="field nclast" id="ncSelfDomainWrap" hidden><span>自签证书域名</span><input id="ncSelfDomain" type="text" spellcheck="false" autocapitalize="off" placeholder="www.bing.com"></label>
        <div class="certfp" id="ncCertFp" hidden></div>
      </div>

      <div id="ncHy2Wrap" hidden>
        <div class="fgrp nccard">
          <h3>Hysteria2 · 传输</h3>
          <div class="ncsub">
            <label class="chk"><input type="checkbox" id="ncHop"> 端口跳跃</label>
            <div class="ncgrid" id="ncHopRange" style="margin-top:9px" hidden>
              <label class="field"><span>起始端口</span><input id="ncHopMin" type="text" inputmode="numeric" placeholder="20000"></label>
              <label class="field"><span>结束端口</span><input id="ncHopMax" type="text" inputmode="numeric" placeholder="20100"></label>
            </div>
          </div>
          <div class="ncsub">
            <label class="field nclast"><span>混淆</span><select id="ncObfs"><option value="">不开</option><option value="salamander">Salamander</option><option value="gecko">Gecko</option></select></label>
            <div id="ncPktBox" hidden>
              <div class="ncgrid" style="margin-top:9px">
                <label class="field"><span>服务端包长 min</span><input id="ncPktServerMin" type="text" inputmode="numeric" value="512"></label>
                <label class="field"><span>服务端包长 max</span><input id="ncPktServerMax" type="text" inputmode="numeric" value="1200"></label>
                <label class="field"><span>客户端包长 min</span><input id="ncPktClientMin" type="text" inputmode="numeric" value="512"></label>
                <label class="field"><span>客户端包长 max</span><input id="ncPktClientMax" type="text" inputmode="numeric" value="1200"></label>
              </div>
              <div class="rowbtn" style="margin-top:8px"><button type="button" id="ncPktRandom">再次随机</button></div>
            </div>
          </div>
          <div id="ncMasqBox"></div>
        </div>
        <div class="fgrp nccard">
          <h3>Hysteria2 · 性能</h3>
          <div class="ncsub">
            <label class="field nclast"><span>bbr_profile</span><select id="ncBBRProfile"><option value="standard">standard</option><option value="aggressive">aggressive</option><option value="conservative">conservative</option></select></label>
          </div>
          <div class="ncsub">
            <div class="ncgrid">
              <label class="field"><span>上行带宽 Mbps（留空不限）</span><input id="ncUpMbps" type="text" inputmode="numeric" placeholder="不限"></label>
              <label class="field"><span>下行带宽 Mbps（留空不限）</span><input id="ncDownMbps" type="text" inputmode="numeric" placeholder="不限"></label>
            </div>
            <label class="chk" style="margin-top:10px"><input type="checkbox" id="ncIgnoreClientBW"> 忽略客户端带宽（ignore_client_bandwidth）</label>
          </div>
        </div>
      </div>

      <div class="fgrp nccard" id="ncTuicWrap" hidden>
        <h3>TUIC</h3>
        <label class="field nclast"><span>拥塞控制</span><select id="ncCongestion"><option value="bbr">bbr</option><option value="cubic">cubic</option><option value="new_reno">new_reno</option></select></label>
      </div>

      <div class="fgrp nccard" id="ncFlowWrap" hidden>
        <h3>VLESS 流控</h3>
        <label class="field nclast"><span>流控</span><select id="ncFlow"><option value="">无</option><option value="xtls-rprx-vision">xtls-rprx-vision</option></select></label>
      </div>

      <div class="fgrp nccard" id="ncFallbackWrap" hidden>
        <h3>Trojan fallback <span class="dim">可选</span></h3>
        <div class="ncgrid">
          <label class="field"><span>fallback 地址</span><input id="ncFallbackServer" type="text" spellcheck="false" autocapitalize="off" placeholder="127.0.0.1"></label>
          <label class="field"><span>fallback 端口</span><input id="ncFallbackPort" type="text" inputmode="numeric" placeholder="80"></label>
        </div>
      </div>

      <div class="fgrp nccard" id="ncWGWrap" hidden>
        <h3>WireGuard</h3>
        <label class="field"><span>MTU（留空默认 1280）</span><input id="ncMTU" type="text" inputmode="numeric" placeholder="1280"></label>
        <div class="hintline">UDP 监听，隧道网段自动分配（10.66.66.0/24 起，避开已有节点）；每个用户独立密钥对与隧道地址。WireGuard 没有用户名身份，限速、流量统计、到量停用都不支持；分流按整节点绑出口。</div>
      </div>

      <details class="fgrp nccard ncdetails" id="ncDetailMore">
        <summary class="ncsum">传输与安全细项 <span class="dim">路径 / Host / TLS / Reality</span></summary>
        <div class="ncsub" id="ncTransportDetail">
          <label class="field" id="ncPathWrap" hidden><span>传输路径（path）</span><input id="ncPath" type="text" spellcheck="false" autocapitalize="off" placeholder="留空自动生成"></label>
          <label class="field" id="ncHostWrap" hidden><span>Host 头</span><input id="ncHost" type="text" spellcheck="false" autocapitalize="off" placeholder="留空不设"></label>
          <label class="field" id="ncXHTTPModeWrap" hidden><span>XHTTP mode</span><select id="ncXHTTPMode">
            <option value="">默认（auto）</option><option value="auto">auto</option><option value="packet-up">packet-up</option><option value="stream-up">stream-up</option>
          </select></label>
          <label class="field" id="ncServiceNameWrap" hidden><span>gRPC service_name（留空默认 grpc）</span><input id="ncServiceName" type="text" spellcheck="false" autocapitalize="off" placeholder="grpc"></label>
          <label class="chk" id="ncTFOWrap" hidden><input type="checkbox" id="ncTFO"> tcp_fast_open（TCP 快速打开）</label>
        </div>
        <div class="ncsub" id="ncTLSOptions" hidden>
          <label class="field"><span>ALPN</span><select id="ncALPN">
            <option value="">默认</option><option value="h2,http/1.1">h2,http/1.1</option><option value="h3">h3</option><option value="http/1.1">http/1.1</option>
          </select></label>
          <div class="ncgrid">
            <label class="field"><span>TLS 最低版本</span><select id="ncTLSMin"><option value="">默认</option><option value="1.2">1.2</option><option value="1.3">1.3</option></select></label>
            <label class="field"><span>TLS 最高版本</span><select id="ncTLSMax"><option value="">默认</option><option value="1.2">1.2</option><option value="1.3">1.3</option></select></label>
          </div>
          <label class="chk"><input type="checkbox" id="ncDisableSNI"> 链接带 disable_sni（客户端不发送 SNI）</label>
          <label class="chk"><input type="checkbox" id="ncAllowInsecure"> 链接带 allow_insecure（客户端跳过证书校验）</label>
          <div class="hintline" id="ncAllowInsecureHint" hidden>自签证书已有 SHA256 指纹：链接改用证书指纹校验（pcs / pinSHA256），不再开启 allow_insecure。</div>
          <label class="chk"><input type="checkbox" id="ncECH"> 开启 ECH（Encrypted Client Hello，自动生成密钥对）</label>
          <div class="hintline" id="ncECHHint" hidden>创建时自动用 sing-box 生成 ECH 密钥对写入入站配置，并把客户端 ECH 配置编进链接 ech= 参数。</div>
        </div>
        <div class="ncsub" id="ncRealityOptions" hidden>
          <label class="field"><span>uTLS 指纹（fp）</span><select id="ncRealityFP">
            <option value="firefox">firefox（默认）</option><option value="chrome">chrome</option><option value="safari">safari</option>
            <option value="ios">ios</option><option value="android">android</option><option value="edge">edge</option><option value="random">random</option>
          </select></label>
          <label class="field"><span>Reality 私钥（留空自动生成）</span><input id="ncRealityPriv" type="text" spellcheck="false" autocapitalize="off" placeholder="留空自动生成"></label>
          <label class="field"><span>Reality 公钥（由私钥自动推算）</span><input id="ncRealityPub" type="text" spellcheck="false" autocapitalize="off" readonly placeholder="自动推算"></label>
          <div class="rowbtn" style="margin-bottom:10px"><button type="button" id="ncRealityRegen">重新生成密钥对</button></div>
          <label class="field"><span>ShortID（多个用逗号分隔，留空自动）</span><input id="ncRealityShortIDs" type="text" spellcheck="false" autocapitalize="off" placeholder="a1b2c3d4,e5f60708"></label>
          <label class="field nclast"><span>握手时间差容忍（max_time_difference）</span><input id="ncRealityMaxDiff" type="text" spellcheck="false" autocapitalize="off" placeholder="如 1m"></label>
        </div>
      </details>

      <details class="fgrp nccard ncdetails" id="ncDetailAdv">
        <summary class="ncsum">高级选项：网络 / 出站 / 限额 <span class="dim">可选</span></summary>
        <div class="ncgrid">
          <div class="field" id="ncListenWrap">
            <span>监听地址</span>
            <input id="ncListen" type="text" spellcheck="false" autocapitalize="off" placeholder="::" value="::">
            <div class="ncquick" id="ncListenQuick"></div>
          </div>
          <label class="field"><span>外部代理端口（选填，中转/CDN）</span><input id="ncExternalPort" type="text" inputmode="numeric" placeholder="同监听端口"></label>
        </div>
        <label class="field" style="margin-top:10px"><span>外部代理地址（选填，填了链接/订阅用它）</span><input id="ncExternalHost" type="text" spellcheck="false" autocapitalize="off" placeholder="留空用本机公网 IP"></label>
        <label class="chk"><input type="checkbox" id="ncSniff"> 流量嗅探（按 sing-box 1.14 route action sniff 写入）</label>
        <label class="field"><span>绑定出站（整节点 inbound:[tag] → 出站）</span><select id="ncBoundOutbound"><option value="">不绑定</option></select></label>
        <div class="ncgrid" id="ncQuotaGrid">
          <label class="field" id="ncTrafficWrap"><span>主用户流量上限（GB，留空不限）</span><input id="ncTrafficGB" type="text" inputmode="decimal" placeholder="不限"></label>
          <label class="field"><span>主用户到期天数（留空不限期）</span><input id="ncExpireDays" type="text" inputmode="numeric" placeholder="不限期"></label>
        </div>
        <div class="hintline">限额与到期写入现有用户管理机制（/api/users/traffic、/api/users/limit）；绑定出站会生成一条可在分流页看到和修改的规则，删节点时自动清理。</div>
      </details>
    </div>
    <div class="foot">
      <button id="ncCancel">取消</button>
      <button class="primary" id="ncGo">添加</button>
    </div>
  </div>
</div>

<div class="modal" id="nodesheet">
  <div class="sheet">
    <div class="head">
      <h2 id="nodetitle">入站</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="nodesheet" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="nodebody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="nodesheet">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="nodeport">
  <div class="sheet">
    <div class="head">
      <h2 id="nodeporttitle">修改端口</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="nodeport" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="nodeportbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="nodeport">取消</button>
      <button class="primary" id="nPortNewSave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="nodefw">
  <div class="sheet">
    <div class="head">
      <h2 id="nfwtitle">端口管理</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="nodefw" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="nfwbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="nodefw">关闭</button>
      <button class="primary" id="nfwSave">保存并放行</button>
    </div>
  </div>
</div>

<div class="modal" id="connlogbox">
  <div class="sheet">
    <div class="head">
      <h2 id="connlogtitle">连接日志</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="connlogbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="connlogbody"></div>
    <div class="foot">
      <button data-close="connlogbox">关闭</button>
      <button class="danger" id="clogClear">清空连接</button>
      <button class="primary" id="clogRefresh">刷新</button>
    </div>
  </div>
</div>

<div class="modal" id="nodeprov">
  <div class="sheet">
    <div class="head">
      <h2 id="nodeprovtitle">连接限制</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="nodeprov" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="nodeprovbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="nodeprov">取消</button>
      <button id="nProvClear">清空</button>
      <button class="primary" id="nProvSave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="quicknewbox">
  <div class="sheet">
    <div class="head">
      <h2>新建 cf 隧道</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="quicknewbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="sec" style="border-top:0;margin-top:0;padding-top:0"><div class="fgrp">
        <label class="field"><span>端口（留空默认 8101）</span><input id="quickNewPort" type="text" inputmode="numeric" placeholder="8101"></label>
        <div class="hintline">会建 127.0.0.1 上的 VMess WS 入站并立刻开 trycloudflare 隧道，端口只听本机回环、不对外放行，域名每次重启都会变。</div>
        <div class="errline" id="quickNewErr" hidden></div>
      </div></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="quicknewbox">取消</button>
      <button class="primary" id="quickNewGo">创建</button>
    </div>
  </div>
</div>

<div class="modal" id="cdnbox">
  <div class="sheet">
    <div class="head">
      <h2 id="cdtitle">CDN</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cdnbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="cdnbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="cdnbox">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="tunbox">
  <div class="sheet">
    <div class="head">
      <h2 id="tuntitle">固定隧道</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="tunbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="tunbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="tunbox">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="srvbox">
  <div class="sheet">
    <div class="head">
      <h2>VPS · 本面板</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="srvbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div id="srvList"></div>
    </div>
    <div class="foot">
      <button class="primary" id="srvAddOpen">添加 VPS</button>
      <button id="srvSshOpen" title="SSH 客户端">SSH</button>
      <span class="spacer"></span>
      <button data-close="srvbox">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="srvusage">
  <div class="sheet">
    <div class="head">
      <h2 id="srvUsageTitle">24h平均详情</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="srvusage" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body"><div id="srvUsageBody"></div></div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="srvUsageRetry" hidden>重试</button>
      <button data-close="srvusage">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="srvadd">
  <div class="sheet">
    <div class="head">
      <h2 id="srvAddTitle">添加 VPS</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="srvadd" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="tabs" id="srvModeTabs" style="border-bottom:0;padding:0 0 8px"><button id="srvModeRev" class="on">反向</button><button id="srvModeDirect">直连</button></div>
      <div id="srvRevPane">
        <div class="sec" style="border-top:0;margin-top:0;padding-top:0"><h3>主面板地址</h3>
          <div id="srvRevUrls"></div>
          <div class="cmdrow"><input id="srvRevCustom" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="https://域名:端口"><button id="srvRevAdd">添加</button></div>
        </div>
        <div class="rowbtn"><button class="primary" id="srvRevGen">生成命令</button></div>
        <div class="sec" id="srvRevCmdWrap" hidden><h3>子机执行</h3>
          <div class="cmdrow"><code class="mono" id="srvRevCmd"></code><button data-copy-id="srvRevCmd">复制</button></div>
          <div class="dim" id="srvRevExp"></div>
        </div>
      </div>
      <div id="srvDirectPane" hidden>
      <label class="field"><span>名称</span><input id="srvName" type="text" maxlength="32" autocomplete="off" spellcheck="false" placeholder="东京"></label>
      <label class="field"><span>连接串</span><textarea id="srvConn" rows="3" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="fanout://…"></textarea></label>
      <div class="sec" id="srvAddCmdWrap"><h3>子机安装</h3>
        <div class="cmdrow"><code class="mono" id="srvCmdInstall">bash &lt;(curl -fsSL https://raw.githubusercontent.com/hyp3699/sssssssssssiiii/main/fanout/install.sh) --agent</code><button data-copy-id="srvCmdInstall">复制</button></div>
        <div class="cmdrow"><code class="mono" id="srvCmdInfo">fanout agent info</code><button data-copy-id="srvCmdInfo">复制</button></div>
      </div>
      </div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="srvadd">取消</button>
      <button class="primary" id="srvAdd">确定</button>
    </div>
  </div>
</div>

<div class="modal" id="srvedit">
  <div class="sheet">
    <div class="head">
      <h2 id="srvEditTitle">修改</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="srvedit" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>名称</span><input id="seName" type="text" maxlength="32" autocomplete="off" spellcheck="false"></label>
      <label class="field"><span>地址</span><input id="seHost" type="text" autocomplete="off" autocapitalize="off" spellcheck="false"></label>
      <label class="field"><span>端口</span><input id="sePort" type="text" inputmode="numeric" autocomplete="off"></label>
      <div id="seCPUGuard">
        <label class="chk"><input type="checkbox" id="seAlertOn"> 24h 平均 CPU 提醒</label>
        <label class="field"><span>提醒线 %</span><input id="seAlertPct" type="text" inputmode="numeric" autocomplete="off"></label>
        <label class="chk"><input type="checkbox" id="seQuotaOn"> CPU 配额（封顶面板+sing-box）</label>
        <label class="field"><span>配额 %（占整机）</span><input id="seQuotaPct" type="text" inputmode="numeric" autocomplete="off"></label>
        <div class="hintline" id="seQuotaState"></div>
        <div class="hintline">配额是面板与 sing-box 每个服务各自封顶到该百分比（不是两者合计），其他进程不受影响；极端满速时节点速度会被封顶。下限 25%，防把面板卡死。提醒只在卡片标红，不关机、不重启、不杀进程。</div>
        <div class="hintline bad" id="seCPUError"></div>
      </div>
    </div>
    <div class="foot">
      <button id="seRepair">更新连接串</button>
      <button id="seRev">连接方式</button>
      <span class="spacer"></span>
      <button data-close="srvedit">取消</button>
      <button class="primary" id="seSave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="unlockbox">
  <div class="sheet">
    <div class="head">
      <h2>安全验证</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="unlockbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="hint" id="unlockHint">打开「VPS」和「设置」前先验证身份。</div>
      <div id="unlockPk" hidden>
        <div class="rowbtn"><button class="primary wide" id="unlockPkGo">使用通行密钥验证</button></div>
        <div class="pkst" id="unlockPkState" hidden></div>
        <div class="unlockalt"><button class="linkbtn" id="unlockPwSwap">改用密码验证</button></div>
      </div>
      <div id="unlockPw" hidden>
        <label class="field"><span>面板口令</span>
          <input id="unlockPass" type="password" autocomplete="current-password" spellcheck="false"></label>
        <label class="field" id="unlockCodeWrap" hidden><span>两步验证码</span>
          <input id="unlockCode" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></label>
        <div class="rowbtn"><button class="primary wide" id="unlockGo">验证</button></div>
        <div class="unlockalt" id="unlockPkSwapWrap" hidden><button class="linkbtn" id="unlockPkSwap">改用通行密钥验证</button></div>
      </div>
      <div class="unlockerr" id="unlockErr"></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="unlockbox">取消</button>
    </div>
  </div>
</div>

<div class="modal" id="sshbox">
  <div class="sheet">
    <div class="head">
      <h2>SSH</h2>
      <span class="count" id="sshCount"></span>
      <span class="spacer"></span>
      <button class="icon" data-close="sshbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="tpgrp"><h3>VPS</h3><div id="sshVps"></div></div>
      <div class="tpgrp"><h3>SSH</h3><div id="sshList"></div>
      <div class="hint" id="sshEmpty" hidden></div></div>
    </div>
    <div class="foot">
      <button class="primary" id="sshAddOpen">添加</button>
      <span class="spacer"></span>
      <button data-close="sshbox">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="termpick">
  <div class="sheet">
    <div class="head">
      <h2>新终端</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="termpick" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="tpgrp"><h3>VPS</h3><div id="tpVps"></div></div>
      <div class="tpgrp"><h3>SSH</h3><div id="tpSsh"></div></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="termpick">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="sshedit">
  <div class="sheet">
    <div class="head">
      <h2 id="sshEditTitle">添加 SSH 机器</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="sshedit" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>名称</span><input id="sshName" type="text" maxlength="32" autocomplete="off" spellcheck="false" placeholder="比如 备份机"></label>
      <label class="field"><span>主机（IP 或域名）</span><input id="sshHost" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="1.2.3.4"></label>
      <div class="row2">
        <label class="field"><span>端口</span><input id="sshPort" type="text" inputmode="numeric" autocomplete="off" value="22"></label>
        <label class="field"><span>用户名</span><input id="sshUser" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" value="root"></label>
      </div>
      <div class="field"><span>认证方式</span>
        <div class="tabs" id="sshAuthTabs" style="border-bottom:0;padding:0"><button id="sshAuthPw" class="on">密码</button><button id="sshAuthKey">私钥</button></div>
      </div>
      <div id="sshPwPane">
        <label class="field"><span>密码</span><input id="sshPass" type="password" autocomplete="new-password" spellcheck="false" placeholder="留空则不改"></label>
      </div>
      <div id="sshKeyPane" hidden>
        <label class="field"><span>面板密钥管理里的私钥</span><select id="sshKeyPick"></select></label>
        <label class="field"><span>或粘贴私钥</span><textarea id="sshKeyText" rows="3" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label>
        <div class="hint">选了面板里的私钥就不用再粘贴；两样都给时以粘贴的为准。</div>
      </div>
      <div class="hint" id="sshEditHint"></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="sshedit">取消</button>
      <button class="primary" id="sshSave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="srvrev">
  <div class="sheet">
    <div class="head">
      <h2 id="srTitle">连接方式</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="srvrev" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="tabs" id="srTabs" style="border-bottom:0;padding:0 0 8px"><button id="srTabRev">反向</button><button id="srTabDirect">直连</button></div>
      <div id="srRevPane">
        <div id="srUrls"></div>
        <div class="cmdrow"><input id="srCustom" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="https://域名:端口"><button id="srAdd">添加</button></div>
        <div class="sec" id="srCmdWrap" hidden><h3>子机执行</h3>
          <div class="cmdrow"><code class="mono" id="srCmd"></code><button data-copy-id="srCmd">复制</button></div>
          <div class="dim" id="srCmdExp"></div>
        </div>
      </div>
      <div id="srDirectPane" hidden>
        <label class="field"><span>地址</span><input id="srHost" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="自动"></label>
        <label class="field"><span>端口</span><input id="srPort" type="text" inputmode="numeric" autocomplete="off" placeholder="自动"></label>
      </div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="srvrev">取消</button>
      <button class="primary" id="srGo">切换</button>
    </div>
  </div>
</div>

<div class="modal cfmanage" id="cfmanage">
  <div class="sheet">
    <div class="head">
      <h2>Cloudflare</h2>
      <!-- v1.7.70：凭证下拉从 body 的 .cfcred 卡片挪到顶部栏，紧凑一行；无已保存凭证时由 JS 留空。 -->
      <div class="cfmcred" id="cfmHeadCred"></div>
      <button class="icon" data-close="cfmanage" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="cfmbody"></div>
    <!-- v1.7.75：底栏改成 80/20 两键：关闭占约 80%，右侧「权限」占约 20%。 -->
    <div class="foot">
      <button data-close="cfmanage">关闭</button>
      <button id="cfmPerms">权限</button>
    </div>
  </div>
</div>

<!-- v1.7.75：CF Token 权限说明弹窗（#cfmanage 底栏「权限」打开，叠在 #cfmanage 之上，关闭后仍回到 #cfmanage）。
     DOM 排在 #cfmanage 之后；openModal 还会把后开的挪到 body 最后。 -->
<div class="modal cfperms" id="cfperms">
  <div class="sheet">
    <div class="head">
      <h2>CF Token 权限说明</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfperms" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="hintline">在 Cloudflare 控制台「右上角头像 → 设置（Settings）→ 用户设置（User settings）→ API 凭证（API credentials）→ API 令牌（API tokens）→ 创建令牌（Create token）→ 从头开始（Start from scratch）」中，按需添加策略并勾选权限（中文界面 / 英文界面对照；也可在账户设置里创建账户 API 令牌）：</div>
      <div class="cfcard">
        <h3>申请 / 续期域名证书</h3>
        <div class="cfpermlist">
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 区域 → 读取<em>Zone · Zone · Read</em></div>
            <div class="cfperm-use">获取域名 Zone ID</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → DNS → 编辑<em>Zone · DNS · Edit</em></div>
            <div class="cfperm-use">自动写入 / 清理 _acme-challenge TXT 验证记录（Let's Encrypt / ZeroSSL DNS-01）</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → SSL 和证书 → 编辑<span class="badge acc cfperm-opt">Origin CA</span><em>Zone · SSL and Certificates · Edit</em></div>
            <div class="cfperm-use">申请 15 年 Cloudflare Origin CA 证书（POST /certificates）</div>
          </div>
        </div>
      </div>
      <div class="cfcard">
        <h3>DNS 管理</h3>
        <div class="cfpermlist">
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 区域 → 读取<em>Zone · Zone · Read</em></div>
            <div class="cfperm-use">列出域名（Zones）</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → DNS → 编辑<em>Zone · DNS · Edit</em></div>
            <div class="cfperm-use">查询、新增、修改、删除解析记录（仅查看可给「读取 / Read」）</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 区域设置 → 编辑<em>Zone · Zone Settings · Edit</em></div>
            <div class="cfperm-use">查询与切换域名 SSL/TLS 加密模式（关闭 / 灵活 / 完全 / 完全（严格）；仅查看可给「读取 / Read」）</div>
          </div>
        </div>
      </div>
      <div class="cfcard">
        <h3>隧道管理</h3>
        <div class="cfpermlist">
          <div class="cfperm-item">
            <div class="cfperm-name">账户 → Cloudflare Tunnel → 编辑<em>Account · Cloudflare Tunnel · Edit</em></div>
            <div class="cfperm-use">创建 / 删除固定隧道、取 Token、修改路由配置、清理旧连接</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 区域 → 读取 + 区域 → DNS → 编辑<em>Zone · Zone · Read + Zone · DNS · Edit</em></div>
            <div class="cfperm-use">给隧道自动绑定 / 更新 CNAME 域名</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 分析 → 读取<span class="badge acc cfperm-opt">可选</span><em>Zone · Analytics · Read</em></div>
            <div class="cfperm-use">拉取隧道绑定域名的近 24 小时流量（GraphQL，不配不影响隧道使用，仅不显示 24h 流量）</div>
          </div>
        </div>
      </div>
      <div class="cfcard">
        <h3>回源管理</h3>
        <div class="cfpermlist">
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 区域 → 读取<em>Zone · Zone · Read</em></div>
            <div class="cfperm-use">列出域名（Zones）</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 源站规则 → 编辑<em>Zone · Origin Rules · Edit</em></div>
            <div class="cfperm-use">查询、新建、修改、删除回源规则（仅查看可给「读取 / Read」）</div>
          </div>
          <div class="cfperm-item">
            <div class="cfperm-name">区域 → 区域设置 → 编辑<span class="badge acc cfperm-opt">可选</span><em>Zone · Zone Settings · Edit</em></div>
            <div class="cfperm-use">查询与切换域名 SSL/TLS 加密模式（与 DNS 管理弹窗共用同一项权限；仅查看可给「读取 / Read」）</div>
          </div>
        </div>
      </div>
      <div class="cfcard">
        <h3>补充说明</h3>
        <ul class="cfperm-notes">
          <li>区域级权限的资源范围选「所有区域」（<span class="mono">All zones</span>）或指定区域；账户级权限（如 <span class="mono">Cloudflare Tunnel</span>）选「所有账户」（<span class="mono">All accounts</span>）或目标账户。</li>
          <li>部分文档 / 旧界面里「编辑」也叫「写入」（<span class="mono">Edit / Write</span>），两者是同一项权限。</li>
          <li>若账号下还没接入任何域名（只有 Tunnel），面板会查 <span class="mono">/accounts</span> 取 Account ID，还需加上「账户 → 账户设置 → 读取 / <span class="mono">Account · Account Settings · Read</span>」；账号下已有域名时会从 Zone 信息里取 Account ID，无需此项。</li>
          <li>若直接填 <span class="mono">Global API Key</span> + 账号邮箱，则自带全部权限，无需单独勾选上述条目。</li>
          <li>新生成的用户 API 令牌通常以 <span class="mono">cfut_</span> 开头（密钥只显示一次，注意保存）。</li>
        </ul>
      </div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="cfperms">关闭</button>
    </div>
  </div>
</div>

<!-- v1.5.35：CF 管理的子弹窗（都在 #cfmanage 之上再弹一层，openModal 会把后开的挪到 body 最后叠在上面）。
     添加隧道 / 域名管理 / 新增或修改解析 / 新建回源规则原来是页面内嵌表单，现全部改成深色弹窗。
     v1.5.36：隧道的“管理”也改成弹窗（#cfmtundetail 管路由与删隧道，#cfmtunroute 填添加路由表单），
     原来是隧道行下面直接展开详情。
     v1.7.59：CF 子弹窗统一 .cfmodal 卡片式表单、底栏两键等宽对称。 -->
<div class="modal cfmodal" id="cfmtunnew">
  <div class="sheet">
    <div class="head">
      <h2>添加隧道</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfmtunnew" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="cfcard"><h3>隧道名</h3>
        <label class="field"><span>新隧道名</span><input id="cfmTunNewName" type="text" placeholder="my-tunnel" autocapitalize="off" spellcheck="false"></label>
      </div>
    </div>
    <div class="foot">
      <button data-close="cfmtunnew">取消</button>
      <button class="primary" id="cfmTunNewSubmit">添加隧道</button>
    </div>
  </div>
</div>

<div class="modal cfmodal" id="cfmtundetail">
  <div class="sheet">
    <div class="head">
      <h2 id="cfmTunDetailTitle">隧道</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfmtundetail" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="cfmTunDetailBody"></div>
    <div class="foot">
      <button data-close="cfmtundetail">关闭</button>
    </div>
  </div>
</div>

<div class="modal cfmodal" id="cfmtunroute">
  <div class="sheet">
    <div class="head">
      <h2>添加路由</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfmtunroute" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="cfcard"><h3>域名</h3>
        <div id="cfmRouteDomainPick">
          <div class="row2"><label class="field"><span>域名</span><select id="cfmRouteZone"></select></label>
          <label class="field"><span>主机前缀（留空用根域名）</span><input id="cfmRouteSub" type="text" placeholder="node" autocapitalize="off" spellcheck="false"></label></div>
        </div>
        <div id="cfmRouteDomainManual" hidden>
          <label class="field"><span>完整域名</span><input id="cfmRouteHost" type="text" placeholder="node.example.com" autocapitalize="off" spellcheck="false"></label>
        </div>
        <div class="rowbtn cfmanbtn"><button id="cfmRouteManual">手动输入完整域名</button></div>
      </div>
      <div class="cfcard"><h3>回源</h3>
        <div class="row2"><label class="field"><span>路径（留空用 /）</span><input id="cfmRoutePath" type="text" placeholder="/" autocapitalize="off" spellcheck="false"></label>
        <label class="field"><span>回源端口</span><input id="cfmRoutePort" type="number" inputmode="numeric" placeholder="8080"></label></div>
        <div class="row2"><label class="field"><span>回源协议</span><select id="cfmRouteHTTPS"><option value="http">http</option><option value="https">https（入站自带 TLS）</option></select></label></div>
      </div>
    </div>
    <div class="foot">
      <button data-close="cfmtunroute">取消</button>
      <button class="primary" id="cfmRouteAddSubmit">添加路由</button>
    </div>
  </div>
</div>

<div class="modal cfmodal" id="cfmdnsdetail">
  <div class="sheet">
    <div class="head">
      <h2 id="cfmDNSDetailTitle">域名</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfmdnsdetail" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="cfmDNSDetailBody"></div>
    <div class="foot">
      <button data-close="cfmdnsdetail">关闭</button>
    </div>
  </div>
</div>

<div class="modal cfmodal" id="cfmdnsform">
  <div class="sheet">
    <div class="head">
      <h2 id="cfmDNSFormTitle">新增解析</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfmdnsform" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="cfcard"><h3>记录</h3>
        <div class="row2"><label class="field"><span>类型</span><select id="cfmDNSRecType"><option>A</option><option>AAAA</option><option>CNAME</option><option>TXT</option><option>MX</option><option>NS</option><option>SRV</option><option>CAA</option></select></label>
        <label class="field" id="cfmDNSRecNameWrap"><span>主机记录（留空用根域名）</span><input id="cfmDNSRecName" type="text" placeholder="www" autocapitalize="off" spellcheck="false"></label></div>
        <div id="cfmDNSRecFields"></div>
      </div>
      <div class="cfcard"><h3>选项</h3>
        <div class="row2"><label class="field"><span>TTL</span><select id="cfmDNSRecTTL"><option value="1">自动</option><option value="60">1 分钟</option><option value="120">2 分钟</option><option value="300">5 分钟</option><option value="600">10 分钟</option><option value="900">15 分钟</option><option value="1800">30 分钟</option><option value="3600">1 小时</option><option value="7200">2 小时</option><option value="14400">4 小时</option><option value="86400">1 天</option></select></label>
        <label class="field" id="cfmDNSProxiedWrap"><span>小黄云</span><select id="cfmDNSRecProxied"><option value="0">关闭</option><option value="1">开启</option></select></label></div>
      </div>
    </div>
    <div class="foot">
      <button id="cfmDNSRecCancel">取消</button>
      <button class="primary" id="cfmDNSRecSubmit">新增解析</button>
    </div>
  </div>
</div>

<div class="modal cfmodal" id="cfmornew">
  <div class="sheet">
    <div class="head">
      <h2 id="cfmORTitle">新建回源规则</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfmornew" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <!-- 新建/管理共用：规则名称 + 匹配条件（新建按域名前缀或自定义表达式；管理直接改域名/表达式/启用状态）。 -->
      <div class="cfcard"><h3>规则</h3>
        <label class="field"><span>规则名称 <span class="dim">留空默认用域名</span></span><input id="cfmORDesc" type="text" placeholder="例如：API 回源" autocapitalize="off" spellcheck="false"></label>
        <div id="cfmORNewCard">
          <div class="cfg2">
            <label class="field"><span>Cloudflare 域名</span><select id="cfmORZone"><option value="">加载中…</option></select></label>
            <label class="field"><span>匹配方式</span><select id="cfmORMatchMode"><option value="prefix">域名前缀</option><option value="expr">自定义表达式</option></select></label>
          </div>
          <label class="field" id="cfmORPrefixField"><span>域名前缀</span><input id="cfmORPrefix" type="text" placeholder="cdn" autocapitalize="off" spellcheck="false"></label>
          <label class="field" id="cfmORNewExprField" hidden><span>匹配表达式（Expression）</span><input id="cfmORNewExpr" type="text" placeholder='starts_with(http.request.uri.path, "/api")' autocapitalize="off" spellcheck="false"></label>
        </div>
        <div id="cfmOREditCard" hidden>
          <div class="cfkv"><span>所属域名</span><b class="mono" id="cfmOREZone"></b></div>
          <div class="cfg2">
            <label class="field"><span>匹配域名</span><input id="cfmOREDomain" type="text" placeholder="cdn.example.com" autocapitalize="off" spellcheck="false"></label>
            <label class="field"><span>状态</span><select id="cfmOREEnabled"><option value="1">启用</option><option value="0">停用</option></select></label>
          </div>
          <label class="field"><span>匹配表达式（Expression）</span><input id="cfmOREExpr" type="text" placeholder='(http.host eq "cdn.example.com")' autocapitalize="off" spellcheck="false"></label>
        </div>
      </div>
      <div class="cfcard"><h3>回源</h3>
        <div class="cfg2">
          <label class="field"><span>Host Header</span><input id="cfmORHostHeader" type="text" placeholder="留空不重写" autocapitalize="off" spellcheck="false"></label>
          <label class="field"><span>目标主机</span><input id="cfmOROriginHost" type="text" placeholder="origin.host 留空不重写" autocapitalize="off" spellcheck="false"></label>
        </div>
        <div class="cfg2">
          <label class="field"><span>回源端口</span><input id="cfmORPort" type="number" inputmode="numeric" placeholder="留空不重写"></label>
          <label class="field"><span>SNI</span><input id="cfmORSNI" type="text" placeholder="留空不重写" autocapitalize="off" spellcheck="false"></label>
        </div>
        <label class="field" id="cfmORSSLField"><span>SSL 模式 <span class="dim" id="cfmORSSLNow"></span></span><select id="cfmORSSL"><option value="keep">保持当前</option><option value="full">完全（Full）</option><option value="flexible">灵活（Flexible）</option></select></label>
        <div class="hintline">Host Header / 目标主机 / 回源端口 / SNI 至少填 1 项，留空的项不重写。</div>
      </div>
    </div>
    <div class="foot">
      <button data-close="cfmornew">取消</button>
      <button class="danger" id="cfmORDelete" hidden>删除规则</button>
      <button class="primary" id="cfmORAdd">新建规则</button>
      <button class="primary" id="cfmORSave" hidden>保存修改</button>
    </div>
  </div>
</div>

<div class="modal" id="qswbox">
  <div class="sheet">
    <div class="head">
      <h2 id="qswtitle">切换协议</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="qswbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="qswbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="qswbox">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="warpbox">
  <div class="sheet">
    <div class="head">
      <h2>生成 WARP 节点</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="warpbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>类型</span><select id="warpType"><option value="wireguard">WireGuard（wg:// 链接）</option><option value="masque">MASQUE</option></select></label>
      <label class="field"><span>名称（留空自动 WARP、WARP-MASQUE…）</span><input id="warpName" type="text" autocomplete="off" spellcheck="false" placeholder="WARP"></label>
      <label class="field"><span>WARP+ license（可选，留空免费版）</span><input id="warpLicense" type="password" autocomplete="off" spellcheck="false" placeholder="xxxxxxxx-xxxxxxxx-xxxxxxxx"></label>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="warpbox">取消</button>
      <button class="primary" id="warpGo">生成</button>
    </div>
  </div>
</div>

<div class="modal" id="warpsubbox">
  <div class="sheet">
    <div class="head">
      <h2>WARP 订阅</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="warpsubbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="wseg" id="warpSubTabs">
        <button type="button" class="on" id="warpSubTabVPNGate" data-wsubtab="vpngate">VPN Gate</button>
        <button type="button" id="warpSubTabEndpoints" data-wsubtab="endpoints">WARP端点</button>
      </div>
      <label class="subcheck subenable"><input type="checkbox" id="warpSubEnabled"> 开启订阅（关闭时链接请求一律拒绝）</label>
      <div class="fgrp">
        <h3>域名与当前节点</h3>
        <label class="field"><span>域名（订阅链接用这个域名）</span><select id="warpSubDomain"></select></label>
        <div class="hintline" id="warpSubDomainHint" hidden></div>
        <div class="hintline" id="warpSubWarpName">当前节点：读取中…</div>
      </div>
      <div class="fgrp">
        <h3>订阅链接（含 WARP 私钥，不要外发）</h3>
        <div class="hint" id="warpSubStatus">读取中…</div>
        <textarea id="warpSubURL" readonly rows="2" autocomplete="off" spellcheck="false" placeholder="开启订阅后自动生成链接"></textarea>
        <div class="hint" id="warpSubNote">手机 → WARP直连 → VPN Gate 出口 → 网站（服务器不开启出口隧道）。Throne 中把该订阅分组的「前置代理」设为订阅里的 WARP直连 节点；不设前置代理，出口是直连的。</div>
      </div>
    </div>
    <div class="foot">
      <button class="danger" id="warpSubReset">重置令牌</button>
      <button class="danger" id="warpSubDelete">删除订阅</button>
      <button id="warpSubRefresh">刷新出口</button>
      <span class="spacer"></span>
      <button id="warpSubSave">保存</button>
      <button data-close="warpsubbox">关闭</button>
      <button class="primary" id="warpSubCopy">复制订阅链接</button>
    </div>
  </div>
</div>

<div class="modal" id="warpztbox">
  <div class="sheet">
    <div class="head">
      <h2>ZeroTrust 注册</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="warpztbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="wseg" id="warpZTModeSeg">
        <button type="button" id="warpZTModePaste" class="on">粘贴令牌</button>
        <button type="button" id="warpZTModeSvc">服务令牌</button>
      </div>
      <div class="hint" id="warpZTSteps">1. 填团队名，点「打开登录页」在新标签登录团队（邮箱验证码）。<br>2. 登录成功后在成功页右键 → 查看源代码，全选复制，粘贴到下面。令牌 60 秒过期，动作要快。手机上拿不到源码就用「服务令牌」方式。<br>3. 点「注册」，面板用它向 Cloudflare 注册一台 MASQUE 设备。</div>
      <label class="field"><span>团队名（填域名前缀，如 团队名.cloudflareaccess.com 中的「团队名」）</span><input id="warpZTTeam" type="text" autocomplete="off" spellcheck="false" placeholder="例如 my-team"></label>
      <div id="warpZTPasteWrap">
        <div class="wmactions"><button type="button" id="warpZTLogin">打开登录页</button></div>
        <label class="field"><span>粘贴成功页源码 / com.cloudflare.warp:// 链接 / 令牌</span><textarea id="warpZTToken" rows="4" autocomplete="off" spellcheck="false" placeholder="粘贴到这里"></textarea></label>
      </div>
      <div id="warpZTSvcWrap" hidden>
        <label class="field"><span>客户端 ID（以 .access 结尾）</span><input id="warpZTClientID" type="text" autocomplete="off" spellcheck="false" placeholder="xxxxxxxx.access"></label>
        <label class="field"><span>客户端密钥</span><input id="warpZTClientSecret" type="password" autocomplete="off" spellcheck="false" placeholder="加密保存在面板"></label>
      </div>
      <div id="warpZTSavedBox" class="ztsaved" hidden>
        <div class="hint" id="warpZTSavedInfo"></div>
        <button type="button" class="danger" id="warpZTDeleteSaved" hidden>删除已保存信息</button>
      </div>
      <label class="field"><span>名称（留空自动 WARP-ZT…）</span><input id="warpZTName" type="text" autocomplete="off" spellcheck="false" placeholder="WARP-ZT"></label>
      <div class="hint" id="warpZTRisk">风险提示：令牌是登录凭证，只用自己的团队；令牌本身不保存、不进日志。注册信息默认保存在面板服务端（客户端密钥用面板密钥加密落盘），可随时删除。</div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="warpztbox">取消</button>
      <button class="primary" id="warpZTGo">注册</button>
    </div>
  </div>
</div>

<div class="modal" id="warpmanage">
  <div class="sheet">
    <div class="head">
      <h2 id="wmTitle">管理 WARP 节点</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="warpmanage" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="fgrp">
        <h3>节点信息与导出</h3>
        <div class="wminfo">
          <div class="top"><span class="name" id="wmName"></span><span class="wmtags" id="wmTags"></span></div>
          <div class="sub" id="wmSub"></div>
        </div>
        <div class="linkbox mono" id="wmLink"></div>
        <div class="wmactions wmexport">
          <button type="button" data-wmact="link">复制链接</button>
          <button type="button" data-wmact="qr">二维码</button>
          <button type="button" data-wmact="throne" id="wmThroneBtn">复制 Throne 链接</button>
          <button type="button" data-wmact="json" id="wmJSONBtn">复制 JSON</button>
        </div>
      </div>
      <div class="fgrp">
        <h3>Endpoint（手改 + 优选）</h3>
        <div class="wmep">
          <input type="text" id="wmEndpoint" autocomplete="off" spellcheck="false" placeholder="IP:端口 或 域名:端口">
          <button type="button" class="primary" data-wmact="epsave">保存</button>
          <button type="button" data-wmact="probe">优选测速</button>
        </div>
        <div class="wmtrans" id="wmTransportWrap" hidden></div>
        <div class="wpres wmpres" id="wmPresets" hidden></div>
        <div class="wprobe" id="wmProbe" hidden>
          <div class="wphead">
            <span class="hint" id="wmProbeHint"></span>
            <button type="button" class="wpclose" data-wmact="probeclose">收起</button>
          </div>
          <div class="wpres" id="wmProbeList"></div>
        </div>
      </div>
      <div class="fgrp" id="wmLicenseWrap">
        <h3>绑定 WARP+ license</h3>
        <div class="wmep wmlicense">
          <input type="password" id="wmLicense" autocomplete="off" spellcheck="false" placeholder="xxxxxxxx-xxxxxxxx-xxxxxxxx">
          <button type="button" class="primary" data-wmact="license">绑定</button>
        </div>
      </div>
      <div class="fgrp">
        <h3>维护操作</h3>
        <div class="wmactions wmmaint">
          <button type="button" data-wmact="sub">订阅链接</button>
          <button type="button" data-wmact="regen">重新生成</button>
          <button type="button" class="danger" data-wmact="delete">删除</button>
        </div>
      </div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="warpmanage">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="warpepcountry">
  <div class="sheet">
    <div class="head">
      <h2 id="wepcTitle">端点</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="warpepcountry" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="wepclist" id="wepcList"></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="warpepcountry">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="fwmanage">
  <div class="sheet">
    <div class="head">
      <h2 id="fwmtitle">管理端口</h2>
      <span class="spacer"></span>
      <button id="fwmLogOpen" class="headbtn">日志</button>
      <button class="icon" data-close="fwmanage" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="fwmbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="fwmanage">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="fwalllow">
  <div class="sheet">
    <div class="head">
      <button class="primary" id="fwatitle" data-fwaview="form" title="打开放行设置">放行端口</button>
      <span class="spacer"></span>
      <button class="icon" data-close="fwalllow" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="fwabody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="fwalllow">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="fwmgr">
  <div class="sheet">
    <div class="head">
      <h2 id="fwmgrTitle">防火墙管理</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="fwmgr" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="fwmgrBody"></div>
  </div>
</div>

<div class="modal" id="fwkeys">
  <div class="sheet">
    <div class="head">
      <h2 id="fwkeysTitle">密钥登录</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="fwkeys" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="fwkeysBody"></div>
  </div>
</div>

<div class="modal" id="fwpm">
  <div class="sheet">
    <div class="head">
      <h2 id="fwpmTitle">端口限制</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="fwpm" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>端口</span><input id="fwpmPort" type="text" inputmode="numeric" maxlength="5"></label>
      <label class="field"><span>流量上限（MB）</span><input id="fwpmQuota" type="text" inputmode="numeric" placeholder="不限"></label>
      <label class="field"><span>网速上限（Mbps）</span><input id="fwpmRate" type="text" inputmode="numeric" placeholder="不限"></label>
      <label class="chk"><input id="fwpmMonthly" type="checkbox"> 每月 1 日重置</label>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="fwpm">取消</button>
      <button class="primary" id="fwpmGo">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="fwf2b">
  <div class="sheet">
    <div class="head">
      <h2>Fail2ban</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="fwf2b" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>统计时间（分钟）</span><input id="fwf2bFind" type="text" inputmode="numeric"></label>
      <label class="field"><span>失败次数</span><input id="fwf2bRetry" type="text" inputmode="numeric"></label>
      <label class="field"><span>封禁时间（分钟）</span><input id="fwf2bBan" type="text" inputmode="numeric"></label>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="fwf2b">取消</button>
      <button class="primary" id="fwf2bGo">启动</button>
    </div>
  </div>
</div>

<div class="modal" id="submgr">
  <div class="sheet">
    <div class="head">
      <h2 id="smTitle">管理</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="submgr" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="fgrp">
        <h3>订阅信息</h3>
        <div class="linkbox mono" id="smURL"></div>
        <div class="smactions">
          <button data-smact="copy">复制订阅</button>
          <button data-smact="qr">二维码</button>
        </div>
        <div class="smdomain">
          <span class="smdomaintext">订阅主站 <b id="smDomain"></b></span>
          <button id="smDomainBtn" type="button">修改订阅域名</button>
        </div>
        <div id="smJSONWrap" hidden>
          <div class="linkbox mono" id="smJSONURL"></div>
          <div class="smactions" id="smJSONActs" hidden>
            <button data-smact="copyjson">复制 JSON 订阅</button>
            <button data-smact="qrjson">JSON 二维码</button>
          </div>
          <div class="hintline" id="smJSONHint" hidden>ShadowTLS / WireGuard 节点走这个 JSON 订阅导入（Throne / sing-box）；单条 shadowtls:// 链接连上也走不通，WireGuard 在普通订阅里也有 wg:// 链接。</div>
        </div>
      </div>
      <div class="fgrp">
        <h3>节点</h3>
        <div id="smNodes"></div>
        <div class="smactions smsingle"><button data-smact="links">看节点链接</button></div>
      </div>
      <div class="fgrp">
        <h3>限制</h3>
        <div class="sub" id="smLimits"></div>
        <div class="smactions smsingle" id="smLimitActs"></div>
      </div>
      <div class="fgrp">
        <h3>操作</h3>
        <div class="smactions smops">
          <button data-smact="rebuild">重建</button>
          <button data-smact="uuid">重置 UUID</button>
          <button data-smact="path">重置订阅路径</button>
        </div>
      </div>
    </div>
    <div class="foot smfoot">
      <button class="danger" data-smact="delete">删除</button>
      <button data-close="submgr">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="subsitebox">
  <div class="sheet">
    <div class="head">
      <h2>修改订阅域名</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="subsitebox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="hintline" style="margin-top:0;margin-bottom:10px">改完立即生效：所有用户的订阅链接会一起换成新域名；新域名如果已有 nginx 站点或伪装站，会自动往里注入订阅路径。</div>
      <label class="field"><span>订阅域名（证书）</span><select id="ssCert"></select></label>
      <label class="field" id="ssPrefixRow" hidden><span>通配前缀</span>
        <input id="ssPrefix" type="text" placeholder="sub" spellcheck="false"></label>
      <label class="field"><span>订阅端口</span><select id="ssPort">
        <option>443</option><option>2053</option><option>2083</option><option>2087</option><option>2096</option><option>8443</option>
      </select></label>
      <div class="hintline" id="ssHint"></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="ssCancel">取消</button>
      <button class="primary" id="ssGo">保存并生效</button>
    </div>
  </div>
</div>

<div class="modal" id="subadd">
  <div class="sheet">
    <div class="head">
      <h2 id="saTitle">添加用户</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="subadd" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>用户名（留空自动 test-user-N）</span>
        <input id="saName" type="text" placeholder="test-user-1" spellcheck="false"></label>
      <label class="field" id="saUUIDRow"><span>UUID（留空随机生成）</span>
        <input id="saUUID" type="text" placeholder="留空即可" spellcheck="false"></label>
      <div class="field"><span>挂到哪些入站</span>
        <div class="checklist" id="saFiles"></div></div>
      <div id="saSite" hidden>
        <label class="field"><span>订阅域名</span><select id="saCert"></select></label>
        <label class="field" id="saPrefixRow" hidden><span>前缀</span>
          <input id="saPrefix" type="text" placeholder="sub" spellcheck="false"></label>
        <label class="field"><span>订阅端口</span><select id="saPort">
          <option>443</option><option>2053</option><option>2083</option><option>2087</option><option>2096</option><option>8443</option>
        </select></label>
      </div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="saCancel">取消</button>
      <button class="primary" id="saGo">创建</button>
    </div>
  </div>
</div>

<div class="modal" id="ngxsite">
  <div class="sheet">
    <div class="head">
      <h2 id="nstitle">Nginx 配置</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="ngxsite" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <input type="hidden" id="nsname"><input type="hidden" id="nsuser">
      <textarea id="nscontent" class="code" spellcheck="false"></textarea>
      <div class="hintline" id="nshint"></div>
    </div>
    <div class="foot">
      <button class="danger" id="nsdel">删除</button>
      <span class="spacer"></span>
      <button id="nsCancel">取消</button>
      <button class="primary" id="nssave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="pxnew">
  <div class="sheet">
    <div class="head">
      <h2>新增反向代理站点</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="pxnew" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>域名 / IP（从已有证书里选）</span>
        <select id="pxDomain"></select></label>
      <div class="row2">
        <label class="field"><span>监听端口</span>
          <input id="pxPort" type="text" inputmode="numeric" value="443"></label>
        <label class="field"><span>反代目标</span>
          <input id="pxTarget" type="text" value="127.0.0.1:9393" spellcheck="false"></label>
      </div>
      <label class="chk" style="margin-bottom:10px"><input type="checkbox" id="pxTLS" checked> 开 HTTPS</label>
      <label class="chk" style="margin-bottom:12px"><input type="checkbox" id="pxWS"> 支持 WebSocket</label>
      <label class="field"><span>文件名（留空按域名生成）</span>
        <input id="pxName" type="text" placeholder="app-example-com" spellcheck="false"></label>
      <label class="field"><span>额外 location 指令（可选，一行一条）</span>
        <textarea id="pxExtra" class="code" style="min-height:80px" spellcheck="false"></textarea></label>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="pxCancel">取消</button>
      <button class="primary" id="pxGo">创建</button>
    </div>
  </div>
</div>

<div class="modal" id="certmgr">
  <div class="sheet">
    <div class="head">
      <h2>证书</h2>
      <span class="count" id="certcount"></span>
      <span class="spacer"></span>
      <button class="icon" data-close="certmgr" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="hintline certautobar" id="certAutoBar"></div>
      <div id="certs"></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="certmgr">关闭</button>
      <button class="primary" id="certNew">申请证书</button>
    </div>
  </div>
</div>

<div class="modal" id="certnew">
  <div class="sheet">
    <div class="head">
      <h2>申请证书</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="certnew" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <label class="field"><span>使用凭证</span>
        <select id="ciCred"></select></label>
      <label class="field"><span>申请方式</span>
          <select id="ciAuth">
            <option value="token">Cloudflare API Token</option>
            <option value="global">Cloudflare 邮箱 + Global API Key</option>
            <option value="ip">IP 证书</option>
          </select></label>
      <label class="field" id="ciIPWrap"><span>IP</span><select id="ciIP"></select></label>
      <div id="ciCredWrap">
        <label class="field" id="ciTokWrap"><span>API Token</span><input id="ciTok" type="password" autocomplete="off" spellcheck="false"></label>
        <div class="row2" id="ciGlobWrap"><label class="field"><span>邮箱</span><input id="ciMail" type="text" autocomplete="off" spellcheck="false"></label>
        <label class="field"><span>Global API Key</span><input id="ciKey" type="password" autocomplete="off" spellcheck="false"></label></div>
        <label class="field" id="ciNameWrap"><span>名字（保存凭证时用）</span><input id="ciName" type="text" autocomplete="off" spellcheck="false" placeholder="比如：主站"></label>
        <label class="chk" style="margin-bottom:12px"><input type="checkbox" id="ciSave"> 保存凭证</label>
        <button type="button" id="ciVerify">验证</button>
      </div>
      <div id="ciDomWrap">
        <label class="field"><span>模式</span>
          <select id="ciMode">
            <option value="root">根域名</option>
            <option value="sub" selected>子域名前缀</option>
            <option value="wildcard">泛域名</option>
            <option value="origin_ca">Cloudflare Origin CA（15 年）</option>
            <option value="self">自签证书（10 年）</option>
          </select></label>
        <label class="field"><span>Cloudflare 域名</span><select id="ciZone"></select></label>
        <label class="field" id="ciPrefixWrap"><span>前缀</span><input id="ciPrefix" type="text" placeholder="node"></label>
        <label class="chk" id="ciWildWrap" style="margin-bottom:12px"><input type="checkbox" id="ciWild"> 泛域名</label>
      </div>
      <div id="ciSelfWrap" hidden>
        <label class="field"><span>域名</span><input id="ciSelfDomain" type="text" spellcheck="false" autocapitalize="off" placeholder="node.example.com"></label>
        <div class="hintline">自签证书可用在 hysteria2 / TUIC / AnyTLS（pinSHA256 指纹校验）与 VLESS TCP+TLS（pcs 指纹校验）；不用 Cloudflare 凭证。</div>
      </div>
      <textarea id="ciLog" class="code" spellcheck="false" hidden></textarea>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="ciCancel">取消</button>
      <button class="primary" id="ciGo">开始申请</button>
    </div>
  </div>
</div>

<div class="modal" id="cfcrednew">
  <div class="sheet">
    <div class="head">
      <h2 id="ccnTitle">添加凭证</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="cfcrednew" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="hintline">多凭证各自起个名字（比如按域名：主站、副站），续期时按名字选，选后该域名以后默认用它。凭证只存本机，永不回传完整值。</div>
      <div class="hintline" id="ccnEditTip" hidden>留空则保持原令牌不变；保存后原凭证 ID 与域名续期绑定不变，本机 acme.sh 里保存的旧令牌也会同步更新。</div>
      <label class="field" style="margin-top:10px"><span>名字</span>
        <input id="ccnName" type="text" autocomplete="off" spellcheck="false" placeholder="比如：主站"></label>
      <label class="field"><span>认证方式</span>
        <select id="ccnKind">
          <option value="token">API Token（推荐）</option>
          <option value="global">Global API Key（邮箱 + Key）</option>
        </select></label>
      <div id="ccnTokenWrap">
        <label class="field"><span>API Token</span>
          <input id="ccnToken" type="password" autocomplete="new-password" spellcheck="false" placeholder="粘贴 Cloudflare API Token"></label>
      </div>
      <div id="ccnGlobalWrap">
        <label class="field"><span>Cloudflare 登录邮箱</span>
          <input id="ccnEmail" type="text" spellcheck="false" autocomplete="off" placeholder="Cloudflare 登录邮箱"></label>
        <label class="field"><span>Global API Key</span>
          <input id="ccnKey" type="password" autocomplete="new-password" spellcheck="false" placeholder="Global API Key"></label>
      </div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="ccnCancel">取消</button>
      <button class="primary" id="ccnSave">保存</button>
    </div>
  </div>
</div>

<div class="modal" id="certrenew">
  <div class="sheet">
    <div class="head">
      <h2>续期证书</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="certrenew" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="sub" id="rnDomain"></div>
      <div class="hintline" id="rnAuto"></div>
      <div id="rnCredBox">
      <div class="sub" id="rnCurrent" style="margin-top:10px">未选择默认凭证</div>
      <div id="rnList" style="margin-top:10px"></div>
      <div class="rowbtn" style="margin-top:10px"><button type="button" id="rnChangeBtn" hidden>更换凭证</button><button type="button" id="rnAddBtn" hidden>添加凭证</button></div>
      <div id="rnAdd" hidden>
        <label class="field" style="margin-top:10px"><span>名字</span>
          <input id="rnName" type="text" autocomplete="off" spellcheck="false" placeholder="比如：主站"></label>
        <label class="field"><span>认证方式</span>
          <select id="rnKind">
            <option value="token">API Token（推荐）</option>
            <option value="global">Global API Key（邮箱 + Key）</option>
          </select></label>
        <div id="rnTokenWrap">
          <label class="field"><span>API Token</span>
            <input id="rnToken" type="password" autocomplete="new-password" spellcheck="false"></label>
        </div>
        <div id="rnGlobalWrap">
          <label class="field"><span>Cloudflare 登录邮箱</span>
            <input id="rnEmail" type="text" spellcheck="false" autocomplete="off"></label>
          <label class="field"><span>Global API Key</span>
            <input id="rnKey" type="password" autocomplete="new-password" spellcheck="false"></label>
        </div>
        <div class="acts" style="margin-top:10px"><button type="button" class="primary" id="rnAddSave">保存凭证</button></div>
      </div>
      </div>
      <div class="rowbtn" id="rnAutoRow" style="margin-top:10px">
        <button type="button" id="rnAutoToggle" hidden>关闭此证书自动续期</button>
        <button type="button" id="rnLogBtn">续期日志</button>
      </div>
      <div id="rnLog" class="certlog" hidden></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="rnCancel">取消</button>
      <button class="primary" id="rnGo">开始续期</button>
    </div>
  </div>
</div>

<div class="modal" id="nodecert">
  <div class="sheet">
    <div class="head">
      <h2 id="nctitle">选择证书</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="nodecert" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="ncbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="nodecert">取消</button>
      <button class="primary" id="ncGoBind">确认绑定</button>
    </div>
  </div>
</div>

<div class="modal tbox" id="linkbox">
  <div class="sheet">
    <div class="head">
      <h2 id="lktitle">分享链接</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="linkbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="lkbody"></div>
  </div>
</div>
<div class="modal" id="qrbox">
  <div class="sheet">
    <div class="head">
      <h2 id="qrtitle">二维码</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="qrbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body" id="qrbody"></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="qrbox">关闭</button>
    </div>
  </div>
</div>
<div class="modal tbox" id="logbox">
  <div class="sheet">
    <div class="head">
      <h2 id="logtitle">详情</h2>
      <span class="spacer"></span>
      <button id="logcopy">复制</button>
      <button class="icon" id="logclose" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body"><textarea id="logtext" class="code" spellcheck="false" readonly></textarea></div>
  </div>
</div>

<div class="modal" id="provovlogbox">
  <div class="sheet">
    <div class="head">
      <h2>已修正记录</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="provovlogbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body"><div id="provovlogbody" class="dlist"></div></div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="provovlogbox">关闭</button>
    </div>
  </div>
</div>

<div class="modal" id="confirmbox">
  <div class="sheet">
    <div class="body"><div id="cfText" style="white-space:pre-wrap"></div></div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="cfCancel">取消</button>
      <button class="primary" id="cfOk">确定</button>
    </div>
  </div>
</div>

<div class="modal" id="promptbox">
  <div class="sheet">
    <div class="body">
      <div id="pfText" style="white-space:pre-wrap"></div>
      <input id="pfInput" type="text" spellcheck="false">
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button id="pfCancel">取消</button>
      <button class="primary" id="pfOk">确定</button>
    </div>
  </div>
</div>

<div class="modal" id="updbox">
  <div class="sheet">
    <div class="head">
      <h2 id="updtitle">更新</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="updbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="kvgrid" id="updvers"></div>
      <div class="hintline" id="updnote" style="margin-top:10px"></div>
      <div class="hintline" id="updstatus" style="margin-top:6px"></div>
    </div>
    <div class="foot">
      <span class="spacer"></span>
      <button data-close="updbox">关闭</button>
      <button class="primary" id="updGo" hidden>更新</button>
    </div>
  </div>
</div>

<div class="modal" id="fmbox">
  <div class="sheet">
    <div class="head">
      <h2 id="fmTitle">文件</h2>
      <span class="spacer"></span>
      <button class="icon" data-close="fmbox" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body">
      <div class="fmbar">
        <button id="fmUp" title="上级">上级</button>
        <input id="fmPath" type="text" spellcheck="false" autocomplete="off" autocapitalize="off">
        <button id="fmGo">前往</button>
      </div>
      <div class="fmbar">
        <button id="fmNewFile">新建文件</button>
        <button id="fmNewDir">新建文件夹</button>
        <button id="fmUpload">上传</button>
        <span class="spacer"></span>
        <button id="fmRefresh">刷新</button>
        <input id="fmFile" type="file" multiple hidden>
      </div>
      <div class="hintline" id="fmState" hidden></div>
      <div class="fmlist" id="fmList"></div>
    </div>
  </div>
</div>

<div class="modal" id="fmedit">
  <div class="sheet">
    <div class="head">
      <h2 id="fmeTitle">编辑</h2>
      <span class="spacer"></span>
      <button class="primary" id="fmeSave">保存</button>
      <button class="icon" id="fmeClose" title="关闭">
        <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
      </button>
    </div>
    <div class="body"><textarea id="fmeText" class="code" spellcheck="false" autocomplete="off" autocapitalize="off" wrap="off"></textarea></div>
  </div>
</div>

<div class="termview" id="termView" hidden>
  <div class="termbar">
    <strong id="tvName"></strong>
    <span class="dim badge acc" id="tvMode" hidden>SSH</span>
    <span class="dim" id="tvState"></span>
    <span class="spacer"></span>
    <button id="tvFiles">文件</button>
    <button class="icon" id="tvMin" title="收起（会话都留着）">
      <svg viewBox="0 0 24 24"><path d="M5 12h14"/></svg>
    </button>
    <button class="icon" id="tvClose" title="关闭这个终端">
      <svg viewBox="0 0 24 24"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>
    </button>
  </div>
  <div class="termtabs" id="tvTabs" hidden></div>
  <div class="termbox" id="termBox"></div>
  <div class="termkeys" id="termKeys"></div>
  <div class="termcmds" id="termCmds" hidden>
    <div class="tcm-list" id="tcmList"></div>
    <div class="tcm-add" id="tcmAdd" hidden><input id="tcmName" maxlength="24" placeholder="名称" autocomplete="off"><input id="tcmCmd" placeholder="命令" spellcheck="false" autocomplete="off" autocapitalize="off"><button class="primary" id="tcmSave">添加</button></div>
    <div class="tcm-add" id="tcmUrl" hidden><input id="tcmUrlIn" placeholder="脚本地址（空 = 默认）" spellcheck="false" autocomplete="off" autocapitalize="off" inputmode="url"><button class="primary" id="tcmUrlSave">保存</button><button id="tcmUrlHide">隐藏</button></div>
    <div class="tcm-bar"><button id="tcmEdit">编辑</button><span class="spacer"></span><button id="tcmNew">＋</button></div>
  </div>
  <div class="termsheet" id="termCopy" hidden>
    <div class="termsheet-bar"><button class="primary" id="tcAll">全部复制</button><button id="tcSel">复制选中</button><span class="spacer"></span><button id="tcClose">关闭</button></div>
    <textarea id="tcText" readonly spellcheck="false" autocomplete="off"></textarea>
  </div>
  <div class="termsheet" id="termPaste" hidden>
    <div class="termsheet-bar"><button class="primary" id="tpSend">发送</button><span class="spacer"></span><button id="tpClose">取消</button></div>
    <textarea id="tpText" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="在此粘贴"></textarea>
  </div>
</div>

<button class="termfloat" id="termFloat" hidden>终端<span id="termFloatN"></span></button>

<div class="toast" id="toast"></div>

<script nonce="{{NONCE}}">{{JS6}}</script>
<script nonce="{{NONCE}}">{{JS9}}</script>
<script nonce="{{NONCE}}">{{JS}}</script>
<script nonce="{{NONCE}}">{{JS3}}</script>
<script nonce="{{NONCE}}">{{JS4}}</script>
<script nonce="{{NONCE}}">{{JS5}}</script>
<script nonce="{{NONCE}}">{{JS7}}</script>
<script nonce="{{NONCE}}">{{JS8}}</script>
<script nonce="{{NONCE}}">{{JS10}}</script>
<script nonce="{{NONCE}}">{{JS2}}</script>
</body>
</html>`
